//! What a rule applies to: an exe path, a Windows service or a UWP package, and the WFP condition
//! that selects it.
//!
//! * exe: `FWPM_CONDITION_ALE_APP_ID` with the blob from `FwpmGetAppIdFromFileName0`;
//! * service: `FWPM_CONDITION_ALE_USER_ID` with a security descriptor whose DACL grants
//!   `FWP_ACTRL_MATCH_FILTER` to the service SID (the engine reads "access granted" as "matches");
//! * package: `FWPM_CONDITION_ALE_PACKAGE_ID` with the package SID derived from the family name;
//! * every application: NO condition. Only a block of given remote addresses may use it (a filter
//!   with neither an application nor an address condition would stop all traffic), which the
//!   filter plan in the crate root enforces.
//!
//! A [`Prepared`] value owns everything its condition points at, so it must outlive every
//! `FwpmFilterAdd0` that uses the condition.

use crate::{wide, WfpError};
use windows::core::PCWSTR;
use windows::Win32::Foundation::{LocalFree, HLOCAL};
use windows::Win32::NetworkManagement::WindowsFilteringPlatform::*;
use windows::Win32::Security::Authorization::{
    ConvertStringSecurityDescriptorToSecurityDescriptorW, SDDL_REVISION_1,
};
use windows::Win32::Security::Isolation::DeriveAppContainerSidFromAppContainerName;
use windows::Win32::Security::{FreeSid, GetSecurityDescriptorLength, PSECURITY_DESCRIPTOR, PSID};

/// What a rule names.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Target {
    Exe(String),
    Service(String),
    Package(String),
    /// Every application: only accepted by [`crate::Engine::block`], and only with remote
    /// addresses in the scope.
    Any,
}

/// A WFP application id blob (from `FwpmGetAppIdFromFileName0`), freed on drop.
pub(crate) struct AppIdBlob(pub(crate) *mut FWP_BYTE_BLOB);

impl Drop for AppIdBlob {
    fn drop(&mut self) {
        // SAFETY: the pointer was allocated by WFP, is never null here and is freed exactly once.
        unsafe { FwpmFreeMemory0(std::ptr::from_mut(&mut self.0).cast()) };
    }
}

/// The self-relative security descriptor of a service, plus the blob header that points at it.
pub(crate) struct ServiceSd {
    sd: PSECURITY_DESCRIPTOR,
    blob: Box<FWP_BYTE_BLOB>,
}

impl Drop for ServiceSd {
    fn drop(&mut self) {
        // SAFETY: `sd` was allocated by ConvertStringSecurityDescriptorToSecurityDescriptorW
        // (LocalAlloc) and is freed exactly once; `blob` is not used after this.
        let _ = unsafe { LocalFree(Some(HLOCAL(self.sd.0))) };
    }
}

/// A package SID from `DeriveAppContainerSidFromAppContainerName`, freed with `FreeSid`.
pub(crate) struct PackageSid(PSID);

impl Drop for PackageSid {
    fn drop(&mut self) {
        // SAFETY: the SID was allocated by the derive call and is freed exactly once.
        let _ = unsafe { FreeSid(self.0) };
    }
}

pub(crate) enum Prepared {
    Exe(AppIdBlob),
    Service(ServiceSd),
    Package(PackageSid),
    Any,
}

impl Prepared {
    /// The condition that selects this application, `None` for every application. The pointers
    /// inside stay valid as long as `self` lives and is not moved out of the `Box`/allocation it
    /// owns (the blob header is boxed).
    pub(crate) fn condition(&self) -> Option<FWPM_FILTER_CONDITION0> {
        let mut c = FWPM_FILTER_CONDITION0 {
            matchType: FWP_MATCH_EQUAL,
            ..Default::default()
        };
        match self {
            Self::Exe(b) => {
                c.fieldKey = FWPM_CONDITION_ALE_APP_ID;
                c.conditionValue.r#type = FWP_BYTE_BLOB_TYPE;
                c.conditionValue.Anonymous.byteBlob = b.0;
            }
            Self::Service(s) => {
                c.fieldKey = FWPM_CONDITION_ALE_USER_ID;
                c.conditionValue.r#type = FWP_SECURITY_DESCRIPTOR_TYPE;
                c.conditionValue.Anonymous.sd = std::ptr::from_ref(&*s.blob).cast_mut();
            }
            Self::Package(p) => {
                c.fieldKey = FWPM_CONDITION_ALE_PACKAGE_ID;
                c.conditionValue.r#type = FWP_SID;
                c.conditionValue.Anonymous.sid = p.0 .0.cast();
            }
            Self::Any => return None,
        }
        Some(c)
    }
}

/// SHA-1 (RFC 3174). Only used to derive a service SID, which Windows defines through it.
fn sha1(data: &[u8]) -> [u8; 20] {
    let mut h: [u32; 5] = [
        0x6745_2301,
        0xEFCD_AB89,
        0x98BA_DCFE,
        0x1032_5476,
        0xC3D2_E1F0,
    ];
    let mut msg = data.to_vec();
    msg.push(0x80);
    while msg.len() % 64 != 56 {
        msg.push(0);
    }
    msg.extend_from_slice(&((data.len() as u64) * 8).to_be_bytes());
    for chunk in msg.chunks(64) {
        let mut w = [0u32; 80];
        for (i, b) in chunk.chunks(4).enumerate() {
            w[i] = u32::from_be_bytes([b[0], b[1], b[2], b[3]]);
        }
        for i in 16..80 {
            w[i] = (w[i - 3] ^ w[i - 8] ^ w[i - 14] ^ w[i - 16]).rotate_left(1);
        }
        let [mut a, mut b, mut c, mut d, mut e] = h;
        for (i, wi) in w.iter().enumerate() {
            let (f, k) = match i {
                0..=19 => ((b & c) | (!b & d), 0x5A82_7999),
                20..=39 => (b ^ c ^ d, 0x6ED9_EBA1),
                40..=59 => ((b & c) | (b & d) | (c & d), 0x8F1B_BCDC),
                _ => (b ^ c ^ d, 0xCA62_C1D6),
            };
            let t = a
                .rotate_left(5)
                .wrapping_add(f)
                .wrapping_add(e)
                .wrapping_add(k)
                .wrapping_add(*wi);
            e = d;
            d = c;
            c = b.rotate_left(30);
            b = a;
            a = t;
        }
        for (x, y) in h.iter_mut().zip([a, b, c, d, e]) {
            *x = x.wrapping_add(y);
        }
    }
    let mut out = [0u8; 20];
    for (i, x) in h.iter().enumerate() {
        out[i * 4..i * 4 + 4].copy_from_slice(&x.to_be_bytes());
    }
    out
}

/// The service SID in string form (`S-1-5-80-a-b-c-d-e`): the five little-endian words of the
/// SHA-1 of the upper-cased service name in UTF-16LE. `name` is checked by the rule model
/// (letters, digits, `.`, `_`, `-`), so ASCII upper-casing is the whole job.
pub(crate) fn service_sid_string(name: &str) -> String {
    let utf16: Vec<u8> = name
        .to_ascii_uppercase()
        .encode_utf16()
        .flat_map(u16::to_le_bytes)
        .collect();
    let d = sha1(&utf16);
    let w = |i: usize| u32::from_le_bytes([d[i], d[i + 1], d[i + 2], d[i + 3]]);
    format!("S-1-5-80-{}-{}-{}-{}-{}", w(0), w(4), w(8), w(12), w(16))
}

fn service_sd(name: &str) -> Result<ServiceSd, WfpError> {
    // `CC` is the right 0x1 = FWP_ACTRL_MATCH_FILTER.
    let sddl = wide(&format!("D:(A;;CC;;;{})", service_sid_string(name)));
    let mut sd = PSECURITY_DESCRIPTOR::default();
    // SAFETY: `sddl` is NUL terminated and outlives the call; `sd` is a valid out pointer.
    unsafe {
        ConvertStringSecurityDescriptorToSecurityDescriptorW(
            PCWSTR(sddl.as_ptr()),
            SDDL_REVISION_1,
            &mut sd,
            None,
        )
    }
    .map_err(|e| WfpError::Path(format!("security descriptor for service {name}: {e}")))?;
    // SAFETY: `sd` is the valid self-relative descriptor just created.
    let len = unsafe { GetSecurityDescriptorLength(sd) };
    Ok(ServiceSd {
        sd,
        blob: Box::new(FWP_BYTE_BLOB {
            size: len,
            data: sd.0.cast(),
        }),
    })
}

fn package_sid(family: &str) -> Result<PackageSid, WfpError> {
    let w = wide(family);
    // SAFETY: `w` is NUL terminated and outlives the call.
    let sid = unsafe { DeriveAppContainerSidFromAppContainerName(PCWSTR(w.as_ptr())) }
        .map_err(|e| WfpError::Path(format!("package SID for {family}: {e}")))?;
    Ok(PackageSid(sid))
}

/// Resolves a target to what WFP needs. For an exe the path is validated and canonicalised first
/// (see `prepare_exe` in the crate root); the returned string is the clean name for filter names.
pub(crate) fn prepare(target: &Target) -> Result<(String, Prepared), WfpError> {
    match target {
        Target::Exe(path) => {
            let (clean, blob) = crate::prepare_exe(path)?;
            Ok((clean, Prepared::Exe(blob)))
        }
        Target::Service(name) => {
            check_name(name)?;
            Ok((
                format!("service {name}"),
                Prepared::Service(service_sd(name)?),
            ))
        }
        Target::Package(name) => {
            check_name(name)?;
            Ok((
                format!("package {name}"),
                Prepared::Package(package_sid(name)?),
            ))
        }
        // Nothing to resolve; the name only appears in filter names.
        Target::Any => Ok(("every application".to_string(), Prepared::Any)),
    }
}

/// The rule model already limits names; the engine does not trust its caller.
fn check_name(name: &str) -> Result<(), WfpError> {
    let ok = !name.is_empty()
        && name.len() <= 256
        && name
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-'));
    if ok {
        Ok(())
    } else {
        Err(WfpError::Path(format!("invalid name {name:?}")))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hex(b: &[u8]) -> String {
        b.iter().map(|x| format!("{x:02x}")).collect()
    }

    #[test]
    fn sha1_known_vectors() {
        assert_eq!(hex(&sha1(b"")), "da39a3ee5e6b4b0d3255bfef95601890afd80709");
        assert_eq!(
            hex(&sha1(b"abc")),
            "a9993e364706816aba3e25717850c26c9cd0d89d"
        );
        let long = vec![b'a'; 1000];
        assert_eq!(
            hex(&sha1(&long)),
            "291e9a6c66994949b57ba5e650361e98fc36b1ba"
        );
    }

    #[test]
    fn service_sid_is_a_well_formed_nt_service_sid_and_ignores_case() {
        let s = service_sid_string("Dnscache");
        assert!(s.starts_with("S-1-5-80-"), "{s}");
        // Checked against `sc.exe showsid Dnscache` on a real machine.
        assert_eq!(
            s,
            "S-1-5-80-859482183-879914841-863379149-1145462774-2388618682"
        );
        assert_eq!(s, service_sid_string("DNSCACHE"));
        assert_ne!(s, service_sid_string("Dhcp"));
    }

    #[test]
    fn a_service_descriptor_and_a_package_sid_can_be_built_without_privileges() {
        let sd = service_sd("Dnscache").unwrap();
        assert!(sd.blob.size > 8);
        let p = package_sid("Microsoft.WindowsStore_8wekyb3d8bbwe").unwrap();
        assert!(!p.0 .0.is_null());
        let c = Prepared::Package(p).condition().unwrap();
        assert_eq!(c.fieldKey, FWPM_CONDITION_ALE_PACKAGE_ID);
        let c = Prepared::Service(sd).condition().unwrap();
        assert_eq!(c.fieldKey, FWPM_CONDITION_ALE_USER_ID);
    }

    #[test]
    fn every_application_resolves_to_no_condition_and_a_readable_name() {
        crate::check_target(&Target::Any).unwrap();
        let (name, app) = prepare(&Target::Any).unwrap();
        assert_eq!(name, "every application");
        assert!(app.condition().is_none());
    }

    #[test]
    fn names_with_odd_characters_are_refused_by_the_engine_too() {
        for bad in ["", "a b", "x\\y", "a;b", "a)(b"] {
            assert!(prepare(&Target::Service(bad.into())).is_err(), "{bad:?}");
            assert!(prepare(&Target::Package(bad.into())).is_err(), "{bad:?}");
        }
    }
}
