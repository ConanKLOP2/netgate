//! The service's data directory (`%ProgramData%\netgate`) must be writable by SYSTEM and
//! Administrators only: whoever can edit `config.json` can switch on allow-list at start, drop
//! rules or add rules, so a standard user must never be able to touch it (the pipe already has
//! the same restriction).
//!
//! A folder that already exists is adopted only when it is a real folder (not a junction or
//! symlink, which would redirect the ACL change and the config writes) owned by SYSTEM or
//! Administrators. Anything else is moved aside (the link itself, never its target) and a fresh
//! private folder is created, so a local user cannot keep the service from starting by
//! pre-creating the name.

use std::mem::size_of;
use std::os::windows::ffi::OsStrExt;
use std::os::windows::fs::MetadataExt;
use std::path::Path;
use windows::core::PCWSTR;
use windows::Win32::Foundation::{LocalFree, ERROR_ALREADY_EXISTS, ERROR_SUCCESS, HLOCAL};
use windows::Win32::Security::Authorization::{
    ConvertStringSecurityDescriptorToSecurityDescriptorW, GetNamedSecurityInfoW,
    SetNamedSecurityInfoW, SDDL_REVISION_1, SE_FILE_OBJECT,
};
use windows::Win32::Security::{
    GetSecurityDescriptorDacl, IsWellKnownSid, WinBuiltinAdministratorsSid, WinLocalSystemSid, ACL,
    DACL_SECURITY_INFORMATION, OWNER_SECURITY_INFORMATION, PROTECTED_DACL_SECURITY_INFORMATION,
    PSECURITY_DESCRIPTOR, PSID, SECURITY_ATTRIBUTES,
};
use windows::Win32::Storage::FileSystem::CreateDirectoryW;

/// Protected DACL, inherited by every file and folder created inside: SYSTEM and Administrators
/// get full control, nobody else gets anything.
const DIR_SDDL: &str = "D:PAI(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)";

/// `FILE_ATTRIBUTE_REPARSE_POINT`: junctions, symlinks and other links.
const REPARSE_POINT: u32 = 0x400;

fn wide(s: impl AsRef<std::ffi::OsStr>) -> Vec<u16> {
    s.as_ref().encode_wide().chain(std::iter::once(0)).collect()
}

enum Outcome {
    /// Created fresh, or adopted and re-protected.
    Ready,
    /// Exists but must not be used; carries the reason.
    Untrusted(String),
}

/// Says it and writes it into `service.log` of the new folder: the process that moves the old one
/// may be the installer's, whose standard error nobody reads, and later ones find nothing wrong.
fn warn_moved(dir: &Path, text: &str) {
    say!("{text}");
    let log = std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(dir.join("service.log"));
    if let Err(e) =
        log.and_then(|mut f| std::io::Write::write_all(&mut f, format!("{text}\n").as_bytes()))
    {
        say!("warning: cannot note that in the new folder: {e}");
    }
}

/// A security descriptor built from an SDDL string, freed when dropped.
pub struct OwnedSd(PSECURITY_DESCRIPTOR);

impl OwnedSd {
    pub fn from_sddl(sddl: &str) -> Result<Self, String> {
        let sddl = wide(sddl);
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
        .map_err(|e| format!("security descriptor: {e}"))?;
        Ok(Self(sd))
    }

    /// The descriptor itself; it must not be used after `self` is dropped.
    pub fn get(&self) -> PSECURITY_DESCRIPTOR {
        self.0
    }
}

impl Drop for OwnedSd {
    fn drop(&mut self) {
        // SAFETY: the descriptor was allocated by the conversion in `from_sddl`, the only
        // constructor, and is freed exactly once here.
        let _ = unsafe { LocalFree(Some(HLOCAL(self.0 .0))) };
    }
}

/// Creates `dir` with the restricted DACL, or adopts a trusted existing folder, or moves an
/// untrusted one aside and creates a fresh one.
pub fn ensure_private_dir(dir: &Path) -> Result<(), String> {
    let sd = OwnedSd::from_sddl(DIR_SDDL)?;
    prepare(dir, sd.get())
}

fn prepare(dir: &Path, sd: PSECURITY_DESCRIPTOR) -> Result<(), String> {
    match apply(dir, sd)? {
        Outcome::Ready => Ok(()),
        Outcome::Untrusted(why) => {
            // Seconds, nanoseconds and the process id: a local user cannot pre-create the name.
            let stamp = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map_or_else(
                    |_| "0".to_string(),
                    |d| format!("{}.{}", d.as_secs(), d.subsec_nanos()),
                );
            let stamp = format!("{stamp}.{}", std::process::id());
            let name = dir.file_name().map_or_else(
                || "netgate".to_string(),
                |n| n.to_string_lossy().into_owned(),
            );
            let aside = dir.with_file_name(format!("{name}.untrusted.{stamp}"));
            // Renaming a junction renames the link, not its target.
            std::fs::rename(dir, &aside).map_err(|e| {
                format!(
                    "{} {why} and could not be moved aside ({e}); delete it as administrator and start again",
                    dir.display()
                )
            })?;
            let warning = format!(
                "WARNING: {} {why}; it was moved to {} and a new private folder was created (your old rules are NOT loaded)",
                dir.display(),
                aside.display()
            );
            match apply(dir, sd)? {
                Outcome::Ready => {
                    warn_moved(dir, &warning);
                    Ok(())
                }
                Outcome::Untrusted(w) => Err(format!(
                    "{warning}; then {} {w} right after it was created",
                    dir.display()
                )),
            }
        }
    }
}

/// True when SYSTEM or Administrators own `path` (a NUL terminated wide path).
fn owner_trusted(path: &[u16], shown: &Path) -> Result<bool, String> {
    let mut owner = PSID::default();
    let mut owner_sd = PSECURITY_DESCRIPTOR::default();
    // SAFETY: `path` is NUL terminated; both out pointers are valid. `owner` points into
    // `owner_sd`, which stays allocated until the LocalFree below.
    let rc = unsafe {
        GetNamedSecurityInfoW(
            PCWSTR(path.as_ptr()),
            SE_FILE_OBJECT,
            OWNER_SECURITY_INFORMATION,
            Some(&mut owner),
            None,
            None,
            None,
            &mut owner_sd,
        )
    };
    if rc != ERROR_SUCCESS {
        return Err(format!(
            "cannot read the owner of {}: error {}",
            shown.display(),
            rc.0
        ));
    }
    // SAFETY: `owner` is a valid SID inside `owner_sd` (checked: the call succeeded).
    let trusted = unsafe {
        IsWellKnownSid(owner, WinLocalSystemSid).as_bool()
            || IsWellKnownSid(owner, WinBuiltinAdministratorsSid).as_bool()
    };
    // SAFETY: `owner_sd` was allocated by GetNamedSecurityInfoW and is freed exactly once.
    let _ = unsafe { LocalFree(Some(HLOCAL(owner_sd.0))) };
    Ok(trusted)
}

/// Whether a data file (config.json, apps.json) may be trusted: owned by SYSTEM or Administrators
/// and not a link. A file created by a standard user in a folder that used to be writable for them
/// keeps its owner (who can always change its ACL again), so it must not be loaded.
pub fn file_trusted(file: &Path) -> Result<bool, String> {
    let meta = std::fs::symlink_metadata(file).map_err(|e| e.to_string())?;
    if meta.file_attributes() & REPARSE_POINT != 0 {
        return Ok(false);
    }
    owner_trusted(&wide(file), file)
}

fn apply(dir: &Path, sd: PSECURITY_DESCRIPTOR) -> Result<Outcome, String> {
    let path = wide(dir);
    let sa = SECURITY_ATTRIBUTES {
        nLength: size_of::<SECURITY_ATTRIBUTES>() as u32,
        lpSecurityDescriptor: sd.0,
        bInheritHandle: false.into(),
    };
    // SAFETY: `path` is NUL terminated; `sa` and the descriptor outlive the call.
    match unsafe { CreateDirectoryW(PCWSTR(path.as_ptr()), Some(&sa)) } {
        Ok(()) => return Ok(Outcome::Ready),
        Err(e) if e.code() == ERROR_ALREADY_EXISTS.to_hresult() => {}
        Err(e) => return Err(format!("cannot create {}: {e}", dir.display())),
    }
    // Existing: a link (it would redirect everything below) or a foreign owner is not adopted.
    match std::fs::symlink_metadata(dir) {
        Ok(m) if m.file_attributes() & REPARSE_POINT != 0 => {
            return Ok(Outcome::Untrusted("is a link (junction or symlink)".into()))
        }
        Ok(m) if !m.is_dir() => return Ok(Outcome::Untrusted("is not a folder".into())),
        Ok(_) => {}
        Err(e) => return Err(format!("cannot inspect {}: {e}", dir.display())),
    }
    if !owner_trusted(&path, dir)? {
        return Ok(Outcome::Untrusted(
            "is not owned by SYSTEM or Administrators".into(),
        ));
    }
    set_protected_dacl(&path, sd, dir)?;
    Ok(Outcome::Ready)
}

/// Replaces the DACL of `path` (NUL terminated) with the one in `sd`, protected from inheritance.
fn set_protected_dacl(path: &[u16], sd: PSECURITY_DESCRIPTOR, shown: &Path) -> Result<(), String> {
    let mut present = false.into();
    let mut defaulted = false.into();
    let mut dacl: *mut ACL = std::ptr::null_mut();
    // SAFETY: `sd` is a valid descriptor; the out pointers are valid. The DACL points into `sd`,
    // which outlives the SetNamedSecurityInfoW call below (freed by the caller afterwards).
    unsafe { GetSecurityDescriptorDacl(sd, &mut present, &mut dacl, &mut defaulted) }
        .map_err(|e| format!("dacl: {e}"))?;
    // SAFETY: `path` is NUL terminated; `dacl` is valid as above. A protected DACL replaces the
    // inherited one and propagates to the inheriting children (a child that carries explicit
    // entries or its own protected DACL is NOT changed: `lock_file` handles the data files).
    let rc = unsafe {
        SetNamedSecurityInfoW(
            PCWSTR(path.as_ptr()),
            SE_FILE_OBJECT,
            DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION,
            None,
            None,
            Some(dacl.cast_const()),
            None,
        )
    };
    if rc != ERROR_SUCCESS {
        return Err(format!(
            "cannot restrict access to {}: error {}",
            shown.display(),
            rc.0
        ));
    }
    Ok(())
}

/// Protected DACL for a single file: SYSTEM and Administrators only.
const FILE_SDDL: &str = "D:PAI(A;;FA;;;SY)(A;;FA;;;BA)";

/// Replaces the DACL of an existing data file (config.json, apps.json) with SYSTEM and
/// Administrators only. The folder's ACL does not reach a file that carries an explicit entry (for
/// example one restored from a backup with `Users:Modify`), and an administrator-owned file passes
/// the owner check.
pub fn lock_file(file: &Path) -> Result<(), String> {
    let sd = OwnedSd::from_sddl(FILE_SDDL)?;
    set_protected_dacl(&wide(file), sd.get(), file)
}
