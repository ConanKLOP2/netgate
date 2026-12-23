//! Network event subscription (`FwpmNetEventSubscribe1`): drops, and allows when the system
//! audits them. The callback runs on a WFP thread and only converts the event and hands it to
//! the sink; it never blocks.

use crate::{check, Engine, WfpError};
use netgate_core::{EventKind, NetEvent};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::panic::{catch_unwind, AssertUnwindSafe};
use windows::Win32::Foundation::HANDLE;
use windows::Win32::NetworkManagement::WindowsFilteringPlatform::*;
use windows::Win32::Storage::FileSystem::{GetLogicalDrives, QueryDosDeviceW};

type Sink = Box<dyn Fn(NetEvent) + Send + Sync>;

/// Keeps the subscription alive. Drop it BEFORE the [`Engine`] it came from.
pub struct Subscription {
    engine: HANDLE,
    events: HANDLE,
    sink: *mut Sink,
}

// SAFETY: the handles are plain RPC handles usable from any thread; `sink` is only read by the
// callback (`Send + Sync` closure) and freed in `drop` after unsubscribing.
unsafe impl Send for Subscription {}

impl Drop for Subscription {
    fn drop(&mut self) {
        // SAFETY: unsubscribing first guarantees the callback no longer runs, then the sink,
        // allocated by `subscribe_events` with Box::into_raw, is freed exactly once.
        unsafe {
            FwpmNetEventUnsubscribe0(self.engine, self.events);
            drop(Box::from_raw(self.sink));
        }
    }
}

/// The app path of an event comes from the process that made the connection (any local user can
/// run a program from a very long path): keep the log and the `events` replies small.
fn cap_path(mut s: String) -> String {
    const MAX_CHARS: usize = 520;
    if let Some((i, _)) = s.char_indices().nth(MAX_CHARS) {
        s.truncate(i);
        s.push('…');
    }
    s
}

fn filetime_to_unix(ft: windows::Win32::Foundation::FILETIME) -> u64 {
    let ticks = (u64::from(ft.dwHighDateTime) << 32) | u64::from(ft.dwLowDateTime);
    (ticks / 10_000_000).saturating_sub(11_644_473_600)
}

/// `\Device\HarddiskVolume3\dir\a.exe` -> `C:\dir\a.exe` (None when no drive matches).
fn nt_to_drive_path(nt: &str) -> Option<String> {
    // Every device target starts with a backslash: `System` and the like need no lookup.
    if !nt.starts_with('\\') {
        return None;
    }
    // Only the letters that exist are asked about. Nothing is cached between events: a letter
    // can be mapped elsewhere at any time.
    // SAFETY: plain call without arguments.
    let drives = match unsafe { GetLogicalDrives() } {
        // The call failed: ask about every letter.
        0 => u32::MAX,
        mask => mask,
    };
    for (bit, letter) in (b'A'..=b'Z').enumerate() {
        if drives & (1 << bit) == 0 {
            continue;
        }
        let drive = [u16::from(letter), u16::from(b':'), 0];
        let mut buf = [0u16; 512];
        // SAFETY: `drive` is NUL terminated and `buf` is a valid writable slice.
        let n = unsafe { QueryDosDeviceW(windows::core::PCWSTR(drive.as_ptr()), Some(&mut buf)) };
        if n == 0 {
            continue;
        }
        let end = buf.iter().position(|&c| c == 0).unwrap_or(0);
        let target = String::from_utf16_lossy(&buf[..end]);
        if nt.len() > target.len()
            && nt.is_char_boundary(target.len())
            && nt[..target.len()].eq_ignore_ascii_case(&target)
            && nt.as_bytes()[target.len()] == b'\\'
        {
            return Some(format!("{}:{}", char::from(letter), &nt[target.len()..]));
        }
    }
    None
}

/// # Safety
/// `ev` must point to a valid FWPM_NET_EVENT2 for the duration of the call.
unsafe fn convert(ev: &FWPM_NET_EVENT2) -> Option<NetEvent> {
    let kind = if ev.r#type == FWPM_NET_EVENT_TYPE_CLASSIFY_DROP {
        EventKind::Drop
    } else if ev.r#type == FWPM_NET_EVENT_TYPE_CLASSIFY_ALLOW {
        EventKind::Allow
    } else {
        return None;
    };
    let h = &ev.header;
    let app = if h.flags & FWPM_NET_EVENT_FLAG_APP_ID_SET != 0
        && !h.appId.data.is_null()
        && h.appId.size >= 2
        && h.appId.size.is_multiple_of(2)
    {
        // SAFETY: WFP gives `size` bytes at `data`; UTF-16 is 2-byte aligned for blob data.
        let units = unsafe {
            std::slice::from_raw_parts(h.appId.data.cast::<u16>(), (h.appId.size / 2) as usize)
        };
        let end = units.iter().position(|&c| c == 0).unwrap_or(units.len());
        let nt = String::from_utf16_lossy(&units[..end]);
        Some(cap_path(nt_to_drive_path(&nt).unwrap_or(nt)))
    } else {
        None
    };
    let remote = if h.flags & FWPM_NET_EVENT_FLAG_REMOTE_ADDR_SET != 0 {
        if h.ipVersion == FWP_IP_VERSION_V4 {
            // SAFETY: the flag and ipVersion say the V4 member is the one set.
            Some(IpAddr::V4(Ipv4Addr::from(unsafe {
                h.Anonymous2.remoteAddrV4
            })))
        } else {
            // SAFETY: otherwise the V6 member is set.
            Some(IpAddr::V6(Ipv6Addr::from(unsafe {
                h.Anonymous2.remoteAddrV6.byteArray16
            })))
        }
    } else {
        None
    };
    let filter_id = if kind == EventKind::Drop {
        // SAFETY: for a CLASSIFY_DROP event the classifyDrop member is the valid one.
        let p = unsafe { ev.Anonymous.classifyDrop };
        // SAFETY: checked non-null; valid for the callback.
        (!p.is_null()).then(|| unsafe { (*p).filterId })
    } else {
        None
    };
    Some(NetEvent {
        time: filetime_to_unix(h.timeStamp),
        kind,
        app,
        // The fields are meaningful only when WFP says they were set; 0 otherwise.
        protocol: if h.flags & FWPM_NET_EVENT_FLAG_IP_PROTOCOL_SET != 0 {
            h.ipProtocol
        } else {
            0
        },
        remote,
        remote_port: if h.flags & FWPM_NET_EVENT_FLAG_REMOTE_PORT_SET != 0 {
            h.remotePort
        } else {
            0
        },
        local_port: if h.flags & FWPM_NET_EVENT_FLAG_LOCAL_PORT_SET != 0 {
            h.localPort
        } else {
            0
        },
        filter_id,
    })
}

unsafe extern "system" fn callback(context: *mut core::ffi::c_void, event: *const FWPM_NET_EVENT2) {
    if context.is_null() || event.is_null() {
        return;
    }
    // Never unwind across the FFI boundary.
    let _ = catch_unwind(AssertUnwindSafe(|| {
        // SAFETY: `event` is valid for this call (checked non-null); `context` is the boxed
        // sink we registered, alive until Subscription::drop.
        if let Some(e) = unsafe { convert(&*event) } {
            // SAFETY: `context` is the Box<Sink> pointer registered in subscribe_events.
            let sink = unsafe { &*context.cast::<Sink>() };
            sink(e);
        }
    }));
}

impl Engine {
    /// Start delivering drop (and audited allow) events to `sink`.
    pub fn subscribe_events(
        &self,
        sink: impl Fn(NetEvent) + Send + Sync + 'static,
    ) -> Result<Subscription, WfpError> {
        let boxed: *mut Sink = Box::into_raw(Box::new(Box::new(sink) as Sink));
        let sub = FWPM_NET_EVENT_SUBSCRIPTION0::default();
        let mut events = HANDLE::default();
        // SAFETY: `sub` outlives the call; `boxed` stays valid until Subscription::drop.
        let rc = unsafe {
            FwpmNetEventSubscribe1(
                self.handle,
                &sub,
                Some(callback),
                Some(boxed.cast_const().cast()),
                &mut events,
            )
        };
        if let Err(e) = check("FwpmNetEventSubscribe1", rc) {
            // SAFETY: subscribing failed, so nothing else holds `boxed`.
            drop(unsafe { Box::from_raw(boxed) });
            return Err(e);
        }
        Ok(Subscription {
            engine: self.handle,
            events,
            sink: boxed,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use windows::Win32::Foundation::FILETIME;

    #[test]
    fn filetime_epoch() {
        // 1970-01-01 in FILETIME ticks.
        let t = 116_444_736_000_000_000u64;
        let ft = FILETIME {
            dwLowDateTime: t as u32,
            dwHighDateTime: (t >> 32) as u32,
        };
        assert_eq!(filetime_to_unix(ft), 0);
        assert_eq!(filetime_to_unix(FILETIME::default()), 0);
    }

    #[test]
    fn unknown_nt_path_is_none() {
        assert_eq!(nt_to_drive_path("\\Device\\NoSuchVolume99\\a.exe"), None);
    }

    #[test]
    fn a_name_without_a_leading_backslash_is_none() {
        assert_eq!(nt_to_drive_path("System"), None);
        assert_eq!(nt_to_drive_path(""), None);
    }

    #[test]
    fn the_nt_path_of_the_system_drive_becomes_its_letter_again() {
        let drive = std::env::var("SystemDrive").unwrap();
        let name: Vec<u16> = drive.encode_utf16().chain(std::iter::once(0)).collect();
        let mut buf = [0u16; 512];
        // SAFETY: `name` is NUL terminated and `buf` is a valid writable slice.
        let n = unsafe { QueryDosDeviceW(windows::core::PCWSTR(name.as_ptr()), Some(&mut buf)) };
        assert_ne!(n, 0);
        let end = buf.iter().position(|&c| c == 0).unwrap();
        let target = String::from_utf16(&buf[..end]).unwrap();
        let want = format!(r"{drive}\Windows\notepad.exe");
        for device in [target.clone(), target.to_ascii_uppercase()] {
            let got = nt_to_drive_path(&format!(r"{device}\Windows\notepad.exe"));
            assert!(
                got.as_deref()
                    .is_some_and(|g| g.eq_ignore_ascii_case(&want)),
                "{device}: {got:?}"
            );
        }
        // The device alone, or a longer device name, is not a file on that drive.
        assert_eq!(nt_to_drive_path(&target), None);
        assert_eq!(nt_to_drive_path(&format!(r"{target}0000\a.exe")), None);
    }
}
