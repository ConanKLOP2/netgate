//! Reading a pinned program: its SHA-256 (Windows CNG), with a limit on how long it may take.
//! Needs no privileges.

use crate::{resolve_exe, WfpError};
use std::collections::HashMap;
use std::fs::File;
use std::io::Read;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use windows::Win32::Security::Cryptography::{
    BCryptCreateHash, BCryptDestroyHash, BCryptFinishHash, BCryptHashData, BCRYPT_HASH_HANDLE,
    BCRYPT_SHA256_ALG_HANDLE,
};

/// Largest program that can be pinned: the service reads all of it again and again.
pub const MAX_PIN_BYTES: u64 = 512 * 1024 * 1024;

fn fail(path: &str, e: impl std::fmt::Display) -> WfpError {
    WfpError::Path(format!("{path}: {e}"))
}

/// Opens the program with the same path rules WFP rules get (no links, no network paths). The
/// default share mode lets others keep writing, renaming and deleting it: we never block updates.
fn open(path: &str) -> Result<File, WfpError> {
    let clean = resolve_exe(path)?;
    let f = File::open(&clean).map_err(|e| fail(path, e))?;
    let meta = f.metadata().map_err(|e| fail(path, e))?;
    if !meta.is_file() {
        return Err(fail(path, "not a regular file"));
    }
    if meta.len() > MAX_PIN_BYTES {
        return Err(fail(path, format!("larger than {MAX_PIN_BYTES} bytes")));
    }
    Ok(f)
}

/// SHA-256 of the program's content, as 64 lower-case hex digits.
pub fn digest(path: &str) -> Result<String, WfpError> {
    let f = open(path)?;
    // One byte past the limit tells a file that grew while it was read.
    sha256_hex(f.take(MAX_PIN_BYTES + 1), MAX_PIN_BYTES).map_err(|e| fail(path, e))
}

/// Per path, the reads that were given up and have not come back yet.
static OVERDUE: Mutex<Option<HashMap<String, usize>>> = Mutex::new(None);

fn overdue<T>(f: impl FnOnce(&mut HashMap<String, usize>) -> T) -> T {
    f(OVERDUE
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .get_or_insert_with(HashMap::new))
}

/// How one read ended up, guarded by the `OVERDUE` lock.
#[derive(Default)]
struct Flight {
    done: AtomicBool,
    given_up: AtomicBool,
}

/// [`digest`] on a thread of its own, given up after `limit`: opening or reading a file can be
/// held back for as long as someone likes (any owner of a file can take an oplock on it). While a
/// given-up read of a path has not come back no new one is started, so waiting threads do not
/// pile up. Reads that are merely running at the same time do not disturb each other.
pub fn digest_within(path: &str, limit: Duration) -> Result<String, WfpError> {
    let owned = path.to_string();
    run_within(path, limit, move || digest(&owned))
}

fn run_within(
    path: &str,
    limit: Duration,
    work: impl FnOnce() -> Result<String, WfpError> + Send + 'static,
) -> Result<String, WfpError> {
    if overdue(|o| o.contains_key(path)) {
        return Err(fail(path, "an earlier read of this file has not finished"));
    }
    let flight = Arc::new(Flight::default());
    let theirs = Arc::clone(&flight);
    let (tx, rx) = std::sync::mpsc::channel();
    let owned = path.to_string();
    std::thread::Builder::new()
        .spawn(move || {
            let result = work();
            overdue(|o| {
                theirs.done.store(true, Ordering::SeqCst);
                if theirs.given_up.load(Ordering::SeqCst) {
                    if let Some(n) = o.get_mut(&owned) {
                        *n = n.saturating_sub(1);
                        if *n == 0 {
                            o.remove(&owned);
                        }
                    }
                }
            });
            let _ = tx.send(result);
        })
        .map_err(|e| fail(path, e))?;
    match rx.recv_timeout(limit) {
        Ok(r) => r,
        Err(_) => {
            overdue(|o| {
                if !flight.done.load(Ordering::SeqCst) {
                    flight.given_up.store(true, Ordering::SeqCst);
                    *o.entry(path.to_string()).or_insert(0) += 1;
                }
            });
            Err(fail(path, format!("not read within {} s", limit.as_secs())))
        }
    }
}

struct Hash(BCRYPT_HASH_HANDLE);

impl Drop for Hash {
    fn drop(&mut self) {
        // SAFETY: the handle came from BCryptCreateHash and is destroyed exactly once.
        let _ = unsafe { BCryptDestroyHash(self.0) };
    }
}

fn sha256_hex(mut r: impl Read, limit: u64) -> Result<String, String> {
    let mut handle = BCRYPT_HASH_HANDLE::default();
    // SAFETY: the SHA-256 pseudo handle needs no provider to be opened; `handle` is a valid out
    // pointer; CNG allocates the hash object itself.
    unsafe { BCryptCreateHash(BCRYPT_SHA256_ALG_HANDLE, &mut handle, None, None, 0) }
        .ok()
        .map_err(|e| format!("BCryptCreateHash: {e}"))?;
    let hash = Hash(handle);
    let mut buf = vec![0u8; 256 * 1024];
    let mut total = 0u64;
    loop {
        let n = match r.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => n,
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e.to_string()),
        };
        total = total.saturating_add(n as u64);
        if total > limit {
            return Err(format!("larger than {limit} bytes"));
        }
        // SAFETY: `hash.0` is a live hash handle and the slice is valid for the call.
        unsafe { BCryptHashData(hash.0, &buf[..n], 0) }
            .ok()
            .map_err(|e| format!("BCryptHashData: {e}"))?;
    }
    let mut out = [0u8; 32];
    // SAFETY: `hash.0` is live; `out` has exactly the SHA-256 length.
    unsafe { BCryptFinishHash(hash.0, &mut out, 0) }
        .ok()
        .map_err(|e| format!("BCryptFinishHash: {e}"))?;
    Ok(out.iter().map(|b| format!("{b:02x}")).collect())
}

#[cfg(test)]
mod tests {
    use super::*;
    use netgate_core::PIN_LEN;

    #[test]
    fn sha256_known_vectors() {
        for (data, want) in [
            (
                Vec::new(),
                "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
            ),
            (
                b"abc".to_vec(),
                "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad",
            ),
            // Longer than the read buffer: fed to CNG in several pieces.
            (
                vec![b'a'; 1_000_000],
                "cdc76e5c9914fb9281a1c7e284d73e67f1809a48a497200e046d39ccc7112cd0",
            ),
        ] {
            assert_eq!(sha256_hex(&data[..], MAX_PIN_BYTES).unwrap(), want);
        }
        assert!(sha256_hex(&b"abcd"[..], 3).is_err());
    }

    fn temp_exe(name: &str) -> (tempfile::TempDir, String) {
        let dir = tempfile::tempdir().unwrap();
        // The temp folder may be given in 8.3 form, which rule paths refuse.
        let real = std::fs::canonicalize(dir.path()).unwrap();
        let real = real.to_string_lossy();
        let real = real.strip_prefix(r"\\?\").unwrap_or(&real);
        let path = format!(r"{real}\{name}");
        (dir, path)
    }

    #[test]
    fn a_rewrite_changes_the_digest() {
        let (_dir, path) = temp_exe("p.exe");
        std::fs::write(&path, b"abc").unwrap();
        let d1 = digest_within(&path, Duration::from_secs(30)).unwrap();
        assert_eq!(d1.len(), PIN_LEN);
        std::fs::write(&path, b"abd").unwrap();
        assert_ne!(digest(&path).unwrap(), d1);
    }

    #[test]
    fn a_read_that_does_not_come_back_is_given_up_and_not_started_twice() {
        let path = r"C:\held\back.exe";
        let (release, held) = std::sync::mpsc::channel::<()>();
        let first = run_within(path, Duration::from_millis(50), move || {
            let _ = held.recv();
            Ok("late".into())
        });
        assert!(first.unwrap_err().to_string().contains("not read within"));
        let second = run_within(path, Duration::from_secs(5), || Ok("x".into()));
        assert!(second.unwrap_err().to_string().contains("has not finished"));
        release.send(()).unwrap();
        // Once it came back the path can be read again.
        let mut again = Err(fail(path, "never ran"));
        for _ in 0..200 {
            again = run_within(path, Duration::from_secs(5), || Ok("x".into()));
            if again.is_ok() {
                break;
            }
            std::thread::sleep(Duration::from_millis(10));
        }
        assert_eq!(again.unwrap(), "x");
    }

    #[test]
    fn reads_running_at_the_same_time_do_not_disturb_each_other() {
        let path = r"C:\twice\at-once.exe";
        let (release, held) = std::sync::mpsc::channel::<()>();
        let (started, running) = std::sync::mpsc::channel::<()>();
        let first = std::thread::spawn(move || {
            run_within(path, Duration::from_secs(30), move || {
                let _ = started.send(());
                let _ = held.recv();
                Ok("first".into())
            })
        });
        running.recv().unwrap();
        let second = run_within(path, Duration::from_secs(5), || Ok("second".into()));
        assert_eq!(second.unwrap(), "second");
        release.send(()).unwrap();
        assert_eq!(first.join().unwrap().unwrap(), "first");
    }

    #[test]
    fn a_missing_file_a_folder_and_a_bad_path_are_errors() {
        let (_dir, path) = temp_exe("none.exe");
        assert!(digest(&path).is_err());
        std::fs::create_dir(&path).unwrap();
        assert!(digest(&path).is_err());
        assert!(digest(r"\\server\share\a.exe").is_err());
        assert!(digest(r"C:\Windows\win.ini").is_err());
    }

    #[test]
    fn reading_does_not_block_a_replacement() {
        let (_dir, path) = temp_exe("u.exe");
        std::fs::write(&path, b"old").unwrap();
        let held = open(&path).unwrap();
        std::fs::remove_file(&path).unwrap();
        drop(held);
    }
}
