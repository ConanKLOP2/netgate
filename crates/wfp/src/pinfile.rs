//! Reading a pinned program: its SHA-256 (Windows CNG) and a cheap fingerprint that tells the
//! periodic check whether the content has to be read again. Needs no privileges.

use crate::{resolve_exe, WfpError};
use std::fs::File;
use std::io::Read;
use std::os::windows::io::AsRawHandle;
use windows::Win32::Foundation::HANDLE;
use windows::Win32::Security::Cryptography::{
    BCryptCreateHash, BCryptDestroyHash, BCryptFinishHash, BCryptHashData, BCRYPT_HASH_HANDLE,
    BCRYPT_SHA256_ALG_HANDLE,
};
use windows::Win32::Storage::FileSystem::{
    FileBasicInfo, GetFileInformationByHandle, GetFileInformationByHandleEx,
    BY_HANDLE_FILE_INFORMATION, FILE_BASIC_INFO,
};

/// Largest program that can be pinned: the service reads all of it, sometimes while other
/// requests wait.
pub const MAX_PIN_BYTES: u64 = 512 * 1024 * 1024;

/// What changes when a file is written, replaced or has its times set back.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Fingerprint {
    volume: u32,
    index: u64,
    size: u64,
    created: u64,
    written: u64,
    /// NTFS change time: moves on every write and metadata change, also when the write time was
    /// restored afterwards. (A determined administrator can set it too; one needs no pin bypass.)
    changed: i64,
}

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

pub fn fingerprint(path: &str) -> Result<Fingerprint, WfpError> {
    let f = open(path)?;
    let handle = HANDLE(f.as_raw_handle());
    let mut info = BY_HANDLE_FILE_INFORMATION::default();
    // SAFETY: `handle` is the open file `f`; `info` is a writable struct of the expected type.
    unsafe { GetFileInformationByHandle(handle, &mut info) }.map_err(|e| fail(path, e))?;
    let mut basic = FILE_BASIC_INFO::default();
    // SAFETY: `handle` is valid; the buffer is a FILE_BASIC_INFO and its exact size is passed.
    unsafe {
        GetFileInformationByHandleEx(
            handle,
            FileBasicInfo,
            std::ptr::from_mut(&mut basic).cast(),
            size_of::<FILE_BASIC_INFO>() as u32,
        )
    }
    .map_err(|e| fail(path, e))?;
    let join = |hi: u32, lo: u32| (u64::from(hi) << 32) | u64::from(lo);
    Ok(Fingerprint {
        volume: info.dwVolumeSerialNumber,
        index: join(info.nFileIndexHigh, info.nFileIndexLow),
        size: join(info.nFileSizeHigh, info.nFileSizeLow),
        created: join(
            info.ftCreationTime.dwHighDateTime,
            info.ftCreationTime.dwLowDateTime,
        ),
        written: join(
            info.ftLastWriteTime.dwHighDateTime,
            info.ftLastWriteTime.dwLowDateTime,
        ),
        changed: basic.ChangeTime,
    })
}

/// SHA-256 of the program's content, as 64 lower-case hex digits.
pub fn digest(path: &str) -> Result<String, WfpError> {
    let f = open(path)?;
    // One byte past the limit tells a file that grew while it was read.
    sha256_hex(f.take(MAX_PIN_BYTES + 1), MAX_PIN_BYTES).map_err(|e| fail(path, e))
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
    fn a_rewrite_changes_digest_and_fingerprint() {
        let (_dir, path) = temp_exe("p.exe");
        std::fs::write(&path, b"abc").unwrap();
        let (d1, f1) = (digest(&path).unwrap(), fingerprint(&path).unwrap());
        assert_eq!(d1.len(), PIN_LEN);
        assert_eq!(fingerprint(&path).unwrap(), f1);
        // Same size, write time put back: the change time still tells.
        let written = std::fs::metadata(&path).unwrap().modified().unwrap();
        std::thread::sleep(std::time::Duration::from_millis(50));
        std::fs::write(&path, b"abd").unwrap();
        let f = File::options().write(true).open(&path).unwrap();
        f.set_modified(written).unwrap();
        drop(f);
        assert_ne!(digest(&path).unwrap(), d1);
        assert_ne!(fingerprint(&path).unwrap(), f1);
    }

    #[test]
    fn a_missing_file_a_folder_and_a_bad_path_are_errors() {
        let (_dir, path) = temp_exe("none.exe");
        assert!(digest(&path).is_err());
        std::fs::create_dir(&path).unwrap();
        assert!(digest(&path).is_err() && fingerprint(&path).is_err());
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
