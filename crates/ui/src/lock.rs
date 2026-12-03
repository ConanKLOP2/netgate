//! Optional password lock of the window. A deterrent against someone using an open window, not a
//! security boundary: any administrator can use `netgate.exe` or delete the record file.
//!
//! The record lives in `<ProgramData>\netgate\ui-lock.json`, in the folder the service keeps
//! writable for administrators only. This module never creates that folder. No egui types besides
//! the classification of input events.

use eframe::egui;
use serde::{Deserialize, Serialize};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

/// File name of the password record inside the service's data folder.
const FILE_NAME: &str = "ui-lock.json";
/// A record is far smaller; anything longer is not one of ours.
const MAX_FILE_BYTES: u64 = 4096;
const VERSION: u32 = 1;
/// PBKDF2 iterations of a new record.
pub const ITERATIONS: u32 = 600_000;
/// Iterations accepted from a record: fewer would be no protection, more would freeze the window.
const MIN_ITERATIONS: u32 = 10_000;
const MAX_ITERATIONS: u32 = 5_000_000;
const SALT_BYTES: usize = 16;
const HASH_BYTES: usize = 32;
/// Password length in characters.
pub const MIN_CHARS: usize = 4;
pub const MAX_CHARS: usize = 128;
/// How old the knowledge of the record may get: another window (or an administrator) can change it.
pub const REFRESH_EVERY: Duration = Duration::from_secs(3);
/// The window locks after this long without an input event.
pub const IDLE_AFTER: Duration = Duration::from_secs(5 * 60);
/// Longest wait between two tries.
const MAX_DELAY_SECS: u64 = 30;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct Record {
    version: u32,
    iterations: u32,
    salt: String,
    hash: String,
}

impl Record {
    fn create(password: &str, iterations: u32) -> Result<Self, String> {
        let mut salt = [0u8; SALT_BYTES];
        sys::random(&mut salt)?;
        let hash = sys::pbkdf2(password.as_bytes(), &salt, iterations)?;
        Ok(Self {
            version: VERSION,
            iterations,
            salt: to_hex(&salt),
            hash: to_hex(&hash),
        })
    }

    /// The decoded salt and hash, if every field is one this version accepts.
    fn parts(&self) -> Result<([u8; SALT_BYTES], [u8; HASH_BYTES]), &'static str> {
        if self.version != VERSION {
            return Err("unknown version");
        }
        if !(MIN_ITERATIONS..=MAX_ITERATIONS).contains(&self.iterations) {
            return Err("iteration count out of range");
        }
        let salt = from_hex(&self.salt).ok_or("bad salt")?;
        let hash = from_hex(&self.hash).ok_or("bad hash")?;
        Ok((salt, hash))
    }

    fn verify(&self, password: &str) -> bool {
        let Ok((salt, hash)) = self.parts() else {
            return false;
        };
        sys::pbkdf2(password.as_bytes(), &salt, self.iterations).is_ok_and(|got| same(&got, &hash))
    }
}

/// Compares without stopping at the first difference.
fn same(a: &[u8; HASH_BYTES], b: &[u8; HASH_BYTES]) -> bool {
    let diff = a.iter().zip(b).fold(0u8, |d, (x, y)| d | (x ^ y));
    std::hint::black_box(diff) == 0
}

fn to_hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn from_hex<const N: usize>(text: &str) -> Option<[u8; N]> {
    let t = text.as_bytes();
    if t.len() != N * 2 || !t.iter().all(u8::is_ascii_hexdigit) {
        return None;
    }
    let mut out = [0u8; N];
    for (i, o) in out.iter_mut().enumerate() {
        *o = u8::from_str_radix(text.get(i * 2..i * 2 + 2)?, 16).ok()?;
    }
    Some(out)
}

/// What the record file says.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Stored {
    /// No password: no file, or one this process may not read.
    Off,
    Set(Record),
    /// There is a file but it cannot be used (why): locked, and no password opens it.
    Broken(String),
}

/// What one read of the record file gave.
enum Found {
    Missing,
    /// This process may not read it.
    Denied,
    Record(Record),
    /// Unreadable for another reason, too big or not a record (why).
    Unusable(String),
}

fn load(path: &Path) -> Found {
    use std::io::ErrorKind::{NotFound, PermissionDenied};
    let mut bytes = Vec::new();
    let read =
        std::fs::File::open(path).and_then(|f| f.take(MAX_FILE_BYTES + 1).read_to_end(&mut bytes));
    match read {
        Err(e) if e.kind() == NotFound => return Found::Missing,
        Err(e) if e.kind() == PermissionDenied => return Found::Denied,
        Err(e) => return Found::Unusable(e.to_string()),
        Ok(_) => {}
    }
    if u64::try_from(bytes.len()).map_or(true, |n| n > MAX_FILE_BYTES) {
        return Found::Unusable("file too large".into());
    }
    let record: Record = match serde_json::from_slice(&bytes) {
        Ok(r) => r,
        Err(e) => return Found::Unusable(e.to_string()),
    };
    match record.parts() {
        Ok(_) => Found::Record(record),
        Err(why) => Found::Unusable(why.into()),
    }
}

/// Writes to a temp file next to the target, flushes, then renames over it. The folder must exist.
fn store(path: &Path, record: &Record) -> std::io::Result<()> {
    let json = serde_json::to_string_pretty(record).map_err(std::io::Error::other)?;
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.subsec_nanos());
    let tmp = path.with_extension(format!("json.{}.{nanos}.tmp", std::process::id()));
    let mut f = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&tmp)?;
    let written = f.write_all(json.as_bytes()).and_then(|()| f.sync_all());
    drop(f);
    written
        .and_then(|()| std::fs::rename(&tmp, path))
        .inspect_err(|_| {
            let _ = std::fs::remove_file(&tmp);
        })
}

/// Why a password action was refused.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LockError {
    /// The new password is shorter than [`MIN_CHARS`] or longer than [`MAX_CHARS`].
    Length,
    /// The two entries of the new password differ.
    Mismatch,
    Wrong,
    /// Too soon after a wrong password; seconds left.
    Wait(u64),
    /// The window is locked (or the record cannot be used).
    Locked,
    /// The location of the record is not known.
    Unavailable,
    /// A first password needs the service: it makes the folder and protects it.
    NoService,
    /// The service's data folder does not exist.
    NoFolder(String),
    /// Windows or the file system refused (raw reason).
    Failed(String),
}

/// The password record and whether the window is locked right now.
pub struct Lock {
    /// `None`: no place for a record, the lock stays off.
    path: Option<PathBuf>,
    stored: Stored,
    locked: bool,
    /// Wrong passwords in a row.
    failures: u32,
    retry_at: Option<Instant>,
    last_input: Instant,
    pub idle_after: Duration,
    /// When the record file was last read.
    read_at: Instant,
    /// Iterations of records made from now on.
    iterations: u32,
}

impl Lock {
    /// No lock and no way to set one.
    pub fn disabled() -> Self {
        Self::with(None, ITERATIONS)
    }

    /// Reads the record at `path`; the window starts locked when there is one.
    pub fn open(path: Option<PathBuf>) -> Self {
        Self::with(path, ITERATIONS)
    }

    /// [`Lock::open`] with a cheaper hash, for tests.
    #[cfg(test)]
    pub fn open_for_test(path: PathBuf) -> Self {
        Self::with(Some(path), MIN_ITERATIONS)
    }

    fn with(path: Option<PathBuf>, iterations: u32) -> Self {
        let stored = match path.as_deref().map(load) {
            None | Some(Found::Missing | Found::Denied) => Stored::Off,
            Some(Found::Record(r)) => Stored::Set(r),
            Some(Found::Unusable(why)) => Stored::Broken(why),
        };
        Self {
            path,
            locked: stored != Stored::Off,
            stored,
            failures: 0,
            retry_at: None,
            last_input: Instant::now(),
            idle_after: IDLE_AFTER,
            read_at: Instant::now(),
            iterations,
        }
    }

    pub fn path(&self) -> Option<&Path> {
        self.path.as_deref()
    }

    pub fn is_locked(&self) -> bool {
        self.locked
    }

    pub fn has_password(&self) -> bool {
        self.stored != Stored::Off
    }

    /// Why the record cannot be used, if it cannot.
    pub fn broken(&self) -> Option<&str> {
        match &self.stored {
            Stored::Broken(why) => Some(why),
            _ => None,
        }
    }

    /// Locks, if there is a password (as the file says now).
    pub fn lock_now(&mut self) {
        self.refresh();
        self.locked |= self.has_password();
    }

    pub fn note_input(&mut self, now: Instant) {
        self.last_input = now;
    }

    /// There is a password and no input has been seen for too long.
    pub fn idle_expired(&self, now: Instant) -> bool {
        self.has_password() && now.saturating_duration_since(self.last_input) >= self.idle_after
    }

    /// Time left before another password may be tried.
    pub fn wait_left(&self, now: Instant) -> Option<Duration> {
        self.retry_at
            .map(|at| at.saturating_duration_since(now))
            .filter(|d| !d.is_zero())
    }

    /// Reads the record again: another window may have changed it, or an administrator deleted
    /// it. A new or changed password locks, a deleted file unlocks. A record already held is kept
    /// when the file merely cannot be read or understood right now.
    pub fn refresh(&mut self) {
        let Some(path) = &self.path else {
            return;
        };
        let found = load(path);
        self.read_at = Instant::now();
        let held = matches!(self.stored, Stored::Set(_));
        match found {
            Found::Record(new) => {
                if !matches!(&self.stored, Stored::Set(old) if *old == new) {
                    self.stored = Stored::Set(new);
                    self.locked = true;
                }
            }
            Found::Denied | Found::Unusable(_) if held => {}
            Found::Missing | Found::Denied => {
                self.stored = Stored::Off;
                self.locked = false;
            }
            Found::Unusable(why) => {
                self.stored = Stored::Broken(why);
                self.locked = true;
            }
        }
    }

    /// [`Lock::refresh`], unless the file was read a moment ago.
    pub fn refresh_if_due(&mut self, now: Instant) {
        if now.saturating_duration_since(self.read_at) >= REFRESH_EVERY {
            self.refresh();
        }
    }

    /// Looks at a record that could not be used once more. No password is tried: a deleted file
    /// unlocks, a repaired one stays locked until its password is entered.
    pub fn recheck(&mut self) {
        self.refresh();
    }

    fn check(&mut self, password: &str, now: Instant) -> Result<(), LockError> {
        let Stored::Set(record) = &self.stored else {
            return Err(LockError::Locked);
        };
        if let Some(left) = self.wait_left(now) {
            return Err(LockError::Wait(whole_secs(left)));
        }
        if record.verify(password) {
            self.failures = 0;
            self.retry_at = None;
            Ok(())
        } else {
            self.failures = self.failures.saturating_add(1);
            self.retry_at = now.checked_add(delay(self.failures));
            Err(LockError::Wrong)
        }
    }

    /// Opens the window with the password. A record that was deleted meanwhile opens it too.
    pub fn unlock(&mut self, password: &str, now: Instant) -> Result<(), LockError> {
        self.refresh();
        if self.has_password() {
            self.check(password, now)?;
            self.locked = false;
        }
        self.note_input(now);
        Ok(())
    }

    /// Sets the password, or changes it when there is one (`current` must then be right). A first
    /// password needs `service_up`: until the service has run, the folder may be anyone's.
    pub fn set(
        &mut self,
        current: &str,
        new: &str,
        repeat: &str,
        service_up: bool,
        now: Instant,
    ) -> Result<(), LockError> {
        if self.locked {
            return Err(LockError::Locked);
        }
        let path = self.path.clone().ok_or(LockError::Unavailable)?;
        if !(MIN_CHARS..=MAX_CHARS).contains(&new.chars().count()) {
            return Err(LockError::Length);
        }
        if new != repeat {
            return Err(LockError::Mismatch);
        }
        self.refresh();
        // Another window set or changed the password meanwhile.
        if self.locked {
            return Err(LockError::Locked);
        }
        if self.has_password() {
            self.check(current, now)?;
        } else if !service_up {
            return Err(LockError::NoService);
        }
        // The service makes this folder with its access rules; one made here would not have them.
        let folder = path.parent().ok_or(LockError::Unavailable)?;
        if !std::fs::symlink_metadata(folder).is_ok_and(|m| m.is_dir()) {
            return Err(LockError::NoFolder(folder.display().to_string()));
        }
        let record = Record::create(new, self.iterations).map_err(LockError::Failed)?;
        store(&path, &record).map_err(|e| LockError::Failed(e.to_string()))?;
        self.stored = Stored::Set(record);
        self.note_input(now);
        Ok(())
    }

    /// Removes the password; `current` must be right.
    pub fn remove(&mut self, current: &str, now: Instant) -> Result<(), LockError> {
        if self.locked {
            return Err(LockError::Locked);
        }
        let path = self.path.clone().ok_or(LockError::Unavailable)?;
        self.refresh();
        if self.locked {
            return Err(LockError::Locked);
        }
        if !self.has_password() {
            return Ok(());
        }
        self.check(current, now)?;
        match std::fs::remove_file(&path) {
            Err(e) if e.kind() != std::io::ErrorKind::NotFound => {
                Err(LockError::Failed(e.to_string()))
            }
            _ => {
                self.stored = Stored::Off;
                Ok(())
            }
        }
    }
}

/// The wait after `failures` wrong passwords in a row: 1, 2, 4, 8, 16, then 30 seconds.
fn delay(failures: u32) -> Duration {
    let doublings = failures.saturating_sub(1).min(5);
    Duration::from_secs((1u64 << doublings).min(MAX_DELAY_SECS))
}

/// Seconds, rounded up (a wait that is shown is never "0").
pub fn whole_secs(d: Duration) -> u64 {
    d.as_secs() + u64::from(d.subsec_nanos() > 0)
}

/// Something the user did in the window (focus changes and raw device motion are not).
pub fn is_user_input(event: &egui::Event) -> bool {
    !matches!(
        event,
        egui::Event::WindowFocused(_)
            | egui::Event::PointerGone
            | egui::Event::MouseMoved(_)
            | egui::Event::ModifiersChanged(_)
    )
}

/// Overwrites a typed password and leaves the string empty. Best effort: copies made while it was
/// typed (reallocations, input events) are out of reach.
pub fn wipe(secret: &mut String) {
    let mut bytes = std::mem::take(secret).into_bytes();
    bytes.fill(0);
    std::hint::black_box(&bytes);
}

/// The fields of the password dialog.
#[derive(Default)]
pub struct Form {
    pub current: String,
    pub new: String,
    pub repeat: String,
    /// Why the last action failed.
    pub error: Option<LockError>,
}

impl Form {
    pub fn wipe(&mut self) {
        wipe(&mut self.current);
        wipe(&mut self.new);
        wipe(&mut self.repeat);
    }
}

impl Drop for Form {
    fn drop(&mut self) {
        self.wipe();
    }
}

/// `<ProgramData>\netgate\ui-lock.json`. Asked from the system: a user can override the
/// environment variable.
pub fn default_path() -> Option<PathBuf> {
    Some(sys::program_data()?.join("netgate").join(FILE_NAME))
}

#[cfg(windows)]
mod sys {
    use super::HASH_BYTES;
    use std::os::windows::ffi::OsStringExt;
    use std::path::PathBuf;
    use windows::Win32::Security::Cryptography::{
        BCryptDeriveKeyPBKDF2, BCryptGenRandom, BCRYPT_HMAC_SHA256_ALG_HANDLE,
        BCRYPT_USE_SYSTEM_PREFERRED_RNG,
    };
    use windows::Win32::System::Com::CoTaskMemFree;
    use windows::Win32::UI::Shell::{FOLDERID_ProgramData, SHGetKnownFolderPath, KF_FLAG_DEFAULT};

    pub fn random(out: &mut [u8]) -> Result<(), String> {
        // SAFETY: no algorithm handle with this flag; the buffer and its length come from the slice.
        unsafe { BCryptGenRandom(None, out, BCRYPT_USE_SYSTEM_PREFERRED_RNG) }
            .ok()
            .map_err(|e| format!("random numbers: {e}"))
    }

    pub fn pbkdf2(password: &[u8], salt: &[u8], iterations: u32) -> Result<[u8; 32], String> {
        let mut out = [0u8; HASH_BYTES];
        // SAFETY: the algorithm is a constant pseudo handle; every buffer is passed as a slice that
        // outlives the call, and the key is written only into `out`.
        unsafe {
            BCryptDeriveKeyPBKDF2(
                BCRYPT_HMAC_SHA256_ALG_HANDLE,
                Some(password),
                Some(salt),
                u64::from(iterations),
                &mut out,
                0,
            )
        }
        .ok()
        .map_err(|e| format!("password hash: {e}"))?;
        Ok(out)
    }

    pub fn program_data() -> Option<PathBuf> {
        // SAFETY: the folder id is a valid constant; no token means the current user.
        let raw =
            unsafe { SHGetKnownFolderPath(&FOLDERID_ProgramData, KF_FLAG_DEFAULT, None) }.ok()?;
        // SAFETY: on success `raw` is a NUL terminated string, valid until freed below.
        let path = PathBuf::from(std::ffi::OsString::from_wide(unsafe { raw.as_wide() }));
        // SAFETY: allocated by the call above, freed exactly once, and not used afterwards.
        unsafe { CoTaskMemFree(Some(raw.0.cast_const().cast())) };
        Some(path).filter(|p| p.is_absolute())
    }
}

#[cfg(not(windows))]
mod sys {
    use std::path::PathBuf;

    pub fn random(_: &mut [u8]) -> Result<(), String> {
        Err("not supported on this system".into())
    }

    pub fn pbkdf2(_: &[u8], _: &[u8], _: u32) -> Result<[u8; 32], String> {
        Err("not supported on this system".into())
    }

    pub fn program_data() -> Option<PathBuf> {
        None
    }
}

/// A private folder for one test, removed when dropped.
#[cfg(test)]
pub struct TestDir(pub PathBuf);

#[cfg(test)]
impl TestDir {
    pub fn new(name: &str) -> Self {
        // Numbered, so that two tests never share a folder whatever they call it.
        static NEXT: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(0);
        let n = NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let d =
            std::env::temp_dir().join(format!("netgate-ui-lock-{}-{n}-{name}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).expect("temp dir");
        Self(d)
    }

    pub fn file(&self) -> PathBuf {
        self.0.join(FILE_NAME)
    }
}

#[cfg(test)]
impl Drop for TestDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

#[cfg(all(test, windows))]
mod tests {
    use super::*;

    fn secs(n: u64) -> Duration {
        Duration::from_secs(n)
    }

    #[test]
    fn the_hash_is_pbkdf2_hmac_sha256() {
        let got = sys::pbkdf2(b"password", b"salt", 1).unwrap();
        assert_eq!(
            to_hex(&got),
            "120fb6cffcf8b32c43e7225256c4f837a86548c92ccc35480805987cb70be17b"
        );
    }

    #[test]
    fn a_new_record_uses_the_full_iteration_count_and_a_fresh_salt() {
        assert_eq!(Lock::open(None).iterations, 600_000);
        let a = Record::create("secret", MIN_ITERATIONS).unwrap();
        let b = Record::create("secret", MIN_ITERATIONS).unwrap();
        assert_ne!(a.salt, b.salt);
        assert_ne!(a.hash, b.hash);
        assert!(a.verify("secret") && !a.verify("Secret") && !a.verify(""));
    }

    #[test]
    fn set_unlock_change_and_remove() {
        let dir = TestDir::new("cycle");
        let now = Instant::now();
        let mut l = Lock::open_for_test(dir.file());
        assert!(!l.is_locked() && !l.has_password());
        l.lock_now();
        assert!(!l.is_locked(), "nothing to lock with");
        l.set("", "first", "first", true, now).unwrap();
        assert!(l.has_password() && !l.is_locked());
        let text = std::fs::read_to_string(dir.file()).unwrap();
        assert!(!text.contains("first"));
        assert_eq!(
            std::fs::read_dir(&dir.0).unwrap().count(),
            1,
            "no temp file"
        );

        // The next start is locked.
        let mut l = Lock::open_for_test(dir.file());
        assert!(l.is_locked());
        assert_eq!(
            l.set("first", "other", "other", true, now),
            Err(LockError::Locked)
        );
        assert_eq!(l.remove("first", now), Err(LockError::Locked));
        assert_eq!(l.unlock("nope", now), Err(LockError::Wrong));
        let later = now + secs(2);
        l.unlock("first", later).unwrap();
        assert!(!l.is_locked());

        assert_eq!(
            l.set("bad", "second", "second", true, later),
            Err(LockError::Wrong)
        );
        let later = later + secs(2);
        l.set("first", "second", "second", true, later).unwrap();
        l.lock_now();
        assert_eq!(l.unlock("first", later), Err(LockError::Wrong));
        let later = later + secs(2);
        l.unlock("second", later).unwrap();

        assert_eq!(l.remove("first", later), Err(LockError::Wrong));
        assert!(dir.file().exists());
        l.remove("second", later + secs(2)).unwrap();
        assert!(!dir.file().exists() && !l.has_password());
        assert!(!Lock::open_for_test(dir.file()).is_locked());
    }

    #[test]
    fn wrong_passwords_have_to_wait_longer_each_time() {
        assert_eq!(
            (1..=8).map(|n| delay(n).as_secs()).collect::<Vec<_>>(),
            [1, 2, 4, 8, 16, 30, 30, 30]
        );
        assert_eq!(delay(u32::MAX), secs(30));
        let dir = TestDir::new("delay");
        let mut now = Instant::now();
        let mut l = Lock::open_for_test(dir.file());
        l.set("", "right", "right", true, now).unwrap();
        l.lock_now();
        for wait in [1, 2, 4] {
            assert_eq!(l.unlock("wrong", now), Err(LockError::Wrong));
            // Even the right password waits.
            assert_eq!(l.unlock("right", now), Err(LockError::Wait(wait)));
            assert!(l.is_locked());
            now += secs(wait);
        }
        l.unlock("right", now).unwrap();
        l.lock_now();
        assert_eq!(l.unlock("wrong", now), Err(LockError::Wrong));
        assert_eq!(l.wait_left(now), Some(secs(1)), "starts over");
    }

    #[test]
    fn bad_new_passwords_are_refused() {
        let dir = TestDir::new("length");
        let now = Instant::now();
        let mut l = Lock::open_for_test(dir.file());
        for bad in ["", "abc", &"x".repeat(129)] {
            assert_eq!(l.set("", bad, bad, true, now), Err(LockError::Length));
        }
        assert_eq!(
            l.set("", "abcd", "abce", true, now),
            Err(LockError::Mismatch)
        );
        assert!(!dir.file().exists());
        // Characters are counted, not bytes.
        let long = "ậ".repeat(128);
        l.set("", &long, &long, true, now).unwrap();
        l.lock_now();
        l.unlock(&long, now).unwrap();
    }

    #[test]
    fn the_folder_is_never_created() {
        let dir = TestDir::new("nofolder");
        let path = dir.0.join("netgate").join(FILE_NAME);
        let mut l = Lock::open_for_test(path);
        assert!(!l.is_locked());
        let r = l.set("", "abcd", "abcd", true, Instant::now());
        assert!(matches!(r, Err(LockError::NoFolder(_))), "{r:?}");
        assert!(!dir.0.join("netgate").exists() && !l.has_password());
        assert_eq!(
            Lock::disabled().set("", "abcd", "abcd", true, Instant::now()),
            Err(LockError::Unavailable)
        );
    }

    #[test]
    fn a_failed_write_is_reported_and_changes_nothing() {
        let dir = TestDir::new("unwritable");
        let mut l = Lock::open_for_test(dir.file());
        // A folder that is not empty, under the record's name, cannot be replaced by a file.
        std::fs::create_dir(dir.file()).unwrap();
        std::fs::write(dir.file().join("x"), b"x").unwrap();
        let r = l.set("", "abcd", "abcd", true, Instant::now());
        assert!(matches!(r, Err(LockError::Failed(_))), "{r:?}");
        assert!(!l.has_password() && !l.is_locked());
        assert_eq!(
            std::fs::read_dir(&dir.0).unwrap().count(),
            1,
            "no temp file"
        );
    }

    #[test]
    fn a_file_that_cannot_be_used_locks_for_good_until_deleted() {
        let dir = TestDir::new("broken");
        let good = Record::create("abcd", MIN_ITERATIONS).unwrap();
        let with = |f: &dyn Fn(&mut Record)| {
            let mut r = good.clone();
            f(&mut r);
            serde_json::to_vec(&r).unwrap()
        };
        let mut padded = serde_json::to_vec(&good).unwrap();
        padded.resize(5000, b' ');
        for (what, bytes) in [
            ("empty", Vec::new()),
            ("garbage", b"\xff\xfe nothing".to_vec()),
            ("too big", padded),
            ("version", with(&|r| r.version = 2)),
            ("few iterations", with(&|r| r.iterations = 9_999)),
            ("many iterations", with(&|r| r.iterations = 5_000_001)),
            ("short salt", with(&|r| r.salt.truncate(30))),
            ("not hex", with(&|r| r.hash = "g".repeat(64))),
            ("not ascii", with(&|r| r.hash = "é".repeat(32))),
        ] {
            std::fs::write(dir.file(), bytes).unwrap();
            let mut l = Lock::open_for_test(dir.file());
            assert!(l.is_locked() && l.broken().is_some(), "{what}");
            assert_eq!(
                l.unlock("abcd", Instant::now()),
                Err(LockError::Locked),
                "{what}"
            );
            assert!(l.is_locked(), "{what}");
        }
        let mut l = Lock::open_for_test(dir.file());
        std::fs::remove_file(dir.file()).unwrap();
        l.unlock("", Instant::now()).unwrap();
        assert!(!l.is_locked() && !l.has_password());
    }

    #[test]
    fn a_file_held_by_someone_else_locks() {
        use std::os::windows::fs::OpenOptionsExt;
        let dir = TestDir::new("held");
        std::fs::write(dir.file(), b"{}").unwrap();
        let _held = std::fs::OpenOptions::new()
            .read(true)
            .share_mode(0)
            .open(dir.file())
            .unwrap();
        let l = Lock::open_for_test(dir.file());
        assert!(l.is_locked() && l.broken().is_some());
    }

    /// Two windows on one record file: the second one holds nothing yet.
    fn two(dir: &TestDir) -> (Lock, Lock) {
        (
            Lock::open_for_test(dir.file()),
            Lock::open_for_test(dir.file()),
        )
    }

    #[test]
    fn a_running_window_follows_changes_of_the_record() {
        let dir = TestDir::new("follow");
        let now = Instant::now();
        let (mut a, mut b) = two(&dir);
        a.set("", "first", "first", true, now).unwrap();
        a.refresh();
        assert!(!a.is_locked(), "its own record is no news");
        b.refresh();
        assert!(b.is_locked() && b.has_password(), "a new password");
        b.unlock("first", now).unwrap();
        b.refresh();
        assert!(!b.is_locked(), "an unchanged one");
        a.set("first", "second", "second", true, now).unwrap();
        // Even before the next refresh the other window cannot change or remove it.
        assert_eq!(b.remove("first", now), Err(LockError::Locked));
        assert_eq!(b.unlock("first", now), Err(LockError::Wrong));
        b.unlock("second", now + secs(2)).unwrap();
        a.remove("second", now).unwrap();
        b.lock_now();
        assert!(!b.is_locked() && !b.has_password(), "removed");

        let (mut a, mut b) = two(&dir);
        a.set("", "third", "third", true, now).unwrap();
        b.lock_now();
        assert!(b.is_locked(), "locking reads the file first");
        std::fs::remove_file(dir.file()).unwrap();
        b.refresh();
        assert!(!b.is_locked() && !b.has_password(), "deleted");
    }

    #[test]
    fn refreshing_is_throttled() {
        let dir = TestDir::new("throttle");
        let (mut a, mut b) = two(&dir);
        let before = Instant::now();
        b.refresh();
        a.set("", "abcd", "abcd", true, before).unwrap();
        b.refresh_if_due(before + secs(2));
        assert!(!b.has_password());
        b.refresh_if_due(Instant::now() + REFRESH_EVERY);
        assert!(b.is_locked());
    }

    #[test]
    fn a_held_record_survives_a_file_that_cannot_be_read() {
        use std::os::windows::fs::OpenOptionsExt;
        let dir = TestDir::new("transient");
        let now = Instant::now();
        let (mut a, mut b) = two(&dir);
        a.set("", "abcd", "abcd", true, now).unwrap();
        b.refresh();
        let good = std::fs::read(dir.file()).unwrap();
        {
            let _held = std::fs::OpenOptions::new()
                .read(true)
                .share_mode(0)
                .open(dir.file())
                .unwrap();
            b.refresh();
            assert!(b.has_password() && b.broken().is_none());
        }
        std::fs::write(dir.file(), b"half written").unwrap();
        b.refresh();
        assert!(b.broken().is_none());
        b.unlock("abcd", now).unwrap();
        a.refresh();
        assert!(!a.is_locked() && a.broken().is_none());
        // With nothing held, the same file locks.
        let mut c = Lock::disabled();
        c.path = Some(dir.file());
        c.refresh();
        assert!(c.is_locked() && c.broken().is_some());
        std::fs::write(dir.file(), good).unwrap();
        c.refresh();
        assert!(c.is_locked() && c.broken().is_none());
    }

    #[test]
    fn checking_again_tries_no_password() {
        let dir = TestDir::new("recheck");
        let now = Instant::now();
        std::fs::write(dir.file(), b"junk").unwrap();
        let (mut a, mut b) = two(&dir);
        a.recheck();
        assert!(a.is_locked() && a.broken().is_some());
        std::fs::remove_file(dir.file()).unwrap();
        a.recheck();
        assert!(!a.is_locked() && !a.has_password(), "deleted: open");
        a.set("", "abcd", "abcd", true, now).unwrap();
        b.recheck();
        assert!(b.is_locked() && b.broken().is_none(), "repaired: locked");
        assert_eq!((b.failures, b.wait_left(now)), (0, None));
        b.unlock("abcd", now).unwrap();
    }

    #[test]
    fn a_first_password_needs_the_service() {
        let dir = TestDir::new("service");
        let now = Instant::now();
        let (mut a, mut b) = two(&dir);
        assert_eq!(
            a.set("", "abcd", "abcd", false, now),
            Err(LockError::NoService)
        );
        assert!(!dir.file().exists() && !a.has_password());
        a.set("", "abcd", "abcd", true, now).unwrap();
        // Changing and removing an existing one do not need it.
        a.set("abcd", "efgh", "efgh", false, now).unwrap();
        b.refresh();
        b.unlock("efgh", now).unwrap();
        b.remove("efgh", now).unwrap();
        // Removed by the other window: the next one is a first password again.
        assert_eq!(
            a.set("efgh", "abcd", "abcd", false, now),
            Err(LockError::NoService)
        );
    }

    #[test]
    fn test_folders_never_collide() {
        let (a, b) = (TestDir::new("same"), TestDir::new("same"));
        assert_ne!(a.0, b.0);
    }

    #[test]
    fn idle_time_counts_only_with_a_password() {
        let dir = TestDir::new("idle");
        let now = Instant::now();
        let mut l = Lock::open_for_test(dir.file());
        assert!(!l.idle_expired(now + secs(3600)));
        l.set("", "abcd", "abcd", true, now).unwrap();
        assert!(!l.idle_expired(now + secs(299)));
        assert!(l.idle_expired(now + secs(300)));
        l.note_input(now + secs(200));
        assert!(!l.idle_expired(now + secs(499)));
        assert!(l.idle_expired(now + secs(500)));
    }

    #[test]
    fn focus_changes_are_not_input() {
        assert!(!is_user_input(&egui::Event::WindowFocused(true)));
        assert!(!is_user_input(&egui::Event::PointerGone));
        assert!(is_user_input(&egui::Event::Text("a".into())));
        assert!(is_user_input(&egui::Event::PointerMoved(egui::Pos2::ZERO)));
    }

    #[test]
    fn wiping_empties_the_string() {
        let mut s = String::from("secret");
        wipe(&mut s);
        assert!(s.is_empty());
    }

    #[test]
    fn the_record_is_kept_under_program_data() {
        let p = default_path().unwrap();
        assert!(
            p.is_absolute() && p.ends_with(r"netgate\ui-lock.json"),
            "{p:?}"
        );
    }
}
