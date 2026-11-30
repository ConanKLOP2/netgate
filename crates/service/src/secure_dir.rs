//! The service's data directory (`%ProgramData%\netgate`) must be writable by SYSTEM and
//! Administrators only: whoever can edit `config.json` can switch on allow-list at start, drop
//! rules or add rules, so a standard user must never be able to touch it (the pipe already has
//! the same restriction).

use std::mem::size_of;
use std::os::windows::ffi::OsStrExt;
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

fn wide(s: impl AsRef<std::ffi::OsStr>) -> Vec<u16> {
    s.as_ref().encode_wide().chain(std::iter::once(0)).collect()
}

/// Creates `dir` with the restricted DACL, or, when it already exists, checks that SYSTEM or
/// Administrators own it (an attacker-created directory is refused) and re-applies the DACL.
pub fn ensure_private_dir(dir: &Path) -> Result<(), String> {
    let path = wide(dir);
    let sddl = wide(DIR_SDDL);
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
    let result = apply(&path, dir, sd);
    // SAFETY: `sd` was allocated by the API above and is freed exactly once.
    let _ = unsafe { LocalFree(Some(HLOCAL(sd.0))) };
    result
}

fn apply(path: &[u16], dir: &Path, sd: PSECURITY_DESCRIPTOR) -> Result<(), String> {
    let sa = SECURITY_ATTRIBUTES {
        nLength: size_of::<SECURITY_ATTRIBUTES>() as u32,
        lpSecurityDescriptor: sd.0,
        bInheritHandle: false.into(),
    };
    // SAFETY: `path` is NUL terminated; `sa` and the descriptor outlive the call.
    match unsafe { CreateDirectoryW(PCWSTR(path.as_ptr()), Some(&sa)) } {
        Ok(()) => return Ok(()),
        Err(e) if e.code() == ERROR_ALREADY_EXISTS.to_hresult() => {}
        Err(e) => return Err(format!("cannot create {}: {e}", dir.display())),
    }
    // Existing directory: only adopt one that SYSTEM or Administrators own.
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
            dir.display(),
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
    if !trusted {
        return Err(format!(
            "{} exists but is not owned by SYSTEM or Administrators; delete it (as administrator) and start again",
            dir.display()
        ));
    }
    let mut present = false.into();
    let mut defaulted = false.into();
    let mut dacl: *mut ACL = std::ptr::null_mut();
    // SAFETY: `sd` is a valid descriptor; the out pointers are valid. The DACL points into `sd`,
    // which outlives the SetNamedSecurityInfoW call below (freed by the caller afterwards).
    unsafe { GetSecurityDescriptorDacl(sd, &mut present, &mut dacl, &mut defaulted) }
        .map_err(|e| format!("dacl: {e}"))?;
    // SAFETY: `path` is NUL terminated; `dacl` is valid as above. A protected DACL replaces the
    // inherited one and propagates to the children (including an existing config.json).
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
            dir.display(),
            rc.0
        ));
    }
    Ok(())
}
