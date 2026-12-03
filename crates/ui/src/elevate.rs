//! `--elevate`: the installer's Start menu shortcut cannot ask for administrator rights itself,
//! so the program starts itself again with the "runas" verb. Windows shows the consent prompt;
//! the user decides.

pub const FLAG: &str = "--elevate";

/// Starts this program again, elevated and without the flag (so it cannot loop). Whatever the
/// user answers to the prompt, the caller should just exit.
#[cfg(windows)]
pub fn relaunch() {
    use std::os::windows::ffi::OsStrExt;
    use windows::core::{w, PCWSTR};
    use windows::Win32::UI::Shell::ShellExecuteW;
    use windows::Win32::UI::WindowsAndMessaging::SW_SHOWNORMAL;

    let Ok(exe) = std::env::current_exe() else {
        return;
    };
    let exe: Vec<u16> = exe.as_os_str().encode_wide().chain(Some(0)).collect();
    // SAFETY: both strings are NUL terminated and outlive the call; no window, parameters or
    // directory are passed.
    unsafe {
        ShellExecuteW(
            None,
            w!("runas"),
            PCWSTR(exe.as_ptr()),
            PCWSTR::null(),
            PCWSTR::null(),
            SW_SHOWNORMAL,
        );
    }
}

#[cfg(not(windows))]
pub fn relaunch() {}
