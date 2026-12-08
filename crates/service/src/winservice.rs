//! netgate as a Windows service: the entry point the service control manager starts, and the
//! commands that register it (used by the MSI, and by hand from an elevated shell).
//!
//! Safe defaults: a newly registered service starts only when asked to (`autostart on` is the
//! opt-in), and registering again keeps the start type that was chosen. Stopping the service ends
//! the process, which closes the dynamic WFP session and with it every filter.

use crate::app;
use std::fs::OpenOptions;
use std::os::windows::io::IntoRawHandle;
use std::path::{Path, PathBuf};
use std::sync::mpsc::{sync_channel, SyncSender};
use std::sync::OnceLock;
use std::time::{Duration, Instant};
use windows::core::{w, PCWSTR, PWSTR};
use windows::Win32::Foundation::{
    ERROR_CALL_NOT_IMPLEMENTED, ERROR_SERVICE_ALREADY_RUNNING, ERROR_SERVICE_DOES_NOT_EXIST,
    ERROR_SERVICE_NOT_ACTIVE, ERROR_SERVICE_SPECIFIC_ERROR, HANDLE, NO_ERROR,
};
use windows::Win32::System::Console::{SetStdHandle, STD_ERROR_HANDLE};
use windows::Win32::System::Services::*;

const NAME: PCWSTR = w!("netgate");
const DISPLAY: PCWSTR = w!("netgate firewall");
const DESCRIPTION: &str =
    "Applies netgate's per-application network rules. Stopping it removes every netgate filter.";
/// The Base Filtering Engine must run first (double NUL terminated list).
const DEPENDS: PCWSTR = w!("BFE\0");
const ACCOUNT: PCWSTR = w!("LocalSystem");
const WAIT_HINT_MS: u32 = 30_000;
const STOP_WAIT: Duration = Duration::from_secs(30);
const SERVICE_LOG_MAX: u64 = 1024 * 1024;
/// After a crash: restarted after a minute, three times a day.
const RESTART_DELAY_MS: u32 = 60_000;
const RESTART_RESET_S: u32 = 86_400;

enum Event {
    /// The pipe is listening; carries what makes the controller hold still before the exit.
    Ready(app::Quiesce),
    Stop,
    Ended(Result<(), String>),
}

static EVENTS: OnceLock<SyncSender<Event>> = OnceLock::new();

fn last(what: &str, e: &windows::core::Error) -> String {
    format!("{what}: {e}")
}

/// Hands this process to the service control manager; returns when the service has stopped.
pub fn dispatch() -> Result<(), String> {
    abort_on_panic();
    let mut name: Vec<u16> = "netgate".encode_utf16().chain(Some(0)).collect();
    let table = [
        SERVICE_TABLE_ENTRYW {
            lpServiceName: PWSTR(name.as_mut_ptr()),
            lpServiceProc: Some(service_main),
        },
        SERVICE_TABLE_ENTRYW::default(),
    ];
    // SAFETY: the table ends with an empty entry; it and `name` outlive the call, which returns
    // only after the service has stopped.
    unsafe { StartServiceCtrlDispatcherW(table.as_ptr()) }.map_err(|e| {
        last(
            "not started by the service control manager (use `run` in a console)",
            &e,
        )
    })
}

unsafe extern "system" fn handler(
    control: u32,
    _event: u32,
    _data: *mut core::ffi::c_void,
    _context: *mut core::ffi::c_void,
) -> u32 {
    match control {
        SERVICE_CONTROL_STOP | SERVICE_CONTROL_SHUTDOWN => {
            if let Some(tx) = EVENTS.get() {
                // Full only when a stop is already waiting.
                let _ = tx.try_send(Event::Stop);
            }
            NO_ERROR.0
        }
        SERVICE_CONTROL_INTERROGATE => NO_ERROR.0,
        _ => ERROR_CALL_NOT_IMPLEMENTED.0,
    }
}

fn report(handle: SERVICE_STATUS_HANDLE, state: SERVICE_STATUS_CURRENT_STATE, failed: bool) {
    let pending = state == SERVICE_START_PENDING || state == SERVICE_STOP_PENDING;
    let status = SERVICE_STATUS {
        dwServiceType: SERVICE_WIN32_OWN_PROCESS,
        dwCurrentState: state,
        dwControlsAccepted: if state == SERVICE_RUNNING {
            SERVICE_ACCEPT_STOP | SERVICE_ACCEPT_SHUTDOWN
        } else {
            0
        },
        dwWin32ExitCode: if failed {
            ERROR_SERVICE_SPECIFIC_ERROR.0
        } else {
            NO_ERROR.0
        },
        dwServiceSpecificExitCode: u32::from(failed),
        dwCheckPoint: u32::from(pending),
        dwWaitHint: if pending { WAIT_HINT_MS } else { 0 },
    };
    // SAFETY: `handle` came from the registration; `status` is a complete structure.
    if let Err(e) = unsafe { SetServiceStatus(handle, &status) } {
        say!("warning: cannot report the service state: {e}");
    }
}

unsafe extern "system" fn service_main(_count: u32, _args: *mut PWSTR) {
    // Room for ready, a stop and the end, so no sender ever waits.
    let (tx, rx) = sync_channel(4);
    if EVENTS.set(tx.clone()).is_err() {
        return;
    }
    // SAFETY: `NAME` is NUL terminated; `handler` lives as long as the process and takes no
    // context.
    let registered = unsafe { RegisterServiceCtrlHandlerExW(NAME, Some(handler), None) };
    let Ok(handle) = registered else {
        return;
    };
    report(handle, SERVICE_START_PENDING, false);
    if let Err(e) = log_to_file() {
        // Nowhere to say it; the service still runs.
        say!("warning: no service log: {e}");
    }
    std::thread::spawn(move || {
        let ready = tx.clone();
        let result = app::run(move |quiesce| {
            let _ = ready.send(Event::Ready(quiesce));
        });
        let _ = tx.send(Event::Ended(result));
    });
    let mut quiesce = None;
    for event in rx {
        match event {
            Event::Ready(q) => {
                quiesce = Some(q);
                report(handle, SERVICE_RUNNING, false);
            }
            Event::Stop => {
                report(handle, SERVICE_STOP_PENDING, false);
                // No request half applied and no config half saved when the process ends.
                if let Some(q) = quiesce.take() {
                    q();
                }
                say!("netgate-service stopping; its filters go with the process");
                report(handle, SERVICE_STOPPED, false);
                return;
            }
            Event::Ended(result) => {
                if let Err(e) = &result {
                    say!("netgate-service: {e}");
                }
                report(handle, SERVICE_STOPPED, result.is_err());
                return;
            }
        }
    }
}

/// Under the service control manager there is no console: errors and warnings go to
/// `service.log` in the private data folder.
fn log_to_file() -> Result<(), String> {
    let path = app::data_dir()?.join("service.log");
    if std::fs::metadata(&path).is_ok_and(|m| m.len() > SERVICE_LOG_MAX) {
        let _ = std::fs::rename(&path, path.with_extension("log.1"));
    }
    let file = OpenOptions::new()
        .create(true)
        .append(true)
        .open(&path)
        .map_err(|e| format!("{}: {e}", path.display()))?;
    // The handle is kept open for the life of the process.
    let raw = file.into_raw_handle();
    // SAFETY: `raw` is an open file handle that is never closed.
    unsafe { SetStdHandle(STD_ERROR_HANDLE, HANDLE(raw)) }.map_err(|e| e.to_string())
}

/// A panic in any thread ends the process: a service that lost its serving or timer thread would
/// look healthy while nothing could reach it. Its filters go with it and the service manager
/// restarts it.
fn abort_on_panic() {
    let report = std::panic::take_hook();
    std::panic::set_hook(Box::new(move |info| {
        report(info);
        std::process::abort();
    }));
}

/// A handle of the service control manager or of a service, closed on drop.
struct Sc(SC_HANDLE);

impl Drop for Sc {
    fn drop(&mut self) {
        // SAFETY: the handle is open and owned by this value.
        let _ = unsafe { CloseServiceHandle(self.0) };
    }
}

fn manager(access: u32) -> Result<Sc, String> {
    // SAFETY: null machine and database names mean this machine's active database.
    unsafe { OpenSCManagerW(PCWSTR::null(), PCWSTR::null(), access) }
        .map(Sc)
        .map_err(|e| last("cannot open the service manager (elevated?)", &e))
}

/// The netgate service, or `None` when it is not registered.
fn open(scm: &Sc) -> Result<Option<Sc>, String> {
    // SAFETY: `scm` is open; `NAME` is NUL terminated.
    match unsafe { OpenServiceW(scm.0, NAME, SERVICE_ALL_ACCESS) } {
        Ok(h) => Ok(Some(Sc(h))),
        Err(e) if e.code() == ERROR_SERVICE_DOES_NOT_EXIST.to_hresult() => Ok(None),
        Err(e) => Err(last("cannot open the service", &e)),
    }
}

/// The service type bit of per-user services: of the template and of each session's copy.
const PER_USER_SERVICE: u32 = 0x40;

/// Why a `--service` rule for `name` could never match, when that is certain. Such a rule selects
/// the service SID in a process token. Windows adds it only for a service with a service SID type
/// (or one that logs on as its virtual account), and never to the processes of a per-user service,
/// whatever its template says. When the service manager cannot be asked, the rule is accepted.
pub fn check_rule_target(name: &str) -> Result<(), String> {
    let Ok(scm) = manager(SC_MANAGER_CONNECT) else {
        return Ok(());
    };
    let wide: Vec<u16> = name.encode_utf16().chain(Some(0)).collect();
    // SAFETY: `scm` is open; `wide` is NUL terminated and outlives the call.
    let service = match unsafe { OpenServiceW(scm.0, PCWSTR(wide.as_ptr()), SERVICE_QUERY_CONFIG) }
    {
        Ok(h) => Sc(h),
        Err(e) if e.code() == ERROR_SERVICE_DOES_NOT_EXIST.to_hresult() => {
            return Err(format!(
                "there is no service named {name} (the name sc.exe uses, not the display name), so the rule would match nothing"
            ));
        }
        Err(_) => return Ok(()),
    };
    let (service_type, account) = config_of(&service).unzip();
    if service_type.is_some_and(|t| t & PER_USER_SERVICE != 0) {
        return Err(format!(
            "{name} is a per-user service: it runs as the signed-in user without a service SID, so the rule would match nothing"
        ));
    }
    match sid_type(&service) {
        Some(kind) if !has_service_sid(kind, account.flatten().as_deref(), name) => Err(format!(
            "service {name} has no service SID, so the rule would match nothing; run `sc.exe sidtype {name} unrestricted`, restart the service, then add the rule"
        )),
        _ => Ok(()),
    }
}

fn has_service_sid(sid_type: u32, account: Option<&str>, name: &str) -> bool {
    sid_type != SERVICE_SID_TYPE_NONE
        || account.is_some_and(|a| a.eq_ignore_ascii_case(&format!("NT SERVICE\\{name}")))
}

fn sid_type(service: &Sc) -> Option<u32> {
    let mut buf = [0u8; size_of::<SERVICE_SID_INFO>()];
    let mut needed = 0;
    // SAFETY: `service` is open with query access; `buf` has the size of the structure asked for.
    unsafe {
        QueryServiceConfig2W(
            service.0,
            SERVICE_CONFIG_SERVICE_SID_INFO,
            Some(&mut buf),
            &mut needed,
        )
    }
    .ok()?;
    // SERVICE_SID_INFO is that one number.
    Some(u32::from_ne_bytes(buf))
}

/// The service type, and the account the service logs on as.
fn config_of(service: &Sc) -> Option<(u32, Option<String>)> {
    let mut needed = 0;
    // SAFETY: a call without a buffer only reports the size needed.
    let _ = unsafe { QueryServiceConfigW(service.0, None, 0, &mut needed) };
    // u64 elements give the alignment of the structure's pointers.
    let mut buf = vec![0u64; usize::try_from(needed).ok()?.div_ceil(8)];
    let config = buf.as_mut_ptr().cast::<QUERY_SERVICE_CONFIGW>();
    if buf.len() * 8 < size_of::<QUERY_SERVICE_CONFIGW>() {
        return None;
    }
    // SAFETY: `buf` is at least `needed` bytes, aligned, and outlives the use of the strings.
    unsafe { QueryServiceConfigW(service.0, Some(config), needed, &mut needed) }.ok()?;
    // SAFETY: the call filled the structure.
    let (service_type, account) =
        unsafe { ((*config).dwServiceType.0, (*config).lpServiceStartName) };
    let account = if account.is_null() {
        None
    } else {
        // SAFETY: a NUL terminated string inside `buf`.
        unsafe { account.to_string() }.ok()
    };
    Some((service_type, account))
}

/// True when `exe` lies inside `base` (compared without regard to ASCII case).
fn is_inside(exe: &Path, base: &Path) -> bool {
    let exe = exe.to_string_lossy().to_ascii_lowercase();
    let mut base = base.to_string_lossy().to_ascii_lowercase();
    while base.ends_with('\\') {
        base.pop();
    }
    if base.len() < 3 || exe.contains("\\..\\") {
        return false;
    }
    base.push('\\');
    exe.starts_with(&base)
}

/// The command line the service control manager runs: quoted, so a space in the path can never
/// make it run another program.
fn command_line(exe: &Path) -> Result<String, String> {
    let exe = exe.to_str().ok_or("the program path is not valid text")?;
    if exe.contains('"') {
        return Err("the program path contains a quote".into());
    }
    Ok(format!("\"{exe}\" service"))
}

/// This program, accepted only where standard users cannot replace it: it will run as SYSTEM.
fn own_exe() -> Result<PathBuf, String> {
    let exe = std::env::current_exe().map_err(|e| e.to_string())?;
    let base = std::env::var_os("ProgramW6432")
        .or_else(|| std::env::var_os("ProgramFiles"))
        .ok_or("ProgramFiles is not set")?;
    if !is_inside(&exe, Path::new(&base)) {
        return Err(format!(
            "{} is not inside {}: a service runs as SYSTEM, so its program must be where only administrators can write",
            exe.display(),
            Path::new(&base).display()
        ));
    }
    Ok(exe)
}

fn wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(Some(0)).collect()
}

fn start_type(service: &Sc) -> Result<SERVICE_START_TYPE, String> {
    let mut needed = 0u32;
    // SAFETY: asking for the size with no buffer; fails and sets `needed`.
    let _ = unsafe { QueryServiceConfigW(service.0, None, 0, &mut needed) };
    // `u64` elements: the structure holds pointers and must be aligned.
    let mut buf = vec![0u64; (needed as usize).div_ceil(8).max(16)];
    let size = u32::try_from(buf.len() * 8).map_err(|_| "service configuration too large")?;
    // SAFETY: `buf` is aligned and `size` bytes long.
    unsafe { QueryServiceConfigW(service.0, Some(buf.as_mut_ptr().cast()), size, &mut needed) }
        .map_err(|e| last("cannot read the service configuration", &e))?;
    // SAFETY: the call succeeded, so the buffer starts with the structure.
    Ok(unsafe { (*buf.as_ptr().cast::<QUERY_SERVICE_CONFIGW>()).dwStartType })
}

/// Starts the service; already running is fine.
fn start(service: &Sc) -> Result<(), String> {
    // SAFETY: `service` is open; no arguments.
    match unsafe { StartServiceW(service.0, None) } {
        Err(e) if e.code() != ERROR_SERVICE_ALREADY_RUNNING.to_hresult() => {
            Err(last("cannot start the service", &e))
        }
        _ => Ok(()),
    }
}

/// Registers this program as the `netgate` service, or points the existing one at it. A new
/// service starts only on demand; an existing one keeps its start type, and is started if that
/// is automatic (an upgrade stopped it).
pub fn register() -> Result<(), String> {
    let path = wide(&command_line(&own_exe()?)?);
    let scm = manager(SC_MANAGER_CONNECT | SC_MANAGER_CREATE_SERVICE)?;
    let service = if let Some(service) = open(&scm)? {
        // SAFETY: all strings are NUL terminated; null pointers and `SERVICE_NO_CHANGE` keep
        // the current value.
        unsafe {
            ChangeServiceConfigW(
                service.0,
                SERVICE_WIN32_OWN_PROCESS,
                SERVICE_START_TYPE(SERVICE_NO_CHANGE),
                SERVICE_ERROR_NORMAL,
                PCWSTR(path.as_ptr()),
                PCWSTR::null(),
                None,
                DEPENDS,
                ACCOUNT,
                PCWSTR::null(),
                DISPLAY,
            )
        }
        .map_err(|e| last("cannot update the service", &e))?;
        service
    } else {
        // SAFETY: all strings are NUL terminated and outlive the call; `DEPENDS` ends with two
        // NULs.
        unsafe {
            CreateServiceW(
                scm.0,
                NAME,
                DISPLAY,
                SERVICE_ALL_ACCESS,
                SERVICE_WIN32_OWN_PROCESS,
                SERVICE_DEMAND_START,
                SERVICE_ERROR_NORMAL,
                PCWSTR(path.as_ptr()),
                PCWSTR::null(),
                None,
                DEPENDS,
                ACCOUNT,
                PCWSTR::null(),
            )
        }
        .map(Sc)
        .map_err(|e| last("cannot create the service", &e))?
    };
    describe(&service)?;
    note_autostart(false);
    if start_type(&service)? == SERVICE_AUTO_START {
        // Not a reason to undo an installation.
        if let Err(e) = start(&service) {
            say!("warning: {e}");
        }
    }
    Ok(())
}

fn describe(service: &Sc) -> Result<(), String> {
    let mut text = wide(DESCRIPTION);
    let description = SERVICE_DESCRIPTIONW {
        lpDescription: PWSTR(text.as_mut_ptr()),
    };
    // SAFETY: the structure matches the level and its string outlives the call.
    unsafe {
        ChangeServiceConfig2W(
            service.0,
            SERVICE_CONFIG_DESCRIPTION,
            Some(std::ptr::from_ref(&description).cast()),
        )
    }
    .map_err(|e| last("cannot describe the service", &e))?;
    let mut actions = [SC_ACTION {
        Type: SC_ACTION_RESTART,
        Delay: RESTART_DELAY_MS,
    }; 4];
    actions[3].Type = SC_ACTION_NONE;
    let failure = SERVICE_FAILURE_ACTIONSW {
        dwResetPeriod: RESTART_RESET_S,
        lpRebootMsg: PWSTR::null(),
        lpCommand: PWSTR::null(),
        cActions: 4,
        lpsaActions: actions.as_mut_ptr(),
    };
    // SAFETY: the structure matches the level; `actions` holds `cActions` entries and outlives
    // the call.
    unsafe {
        ChangeServiceConfig2W(
            service.0,
            SERVICE_CONFIG_FAILURE_ACTIONS,
            Some(std::ptr::from_ref(&failure).cast()),
        )
    }
    .map_err(|e| last("cannot set the restart after a crash", &e))
}

/// Starts the service with Windows (`on`) or only when asked (`off`).
pub fn autostart(on: bool) -> Result<(), String> {
    let scm = manager(SC_MANAGER_CONNECT)?;
    let service = open(&scm)?.ok_or("the netgate service is not registered")?;
    let kind = if on {
        SERVICE_AUTO_START
    } else {
        SERVICE_DEMAND_START
    };
    // SAFETY: null pointers and `SERVICE_NO_CHANGE` keep the current values.
    unsafe {
        ChangeServiceConfigW(
            service.0,
            ENUM_SERVICE_TYPE(SERVICE_NO_CHANGE),
            kind,
            SERVICE_ERROR(SERVICE_NO_CHANGE),
            PCWSTR::null(),
            PCWSTR::null(),
            None,
            PCWSTR::null(),
            PCWSTR::null(),
            PCWSTR::null(),
            PCWSTR::null(),
        )
    }
    .map_err(|e| last("cannot change the start type", &e))
}

fn state(service: &Sc) -> Result<SERVICE_STATUS_CURRENT_STATE, String> {
    let mut buf = [0u8; size_of::<SERVICE_STATUS_PROCESS>()];
    let mut needed = 0u32;
    // SAFETY: the buffer has the size of the structure this level fills.
    unsafe {
        QueryServiceStatusEx(
            service.0,
            SC_STATUS_PROCESS_INFO,
            Some(&mut buf),
            &mut needed,
        )
    }
    .map_err(|e| last("cannot read the service state", &e))?;
    // SAFETY: the call filled the whole structure; it is read without assuming alignment.
    Ok(
        unsafe { std::ptr::read_unaligned(buf.as_ptr().cast::<SERVICE_STATUS_PROCESS>()) }
            .dwCurrentState,
    )
}

/// Left by `unregister` for a removal that is rolled back; any other registration deletes it.
fn marker() -> Result<PathBuf, String> {
    Ok(app::data_dir()?.join("autostart.before-removal"))
}

fn note_autostart(on: bool) {
    let done = marker().and_then(|m| {
        if on {
            std::fs::write(&m, "").map_err(|e| e.to_string())
        } else {
            let _ = std::fs::remove_file(&m);
            Ok(())
        }
    });
    if let Err(e) = done {
        say!("warning: cannot note the start type: {e}");
    }
}

/// Registers again after a removal that Windows Installer rolled back, with the automatic start
/// it had.
pub fn restore() -> Result<(), String> {
    let was_auto = marker().is_ok_and(|m| m.exists());
    register()?;
    if was_auto {
        autostart(true)?;
        let scm = manager(SC_MANAGER_CONNECT)?;
        if let Some(service) = open(&scm)? {
            start(&service)?;
        }
    }
    Ok(())
}

/// Stops the service and removes its registration. Not registered is fine. The rules and logs
/// stay.
pub fn unregister() -> Result<(), String> {
    let scm = manager(SC_MANAGER_CONNECT)?;
    let Some(service) = open(&scm)? else {
        // Nothing to bring back if this removal is rolled back.
        note_autostart(false);
        return Ok(());
    };
    note_autostart(start_type(&service)? == SERVICE_AUTO_START);
    let mut status = SERVICE_STATUS::default();
    // SAFETY: `status` is a valid out structure.
    if let Err(e) = unsafe { ControlService(service.0, SERVICE_CONTROL_STOP, &mut status) } {
        if e.code() != ERROR_SERVICE_NOT_ACTIVE.to_hresult() {
            // Still deleted below: it then goes away when its process ends.
            say!("warning: cannot stop the service: {e}");
        }
    }
    let since = Instant::now();
    while state(&service)? != SERVICE_STOPPED && since.elapsed() < STOP_WAIT {
        std::thread::sleep(Duration::from_millis(200));
    }
    let stopped = state(&service)? == SERVICE_STOPPED;
    // SAFETY: `service` is open with delete access.
    unsafe { DeleteService(service.0) }.map_err(|e| last("cannot remove the service", &e))?;
    if stopped {
        Ok(())
    } else {
        Err("the service did not stop: it and its filters stay until its process ends, then it is removed".into())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_programs_inside_program_files_are_accepted() {
        let base = Path::new(r"C:\Program Files");
        let inside = |p: &str| is_inside(Path::new(p), base);
        assert!(inside(r"C:\Program Files\netgate\netgate-service.exe"));
        assert!(inside(r"c:\PROGRAM FILES\netgate\netgate-service.exe"));
        assert!(!inside(
            r"C:\Program Files (x86)\netgate\netgate-service.exe"
        ));
        assert!(!inside(r"C:\Program Filesx\netgate-service.exe"));
        assert!(!inside(r"C:\Users\a\netgate-service.exe"));
        assert!(!inside(r"C:\Program Files\..\Users\a\netgate-service.exe"));
        assert!(!is_inside(Path::new(r"C:\a.exe"), Path::new("")));
    }

    #[test]
    fn a_service_rule_needs_a_service_sid() {
        assert!(has_service_sid(1, Some("LocalSystem"), "svc"));
        assert!(has_service_sid(3, None, "svc"));
        assert!(!has_service_sid(0, Some("LocalSystem"), "svc"));
        assert!(!has_service_sid(0, None, "svc"));
        assert!(has_service_sid(0, Some(r"NT Service\SVC"), "svc"));
        assert!(!has_service_sid(0, Some(r"NT SERVICE\other"), "svc"));
    }

    /// Reads the service manager of this machine; changes nothing.
    #[test]
    fn rule_targets_are_checked_against_the_installed_services() {
        assert_eq!(check_rule_target("Dhcp"), Ok(()));
        let e = check_rule_target("netgate-no-such-service").unwrap_err();
        assert!(e.contains("there is no service named"), "{e}");
        // A per-user template that Windows 10 and later ship, with a SID type of its own.
        let e = check_rule_target("CDPUserSvc").unwrap_err();
        assert!(e.contains("per-user"), "{e}");
    }

    #[test]
    fn the_service_command_line_is_quoted() {
        assert_eq!(
            command_line(Path::new(r"C:\Program Files\netgate\netgate-service.exe")).unwrap(),
            r#""C:\Program Files\netgate\netgate-service.exe" service"#
        );
        assert!(command_line(Path::new("C:\\a\"b.exe")).is_err());
    }
}
