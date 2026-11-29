use netgate_core::proto::{read_line_limited, Controller, Enforcer, Request, Response, PIPE_NAME};
use netgate_core::{Config, Direction, EventLog, Rule};
use netgate_wfp::events::Subscription;
use netgate_wfp::{Dir, Engine};
use std::collections::HashMap;
use std::fs::File;
use std::io::{BufReader, Write};
use std::mem::ManuallyDrop;
use std::os::windows::io::FromRawHandle;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use windows::core::PCWSTR;
use windows::Win32::Foundation::{LocalFree, ERROR_PIPE_CONNECTED, HLOCAL};
use windows::Win32::Security::Authorization::{
    ConvertStringSecurityDescriptorToSecurityDescriptorW, SDDL_REVISION_1,
};
use windows::Win32::Security::{PSECURITY_DESCRIPTOR, SECURITY_ATTRIBUTES};
use windows::Win32::Storage::FileSystem::{FILE_FLAG_FIRST_PIPE_INSTANCE, PIPE_ACCESS_DUPLEX};
use windows::Win32::System::Pipes::{
    ConnectNamedPipe, CreateNamedPipeW, DisconnectNamedPipe, PIPE_READMODE_BYTE,
    PIPE_REJECT_REMOTE_CLIENTS, PIPE_TYPE_BYTE, PIPE_WAIT,
};

/// SYSTEM and Administrators only.
const PIPE_SDDL: &str = "D:P(A;;GA;;;SY)(A;;GA;;;BA)";

struct WfpEnforcer {
    // Declared before `engine`: fields drop in order, the subscription must go first.
    _subscription: Option<Subscription>,
    engine: Engine,
    ids: HashMap<u64, Vec<u64>>,
}

impl Enforcer for WfpEnforcer {
    fn block(&mut self, rule: &Rule) -> Result<(), String> {
        let netgate_core::AppId::Exe(path) = &rule.app else {
            return Err("only exe rules".into());
        };
        let dir = match rule.direction {
            Direction::Outbound => Dir::Outbound,
            Direction::Inbound => Dir::Inbound,
            Direction::Both => Dir::Both,
        };
        let ids = self
            .engine
            .block_exe(path, dir, &rule.scope)
            .map_err(|e| e.to_string())?;
        self.ids.insert(rule.id, ids);
        Ok(())
    }

    fn unblock(&mut self, rule_id: u64) -> Result<(), String> {
        let mut last = Ok(());
        for id in self.ids.remove(&rule_id).unwrap_or_default() {
            if let Err(e) = self.engine.remove_filter(id) {
                last = Err(e.to_string());
            }
        }
        last
    }

    fn panic(&mut self) -> Result<usize, String> {
        self.ids.clear();
        self.engine.remove_all().map_err(|e| e.to_string())
    }
}

fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

fn config_path() -> Result<PathBuf, String> {
    let base = std::env::var_os("ProgramData").ok_or("ProgramData is not set")?;
    let dir = PathBuf::from(base).join("netgate");
    std::fs::create_dir_all(&dir).map_err(|e| e.to_string())?;
    Ok(dir.join("config.json"))
}

pub fn run() -> Result<(), String> {
    let path = config_path()?;
    let cfg = Config::load(&path).map_err(|e| e.to_string())?;
    let engine = Engine::open_dynamic().map_err(|e| e.to_string())?;
    engine.ensure_provider().map_err(|e| e.to_string())?;
    let log = Arc::new(Mutex::new(EventLog::default()));
    let sink_log = Arc::clone(&log);
    let subscription = match engine.subscribe_events(move |e| {
        if let Ok(mut l) = sink_log.lock() {
            l.push(e);
        }
    }) {
        Ok(s) => Some(s),
        Err(e) => {
            eprintln!("warning: no network events: {e}");
            None
        }
    };
    let mut ctl = Controller::new(
        cfg,
        WfpEnforcer {
            _subscription: subscription,
            engine,
            ids: HashMap::new(),
        },
    );
    ctl.events = log;
    for w in ctl.startup(now()) {
        eprintln!("warning: {w}");
    }
    let ctl = Arc::new(Mutex::new(ctl));

    // Expiry timer.
    {
        let ctl = Arc::clone(&ctl);
        let path = path.clone();
        std::thread::spawn(move || loop {
            std::thread::sleep(Duration::from_secs(5));
            if let Ok(mut c) = ctl.lock() {
                if c.tick(now()) {
                    let _ = c.cfg.save(&path);
                }
            }
        });
    }

    serve(&ctl, &path)
}

fn serve(ctl: &Mutex<Controller<WfpEnforcer>>, cfg_path: &std::path::Path) -> Result<(), String> {
    let sddl: Vec<u16> = PIPE_SDDL.encode_utf16().chain(std::iter::once(0)).collect();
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
    let sa = SECURITY_ATTRIBUTES {
        nLength: size_of::<SECURITY_ATTRIBUTES>() as u32,
        lpSecurityDescriptor: sd.0,
        bInheritHandle: false.into(),
    };
    let name: Vec<u16> = PIPE_NAME.encode_utf16().chain(std::iter::once(0)).collect();
    // One instance only, and FIRST_PIPE_INSTANCE: fails if someone already owns the name.
    // SAFETY: `name` is NUL terminated; `sa` and the descriptor outlive the call.
    let pipe = unsafe {
        CreateNamedPipeW(
            PCWSTR(name.as_ptr()),
            PIPE_ACCESS_DUPLEX | FILE_FLAG_FIRST_PIPE_INSTANCE,
            PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT | PIPE_REJECT_REMOTE_CLIENTS,
            1,
            64 * 1024,
            64 * 1024,
            0,
            Some(&sa),
        )
    };
    // SAFETY: `sd.0` was allocated by the API above and is freed once; the pipe keeps its own copy.
    let _ = unsafe { LocalFree(Some(HLOCAL(sd.0))) };
    if pipe.is_invalid() {
        return Err(format!(
            "cannot create the pipe (already running?): {}",
            std::io::Error::last_os_error()
        ));
    }
    eprintln!("netgate-service listening on {PIPE_NAME} (Ctrl-C to stop; filters vanish with it)");

    loop {
        // SAFETY: valid pipe handle; a client that connected early gives ERROR_PIPE_CONNECTED.
        if let Err(e) = unsafe { ConnectNamedPipe(pipe, None) } {
            if e.code() != ERROR_PIPE_CONNECTED.to_hresult() {
                eprintln!("connect: {e}");
                continue;
            }
        }
        // SAFETY: the handle is a valid pipe; ManuallyDrop keeps File from closing it.
        let mut file = ManuallyDrop::new(unsafe { File::from_raw_handle(pipe.0) });
        let reply = match read_line_limited(&mut BufReader::new(&mut *file)) {
            Ok(Some(line)) => match serde_json::from_str::<Request>(&line) {
                Ok(req) => dispatch(ctl, cfg_path, req),
                Err(e) => Response::Error {
                    message: format!("bad request: {e}"),
                },
            },
            Ok(None) => Response::Error {
                message: "empty request".into(),
            },
            Err(e) => Response::Error {
                message: format!("bad request: {e}"),
            },
        };
        if let Ok(mut json) = serde_json::to_string(&reply) {
            json.push('\n');
            let _ = file.write_all(json.as_bytes());
            let _ = file.flush();
        }
        // SAFETY: valid pipe handle; disconnect lets the next client connect.
        let _ = unsafe { DisconnectNamedPipe(pipe) };
    }
}

fn dispatch(
    ctl: &Mutex<Controller<WfpEnforcer>>,
    cfg_path: &std::path::Path,
    req: Request,
) -> Response {
    let Ok(mut c) = ctl.lock() else {
        return Response::Error {
            message: "internal lock poisoned".into(),
        };
    };
    let (resp, changed) = c.handle(req, now());
    if changed {
        if let Err(e) = c.cfg.save(cfg_path) {
            return Response::Error {
                message: format!("applied but could not save config: {e}"),
            };
        }
    }
    resp
}
