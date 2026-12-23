//! Thin unsafe layer over the Windows Filtering Platform.
//!
//! Safety design (see `docs/DESIGN.md`):
//! * every object belongs to our own provider and sublayer, so removal never touches others;
//! * every session is *dynamic* ([`Engine::open_dynamic`]): all objects added through it disappear
//!   when the handle closes or the process dies;
//! * [`Engine::remove_all`] is the panic button.
//!
//! Every `unsafe` block carries a `SAFETY:` comment.
#![cfg(windows)]

pub mod conns;
pub mod events;
pub mod pinfile;
mod target;
use netgate_core::{
    blocklist, fixed_permits, scope_conditions, validate_exe_path, AddrSpec, Family, FixedPermit,
    PermitLayer, Scope, ScopeCondition,
};
use std::collections::BTreeMap;
use std::fmt;
use std::mem::zeroed;
use std::net::IpAddr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::RecvTimeoutError;
use std::sync::{Arc, Mutex, MutexGuard};
pub use target::Target;
use target::{prepare, AppIdBlob, Prepared};
use windows::core::{GUID, PWSTR};
use windows::Win32::Foundation::{CloseHandle, HANDLE};
use windows::Win32::NetworkManagement::WindowsFilteringPlatform::*;
use windows::Win32::Security::{GetTokenInformation, TokenElevation, TOKEN_ELEVATION, TOKEN_QUERY};
use windows::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};

/// Our provider key (fixed so every process finds the same objects).
pub const PROVIDER_KEY: GUID = GUID::from_u128(0x6e7a1c52_3f0b_4d8e_9a41_2b5c7d90e1a3);
/// Our sublayer key.
pub const SUBLAYER_KEY: GUID = GUID::from_u128(0xb3d94f17_8a6c_4e25_91d0_5f2e8c7a4b16);

const RPC_C_AUTHN_DEFAULT: u32 = 0xFFFF_FFFF;
const ERROR_SUCCESS: u32 = 0;
const FWP_E_ALREADY_EXISTS: u32 = 0x8032_0009;
const FWP_E_FILTER_NOT_FOUND: u32 = 0x8032_0003;

// Explicit filter weights, all in our own sublayer. They are `FWP_UINT8` values (0..=15): WFP maps
// such a value to a weight *range* and orders filters of different ranges strictly, so a higher
// constant always wins over a lower one; inside one range WFP ranks by condition specificity.
// Within a sublayer the matching filter with the highest weight decides.
/// Block-all of allow-list mode: lowest, anything more specific overrides it.
pub const WEIGHT_BLOCK_ALL: u8 = 1;
/// User allow rules: above block-all.
pub const WEIGHT_ALLOW_RULE: u8 = 2;
/// User block rules (also in block-list mode): above allow rules, so an explicit block wins.
pub const WEIGHT_BLOCK_RULE: u8 = 3;
/// Fixed permits (loopback, DHCP, DNS, ICMPv6): highest, a user rule can never cut recovery off.
pub const WEIGHT_FIXED_PERMIT: u8 = 4;

#[derive(Debug)]
pub enum WfpError {
    NotElevated,
    Path(String),
    /// A filter the engine will not make, whatever the caller says: it could cut the machine off.
    Refused(&'static str),
    Win32 {
        op: &'static str,
        code: u32,
    },
}

impl fmt::Display for WfpError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NotElevated => write!(f, "administrator rights are required (run elevated)"),
            Self::Path(m) => write!(f, "invalid path: {m}"),
            Self::Refused(m) => write!(f, "refused: {m}"),
            Self::Win32 { op, code } => write!(f, "{op} failed with 0x{code:08X}"),
        }
    }
}

impl std::error::Error for WfpError {}

pub(crate) fn check(op: &'static str, code: u32) -> Result<(), WfpError> {
    if code == ERROR_SUCCESS {
        Ok(())
    } else {
        Err(WfpError::Win32 { op, code })
    }
}

fn wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
}

/// True when the current process token is elevated.
pub fn is_elevated() -> bool {
    let mut token = HANDLE::default();
    // SAFETY: `token` is a valid out pointer; the pseudo handle from GetCurrentProcess needs no close.
    if unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) }.is_err() {
        return false;
    }
    let mut elev = TOKEN_ELEVATION::default();
    let mut ret = 0u32;
    // SAFETY: the buffer is a TOKEN_ELEVATION and the length passed is its exact size.
    let ok = unsafe {
        GetTokenInformation(
            token,
            TokenElevation,
            Some(std::ptr::from_mut(&mut elev).cast()),
            size_of::<TOKEN_ELEVATION>() as u32,
            &mut ret,
        )
    }
    .is_ok();
    // SAFETY: `token` was opened above and is closed exactly once.
    let _ = unsafe { CloseHandle(token) };
    ok && elev.TokenIsElevated != 0
}

/// Direction of a temporary block.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Dir {
    Outbound,
    Inbound,
    Both,
}

/// One filter of ours, as reported by the engine.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FilterInfo {
    pub id: u64,
    pub name: String,
    /// The filter permits traffic (fixed permits and allow rules); everything else blocks.
    pub permit: bool,
}

/// Order for the panic removal: `(first, after)`. `first` holds the block filters (block-all and
/// block rules): deleting them can only open the network. `after` holds permits and allow rules:
/// they are deleted only when no block filter survived, otherwise the machine would end up
/// blocked with its DNS/DHCP/loopback permits gone.
pub fn removal_order(filters: &[FilterInfo]) -> (Vec<u64>, Vec<u64>) {
    let mut first = Vec::new();
    let mut after = Vec::new();
    for f in filters {
        if f.permit {
            after.push(f.id);
        } else {
            first.push(f.id);
        }
    }
    (first, after)
}

/// Ids of the filters installed by [`Engine::enter_allow_list`].
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct AllowListIds {
    /// The block-all filters (one per ALE layer). Kept apart so leaving the mode can remove
    /// these FIRST: once they are gone the machine is open again, whatever else fails.
    pub block_all: Vec<u64>,
    /// The fixed permits.
    pub set: Vec<u64>,
    /// One id list per allow rule, in the order the rules were passed in.
    pub rules: Vec<Vec<u64>>,
}

/// `std::fs::canonicalize` on a helper thread with a time limit: a drive letter mapped to a share
/// that no longer answers can block it for a minute or more, and the caller holds the service's
/// controller lock (a stalled `panic` and allow-list revert). The abandoned thread ends on its own
/// when the call finally returns; until then the same path is refused at once, so that retries do
/// not pile up threads.
fn canonicalize_within(
    path: &str,
    limit: std::time::Duration,
) -> Result<std::path::PathBuf, WfpError> {
    let owned = path.to_string();
    answer_within(path, limit, move || std::fs::canonicalize(owned))
}

/// Per path, the lookups that were given up and have not come back yet.
static OVERDUE: Mutex<BTreeMap<String, usize>> = Mutex::new(BTreeMap::new());

fn overdue() -> MutexGuard<'static, BTreeMap<String, usize>> {
    OVERDUE.lock().unwrap_or_else(|e| e.into_inner())
}

/// How one lookup ended up; only touched while the `OVERDUE` lock is held.
#[derive(Default)]
struct Lookup {
    done: AtomicBool,
    given_up: AtomicBool,
}

/// Held by the lookup thread while it works. Dropping it records that the lookup is over, also
/// when it ends in a panic, so that a given-up one cannot keep its path refused.
struct Running {
    path: String,
    lookup: Arc<Lookup>,
}

impl Drop for Running {
    fn drop(&mut self) {
        let mut map = overdue();
        self.lookup.done.store(true, Ordering::SeqCst);
        if self.lookup.given_up.load(Ordering::SeqCst) {
            if let Some(n) = map.get_mut(&self.path) {
                *n = n.saturating_sub(1);
                if *n == 0 {
                    map.remove(&self.path);
                }
            }
        }
    }
}

/// `work`, the lookup of `path`, on a thread of its own and given up after `limit`. Lookups that
/// are merely running at the same time do not disturb each other.
fn answer_within<T: Send + 'static>(
    path: &str,
    limit: std::time::Duration,
    work: impl FnOnce() -> std::io::Result<T> + Send + 'static,
) -> Result<T, WfpError> {
    if overdue().contains_key(path) {
        return Err(WfpError::Path(
            "an earlier lookup of this path has not returned (an unreachable drive?)".into(),
        ));
    }
    let lookup = Arc::new(Lookup::default());
    let running = Running {
        path: path.to_string(),
        lookup: Arc::clone(&lookup),
    };
    let (tx, rx) = std::sync::mpsc::channel();
    std::thread::Builder::new()
        .spawn(move || {
            let running = running;
            let result = work();
            drop(running);
            let _ = tx.send(result);
        })
        .map_err(|e| WfpError::Path(e.to_string()))?;
    match rx.recv_timeout(limit) {
        Ok(r) => r.map_err(|e| WfpError::Path(e.to_string())),
        // The thread ended without an answer: nothing is stuck, the next call may try again.
        Err(RecvTimeoutError::Disconnected) => {
            Err(WfpError::Path("the lookup of the path failed".into()))
        }
        Err(RecvTimeoutError::Timeout) => {
            let mut map = overdue();
            if !lookup.done.load(Ordering::SeqCst) {
                lookup.given_up.store(true, Ordering::SeqCst);
                *map.entry(path.to_string()).or_insert(0) += 1;
            }
            Err(WfpError::Path(format!(
                "the path did not answer within {} s (an unreachable drive?)",
                limit.as_secs()
            )))
        }
    }
}

/// Validate an exe path and require that it is the file's real name (no links, no network
/// paths). Returns the cleaned path.
fn resolve_exe(path: &str) -> Result<String, WfpError> {
    let clean = validate_exe_path(path).map_err(|e| WfpError::Path(e.to_string()))?;
    let canon = canonicalize_within(&clean, std::time::Duration::from_secs(5))?;
    let canon = canon.to_string_lossy();
    let canon = canon.strip_prefix("\\\\?\\").unwrap_or(&canon);
    // ASCII only on purpose: Unicode lowercase would equate names Windows keeps apart
    // (`K.exe` with U+212A and `k.exe`), letting a link through. A rare non-ASCII case mismatch is
    // refused instead; the user types the real spelling.
    if !canon.eq_ignore_ascii_case(&clean) {
        return Err(WfpError::Path(format!(
            "path resolves elsewhere ({canon}); use the real path"
        )));
    }
    Ok(clean)
}

/// Validate and canonicalise an exe path, then resolve its WFP app id.
fn prepare_exe(path: &str) -> Result<(String, AppIdBlob), WfpError> {
    let clean = resolve_exe(path)?;
    let wpath = wide(&clean);
    let mut app_id: *mut FWP_BYTE_BLOB = std::ptr::null_mut();
    // SAFETY: `wpath` is NUL terminated; `app_id` is a valid out pointer.
    let rc =
        unsafe { FwpmGetAppIdFromFileName0(windows::core::PCWSTR(wpath.as_ptr()), &mut app_id) };
    check("FwpmGetAppIdFromFileName0", rc)?;
    Ok((clean, AppIdBlob(app_id)))
}

fn layer_guid(l: PermitLayer) -> GUID {
    match l {
        PermitLayer::ConnectV4 => FWPM_LAYER_ALE_AUTH_CONNECT_V4,
        PermitLayer::ConnectV6 => FWPM_LAYER_ALE_AUTH_CONNECT_V6,
        PermitLayer::RecvAcceptV4 => FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V4,
        PermitLayer::RecvAcceptV6 => FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V6,
    }
}

/// Refuses [`Target::Any`] where a permit would be made: permitting every application would
/// defeat allow-list mode and every block of a lower weight.
fn refuse_permit_for_every_application(target: &Target) -> Result<(), WfpError> {
    if matches!(target, Target::Any) {
        return Err(WfpError::Refused(
            "every application can only be blocked, never allowed",
        ));
    }
    Ok(())
}

const DNS_PORT: u16 = 53;

/// The conditions of a rule for every application, with the remote port narrowed so that it
/// never covers DNS: in block-list mode no fixed permit outranks these filters, and a list that
/// names the resolver in use must not take name lookups away from the whole machine. Two port
/// conditions on one filter are alternatives.
fn without_dns(
    mut conditions: Vec<ScopeCondition>,
    ports: Option<(u16, u16)>,
) -> Vec<ScopeCondition> {
    conditions.retain(|c| !matches!(c, ScopeCondition::RemotePort(..)));
    let (lo, hi) = ports.unwrap_or((0, u16::MAX));
    for (a, b) in [(lo, hi.min(DNS_PORT - 1)), (lo.max(DNS_PORT + 1), hi)] {
        if a <= b {
            conditions.push(ScopeCondition::RemotePort(a, b));
        }
    }
    conditions
}

/// The layers one rule gets a filter on, each with the conditions its scope adds there. Pure.
/// A layer whose family cannot match the scope gets none.
///
/// With `every_app` there is no application condition, so the remote addresses are all that keeps
/// a filter from matching all traffic: it must be a block, the scope must list remote addresses
/// that may be blocked for every application ([`blocklist::refused`]), and a layer is planned ONLY
/// when it got at least one remote address condition. A plan without any layer is refused.
fn plan_filters(
    every_app: bool,
    permit: bool,
    dir: Dir,
    scope: &Scope,
) -> Result<Vec<(PermitLayer, Vec<ScopeCondition>)>, WfpError> {
    if every_app {
        if permit {
            return Err(WfpError::Refused(
                "every application can only be blocked, never allowed",
            ));
        }
        if scope.remote_addr.is_empty() {
            return Err(WfpError::Refused(
                "blocking every application needs remote addresses",
            ));
        }
        if scope
            .remote_addr
            .iter()
            .any(|a| blocklist::refused(a).is_some())
        {
            return Err(WfpError::Refused(
                "an address is too wide or reserved to be blocked for every application",
            ));
        }
    }
    if every_app && dir != Dir::Inbound && scope.remote_port == Some((DNS_PORT, DNS_PORT)) {
        return Err(WfpError::Refused(
            "name lookups (port 53) cannot be blocked for every application",
        ));
    }
    let wanted = |layer: PermitLayer| match layer {
        PermitLayer::ConnectV4 | PermitLayer::ConnectV6 => matches!(dir, Dir::Outbound | Dir::Both),
        PermitLayer::RecvAcceptV4 | PermitLayer::RecvAcceptV6 => {
            matches!(dir, Dir::Inbound | Dir::Both)
        }
    };
    let plan: Vec<_> = PermitLayer::ALL
        .into_iter()
        .filter(|&layer| wanted(layer))
        .filter_map(|layer| {
            let family = if layer.is_v6() {
                Family::V6
            } else {
                Family::V4
            };
            scope_conditions(scope, family).map(|c| (layer, c))
        })
        .map(|(layer, c)| {
            // Outbound only. Name lookups are connections this machine opens; excluding the
            // port on the receive layers would let a listed host in by sending from port 53.
            let outbound = matches!(layer, PermitLayer::ConnectV4 | PermitLayer::ConnectV6);
            if every_app && outbound {
                (layer, without_dns(c, scope.remote_port))
            } else {
                (layer, c)
            }
        })
        // Checked on the conditions themselves, not inferred from the scope.
        .filter(|(_, c)| !every_app || c.iter().any(|c| matches!(c, ScopeCondition::RemoteAddr(_))))
        .collect();
    if every_app && plan.is_empty() {
        return Err(WfpError::Refused(
            "no layer can match these addresses for every application",
        ));
    }
    Ok(plan)
}

/// An open WFP transaction; dropping it without `commit` aborts it, so every early return rolls back.
struct Txn<'a> {
    engine: &'a Engine,
    open: bool,
}

impl<'a> Txn<'a> {
    fn begin(engine: &'a Engine) -> Result<Self, WfpError> {
        // SAFETY: plain call on a valid handle.
        check("FwpmTransactionBegin0", unsafe {
            FwpmTransactionBegin0(engine.handle, 0)
        })?;
        Ok(Self { engine, open: true })
    }

    fn commit(mut self) -> Result<(), WfpError> {
        // Commit ends the transaction whether it succeeds or not, so nothing is left to abort.
        self.open = false;
        // SAFETY: plain call on a valid handle.
        check("FwpmTransactionCommit0", unsafe {
            FwpmTransactionCommit0(self.engine.handle)
        })
    }
}

impl Drop for Txn<'_> {
    fn drop(&mut self) {
        if self.open {
            // SAFETY: plain call on a valid handle; the transaction is rolled back.
            unsafe { FwpmTransactionAbort0(self.engine.handle) };
        }
    }
}

/// Whether a rule's target can be resolved now (the file exists under its real name, and so on).
/// Adds nothing.
pub fn check_target(target: &Target) -> Result<(), WfpError> {
    prepare(target).map(|_| ())
}

pub struct Engine {
    pub(crate) handle: HANDLE,
}

// SAFETY: a WFP engine handle is an RPC handle that the platform documents as usable from any
// thread; `Engine` has no other state. It is Send but deliberately not Sync-shared without a lock.
unsafe impl Send for Engine {}

impl Drop for Engine {
    fn drop(&mut self) {
        // SAFETY: the handle came from FwpmEngineOpen0 and is closed exactly once here.
        unsafe { FwpmEngineClose0(self.handle) };
    }
}

impl Engine {
    /// Session whose objects vanish when this value is dropped or the process exits.
    pub fn open_dynamic() -> Result<Self, WfpError> {
        if !is_elevated() {
            return Err(WfpError::NotElevated);
        }
        let mut session = FWPM_SESSION0 {
            flags: FWPM_SESSION_FLAG_DYNAMIC,
            ..Default::default()
        };
        let name = wide("netgate session");
        session.displayData.name = PWSTR(name.as_ptr().cast_mut());
        let mut handle = HANDLE::default();
        // SAFETY: `session` and `name` outlive the call; `handle` is a valid out pointer.
        let rc = unsafe {
            FwpmEngineOpen0(
                windows::core::PCWSTR::null(),
                RPC_C_AUTHN_DEFAULT,
                None,
                Some(&session),
                &mut handle,
            )
        };
        check("FwpmEngineOpen0", rc)?;
        Ok(Self { handle })
    }

    /// Create our provider and sublayer if they do not exist yet.
    pub fn ensure_provider(&self) -> Result<(), WfpError> {
        let name = wide("netgate");
        let mut provider = FWPM_PROVIDER0 {
            providerKey: PROVIDER_KEY,
            ..Default::default()
        };
        provider.displayData.name = PWSTR(name.as_ptr().cast_mut());
        // SAFETY: `provider` and `name` outlive the call.
        let rc = unsafe { FwpmProviderAdd0(self.handle, &provider, None) };
        if rc != FWP_E_ALREADY_EXISTS {
            check("FwpmProviderAdd0", rc)?;
        }
        let mut sub = FWPM_SUBLAYER0 {
            subLayerKey: SUBLAYER_KEY,
            weight: 0x8000,
            ..Default::default()
        };
        sub.displayData.name = PWSTR(name.as_ptr().cast_mut());
        let mut pkey = PROVIDER_KEY;
        sub.providerKey = &mut pkey;
        // SAFETY: `sub`, `name` and `pkey` outlive the call.
        let rc = unsafe { FwpmSubLayerAdd0(self.handle, &sub, None) };
        if rc != FWP_E_ALREADY_EXISTS {
            check("FwpmSubLayerAdd0", rc)?;
        }
        Ok(())
    }

    /// Block one executable in the given direction(s), narrowed by `scope`. Returns the new filter ids.
    ///
    /// With a default scope both IPv4 and IPv6 layers get a filter. A remote address only gets
    /// filters on the layers of its own family (the other family cannot match it).
    ///
    /// The path is validated lexically, then must equal its own canonical form on disk (this
    /// rejects links, junctions and 8.3 names).
    /// The filters carry the explicit weight [`WEIGHT_BLOCK_RULE`].
    pub fn block_exe(&self, path: &str, dir: Dir, scope: &Scope) -> Result<Vec<u64>, WfpError> {
        self.block(&Target::Exe(path.to_string()), dir, scope)
    }

    /// Block an exe, a service or a package; see [`Engine::block_exe`] for the rules.
    ///
    /// [`Target::Any`] blocks for every application and is refused unless the scope lists remote
    /// addresses that are safe to block that way; only layers of their families get a filter.
    pub fn block(&self, target: &Target, dir: Dir, scope: &Scope) -> Result<Vec<u64>, WfpError> {
        // Refuse before the engine is touched at all.
        plan_filters(matches!(target, Target::Any), false, dir, scope)?;
        let (clean, app) = prepare(target)?;
        // After a panic our sublayer and provider are gone; recreate them (cheap, idempotent).
        self.ensure_provider()?;
        let txn = Txn::begin(self)?;
        let ids = self.add_app_filters(
            "block",
            &clean,
            &app,
            dir,
            scope,
            FWP_ACTION_BLOCK,
            WEIGHT_BLOCK_RULE,
        )?;
        txn.commit()?;
        Ok(ids)
    }

    /// Permit an exe, a service or a package (an allow rule). Only meaningful while block-all is
    /// installed, see [`Engine::enter_allow_list`]. Same path checks and scope handling as
    /// [`Engine::block_exe`]; the filters carry the explicit weight [`WEIGHT_ALLOW_RULE`].
    /// [`Target::Any`] is refused.
    pub fn allow(&self, target: &Target, dir: Dir, scope: &Scope) -> Result<Vec<u64>, WfpError> {
        refuse_permit_for_every_application(target)?;
        let (clean, app) = prepare(target)?;
        self.ensure_provider()?;
        let txn = Txn::begin(self)?;
        let ids = self.add_app_filters(
            "allow",
            &clean,
            &app,
            dir,
            scope,
            FWP_ACTION_PERMIT,
            WEIGHT_ALLOW_RULE,
        )?;
        txn.commit()?;
        Ok(ids)
    }

    /// Install allow-list mode in ONE transaction: block-all at the four ALE layers, the fixed
    /// permits ([`netgate_core::fixed_permits`]) and one permit per allow rule. Any error aborts
    /// the transaction, so either everything is installed or nothing is. The caller must keep the
    /// returned ids and pass them to [`Engine::remove_filter_if_exists`] to leave the mode.
    ///
    /// Makes sure our provider and sublayer exist first (after a panic they were deleted).
    /// A rule with [`Target::Any`] is refused before anything is touched.
    pub fn enter_allow_list(
        &self,
        allow_rules: &[(Target, Dir, Scope)],
    ) -> Result<AllowListIds, WfpError> {
        let permits = fixed_permits();
        if permits.is_empty() {
            // Block-all without any permit would cut the machine off: refuse.
            return Err(WfpError::Path("no fixed permits defined".into()));
        }
        for (target, _, _) in allow_rules {
            refuse_permit_for_every_application(target)?;
        }
        self.ensure_provider()?;
        // Resolve every app id BEFORE the transaction; each blob is freed when `apps` drops, which
        // is after the commit (or abort) below.
        let mut apps = Vec::with_capacity(allow_rules.len());
        for (target, dir, scope) in allow_rules {
            let (clean, app) = prepare(target)?;
            apps.push((clean, app, *dir, scope));
        }
        let txn = Txn::begin(self)?;
        let mut set = Vec::new();
        let mut block_all = Vec::new();
        let block_all_name = wide("netgate allow-list block-all");
        for layer in PermitLayer::ALL {
            block_all.push(self.add_filter(
                &block_all_name,
                layer_guid(layer),
                &mut [],
                FWP_ACTION_BLOCK,
                WEIGHT_BLOCK_ALL,
            )?);
        }
        for p in &permits {
            set.push(self.add_permit(p)?);
        }
        let mut rules = Vec::with_capacity(apps.len());
        for (clean, app, dir, scope) in &apps {
            rules.push(self.add_app_filters(
                "allow",
                clean,
                app,
                *dir,
                scope,
                FWP_ACTION_PERMIT,
                WEIGHT_ALLOW_RULE,
            )?);
        }
        txn.commit()?;
        Ok(AllowListIds {
            block_all,
            set,
            rules,
        })
    }

    /// One fixed permit. Every condition value is stored inline in the condition (no pointers), so
    /// `conds` is the only thing that has to outlive the add call, and it does.
    fn add_permit(&self, p: &FixedPermit) -> Result<u64, WfpError> {
        let name = wide(&format!("netgate permit {}", p.name));
        let mut conds: Vec<FWPM_FILTER_CONDITION0> = Vec::with_capacity(4);
        if p.loopback {
            let mut c = FWPM_FILTER_CONDITION0 {
                fieldKey: FWPM_CONDITION_FLAGS,
                matchType: FWP_MATCH_FLAGS_ALL_SET,
                ..Default::default()
            };
            c.conditionValue.r#type = FWP_UINT32;
            c.conditionValue.Anonymous.uint32 = FWP_CONDITION_FLAG_IS_LOOPBACK;
            conds.push(c);
        }
        if let Some(proto) = p.protocol {
            let mut c = FWPM_FILTER_CONDITION0 {
                fieldKey: FWPM_CONDITION_IP_PROTOCOL,
                matchType: FWP_MATCH_EQUAL,
                ..Default::default()
            };
            c.conditionValue.r#type = FWP_UINT8;
            c.conditionValue.Anonymous.uint8 = proto;
            conds.push(c);
        }
        for (key, port) in [
            (FWPM_CONDITION_IP_REMOTE_PORT, p.remote_port),
            (FWPM_CONDITION_IP_LOCAL_PORT, p.local_port),
        ] {
            if let Some(port) = port {
                let mut c = FWPM_FILTER_CONDITION0 {
                    fieldKey: key,
                    matchType: FWP_MATCH_EQUAL,
                    ..Default::default()
                };
                c.conditionValue.r#type = FWP_UINT16;
                c.conditionValue.Anonymous.uint16 = port;
                conds.push(c);
            }
        }
        if conds.is_empty() {
            // An unconditional permit would defeat block-all.
            return Err(WfpError::Path(format!(
                "permit {} has no condition",
                p.name
            )));
        }
        self.add_filter(
            &name,
            layer_guid(p.layer),
            &mut conds,
            FWP_ACTION_PERMIT,
            WEIGHT_FIXED_PERMIT,
        )
    }

    /// Add the filters of one application rule (one per layer allowed by `dir` and `scope`) with
    /// the given action and weight. Runs inside the caller's transaction: on error the caller
    /// aborts it.
    #[allow(clippy::too_many_arguments)] // one private helper shared by block and allow paths
    fn add_app_filters(
        &self,
        kind: &str,
        clean: &str,
        app: &Prepared,
        dir: Dir,
        scope: &Scope,
        action: FWP_ACTION_TYPE,
        weight: u8,
    ) -> Result<Vec<u64>, WfpError> {
        // Decide the layers and their conditions before touching the engine. Whether there is an
        // application condition comes from `app` itself, the very thing that goes into the filter.
        let plan = plan_filters(
            app.condition().is_none(),
            action == FWP_ACTION_PERMIT,
            dir,
            scope,
        )?;
        let name = wide(&format!("netgate {kind} {clean}"));
        let mut ids = Vec::new();
        for (layer, extra) in plan {
            // Everything a condition points at lives in these locals (or in `app`) until the end
            // of this iteration, i.e. past FwpmFilterAdd0 (inside `add_filter`). The storage
            // vectors are reserved for the most any scope condition can need (two ends of a
            // range) before the first push, so a push never reallocates and a pointer taken to
            // an element stays valid. They are declared before `conds`, which is fully built
            // (capacity reserved, no push after) before its pointer is taken.
            let room = extra.len() * 2 + 1;
            let mut ranges: Vec<FWP_RANGE0> = Vec::with_capacity(room);
            let mut addr6: Vec<FWP_BYTE_ARRAY16> = Vec::with_capacity(room);
            let mut mask4: Vec<FWP_V4_ADDR_AND_MASK> = Vec::with_capacity(room);
            let mut mask6: Vec<FWP_V6_ADDR_AND_MASK> = Vec::with_capacity(room);
            let mut conds: Vec<FWPM_FILTER_CONDITION0> = Vec::with_capacity(extra.len() + 1);
            conds.extend(app.condition());
            for c in &extra {
                conds.push(scope_condition(
                    c,
                    &mut ranges,
                    &mut addr6,
                    &mut mask4,
                    &mut mask6,
                ));
            }
            ids.push(self.add_filter(&name, layer_guid(layer), &mut conds, action, weight)?);
        }
        Ok(ids)
    }

    /// The single place that calls `FwpmFilterAdd0`. Adds one filter of our provider and sublayer
    /// with an explicit `FWP_UINT8` weight. The caller keeps whatever the conditions point at
    /// (app id blob, range, address) alive for the duration of this call; `name`, `conds` and the
    /// provider key are borrowed or local here, so they outlive the call by construction.
    fn add_filter(
        &self,
        name: &[u16],
        layer: GUID,
        conds: &mut [FWPM_FILTER_CONDITION0],
        action: FWP_ACTION_TYPE,
        weight: u8,
    ) -> Result<u64, WfpError> {
        let n_conds =
            u32::try_from(conds.len()).map_err(|_| WfpError::Path("too many conditions".into()))?;
        let mut pkey = PROVIDER_KEY;
        // SAFETY: an all-zero FWPM_FILTER0 is the documented "empty" initial state.
        let mut filter: FWPM_FILTER0 = unsafe { zeroed() };
        filter.displayData.name = PWSTR(name.as_ptr().cast_mut());
        filter.providerKey = &mut pkey;
        filter.layerKey = layer;
        filter.subLayerKey = SUBLAYER_KEY;
        filter.weight.r#type = FWP_UINT8;
        filter.weight.Anonymous.uint8 = weight;
        filter.numFilterConditions = n_conds;
        // No conditions (block-all): leave the pointer null instead of a dangling one.
        filter.filterCondition = if conds.is_empty() {
            std::ptr::null_mut()
        } else {
            conds.as_mut_ptr()
        };
        filter.action.r#type = action;
        let mut id = 0u64;
        // SAFETY: `name`, `pkey` and `conds` outlive the call (parameters or locals of this
        // function); the pointers inside the conditions are kept alive by the caller, see the
        // function comment. WFP copies everything during the call.
        let rc = unsafe { FwpmFilterAdd0(self.handle, &filter, None, Some(&mut id)) };
        check("FwpmFilterAdd0", rc)?;
        Ok(id)
    }

    /// Delete one filter by id; an id that no longer exists counts as success. Used to leave
    /// allow-list mode, which must work even when part of it is already gone.
    pub fn remove_filter_if_exists(&self, id: u64) -> Result<(), WfpError> {
        // SAFETY: plain call on a valid handle.
        let rc = unsafe { FwpmFilterDeleteById0(self.handle, id) };
        if rc == FWP_E_FILTER_NOT_FOUND {
            return Ok(());
        }
        check("FwpmFilterDeleteById0", rc)
    }

    /// All filters that belong to our provider.
    pub fn list_filters(&self) -> Result<Vec<FilterInfo>, WfpError> {
        // No template: a template with a provider key but no layer key is rejected by the engine
        // (FWP_E_LAYER_NOT_FOUND, found by the E2E run). Enumerate everything and keep only the
        // filters whose provider key is OURS, so other providers' filters are never listed, let
        // alone deleted by `remove_all`.
        let mut eh = HANDLE::default();
        // SAFETY: a null template is allowed (all filters); `eh` is a valid out pointer.
        check("FwpmFilterCreateEnumHandle0", unsafe {
            FwpmFilterCreateEnumHandle0(self.handle, None, &mut eh)
        })?;
        let mut out = Vec::new();
        let mut err = None;
        loop {
            let mut entries: *mut *mut FWPM_FILTER0 = std::ptr::null_mut();
            let mut n = 0u32;
            // SAFETY: valid enum handle and out pointers.
            let rc = unsafe { FwpmFilterEnum0(self.handle, eh, 100, &mut entries, &mut n) };
            if let Err(e) = check("FwpmFilterEnum0", rc) {
                err = Some(e);
                break;
            }
            if n == 0 {
                break;
            }
            // SAFETY: WFP returned `n` valid entry pointers in `entries`.
            let slice = unsafe { std::slice::from_raw_parts(entries, n as usize) };
            for &f in slice {
                // SAFETY: each entry pointer is valid until FwpmFreeMemory0 below.
                let f = unsafe { &*f };
                // SAFETY: when non-null, `providerKey` points at a GUID owned by this entry.
                let ours = !f.providerKey.is_null() && unsafe { *f.providerKey } == PROVIDER_KEY;
                if !ours {
                    continue;
                }
                let name = if f.displayData.name.is_null() {
                    String::new()
                } else {
                    // SAFETY: WFP stores a NUL terminated wide string.
                    unsafe { f.displayData.name.to_string() }.unwrap_or_default()
                };
                // The action type is what decides traffic and is always reported back; the
                // weight is not relied on here.
                let permit = f.action.r#type == FWP_ACTION_PERMIT;
                out.push(FilterInfo {
                    id: f.filterId,
                    name,
                    permit,
                });
            }
            // SAFETY: `entries` was allocated by WFP and is freed once, after the last use.
            unsafe { FwpmFreeMemory0(std::ptr::from_mut(&mut entries).cast()) };
        }
        // SAFETY: `eh` is a valid enum handle destroyed exactly once.
        unsafe { FwpmFilterDestroyEnumHandle0(self.handle, eh) };
        match err {
            Some(e) => Err(e),
            None => Ok(out),
        }
    }

    /// Delete every listed filter, going on after a failure; returns how many were removed, or
    /// the first error once all of them have been tried.
    fn remove_each(&self, ids: &[u64]) -> Result<usize, WfpError> {
        let mut removed = 0usize;
        let mut first_err = None;
        for id in ids {
            // A filter that vanished since the enumeration counts as removed.
            match self.remove_filter_if_exists(*id) {
                Ok(()) => removed += 1,
                Err(e) => {
                    first_err.get_or_insert(e);
                }
            }
        }
        match first_err {
            Some(e) => Err(e),
            None => Ok(removed),
        }
    }

    /// Panic button: delete every filter of ours, then our sublayer and provider.
    /// Returns the number of filters removed. Objects of other providers are never touched.
    pub fn remove_all(&self) -> Result<usize, WfpError> {
        let filters = self.list_filters()?;
        let (first, after) = removal_order(&filters);
        // Block filters first, and keep going after a failure: leaving a block filter behind
        // because an unrelated delete failed is the worst outcome, so every one gets its chance.
        let mut removed = self.remove_each(&first)?;
        // Permits and allow rules only once every block filter is gone (the `?` above): with a
        // surviving block-all they are the machine's only way to DNS, DHCP and loopback.
        removed += self.remove_each(&after)?;
        // Sublayer and provider may not exist; that is fine.
        // SAFETY: plain calls with pointers to constants that outlive them.
        unsafe {
            FwpmSubLayerDeleteByKey0(self.handle, &SUBLAYER_KEY);
            FwpmProviderDeleteByKey0(self.handle, &PROVIDER_KEY);
        }
        Ok(removed)
    }
}

/// A 16 byte WFP address value.
fn v6_value(a: std::net::Ipv6Addr) -> FWP_BYTE_ARRAY16 {
    FWP_BYTE_ARRAY16 {
        byteArray16: a.octets(),
    }
}

/// A port condition: one value, or an inclusive range stored in `ranges`.
fn port_condition(
    cond: &mut FWPM_FILTER_CONDITION0,
    key: GUID,
    lo: u16,
    hi: u16,
    ranges: &mut Vec<FWP_RANGE0>,
) {
    cond.fieldKey = key;
    if lo == hi {
        cond.conditionValue.r#type = FWP_UINT16;
        cond.conditionValue.Anonymous.uint16 = lo;
    } else {
        let mut r = FWP_RANGE0::default();
        r.valueLow.r#type = FWP_UINT16;
        r.valueLow.Anonymous.uint16 = lo;
        r.valueHigh.r#type = FWP_UINT16;
        r.valueHigh.Anonymous.uint16 = hi;
        ranges.push(r);
        cond.matchType = FWP_MATCH_RANGE;
        cond.conditionValue.r#type = FWP_RANGE_TYPE;
        cond.conditionValue.Anonymous.rangeValue = ranges
            .last_mut()
            .map_or(std::ptr::null_mut(), std::ptr::from_mut);
    }
}

/// One scope condition as a WFP condition. Values that WFP reads through a pointer are pushed
/// into the caller's storage vectors, which were reserved large enough that they never
/// reallocate; the pointer to the element just pushed therefore stays valid for the filter add.
fn scope_condition(
    c: &ScopeCondition,
    ranges: &mut Vec<FWP_RANGE0>,
    addr6: &mut Vec<FWP_BYTE_ARRAY16>,
    mask4: &mut Vec<FWP_V4_ADDR_AND_MASK>,
    mask6: &mut Vec<FWP_V6_ADDR_AND_MASK>,
) -> FWPM_FILTER_CONDITION0 {
    let mut cond = FWPM_FILTER_CONDITION0 {
        matchType: FWP_MATCH_EQUAL,
        ..Default::default()
    };
    match *c {
        ScopeCondition::Protocol(p) => {
            cond.fieldKey = FWPM_CONDITION_IP_PROTOCOL;
            cond.conditionValue.r#type = FWP_UINT8;
            cond.conditionValue.Anonymous.uint8 = p;
        }
        ScopeCondition::RemotePort(lo, hi) => {
            port_condition(&mut cond, FWPM_CONDITION_IP_REMOTE_PORT, lo, hi, ranges)
        }
        ScopeCondition::LocalPort(lo, hi) => {
            port_condition(&mut cond, FWPM_CONDITION_IP_LOCAL_PORT, lo, hi, ranges)
        }
        ScopeCondition::RemoteAddr(a) => addr_condition(
            &mut cond,
            FWPM_CONDITION_IP_REMOTE_ADDRESS,
            a,
            ranges,
            addr6,
            mask4,
            mask6,
        ),
        ScopeCondition::LocalAddr(a) => addr_condition(
            &mut cond,
            FWPM_CONDITION_IP_LOCAL_ADDRESS,
            a,
            ranges,
            addr6,
            mask4,
            mask6,
        ),
    }
    cond
}

fn addr_condition(
    cond: &mut FWPM_FILTER_CONDITION0,
    key: GUID,
    a: AddrSpec,
    ranges: &mut Vec<FWP_RANGE0>,
    addr6: &mut Vec<FWP_BYTE_ARRAY16>,
    mask4: &mut Vec<FWP_V4_ADDR_AND_MASK>,
    mask6: &mut Vec<FWP_V6_ADDR_AND_MASK>,
) {
    cond.fieldKey = key;
    match a {
        // WFP wants IPv4 addresses as a host byte order integer.
        AddrSpec::Single(IpAddr::V4(a)) => {
            cond.conditionValue.r#type = FWP_UINT32;
            cond.conditionValue.Anonymous.uint32 = u32::from(a);
        }
        AddrSpec::Single(IpAddr::V6(a)) => {
            addr6.push(v6_value(a));
            cond.conditionValue.r#type = FWP_BYTE_ARRAY16_TYPE;
            cond.conditionValue.Anonymous.byteArray16 = addr6
                .last_mut()
                .map_or(std::ptr::null_mut(), std::ptr::from_mut);
        }
        AddrSpec::Cidr(IpAddr::V4(n), prefix) => {
            mask4.push(FWP_V4_ADDR_AND_MASK {
                addr: u32::from(n),
                mask: if prefix == 0 {
                    0
                } else {
                    u32::MAX << (32 - u32::from(prefix))
                },
            });
            cond.conditionValue.r#type = FWP_V4_ADDR_MASK;
            cond.conditionValue.Anonymous.v4AddrMask = mask4
                .last_mut()
                .map_or(std::ptr::null_mut(), std::ptr::from_mut);
        }
        AddrSpec::Cidr(IpAddr::V6(n), prefix) => {
            mask6.push(FWP_V6_ADDR_AND_MASK {
                addr: n.octets(),
                prefixLength: prefix,
            });
            cond.conditionValue.r#type = FWP_V6_ADDR_MASK;
            cond.conditionValue.Anonymous.v6AddrMask = mask6
                .last_mut()
                .map_or(std::ptr::null_mut(), std::ptr::from_mut);
        }
        AddrSpec::Range(IpAddr::V4(lo), IpAddr::V4(hi)) => {
            let mut r = FWP_RANGE0::default();
            r.valueLow.r#type = FWP_UINT32;
            r.valueLow.Anonymous.uint32 = u32::from(lo);
            r.valueHigh.r#type = FWP_UINT32;
            r.valueHigh.Anonymous.uint32 = u32::from(hi);
            ranges.push(r);
            cond.matchType = FWP_MATCH_RANGE;
            cond.conditionValue.r#type = FWP_RANGE_TYPE;
            cond.conditionValue.Anonymous.rangeValue = ranges
                .last_mut()
                .map_or(std::ptr::null_mut(), std::ptr::from_mut);
        }
        AddrSpec::Range(IpAddr::V6(lo), IpAddr::V6(hi)) => {
            addr6.push(v6_value(lo));
            let lo_ptr = addr6
                .last_mut()
                .map_or(std::ptr::null_mut(), std::ptr::from_mut);
            addr6.push(v6_value(hi));
            let hi_ptr = addr6
                .last_mut()
                .map_or(std::ptr::null_mut(), std::ptr::from_mut);
            let mut r = FWP_RANGE0::default();
            r.valueLow.r#type = FWP_BYTE_ARRAY16_TYPE;
            r.valueLow.Anonymous.byteArray16 = lo_ptr;
            r.valueHigh.r#type = FWP_BYTE_ARRAY16_TYPE;
            r.valueHigh.Anonymous.byteArray16 = hi_ptr;
            ranges.push(r);
            cond.matchType = FWP_MATCH_RANGE;
            cond.conditionValue.r#type = FWP_RANGE_TYPE;
            cond.conditionValue.Anonymous.rangeValue = ranges
                .last_mut()
                .map_or(std::ptr::null_mut(), std::ptr::from_mut);
        }
        // Unreachable: `Rule::validate` re-parses every entry, which refuses mixed families.
        AddrSpec::Range(..) => {
            cond.conditionValue.r#type = FWP_UINT32;
            cond.conditionValue.Anonymous.uint32 = 0;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_rule_for_every_application_never_covers_port_53() {
        let mut scope = Scope {
            remote_addr: vec!["8.8.8.8".parse().unwrap()],
            ..Scope::default()
        };
        let ports = |s: &Scope| -> Vec<(u16, u16)> {
            let plan = plan_filters(true, false, Dir::Outbound, s).unwrap();
            plan[0]
                .1
                .iter()
                .filter_map(|c| match c {
                    ScopeCondition::RemotePort(a, b) => Some((*a, *b)),
                    _ => None,
                })
                .collect()
        };
        assert_eq!(ports(&scope), vec![(0, 52), (54, 65535)]);
        scope.protocol = netgate_core::Protocol::Udp;
        scope.remote_port = Some((50, 60));
        assert_eq!(ports(&scope), vec![(50, 52), (54, 60)]);
        scope.remote_port = Some((53, 54));
        assert_eq!(ports(&scope), vec![(54, 54)]);
        scope.remote_port = Some((53, 53));
        assert!(plan_filters(true, false, Dir::Outbound, &scope).is_err());
        assert!(plan_filters(true, false, Dir::Both, &scope).is_err());
        assert!(plan_filters(true, false, Dir::Inbound, &scope).is_ok());
        // A rule of one program may block it.
        assert!(plan_filters(false, false, Dir::Outbound, &scope).is_ok());
    }

    fn f(id: u64, permit: bool) -> FilterInfo {
        FilterInfo {
            id,
            name: String::new(),
            permit,
        }
    }

    #[test]
    fn panic_removes_blocks_before_permits() {
        let all = [
            f(1, true),
            f(2, false),
            f(3, true),
            f(4, false),
            f(5, false),
        ];
        let (first, after) = removal_order(&all);
        assert_eq!(first, vec![2, 4, 5]);
        assert_eq!(after, vec![1, 3]);
    }

    fn remote(addrs: &[&str]) -> Scope {
        Scope {
            remote_addr: addrs.iter().map(|a| a.parse().unwrap()).collect(),
            ..Scope::default()
        }
    }

    fn layers(plan: &[(PermitLayer, Vec<ScopeCondition>)]) -> Vec<PermitLayer> {
        plan.iter().map(|(l, _)| *l).collect()
    }

    #[test]
    fn every_application_is_never_planned_without_a_remote_address() {
        use netgate_core::Protocol;
        // Whatever else narrows the scope, without remote addresses it is refused.
        let narrowed = Scope {
            protocol: Protocol::Tcp,
            remote_port: Some((443, 443)),
            local_addr: vec!["1.2.3.4".parse().unwrap()],
            ..Scope::default()
        };
        for scope in [Scope::default(), narrowed] {
            for dir in [Dir::Outbound, Dir::Inbound, Dir::Both] {
                let got = plan_filters(true, false, dir, &scope);
                assert!(matches!(got, Err(WfpError::Refused(_))), "{got:?}");
            }
        }
    }

    #[test]
    fn every_application_is_never_permitted_nor_blocked_from_unsafe_addresses() {
        let got = plan_filters(true, true, Dir::Both, &remote(&["1.2.3.4"]));
        assert!(matches!(got, Err(WfpError::Refused(_))), "{got:?}");
        for bad in ["0.0.0.0/0", "::/0", "192.168.1.1", "127.0.0.1", "fe80::1"] {
            let got = plan_filters(true, false, Dir::Both, &remote(&["1.2.3.4", bad]));
            assert!(matches!(got, Err(WfpError::Refused(_))), "{bad}: {got:?}");
        }
    }

    #[test]
    fn every_application_gets_filters_only_on_layers_with_a_remote_address() {
        use PermitLayer::*;
        let v4 = plan_filters(true, false, Dir::Both, &remote(&["1.2.3.4"])).unwrap();
        assert_eq!(layers(&v4), vec![ConnectV4, RecvAcceptV4]);
        let v6 = plan_filters(true, false, Dir::Outbound, &remote(&["2001:db8::1"])).unwrap();
        assert_eq!(layers(&v6), vec![ConnectV6]);
        let both = remote(&["1.2.3.0/24", "2001:db8::/32"]);
        let both = plan_filters(true, false, Dir::Both, &both).unwrap();
        assert_eq!(layers(&both), PermitLayer::ALL.to_vec());
        for (layer, conds) in &both {
            let family = |a: &netgate_core::AddrSpec| a.is_v4() != layer.is_v6();
            let good = match layer {
                ConnectV4 | ConnectV6 => matches!(
                    &conds[..],
                    [
                        ScopeCondition::RemoteAddr(a),
                        ScopeCondition::RemotePort(0, 52),
                        ScopeCondition::RemotePort(54, u16::MAX)
                    ] if family(a)
                ),
                // Inbound: the address alone, whatever port the other side sends from.
                RecvAcceptV4 | RecvAcceptV6 => {
                    matches!(&conds[..], [ScopeCondition::RemoteAddr(a)] if family(a))
                }
            };
            assert!(good, "{layer:?}: {conds:?}");
        }
        // A local address of the other family leaves no layer at all: refused, not ignored.
        let mut none = remote(&["1.2.3.4"]);
        none.local_addr = vec!["2001:db8::2".parse().unwrap()];
        let got = plan_filters(true, false, Dir::Both, &none);
        assert!(matches!(got, Err(WfpError::Refused(_))), "{got:?}");
    }

    #[test]
    fn one_application_is_planned_on_both_families_without_addresses() {
        use PermitLayer::*;
        for permit in [false, true] {
            let all = plan_filters(false, permit, Dir::Both, &Scope::default()).unwrap();
            assert_eq!(layers(&all), PermitLayer::ALL.to_vec());
        }
        let inbound = plan_filters(false, false, Dir::Inbound, &Scope::default()).unwrap();
        assert_eq!(layers(&inbound), vec![RecvAcceptV4, RecvAcceptV6]);
    }

    #[test]
    fn permits_for_every_application_are_refused_by_target() {
        let got = refuse_permit_for_every_application(&Target::Any);
        assert!(matches!(got, Err(WfpError::Refused(_))), "{got:?}");
        assert!(refuse_permit_for_every_application(&Target::Service("x".into())).is_ok());
    }

    #[test]
    fn canonicalize_within_answers_for_a_real_path_and_reports_a_missing_one() {
        let ok = canonicalize_within(
            r"C:\Windows\System32\cmd.exe",
            std::time::Duration::from_secs(5),
        );
        assert!(ok.is_ok(), "{ok:?}");
        let missing = canonicalize_within(
            r"C:\definitely\not\here.exe",
            std::time::Duration::from_secs(5),
        );
        assert!(matches!(missing, Err(WfpError::Path(_))));
    }

    #[test]
    fn a_lookup_that_hangs_is_not_started_again_until_it_returns() {
        let path = r"C:\held\lookup.exe";
        let long = std::time::Duration::from_secs(5);
        let (release, held) = std::sync::mpsc::channel::<()>();
        let first = answer_within(path, std::time::Duration::from_millis(50), move || {
            let _ = held.recv();
            Ok(1)
        });
        assert!(first.unwrap_err().to_string().contains("did not answer"));
        let (ran, never) = std::sync::mpsc::channel::<()>();
        let second = answer_within(path, long, move || {
            let _ = ran.send(());
            Ok(2)
        });
        assert!(second.unwrap_err().to_string().contains("has not returned"));
        // Refused without running: the closure was dropped, not called.
        assert!(never.recv().is_err());
        // Another path is not affected.
        assert_eq!(
            answer_within(r"C:\held\other.exe", long, || Ok(3)).unwrap(),
            3
        );
        release.send(()).unwrap();
        // Once it came back the path is looked up again.
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(30);
        let again = loop {
            let got = answer_within(path, long, || Ok(4));
            if got.is_ok() || std::time::Instant::now() > deadline {
                break got;
            }
            std::thread::yield_now();
        };
        assert_eq!(again.unwrap(), 4);
    }

    #[test]
    fn a_lookup_that_panics_does_not_leave_its_path_refused() {
        let path = r"C:\panicking\lookup.exe";
        let long = std::time::Duration::from_secs(30);
        // `resume_unwind` unwinds like a panic but does not print one into the test output.
        let failed = answer_within::<u8>(path, long, || std::panic::resume_unwind(Box::new(())));
        assert!(failed.unwrap_err().to_string().contains("failed"));
        assert_eq!(answer_within(path, long, || Ok(1)).unwrap(), 1);
        // The same after it was given up.
        let (release, held) = std::sync::mpsc::channel::<()>();
        let short = std::time::Duration::from_millis(50);
        let given_up = answer_within::<u8>(path, short, move || {
            let _ = held.recv();
            std::panic::resume_unwind(Box::new(()))
        });
        assert!(given_up.unwrap_err().to_string().contains("did not answer"));
        release.send(()).unwrap();
        let deadline = std::time::Instant::now() + long;
        let again = loop {
            let got = answer_within(path, long, || Ok(2));
            if got.is_ok() || std::time::Instant::now() > deadline {
                break got;
            }
            std::thread::yield_now();
        };
        assert_eq!(again.unwrap(), 2);
    }

    #[test]
    fn healthy_lookups_of_one_path_at_the_same_time_are_not_refused() {
        let path = r"C:\twice\lookup.exe";
        let long = std::time::Duration::from_secs(30);
        let (release, held) = std::sync::mpsc::channel::<()>();
        let (started, running) = std::sync::mpsc::channel::<()>();
        let first = std::thread::spawn(move || {
            answer_within(path, long, move || {
                let _ = started.send(());
                let _ = held.recv();
                Ok(1)
            })
        });
        running.recv().unwrap();
        assert_eq!(answer_within(path, long, || Ok(2)).unwrap(), 2);
        release.send(()).unwrap();
        assert_eq!(first.join().unwrap().unwrap(), 1);
    }
}
