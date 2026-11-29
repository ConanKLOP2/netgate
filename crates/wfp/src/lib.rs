//! Thin unsafe layer over the Windows Filtering Platform.
//!
//! Safety design (see `docs/DESIGN.md`):
//! * every object belongs to our own provider and sublayer, so removal never touches others;
//! * [`Engine::open_dynamic`] opens a *dynamic* session: everything added through it disappears
//!   when the handle closes or the process dies, which is what experiments use;
//! * [`Engine::remove_all`] is the panic button.
//!
//! Every `unsafe` block carries a `SAFETY:` comment.
#![cfg(windows)]

pub mod events;
use netgate_core::{scope_conditions, validate_exe_path, Family, Scope, ScopeCondition};
use std::fmt;
use std::mem::zeroed;
use std::net::IpAddr;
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

#[derive(Debug)]
pub enum WfpError {
    NotElevated,
    Path(String),
    Win32 { op: &'static str, code: u32 },
}

impl fmt::Display for WfpError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NotElevated => write!(f, "administrator rights are required (run elevated)"),
            Self::Path(m) => write!(f, "invalid path: {m}"),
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
    fn open(dynamic: bool) -> Result<Self, WfpError> {
        if !is_elevated() {
            return Err(WfpError::NotElevated);
        }
        let mut session: FWPM_SESSION0 = FWPM_SESSION0::default();
        if dynamic {
            session.flags = FWPM_SESSION_FLAG_DYNAMIC;
        }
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

    /// Session whose objects vanish when this value is dropped or the process exits.
    pub fn open_dynamic() -> Result<Self, WfpError> {
        Self::open(true)
    }

    /// Normal session, for listing and for the panic button.
    pub fn open_standard() -> Result<Self, WfpError> {
        Self::open(false)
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
    /// rejects links, junctions and 8.3 names). Use with [`Engine::open_dynamic`] for experiments.
    pub fn block_exe(&self, path: &str, dir: Dir, scope: &Scope) -> Result<Vec<u64>, WfpError> {
        let clean = validate_exe_path(path).map_err(|e| WfpError::Path(e.to_string()))?;
        let canon = std::fs::canonicalize(&clean).map_err(|e| WfpError::Path(e.to_string()))?;
        let canon = canon.to_string_lossy();
        let canon = canon.strip_prefix("\\\\?\\").unwrap_or(&canon);
        if !canon.eq_ignore_ascii_case(&clean) {
            return Err(WfpError::Path(format!(
                "path resolves elsewhere ({canon}); use the real path"
            )));
        }

        let wpath = wide(&clean);
        let mut app_id: *mut FWP_BYTE_BLOB = std::ptr::null_mut();
        // SAFETY: `wpath` is NUL terminated; `app_id` is a valid out pointer.
        let rc = unsafe {
            FwpmGetAppIdFromFileName0(windows::core::PCWSTR(wpath.as_ptr()), &mut app_id)
        };
        check("FwpmGetAppIdFromFileName0", rc)?;
        let result = self.add_block_filters(&clean, app_id, dir, scope);
        // SAFETY: `app_id` was allocated by WFP and is freed exactly once, after the last use.
        unsafe { FwpmFreeMemory0(std::ptr::from_mut(&mut app_id).cast()) };
        result
    }

    fn add_block_filters(
        &self,
        clean: &str,
        app_id: *mut FWP_BYTE_BLOB,
        dir: Dir,
        scope: &Scope,
    ) -> Result<Vec<u64>, WfpError> {
        let mut layers = Vec::new();
        if matches!(dir, Dir::Outbound | Dir::Both) {
            layers.push((FWPM_LAYER_ALE_AUTH_CONNECT_V4, Family::V4));
            layers.push((FWPM_LAYER_ALE_AUTH_CONNECT_V6, Family::V6));
        }
        if matches!(dir, Dir::Inbound | Dir::Both) {
            layers.push((FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V4, Family::V4));
            layers.push((FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V6, Family::V6));
        }
        // Decide the conditions per layer before touching the engine; a layer whose family cannot
        // match the scope gets no filter. Empty means nothing to add (cannot happen for a valid
        // scope, but never open a transaction for nothing).
        let layers: Vec<_> = layers
            .into_iter()
            .filter_map(|(layer, fam)| scope_conditions(scope, fam).map(|c| (layer, c)))
            .collect();
        if layers.is_empty() {
            return Ok(Vec::new());
        }
        let name = wide(&format!("netgate block {clean}"));
        let mut ids = Vec::new();
        // One transaction: either all layers are added or none.
        // SAFETY: plain call on a valid handle.
        check("FwpmTransactionBegin0", unsafe {
            FwpmTransactionBegin0(self.handle, 0)
        })?;
        for (layer, extra) in layers {
            // Everything a condition points at lives in these locals (or in `app_id`) until the end
            // of this iteration, i.e. past FwpmFilterAdd0. They are declared before `conds`, never
            // moved after a pointer to them is taken, and `conds` is fully built (capacity reserved,
            // no push after) before its pointer is taken, so nothing reallocates.
            let mut range = FWP_RANGE0::default();
            let mut addr6 = FWP_BYTE_ARRAY16::default();
            let mut conds: Vec<FWPM_FILTER_CONDITION0> = Vec::with_capacity(extra.len() + 1);
            let mut app = FWPM_FILTER_CONDITION0 {
                fieldKey: FWPM_CONDITION_ALE_APP_ID,
                matchType: FWP_MATCH_EQUAL,
                ..Default::default()
            };
            app.conditionValue.r#type = FWP_BYTE_BLOB_TYPE;
            app.conditionValue.Anonymous.byteBlob = app_id;
            conds.push(app);
            for c in &extra {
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
                    ScopeCondition::RemotePort(lo, hi) if lo == hi => {
                        cond.fieldKey = FWPM_CONDITION_IP_REMOTE_PORT;
                        cond.conditionValue.r#type = FWP_UINT16;
                        cond.conditionValue.Anonymous.uint16 = lo;
                    }
                    ScopeCondition::RemotePort(lo, hi) => {
                        range.valueLow.r#type = FWP_UINT16;
                        range.valueLow.Anonymous.uint16 = lo;
                        range.valueHigh.r#type = FWP_UINT16;
                        range.valueHigh.Anonymous.uint16 = hi;
                        cond.fieldKey = FWPM_CONDITION_IP_REMOTE_PORT;
                        cond.matchType = FWP_MATCH_RANGE;
                        cond.conditionValue.r#type = FWP_RANGE_TYPE;
                        cond.conditionValue.Anonymous.rangeValue = &mut range;
                    }
                    ScopeCondition::RemoteAddr(IpAddr::V4(a)) => {
                        cond.fieldKey = FWPM_CONDITION_IP_REMOTE_ADDRESS;
                        cond.conditionValue.r#type = FWP_UINT32;
                        // WFP wants IPv4 addresses as a host byte order integer.
                        cond.conditionValue.Anonymous.uint32 = u32::from(a);
                    }
                    ScopeCondition::RemoteAddr(IpAddr::V6(a)) => {
                        addr6.byteArray16 = a.octets();
                        cond.fieldKey = FWPM_CONDITION_IP_REMOTE_ADDRESS;
                        cond.conditionValue.r#type = FWP_BYTE_ARRAY16_TYPE;
                        cond.conditionValue.Anonymous.byteArray16 = &mut addr6;
                    }
                }
                conds.push(cond);
            }
            let Ok(n_conds) = u32::try_from(conds.len()) else {
                // SAFETY: plain call on a valid handle; the transaction is rolled back.
                unsafe { FwpmTransactionAbort0(self.handle) };
                return Err(WfpError::Path("too many conditions".into()));
            };
            let mut pkey = PROVIDER_KEY;
            // SAFETY: an all-zero FWPM_FILTER0 is the documented "empty" initial state.
            let mut filter: FWPM_FILTER0 = unsafe { zeroed() };
            filter.displayData.name = PWSTR(name.as_ptr().cast_mut());
            filter.providerKey = &mut pkey;
            filter.layerKey = layer;
            filter.subLayerKey = SUBLAYER_KEY;
            filter.numFilterConditions = n_conds;
            filter.filterCondition = conds.as_mut_ptr();
            filter.action.r#type = FWP_ACTION_BLOCK;
            let mut id = 0u64;
            // SAFETY: every pointer stored in `filter` (name, pkey, conds) and in the conditions (app_id,\n            // range, addr6) outlives the call; see the comment at the top of this loop body.
            let rc = unsafe { FwpmFilterAdd0(self.handle, &filter, None, Some(&mut id)) };
            if let Err(e) = check("FwpmFilterAdd0", rc) {
                // SAFETY: plain call on a valid handle; the transaction is rolled back.
                unsafe { FwpmTransactionAbort0(self.handle) };
                return Err(e);
            }
            ids.push(id);
        }
        // SAFETY: plain call on a valid handle.
        check("FwpmTransactionCommit0", unsafe {
            FwpmTransactionCommit0(self.handle)
        })?;
        Ok(ids)
    }

    /// All filters that belong to our provider.
    pub fn list_filters(&self) -> Result<Vec<FilterInfo>, WfpError> {
        let mut pkey = PROVIDER_KEY;
        let template = FWPM_FILTER_ENUM_TEMPLATE0 {
            providerKey: &mut pkey,
            enumType: FWP_FILTER_ENUM_OVERLAPPING,
            actionMask: 0xFFFF_FFFF,
            ..Default::default()
        };
        let mut eh = HANDLE::default();
        // SAFETY: `template` and `pkey` outlive the call; `eh` is a valid out pointer.
        check("FwpmFilterCreateEnumHandle0", unsafe {
            FwpmFilterCreateEnumHandle0(self.handle, Some(&template), &mut eh)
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
                let name = if f.displayData.name.is_null() {
                    String::new()
                } else {
                    // SAFETY: WFP stores a NUL terminated wide string.
                    unsafe { f.displayData.name.to_string() }.unwrap_or_default()
                };
                out.push(FilterInfo {
                    id: f.filterId,
                    name,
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

    /// Delete one filter by id (only ids we created are ever passed in).
    pub fn remove_filter(&self, id: u64) -> Result<(), WfpError> {
        // SAFETY: plain call on a valid handle.
        check("FwpmFilterDeleteById0", unsafe {
            FwpmFilterDeleteById0(self.handle, id)
        })
    }

    /// Panic button: delete every filter of ours, then our sublayer and provider.
    /// Returns the number of filters removed. Objects of other providers are never touched.
    pub fn remove_all(&self) -> Result<usize, WfpError> {
        let filters = self.list_filters()?;
        for f in &filters {
            // SAFETY: plain call on a valid handle with an id we just enumerated.
            check("FwpmFilterDeleteById0", unsafe {
                FwpmFilterDeleteById0(self.handle, f.id)
            })?;
        }
        // Sublayer and provider may not exist; that is fine.
        // SAFETY: plain calls with pointers to constants that outlive them.
        unsafe {
            FwpmSubLayerDeleteByKey0(self.handle, &SUBLAYER_KEY);
            FwpmProviderDeleteByKey0(self.handle, &PROVIDER_KEY);
        }
        Ok(filters.len())
    }
}
