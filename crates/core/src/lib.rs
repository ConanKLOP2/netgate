//! Rule model, validation and atomic config. Only the pipe client uses the Windows API.

pub mod addr;
pub mod blocklist;
pub mod client;
pub mod config;
pub mod discovery;
pub mod events;
pub mod gate;
pub mod journal;
pub mod path;
pub mod permits;
pub mod pin;
pub mod proto;
pub mod rule;
pub mod schedule;
pub mod stats;
pub mod transfer;

pub use addr::AddrSpec;
pub use config::{Config, ConfigError, Mode};
pub use discovery::{AppBook, SeenProgram, Sighting};
pub use events::{Cause, EventKind, EventLog, LoggedEvent, NetEvent};
pub use path::{is_deceptive, safe_path, validate_exe_path};
pub use permits::{fixed_permits, FixedPermit, PermitLayer};
pub use pin::{PinKind, PinProblem};
pub use rule::{
    scope_conditions, valid_group, AppId, Direction, Family, Protocol, Rule, RuleAction, RuleError,
    Scope, ScopeCondition, PIN_LEN,
};
pub use schedule::{Schedule, ScheduleError, ALL_DAYS};
pub use stats::AppStat;
