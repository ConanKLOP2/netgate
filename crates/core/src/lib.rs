//! Rule model, validation and atomic config. No Windows dependency, fully unit-testable.

pub mod addr;
pub mod client;
pub mod config;
pub mod discovery;
pub mod events;
pub mod path;
pub mod permits;
pub mod pin;
pub mod proto;
pub mod rule;
pub mod transfer;

pub use addr::{AddrError, AddrSpec};
pub use config::{Config, ConfigError, Mode};
pub use discovery::{AppBook, SeenProgram, Sighting};
pub use events::{EventKind, EventLog, LoggedEvent, NetEvent};
pub use path::{is_deceptive, safe_path, validate_exe_path, PathError};
pub use permits::{fixed_permits, FixedPermit, PermitLayer};
pub use pin::{PinKind, PinProblem, PinTarget};
pub use rule::{
    scope_conditions, AppId, Direction, Family, Protocol, Rule, RuleAction, RuleError, Scope,
    ScopeCondition, PIN_LEN,
};
