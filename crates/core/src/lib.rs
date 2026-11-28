//! Rule model, validation and atomic config. No Windows dependency, fully unit-testable.

pub mod config;
pub mod path;
pub mod proto;
pub mod rule;

pub use config::{Config, ConfigError, Mode};
pub use path::{validate_exe_path, PathError};
pub use rule::{AppId, Direction, Protocol, Rule, RuleAction, RuleError, Scope};
