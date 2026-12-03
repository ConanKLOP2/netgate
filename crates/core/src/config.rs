//! Config with atomic JSON persistence.

use crate::rule::{Rule, RuleError};
use serde::{Deserialize, Serialize};
use std::fmt;
use std::fs;
use std::io::Write;
use std::path::Path;

pub const CONFIG_VERSION: u32 = 1;
/// Most rules that may carry a pin: each pinned file is read and hashed by the service.
pub const MAX_PINNED: usize = 256;
/// Most addresses all rules together may name: the whole rule list travels in one reply.
pub const MAX_TOTAL_ADDRS: usize = 20_000;

/// Addresses named by the rules.
pub fn address_count<'a>(rules: impl IntoIterator<Item = &'a Rule>) -> usize {
    rules
        .into_iter()
        .map(|r| r.scope.remote_addr.len() + r.scope.local_addr.len())
        .sum()
}

/// Most groups that can be switched off at once.
pub const MAX_DISABLED_GROUPS: usize = 64;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Mode {
    /// Everything allowed except blocked apps. Safe default: never cuts the machine off.
    BlockList,
    /// Everything blocked except allowed apps. Enabling it needs explicit confirmation upstream.
    AllowList,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Config {
    pub version: u32,
    pub mode: Mode,
    pub next_id: u64,
    pub rules: Vec<Rule>,
    /// Start in allow-list mode when the stored mode is `AllowList`. Default false: the service
    /// always boots in block-list mode so a bad rule set can never cut the network off before
    /// anyone had a chance to confirm.
    #[serde(default)]
    pub allow_list_at_start: bool,
    /// Groups whose rules have no effect for now.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub disabled_groups: Vec<String>,
    /// Write blocked connections and changes to a log file. Default false.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub log_to_file: bool,
}

impl Default for Config {
    fn default() -> Self {
        Self {
            version: CONFIG_VERSION,
            mode: Mode::BlockList,
            next_id: 1,
            rules: Vec::new(),
            allow_list_at_start: false,
            disabled_groups: Vec::new(),
            log_to_file: false,
        }
    }
}

#[derive(Debug)]
pub enum ConfigError {
    Io(std::io::Error),
    Parse(serde_json::Error),
    Version(u32),
    Rule(u64, RuleError),
    DuplicateId(u64),
    NotFound(u64),
    TooManyPins,
}

impl fmt::Display for ConfigError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io(e) => write!(f, "config io: {e}"),
            Self::Parse(e) => write!(f, "config parse: {e}"),
            Self::Version(v) => write!(f, "unsupported config version {v}"),
            Self::Rule(id, e) => write!(f, "rule {id}: {e}"),
            Self::DuplicateId(id) => write!(f, "duplicate rule id {id}"),
            Self::NotFound(id) => write!(f, "no rule with id {id}"),
            Self::TooManyPins => write!(f, "at most {MAX_PINNED} rules can be pinned"),
        }
    }
}

impl std::error::Error for ConfigError {}

impl Config {
    /// Validate and add a rule; the id is assigned here. Returns the new id.
    pub fn add(&mut self, mut rule: Rule) -> Result<u64, ConfigError> {
        let id = self.next_id;
        rule.id = id;
        rule.validate().map_err(|e| ConfigError::Rule(id, e))?;
        if rule.pin.is_some() && self.pinned_count() >= MAX_PINNED {
            return Err(ConfigError::TooManyPins);
        }
        self.next_id = id.checked_add(1).ok_or(ConfigError::DuplicateId(id))?;
        self.rules.push(rule);
        Ok(id)
    }

    pub fn is_group_disabled(&self, name: &str) -> bool {
        self.disabled_groups
            .iter()
            .any(|g| g.eq_ignore_ascii_case(name))
    }

    /// Ids of the rules in a group.
    pub fn group_members(&self, name: &str) -> Vec<u64> {
        self.rules
            .iter()
            .filter(|r| {
                r.group
                    .as_ref()
                    .is_some_and(|g| g.eq_ignore_ascii_case(name))
            })
            .map(|r| r.id)
            .collect()
    }

    /// Drops the switch of a group that has no rule any more. True when one was dropped.
    pub fn prune_groups(&mut self) -> bool {
        let before = self.disabled_groups.len();
        let rules = &self.rules;
        self.disabled_groups.retain(|d| {
            rules
                .iter()
                .any(|r| r.group.as_ref().is_some_and(|g| g.eq_ignore_ascii_case(d)))
        });
        self.disabled_groups.len() != before
    }

    pub fn pinned_count(&self) -> usize {
        self.rules.iter().filter(|r| r.pin.is_some()).count()
    }

    pub fn remove(&mut self, id: u64) -> Result<Rule, ConfigError> {
        let i = self
            .rules
            .iter()
            .position(|r| r.id == id)
            .ok_or(ConfigError::NotFound(id))?;
        Ok(self.rules.remove(i))
    }

    /// Drop expired rules, return how many were removed.
    pub fn purge_expired(&mut self, now: u64) -> usize {
        let before = self.rules.len();
        self.rules.retain(|r| !r.is_expired(now));
        before - self.rules.len()
    }

    /// Check version, ids and every rule. Rules are normalised in place.
    pub fn validate(&mut self) -> Result<(), ConfigError> {
        if self.version != CONFIG_VERSION {
            return Err(ConfigError::Version(self.version));
        }
        let mut seen = std::collections::HashSet::new();
        for r in &mut self.rules {
            if !seen.insert(r.id) {
                return Err(ConfigError::DuplicateId(r.id));
            }
            let id = r.id;
            r.validate().map_err(|e| ConfigError::Rule(id, e))?;
        }
        // An unusable or surplus name is dropped: it only says that some rules are off.
        self.disabled_groups.retain(|g| crate::rule::valid_group(g));
        self.disabled_groups.truncate(MAX_DISABLED_GROUPS);
        let max = self.rules.iter().map(|r| r.id).max().unwrap_or(0);
        if self.next_id <= max {
            self.next_id = max.checked_add(1).ok_or(ConfigError::DuplicateId(max))?;
        }
        Ok(())
    }

    /// A missing file yields the safe default config.
    pub fn load(path: &Path) -> Result<Self, ConfigError> {
        let text = match fs::read_to_string(path) {
            Ok(t) => t,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Self::default()),
            Err(e) => return Err(ConfigError::Io(e)),
        };
        let mut cfg: Config = serde_json::from_str(&text).map_err(ConfigError::Parse)?;
        cfg.validate()?;
        Ok(cfg)
    }

    /// Write to a temp file in the same directory, flush to disk, then rename over the target.
    pub fn save(&self, path: &Path) -> Result<(), ConfigError> {
        let json = serde_json::to_string_pretty(self).map_err(ConfigError::Parse)?;
        write_atomic(path, json.as_bytes()).map_err(ConfigError::Io)
    }
}

/// Writes `bytes` next to `path` and renames over it.
pub(crate) fn write_atomic(path: &Path, bytes: &[u8]) -> std::io::Result<()> {
    let tmp = path.with_extension("json.tmp");
    let write = || -> std::io::Result<()> {
        // A stale or planted file (even a link) is deleted itself, never written through:
        // `create` would follow a link and truncate its target as SYSTEM.
        match fs::remove_file(&tmp) {
            Ok(()) => {}
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => return Err(e),
        }
        let mut f = fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&tmp)?;
        f.write_all(bytes)?;
        f.sync_all()?;
        fs::rename(&tmp, path)
    };
    write().inspect_err(|_| {
        let _ = fs::remove_file(&tmp);
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::rule::{AppId, Direction, RuleAction, Scope};

    fn r(app: AppId) -> Rule {
        Rule {
            id: 0,
            app,
            direction: Direction::Both,
            action: RuleAction::Allow,
            scope: Scope::default(),
            expires_at: None,
            pin: None,
            group: None,
            schedule: None,
        }
    }

    #[test]
    fn default_is_safe_blocklist() {
        assert_eq!(Config::default().mode, Mode::BlockList);
    }

    #[test]
    fn old_config_without_new_field_loads() {
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path().join("old.json");
        fs::write(
            &p,
            r#"{"version":1,"mode":"allow_list","next_id":1,"rules":[]}"#,
        )
        .unwrap();
        let c = Config::load(&p).unwrap();
        assert_eq!(c.mode, Mode::AllowList);
        assert!(!c.allow_list_at_start);
    }

    #[test]
    fn add_remove_purge() {
        let mut c = Config::default();
        let a = c.add(r(AppId::Exe("C:\\a.exe".into()))).unwrap();
        let mut t = r(AppId::Service("svc".into()));
        t.expires_at = Some(50);
        let b = c.add(t).unwrap();
        assert_eq!((a, b), (1, 2));
        assert!(c.add(r(AppId::Exe("bad".into()))).is_err());
        assert_eq!(c.next_id, 3, "failed add must not burn an id");
        assert_eq!(c.purge_expired(50), 1);
        assert!(matches!(c.remove(b), Err(ConfigError::NotFound(2))));
        assert_eq!(c.remove(a).unwrap().id, 1);
    }

    #[test]
    fn save_load_roundtrip_and_missing_file() {
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path().join("netgate.json");
        assert_eq!(Config::load(&p).unwrap(), Config::default());
        let mut c = Config::default();
        c.add(r(AppId::Exe("C:\\a.exe".into()))).unwrap();
        c.save(&p).unwrap();
        assert!(!p.with_extension("json.tmp").exists());
        assert_eq!(Config::load(&p).unwrap(), c);
    }

    #[test]
    fn save_replaces_a_stale_temp_file_instead_of_reusing_it() {
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path().join("netgate.json");
        let tmp = p.with_extension("json.tmp");
        fs::write(&tmp, "planted").unwrap();
        let mut c = Config::default();
        c.add(r(AppId::Exe("C:\\a.exe".into()))).unwrap();
        c.save(&p).unwrap();
        assert!(!tmp.exists());
        assert_eq!(Config::load(&p).unwrap(), c);
    }

    #[test]
    fn load_rejects_corrupt_and_hostile() {
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path().join("c.json");
        fs::write(&p, "{ not json").unwrap();
        assert!(matches!(Config::load(&p), Err(ConfigError::Parse(_))));

        let c = Config {
            version: 99,
            ..Config::default()
        };
        c.save(&p).unwrap();
        assert!(matches!(Config::load(&p), Err(ConfigError::Version(99))));

        let mut c = Config::default();
        c.rules.push(Rule {
            id: 1,
            ..r(AppId::Exe("C:\\..\\a.exe".into()))
        });
        c.save(&p).unwrap();
        assert!(matches!(Config::load(&p), Err(ConfigError::Rule(1, _))));

        let mut c = Config::default();
        let dup = Rule {
            id: 1,
            ..r(AppId::Service("s".into()))
        };
        c.rules.push(dup.clone());
        c.rules.push(dup);
        c.save(&p).unwrap();
        assert!(matches!(Config::load(&p), Err(ConfigError::DuplicateId(1))));
    }

    #[test]
    fn load_repairs_stale_next_id() {
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path().join("c.json");
        let mut c = Config::default();
        c.rules.push(Rule {
            id: 7,
            ..r(AppId::Service("s".into()))
        });
        c.save(&p).unwrap();
        assert_eq!(Config::load(&p).unwrap().next_id, 8);
    }
}
