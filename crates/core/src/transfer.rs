//! Import and export of the rule list as a small JSON file. Pure (std + serde_json), no I/O.
//!
//! The file is an envelope `{ "format": "netgate-rules", "version": 1, "rules": [...] }`.
//! Importing is all-or-nothing: one bad rule rejects the whole file. Rule ids in a file are ignored
//! (the config assigns fresh ones), and the file never carries mode, `next_id` or other machine state.

use crate::blocklist::GROUP_PREFIX;
use crate::config::Config;
use crate::rule::{AppId, Rule};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::HashMap;
use std::fmt;

pub const FORMAT: &str = "netgate-rules";
pub const VERSION: u64 = 1;
/// Largest accepted import text, in bytes.
pub const MAX_BYTES: usize = 1024 * 1024;
/// Most rules accepted in one import.
pub const MAX_RULES: usize = 5000;

#[derive(Debug)]
pub enum TransferError {
    TooLarge,
    Parse(String),
    Format(String),
    Version(u64),
    TooManyRules(usize),
    /// Zero-based index of the offending rule and why.
    BadRule(usize, String),
    /// Index of the first occurrence and index of the repeat.
    Duplicate(usize, usize),
}

impl fmt::Display for TransferError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::TooLarge => write!(f, "import file is larger than {MAX_BYTES} bytes"),
            Self::Parse(e) => write!(f, "not a valid rules file: {e}"),
            Self::Format(s) => write!(f, "unknown format {s:?}, expected {FORMAT:?}"),
            Self::Version(v) => write!(f, "unsupported rules file version {v}"),
            Self::TooManyRules(n) => write!(f, "{n} rules, at most {MAX_RULES} allowed"),
            Self::BadRule(i, why) => write!(f, "rule #{i}: {why}"),
            Self::Duplicate(i, j) => write!(f, "rule #{j} duplicates rule #{i}"),
        }
    }
}

impl std::error::Error for TransferError {}

#[derive(Serialize, Deserialize)]
struct Envelope {
    format: String,
    version: u64,
    rules: Vec<Value>,
}

/// Identity of a rule for duplicate detection: app, direction, action, scope, pin, group and schedule (not id or
/// expiry). A pinned rule is not covered by an unpinned one, or by one trusting another file.
/// Lower-cased because Windows paths and names are case-insensitive. ASCII only, like the check in
/// the wfp layer (D32): Unicode lower-casing would fold U+212A (Kelvin sign) onto `k`, and a rule
/// for a different file would then be skipped or rejected as a duplicate and never block it.
pub fn rule_key(r: &Rule) -> String {
    format!(
        "{:?}|{:?}|{:?}|{:?}|{:?}|{:?}|{:?}",
        r.app, r.direction, r.action, r.scope, r.pin, r.group, r.schedule
    )
    .to_ascii_lowercase()
}

/// A rule of an address blocklist. Lists are not exported: they are large, and they are loaded
/// again from their source.
pub fn is_blocklist_rule(r: &Rule) -> bool {
    matches!(r.app, AppId::Any)
        && r.group
            .as_deref()
            .is_some_and(|g| g.starts_with(GROUP_PREFIX))
}

/// Pretty JSON of the rules only (blocklists left out, see [`is_blocklist_rule`]). Ids, mode and `next_id` are left out; expiry is exported as is.
/// The controller may hold a temporary and a permanent rule for the same app (D24), but a file with
/// two rules of one key is refused by `import_rules`: only the one that lasts longest is written.
/// Fails when the text would be larger than `import_rules` accepts (a backup that cannot be
/// restored is not a backup).
pub fn export_rules(cfg: &Config) -> Result<String, TransferError> {
    // Per key: index of the first rule that reaches the longest expiry.
    let mut best: HashMap<String, (usize, u64)> = HashMap::new();
    for (i, r) in cfg
        .rules
        .iter()
        .enumerate()
        .filter(|(_, r)| !is_blocklist_rule(r))
    {
        let lasts = r.expires_at.unwrap_or(u64::MAX);
        let e = best.entry(rule_key(r)).or_insert((i, lasts));
        if lasts > e.1 {
            *e = (i, lasts);
        }
    }
    let rules: Vec<Value> = cfg
        .rules
        .iter()
        .enumerate()
        .filter(|(i, r)| best.get(&rule_key(r)).is_some_and(|b| b.0 == *i))
        .map(|(_, r)| r)
        .filter_map(|r| serde_json::to_value(r).ok())
        .map(|mut v| {
            if let Some(o) = v.as_object_mut() {
                o.remove("id");
            }
            v
        })
        .collect();
    if rules.len() > MAX_RULES {
        return Err(TransferError::TooManyRules(rules.len()));
    }
    let env = Envelope {
        format: FORMAT.into(),
        version: VERSION,
        rules,
    };
    let text =
        serde_json::to_string_pretty(&env).map_err(|e| TransferError::Parse(e.to_string()))?;
    if text.len() > MAX_BYTES {
        return Err(TransferError::TooLarge);
    }
    Ok(text)
}

/// Parse and validate a rules file. Returned rules have id 0 and normalised paths; rules already
/// expired at `now` are dropped. Any invalid rule or duplicate rejects the whole import.
pub fn import_rules(text: &str, now: u64) -> Result<Vec<Rule>, TransferError> {
    if text.len() > MAX_BYTES {
        return Err(TransferError::TooLarge);
    }
    let env: Envelope =
        serde_json::from_str(text).map_err(|e| TransferError::Parse(e.to_string()))?;
    if env.format != FORMAT {
        return Err(TransferError::Format(env.format.chars().take(40).collect()));
    }
    if env.version != VERSION {
        return Err(TransferError::Version(env.version));
    }
    if env.rules.len() > MAX_RULES {
        return Err(TransferError::TooManyRules(env.rules.len()));
    }
    let mut out: Vec<Rule> = Vec::with_capacity(env.rules.len());
    let mut seen: HashMap<String, usize> = HashMap::new();
    for (i, mut v) in env.rules.into_iter().enumerate() {
        match v.as_object_mut() {
            Some(o) => {
                // Ids are ignored: replace whatever is there (or nothing) with 0.
                o.insert("id".into(), Value::from(0u64));
            }
            None => return Err(TransferError::BadRule(i, "not an object".into())),
        }
        let mut rule: Rule =
            serde_json::from_value(v).map_err(|e| TransferError::BadRule(i, e.to_string()))?;
        rule.validate()
            .map_err(|e| TransferError::BadRule(i, e.to_string()))?;
        let key = rule_key(&rule);
        if let Some(&first) = seen.get(&key) {
            return Err(TransferError::Duplicate(first, i));
        }
        seen.insert(key, i);
        out.push(rule);
    }
    out.retain(|r| !r.is_expired(now));
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::rule::{Direction, RuleAction, Scope};

    fn rule(p: &str) -> Rule {
        Rule {
            id: 0,
            app: AppId::Exe(p.into()),
            direction: Direction::Outbound,
            action: RuleAction::Block,
            scope: Scope::default(),
            expires_at: None,
            pin: None,
            group: None,
            schedule: None,
        }
    }

    fn file(rules: &str) -> String {
        format!(r#"{{"format":"netgate-rules","version":1,"rules":{rules}}}"#)
    }

    const R1: &str =
        r#"{"app":{"kind":"exe","value":"c:/x/a.exe"},"direction":"outbound","action":"block"}"#;

    #[test]
    fn export_has_no_machine_state_and_roundtrips() {
        let mut cfg = Config::default();
        cfg.add(rule("C:\\a.exe")).unwrap();
        let mut t = rule("C:\\b.exe");
        t.expires_at = Some(5_000);
        t.direction = Direction::Both;
        cfg.add(t).unwrap();
        let text = export_rules(&cfg).unwrap();
        assert!(!text.contains("next_id") && !text.contains("\"id\"") && !text.contains("mode"));
        assert!(text.contains("netgate-rules") && text.contains("5000"));
        let got = import_rules(&text, 0).unwrap();
        assert_eq!(got.len(), 2);
        assert_eq!(got[1].expires_at, Some(5_000));
        assert_eq!(got[0].app, cfg.rules[0].app);
        assert!(got.iter().all(|r| r.id == 0));
    }

    #[test]
    fn blocklists_are_not_exported() {
        let mut cfg = Config::default();
        cfg.add(rule("C:\\a.exe")).unwrap();
        for r in crate::blocklist::rules_for("bl.x", &["1.2.3.4".parse().unwrap()]) {
            cfg.add(r).unwrap();
        }
        let got = import_rules(&export_rules(&cfg).unwrap(), 0).unwrap();
        assert_eq!(got.len(), 1);
    }

    #[test]
    fn export_empty_and_import_empty() {
        let text = export_rules(&Config::default()).unwrap();
        assert_eq!(import_rules(&text, 0).unwrap(), vec![]);
        assert_eq!(import_rules(&file("[]"), 0).unwrap(), vec![]);
    }

    #[test]
    fn missing_or_hostile_id_is_ignored() {
        let with_id = r#"[{"id":18446744073709551615,"app":{"kind":"exe","value":"C:\\a.exe"},"direction":"inbound","action":"block"}]"#;
        let r = import_rules(&file(with_id), 0).unwrap();
        assert_eq!(r[0].id, 0);
        let weird = r#"[{"id":"abc","app":{"kind":"exe","value":"C:\\a.exe"},"direction":"inbound","action":"block"}]"#;
        assert_eq!(import_rules(&file(weird), 0).unwrap()[0].id, 0);
        let r = import_rules(&file(&format!("[{R1}]")), 0).unwrap();
        assert_eq!(
            r[0].app,
            AppId::Exe("C:\\x\\a.exe".into()),
            "path normalised"
        );
    }

    #[test]
    fn size_and_count_caps() {
        let big = " ".repeat(MAX_BYTES + 1);
        assert!(matches!(
            import_rules(&big, 0),
            Err(TransferError::TooLarge)
        ));
        let many = vec!["1"; MAX_RULES + 1].join(",");
        assert!(matches!(
            import_rules(&file(&format!("[{many}]")), 0),
            Err(TransferError::TooManyRules(_))
        ));
        // exactly at the cap passes the count check (and then fails on the first bad rule).
        let at = vec!["1"; MAX_RULES].join(",");
        assert!(matches!(
            import_rules(&file(&format!("[{at}]")), 0),
            Err(TransferError::BadRule(0, _))
        ));
    }

    #[test]
    fn rejects_unknown_format_and_version() {
        let f = r#"{"format":"other","version":1,"rules":[]}"#;
        assert!(matches!(import_rules(f, 0), Err(TransferError::Format(_))));
        for v in ["2", "0", "18446744073709551615"] {
            let f = format!(r#"{{"format":"netgate-rules","version":{v},"rules":[]}}"#);
            assert!(matches!(
                import_rules(&f, 0),
                Err(TransferError::Version(_))
            ));
        }
        let f = r#"{"format":"netgate-rules","version":99999999999999999999999,"rules":[]}"#;
        assert!(matches!(import_rules(f, 0), Err(TransferError::Parse(_))));
        let f = r#"{"format":"netgate-rules","rules":[]}"#;
        assert!(matches!(import_rules(f, 0), Err(TransferError::Parse(_))));
    }

    #[test]
    fn garbage_and_wrong_types() {
        for t in [
            "",
            "{ not json",
            "[]",
            "null",
            "42",
            r#"{"format":1,"version":1,"rules":[]}"#,
            r#"{"format":"netgate-rules","version":"1","rules":[]}"#,
            r#"{"format":"netgate-rules","version":1,"rules":{}}"#,
            r#"{"format":"netgate-rules","version":1,"rules":null}"#,
        ] {
            assert!(
                matches!(import_rules(t, 0), Err(TransferError::Parse(_))),
                "{t}"
            );
        }
        for bad in [
            "5",
            r#""x""#,
            "null",
            "[]",
            r#"{"app":"C:\\a.exe","direction":"out","action":"block"}"#,
            r#"{"app":{"kind":"exe","value":5},"direction":"outbound","action":"block"}"#,
            r#"{"app":{"kind":"exe","value":"C:\\a.exe"},"direction":"outbound","action":"block","expires_at":-1}"#,
            r#"{"app":{"kind":"exe","value":"C:\\a.exe"},"direction":"outbound","action":"block","expires_at":18446744073709551616}"#,
            r#"{"app":{"kind":"exe","value":"C:\\a.exe"},"direction":"outbound","action":"block","scope":{"protocol":"tcp","remote_port":[70000,70001]}}"#,
        ] {
            let e = import_rules(&file(&format!("[{R1},{bad}]")), 0);
            assert!(matches!(e, Err(TransferError::BadRule(1, _))), "{bad}");
        }
    }

    #[test]
    fn hostile_paths_reject_whole_import() {
        for p in [
            r"C:\..\a.exe",
            r"C:\x\..\a.exe",
            r"\\server\share\a.exe",
            r"\\?\C:\a.exe",
            r"a.exe",
            r"C:\a.txt",
            r"C:\PROGRA~1\a.exe",
            "",
        ] {
            let bad = format!(
                r#"{{"app":{{"kind":"exe","value":{}}},"direction":"outbound","action":"block"}}"#,
                serde_json::to_string(p).unwrap()
            );
            let e = import_rules(&file(&format!("[{R1},{bad}]")), 0);
            assert!(matches!(e, Err(TransferError::BadRule(1, _))), "{p:?}");
        }
        let long = format!("C:\\{}.exe", "a".repeat(300));
        let bad = format!(
            r#"{{"app":{{"kind":"exe","value":"{long}"}},"direction":"outbound","action":"block"}}"#
        );
        assert!(import_rules(&file(&format!("[{bad}]")), 0).is_err());
    }

    #[test]
    fn invalid_rule_message_names_index() {
        let bad =
            r#"{"app":{"kind":"service","value":"a b"},"direction":"outbound","action":"block"}"#;
        let e = import_rules(&file(&format!("[{R1},{bad}]")), 0).unwrap_err();
        assert!(e.to_string().starts_with("rule #1:"), "{e}");
        let port = r#"{"app":{"kind":"service","value":"x"},"direction":"outbound","action":"block","scope":{"protocol":"any","remote_port":[80,80],"remote_addr":null}}"#;
        assert!(matches!(
            import_rules(&file(&format!("[{port}]")), 0),
            Err(TransferError::BadRule(0, _))
        ));
    }

    #[test]
    fn expired_rules_are_dropped() {
        let t = |e: &str| {
            format!(
                r#"{{"app":{{"kind":"service","value":"s{e}"}},"direction":"both","action":"block","expires_at":{e}}}"#
            )
        };
        let f = file(&format!("[{},{},{}]", t("99"), t("100"), t("101")));
        let r = import_rules(&f, 100).unwrap();
        assert_eq!(r.len(), 1);
        assert_eq!(r[0].expires_at, Some(101));
    }

    #[test]
    fn duplicates_inside_file_are_rejected() {
        let a =
            r#"{"app":{"kind":"exe","value":"C:\\a.exe"},"direction":"outbound","action":"block"}"#;
        let a2 = r#"{"id":9,"app":{"kind":"exe","value":"c:/A.EXE"},"direction":"outbound","action":"block","expires_at":7}"#;
        let e = import_rules(&file(&format!("[{a},{a2}]")), 0).unwrap_err();
        assert!(matches!(e, TransferError::Duplicate(0, 1)), "{e}");
        // different direction or scope is not a duplicate
        let b =
            r#"{"app":{"kind":"exe","value":"C:\\a.exe"},"direction":"inbound","action":"block"}"#;
        let c = r#"{"app":{"kind":"exe","value":"C:\\a.exe"},"direction":"outbound","action":"block","scope":{"protocol":"tcp","remote_port":[1,2],"remote_addr":null}}"#;
        let ok = import_rules(&file(&format!("[{a},{b},{c}]")), 0).unwrap();
        assert_eq!(ok.len(), 3);
    }

    #[test]
    fn blocks_ranges_lists_local_side_and_icmp_round_trip() {
        let mut r = rule(r"C:\x\a.exe");
        r.scope = Scope {
            protocol: crate::rule::Protocol::Tcp,
            remote_port: Some((80, 90)),
            remote_addr: vec![
                "10.0.0.0/8".parse().unwrap(),
                "1.1.1.1-1.1.1.9".parse().unwrap(),
                "2001:db8::/32".parse().unwrap(),
            ],
            local_port: Some((8000, 8000)),
            local_addr: vec!["192.168.1.0/24".parse().unwrap()],
        };
        let mut icmp = rule(r"C:\x\b.exe");
        icmp.scope.protocol = crate::rule::Protocol::Icmp;
        let cfg = Config {
            rules: vec![r.clone(), icmp.clone()],
            ..Config::default()
        };
        let back = import_rules(&export_rules(&cfg).unwrap(), 0).unwrap();
        assert_eq!(back[0].scope, r.scope);
        assert_eq!(back[1].scope, icmp.scope);
        // A different list is a different rule, not a duplicate.
        let mut other = r.clone();
        other.scope.remote_addr.pop();
        assert_ne!(rule_key(&r), rule_key(&other));
    }

    #[test]
    fn rule_key_does_not_fold_the_kelvin_sign_onto_k() {
        let k = rule(r"C:\k.exe");
        let kelvin = rule("C:\\\u{212A}.exe");
        assert_ne!(rule_key(&k), rule_key(&kelvin));
        assert_eq!(rule_key(&rule(r"C:\A.exe")), rule_key(&rule(r"C:\a.exe")));
    }

    #[test]
    fn export_writes_only_the_longest_rule_of_a_key_and_reimports() {
        let mut cfg = Config::default();
        let mut temp = rule(r"C:\a.exe");
        temp.expires_at = Some(9_000);
        cfg.add(temp).unwrap();
        cfg.add(rule(r"C:\a.exe")).unwrap(); // permanent, same key
        cfg.add(rule(r"C:\b.exe")).unwrap();
        let back = import_rules(&export_rules(&cfg).unwrap(), 0).unwrap();
        assert_eq!(back.len(), 2);
        assert_eq!(back[0].expires_at, None, "the permanent one wins");
    }

    #[test]
    fn export_refuses_what_import_would_refuse() {
        let mut cfg = Config::default();
        for i in 0..=MAX_RULES {
            cfg.rules.push(Rule {
                id: i as u64 + 1,
                ..rule(&format!(r"C:\x\{i}.exe"))
            });
        }
        assert!(matches!(
            export_rules(&cfg),
            Err(TransferError::TooManyRules(_))
        ));
        cfg.rules.truncate(MAX_RULES);
        // Long paths: under the rule cap, over the size cap.
        let dir = "d".repeat(200);
        for (i, r) in cfg.rules.iter_mut().enumerate() {
            r.app = AppId::Exe(format!(r"C:\{dir}\{i}.exe"));
        }
        assert!(matches!(export_rules(&cfg), Err(TransferError::TooLarge)));
    }

    #[test]
    fn rule_key_ignores_id_and_expiry() {
        let mut a = rule("C:\\a.exe");
        let mut b = rule("C:\\A.exe");
        a.id = 1;
        b.expires_at = Some(3);
        assert_eq!(rule_key(&a), rule_key(&b));
        b.direction = Direction::Both;
        assert_ne!(rule_key(&a), rule_key(&b));
    }

    #[test]
    fn scoped_rules_round_trip_through_export_and_import() {
        let mut r = rule(r"C:\x\a.exe");
        r.scope = Scope {
            protocol: crate::rule::Protocol::Udp,
            remote_port: Some((5000, 5010)),
            remote_addr: vec!["2001:db8::1".parse().unwrap()],
            ..Scope::default()
        };
        let cfg = Config {
            rules: vec![r.clone()],
            ..Config::default()
        };
        let back = import_rules(&export_rules(&cfg).unwrap(), 0).unwrap();
        assert_eq!(back.len(), 1);
        assert_eq!(back[0].scope, r.scope);
    }
}
