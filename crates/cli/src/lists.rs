//! `netgate blocklist ...`: address lists that block for every application.
//!
//! `update` is in two steps. Without `--yes` it only shows what would change and prints the
//! command that applies it; that command carries the SHA-256 of the text that was shown, so a
//! list that changed in between is refused.

use crate::fetch;
use netgate_core::blocklist::{self, GROUP_PREFIX, MAX_LIST_BYTES};
use netgate_core::proto::{Request, Response, MAX_REQUEST};
use netgate_core::{safe_path, valid_group, AddrSpec, AppId, Rule, RuleError};
use std::collections::{BTreeMap, HashSet};
use std::fmt::Display;
use std::io::{Read, Write};

/// Most added and most removed addresses shown by `update`.
const EXAMPLES: usize = 10;
/// Length of a SHA-256 digest in hex.
const SHA_LEN: usize = 64;

/// `netgate blocklist update <name> <source> [--sha256 HEX] [--yes]`
#[derive(Debug, PartialEq, Eq)]
pub struct Update {
    pub name: String,
    /// An `https://` URL or a file.
    pub source: String,
    /// Lower-case.
    pub sha256: Option<String>,
    pub yes: bool,
}

/// A list name as the user types it: the group name without its prefix.
fn list_name(v: &str) -> Result<String, String> {
    if is_blocklist_group(v) {
        return Err(format!(
            "give the name of the list without {GROUP_PREFIX} in front"
        ));
    }
    if v.is_empty() || v.starts_with("--") || !valid_group(&blocklist::group_of(v)) {
        return Err(RuleError::BadName("blocklist").to_string());
    }
    Ok(v.to_string())
}

pub fn parse_update(args: &[String]) -> Result<Update, String> {
    let (mut name, mut source, mut sha256, mut yes) = (None, None, None::<String>, false);
    let mut it = args.iter();
    while let Some(a) = it.next() {
        match a.as_str() {
            "--yes" => yes = true,
            "--sha256" => {
                let v = it
                    .next()
                    .filter(|v| v.len() == SHA_LEN && v.bytes().all(|b| b.is_ascii_hexdigit()))
                    .ok_or_else(|| format!("--sha256 needs {SHA_LEN} hex digits"))?;
                if sha256.replace(v.to_ascii_lowercase()).is_some() {
                    return Err("give --sha256 once".into());
                }
            }
            other if other.starts_with("--") => return Err(format!("unknown option {other}")),
            other if name.is_none() => name = Some(list_name(other)?),
            other if source.is_none() => source = Some(other.to_string()),
            other => return Err(format!("unexpected argument: {other}")),
        }
    }
    let (Some(name), Some(source)) = (name, source) else {
        return Err("blocklist update needs a name and an https:// URL or a file".into());
    };
    if source.contains("://") {
        fetch::parse_url(&source)?;
    }
    if yes && sha256.is_none() {
        return Err("--yes needs --sha256: run the command without --yes first, it shows the list and prints the command that applies exactly it".into());
    }
    Ok(Update {
        name,
        source,
        sha256,
        yes,
    })
}

/// The `blocklist` commands that are a single request (`update` is not one, see [`run_update`]).
pub fn parse_command(args: &[String]) -> Result<Request, String> {
    let name = |what: &str| {
        args.get(2)
            .ok_or_else(|| format!("blocklist {what} needs a name"))
            .and_then(|n| list_name(n))
    };
    let at_most = |n: usize| match args.get(n) {
        Some(extra) => Err(format!("unexpected argument: {extra}")),
        None => Ok(()),
    };
    match args.get(1).map(String::as_str) {
        Some("list") => {
            at_most(2)?;
            Ok(Request::List)
        }
        Some(what @ ("on" | "off")) => {
            let name = name(what)?;
            at_most(3)?;
            Ok(Request::GroupSet {
                name: blocklist::group_of(&name),
                enabled: what == "on",
            })
        }
        Some("remove") => {
            let name = name("remove")?;
            let group = blocklist::group_of(&name);
            match args.get(3).map(String::as_str) {
                Some("--yes") => {
                    at_most(4)?;
                    Ok(Request::GroupRemove { name: group })
                }
                None => Err(format!(
                    "blocklist remove DELETES every rule of group {group}.\nTo only switch the list off: netgate blocklist off {name}\nTo delete it: netgate blocklist remove {name} --yes"
                )),
                Some(other) => Err(format!(
                    "unknown option {other}\n(blocklist remove takes only --yes)"
                )),
            }
        }
        _ => Err(
            "blocklist needs update <name> <https-url | file>, list, on <name>, off <name> or remove <name> --yes"
                .into(),
        ),
    }
}

fn is_blocklist_group(group: &str) -> bool {
    group
        .get(..GROUP_PREFIX.len())
        .is_some_and(|p| p.eq_ignore_ascii_case(GROUP_PREFIX))
}

/// The whole output of `netgate blocklist list`.
pub fn lists_text(rules: &[Rule], disabled: &[String]) -> String {
    // Per list, ignoring ASCII case: the group as written, its rules and addresses.
    let mut lists: BTreeMap<String, (&str, usize, usize)> = BTreeMap::new();
    for r in rules {
        let Some(group) = r.group.as_deref().filter(|g| is_blocklist_group(g)) else {
            continue;
        };
        let e = lists
            .entry(group.to_ascii_lowercase())
            .or_insert((group, 0, 0));
        e.1 += 1;
        e.2 = e.2.saturating_add(r.scope.remote_addr.len());
    }
    if lists.is_empty() {
        return "no blocklists (add one with: netgate blocklist update <name> <https-url | file>)"
            .into();
    }
    let lines: Vec<String> = lists
        .values()
        .map(|(group, rules, addresses)| {
            let name = group.get(GROUP_PREFIX.len()..).unwrap_or(group);
            let state = if disabled.iter().any(|d| d.eq_ignore_ascii_case(group)) {
                "switched off"
            } else {
                "on"
            };
            format!("  {name}  {addresses} address(es) in {rules} rule(s)  {state}")
        })
        .collect();
    lines.join("\n")
}

/// The addresses of `new` that are not in `old`, and those of `old` that are not in `new`, each
/// once and in the order given.
fn changes(old: &[AddrSpec], new: &[AddrSpec]) -> (Vec<AddrSpec>, Vec<AddrSpec>) {
    let only = |from: &[AddrSpec], other: &[AddrSpec]| {
        let mut seen: HashSet<AddrSpec> = other.iter().copied().collect();
        from.iter()
            .copied()
            .filter(|a| seen.insert(*a))
            .collect::<Vec<_>>()
    };
    (only(new, old), only(old, new))
}

fn change_lines<T: Display>(sign: char, what: &str, items: &[T]) -> Vec<String> {
    let mut out = vec![format!("{what}: {} address(es)", items.len())];
    out.extend(items.iter().take(EXAMPLES).map(|a| format!("  {sign} {a}")));
    if items.len() > EXAMPLES {
        out.push(format!("  ... and {} more", items.len() - EXAMPLES));
    }
    out
}

/// The source as one argument of the printed command, or `None` when no spelling is safe to paste
/// into both cmd and PowerShell (each expands or splits something the other leaves alone).
fn quoted(source: &str) -> Option<String> {
    let plain = |c: char| c.is_alphanumeric() || "-_./\\:".contains(c);
    if source.chars().all(plain) {
        return Some(source.to_string());
    }
    // Inside double quotes these are literal in both shells.
    let literal = |c: char| plain(c) || " ?=&|<>()#+,;@~{}[]'*".contains(c);
    source.chars().all(literal).then(|| format!("\"{source}\""))
}

/// SHA-256 as 64 lower-case hex digits (Windows CNG).
#[cfg(windows)]
fn sha256_hex(data: &[u8]) -> Result<String, String> {
    use windows::Win32::Security::Cryptography::{BCryptHash, BCRYPT_SHA256_ALG_HANDLE};
    let mut out = [0u8; 32];
    // SAFETY: the SHA-256 pseudo handle needs no provider to be opened; the input and the output
    // are slices valid for the call, and `out` has exactly the SHA-256 length.
    unsafe { BCryptHash(BCRYPT_SHA256_ALG_HANDLE, None, data, &mut out) }
        .ok()
        .map_err(|e| format!("BCryptHash: {e}"))?;
    Ok(out.iter().map(|b| format!("{b:02x}")).collect())
}

#[cfg(not(windows))]
fn sha256_hex(_: &[u8]) -> Result<String, String> {
    Err("SHA-256 needs Windows".into())
}

/// Reads a list file: a regular file of UTF-8 text, never more than a list may have.
fn read_file(path: &str) -> Result<String, String> {
    let fail = |e: std::io::Error| format!("{}: {e}", safe_path(path));
    let f = std::fs::File::open(path).map_err(fail)?;
    if !f.metadata().map_err(fail)?.is_file() {
        return Err(format!("{}: not a regular file", safe_path(path)));
    }
    let limit = u64::try_from(MAX_LIST_BYTES)
        .ok()
        .and_then(|n| n.checked_add(1))
        .ok_or("limit overflow")?;
    let mut buf = Vec::new();
    f.take(limit).read_to_end(&mut buf).map_err(fail)?;
    if buf.len() > MAX_LIST_BYTES {
        return Err(format!(
            "{} is larger than {MAX_LIST_BYTES} bytes",
            safe_path(path)
        ));
    }
    String::from_utf8(buf).map_err(|_| format!("{} is not UTF-8 text", safe_path(path)))
}

/// The text of the list named by an URL or a file.
pub fn read_source(source: &str) -> Result<String, String> {
    if source.contains("://") {
        fetch::download(source)
    } else {
        read_file(source)
    }
}

/// `netgate blocklist update`. `read` fetches the source, `call` talks to the service.
pub fn run_update(
    opts: &Update,
    read: impl FnOnce(&str) -> Result<String, String>,
    mut call: impl FnMut(&Request) -> Result<Response, String>,
    out: &mut impl Write,
) -> Result<(), String> {
    let mut say = |line: String| writeln!(out, "{line}").map_err(|e| e.to_string());
    let text = read(&opts.source)?;
    let digest = sha256_hex(text.as_bytes())?;
    say(format!("SHA-256: {digest}"))?;
    if let Some(want) = &opts.sha256 {
        if !want.eq_ignore_ascii_case(&digest) {
            return Err(format!(
                "the list does not have the SHA-256 {want}: nothing was changed (it differs from what you expected or saw before)"
            ));
        }
    }
    let parsed = blocklist::parse(&text).map_err(|e| e.to_string())?;
    // Up to 2 MiB, not needed while waiting for the service.
    drop(text);
    say(format!(
        "{} usable address(es); skipped: {} in private, loopback, link-local or multicast space, {} too wide, {} unreadable line(s)",
        parsed.entries.len(),
        parsed.skipped_reserved,
        parsed.skipped_wide,
        parsed.skipped_unreadable
    ))?;

    let group = blocklist::group_of(&opts.name);
    let (rules, disabled) = match call(&Request::List)? {
        Response::State {
            rules,
            disabled_groups,
            ..
        } => (rules, disabled_groups),
        Response::Error { message } => return Err(message),
        _ => return Err("unexpected reply".into()),
    };
    let members: Vec<&Rule> = rules
        .iter()
        .filter(|r| {
            r.group
                .as_deref()
                .is_some_and(|g| g.eq_ignore_ascii_case(&group))
        })
        .collect();
    if members.iter().any(|r| !matches!(r.app, AppId::Any)) {
        return Err(format!(
            "group {group} holds other rules too: it is not replaced"
        ));
    }
    let old: Vec<AddrSpec> = members
        .iter()
        .flat_map(|r| r.scope.remote_addr.iter().copied())
        .collect();
    let (added, removed) = changes(&old, &parsed.entries);
    say(if members.is_empty() {
        format!("list {} is new", opts.name)
    } else {
        format!("list {} exists", opts.name)
    })?;
    for line in change_lines('+', "added", &added)
        .into_iter()
        .chain(change_lines('-', "removed", &removed))
    {
        say(line)?;
    }
    if disabled.iter().any(|d| d.eq_ignore_ascii_case(&group)) {
        say("the list is switched off and stays off".into())?;
    }

    let request = Request::GroupReplace {
        name: group.clone(),
        rules: blocklist::rules_for(&group, &parsed.entries),
    };
    let size = serde_json::to_string(&request)
        .map_err(|e| e.to_string())?
        .len();
    if size >= MAX_REQUEST {
        return Err(format!(
            "the list is too large for one request (the pipe accepts at most {MAX_REQUEST} bytes)"
        ));
    }
    if !opts.yes {
        say("Nothing was changed. These addresses would be blocked for EVERY application. To apply exactly this list:".into())?;
        return say(match quoted(&opts.source) {
            Some(source) => format!(
                "  netgate blocklist update {} {source} --sha256 {digest} --yes",
                opts.name
            ),
            None => format!("  run the same command again and add: --sha256 {digest} --yes"),
        });
    }
    match call(&request)? {
        Response::Ok { message } => say(message),
        Response::Error { message } => Err(message),
        _ => Err("unexpected reply".into()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn words(v: &[&str]) -> Vec<String> {
        v.iter().map(|s| s.to_string()).collect()
    }

    fn addrs(v: &[&str]) -> Vec<AddrSpec> {
        v.iter().map(|s| s.parse().unwrap()).collect()
    }

    #[cfg(windows)]
    const ABC: &str = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad";

    #[cfg(windows)]
    #[test]
    fn sha256_known_vectors() {
        assert_eq!(
            sha256_hex(b"").unwrap(),
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
        assert_eq!(sha256_hex(b"abc").unwrap(), ABC);
        assert_eq!(
            sha256_hex(&vec![b'a'; 1_000_000]).unwrap(),
            "cdc76e5c9914fb9281a1c7e284d73e67f1809a48a497200e046d39ccc7112cd0"
        );
    }

    #[test]
    fn update_arguments() {
        let sha = "AB".repeat(32);
        let u = parse_update(&words(&["ads", r"C:\l.txt"])).unwrap();
        assert_eq!(
            u,
            Update {
                name: "ads".into(),
                source: r"C:\l.txt".into(),
                sha256: None,
                yes: false
            }
        );
        let u = parse_update(&words(&[
            "ads",
            "https://example.com/l",
            "--sha256",
            &sha,
            "--yes",
        ]))
        .unwrap();
        assert_eq!(u.sha256, Some(sha.to_ascii_lowercase()));
        assert!(u.yes);
        assert!(parse_update(&words(&["ads", "l.txt", "--yes"]))
            .unwrap_err()
            .contains("--sha256"));
        for bad in [
            &[][..],
            &["ads"],
            &["ads", "l.txt", "more"],
            &["bl.ads", "l.txt"],
            &["BL.ads", "l.txt"],
            &["a b", "l.txt"],
            &["", "l.txt"],
            &["ads", "http://example.com/l"],
            &["ads", "file://C:/l.txt"],
            &["ads", "https://u@example.com/l"],
            &["ads", "l.txt", "--force"],
            &["ads", "l.txt", "--sha256"],
            &["ads", "l.txt", "--sha256", "abc"],
        ] {
            assert!(parse_update(&words(bad)).is_err(), "{bad:?}");
        }
        assert!(parse_update(&words(&["ads", "l", "--sha256", &sha, "--sha256", &sha])).is_err());
        let long = "a".repeat(62);
        assert!(parse_update(&words(&[&long, "l.txt"])).is_err());
    }

    #[test]
    fn single_request_commands() {
        for (v, want) in [
            (&["blocklist", "list"][..], Request::List),
            (
                &["blocklist", "on", "ads"],
                Request::GroupSet {
                    name: "bl.ads".into(),
                    enabled: true,
                },
            ),
            (
                &["blocklist", "off", "ads"],
                Request::GroupSet {
                    name: "bl.ads".into(),
                    enabled: false,
                },
            ),
            (
                &["blocklist", "remove", "ads", "--yes"],
                Request::GroupRemove {
                    name: "bl.ads".into(),
                },
            ),
        ] {
            assert_eq!(parse_command(&words(v)), Ok(want), "{v:?}");
        }
        let ask = parse_command(&words(&["blocklist", "remove", "ads"])).unwrap_err();
        assert!(
            ask.contains("DELETES") && ask.contains("netgate blocklist remove ads --yes"),
            "{ask}"
        );
        for bad in [
            &["blocklist"][..],
            &["blocklist", "show"],
            &["blocklist", "list", "x"],
            &["blocklist", "on"],
            &["blocklist", "on", "bl.ads"],
            &["blocklist", "on", "ads", "x"],
            &["blocklist", "off", "ads", "--yes"],
            &["blocklist", "remove"],
            &["blocklist", "remove", "--yes"],
            &["blocklist", "remove", "ads", "--force"],
            &["blocklist", "remove", "ads", "--yes", "x"],
        ] {
            assert!(parse_command(&words(bad)).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn blocklists_are_listed_without_other_groups() {
        assert!(lists_text(&[], &[]).starts_with("no blocklists"));
        let mut rules =
            blocklist::rules_for("bl.Ads", &addrs(&["1.1.1.1", "2.2.2.2", "2001:db8::1"]));
        rules.extend(blocklist::rules_for("bl.bad", &addrs(&["3.3.3.3"])));
        let mut other = rules[0].clone();
        other.group = Some("games".into());
        rules.push(other);
        assert_eq!(
            lists_text(&rules, &["BL.BAD".to_string()]),
            "  Ads  3 address(es) in 2 rule(s)  on\n  bad  1 address(es) in 1 rule(s)  switched off"
        );
    }

    #[test]
    fn changes_and_examples() {
        let old = addrs(&["1.1.1.1", "2.2.2.2"]);
        let new = addrs(&["2.2.2.2", "3.3.3.0/24"]);
        assert_eq!(
            changes(&old, &new),
            (addrs(&["3.3.3.0/24"]), addrs(&["1.1.1.1"]))
        );
        // Once each, in the order given; a /32 is not the same entry as the bare address.
        let old = addrs(&["9.9.9.9", "1.1.1.1", "9.9.9.9", "5.5.5.5/32"]);
        let new = addrs(&["7.7.7.7", "5.5.5.5", "6.6.6.6", "7.7.7.7", "1.1.1.1"]);
        assert_eq!(
            changes(&old, &new),
            (
                addrs(&["7.7.7.7", "5.5.5.5", "6.6.6.6"]),
                addrs(&["9.9.9.9", "5.5.5.5/32"])
            )
        );
        let many: Vec<String> = (0..12).map(|i| format!("11.0.0.{i}")).collect();
        let lines = change_lines('+', "added", &many);
        assert_eq!(lines.len(), 12);
        assert_eq!(lines[0], "added: 12 address(es)");
        assert_eq!(lines[10], "  + 11.0.0.9");
        assert_eq!(lines[11], "  ... and 2 more");
        assert_eq!(
            change_lines::<AddrSpec>('-', "removed", &[]),
            ["removed: 0 address(es)"]
        );
    }

    #[test]
    fn a_command_is_only_printed_when_it_is_safe_to_paste() {
        assert_eq!(
            quoted(r"C:\lists\a.txt").as_deref(),
            Some(r"C:\lists\a.txt")
        );
        assert_eq!(
            quoted(r"C:\my lists\a.txt").as_deref(),
            Some("\"C:\\my lists\\a.txt\"")
        );
        assert_eq!(
            quoted("https://e.com/l?a&b").as_deref(),
            Some("\"https://e.com/l?a&b\"")
        );
        for bad in [
            "https://e.com/$x",
            "https://e.com/`x",
            "https://e.com/%41",
            "C:\\a!b.txt",
            "a\"b",
            "a\u{202e}b",
        ] {
            assert_eq!(quoted(bad), None, "{bad:?}");
        }
    }

    #[cfg(windows)]
    fn state(rules: Vec<Rule>, disabled: &[&str]) -> Response {
        Response::State {
            mode: netgate_core::Mode::BlockList,
            rules,
            pending_secs: None,
            instance: 0,
            warning: None,
            pin_problems: Vec::new(),
            disabled_groups: words(disabled),
            switched_off: Vec::new(),
            log_file: Some(false),
        }
    }

    /// Runs `update` on a text against a fake service that holds `rules`.
    #[cfg(windows)]
    fn update(
        v: &[&str],
        text: &str,
        rules: Vec<Rule>,
    ) -> (Result<(), String>, String, Vec<Request>) {
        let opts = parse_update(&words(v)).unwrap();
        let mut sent = Vec::new();
        let mut out = Vec::new();
        let result = run_update(
            &opts,
            |_| Ok(text.to_string()),
            |req| {
                sent.push(req.clone());
                Ok(match req {
                    Request::List => state(rules.clone(), &["bl.ads"]),
                    _ => Response::Ok {
                        message: "replaced".into(),
                    },
                })
            },
            &mut out,
        );
        (result, String::from_utf8(out).unwrap(), sent)
    }

    #[cfg(windows)]
    #[test]
    fn without_yes_the_change_is_only_shown() {
        let old = blocklist::rules_for("bl.ads", &addrs(&["1.1.1.1", "2.2.2.2"]));
        let text = "2.2.2.2\n3.3.3.3\n10.0.0.1\nexample.com\n";
        let (result, out, sent) = update(&["ads", "my list.txt"], text, old);
        result.unwrap();
        assert_eq!(sent, [Request::List]);
        let sha = sha256_hex(text.as_bytes()).unwrap();
        for want in [
            format!("SHA-256: {sha}"),
            "2 usable address(es); skipped: 1 in private".into(),
            "0 too wide, 1 unreadable".into(),
            "  + 3.3.3.3".into(),
            "  - 1.1.1.1".into(),
            "stays off".into(),
            format!("netgate blocklist update ads \"my list.txt\" --sha256 {sha} --yes"),
        ] {
            assert!(out.contains(&want), "{want}\n{out}");
        }
    }

    #[cfg(windows)]
    #[test]
    fn yes_applies_exactly_the_text_that_was_shown() {
        let sha = sha256_hex(b"abc").unwrap();
        let text = "3.3.3.3\n";
        // Another digest: nothing is parsed and the service is not asked.
        let (result, out, sent) =
            update(&["ads", "l", "--sha256", &sha, "--yes"], text, Vec::new());
        assert!(result.unwrap_err().contains("nothing was changed"));
        assert!(sent.is_empty() && out.starts_with("SHA-256: "), "{out}");
        let sha = sha256_hex(text.as_bytes()).unwrap().to_uppercase();
        let (result, out, sent) =
            update(&["ads", "l", "--sha256", &sha, "--yes"], text, Vec::new());
        result.unwrap();
        assert!(
            out.contains("is new") && out.ends_with("replaced\n"),
            "{out}"
        );
        assert_eq!(
            sent,
            [
                Request::List,
                Request::GroupReplace {
                    name: "bl.ads".into(),
                    rules: blocklist::rules_for("bl.ads", &addrs(&["3.3.3.3"])),
                }
            ]
        );
    }

    #[cfg(windows)]
    #[test]
    fn nothing_is_sent_for_a_bad_list_or_a_mixed_group() {
        let (result, _, sent) = update(&["ads", "l"], "10.0.0.1\n", Vec::new());
        assert!(result.unwrap_err().contains("no usable address"));
        assert!(sent.is_empty());
        let mut other = blocklist::rules_for("bl.ads", &addrs(&["1.1.1.1"])).remove(0);
        other.app = AppId::Service("x".into());
        let sha = sha256_hex(b"3.3.3.3").unwrap();
        let (result, _, sent) = update(
            &["ads", "l", "--sha256", &sha, "--yes"],
            "3.3.3.3",
            vec![other],
        );
        assert!(result.unwrap_err().contains("other rules"));
        assert_eq!(sent, [Request::List]);
    }

    /// The largest list there can be still fits in one request.
    #[test]
    fn the_largest_list_fits_in_a_request() {
        let entries: Vec<AddrSpec> = (0..blocklist::MAX_ENTRIES)
            .map(|i| {
                format!("2001:db8:ffff:ffff:ffff:ffff:ffff:{i:x}-2001:db8:ffff:ffff:ffff:ffff:ffff:ffff")
                    .parse()
                    .unwrap()
            })
            .collect();
        let rules = blocklist::rules_for("bl.big", &entries);
        let request = Request::GroupReplace {
            name: "bl.big".into(),
            rules,
        };
        assert!(serde_json::to_string(&request).unwrap().len() < MAX_REQUEST);
    }

    #[test]
    fn list_files_are_read_with_a_limit() {
        let dir = std::env::temp_dir().join(format!("netgate-cli-list-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let file = dir.join("l.txt");
        let path = file.to_str().unwrap();
        std::fs::write(&file, "1.1.1.1\n").unwrap();
        assert_eq!(read_source(path).unwrap(), "1.1.1.1\n");
        std::fs::write(&file, [0xff, 0xfe]).unwrap();
        assert!(read_source(path).unwrap_err().contains("not UTF-8"));
        std::fs::write(&file, vec![b'a'; MAX_LIST_BYTES + 1]).unwrap();
        assert!(read_source(path).unwrap_err().contains("larger than"));
        assert!(read_source(dir.to_str().unwrap()).is_err());
        std::fs::remove_dir_all(&dir).unwrap();
        assert!(read_source(path).is_err());
    }
}
