//! UI settings persisted in `%APPDATA%\netgate\ui.json`. Never panics: a missing, unreadable or
//! corrupt file means the defaults, and a failed save is ignored (the choice just does not persist).

use crate::i18n::LangSetting;
use serde::{Deserialize, Serialize};
use std::io::Write;
use std::path::{Path, PathBuf};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct Settings {
    pub language: LangSetting,
    /// Show an icon in the notification area; minimising then hides the window. Default false.
    pub tray: bool,
    /// Notify when a program is blocked for want of a rule (needs the icon). Default false.
    pub notify: bool,
}

impl Settings {
    /// Parses file contents; anything invalid yields the defaults.
    pub fn parse(text: &str) -> Self {
        serde_json::from_str(text).unwrap_or_default()
    }

    /// Reads the settings file; missing or unreadable means the defaults.
    pub fn load(path: &Path) -> Self {
        std::fs::read_to_string(path)
            .map(|t| Self::parse(&t))
            .unwrap_or_default()
    }

    /// Saves atomically (see [`write_atomic`]), creating the folder if needed.
    pub fn save(&self, path: &Path) -> std::io::Result<()> {
        let json = serde_json::to_string_pretty(self).map_err(std::io::Error::other)?;
        if let Some(dir) = path.parent() {
            std::fs::create_dir_all(dir)?;
        }
        write_atomic(path, json.as_bytes())
    }
}

/// Writes to a temp file next to the target, flushes, then renames over it. The folder must exist:
/// it is never created here, because the password lock must not create the service's data folder.
pub fn write_atomic(path: &Path, bytes: &[u8]) -> std::io::Result<()> {
    // A name of its own per write: two windows saving at once must not share (and truncate)
    // one temp file, nor delete each other's on failure. The last rename wins.
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.subsec_nanos());
    let tmp = path.with_extension(format!("json.{}.{nanos}.tmp", std::process::id()));
    let mut f = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&tmp)?;
    let written = f.write_all(bytes).and_then(|()| f.sync_all());
    drop(f);
    written
        .and_then(|()| std::fs::rename(&tmp, path))
        .inspect_err(|_| {
            let _ = std::fs::remove_file(&tmp);
        })
}

/// `%APPDATA%\netgate\ui.json`, if `%APPDATA%` is set.
pub fn settings_path() -> Option<PathBuf> {
    let base = std::env::var_os("APPDATA").filter(|v| !v.is_empty())?;
    Some(PathBuf::from(base).join("netgate").join("ui.json"))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp_dir(name: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("netgate-ui-test-{}-{name}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        d
    }

    #[test]
    fn parse_valid_and_invalid() {
        assert_eq!(
            Settings::parse(r#"{"language":"vi"}"#).language,
            LangSetting::Vi
        );
        assert_eq!(
            Settings::parse(r#"{"language":"en"}"#).language,
            LangSetting::En
        );
        assert_eq!(
            Settings::parse(r#"{"language":"auto"}"#).language,
            LangSetting::Auto
        );
        // Unknown language value, unknown fields, missing field, garbage, empty: all fall back.
        assert_eq!(
            Settings::parse(r#"{"language":"klingon"}"#).language,
            LangSetting::Auto
        );
        assert_eq!(Settings::parse(r#"{"x":1}"#).language, LangSetting::Auto);
        assert_eq!(Settings::parse("{}").language, LangSetting::Auto);
        assert_eq!(Settings::parse("not json").language, LangSetting::Auto);
        assert_eq!(Settings::parse("").language, LangSetting::Auto);
        assert_eq!(
            Settings::parse(r#"{"language":5}"#).language,
            LangSetting::Auto
        );
    }

    #[test]
    fn save_then_load_round_trips_atomically() {
        let dir = temp_dir("roundtrip");
        let path = dir.join("netgate").join("ui.json");
        let s = Settings {
            language: LangSetting::Vi,
            tray: true,
            notify: true,
        };
        s.save(&path).unwrap();
        assert_eq!(Settings::load(&path), s);
        let leftovers = std::fs::read_dir(path.parent().unwrap())
            .unwrap()
            .filter_map(Result::ok)
            .filter(|e| e.file_name().to_string_lossy().ends_with(".tmp"))
            .count();
        assert_eq!(leftovers, 0, "no temp file stays behind");
        // Overwrite keeps working.
        Settings {
            language: LangSetting::En,
            ..Settings::default()
        }
        .save(&path)
        .unwrap();
        assert_eq!(Settings::load(&path).language, LangSetting::En);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn load_missing_or_corrupt_file_gives_defaults() {
        let dir = temp_dir("corrupt");
        std::fs::create_dir_all(&dir).unwrap();
        assert_eq!(Settings::load(&dir.join("nope.json")), Settings::default());
        let bad = dir.join("ui.json");
        std::fs::write(&bad, b"\xff\xfe garbage").unwrap();
        assert_eq!(Settings::load(&bad), Settings::default());
        let _ = std::fs::remove_dir_all(&dir);
    }
}
