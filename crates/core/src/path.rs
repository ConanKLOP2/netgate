//! Lexical validation of user-given executable paths.
//!
//! Only accepts absolute local drive paths (`C:\dir\app.exe`). Filesystem-level canonicalisation
//! (links, final path) is the job of the caller that can touch the disk; this layer rejects
//! everything that is unsafe by shape alone.

use std::fmt;

#[derive(Debug, PartialEq, Eq)]
pub enum PathError {
    Empty,
    TooLong,
    NotAbsoluteDrivePath,
    Unc,
    DeviceNamespace,
    ParentComponent,
    ShortName,
    ForbiddenChar(char),
    NotExe,
}

impl fmt::Display for PathError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Empty => write!(f, "path is empty"),
            Self::TooLong => write!(f, "path is too long"),
            Self::NotAbsoluteDrivePath => write!(f, "path must look like C:\\dir\\app.exe"),
            Self::Unc => write!(f, "UNC paths are not allowed"),
            Self::DeviceNamespace => write!(f, "device or extended paths are not allowed"),
            Self::ParentComponent => write!(f, "'.' and '..' components are not allowed"),
            Self::ShortName => write!(f, "8.3 short names ('~') are not allowed"),
            Self::ForbiddenChar(c) => write!(f, "forbidden character {c:?}"),
            Self::NotExe => write!(f, "path must end with .exe"),
        }
    }
}

impl std::error::Error for PathError {}

const MAX_LEN: usize = 260;

/// Validate and normalise (backslashes, no trailing separator). Returns the cleaned path.
pub fn validate_exe_path(input: &str) -> Result<String, PathError> {
    let s = input.trim();
    if s.is_empty() {
        return Err(PathError::Empty);
    }
    if s.len() > MAX_LEN {
        return Err(PathError::TooLong);
    }
    let norm = s.replace('/', "\\");
    if norm.starts_with("\\\\") {
        return Err(
            if norm.starts_with("\\\\?\\") || norm.starts_with("\\\\.\\") {
                PathError::DeviceNamespace
            } else {
                PathError::Unc
            },
        );
    }
    if let Some(c) = norm
        .chars()
        .find(|c| c.is_control() || matches!(c, '<' | '>' | '"' | '|' | '?' | '*'))
    {
        return Err(PathError::ForbiddenChar(c));
    }
    let b = norm.as_bytes();
    if b.len() < 4 || !b[0].is_ascii_alphabetic() || b[1] != b':' || b[2] != b'\\' {
        return Err(PathError::NotAbsoluteDrivePath);
    }
    // A ':' anywhere else would be an alternate data stream.
    if norm[2..].contains(':') {
        return Err(PathError::ForbiddenChar(':'));
    }
    let mut parts = Vec::new();
    for comp in norm[3..].split('\\') {
        match comp {
            "" => return Err(PathError::NotAbsoluteDrivePath),
            "." | ".." => return Err(PathError::ParentComponent),
            c if is_short_name(c) => return Err(PathError::ShortName),
            c if is_dos_device(c) => return Err(PathError::DeviceNamespace),
            c if c.ends_with('.') || c.ends_with(' ') => {
                return Err(PathError::ForbiddenChar(c.chars().last().unwrap_or(' ')))
            }
            c => parts.push(c),
        }
    }
    let last = parts.last().copied().unwrap_or("");
    if !last.to_ascii_lowercase().ends_with(".exe") {
        return Err(PathError::NotExe);
    }
    let mut out = String::new();
    out.push(char::from(b[0]).to_ascii_uppercase());
    out.push_str(":\\");
    out.push_str(&parts.join("\\"));
    Ok(out)
}

/// `NUL.exe`, `COM1.exe`, ...: Win32 resolves these names to devices, whatever the extension.
fn is_dos_device(c: &str) -> bool {
    let stem = c.split('.').next().unwrap_or("").to_ascii_uppercase();
    matches!(
        stem.as_str(),
        "CON" | "PRN" | "AUX" | "NUL" | "CONIN$" | "CONOUT$"
    ) || ((stem.starts_with("COM") || stem.starts_with("LPT"))
        && stem.len() == 4
        && matches!(stem.as_bytes()[3], b'1'..=b'9'))
}

/// True for an 8.3 short name such as `PROGRA~1` or `PROGRA~1.EXE`: 1 to 6 base characters, `~`,
/// digits, then an optional extension of at most 3 characters. A folder that merely contains a
/// `~` (`App~Name`) is a legitimate long name. Real short names that sneak past this shape are
/// still caught by the canonical-path comparison done where the path is resolved.
fn is_short_name(c: &str) -> bool {
    let Some(i) = c.find('~') else {
        return false;
    };
    let (base, rest) = (&c[..i], &c[i + 1..]);
    let digits = rest.chars().take_while(char::is_ascii_digit).count();
    let ext = &rest[digits..];
    (1..=6).contains(&base.chars().count())
        && digits > 0
        && (ext.is_empty() || (ext.starts_with('.') && ext.len() <= 4 && !ext[1..].contains('.')))
}

/// True for characters that could hide or reorder what a printed path really says: controls,
/// line separators, bidirectional marks and overrides, zero-width and other invisible characters.
pub fn is_deceptive(c: char) -> bool {
    c.is_control()
        // Every other blank (no-break space, em space, the blank Braille cell) looks like the
        // ordinary space of `Program Files`.
        || (c != ' ' && (c.is_whitespace() || c == '\u{2800}'))
        || matches!(
            c,
            '\u{00ad}'
                | '\u{034f}'
                | '\u{061c}'
                | '\u{115f}'
                | '\u{1160}'
                | '\u{17b4}'
                | '\u{17b5}'
                | '\u{180b}'..='\u{180f}'
                | '\u{200b}'..='\u{200f}'
                | '\u{2028}'..='\u{202e}'
                | '\u{2060}'..='\u{206f}'
                | '\u{3164}'
                | '\u{fe00}'..='\u{fe0f}'
                | '\u{feff}'
                | '\u{ffa0}'
                | '\u{fff9}'..='\u{fffb}'
                | '\u{1d173}'..='\u{1d17a}'
                | '\u{e0000}'..='\u{e0fff}'
        )
}

/// A path as it is safe to show: deceptive characters become `\u{..}`.
pub fn safe_path(p: &str) -> String {
    let mut out = String::with_capacity(p.len());
    for c in p.chars() {
        if is_deceptive(c) {
            out.extend(c.escape_unicode());
        } else {
            out.push(c);
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_path_error_says_what_is_wrong() {
        assert_eq!(PathError::NotExe.to_string(), "path must end with .exe");
    }

    #[test]
    fn look_alike_blanks_are_spelled_out_but_ordinary_spaces_stay() {
        for c in ['\u{a0}', '\u{2003}', '\u{202f}', '\u{3000}', '\u{2800}'] {
            assert!(is_deceptive(c), "{c:?}");
        }
        assert!(!is_deceptive(' '));
        assert_eq!(
            safe_path("C:\\Program\u{a0}Files\\a.exe"),
            r"C:\Program\u{a0}Files\a.exe"
        );
        assert_eq!(
            safe_path(r"C:\Program Files\a.exe"),
            r"C:\Program Files\a.exe"
        );
    }

    #[test]
    fn dos_device_names_are_refused_but_lookalikes_are_not() {
        for p in [
            r"C:\x\NUL.exe",
            r"C:\x\con.exe",
            r"C:\x\Com1.exe",
            r"C:\x\lpt9.exe",
            r"C:\x\aux.tmp.exe",
        ] {
            assert_eq!(validate_exe_path(p), Err(PathError::DeviceNamespace), "{p}");
        }
        for p in [
            r"C:\x\com10.exe",
            r"C:\x\com0.exe",
            r"C:\x\nullable.exe",
            r"C:\x\console.exe",
        ] {
            assert!(validate_exe_path(p).is_ok(), "{p}");
        }
    }

    #[test]
    fn accepts_and_normalises() {
        assert_eq!(
            validate_exe_path(" c:/Program Files/App/app.EXE ").as_deref(),
            Ok("C:\\Program Files\\App\\app.EXE")
        );
    }

    #[test]
    fn rejects_bad_shapes() {
        use PathError::*;
        let cases = [
            ("", Empty),
            ("app.exe", NotAbsoluteDrivePath),
            ("C:\\a\\..\\b.exe", ParentComponent),
            ("C:\\a\\.\\b.exe", ParentComponent),
            ("\\\\srv\\share\\a.exe", Unc),
            ("\\\\?\\C:\\a.exe", DeviceNamespace),
            ("C:\\PROGRA~1\\a.exe", ShortName),
            ("C:\\a\\b.txt", NotExe),
            ("C:\\a\\b.exe:stream", ForbiddenChar(':')),
            ("C:\\a\\b.exe.", ForbiddenChar('.')),
            ("C:\\a\\b|c.exe", ForbiddenChar('|')),
            ("C:\\a\\\\b.exe", NotAbsoluteDrivePath),
        ];
        for (input, want) in cases {
            assert_eq!(validate_exe_path(input), Err(want), "{input}");
        }
    }

    #[test]
    fn only_short_name_shapes_are_refused() {
        assert!(is_short_name("PROGRA~1"));
        assert!(is_short_name("PROGRA~1.EXE"));
        assert!(is_short_name("A~12"));
        assert!(!is_short_name("App~Name"));
        assert!(!is_short_name("my~tool"));
        assert!(!is_short_name("tilde~"));
        assert!(!is_short_name("LONGERNAME~1"));
        assert!(!is_short_name("plain"));
        assert_eq!(
            validate_exe_path("C:\\Apps\\App~Name\\a.exe").as_deref(),
            Ok("C:\\Apps\\App~Name\\a.exe")
        );
    }

    #[test]
    fn rejects_too_long() {
        let p = format!("C:\\{}.exe", "a".repeat(300));
        assert_eq!(validate_exe_path(&p), Err(PathError::TooLong));
    }

    #[test]
    fn the_length_limit_is_inclusive() {
        let at = |n: usize| format!(r"C:\{}.exe", "a".repeat(n - r"C:\.exe".len()));
        assert_eq!(at(MAX_LEN).len(), MAX_LEN);
        assert!(validate_exe_path(&at(MAX_LEN)).is_ok());
        assert_eq!(validate_exe_path(&at(MAX_LEN + 1)), Err(PathError::TooLong));
    }

    #[test]
    fn only_a_drive_letter_colon_and_backslash_start_a_path() {
        for p in [
            "C",
            "C:",
            r"C:\",
            r"1:\a.exe",
            r"C;\a.exe",
            r"C:a\b.exe",
            r"\a\b.exe",
        ] {
            assert_eq!(
                validate_exe_path(p),
                Err(PathError::NotAbsoluteDrivePath),
                "{p}"
            );
        }
        // Four characters are enough for a shape; this one just is no program.
        assert_eq!(validate_exe_path(r"C:\a"), Err(PathError::NotExe));
    }

    #[test]
    fn the_extension_of_a_short_name_has_at_most_three_characters() {
        assert!(is_short_name("A~1."));
        assert!(is_short_name("A~1.abc"));
        assert!(!is_short_name("A~1.abcd"));
        assert!(!is_short_name("A~1abc"));
        assert!(!is_short_name("A~1.a.b"));
        assert!(!is_short_name("~1"), "a short name has a base");
        assert!(is_short_name("ABCDEF~1"));
        assert!(!is_short_name("ABCDEFG~1"));
    }
}
