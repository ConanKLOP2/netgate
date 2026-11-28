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
            c if c.contains('~') => return Err(PathError::ShortName),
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

#[cfg(test)]
mod tests {
    use super::*;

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
    fn rejects_too_long() {
        let p = format!("C:\\{}.exe", "a".repeat(300));
        assert_eq!(validate_exe_path(&p), Err(PathError::TooLong));
    }
}
