//! Translations and language choice. No egui types. English is the fallback for everything unknown.
//!
//! Adding a language: add a `Lang` variant (plus its entries in `Lang::ALL`, `code`, `native_name`,
//! `detect_lang`) and one column to the `strings!` table below; the "every key has text in every
//! language" test then guards the table.

use serde::{Deserialize, Serialize};

/// A language the UI can show.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Lang {
    En,
    Vi,
}

impl Lang {
    /// Every language (used by the tests that check the string table).
    #[cfg(test)]
    pub const ALL: [Lang; 2] = [Lang::En, Lang::Vi];

    /// Name of the language in that language (for the language menu).
    pub fn native_name(self) -> &'static str {
        match self {
            Lang::En => "English",
            Lang::Vi => "Tiếng Việt",
        }
    }
}

/// What the user picked in the language menu.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum LangSetting {
    En,
    Vi,
    /// Follow the Windows user locale (also what any unknown stored value means).
    #[default]
    #[serde(other)]
    Auto,
}

impl LangSetting {
    pub const ALL: [LangSetting; 3] = [LangSetting::Auto, LangSetting::En, LangSetting::Vi];

    /// The language to show, given the system language (already detected).
    pub fn resolve(self, system: Lang) -> Lang {
        match self {
            LangSetting::Auto => system,
            LangSetting::En => Lang::En,
            LangSetting::Vi => Lang::Vi,
        }
    }
}

/// Maps a Windows locale name such as `vi-VN` or `en-US` to a language.
/// Vietnamese for `vi...`, English for anything else (including empty or unknown).
pub fn detect_lang(locale: &str) -> Lang {
    let l = locale.trim().to_ascii_lowercase();
    let primary = l.split(['-', '_']).next().unwrap_or("");
    match primary {
        "vi" => Lang::Vi,
        _ => Lang::En,
    }
}

/// The language of the Windows user locale; English if it cannot be read.
pub fn system_lang() -> Lang {
    system_locale_name().map_or(Lang::En, |n| detect_lang(&n))
}

#[cfg(windows)]
fn system_locale_name() -> Option<String> {
    use windows::Win32::Globalization::GetUserDefaultLocaleName;
    // LOCALE_NAME_MAX_LENGTH (85) wide characters including the terminating NUL.
    let mut buf = [0u16; 85];
    // SAFETY: `buf` is a valid, writable slice; the call writes at most `buf.len()` UTF-16 units.
    let n = unsafe { GetUserDefaultLocaleName(&mut buf) };
    // The returned count includes the NUL; 0 means failure.
    let len = usize::try_from(n).ok()?.checked_sub(1)?;
    String::from_utf16(buf.get(..len)?).ok()
}

#[cfg(not(windows))]
fn system_locale_name() -> Option<String> {
    None
}

/// Replaces `{0}`, `{1}`, ... in `template` with `args`.
pub fn fmt(template: &str, args: &[&str]) -> String {
    let mut out = template.to_string();
    for (i, a) in args.iter().enumerate() {
        out = out.replace(&format!("{{{i}}}"), a);
    }
    out
}

/// `tr(lang, key)` with arguments substituted (see [`fmt`]).
pub fn tr_fmt(lang: Lang, key: Key, args: &[&str]) -> String {
    fmt(tr(lang, key), args)
}

macro_rules! strings {
    ($($key:ident => $en:expr, $vi:expr;)*) => {
        /// Every user-visible string.
        #[derive(Debug, Clone, Copy, PartialEq, Eq)]
        pub enum Key { $($key),* }

        impl Key {
            #[cfg(test)]
            pub const ALL: &'static [Key] = &[$(Key::$key),*];
        }

        pub fn tr(lang: Lang, key: Key) -> &'static str {
            match key {
                $(Key::$key => match lang { Lang::En => $en, Lang::Vi => $vi },)*
            }
        }
    };
}

strings! {
    // Top bar
    StatusConnecting => "Connecting to the service...", "Đang kết nối tới dịch vụ...";
    StatusConnected => "Connected", "Đã kết nối";
    StatusDisconnected => "Not connected", "Chưa kết nối";
    ModeBlockList => "mode: block list", "chế độ: danh sách chặn";
    ModeAllowList => "mode: allow list", "chế độ: danh sách cho phép";
    Panic => "PANIC", "PANIC";
    PanicHover => "Remove all netgate filters and delete every rule", "Gỡ toàn bộ bộ lọc của netgate và xóa mọi luật";
    LangMenu => "Language", "Ngôn ngữ";
    LangAuto => "Auto (system)", "Tự động (hệ thống)";
    // Tabs
    TabRules => "Rules", "Luật";
    TabLog => "Log", "Nhật ký";
    // Rules table
    RulesHeading => "Active rules", "Luật đang áp dụng";
    NoRules => "No rules yet.", "Chưa có luật nào.";
    ColId => "ID", "ID";
    ColApp => "Application", "Ứng dụng";
    ColDirection => "Direction", "Hướng";
    ColAction => "Action", "Hành động";
    ColExpires => "Expires", "Hết hạn";
    Remove => "Remove", "Xóa";
    DirOut => "Out", "Đi ra";
    DirIn => "In", "Đi vào";
    DirBoth => "Both", "Cả hai";
    ActionBlock => "Block", "Chặn";
    ActionAllow => "Allow", "Cho phép";
    AppPackage => "package: {0}", "gói: {0}";
    AppService => "service: {0}", "dịch vụ: {0}";
    RemPermanent => "permanent", "vĩnh viễn";
    RemExpired => "expired", "đã hết hạn";
    RemMinutes => "{0} min left", "còn {0} phút";
    // Add-rule form
    AddHeading => "Add a block rule", "Thêm luật chặn";
    ExeLabel => "Program (.exe)", "Chương trình (.exe)";
    ExeHint => r"C:\Program Files\App\app.exe", r"C:\Program Files\App\app.exe";
    DirectionLabel => "Direction", "Hướng";
    MinutesLabel => "Minutes", "Số phút";
    MinutesHint => "empty = permanent", "để trống = vĩnh viễn";
    BlockButton => "Block this app", "Chặn ứng dụng này";
    AddNote => "The service currently supports block rules only and reports an error if it refuses a request.", "Hiện dịch vụ chỉ hỗ trợ luật chặn; dịch vụ sẽ báo lỗi nếu từ chối một yêu cầu.";
    // Log
    LogHeading => "Connection log", "Nhật ký kết nối";
    FilterLabel => "Filter", "Lọc";
    FilterHint => "app, protocol, address...", "ứng dụng, giao thức, địa chỉ...";
    Pause => "Pause", "Tạm dừng";
    RowsCount => "{0} rows", "{0} dòng";
    LogEmpty => "No events yet.", "Chưa có sự kiện nào.";
    ColTime => "Time", "Giờ";
    ColKind => "Type", "Loại";
    ColProto => "Protocol", "Giao thức";
    ColRemote => "Remote address", "Địa chỉ đích";
    KindDrop => "Dropped", "Chặn";
    KindAllow => "Allowed", "Cho qua";
    // New apps
    NewAppsHeading => "New apps seen", "Ứng dụng mới";
    NewAppsHint => "The service can only block for now (allow-list mode is not supported), so this lists apps seen in events that have no rule yet; it does not control connections.", "Hiện dịch vụ chỉ có thể chặn (chế độ danh sách cho phép chưa được hỗ trợ), nên danh sách này chỉ liệt kê các ứng dụng đã thấy chưa có luật, không kiểm soát kết nối.";
    NewAppsEmpty => "No apps.", "Không có ứng dụng nào.";
    BlockShort => "Block", "Chặn";
    NewAppCounts => "(dropped {0}, allowed {1})", "(chặn {0}, cho qua {1})";
    // Errors
    ErrPrefix => "Error", "Lỗi";
    ErrExeEmpty => "Enter the path to the .exe file", "Hãy nhập đường dẫn tới file .exe";
    ErrMinutesInvalid => "Minutes must be a positive whole number", "Số phút phải là số nguyên dương";
    ErrMinutesTooLarge => "Too many minutes", "Số phút quá lớn";
    ErrServiceNotRunning => "The service is not running. Start `netgate-service run` as Administrator.", "Dịch vụ chưa chạy. Hãy chạy `netgate-service run` bằng quyền Administrator.";
    ErrAccessDenied => "Access denied: run netgate as Administrator.", "Bị từ chối truy cập: hãy chạy netgate bằng quyền Administrator.";
    ErrServiceBusy => "The service is busy, try again.", "Dịch vụ đang bận, hãy thử lại.";
    ErrConnectionClosed => "The service closed the connection.", "Dịch vụ đã đóng kết nối.";
    ErrUnexpectedReply => "Unexpected reply from the service.", "Phản hồi không mong đợi từ dịch vụ.";
}

/// Raw message the worker reports for a reply the UI did not expect (matched by [`known_error`]).
pub const UNEXPECTED_REPLY: &str = "unexpected reply from the service";

/// Maps a known English error from `netgate_core::client` (or the worker) to its translation key.
pub fn known_error(raw: &str) -> Option<Key> {
    let r = raw.trim();
    if r.starts_with("service is not running") {
        Some(Key::ErrServiceNotRunning)
    } else if r.starts_with("access denied") {
        Some(Key::ErrAccessDenied)
    } else if r.starts_with("service is busy") {
        Some(Key::ErrServiceBusy)
    } else if r.starts_with("service closed the connection") {
        Some(Key::ErrConnectionClosed)
    } else if r == UNEXPECTED_REPLY {
        Some(Key::ErrUnexpectedReply)
    } else {
        None
    }
}

/// Text for an error coming from the service or pipe client: translated when known, otherwise
/// the raw text behind a localized "Error" prefix.
pub fn describe_error(lang: Lang, raw: &str) -> String {
    match known_error(raw) {
        Some(k) => tr(lang, k).to_string(),
        None => format!("{}: {}", tr(lang, Key::ErrPrefix), raw),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_key_has_text_in_every_language() {
        for &lang in &Lang::ALL {
            for &key in Key::ALL {
                assert!(
                    !tr(lang, key).trim().is_empty(),
                    "{key:?} is empty in {lang:?}"
                );
            }
        }
        assert!(Key::ALL.len() > 50);
    }

    #[test]
    fn placeholders_match_between_languages() {
        for &key in Key::ALL {
            for n in 0..3 {
                let p = format!("{{{n}}}");
                assert_eq!(
                    tr(Lang::En, key).contains(&p),
                    tr(Lang::Vi, key).contains(&p),
                    "{key:?} placeholder {p}"
                );
            }
        }
    }

    #[test]
    fn locale_detection() {
        assert_eq!(detect_lang("vi-VN"), Lang::Vi);
        assert_eq!(detect_lang("vi"), Lang::Vi);
        assert_eq!(detect_lang("VI-vn"), Lang::Vi);
        assert_eq!(detect_lang(" vi_VN "), Lang::Vi);
        assert_eq!(detect_lang("en-US"), Lang::En);
        assert_eq!(detect_lang("fr-FR"), Lang::En);
        assert_eq!(detect_lang("vix-XX"), Lang::En);
        assert_eq!(detect_lang(""), Lang::En);
        assert_eq!(detect_lang("???"), Lang::En);
    }

    #[test]
    fn setting_resolves() {
        assert_eq!(LangSetting::Auto.resolve(Lang::Vi), Lang::Vi);
        assert_eq!(LangSetting::Auto.resolve(Lang::En), Lang::En);
        assert_eq!(LangSetting::En.resolve(Lang::Vi), Lang::En);
        assert_eq!(LangSetting::Vi.resolve(Lang::En), Lang::Vi);
    }

    #[test]
    fn formatting() {
        assert_eq!(fmt("a {0} b {1} {0}", &["x", "y"]), "a x b y x");
        assert_eq!(tr_fmt(Lang::En, Key::RemMinutes, &["5"]), "5 min left");
        assert_eq!(tr_fmt(Lang::Vi, Key::RemMinutes, &["5"]), "còn 5 phút");
    }

    #[test]
    fn known_errors_are_mapped() {
        assert_eq!(
            known_error("service is not running (start netgate-service run, elevated)"),
            Some(Key::ErrServiceNotRunning)
        );
        assert_eq!(
            known_error("access denied: run this from an elevated shell"),
            Some(Key::ErrAccessDenied)
        );
        assert_eq!(
            known_error("service is busy, try again"),
            Some(Key::ErrServiceBusy)
        );
        assert_eq!(
            known_error("service closed the connection"),
            Some(Key::ErrConnectionClosed)
        );
        assert_eq!(known_error(UNEXPECTED_REPLY), Some(Key::ErrUnexpectedReply));
        assert_eq!(known_error("bad reply: eof"), None);
        assert_eq!(known_error(""), None);
    }

    #[test]
    fn unknown_error_keeps_raw_text_with_prefix() {
        assert_eq!(
            describe_error(Lang::En, "bad reply: eof"),
            "Error: bad reply: eof"
        );
        assert_eq!(
            describe_error(Lang::Vi, "bad reply: eof"),
            "Lỗi: bad reply: eof"
        );
        assert_eq!(
            describe_error(Lang::Vi, "service is busy, try again"),
            tr(Lang::Vi, Key::ErrServiceBusy)
        );
    }
}
