//! Translations and language choice. No egui types. English is the fallback for everything unknown.
//!
//! Adding a language: add a `Lang` variant (plus its entries in `Lang::ALL`, `native_name`,
//! `lang_from_langid`), the matching `LangSetting` variant (plus `LangSetting::ALL`, `resolve` and its
//! label in `language_menu` in `main.rs`) and one column to the `strings!` table below; the "every key
//! has text in every language" test then guards the table.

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

/// Maps a Windows LANGID (primary language in the low 10 bits) to a language.
/// Vietnamese (0x2A) for any sub-language, English for everything else.
pub fn lang_from_langid(id: u16) -> Lang {
    const LANG_VIETNAMESE: u16 = 0x2A;
    if id & 0x3FF == LANG_VIETNAMESE {
        Lang::Vi
    } else {
        Lang::En
    }
}

/// The Windows display (UI) language of the current user; English if it cannot be read.
pub fn system_lang() -> Lang {
    system_langid().map_or(Lang::En, lang_from_langid)
}

#[cfg(windows)]
fn system_langid() -> Option<u16> {
    use windows::Win32::Globalization::GetUserDefaultUILanguage;
    // SAFETY: takes no arguments and only returns a value.
    let id = unsafe { GetUserDefaultUILanguage() };
    (id != 0).then_some(id)
}

#[cfg(not(windows))]
fn system_langid() -> Option<u16> {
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
    PanicTitle => "Run PANIC?", "Chạy PANIC?";
    PanicWarn => "PANIC removes ALL netgate filters and DELETES all {0} rule(s). It cannot be undone. Use it to get the network back at once.", "PANIC gỡ TOÀN BỘ bộ lọc của netgate và XÓA cả {0} luật, không hoàn tác được. Dùng khi cần có lại mạng ngay.";
    PanicNow => "PANIC now", "PANIC ngay";
    RemoveConfirm => "Sure?", "Chắc chắn?";
    Working => "Working...", "Đang xử lý...";
    DownTitle => "Not connected to the netgate service", "Chưa kết nối tới dịch vụ netgate";
    DownHelp => "Start netgate-service as administrator (netgate-service run). The controls are disabled and the values shown earlier are cleared because they may no longer be true. Filters of a service that stopped are removed with it; netgate panic in an elevated shell is the fallback.", "Hãy chạy netgate-service bằng quyền quản trị (netgate-service run). Các nút đã bị khóa và số liệu cũ đã bị xóa vì có thể không còn đúng. Bộ lọc của dịch vụ đã dừng sẽ mất theo nó; dùng netgate panic trong cửa sổ quản trị nếu cần.";
    NotConnectedEmpty => "Not connected.", "Chưa kết nối.";
    AllowInactive => "Block-list mode is on: this allow rule is stored but does nothing until you enter allow-list mode.", "Đang ở chế độ block-list: luật cho phép này chỉ được lưu, chưa có tác dụng cho tới khi bạn vào chế độ allow-list.";
    PanicHover => "Remove all netgate filters and delete every rule", "Gỡ toàn bộ bộ lọc của netgate và xóa mọi luật";
    LangMenu => "Language", "Ngôn ngữ";
    LangAuto => "Auto (system)", "Tự động (hệ thống)";
    // Tabs
    TabRules => "Rules", "Luật";
    TabLog => "Log", "Nhật ký";
    TabStats => "Statistics", "Thống kê";
    // Statistics
    StatsHeading => "Connections per program", "Kết nối theo chương trình";
    StatsSince => "Counting since {0}", "Đếm từ {0}";
    StatsClear => "Clear", "Xóa số đếm";
    StatsClearHelp => "Start counting again from zero. Rules and the log stay.", "Đếm lại từ đầu. Luật và nhật ký được giữ nguyên.";
    StatsEmpty => "Nothing counted yet.", "Chưa đếm được kết nối nào.";
    StatsNone => "No statistics received yet. An older service does not provide them.", "Chưa nhận được thống kê. Dịch vụ phiên bản cũ không có phần này.";
    StatsNote => "Allowed connections are counted only where Windows audits them. Traffic volume is not measured.", "Kết nối cho qua chỉ được đếm khi Windows có kiểm toán (audit) chúng. Không đo lưu lượng.";
    StatsMissed => "{0} event(s) came too fast and were not counted.", "{0} sự kiện đến quá nhanh nên không được đếm.";
    StatsEvicted => "Too many programs: {0} were dropped from the counts.", "Quá nhiều chương trình: {0} chương trình bị loại khỏi số đếm.";
    StatsNoApp => "(no program)", "(không rõ chương trình)";
    ColProgram => "Program", "Chương trình";
    ColBlocked => "Blocked", "Chặn";
    ColByNetgate => "netgate", "netgate";
    ColByNetgateHelp => "Of the blocked connections, those dropped by netgate", "Trong số bị chặn, số do netgate chặn";
    ColAllowed => "Allowed", "Cho qua";
    ColLastRemote => "Last blocked peer", "Đầu kia bị chặn gần nhất";
    ColLastSeen => "Last seen", "Lần cuối";
    DaysAgo => "{0} d ago", "{0} ngày trước";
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
    AppAny => "Any application", "Mọi ứng dụng";
    AppAnyCount => "Any application ({0})", "Mọi ứng dụng ({0})";
    AddressOne => "1 address", "1 địa chỉ";
    AddressMany => "{0} addresses", "{0} địa chỉ";
    AddressMore => "and {0} more", "và {0} địa chỉ nữa";
    RemPermanent => "permanent", "vĩnh viễn";
    RemExpired => "expired", "đã hết hạn";
    RemMinutes => "{0} min left", "còn {0} phút";
    // Add-rule form
    AddHeading => "Add a rule", "Thêm luật";
    ActionLabel => "Action", "Hành động";
    ExeLabel => "Program (.exe)", "Chương trình (.exe)";
    ExeHint => r"C:\Program Files\App\app.exe", r"C:\Program Files\App\app.exe";
    DirectionLabel => "Direction", "Hướng";
    MinutesLabel => "Minutes", "Số phút";
    MinutesHint => "empty = permanent", "để trống = vĩnh viễn";
    BlockButton => "Block this app", "Chặn ứng dụng này";
    AllowButton => "Allow this app", "Cho phép ứng dụng này";
    AddNote => "Allow rules only take effect in allow-list mode.", "Luật cho phép chỉ có hiệu lực ở chế độ allow-list.";
    // Groups and schedules
    GroupLabel => "Group (optional)", "Nhóm (không bắt buộc)";
    GroupHint => "e.g. games", "ví dụ: games";
    ScheduleHeading => "Schedule", "Lịch";
    ScheduleHeadingOn => "Schedule (on)", "Lịch (đang bật)";
    ScheduleCheck => "Only during these hours", "Chỉ trong khung giờ này";
    ScheduleStart => "From (HH:MM)", "Từ (HH:MM)";
    ScheduleEnd => "To (HH:MM)", "Đến (HH:MM)";
    ScheduleNote => "Hours use this PC's current offset, {0}, which is stored in the rule: changing the time zone later does not move them, and daylight saving time is not followed. An end that is not after the start means the next day.", "Giờ được tính theo độ lệch hiện tại của máy này, {0}, và được lưu trong luật: đổi múi giờ sau này không làm khung giờ thay đổi, và không theo giờ mùa hè. Giờ kết thúc không sau giờ bắt đầu được hiểu là ngày hôm sau.";
    DayMon => "Mon", "T2";
    DayTue => "Tue", "T3";
    DayWed => "Wed", "T4";
    DayThu => "Thu", "T5";
    DayFri => "Fri", "T6";
    DaySat => "Sat", "T7";
    DaySun => "Sun", "CN";
    EveryDay => "every day", "mỗi ngày";
    NextDay => "{0} (next day)", "{0} (hôm sau)";
    HoverGroup => "Group: {0}", "Nhóm: {0}";
    HoverSchedule => "Schedule: {0}", "Lịch: {0}";
    OffMark => "[off]", "[tắt]";
    OffGroup => "Off: the group {0} is switched off.", "Đang tắt: nhóm {0} đã bị tắt.";
    OffSchedule => "Off: outside its schedule.", "Đang tắt: ngoài khung giờ của luật.";
    OffOther => "Switched off for now.", "Đang tắt.";
    GroupsHeading => "Groups ({0})", "Nhóm luật ({0})";
    GroupOn => "On", "Bật";
    GroupOnName => "Group on: {0}", "Bật nhóm: {0}";
    GroupRemoveName => "Remove group {0}", "Xóa nhóm {0}";
    GroupSureName => "Sure? group {0}", "Chắc chắn? nhóm {0}";
    GroupCount => "{0} ({1} rule(s))", "{0} ({1} luật)";
    BlocklistRow => "Blocklist ({1}): {0}", "Danh sách chặn ({1}): {0}";
    BlocklistPrograms => "program rules: {0}", "luật theo chương trình: {0}";
    BlocklistHidden => "{0} blocklist rule(s) hidden (see Groups). Update: netgate blocklist update", "Ẩn {0} luật danh sách chặn (xem Nhóm). Cập nhật: netgate blocklist update";
    MsgGroupReplaced => "Group {0} replaced: {1} new rule(s), {2} old one(s) removed", "Đã thay nhóm {0}: {1} luật mới, đã xóa {2} luật cũ";
    MsgGroupOldKept => "{0} old rule(s) could NOT be removed (try again)", "{0} luật cũ CHƯA xóa được (hãy thử lại)";
    MsgGroupNotReplaced => "Group {0} NOT replaced: {1}", "CHƯA thay được nhóm {0}: {1}";
    MsgNothingChanged => "nothing was changed", "không có gì thay đổi";
    MsgGroupNewStuck => "{0} new rule(s) could not be removed again and stay", "{0} luật mới không gỡ lại được và vẫn còn";
    ErrGroupInvalid =>"A group name has at most 64 letters without accents, digits, '.', '_' or '-' (no spaces)", "Tên nhóm gồm tối đa 64 chữ không dấu, chữ số, '.', '_' hoặc '-' (không có khoảng trắng)";
    ErrScheduleDays => "Choose at least one day", "Hãy chọn ít nhất một ngày";
    ErrScheduleTime => "Write both hours as HH:MM, for example 08:00 and 17:30 (24:00 only as the end)", "Hãy ghi cả hai giờ theo dạng HH:MM, ví dụ 08:00 và 17:30 (24:00 chỉ dùng cho giờ kết thúc)";
    ErrScheduleEmpty => "The start and the end must differ", "Giờ bắt đầu và giờ kết thúc phải khác nhau";
    ErrScheduleOffset => "The time zone of this PC is outside UTC-14 to UTC+14", "Múi giờ của máy này nằm ngoài khoảng UTC-14 đến UTC+14";
    MsgGroupOn => "Group {0} switched on: {1} rule(s)", "Đã bật nhóm {0}: {1} luật";
    MsgGroupOff => "Group {0} switched off: {1} rule(s)", "Đã tắt nhóm {0}: {1} luật";
    MsgGroupRemoved => "Group {0}: {1} rule(s) removed", "Nhóm {0}: đã xóa {1} luật";
    MsgGroupKept => "{0} NOT removed, their filters could not be deleted (try again)", "{0} luật CHƯA được xóa: không gỡ được bộ lọc (hãy thử lại)";
    ErrNoGroup => "No rule is in group {0}", "Không có luật nào thuộc nhóm {0}";
    ErrTooManyGroupsOff => "At most {0} groups can be switched off", "Chỉ có thể tắt tối đa {0} nhóm";
    MsgRuleReason => "Rule {0}: {1}", "Luật {0}: {1}";
    WhyNotWithdrawn => "could not withdraw its filters", "không thu hồi được bộ lọc";
    WhyNotInstalled => "could not install its filters", "không cài được bộ lọc";
    WhyReverting => "not granted, allow-list mode is reverting", "chưa cấp quyền, chế độ allow-list đang quay lại";
    WhyPanicUnfinished => "not installed, the last panic did not finish", "chưa cài, lần PANIC trước chưa hoàn tất";
    // Pinned programs
    PinCheck => "Pin the file content (SHA-256)", "Ghim nội dung file (SHA-256)";
    PinHelp => "The rule remembers what the file contains. An allow rule grants nothing once the file changes (also after a normal update) until you trust the new file. A block rule keeps working and warns. Renaming or moving a blocked program still escapes a block rule.", "Luật ghi nhớ nội dung file. Luật cho phép hết tác dụng khi file đổi (kể cả khi cập nhật bình thường) cho tới khi bạn tin cậy file mới. Luật chặn vẫn chạy và cảnh báo. Đổi tên hoặc chuyển chỗ chương trình vẫn thoát được luật chặn.";
    PinHeading => "Pinned programs that do not match", "Chương trình đã ghim không khớp";
    PinChanged => "Rule {0}: the program changed.", "Luật {0}: chương trình đã thay đổi.";
    PinUnreadable => "Rule {0}: the program cannot be read.", "Luật {0}: không đọc được chương trình.";
    PinUnchecked => "Rule {0}: not checked yet, nothing is granted.", "Luật {0}: chưa kiểm tra, chưa cấp quyền.";
    PinStillAllowed => "Its permit could not be withdrawn yet.", "Chưa thu hồi được quyền cho phép.";
    PinTrust => "Trust new file", "Tin file mới";
    MsgPinAdded => "Rule {0} added and pinned", "Đã thêm và ghim luật {0}";
    MsgPinUnchecked => "Rule {0} added. Its pin is not checked yet; an allow rule grants nothing until then.", "Đã thêm luật {0}. Mã ghim chưa được kiểm tra; trước đó luật cho phép chưa cấp quyền.";
    MsgPinNotInForce => "Rule {0} pinned, but the permit was NOT granted: {1}", "Đã ghim luật {0} nhưng CHƯA cấp quyền: {1}";
    MsgPinned => "Rule {0} now trusts the current file", "Luật {0} đã tin cậy file hiện tại";
    MsgPinWithheld => "Pinned allow rules are NOT granted yet: each is granted once its program has been read and matches.", "Luật cho phép đã ghim CHƯA được cấp quyền: mỗi luật được cấp khi chương trình đã đọc xong và khớp.";
    ErrCannotPin => "Cannot pin", "Không ghim được";
    // Mode panel
    ModeHeading => "Mode", "Chế độ";
    ModeBlockHelp => "Everything is allowed except apps with a block rule.", "Mọi thứ được phép, trừ các ứng dụng có luật chặn.";
    ModeAllowHelp => "Everything is blocked except loopback, DHCP, DNS, ICMPv6 and apps with an allow rule.", "Mọi thứ bị chặn, trừ loopback, DHCP, DNS, ICMPv6 và ứng dụng có luật cho phép.";
    EnterAllowList => "Enter allow-list mode...", "Vào chế độ allow-list...";
    LeaveAllowList => "Back to block-list mode", "Quay lại chế độ block-list";
    ConfirmTitle => "Enable allow-list mode?", "Bật chế độ allow-list?";
    ConfirmWarning => "This blocks ALL network traffic except loopback, DHCP, DNS, ICMPv6 and apps with an allow rule. It can cut this PC off the network, including remote sessions. If you do not confirm within 60 seconds it reverts by itself. PANIC always restores the network.", "Chế độ này chặn TOÀN BỘ lưu lượng mạng, trừ loopback, DHCP, DNS, ICMPv6 và ứng dụng có luật cho phép. Máy có thể mất mạng, kể cả phiên điều khiển từ xa. Nếu không xác nhận trong 60 giây, chế độ tự quay lại. Nút PANIC luôn khôi phục mạng.";
    ConfirmUnderstand => "I understand, this PC may lose network access", "Tôi hiểu, máy có thể mất kết nối mạng";
    ConfirmEnable => "Enable", "Bật";
    Cancel => "Cancel", "Hủy";
    PendingBanner => "Allow-list mode is on. Keep it? Reverts to block-list in {0} s.", "Chế độ allow-list đang bật. Giữ lại? Tự quay về block-list sau {0} giây.";
    KeepButton => "Keep allow-list mode", "Giữ chế độ allow-list";
    RevertingBanner => "Reverting to block-list mode...", "Đang quay về chế độ block-list...";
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
    NewAppsHint => "Apps seen in connection events that have no rule yet. Windows cannot hold a new app's first connection to ask you first, so this list does not control connections.", "Các ứng dụng đã xuất hiện trong nhật ký kết nối mà chưa có luật. Windows không giữ kết nối đầu tiên của ứng dụng mới để hỏi bạn, nên danh sách này không kiểm soát kết nối.";
    CloseTitle => "Allow-list mode is waiting for your confirmation", "Chế độ allow-list đang chờ bạn xác nhận";
    CloseWarn => "If you close this window the service still reverts to block-list mode in {0} s unless you confirm with `netgate confirm` from an elevated shell.", "Nếu đóng cửa sổ này, dịch vụ vẫn tự quay về block-list sau {0} giây trừ khi bạn xác nhận bằng `netgate confirm` trong shell quản trị.";
    CloseAnyway => "Close anyway", "Vẫn đóng";
    KeepOpen => "Keep the window open", "Giữ cửa sổ";
    WarnPrefix => "Service warning:", "Cảnh báo từ dịch vụ:";
    MsgRuleNotRemoved => "Rule {0} was NOT removed: its filter could not be deleted, try again", "Luật {0} CHƯA được xóa: không gỡ được bộ lọc, hãy thử lại";
    MsgNothingToConfirm => "Nothing to confirm", "Không có gì để xác nhận";
    MsgConfirmExpired => "The confirmation window has expired, reverting to block-list mode", "Đã hết thời gian xác nhận, đang quay về chế độ block-list";
    MsgModeBlock => "Back in block-list mode", "Đã quay về chế độ block-list";
    MsgPanicFailed => "PANIC did not fully succeed", "PANIC chưa hoàn tất";
    MsgImportRefused => "Import refused", "Nhập bị từ chối";
    MsgCouldNotLeave => "Could not leave allow-list mode, it is still on", "Chưa thoát được chế độ allow-list, vẫn đang bật";
    NewAppsEmpty => "No apps.", "Không có ứng dụng nào.";
    LogAllowMenu => "Allow this app (outbound)", "Cho phép ứng dụng này (đi ra)";
    LogFillForm => "Use in the add-rule form", "Dùng trong form thêm luật";
    LogCopyPath => "Copy path", "Sao chép đường dẫn";
    LogHasRule => "has a rule", "đã có luật";
    LogRowHint => "Right-click the app for more actions; hover \"Dropped\" for the cause", "Chuột phải vào ứng dụng để xem thêm; rê vào \"Chặn\" để xem lý do";
    CauseNoRule => "no rule allows it", "không có luật nào cho phép";
    CauseRule => "rule {0}", "luật {0}";
    CauseOther => "not a current netgate filter", "không phải filter netgate hiện có";
    TrayCheck => "Notification area icon (minimising hides the window)", "Biểu tượng ở khay hệ thống (thu nhỏ sẽ ẩn cửa sổ)";
    TrayHelp => "Closing the window still exits netgate. Off by default.", "Đóng cửa sổ vẫn thoát netgate. Mặc định tắt.";
    NotifyCheck => "Notify when a program is blocked", "Thông báo khi một chương trình bị chặn";
    NotifyHelp => "Only in allow-list mode, for programs without a rule; at most once per program in 10 minutes. Needs the icon. Off by default.", "Chỉ trong chế độ allow-list, với chương trình chưa có luật; mỗi chương trình tối đa một lần trong 10 phút. Cần bật biểu tượng. Mặc định tắt.";
    TrayFailed => "The notification area icon could not be shown: {0}", "Không hiện được biểu tượng ở khay hệ thống: {0}";
    // Password lock
    LockSettings => "Password lock...", "Khóa bằng mật khẩu...";
    LockTitle => "Password lock", "Khóa bằng mật khẩu";
    LockHelp => "Optional, off by default. It only deters someone who finds this window open. It is NOT a security boundary: any administrator can use netgate.exe or delete {0}. The window locks at start, when minimised or hidden, after 5 minutes without input and on \"Lock now\". PANIC stays usable.", "Tùy chọn, mặc định tắt. Chỉ để ngăn người khác thao tác khi thấy cửa sổ đang mở. KHÔNG phải ranh giới bảo mật: mọi quản trị viên đều dùng được netgate.exe hoặc xóa {0}. Cửa sổ khóa khi khởi động, khi thu nhỏ hoặc ẩn, sau 5 phút không thao tác và khi bấm \"Khóa ngay\". Nút PANIC vẫn dùng được.";
    LockPassword => "Password:", "Mật khẩu:";
    LockCurrent => "Current password:", "Mật khẩu hiện tại:";
    LockNew => "New password:", "Mật khẩu mới:";
    LockRepeat => "Repeat it:", "Nhập lại:";
    LockSet => "Set password", "Đặt mật khẩu";
    LockChange => "Change password", "Đổi mật khẩu";
    LockRemove => "Remove password", "Gỡ mật khẩu";
    LockNow => "Lock now", "Khóa ngay";
    LockUnlock => "Unlock", "Mở khóa";
    LockCheckAgain => "Check again", "Kiểm tra lại";
    LockedBanner => "Locked: you can look, but nothing can be changed. PANIC still works.", "Đang khóa: chỉ xem được, không thay đổi được gì. Nút PANIC vẫn dùng được.";
    LockBroken => "The password file {0} cannot be used ({1}), so no password is accepted. Delete it from an elevated (administrator) shell, then press \"Check again\".", "Không dùng được tệp mật khẩu {0} ({1}) nên không mật khẩu nào được chấp nhận. Hãy xóa tệp đó bằng cửa sổ lệnh quản trị rồi bấm \"Kiểm tra lại\".";
    LockSaved => "Password saved.", "Đã lưu mật khẩu.";
    LockRemoved => "Password removed.", "Đã gỡ mật khẩu.";
    LockErrLength => "The password needs {0} to {1} characters.", "Mật khẩu phải dài từ {0} đến {1} ký tự.";
    LockErrMismatch => "The two new passwords differ.", "Hai lần nhập mật khẩu mới không giống nhau.";
    LockErrWrong => "Wrong password.", "Sai mật khẩu.";
    LockErrWait => "Wrong password. Try again in {0} s.", "Sai mật khẩu. Thử lại sau {0} giây.";
    LockErrLocked => "The window is locked.", "Cửa sổ đang khóa.";
    LockErrUnavailable => "There is no place to keep a password on this system.", "Hệ thống này không có chỗ lưu mật khẩu.";
    LockErrNoService => "Connect to the netgate service first: it creates and protects the folder that keeps the password.", "Hãy kết nối tới dịch vụ netgate trước: chính dịch vụ tạo và bảo vệ thư mục lưu mật khẩu.";
    LockErrNoFolder => "The folder {0} does not exist. Run the netgate service once; it creates it.", "Chưa có thư mục {0}. Hãy chạy dịch vụ netgate một lần để nó tạo thư mục này.";
    LockErrFailed => "The password could not be saved or removed: {0}", "Không lưu hoặc gỡ được mật khẩu: {0}";
    TrayMenuOpen => "Open netgate", "Mở netgate";
    TrayMenuBlocked => "Last blocked program...", "Chương trình bị chặn gần nhất...";
    TrayMenuExit => "Exit", "Thoát";
    BalloonTitle => "netgate blocked a program", "netgate đã chặn một chương trình";
    BalloonText => "{0} has no allow rule. Click for details.", "{0} chưa có luật cho phép. Bấm để xem.";
    BlockedTitle => "Blocked program", "Chương trình bị chặn";
    BlockedNone => "No program has been reported since netgate was started.", "Chưa có chương trình nào được báo kể từ khi mở netgate.";
    BlockedPeer => "Blocked connection: {0}", "Kết nối bị chặn: {0}";
    AllowFor => "Allow outbound for {0} minutes", "Cho phép chiều ra {0} phút";
    BlockedRuled => "This program has a rule now.", "Chương trình này đã có luật.";
    BlockedNotAllowList => "Allow-list mode is off: nothing is blocked for want of a rule.", "Chế độ allow-list đang tắt: không có gì bị chặn vì thiếu luật.";
    BlockedDeceptive => "The path has hidden or look-alike characters: no allow button.", "Đường dẫn có ký tự ẩn hoặc giả dạng: không có nút cho phép.";
    BlockedPinned => "A rule pins this program's content: handle it in the Rules tab.", "Có luật ghim nội dung của chương trình này: hãy xử lý ở tab Luật.";
    BlockedNewer => "Blocked since: {0}", "Bị chặn sau đó: {0}";
    ShowIt => "Show it", "Xem chương trình đó";
    BlockedHost => "svchost.exe hosts many services: allowing it would allow all of them.", "svchost.exe chứa nhiều dịch vụ: cho phép nó là cho phép tất cả.";
    Close => "Close", "Đóng";
    LogFileCheck => "Write connections to the log file", "Ghi kết nối vào tệp nhật ký";
    LogFileOld => "This service has no log file: update it.", "Dịch vụ đang chạy chưa có tệp nhật ký: hãy cập nhật.";
    LogFileHelp => "The service writes blocked connections (allowed ones too where Windows audits them), with their addresses, and changes to %ProgramData%\\netgate\\logs\\netgate.log, rotated at 5 MiB, 5 files in all. Off by default.", "Dịch vụ ghi kết nối bị chặn (cả kết nối được phép nếu Windows bật audit), kèm địa chỉ, và các thay đổi vào %ProgramData%\\netgate\\logs\\netgate.log, xoay vòng mỗi 5 MiB, tổng cộng 5 tệp. Mặc định tắt.";
    MsgStatsCleared => "Statistics cleared", "Đã xóa số đếm thống kê";
    MsgLogFileOn => "Writing the log file is on", "Đã bật ghi tệp nhật ký";
    MsgLogFileOff => "Writing the log file is off", "Đã tắt ghi tệp nhật ký";
    BlockShort => "Block", "Chặn";
    NewAppCounts => "(dropped {0}, allowed {1})", "(chặn {0}, cho qua {1})";
    // Programs without a rule, as kept by the service
    TrackCheck => "Track programs without a rule (kept by the service)", "Theo dõi chương trình chưa có luật (dịch vụ lưu lại)";
    TrackHint => "Programs the service noticed that have no rule. The list may be incomplete, and a program's first connection cannot be held. Nothing is allowed or blocked until you press a button.", "Các chương trình chưa có luật mà dịch vụ nhận thấy. Danh sách có thể chưa đầy đủ, và không giữ lại được kết nối đầu tiên của chương trình. Không có gì được cho phép hay chặn cho tới khi bạn bấm nút.";
    TrackEmpty => "Nothing noticed yet.", "Chưa nhận thấy chương trình nào.";
    TrackCounts => "(dropped {0}, connected {1})", "(bị chặn {0}, đã kết nối {1})";
    TrackListens => "waits for incoming connections", "đang chờ kết nối đến";
    TrackEvicted => "The list was full: {0} program(s) were dropped from it.", "Danh sách đã đầy: {0} chương trình bị loại khỏi danh sách.";
    TrackPin => "Pin the file content when allowing", "Ghim nội dung file khi cho phép";
    TrackDeceptive => "Hidden characters in the path", "Đường dẫn có ký tự ẩn";
    TrackDeceptiveHelp => "The path contains invisible or reordering characters (shown as \\u{..}), which can imitate another program. Allowing it from this list is off.", "Đường dẫn có ký tự vô hình hoặc đảo chiều chữ (hiện thành \\u{..}), có thể giả dạng chương trình khác. Không cho phép từ danh sách này.";
    TrackSharedHost => "No Allow here", "Không có nút Cho phép";
    TrackSharedHostHelp => "svchost.exe runs many Windows services, so allowing the program would allow all of them. Use a service rule instead.", "svchost.exe chạy nhiều dịch vụ Windows, nên cho phép chương trình này là cho phép tất cả. Hãy dùng luật theo dịch vụ.";
    Ignore => "Ignore", "Bỏ qua";
    IgnoreHelp => "Hide this program from the list. It stays without a rule.", "Ẩn chương trình khỏi danh sách. Nó vẫn không có luật.";
    Unignore => "Un-ignore", "Thôi bỏ qua";
    IgnoredHeading => "Ignored programs ({0})", "Chương trình đã bỏ qua ({0})";
    ClearList => "Clear list", "Xóa danh sách";
    ClearListHelp => "Forget the listed programs. Rules and ignored programs stay.", "Quên các chương trình trong danh sách. Luật và danh sách bỏ qua được giữ nguyên.";
    ConfirmNoticed => "{0} noticed programs have no allow or block rule. The list may be incomplete.", "{0} chương trình đã nhận thấy chưa có luật cho phép hay chặn. Danh sách có thể chưa đầy đủ.";
    MsgTrackOn => "Tracking of programs without a rule is on", "Đã bật theo dõi chương trình chưa có luật";
    MsgTrackOff => "Tracking of programs without a rule is off", "Đã tắt theo dõi chương trình chưa có luật";
    MsgIgnored => "Program ignored", "Đã bỏ qua chương trình";
    MsgUnignored => "Program is no longer ignored", "Đã thôi bỏ qua chương trình";
    MsgAppsCleared => "List of programs cleared", "Đã xóa danh sách chương trình";
    ErrNotListed => "This program is not in the list", "Chương trình này không có trong danh sách";
    ErrNotIgnored => "This program is not ignored", "Chương trình này không bị bỏ qua";
    ErrTooManyIgnored => "At most {0} programs can be ignored", "Chỉ có thể bỏ qua tối đa {0} chương trình";
    // Errors
    ErrPrefix => "Error", "Lỗi";
    ErrExeEmpty => "Enter the path to the .exe file", "Hãy nhập đường dẫn tới file .exe";
    ErrMinutesInvalid => "Minutes must be a positive whole number", "Số phút phải là số nguyên dương";
    ErrMinutesTooLarge => "Too many minutes", "Số phút quá lớn";
    ErrServiceNotRunning => "The service is not running. Start `netgate-service run` as Administrator.", "Dịch vụ chưa chạy. Hãy chạy `netgate-service run` bằng quyền Administrator.";
    ErrAccessDenied => "Access denied: run netgate as Administrator.", "Bị từ chối truy cập: hãy chạy netgate bằng quyền Administrator.";
    ErrServiceBusy => "The service is busy, try again.", "Dịch vụ đang bận, hãy thử lại.";
    ErrConnectionClosed => "The service closed the connection.", "Dịch vụ đã đóng kết nối.";
    MsgRuleAdded => "Rule {0} added", "Đã thêm luật {0}";
    MsgRuleRemoved => "Rule {0} removed", "Đã xóa luật {0}";
    MsgPanicDone => "Panic: {0} filter(s) removed, all rules cleared", "Panic: đã gỡ {0} filter, xóa hết luật";
    ErrNoRule => "No rule with id {0}", "Không có luật nào có mã {0}";
    ErrAllowRules => "Allow rules need allow-list mode, which is not supported yet", "Luật cho phép cần chế độ allow-list, chưa được hỗ trợ";
    ErrOnlyExe => "Only .exe rules are enforced for now", "Hiện chỉ áp dụng luật theo file .exe";
    ErrScopes => "Protocol, port and address scopes are not enforced yet", "Phạm vi theo giao thức, cổng, địa chỉ chưa được áp dụng";
    ErrAllowListMode => "Allow-list mode is not supported yet", "Chế độ allow-list chưa được hỗ trợ";
    MsgAllowOn => "Allow-list mode is on. Confirm within 60 s or it reverts.", "Đã bật allow-list. Hãy xác nhận trong 60 giây, nếu không sẽ tự quay lại.";
    MsgAllowKept => "Allow-list mode confirmed and kept", "Đã xác nhận và giữ chế độ allow-list";
    ErrCouldNotApply => "Could not apply", "Không áp dụng được";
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

fn digits(s: &str) -> Option<&str> {
    (!s.is_empty() && s.bytes().all(|b| b.is_ascii_digit())).then_some(s)
}

/// Why a rule's filters could not be changed (`netgate_core::gate`), without the `rule N: ` head:
/// the known part is translated, the technical text behind it is kept; unknown text stays whole.
fn filter_reason(lang: Lang, why: &str) -> String {
    let known = [
        ("could not withdraw its filters", Key::WhyNotWithdrawn),
        ("could not install its filters", Key::WhyNotInstalled),
        (
            "not granted, allow-list mode is reverting",
            Key::WhyReverting,
        ),
        (
            "not installed, the last panic did not finish",
            Key::WhyPanicUnfinished,
        ),
    ];
    known
        .iter()
        .find_map(|(p, k)| {
            why.strip_prefix(p)
                .map(|rest| format!("{}{rest}", tr(lang, *k)))
        })
        .unwrap_or_else(|| why.to_string())
}

/// A `rule N: <why>` error tail in the given language; any other text stays as it is.
fn rule_tail(lang: Lang, tail: &str) -> String {
    tail.strip_prefix("rule ")
        .and_then(|rest| rest.split_once(": "))
        .and_then(|(id, why)| {
            Some(tr_fmt(
                lang,
                Key::MsgRuleReason,
                &[digits(id)?, &filter_reason(lang, why)],
            ))
        })
        .unwrap_or_else(|| tail.to_string())
}

/// The messages about rule groups (`netgate_core::gate`).
fn group_message(lang: Lang, r: &str) -> Option<String> {
    if let Some(name) = r.strip_prefix("no rule is in group ") {
        return Some(tr_fmt(lang, Key::ErrNoGroup, &[name]));
    }
    if let Some(n) = r
        .strip_prefix("at most ")
        .and_then(|s| s.strip_suffix(" groups can be switched off"))
    {
        return Some(tr_fmt(lang, Key::ErrTooManyGroupsOff, &[digits(n)?]));
    }
    // A group name has neither spaces nor colons.
    let rest = r.strip_prefix("group ")?;
    let (name, rest) = rest.split_at(rest.find([' ', ':'])?);
    let counted = |rest: &str, key: Key, after: &str| {
        let (n, tail) = rest.split_once(after)?;
        Some((tr_fmt(lang, key, &[name, digits(n)?]), tail.to_string()))
    };
    if let Some(rest) = rest.strip_prefix(" replaced: ") {
        return group_replaced(lang, name, rest);
    }
    if let Some(rest) = rest.strip_prefix(" not replaced: ") {
        return group_not_replaced(lang, name, rest);
    }
    if let Some(rest) = rest.strip_prefix(": ") {
        let (mut text, tail) = counted(rest, Key::MsgGroupRemoved, " rule(s) removed")?;
        if tail.is_empty() {
            return Some(text);
        }
        let (kept, why) = tail
            .strip_prefix(", ")?
            .split_once(" NOT removed, their filters could not be deleted (try again): ")?;
        text.push_str(", ");
        text.push_str(&tr_fmt(lang, Key::MsgGroupKept, &[digits(kept)?]));
        text.push_str(": ");
        text.push_str(&rule_tail(lang, why));
        return Some(text);
    }
    let (mut text, tail) = if let Some(rest) = rest.strip_prefix(" on: ") {
        counted(rest, Key::MsgGroupOn, " rule(s)")?
    } else {
        counted(rest.strip_prefix(" off: ")?, Key::MsgGroupOff, " rule(s)")?
    };
    if !tail.is_empty() {
        text.push_str("; ");
        text.push_str(&rule_tail(lang, tail.strip_prefix("; ")?));
    }
    Some(text)
}

/// `N rule(s), M old one(s) removed[; K old rule(s) could NOT be removed (try again)]`.
fn group_replaced(lang: Lang, name: &str, rest: &str) -> Option<String> {
    let (new, rest) = rest.split_once(" rule(s), ")?;
    let (old, tail) = rest.split_once(" old one(s) removed")?;
    let mut text = tr_fmt(
        lang,
        Key::MsgGroupReplaced,
        &[name, digits(new)?, digits(old)?],
    );
    if !tail.is_empty() {
        let kept = tail
            .strip_prefix("; ")?
            .strip_suffix(" old rule(s) could NOT be removed (try again)")?;
        text.push_str("; ");
        text.push_str(&tr_fmt(lang, Key::MsgGroupOldKept, &[digits(kept)?]));
    }
    Some(text)
}

/// `<why>; <what is left>`: the reason is translated when it is a known message.
fn group_not_replaced(lang: Lang, name: &str, rest: &str) -> Option<String> {
    // The reason may hold "; " itself, what is left never does.
    let (why, left) = rest.rsplit_once("; ")?;
    let left = if left == "nothing was changed" {
        tr(lang, Key::MsgNothingChanged).to_string()
    } else {
        let n = left.strip_suffix(" new rule(s) could not be removed again and stay")?;
        tr_fmt(lang, Key::MsgGroupNewStuck, &[digits(n)?])
    };
    let why = localize_service(lang, why).unwrap_or_else(|| why.to_string());
    // The reason goes in last: it is the service's text and may look like a placeholder.
    let text = tr_fmt(lang, Key::MsgGroupNotReplaced, &[name, &why]);
    Some(format!("{text}; {left}"))
}

/// Translates a message the service produces (`netgate_core::proto`), when it is a known one.
pub fn localize_service(lang: Lang, raw: &str) -> Option<String> {
    let r = raw.trim();
    let numbered = |pre: &str, post: &str, key: Key| {
        let n = digits(r.strip_prefix(pre)?.strip_suffix(post)?)?;
        Some(tr_fmt(lang, key, &[n]))
    };
    if r.starts_with("allow-list mode ON.") {
        let mut t = tr(lang, Key::MsgAllowOn).to_string();
        if r.contains("NOT granted") {
            t.push(' ');
            t.push_str(tr(lang, Key::MsgPinWithheld));
        }
        return Some(t);
    }
    if r == "allow-list mode confirmed and kept" {
        return Some(tr(lang, Key::MsgAllowKept).to_string());
    }
    // Messages with a technical tail: translated head, the service's own text after it.
    let headed = |pre: &str, key: Key| {
        r.strip_prefix(pre)
            .map(|rest| format!("{}: {}", tr(lang, key), rest.trim()))
    };
    if let Some(t) = headed("panic failed:", Key::MsgPanicFailed)
        .or_else(|| headed("import refused", Key::MsgImportRefused))
        .or_else(|| {
            headed(
                "could not leave allow-list mode, still on:",
                Key::MsgCouldNotLeave,
            )
        })
    {
        return Some(t);
    }
    if r == "nothing to confirm" {
        return Some(tr(lang, Key::MsgNothingToConfirm).to_string());
    }
    // Programs without a rule (`netgate_core::discovery`): whole messages.
    let whole = [
        ("tracking of programs without a rule is on", Key::MsgTrackOn),
        (
            "tracking of programs without a rule is off",
            Key::MsgTrackOff,
        ),
        ("ignored", Key::MsgIgnored),
        ("no longer ignored", Key::MsgUnignored),
        ("list of programs cleared", Key::MsgAppsCleared),
        ("statistics cleared", Key::MsgStatsCleared),
        ("log file on", Key::MsgLogFileOn),
        ("log file off", Key::MsgLogFileOff),
        ("this program is not in the list", Key::ErrNotListed),
        ("this program is not ignored", Key::ErrNotIgnored),
    ];
    if let Some((_, k)) = whole.iter().find(|(m, _)| r == *m) {
        return Some(tr(lang, *k).to_string());
    }
    if let Some(t) = numbered(
        "at most ",
        " programs can be ignored",
        Key::ErrTooManyIgnored,
    ) {
        return Some(t);
    }
    if r.starts_with("the confirmation window has expired") {
        return Some(tr(lang, Key::MsgConfirmExpired).to_string());
    }
    if r == "mode block_list" {
        return Some(tr(lang, Key::MsgModeBlock).to_string());
    }
    if let Some(t) = group_message(lang, r) {
        return Some(t);
    }
    if let Some(rest) = r.strip_prefix("rule ") {
        let end = rest.bytes().take_while(u8::is_ascii_digit).count();
        let (id, tail) = rest.split_at(end);
        if !id.is_empty() {
            // "rule N pinned...; rule N: <why the permit was not granted>"
            if tail.starts_with(" pinned") || tail.starts_with(": the file is unchanged") {
                if let Some((_, why)) = tail.split_once("; rule ") {
                    let why = why.split_once(": ").map_or(why, |(_, w)| w);
                    let why = filter_reason(lang, why);
                    return Some(tr_fmt(lang, Key::MsgPinNotInForce, &[id, &why]));
                }
            }
            for (start, key) in [
                (" NOT removed", Key::MsgRuleNotRemoved),
                (" added, pinned to ", Key::MsgPinAdded),
                (" added, pin not checked yet", Key::MsgPinUnchecked),
                (" pinned", Key::MsgPinned),
                (": the file is unchanged", Key::MsgPinned),
            ] {
                if tail.starts_with(start) {
                    return Some(tr_fmt(lang, key, &[id]));
                }
            }
        }
    }
    if let Some(rest) = r.strip_prefix("cannot pin: ") {
        return Some(format!("{}: {rest}", tr(lang, Key::ErrCannotPin)));
    }
    numbered("rule ", " added", Key::MsgRuleAdded)
        .or_else(|| numbered("rule ", " removed", Key::MsgRuleRemoved))
        .or_else(|| {
            numbered(
                "panic: ",
                " filter(s) removed, all rules cleared",
                Key::MsgPanicDone,
            )
        })
        .or_else(|| numbered("no rule with id ", "", Key::ErrNoRule))
        .or_else(|| {
            let fixed = [
                ("allow rules need allow-list mode", Key::ErrAllowRules),
                ("only exe rules are enforced", Key::ErrOnlyExe),
                ("protocol, port and address scopes", Key::ErrScopes),
                (
                    "allow-list mode is not supported yet",
                    Key::ErrAllowListMode,
                ),
            ];
            fixed
                .iter()
                .find(|(p, _)| r.starts_with(p))
                .map(|(_, k)| tr(lang, *k).to_string())
        })
        .or_else(|| {
            r.strip_prefix("could not apply: ")
                .map(|rest| format!("{}: {}", tr(lang, Key::ErrCouldNotApply), rest))
        })
}

/// Text for a success message from the service: translated when known, otherwise as is.
pub fn describe_info(lang: Lang, raw: &str) -> String {
    localize_service(lang, raw).unwrap_or_else(|| raw.to_string())
}

/// Text for an error coming from the service or pipe client: translated when known, otherwise
/// the raw text behind a localized "Error" prefix.
pub fn describe_error(lang: Lang, raw: &str) -> String {
    if let Some(k) = known_error(raw) {
        return tr(lang, k).to_string();
    }
    let body = localize_service(lang, raw).unwrap_or_else(|| raw.to_string());
    format!("{}: {}", tr(lang, Key::ErrPrefix), body)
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
            for n in 0..4 {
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
    fn langid_detection() {
        assert_eq!(lang_from_langid(0x042A), Lang::Vi); // vi-VN
        assert_eq!(lang_from_langid(0x002A), Lang::Vi); // neutral vi
        assert_eq!(lang_from_langid(0x0409), Lang::En); // en-US
        assert_eq!(lang_from_langid(0x040C), Lang::En); // fr-FR
        assert_eq!(lang_from_langid(0x0000), Lang::En);
        assert_eq!(lang_from_langid(0xFFFF), Lang::En);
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

    #[test]
    fn service_messages_are_translated() {
        let vi = |m| localize_service(Lang::Vi, m);
        assert_eq!(vi("rule 5 added").as_deref(), Some("Đã thêm luật 5"));
        assert_eq!(vi("rule 12 removed").as_deref(), Some("Đã xóa luật 12"));
        assert_eq!(
            vi("panic: 3 filter(s) removed, all rules cleared").as_deref(),
            Some("Panic: đã gỡ 3 filter, xóa hết luật")
        );
        assert_eq!(
            vi("no rule with id 9").as_deref(),
            Some("Không có luật nào có mã 9")
        );
        assert_eq!(
            localize_service(Lang::En, "only exe rules are enforced for now").as_deref(),
            Some("Only .exe rules are enforced for now")
        );
        assert_eq!(
            vi("could not apply: boom").as_deref(),
            Some("Không áp dụng được: boom")
        );
        // Not a known message, or a non-numeric id: left alone.
        assert_eq!(vi("rule x added"), None);
        assert_eq!(vi("rule  added"), None);
        assert_eq!(describe_info(Lang::Vi, "done"), "done");
        assert_eq!(describe_error(Lang::En, "weird"), "Error: weird");
        assert_eq!(
            describe_error(Lang::Vi, "no rule with id 4"),
            "Lỗi: Không có luật nào có mã 4"
        );
    }

    #[test]
    fn pin_messages_are_translated() {
        let vi = |m: &str| describe_info(Lang::Vi, m);
        assert_eq!(vi("rule 3 added, pinned to ab12"), "Đã thêm và ghim luật 3");
        assert!(vi("rule 3 added, pin not checked yet: an allow rule ...")
            .contains("chưa được kiểm tra"));
        for m in [
            "rule 3 pinned to the new file: ab (was cd); rule 3: could not grant the permit: boom",
            "rule 3: the file is unchanged, pin ab; rule 3: could not grant the permit: boom",
        ] {
            let t = describe_error(Lang::Vi, m);
            assert!(t.contains("CHƯA cấp quyền") && t.contains("boom"), "{t}");
        }
        assert_eq!(vi("rule 3 pinned: ab"), "Luật 3 đã tin cậy file hiện tại");
        assert_eq!(
            vi("rule 3 pinned to the new file: ab (was cd)"),
            "Luật 3 đã tin cậy file hiện tại"
        );
        assert_eq!(
            vi("rule 3: the file is unchanged, pin ab"),
            "Luật 3 đã tin cậy file hiện tại"
        );
        assert!(describe_error(Lang::Vi, "cannot pin: gone").contains("Không ghim được: gone"));
        assert!(
            vi("allow-list mode ON. Run ... 1 pinned allow rule(s) NOT granted")
                .contains("CHƯA được cấp quyền")
        );
        assert_eq!(vi("rule 5 added"), "Đã thêm luật 5");
    }

    #[test]
    fn program_list_messages_are_translated() {
        for m in [
            "tracking of programs without a rule is on",
            "tracking of programs without a rule is off",
            "ignored",
            "no longer ignored",
            "list of programs cleared",
            "this program is not in the list",
            "this program is not ignored",
            "at most 256 programs can be ignored",
        ] {
            let t = localize_service(Lang::Vi, m);
            assert!(t.as_deref().is_some_and(|t| t != m), "{m}: {t:?}");
        }
        assert_eq!(
            describe_error(Lang::Vi, "at most 256 programs can be ignored"),
            "Lỗi: Chỉ có thể bỏ qua tối đa 256 chương trình"
        );
        // These come from the real code in core, so a changed wording there is noticed here.
        let mut book = netgate_core::AppBook::default();
        for raw in [book.ignore(r"C:\a.exe"), book.unignore(r"C:\a.exe")] {
            let raw = raw.expect_err("nothing is listed");
            assert!(localize_service(Lang::Vi, &raw).is_some(), "{raw}");
        }
    }

    #[test]
    fn statistics_and_log_file_messages_of_the_real_controller_are_translated() {
        use netgate_core::proto::{Controller, Request, Response};
        let mut c = Controller::new(netgate_core::config::Config::default(), Fake::default());
        for req in [
            Request::StatsClear,
            Request::LogFile { on: true },
            Request::LogFile { on: false },
        ] {
            let Response::Ok { message } = c.handle(req, 0).0 else {
                panic!("refused")
            };
            assert!(localize_service(Lang::Vi, &message).is_some(), "{message}");
        }
    }

    /// An enforcer that touches nothing, to get the real wording of the controller's replies.
    #[derive(Default)]
    struct Fake {
        fail_block: bool,
        fail_unblock: bool,
    }

    impl netgate_core::proto::Enforcer for Fake {
        fn block(&mut self, _: &netgate_core::Rule) -> Result<(), String> {
            if self.fail_block {
                Err("boom; again".into())
            } else {
                Ok(())
            }
        }
        fn allow(&mut self, _: &netgate_core::Rule) -> Result<(), String> {
            Ok(())
        }
        fn unblock(&mut self, _: u64) -> Result<(), String> {
            if self.fail_unblock {
                Err("boom".into())
            } else {
                Ok(())
            }
        }
        fn enter_allow_list(&mut self, _: &[netgate_core::Rule]) -> Result<(), String> {
            Ok(())
        }
        fn leave_allow_list(&mut self) -> Result<(), String> {
            Ok(())
        }
        fn panic(&mut self) -> Result<usize, String> {
            Ok(0)
        }
        fn digest(&mut self, _: &str) -> Result<String, String> {
            Err("no files here".into())
        }
        fn check(&mut self, _: &netgate_core::Rule) -> Result<(), String> {
            Ok(())
        }
    }

    #[test]
    fn group_messages_of_the_real_controller_are_translated() {
        use netgate_core::proto::{Controller, Request, Response};
        let mut c = Controller::new(netgate_core::config::Config::default(), Fake::default());
        let mut rule =
            crate::model::block_rule(r"C:\a.exe", netgate_core::Direction::Both, None, 0)
                .expect("rule");
        rule.group = Some("games".into());
        let say = |c: &mut Controller<Fake>, req| match c.handle(req, 0).0 {
            Response::Ok { message } => (true, message),
            Response::Error { message } => (false, message),
            other => panic!("{other:?}"),
        };
        assert!(say(&mut c, Request::Add { rule }).0);
        let set = |enabled| Request::GroupSet {
            name: "games".into(),
            enabled,
        };
        let remove = || Request::GroupRemove {
            name: "games".into(),
        };

        let (ok, m) = say(&mut c, set(true));
        assert!(ok, "{m}");
        assert_eq!(describe_info(Lang::Vi, &m), "Đã bật nhóm games: 1 luật");
        assert_eq!(
            describe_info(Lang::En, &m),
            "Group games switched on: 1 rule(s)"
        );

        c.enforcer.fail_unblock = true;
        let (ok, m) = say(&mut c, set(false));
        assert!(!ok, "{m}");
        assert_eq!(
            describe_error(Lang::Vi, &m),
            "Lỗi: Đã tắt nhóm games: 1 luật; Luật 1: không thu hồi được bộ lọc: boom"
        );
        let (ok, m) = say(&mut c, remove());
        assert!(!ok, "{m}");
        assert_eq!(
            describe_error(Lang::Vi, &m),
            "Lỗi: Nhóm games: đã xóa 0 luật, 1 luật CHƯA được xóa: không gỡ được bộ lọc (hãy thử lại): Luật 1: boom"
        );

        c.enforcer.fail_unblock = false;
        let (ok, m) = say(&mut c, set(false));
        assert!(ok, "{m}");
        assert_eq!(describe_info(Lang::Vi, &m), "Đã tắt nhóm games: 1 luật");
        let (ok, m) = say(&mut c, remove());
        assert!(ok, "{m}");
        assert_eq!(describe_info(Lang::Vi, &m), "Nhóm games: đã xóa 1 luật");
        let (ok, m) = say(&mut c, remove());
        assert!(!ok, "{m}");
        assert_eq!(
            describe_error(Lang::Vi, &m),
            "Lỗi: Không có luật nào thuộc nhóm games"
        );
    }

    #[test]
    fn blocklist_replacement_messages_of_the_real_controller_are_translated() {
        use netgate_core::proto::{Controller, Request, Response};
        let mut c = Controller::new(netgate_core::config::Config::default(), Fake::default());
        let replace = |c: &mut Controller<Fake>, addr: &str| {
            let entries = [addr.parse().expect("address")];
            let req = Request::GroupReplace {
                name: "bl.x".into(),
                rules: netgate_core::blocklist::rules_for("bl.x", &entries),
            };
            match c.handle(req, 0).0 {
                Response::Ok { message } => (true, message),
                Response::Error { message } => (false, message),
                other => panic!("{other:?}"),
            }
        };
        let (ok, m) = replace(&mut c, "1.2.3.4");
        assert!(ok, "{m}");
        assert_eq!(
            describe_info(Lang::Vi, &m),
            "Đã thay nhóm bl.x: 1 luật mới, đã xóa 0 luật cũ"
        );
        assert_eq!(
            describe_info(Lang::En, &m),
            "Group bl.x replaced: 1 new rule(s), 0 old one(s) removed"
        );

        c.enforcer.fail_block = true;
        let (ok, m) = replace(&mut c, "5.6.7.8");
        assert!(!ok, "{m}");
        assert_eq!(
            describe_error(Lang::Vi, &m),
            "Lỗi: CHƯA thay được nhóm bl.x: Không áp dụng được: boom; again; không có gì thay đổi"
        );

        c.enforcer.fail_block = false;
        c.enforcer.fail_unblock = true;
        let (ok, m) = replace(&mut c, "5.6.7.8");
        assert!(!ok, "{m}");
        assert_eq!(
            describe_error(Lang::Vi, &m),
            "Lỗi: Đã thay nhóm bl.x: 1 luật mới, đã xóa 0 luật cũ; 1 luật cũ CHƯA xóa được (hãy thử lại)"
        );
        // The wording for new rules that cannot be taken back (needs a list of two rules).
        assert_eq!(
            describe_info(
                Lang::En,
                "group bl.x not replaced: odd {1}; 2 new rule(s) could not be removed again and stay"
            ),
            "Group bl.x NOT replaced: odd {1}; 2 new rule(s) could not be removed again and stay"
        );
        for raw in [
            "group bl.x replaced: some rule(s), 0 old one(s) removed",
            "group bl.x not replaced: why",
            "group bl.x not replaced: why; something new",
        ] {
            assert_eq!(localize_service(Lang::Vi, raw), None, "{raw}");
        }
    }

    #[test]
    fn rule_error_tails_keep_the_reason() {
        for (raw, want) in [
            (
                "group g on: 2 rule(s); rule 3: could not install its filters: 0x5",
                "Đã bật nhóm g: 2 luật; Luật 3: không cài được bộ lọc: 0x5",
            ),
            (
                "group g on: 2 rule(s); rule 3: not granted, allow-list mode is reverting",
                "Đã bật nhóm g: 2 luật; Luật 3: chưa cấp quyền, chế độ allow-list đang quay lại",
            ),
            (
                "group g on: 2 rule(s); rule 3: not installed, the last panic did not finish",
                "Đã bật nhóm g: 2 luật; Luật 3: chưa cài, lần PANIC trước chưa hoàn tất",
            ),
            (
                "group g off: 2 rule(s); something new",
                "Đã tắt nhóm g: 2 luật; something new",
            ),
            (
                "at most 64 groups can be switched off",
                "Chỉ có thể tắt tối đa 64 nhóm",
            ),
        ] {
            assert_eq!(describe_info(Lang::Vi, raw), want);
        }
        // Not these messages: left alone.
        for raw in [
            "group g on: many rule(s)",
            "group g",
            "group g: 1 rule(s) moved",
        ] {
            assert_eq!(localize_service(Lang::Vi, raw), None, "{raw}");
        }
    }

    #[test]
    fn more_service_messages_are_translated() {
        let vi = |m: &str| describe_info(Lang::Vi, m);
        assert_eq!(vi("nothing to confirm"), "Không có gì để xác nhận");
        assert_eq!(vi("mode block_list"), "Đã quay về chế độ block-list");
        assert_eq!(
            vi("rule 7 NOT removed, its filter could not be deleted (try again): boom"),
            "Luật 7 CHƯA được xóa: không gỡ được bộ lọc, hãy thử lại"
        );
        assert!(vi("panic failed: 0x80320003").starts_with("PANIC chưa hoàn tất: 0x80320003"));
        assert!(
            vi("the confirmation window has expired, reverting to block_list")
                .contains("hết thời gian")
        );
        // Unknown text stays as it is.
        assert_eq!(vi("something new"), "something new");
    }
}
