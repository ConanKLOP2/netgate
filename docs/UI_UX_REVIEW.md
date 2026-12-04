# UI/UX review (netgate-ui)

Source: multi-agent read-only review (5 dimensions, each finding checked by a skeptical verifier). Based on reading the code, not on running the UI. Line numbers may be off by a few.

## Status (2026-12-04)

The findings below are the original review and are kept as written. This table was checked against the code after D50
by reading it (nothing was clicked on a real window); numbers are the position of a finding inside its section.

Fixed:
- High: 1 (D53), 2, 3, 4, 5, 7, 11, 12.
- Medium: 9, 10, 15, 16, 18.
- Low: 7.

Partly fixed (what is left):
- High 6: the filtered log list is rebuilt every frame.
- High 8: Escape does not clear the log filter.
- High 9: the allow-list dialog takes no focus and is not modal.
- High 10: validation errors, several service errors and the persistent warning are still raw English.
- High 13: one worker thread without command priority; repeated PANIC clicks queue up.
- Medium 2: no Browse, drag-and-drop or existence check; no form for service or package rules (owner decision).
- Medium 3: protocol, port and address scope of a rule is not shown; no editing (owner decision).
- Medium 4: validation errors are not next to their field; no dismiss.
- Medium 5: a failed Keep shows only in the top bar.
- Medium 6: Block in the log and the program lists is one click (owner decision).
- Medium 7: no mark in the rules table for allow rules that have no effect.
- Medium 8: no prominent notice for a failed PANIC beyond the error line and the warning.
- Medium 11: the Direction and Action groups have no group name; the status dot is exposed as text.
- Medium 12: "PANIC" is not translated (owner decision).
- Medium 13: no live region, prefix for success messages or dismiss.
- Medium 17: a validation error stays after the form is corrected.
- Low 3: a reopened window does not say that allow-list mode reverted.
- Low 5: the left panel has no collapsing beyond the groups section (owner decision).
- Low 8: the countdown is stamped when the window reads the reply, not when it was asked.
- Low 9: no marker for events that were lost.

Open:
- Medium 1: no first-run guidance in empty states.
- Medium 14: Vietnamese terminology is inconsistent (owner decision: glossary).
- Low 1: adding a rule shows no change on another tab; Direction and Minutes have no explanation (owner decision).
- Low 2: the mode and the countdown are easy to miss (owner decision).
- Low 4: the notice line shifts the layout.
- Low 6: plurals, rounded minutes and number formats.

## High (13)

### [flows] Service not running: the whole UI stays fully interactive and the only explanation is a truncated line in the top bar
`crates/ui/src/main.rs:156`

**Scenario:** First run without the service: the left panel shows 'Connecting...' in Mode, the Add form, New apps ('No apps.') and Rules ('No rules yet.') as if everything were normal. The start instruction ('Run netgate-service run as Administrator') is in a single truncated label next to the status, cut off at 820 px width and visible in full only on hover. Add/Block/PANIC buttons remain clickable and produce an error. The empty states say 'No rules yet.' even when the real cause is no connection.

**Suggestion:** When Link is Down, show a prominent, wrapped banner or the central panel with the full message and steps, disable the form, mode and PANIC buttons, and replace 'No rules yet'/'No apps' with 'Not connected' until the first successful state.

### [flows] No way to turn a log entry into a rule; log and rule flows are disconnected
`crates/ui/src/main.rs:436`

**Scenario:** A user sees a misbehaving app in the Log tab (many connections to a suspicious address) and wants to block it. Log rows have no Block button or context action; the user must copy the long path by hand into the form, or switch the view back to the left list 'New apps seen' and find it there (which only lists apps without a rule, with counts but no remote address and no search). Filtering the log by an app does not filter that list either. The log also has no per-app grouping, so finding the noisy one means scrolling thousands of rows.

**Suggestion:** Add a per-row 'Block this app' (and 'copy path') action in the log, and optionally a click on the app cell to fill the add-rule form or the filter; show per-app counts sorted by activity in the log.

### [flows] Destructive actions have no confirmation or undo: PANIC wipes all rules in one click, Remove deletes instantly
`crates/ui/src/main.rs:131`

**Scenario:** The big red PANIC button sits beside the language menu; one mis-click sends Cmd::Panic which, per its own tooltip, removes all filters and deletes every rule (including long-term permanent rules the user built). The label 'PANIC' is not translated or explained, and the consequence is visible only on hover. Likewise the 'Remove' button in each rules row deletes immediately; the grid re-lays out after each removal so a second quick click can hit the next rule. There is no undo and no export of rules to restore.

**Suggestion:** Confirm PANIC with a dialog stating that all rules will be deleted (or make it only restore the network and keep rules as disabled), show the rule count; ask confirmation or offer undo for Remove; consider export/import of rules.

### [safety] PANIC xoa moi luat bang mot cu click, khong xac nhan, nam sat o ngon ngu
`crates/ui/src/main.rs:191`

**Scenario:** Nut PANIC lon 140x40 o goc tren phai, ngay canh menu ngon ngu. Mot click nham (hoac click vao menu ngon ngu bi lech) gui Cmd::Panic ngay: go moi filter, thoat allow-list va XOA HET luat nguoi dung da tao (khong hoan tac). Tooltip chi hien khi hover. Nguoi dung mat toan bo cau hinh chi vi mis-click.

**Suggestion:** Them buoc xac nhan (dialog hoac nhan giu 1-2 giay / click 2 lan trong 3 giay) cho PANIC, ghi ro 'se xoa N luat'; tach xa menu ngon ngu; hoac them nut 'Thoat allow-list khong xoa luat' nhe hon cho tinh huong khan cap pho bien.

### [safety] Dem nguoc va che do hien thi cu (stale) khi mat ket noi voi service
`crates/ui/src/main.rs:216`

**Scenario:** Khi Link chuyen sang Down (service chet giua luc dem nguoc), drain() chi doi self.link; mode, rules va pending_deadline van giu gia tri cuoi. Panel trai van hien 'Che do allow-list dang bat... con N giay' dem tiep va nut 'Giu lai' xanh con bam duoc (se loi), bang luat van hien luat cu nhu dang hieu luc. Thanh tren do 'Mat ket noi' nhung nguoi dung nhin panel trai co the tin rang allow-list van dang enforce hoac dem nguoc van dang chay. Thuc te service chet thi filter WFP co the van ton tai/hoac khong, UI khong biet.

**Suggestion:** Khi Link khong con Up: xoa/mo di (grey out) mode_panel, rules va pending_deadline va hien ro 'Khong ro trang thai thuc te, cac filter da cai co the van dang chan mang' kem huong dan (netgate panic bang CLI).

### [visual] Rules and Log tables are not virtualized: every row is laid out each frame
`crates/ui/src/main.rs:414`

**Scenario:** With 5000 rules (rules_tab) or a full 2000-row log (log_tab), egui::Grid inside ScrollArea::both builds all rows every frame, including the off-screen ones: about 30k labels and 5000 Remove buttons for rules, about 10k labels for the log. Any mouse move or the 1-5 s repaint timer makes the UI stutter. In the log tab, filtered() also lowercases 6 strings per row per frame, and new events trigger more repaints. The window becomes laggy and the Remove button is hard to hit.

**Suggestion:** Use egui_extras::TableBuilder with body.rows(row_height, n, ..), or ScrollArea::show_rows, with a fixed row height. Cache the filtered index list and recompute it only when the filter, the log or the language changes. Use a sticky header.

### [visual] Long exe paths push Expires and the Remove button off-screen; the table scrolls sideways with no sticky columns
`crates/ui/src/main.rs:435`

**Scenario:** The App column (rules_tab line 435, log_tab line 498) is an unwrapped, untruncated label inside a Grid. A path like C:\Program Files\WindowsApps\Microsoft.XYZ_1.2.3.4_x64__8wekyb3d8bbwe\app\app.exe is about 600 px, and the Grid column takes the width of the longest cell. At 820 px the central area is only about 460 px (left panel 300 plus margins). The Direction, Action, Expires and Remove columns, and in the log the Protocol and Remote address columns, are pushed past the right edge. The user must scroll horizontally to reach Remove. The column headers and the app name are not visible together with the Remove button.

**Suggestion:** Give the App column a bounded width, for example with TableBuilder Column::remainder().clip(true) or Label::truncate() with the full path in on_hover_text. Keep the fixed-width columns (ID, Direction, Action, Expires, Remove) always visible. Consider a narrower default left panel, or a collapsible one, below about 1000 px.

### [a11y_i18n] Add-rule form cannot be submitted with Enter and has no focus handling after submit
`crates/ui/src/main.rs:183`

**Scenario:** A keyboard-only user types the .exe path in the singleline TextEdit and presses Enter. Nothing happens, because the code never checks lost_focus() with the Enter key. They must Tab through the direction and action selectable labels and the Minutes field to reach the 'Block this app' button. After a successful add, self.exe is cleared but focus is not returned to the path field, so adding several rules in a row means tabbing back each time. The Log filter field has no Escape-to-clear.

**Suggestion:** Check `resp.lost_focus() && ui.input(|i| i.key_pressed(Key::Enter))` on both the exe and minutes fields and run the same submit path as the button. Call `resp.request_focus()` on the exe field after a successful Add.

### [a11y_i18n] Allow-list confirmation dialog: Esc does not close it, focus is not moved into it, and focus can stay behind it
`crates/ui/src/main.rs:284`

**Scenario:** The user presses Enter on 'Enter allow-list mode...' by keyboard. An egui::Window opens, but there is no key handling, so Esc does nothing. The only way to cancel is Tab to the small title-bar X or the Cancel button. Keyboard focus stays on the left-panel button, because the dialog does not take focus, and the dialog is not modal, so Tab can walk through the background UI, including the PANIC button. Screen-reader users get no announcement of a dialog. Because enabling allow-list can cut the machine off the network, this is the most safety-critical flow for keyboard users.

**Suggestion:** Handle Esc while confirm_open (`ctx.input(|i| i.key_pressed(Key::Escape))`) to cancel. Request focus on the checkbox when the dialog opens. Make the dialog modal, for example egui::Modal, so focus does not leak to the background.

### [a11y_i18n] Many service messages are not translated and appear as raw English in the Vietnamese UI
`crates/ui/src/i18n.rs:258`

**Scenario:** localize_service only knows a handful of messages. With Vietnamese selected, these proto.rs messages appear as 'Lỗi: <English>' or as plain English: 'nothing to confirm', 'the confirmation window has expired, reverting to block_list', 'allow-list mode is already on' and its pending and reverting variants, 'panic failed: ...', 'could not enter allow-list mode, staying in block_list: ...', 'refused: allow-list mode blocks ALL network traffic ... run `netgate confirm` ... `--yes`', 'mode block_list' (the success text after leaving allow-list), and 'imported N, skipped ...'. The rule-validation errors from path.rs and rule.rs are also English ('invalid path: path must end with .exe', 'UNC paths are not allowed', 'path must look like C:\dir\app.exe', 'forbidden character ...'). A Vietnamese user who types a wrong path, which is the most common user error, gets an English message. The 'could not apply: ' branch translates only the prefix and leaves the rest English. Several messages also tell the GUI user to run CLI commands such as `netgate confirm` that make no sense in the UI.

**Suggestion:** Add keys and matchers for the missing messages, especially the path and rule validation errors, 'nothing to confirm', the expired window, 'already on', and 'mode block_list'. Better, validate the path in the UI (model::build_rule) with localized errors, or have the service send error codes instead of English prose. Add a test that enumerates every Response::err/ok literal in proto.rs against localize_service.

### [state] Service restart between polls leaves last_seq stale, so the new service's events are hidden
`crates/ui/src/worker.rs:102`

**Scenario:** The service restarts quickly (or the pipe call succeeds again before a poll fails). The worker keeps connected=true and last_seq=N (for example 4000). The new service numbers events from 1, so Events{after:4000} returns nothing until the new seq passes 4000. The Log tab and New apps list stay empty or frozen while the top bar still says Connected. LogReset is only sent after a failed call, so it never fires here.

**Suggestion:** Detect a restart: if an Events reply has max seq < last_seq, or the service sends a boot/epoch id in the List reply, reset last_seq to 0 and send LogReset. Alternatively compare the max seq returned for after=0 against last_seq.

### [state] A transient "service is busy" error shows Disconnected and then wipes the log and seen apps
`crates/ui/src/worker.rs:125`

**Scenario:** client::call returns Err("service is busy, try again") after about 10 s of ERROR_PIPE_BUSY retries, for example while the CLI or another client holds the single pipe instance. The worker treats every Err as a lost connection: connected=false and Msg::Link(Err) turns the status red "Disconnected". On the next successful List it sends LogReset (lines 102-108) and last_seq=0. The user's whole log (up to 2000 rows) and the New apps list vanish although the service never restarted. The same red flash happens for Response::Error replies on List (line 119) and for a failed Events call (line 145).

**Suggestion:** Separate transient errors (busy, read failure) from real disconnects (not running, access denied). Do not clear connected or send LogReset for busy. Show a neutral "busy, retrying" state, or keep Up until N consecutive failures. Only reset the log when a restart is actually detected (see the restart finding).

### [state] The worker blocks on one pipe call, so PANIC and other commands wait behind polling with no feedback
`crates/ui/src/worker.rs:78`

**Scenario:** A List or Events poll hits a busy pipe. call() retries 40 x 250 ms, about 10 s, and has no read timeout. Commands are queued in the same single-threaded mpsc channel, so the user presses PANIC and nothing happens for up to 10 s or more, or indefinitely if a read hangs. There is no pending indicator, so the user clicks PANIC repeatedly and each click queues another Panic. All of them run later in a row. Link also stays Up the whole time.

**Suggestion:** Give user commands priority: put a short-timeout poll in front, or run polling and commands on separate threads, or check the cmd channel between busy retries. Show an in-flight indicator or disable buttons while a command is outstanding. Collapse duplicate queued Panic, Confirm and Remove commands.

## Medium (18)

### [flows] No first-run guidance or empty-state call to action
`crates/ui/src/main.rs:386`

**Scenario:** A new user connects and sees 'No rules yet.' and 'No events yet.' with no explanation of what netgate does (per-app firewall, everything allowed until a rule is added), where to start (pick an app from 'New apps seen' or paste an exe path), or that the log fills only while something is dropped or allowed. The log empty text does not say that events appear only for blocked/matching traffic or that the log starts empty when the UI opens.

**Suggestion:** Make the empty states actionable: 'No rules yet. Everything is allowed. Add a rule on the left or block an app from "New apps seen".' and for the log explain what events will appear and that history before this window opened is not shown.

### [flows] Typing a full .exe path is the only manual way to target an app; no browse, no validation, no preview
`crates/ui/src/main.rs:243`

**Scenario:** To block an app that has not yet generated an event, the user must type or paste the exact full path (e.g. C:\Program Files\...\app.exe). There is no Browse button, drag-and-drop, or check that the file exists, and typos are only reported by the service after submit, in the top bar far from the form. Packages and services are supported by the model (AppPackage/AppService labels in the rules table) but cannot be created from the UI at all.

**Suggestion:** Add a Browse... file picker (and drop of an exe), trim and validate inline next to the field, show errors next to the form, and offer or explain the package/service choices if the service supports them.

### [flows] Rules table hides what a rule does and cannot be edited or inspected
`crates/ui/src/main.rs:374`

**Scenario:** The table shows only ID, app, direction, action and expiry. The rule has a scope (protocol/port/address) in the data model and the service reports it is not enforced yet, but the UI neither shows scope nor explains that all rules are exe-wide. Allow rules created in block-list mode appear in the table indistinguishable from active block rules, though they have no effect (only a small note in the form tells this). To change a direction or expiry the user must remove and recreate the rule, retyping the long path. Rule IDs are meaningless to users but are the first column. Paths are not truncated or wrapped, so long paths push Remove off-screen behind a horizontal scroll.

**Suggestion:** Mark ineffective rules ('inactive: only in allow-list mode'), show scope if present, let the user edit expiry/direction or duplicate a rule, put the Remove button first or keep it visible, ellipsize paths with hover, and drop the ID column to a secondary position.

### [flows] Command results live in one top-bar line that never clears and is easy to miss
`crates/ui/src/main.rs:170`

**Scenario:** After clicking Block or Remove the only feedback is a single colored line under the status bar, away from where the user clicked, replacing the previous message and staying forever (an old red 'Error' remains while later actions succeed silently if the notice is overwritten, and a stale green 'Rule 7 added' stays minutes later). Validation errors for the form (empty path, invalid minutes) appear up there too, while the user is looking at the left panel. Errors for a rejected Block from the New apps list likewise appear far from the clicked row, and the row stays so it looks like nothing happened.

**Suggestion:** Show validation next to the field, give notices a timeout or a dismiss button, and mark the changed row (e.g. highlight the new rule and switch to the Rules tab after adding).

### [safety] Nut 'Giu lai' va 'Roi allow-list' khong co phan hoi/khoa trong khi lenh dang chay; nut dat sat nhau
`crates/ui/src/main.rs:347`

**Scenario:** Lenh chay tren worker, thong bao ket qua chi la mot dong chu nho o thanh tren cung (Notice) va khong co timeout xoa. Neu mang cham/service ban, nguoi dung bam 'Giu lai' nhieu lan hoac khong biet lenh da duoc chap nhan chua; Notice cu (vi du 'Panic: da go...') ton tai vo thoi han va co the bi nham la ket qua cua lenh moi. Loi 'Giu lai' that bai khong lam banner dem nguoc doi mau/noi bat.

**Suggestion:** Hien trang thai 'dang gui...' va vo hieu hoa nut den khi co Msg::Done; gan thoi gian/nhan cho Notice (hoac tu mat sau vai giay); loi cua Confirm hien ngay canh nut Giu lai.

### [safety] Xoa luat va chan ung dung chi bang mot click, khong xac nhan hay hoan tac
`crates/ui/src/main.rs:439`

**Scenario:** Nut 'Xoa' nam ngay trong tung dong bang luat va nut 'Chan' trong danh sach app moi la mot-click. Xoa nham luat Allow o allow-list mode se chan app do (co the la trinh duyet/VPN/remote tool dang giu phien) ngay lap tuc; click nham 'Chan' len app moi co the cat mot dich vu thiet yeu. Ca hai khong co xac nhan va khong co undo; luat xoa mat id.

**Suggestion:** Voi Xoa: xac nhan inline ('Xoa luat #id?' Co/Khong) hoac cho phep undo vai giay; voi 'Chan' tu danh sach app moi: hien ten app va xac nhan, dac biet khi dang o allow-list.

### [safety] Luat Allow co the duoc them o block-list nhung khong co tac dung; UI co the lam nguoi dung tin sai ve trang thai enforce
`crates/ui/src/main.rs:313`

**Scenario:** Nguoi dung o block-list them luat 'Cho phep' cho mot app va thay no xuat hien trong bang luat voi cot Action = Allow, tin rang app da duoc bao ve/duoc cho. Chi co mot dong chu nho, mau nhat (AddNote) o duoi form noi 'chi co hieu luc o allow-list'. Bang luat khong danh dau luat Allow la 'chua hieu luc' khi mode dang la block-list; nguoc lai khi bat allow-list, nhung app khong co luat Allow van bi chan toan bo (hop thoai xac nhan chi noi chung 'co the mat mang', khong liet ke app/so luat Allow hien co).

**Suggestion:** Trong bang luat, lam mo/gan nhan 'chua hieu luc (block-list)' cho luat Allow; trong dialog bat allow-list, hien so luat Allow hien co va canh bao ro neu = 0 ('moi ung dung se bi chan, ke ca mang noi bo/DNS').

### [safety] Loi that bai cua lenh PANIC/Add/Remove hien chu nho o thanh tren, de bi bo qua; panic that bai khong du ro
`crates/ui/src/main.rs:236`

**Scenario:** Neu PANIC loi (service tra 'panic failed: ... rules kept' hoac pipe loi vi service chet), ket qua chi la mot dong chu nho do duoi thanh trang thai. Nguoi dung dang hoang loan co the tuong da go het filter va mang van bi cat; khong co hop thoai/viền do noi bat va khong co huong dan buoc tiep theo (chay netgate panic bang CLI/dung service).

**Suggestion:** Voi loi cua PANIC (va loi khi thoat allow-list) hien banner/hop thoai ton tai cho den khi nguoi dung dong, noi ro: 'CHUA go filter - mang van co the bi chan', kem cac buoc khac phuc.

### [visual] Fills with the RED and GREEN constants give unreadable button text on both themes
`crates/ui/src/main.rs:384`

**Scenario:** The 'Enable' (confirm dialog, line 384) and 'Keep allow-list mode' (line 345) buttons use .fill(RED/GREEN) but keep the theme's default text colour. On the light theme the text is dark grey (about 60) on (200,60,40), a contrast of about 2.3:1. On the dark theme it is light grey on red or green, about 2.4-2.9:1. This hurts most on the dangerous confirmation button, and the Keep button, which has a 60 s countdown, is hard to read. The disabled 'Enable' state keeps the full red fill, so it still looks active.

**Suggestion:** Set an explicit text colour, for example white on RED with a darker red (about 170,40,30) for 4.5:1, or use theme-aware colours based on ui.visuals().dark_mode. Dim the fill when the button is disabled.

### [visual] RED/GREEN text colours fail contrast on the light theme; theme-dependent contrast is not handled
`crates/ui/src/main.rs:18`

**Scenario:** GREEN (40,160,60) on the light panel (about 248) has a contrast of about 3.3:1, and the 15 px 'Allowed' label in the log and the success notice use it as plain text. RED (200,60,40) on the dark panel (about 27) has about 3.5:1, which affects the 'Dropped' label, the error notice, the allow-list warning and the pending banner. The status dot is the only indicator of connected/disconnected, and red/green is a problem for colour-blind users. The 'Dropped' and 'Allowed' labels do have text, so the main problem is low contrast and not colour alone.

**Suggestion:** Define colours per theme: darker green (about 20,110,40) and red (about 175,35,25) for light, lighter (about 90,200,110 / 255,120,100) for dark. Pick them by ctx.style().visuals.dark_mode. Use text or an icon next to the status dot.

### [a11y_i18n] Screen reader and keyboard: the language menu, the form fields and the grid cells have no accessible name or label association
`crates/ui/src/main.rs:170`

**Scenario:** The Program (.exe) and Minutes TextEdits are preceded by a separate ui.label that is not linked with `labelled_by`. A screen reader announces an unnamed edit field and reads only the hint text, which disappears once text is typed. The same applies to the Log 'Filter' field. The 'Remove' buttons in the rules table all read 'Remove', with no app name, so a screen-reader user cannot tell which rule is deleted. The 'New apps' 'Block' buttons likewise do not say which app they act on. The status dot '●' is only a coloured glyph, and its colour is the only cue that the state is connected or not (the text beside it helps, but the dot is read aloud as a symbol). The Direction and Action groups are selectable labels with no group name.

**Suggestion:** Use `ui.add(TextEdit...).labelled_by(label_response.id)` for the three text fields. Add `widget_info` or accessible text such as 'Remove rule {id}: {app}' and 'Block {path}' to the per-row buttons. Hide the decorative '●' from accessibility, or fold it into the status label.

### [a11y_i18n] PANIC fires immediately on click or Enter with no confirmation and no hover text for assistive tech
`crates/ui/src/main.rs:131`

**Scenario:** PANIC deletes every rule and removes all filters, and the hover text says so. A keyboard user who tabs through the top bar (PANIC is the first widget in the right-to-left layout) and presses Space or Enter wipes all rules irreversibly. The Vietnamese label 'PANIC' is also left untranslated, so Vietnamese users get no word telling them what the button does until they hover. Hover text is unreachable by keyboard-only users, so the destructive warning is never shown to them.

**Suggestion:** Expose the warning as the button's accessible description, not only as hover text. Translate the label, for example 'KHẨN CẤP'. Consider a confirmation or undo notice for the rule-deleting part.

### [a11y_i18n] Notice messages are not announced and never clear, so a stale error or success text stays up indefinitely
`crates/ui/src/main.rs:161`

**Scenario:** The result of an Add, Remove or Panic is drawn only as a coloured label under the top bar (ui.colored_label). It is not a live region, so screen-reader users never hear it. It has no timeout and no dismiss control. A stale 'Error: ...' or 'Rule 5 added' stays visible after unrelated successful actions, and its only difference is red or green colour. Colour-blind users cannot tell an error from a success, because there is no icon or prefix on success or on local validation errors (Invalid has no 'Lỗi:' prefix).

**Suggestion:** Prefix errors consistently with the localized 'Error' and successes with a check or 'OK'. Make the notice an accessible live label, and clear it after a few seconds or on the next action.

### [a11y_i18n] Inconsistent Vietnamese terminology: allow-list/block-list left in English, 'Chặn' is used for two different concepts, 'luật' vs 'mã', 'filter' left in English
`crates/ui/src/i18n.rs:135`

**Scenario:** The same state is named 'chế độ danh sách chặn' in the top bar and 'chế độ block-list' in the Mode panel and banners. 'chế độ allow-list' is mixed in with 'danh sách cho phép', and NewAppsHint says 'chế độ danh sách cho phép'. A user reading the status bar, then the dialog title 'Bật chế độ allow-list?', cannot be sure they are the same mode. KindDrop ('Dropped') is translated as 'Chặn', identical to the action 'Block' (ActionBlock and BlockShort), so the log type 'Chặn' reads as a rule and the log filter 'chặn' mixes both. 'Rule' is 'luật' while the ID column is 'ID' and the error says 'mã' ('luật nào có mã 9'). 'filter(s)' is left untranslated in 'đã gỡ {0} filter'. 'PANIC' and 'Log' (tab 'Nhật ký') are inconsistent with the English-style key words, and 'file .exe' mixes in English. Using the English words instead of 'cho phép / chặn' makes the Block/Allow concepts harder for Vietnamese users.

**Suggestion:** Pick one glossary and apply it everywhere: for example 'chế độ chỉ chặn' (block-list) and 'chế độ chỉ cho phép' (allow-list), 'ID' or 'mã luật' consistently, KindDrop = 'Đã chặn', KindAllow = 'Đã cho qua', and 'bộ lọc' for filter.

### [state] The add form clears before the service answers, so a rejected rule loses the user's input
`crates/ui/src/main.rs:305`

**Scenario:** The user types a long exe path and 30 minutes and clicks Block. The UI sends Cmd::Add and immediately clears exe and minutes. The service rejects the rule (path not valid or not absolute, rule limit reached, busy, or service not running). The red notice appears but the fields are empty, and the user must retype the path. When the service is down, the command fails at once and the input is lost the same way.

**Suggestion:** Keep the input until Msg::Done(Ok) for that Add arrives. Track a pending-add flag, clear the fields on success only, and disable the button while it is pending.

### [state] Duplicate clicks on Block (new apps list) and Remove send duplicate commands, and the later error overwrites the earlier success
`crates/ui/src/main.rs:540`

**Scenario:** The New apps row stays visible until the next State refresh (after the Done, or up to 3 s later, or about 10 s when busy). A double-click on Block sends two Cmd::Add for the same exe and can create duplicate block rules. A double-click on Remove sends Remove{id} twice. The second reply is a "no such rule" error that replaces the first success notice, so the user sees a red error although the removal worked. Nothing gives immediate feedback and the row or button is not disabled.

**Suggestion:** Track in-flight commands, for example a set of exe paths and rule ids pending. Hide or disable those buttons until the next State arrives. Optimistically remove the row.

### [state] Notices never expire and Invalid errors persist after the cause is fixed
`crates/ui/src/main.rs:236`

**Scenario:** The notice is only replaced by another notice. A green "done" from an hour ago stays under the top bar. A red "Enter the path to the .exe file" stays visible after the user fills in the path, and "service is not running" stays after the link recovers. A stale red message next to a green Connected status makes the user think something is still broken, and an old success can be mistaken for the result of the latest click. A late Done from a queued command can also replace the notice of a newer local validation error.

**Suggestion:** Add a timestamp to the notice and auto-clear it after about 5-8 s. Clear it on edit of the form or on a successful Link(Ok) after an error. Add a dismiss button.

### [state] Stale mode, rules and allow-list countdown stay interactive while disconnected
`crates/ui/src/main.rs:322`

**Scenario:** The service goes down or is busy during the allow-list confirmation window. self.mode, self.rules and pending_deadline are not cleared on Link::Down. The Mode panel keeps a ticking red countdown and a green "Keep" button, then "Reverting" at 0, frozen forever, while the top bar says Disconnected. The user clicks Keep, the call fails, and the countdown still shows as if it could be saved. The Rules tab shows possibly outdated rules with working Remove buttons.

**Suggestion:** On Link::Down, grey out or hide the countdown and stale mode, disable mutating buttons, and mark the rules as "last known" with a stale banner. Clear pending_deadline when the link is lost.

## Low (9)

### [flows] Adding a rule gives no visible result because the user may be on the Log tab, and terms 'Direction', 'Minutes' are unclear
`crates/ui/src/main.rs:249`

**Scenario:** A user on the Log tab clicks 'Block' next to an app in the left list: the app silently vanishes from that list, but the Rules tab (where the new rule would be) is not shown; only a tiny top-bar message appears. The form labels 'Direction' (Out/In/Both) and 'Minutes' (empty = permanent) give no explanation that Out means this app cannot connect to the internet and In means incoming connections, and the Both default is Outbound with no help; the 'Block this app' button changes to 'Allow this app' via a toggle the user did not expect to affect its label.

**Suggestion:** Switch to or flash the Rules tab after adding, add one-line explanations (tooltips) for Direction and duration, and describe Out as 'connections the app starts'.

### [flows] Mode state is easy to misread: top bar shows 'mode: block list' with jargon, and the pending-confirmation countdown is only in the left panel
`crates/ui/src/main.rs:157`

**Scenario:** The top bar shows 'Connected  mode: allow list' in weak grey even while a 60 s revert countdown is running; the countdown and the 'Keep' button exist only in the Mode section of the left panel, which may be scrolled out of view at the 480 px minimum height (the left panel scrolls). A user who does not notice it loses allow-list mode after 60 s, or, if they just lost network access, cannot easily see how to recover (PANIC is not mentioned next to the countdown). 'block list / allow list' terms are left in English even in the Vietnamese text ('allow-list').

**Suggestion:** Show the pending banner with the Keep button and countdown in the top bar or a modal, mention PANIC there, and describe the modes in plain language ('Block only chosen apps' / 'Block everything except chosen apps').

### [safety] Dong cua so/thoat UI trong luc dem nguoc khong duoc canh bao
`crates/ui/src/main.rs:561`

**Scenario:** Nguoi dung bat allow-list roi dong cua so UI (hoac UI crash). Khong co dialog 'dang cho xac nhan allow-list'; service van dem va se tu revert sau 60 s nhung nguoi dung khong biet gi, hoac nguoc lai nghi rang dong UI se giu cau hinh. Khong co chi bao nao tren UI mo lai cho biet 'vua co lan revert tu dong'.

**Suggestion:** Chan dong cua so (ViewportCommand::CancelClose) hoac hien dialog khi dang pending, noi ro hau qua; sau khi mo lai neu mode vua tu quay ve block-list thi hien thong bao.

### [visual] Top-bar notice appears and disappears below the top bar and shifts the whole layout
`crates/ui/src/main.rs:236`

**Scenario:** The notice (colored_label, wraps) is drawn inside the top panel under the status row. Each Add, Remove or error message changes the top panel height by 4 px plus 1-3 lines. That moves the left panel and the Rules/Log tables, including the Remove button under the cursor, so a second click can land on a different row. At 480 px height, a long Vietnamese service message of 2-3 lines takes about 60 px of the scarce vertical space. There is no dismiss button.

**Suggestion:** Reserve a fixed-height notice area, use a truncate label with the full text on hover, or show it as a toast or bottom status bar that does not move content. Add a way to dismiss it.

### [visual] Panels have no minimum height handling: left panel needs vertical scrolling at 480 px, and the rules table scrolls inside a scroll area inside a framed section
`crates/ui/src/main.rs:588`

**Scenario:** At the minimum height of 480 px, the top bar (PANIC 40 px plus margins, plus notice) takes about 70-130 px. The left panel stacks three framed sections (Mode with long Vietnamese help text, Add rule with 4 fields, New apps with a long hint). Only about 340 px is visible, so the Add button and the New apps list are scrolled away. The section frame hides the scrollbar behind the 12 px margin. In the central area the table gets about 250 px, so only 6-7 rows are visible at 28 px interact height and 8 px spacing. The Grid header scrolls away with the content.

**Suggestion:** Reduce the vertical spacing and the 34 px buttons at small heights. Make New apps hint collapsible, or move that list into its own tab. Use a sticky header (TableBuilder header) so columns stay labelled while scrolling.

### [a11y_i18n] Numbers and plurals are not localised or are wrong: '1 rows', '{0} filter(s)', minutes rounded up, long counters
`crates/ui/src/i18n.rs:143`

**Scenario:** RowsCount is '{0} rows' in English, so a log with one row reads '1 rows'. MsgPanicDone says 'filter(s) removed', and the service text is matched literally. RemMinutes is '{0} min left', and for a rule that expires in 20 seconds it shows '1 min left', and in the last minute it never shows seconds. PendingBanner uses '{0} s' in English and 'giây' in Vietnamese in the same sentence format. Large counts are printed with no thousands separators and ignore the Windows locale (the Vietnamese convention uses '.' as the separator).

**Suggestion:** Use neutral wording for English ('Rows: {0}') or add one/other plural keys. Show seconds under one minute, and format numbers with the locale where large values can appear.

### [a11y_i18n] Panic message and other fixed strings are hard-coded in English or contain untranslated technical terms
`crates/ui/src/main.rs:96`

**Scenario:** The window title is the literal 'netgate' (fine), but the hint texts in ExeHint are identical in both languages, and the error text for a stopped service tells a Vietnamese user to run `netgate-service run` bằng quyền Administrator with no way to copy it, because the status label is truncated (truncate()) and the full text is available only on hover. Keyboard-only users cannot reach the hover text, so the instruction for starting the service is cut off at 820 px width. Link::Down detail is not shown in the accessibility tree except as the truncated label.

**Suggestion:** Make the disconnected-state hint wrap, or show it in a selectable multi-line area under the status, instead of a truncated label with hover text. Keep command names in monospace so they can be copied.

### [state] Countdown is rebuilt from a wall-clock snapshot on every poll and drifts or jumps
`crates/ui/src/main.rs:164`

**Scenario:** pending_deadline = now_secs() + pending_secs is recomputed on drain, not when the service computed pending_secs. Queue and pipe delay (for example a 10 s busy retry before the reply is drained) makes the UI show more time than remains, so the user may think they have time left when the service is about to revert. The reply is also truncated to whole seconds, and SystemTime is not monotonic: a clock change or NTP step during the window makes the countdown jump. The shown seconds can go up between polls.

**Suggestion:** Use Instant at receive time, or better have the worker stamp the Instant before the call and use start+secs as the deadline. Take the min with the previous deadline so it never goes up.

### [state] Events are pulled at most 500 per second and there is no gap indicator
`crates/ui/src/worker.rs:135`

**Scenario:** The service returns at most 500 events per Events call (proto.rs:564) and the UI polls once per second. A burst (browser or torrent client opening many connections) produces more than 500 events/s. The UI lags further and further behind, and if the service log capacity wraps, the oldest events are silently lost between polls. New apps shows stale counts, and the user thinks the log is live.

**Suggestion:** If a reply returns the full 500, poll again immediately without waiting EVENTS_EVERY. Optionally show a "events dropped" marker if the first seq returned is greater than last_seq+1.
