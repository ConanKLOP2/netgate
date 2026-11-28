//! `netgate-ui`: desktop front end for the netgate service (egui). Drawing code only; the logic is in `model`.
//! All pipe calls run on the worker thread, the UI thread never blocks on them.

mod model;
mod worker;

use eframe::egui;
use model::{LogBuffer, SeenApps};
use netgate_core::{Direction, EventKind, Mode, Rule};
use std::time::{SystemTime, UNIX_EPOCH};
use worker::{Cmd, Msg, Worker};

fn now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

/// Current local UTC offset in seconds (daylight saving included); 0 (UTC) if unknown.
#[cfg(windows)]
fn local_utc_offset_secs() -> i64 {
    use windows::Win32::System::Time::{GetTimeZoneInformation, TIME_ZONE_INFORMATION};
    let mut tz = TIME_ZONE_INFORMATION::default();
    // SAFETY: `tz` is a valid, writable TIME_ZONE_INFORMATION that outlives the call.
    let id = unsafe { GetTimeZoneInformation(&mut tz) };
    // Return codes of GetTimeZoneInformation (not exported as constants by the windows crate here).
    let extra = match id {
        // TIME_ZONE_ID_DAYLIGHT
        2 => tz.DaylightBias,
        // TIME_ZONE_ID_STANDARD
        1 => tz.StandardBias,
        // TIME_ZONE_ID_UNKNOWN: zone without daylight saving, only the base bias applies.
        0 => 0,
        // TIME_ZONE_ID_INVALID (0xFFFFFFFF): do not trust the buffer.
        _ => return 0,
    };
    model::offset_from_bias(tz.Bias, extra)
}

#[cfg(not(windows))]
fn local_utc_offset_secs() -> i64 {
    0
}

#[derive(PartialEq, Clone, Copy)]
enum Tab {
    Rules,
    Log,
}

struct App {
    worker: Worker,
    link: Result<(), String>,
    got_first_reply: bool,
    mode: Option<Mode>,
    rules: Vec<Rule>,
    log: LogBuffer,
    seen: SeenApps,
    tab: Tab,
    filter: String,
    exe: String,
    direction: Direction,
    minutes: String,
    /// Last result of a user command: (is_error, text).
    notice: Option<(bool, String)>,
}

impl App {
    fn new(cc: &eframe::CreationContext<'_>) -> Self {
        install_fonts(&cc.egui_ctx);
        let ctx = cc.egui_ctx.clone();
        Self {
            worker: worker::spawn(move || ctx.request_repaint()),
            link: Err("đang kết nối...".into()),
            got_first_reply: false,
            mode: None,
            rules: Vec::new(),
            log: LogBuffer::default(),
            seen: SeenApps::default(),
            tab: Tab::Rules,
            filter: String::new(),
            exe: String::new(),
            direction: Direction::Outbound,
            minutes: String::new(),
            notice: None,
        }
    }

    fn send(&self, cmd: Cmd) {
        // The worker only goes away when the app closes.
        let _ = self.worker.tx.send(cmd);
    }

    fn drain(&mut self) {
        while let Ok(m) = self.worker.rx.try_recv() {
            match m {
                Msg::Link(l) => {
                    self.got_first_reply = true;
                    self.link = l;
                }
                Msg::State { mode, rules } => {
                    self.mode = Some(mode);
                    self.rules = rules;
                }
                Msg::Events(events) => {
                    let offset = local_utc_offset_secs();
                    for e in &events {
                        self.seen.record(e);
                        self.log.push(model::event_to_row(e, offset));
                    }
                }
                Msg::LogReset => {
                    self.log.clear();
                    self.seen.clear();
                }
                Msg::Done(r) => {
                    self.notice = Some(match r {
                        Ok(m) => (false, m),
                        Err(m) => (true, m),
                    })
                }
            }
        }
    }

    fn top_bar(&mut self, ui: &mut egui::Ui) {
        ui.horizontal(|ui| {
            match &self.link {
                Ok(()) => {
                    ui.colored_label(
                        egui::Color32::from_rgb(40, 160, 60),
                        "● Dịch vụ: đã kết nối",
                    );
                    if let Some(m) = self.mode {
                        let text = match m {
                            Mode::BlockList => "chế độ: danh sách chặn",
                            Mode::AllowList => "chế độ: danh sách cho phép",
                        };
                        ui.label(text);
                    }
                }
                Err(e) => {
                    ui.colored_label(
                        egui::Color32::from_rgb(200, 60, 40),
                        "● Dịch vụ: không kết nối được",
                    );
                    if self.got_first_reply {
                        ui.label(format!("({e})"));
                    }
                }
            }
            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                let panic = egui::Button::new(
                    egui::RichText::new("PANIC")
                        .size(22.0)
                        .strong()
                        .color(egui::Color32::WHITE),
                )
                .fill(egui::Color32::from_rgb(200, 30, 30))
                .min_size(egui::vec2(140.0, 40.0));
                if ui
                    .add(panic)
                    .on_hover_text("Gỡ toàn bộ bộ lọc của netgate và xóa mọi luật")
                    .clicked()
                {
                    self.send(Cmd::Panic);
                }
            });
        });
        if self.link.is_err() {
            ui.small(
                "Hãy chạy `netgate-service run` trong cửa sổ dòng lệnh có quyền Administrator, \
                 rồi mở lại giao diện nếu cần.",
            );
        }
        if let Some((is_err, text)) = &self.notice {
            let color = if *is_err {
                egui::Color32::from_rgb(200, 60, 40)
            } else {
                egui::Color32::from_rgb(40, 160, 60)
            };
            ui.colored_label(color, text);
        }
    }

    fn rules_tab(&mut self, ui: &mut egui::Ui) {
        let now = now_secs();
        ui.heading("Luật đang áp dụng");
        if self.rules.is_empty() {
            ui.label("Chưa có luật nào.");
        } else {
            egui::Grid::new("rules").striped(true).show(ui, |ui| {
                for h in ["ID", "Ứng dụng", "Hướng", "Hành động", "Hết hạn", ""] {
                    ui.strong(h);
                }
                ui.end_row();
                let mut remove = None;
                for r in &self.rules {
                    ui.label(r.id.to_string());
                    ui.label(model::app_label(&r.app));
                    ui.label(model::direction_label(r.direction));
                    ui.label(model::action_label(r.action));
                    ui.label(model::format_remaining(r.expires_at, now));
                    if ui.button("Xóa").clicked() {
                        remove = Some(r.id);
                    }
                    ui.end_row();
                }
                if let Some(id) = remove {
                    self.send(Cmd::Remove(id));
                }
            });
        }
        ui.separator();
        ui.heading("Thêm luật chặn");
        ui.horizontal(|ui| {
            ui.label("File .exe:");
            ui.add(
                egui::TextEdit::singleline(&mut self.exe)
                    .desired_width(380.0)
                    .hint_text(r"C:\Program Files\App\app.exe"),
            );
        });
        ui.horizontal(|ui| {
            ui.label("Hướng:");
            for d in [Direction::Outbound, Direction::Inbound, Direction::Both] {
                ui.selectable_value(&mut self.direction, d, model::direction_label(d));
            }
            ui.label("Số phút (để trống = vĩnh viễn):");
            ui.add(egui::TextEdit::singleline(&mut self.minutes).desired_width(60.0));
        });
        if ui.button("Chặn ứng dụng này").clicked() {
            let rule = model::parse_minutes(&self.minutes)
                .and_then(|m| model::block_rule(&self.exe, self.direction, m, now));
            match rule {
                Ok(rule) => {
                    self.send(Cmd::Add(rule));
                    self.exe.clear();
                    self.minutes.clear();
                }
                Err(e) => self.notice = Some((true, e)),
            }
        }
        ui.small("Hiện dịch vụ chỉ hỗ trợ luật chặn; dịch vụ sẽ báo lỗi nếu từ chối một yêu cầu.");
    }

    fn log_tab(&mut self, ui: &mut egui::Ui) {
        ui.horizontal(|ui| {
            ui.label("Lọc:");
            ui.add(egui::TextEdit::singleline(&mut self.filter).desired_width(240.0));
            let mut paused = self.log.paused;
            if ui.checkbox(&mut paused, "Tạm dừng").changed() {
                self.log.set_paused(paused);
            }
            ui.label(format!("{} dòng", self.log.len()));
        });
        egui::ScrollArea::vertical()
            .auto_shrink([false, false])
            .show(ui, |ui| {
                egui::Grid::new("log").striped(true).show(ui, |ui| {
                    for h in ["Giờ", "Loại", "Ứng dụng", "Giao thức", "Địa chỉ đích"]
                    {
                        ui.strong(h);
                    }
                    ui.end_row();
                    for r in self.log.filtered(&self.filter) {
                        ui.label(&r.time);
                        let color = match r.kind {
                            EventKind::Drop => egui::Color32::from_rgb(200, 60, 40),
                            EventKind::Allow => egui::Color32::from_rgb(40, 160, 60),
                        };
                        ui.colored_label(color, model::kind_label(r.kind));
                        ui.label(&r.app);
                        ui.label(&r.proto);
                        ui.label(&r.remote);
                        ui.end_row();
                    }
                });
            });
    }

    fn new_apps_panel(&mut self, ui: &mut egui::Ui) {
        ui.heading("Ứng dụng mới");
        ui.small(
            "Hiện dịch vụ chỉ có thể chặn (chế độ danh sách cho phép chưa được hỗ trợ), nên danh sách này \
             chỉ liệt kê các ứng dụng đã thấy chưa có luật, không kiểm soát kết nối.",
        );
        let apps = self.seen.without_rule(&self.rules);
        if apps.is_empty() {
            ui.label("Không có ứng dụng nào.");
            return;
        }
        let mut block = None;
        egui::ScrollArea::vertical()
            .id_salt("new_apps")
            .auto_shrink([false, false])
            .show(ui, |ui| {
                for a in &apps {
                    ui.horizontal(|ui| {
                        if ui.button("Chặn").clicked() {
                            block = Some(a.path.clone());
                        }
                        ui.label(&a.path);
                        ui.weak(format!("(chặn {}, cho qua {})", a.drops, a.allows));
                    });
                }
            });
        if let Some(path) = block {
            match model::block_rule(&path, Direction::Outbound, None, now_secs()) {
                Ok(rule) => self.send(Cmd::Add(rule)),
                Err(e) => self.notice = Some((true, e)),
            }
        }
    }
}

impl eframe::App for App {
    fn ui(&mut self, ui: &mut egui::Ui, _frame: &mut eframe::Frame) {
        self.drain();
        // Keep the remaining-minutes text fresh even without worker messages.
        ui.ctx()
            .request_repaint_after(std::time::Duration::from_secs(5));

        egui::Panel::top("top").show(ui, |ui| self.top_bar(ui));
        egui::Panel::bottom("new_apps")
            .resizable(true)
            .default_size(170.0)
            .show(ui, |ui| self.new_apps_panel(ui));
        egui::CentralPanel::default().show(ui, |ui| {
            ui.horizontal(|ui| {
                ui.selectable_value(&mut self.tab, Tab::Rules, "Luật");
                ui.selectable_value(&mut self.tab, Tab::Log, "Nhật ký");
            });
            ui.separator();
            match self.tab {
                Tab::Rules => self.rules_tab(ui),
                Tab::Log => self.log_tab(ui),
            }
        });
    }
}

/// egui's bundled fonts may lack some Vietnamese diacritics; add Segoe UI as a fallback when present.
fn install_fonts(ctx: &egui::Context) {
    let Ok(bytes) = std::fs::read(r"C:\Windows\Fonts\segoeui.ttf") else {
        return;
    };
    let mut fonts = egui::FontDefinitions::default();
    fonts.font_data.insert(
        "segoe".into(),
        std::sync::Arc::new(egui::FontData::from_owned(bytes)),
    );
    for family in [egui::FontFamily::Proportional, egui::FontFamily::Monospace] {
        if let Some(list) = fonts.families.get_mut(&family) {
            list.push("segoe".into());
        }
    }
    ctx.set_fonts(fonts);
}

fn main() -> eframe::Result {
    let options = eframe::NativeOptions {
        viewport: egui::ViewportBuilder::default()
            .with_title("netgate")
            .with_inner_size([900.0, 620.0]),
        ..Default::default()
    };
    eframe::run_native(
        "netgate",
        options,
        Box::new(|cc| Ok(Box::new(App::new(cc)))),
    )
}
