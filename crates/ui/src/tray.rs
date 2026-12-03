//! The notification area icon, on a thread of its own with a hidden window.
//!
//! The UI runs elevated and Explorer does not, so the two window messages Explorer sends here are
//! let through the integrity filter. That lets any program of the user post them too; all they can
//! do is show the window or the menu, report a click on the balloon, or (by flooding) crowd out
//! real clicks. Nothing changes without a further click inside the elevated window or its menu.
//! Ending the thread does not depend on a message getting through.

use std::sync::atomic::{AtomicU8, Ordering};
use std::sync::mpsc::{Receiver, Sender};
use std::sync::Arc;

/// Most events waiting for the app; more are dropped.
const WAITING: usize = 16;
/// Whether the icon is there, as the tray thread last found. Not an event: a full queue must not
/// lose it.
const ICON_UNKNOWN: u8 = 0;
const ICON_UP: u8 = 1;
const ICON_MISSING: u8 = 2;

/// What the user did with the icon.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TrayEvent {
    Open,
    /// The balloon was clicked, or the menu entry for the last blocked program chosen.
    ShowBlocked,
    Exit,
}

/// Texts of the menu.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Labels {
    pub open: String,
    pub blocked: String,
    pub exit: String,
}

enum Command {
    Labels(Labels),
    Balloon { title: String, text: String },
}

/// The icon; dropping it removes it.
pub struct Tray {
    commands: Sender<Command>,
    pub events: Receiver<TrayEvent>,
    icon: Arc<AtomicU8>,
    #[cfg(windows)]
    window: win::Window,
}

impl Tray {
    /// `wake` is called after each event so the app runs.
    pub fn start(labels: Labels, wake: impl Fn() + Send + 'static) -> Result<Self, String> {
        #[cfg(windows)]
        {
            let (commands, from_app) = std::sync::mpsc::channel();
            let (to_app, events) = std::sync::mpsc::sync_channel(WAITING);
            let icon = Arc::new(AtomicU8::new(ICON_UNKNOWN));
            let window =
                win::Window::start(labels, from_app, to_app, Box::new(wake), Arc::clone(&icon))?;
            Ok(Self {
                commands,
                events,
                icon,
                window,
            })
        }
        #[cfg(not(windows))]
        {
            let _ = (labels, wake);
            Err("no notification area on this system".to_string())
        }
    }

    /// Whether the icon is there; `None` before the first try. Windows may refuse it for a while
    /// (no taskbar yet), and without it the window must stay visible.
    pub fn icon(&self) -> Option<bool> {
        match self.icon.load(Ordering::SeqCst) {
            ICON_UP => Some(true),
            ICON_MISSING => Some(false),
            _ => None,
        }
    }

    pub fn set_labels(&self, labels: Labels) {
        self.send(Command::Labels(labels));
    }

    pub fn balloon(&self, title: String, text: String) {
        self.send(Command::Balloon { title, text });
    }

    fn send(&self, c: Command) {
        // The thread only goes away with this value.
        if self.commands.send(c).is_ok() {
            #[cfg(windows)]
            self.window.poke();
        }
    }
}

/// Copies `text` into a fixed NUL terminated buffer, cutting between characters.
fn fill(buffer: &mut [u16], text: &str) {
    buffer.fill(0);
    let room = buffer.len().saturating_sub(1);
    let mut at = 0;
    for c in text.chars() {
        let mut units = [0u16; 2];
        let units = c.encode_utf16(&mut units);
        if at + units.len() > room {
            break;
        }
        buffer[at..at + units.len()].copy_from_slice(units);
        at += units.len();
    }
}

#[cfg(windows)]
mod win {
    use super::{fill, Command, Labels, TrayEvent, ICON_MISSING, ICON_UP};
    use std::cell::RefCell;
    use std::sync::atomic::{AtomicBool, AtomicU8, Ordering};
    use std::sync::mpsc::{channel, Receiver, Sender, SyncSender};
    use std::sync::Arc;
    use std::thread::JoinHandle;
    use std::time::{Duration, Instant};
    use windows::core::{w, PCWSTR};
    use windows::Win32::Foundation::{HWND, LPARAM, LRESULT, POINT, WPARAM};
    use windows::Win32::System::LibraryLoader::GetModuleHandleW;
    use windows::Win32::UI::Shell::{
        Shell_NotifyIconW, NIF_ICON, NIF_INFO, NIF_MESSAGE, NIF_TIP, NIIF_RESPECT_QUIET_TIME,
        NIIF_WARNING, NIM_ADD, NIM_DELETE, NIM_MODIFY, NIN_BALLOONUSERCLICK, NOTIFYICONDATAW,
    };
    use windows::Win32::UI::WindowsAndMessaging::{
        AppendMenuW, ChangeWindowMessageFilterEx, CreatePopupMenu, CreateWindowExW, DefWindowProcW,
        DestroyMenu, DestroyWindow, DispatchMessageW, EndMenu, GetCursorPos, GetMessageW,
        KillTimer, LoadIconW, PostMessageW, PostQuitMessage, RegisterClassW,
        RegisterWindowMessageW, SetForegroundWindow, SetTimer, TrackPopupMenu, TranslateMessage,
        IDI_SHIELD, MF_STRING, MSG, MSGFLT_ALLOW, TPM_NONOTIFY, TPM_RETURNCMD, TPM_RIGHTBUTTON,
        WINDOW_EX_STYLE, WM_APP, WM_CLOSE, WM_DESTROY, WM_LBUTTONUP, WM_NULL, WM_RBUTTONUP,
        WM_TIMER, WNDCLASSW, WS_OVERLAPPED,
    };

    /// Sent by Explorer about the icon.
    const WM_TRAY: u32 = WM_APP + 1;
    /// A command waits in the channel.
    const WM_COMMANDS: u32 = WM_APP + 2;
    const ICON_ID: u32 = 1;
    /// Timer that tries to add a refused icon again.
    const RETRY: usize = 1;
    const RETRY_EVERY_MS: u32 = 3000;
    /// Longest wait for the thread to end when the icon is dropped.
    const END_WAIT: Duration = Duration::from_secs(2);
    const CLASS: PCWSTR = w!("netgate-tray");
    const MENU_OPEN: usize = 1;
    const MENU_BLOCKED: usize = 2;
    const MENU_EXIT: usize = 3;

    struct State {
        labels: Labels,
        commands: Receiver<Command>,
        events: SyncSender<TrayEvent>,
        wake: Box<dyn Fn() + Send>,
        /// Set when the app drops the icon.
        quit: Arc<AtomicBool>,
        /// See `Tray::icon`.
        icon: Arc<AtomicU8>,
        /// Explorer broadcasts this when its taskbar is made anew.
        taskbar_created: u32,
    }

    thread_local! {
        /// The state of the one tray window of this thread. Never held across a call that can
        /// run the window procedure again (the menu does).
        static STATE: RefCell<Option<State>> = const { RefCell::new(None) };
    }

    pub struct Window {
        /// The window handle as a number, so that it can cross threads.
        handle: isize,
        quit: Arc<AtomicBool>,
        thread: Option<JoinHandle<()>>,
    }

    fn hwnd(handle: isize) -> HWND {
        HWND(handle as *mut core::ffi::c_void)
    }

    fn post(handle: isize, message: u32) {
        // SAFETY: posting to a handle is harmless even if the window is gone.
        let _ = unsafe { PostMessageW(Some(hwnd(handle)), message, WPARAM(0), LPARAM(0)) };
    }

    impl Window {
        pub fn start(
            labels: Labels,
            commands: Receiver<Command>,
            events: SyncSender<TrayEvent>,
            wake: Box<dyn Fn() + Send>,
            icon: Arc<AtomicU8>,
        ) -> Result<Self, String> {
            let (ready, started) = channel();
            let quit = Arc::new(AtomicBool::new(false));
            let flag = Arc::clone(&quit);
            let thread = std::thread::spawn(move || {
                run(labels, commands, events, wake, (flag, icon), &ready);
            });
            match started.recv() {
                Ok(Ok(handle)) => Ok(Self {
                    handle,
                    quit,
                    thread: Some(thread),
                }),
                Ok(Err(e)) => {
                    let _ = thread.join();
                    Err(e)
                }
                Err(_) => Err("the tray thread stopped".to_string()),
            }
        }

        pub fn poke(&self) {
            post(self.handle, WM_COMMANDS);
        }
    }

    impl Drop for Window {
        fn drop(&mut self) {
            self.quit.store(true, Ordering::SeqCst);
            let Some(t) = self.thread.take() else {
                return;
            };
            // A flooded message queue refuses the poke, but then the thread is busy and sees the
            // flag by itself. The app is never held up for longer than this.
            let end = Instant::now() + END_WAIT;
            while !t.is_finished() && Instant::now() < end {
                self.poke();
                std::thread::sleep(Duration::from_millis(10));
            }
            if t.is_finished() {
                let _ = t.join();
            }
        }
    }

    fn icon_data(window: HWND) -> NOTIFYICONDATAW {
        NOTIFYICONDATAW {
            cbSize: size_of::<NOTIFYICONDATAW>() as u32,
            hWnd: window,
            uID: ICON_ID,
            ..Default::default()
        }
    }

    fn add_icon(window: HWND) -> bool {
        let mut data = icon_data(window);
        data.uFlags = NIF_MESSAGE | NIF_ICON | NIF_TIP;
        data.uCallbackMessage = WM_TRAY;
        // SAFETY: a stock icon; nothing to free.
        data.hIcon = unsafe { LoadIconW(None, IDI_SHIELD) }.unwrap_or_default();
        fill(&mut data.szTip, "netgate");
        // SAFETY: `data` is fully initialised and its size is set.
        unsafe { Shell_NotifyIconW(NIM_ADD, &data) }.as_bool()
    }

    fn balloon(window: HWND, title: &str, text: &str) {
        let mut data = icon_data(window);
        data.uFlags = NIF_INFO;
        data.dwInfoFlags = NIIF_WARNING | NIIF_RESPECT_QUIET_TIME;
        fill(&mut data.szInfoTitle, title);
        fill(&mut data.szInfo, text);
        // SAFETY: `data` is fully initialised and its size is set.
        let _ = unsafe { Shell_NotifyIconW(NIM_MODIFY, &data) };
    }

    fn delete_icon(window: HWND) {
        let data = icon_data(window);
        // SAFETY: `data` names our icon; deleting one that is not there only fails.
        let _ = unsafe { Shell_NotifyIconW(NIM_DELETE, &data) };
    }

    /// Adds the icon, or leaves a timer that tries again, and tells the app which it is.
    fn place_icon(window: HWND) {
        // A refusal can come although the icon went in (a busy Explorer timing out): start over.
        delete_icon(window);
        let there = add_icon(window);
        // SAFETY: our own window; a timer of the same id is replaced, a missing one is no harm.
        unsafe {
            if there {
                let _ = KillTimer(Some(window), RETRY);
            } else {
                SetTimer(Some(window), RETRY, RETRY_EVERY_MS, None);
            }
        }
        STATE.with(|s| {
            if let Some(s) = s.borrow().as_ref() {
                let now = if there { ICON_UP } else { ICON_MISSING };
                if s.icon.swap(now, Ordering::SeqCst) != now {
                    (s.wake)();
                }
            }
        });
    }

    fn quitting() -> bool {
        STATE.with(|s| {
            s.borrow()
                .as_ref()
                .is_some_and(|s| s.quit.load(Ordering::SeqCst))
        })
    }

    fn run(
        labels: Labels,
        commands: Receiver<Command>,
        events: SyncSender<TrayEvent>,
        wake: Box<dyn Fn() + Send>,
        (quit, icon): (Arc<AtomicBool>, Arc<AtomicU8>),
        ready: &Sender<Result<isize, String>>,
    ) {
        let window = match create() {
            Ok(w) => w,
            Err(e) => {
                let _ = ready.send(Err(e));
                return;
            }
        };
        // SAFETY: a NUL terminated constant string.
        let taskbar_created = unsafe { RegisterWindowMessageW(w!("TaskbarCreated")) };
        for message in [WM_TRAY, taskbar_created] {
            // SAFETY: `window` was just created by this thread.
            let _ = unsafe { ChangeWindowMessageFilterEx(window, message, MSGFLT_ALLOW, None) };
        }
        STATE.with(|s| {
            *s.borrow_mut() = Some(State {
                labels,
                commands,
                events,
                wake,
                quit,
                icon,
                taskbar_created,
            });
        });
        let _ = ready.send(Ok(window.0 as isize));
        place_icon(window);
        let mut message = MSG::default();
        // SAFETY: `message` is a valid out pointer; the loop ends on WM_QUIT (0) or an error.
        while unsafe { GetMessageW(&mut message, None, 0, 0) }.0 > 0 {
            // SAFETY: `message` was filled by GetMessageW.
            unsafe {
                let _ = TranslateMessage(&message);
                DispatchMessageW(&message);
            }
            if quitting() {
                // SAFETY: our own window, on its own thread.
                let _ = unsafe { DestroyWindow(window) };
                break;
            }
        }
        STATE.with(|s| *s.borrow_mut() = None);
    }

    fn create() -> Result<HWND, String> {
        // SAFETY: the handle of this program's own module.
        let module = unsafe { GetModuleHandleW(None) }.map_err(|e| e.to_string())?;
        let class = WNDCLASSW {
            lpfnWndProc: Some(procedure),
            hInstance: module.into(),
            lpszClassName: CLASS,
            ..Default::default()
        };
        // SAFETY: `class` is valid; registering it a second time fails harmlessly.
        unsafe { RegisterClassW(&class) };
        // A top-level window that is never shown (a message-only one gets no broadcasts).
        // SAFETY: the class is registered; all strings are constants.
        unsafe {
            CreateWindowExW(
                WINDOW_EX_STYLE(0),
                CLASS,
                w!("netgate tray"),
                WS_OVERLAPPED,
                0,
                0,
                0,
                0,
                None,
                None,
                Some(module.into()),
                None,
            )
        }
        .map_err(|e| e.to_string())
    }

    fn report(event: TrayEvent) {
        STATE.with(|s| {
            if let Some(s) = s.borrow().as_ref() {
                if s.events.try_send(event).is_ok() {
                    (s.wake)();
                }
            }
        });
    }

    fn menu(window: HWND) {
        let Some(labels) = STATE.with(|s| s.borrow().as_ref().map(|s| s.labels.clone())) else {
            return;
        };
        // SAFETY: plain call; the menu is destroyed below.
        let Ok(menu) = (unsafe { CreatePopupMenu() }) else {
            return;
        };
        for (id, text) in [
            (MENU_OPEN, &labels.open),
            (MENU_BLOCKED, &labels.blocked),
            (MENU_EXIT, &labels.exit),
        ] {
            let wide: Vec<u16> = text.encode_utf16().chain(std::iter::once(0)).collect();
            // SAFETY: `wide` is NUL terminated and copied by the call.
            let _ = unsafe { AppendMenuW(menu, MF_STRING, id, PCWSTR(wide.as_ptr())) };
        }
        let mut at = POINT::default();
        // SAFETY: `at` is a valid out pointer. This only reads the pointer position.
        let _ = unsafe { GetCursorPos(&mut at) };
        // Without this the menu does not close when the user clicks elsewhere.
        // SAFETY: our own window.
        let _ = unsafe { SetForegroundWindow(window) };
        // SAFETY: valid menu and window; with TPM_RETURNCMD the choice is the return value.
        let chosen = unsafe {
            TrackPopupMenu(
                menu,
                TPM_RETURNCMD | TPM_NONOTIFY | TPM_RIGHTBUTTON,
                at.x,
                at.y,
                None,
                window,
                None,
            )
        };
        post(window.0 as isize, WM_NULL);
        // SAFETY: created above, destroyed once.
        let _ = unsafe { DestroyMenu(menu) };
        match usize::try_from(chosen.0).unwrap_or(0) {
            MENU_OPEN => report(TrayEvent::Open),
            MENU_BLOCKED => report(TrayEvent::ShowBlocked),
            MENU_EXIT => report(TrayEvent::Exit),
            _ => {}
        }
    }

    fn commands(window: HWND) {
        loop {
            let next = STATE.with(|s| s.borrow().as_ref().and_then(|s| s.commands.try_recv().ok()));
            match next {
                Some(Command::Labels(labels)) => STATE.with(|s| {
                    if let Some(s) = s.borrow_mut().as_mut() {
                        s.labels = labels;
                    }
                }),
                Some(Command::Balloon { title, text }) => balloon(window, &title, &text),
                None => return,
            }
        }
    }

    unsafe extern "system" fn procedure(
        window: HWND,
        message: u32,
        wparam: WPARAM,
        lparam: LPARAM,
    ) -> LRESULT {
        // Never unwind across the FFI boundary.
        let handled = std::panic::catch_unwind(|| match message {
            WM_TRAY => {
                match u32::try_from(lparam.0).unwrap_or(0) {
                    WM_LBUTTONUP => report(TrayEvent::Open),
                    WM_RBUTTONUP => menu(window),
                    NIN_BALLOONUSERCLICK => report(TrayEvent::ShowBlocked),
                    _ => {}
                }
                true
            }
            WM_COMMANDS => {
                if quitting() {
                    // The menu's own loop would otherwise keep the thread.
                    // SAFETY: ends a menu of this thread, if one is open.
                    let _ = unsafe { EndMenu() };
                } else {
                    commands(window);
                }
                true
            }
            WM_TIMER if wparam.0 == RETRY => {
                place_icon(window);
                true
            }
            // Only dropping the icon ends it: a request to close from outside is ignored.
            WM_CLOSE => true,
            WM_DESTROY => {
                delete_icon(window);
                // SAFETY: ends this thread's message loop.
                unsafe { PostQuitMessage(0) };
                true
            }
            m => {
                let again = STATE.with(|s| {
                    s.borrow()
                        .as_ref()
                        .is_some_and(|s| s.taskbar_created == m && m != 0)
                });
                if again {
                    place_icon(window);
                }
                again
            }
        });
        if handled.unwrap_or(true) {
            LRESULT(0)
        } else {
            // SAFETY: passing the message on unchanged.
            unsafe { DefWindowProcW(window, message, wparam, lparam) }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::fill;

    #[test]
    fn texts_fit_the_fixed_buffers_without_splitting_a_character() {
        let mut b = [7u16; 4];
        fill(&mut b, "abcdef");
        assert_eq!(b, [97, 98, 99, 0]);
        // A character of two units that does not fit is left out whole.
        fill(&mut b, "ab\u{1f600}");
        assert_eq!(b, [97, 98, 0, 0]);
        fill(&mut b, "");
        assert_eq!(b, [0; 4]);
    }
}
