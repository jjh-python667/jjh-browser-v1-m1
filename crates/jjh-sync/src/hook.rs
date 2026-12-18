use crate::window::{
    is_window_alive, normalized_to_client, normalized_to_screen, screen_to_normalized,
    SyncWindowTarget,
};
use jjh_domain::{DomainError, ErrorCode};
use serde::{Deserialize, Serialize};
use std::collections::VecDeque;
use std::sync::atomic::{AtomicBool, AtomicIsize, AtomicU32, AtomicU64, Ordering};
use std::sync::mpsc::{self, SyncSender};
use std::sync::{Arc, Mutex, OnceLock};
use std::thread::{self, JoinHandle};
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use windows_sys::Win32::Foundation::{HWND, LPARAM, LRESULT, WPARAM};
use windows_sys::Win32::System::Threading::GetCurrentThreadId;
use windows_sys::Win32::UI::Input::KeyboardAndMouse::{
    GetAsyncKeyState, RegisterHotKey, UnregisterHotKey, MOD_ALT, MOD_CONTROL, VK_CONTROL, VK_MENU,
};
use windows_sys::Win32::UI::WindowsAndMessaging::{
    CallNextHookEx, DispatchMessageW, GetForegroundWindow, GetMessageW, PostMessageW,
    PostThreadMessageW, SetWindowsHookExW, TranslateMessage, UnhookWindowsHookEx, HHOOK,
    KBDLLHOOKSTRUCT, MSG, MSLLHOOKSTRUCT, WH_KEYBOARD_LL, WH_MOUSE_LL, WM_CHAR, WM_HOTKEY,
    WM_KEYDOWN, WM_KEYUP, WM_LBUTTONDOWN, WM_LBUTTONUP, WM_MOUSEMOVE, WM_MOUSEWHEEL, WM_QUIT,
    WM_RBUTTONDOWN, WM_RBUTTONUP, WM_SYSKEYDOWN,
};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SyncEventRecord {
    pub seq: u64,
    pub ts_ms: u64,
    pub kind: String,
    pub norm_x: Option<f64>,
    pub norm_y: Option<f64>,
    pub detail: String,
    pub delivered_targets: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SyncStatusSnapshot {
    pub active: bool,
    pub master_profile_id: Option<String>,
    pub master_hwnd: Option<isize>,
    pub follower_profile_ids: Vec<String>,
    pub follower_hwnds: Vec<isize>,
    pub emergency_hotkey: String,
    pub stop_reason: Option<String>,
    pub total_events_dispatched: u64,
    pub recent_events: Vec<SyncEventRecord>,
}

#[derive(Debug, Clone)]
pub enum SyncInputAction {
    MouseButton {
        msg: u32,
        nx: f64,
        ny: f64,
        wparam: usize,
    },
    MouseMove {
        nx: f64,
        ny: f64,
        wparam: usize,
    },
    MouseWheel {
        delta: i16,
        nx: f64,
        ny: f64,
    },
    Key {
        msg: u32,
        vk: u32,
        scan: u32,
    },
    CharInput {
        ch: char,
    },
}

fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_millis() as u64)
}

fn make_lparam(x: i32, y: i32) -> LPARAM {
    (((y as i16 as u16 as usize) << 16) | (x as i16 as u16 as usize)) as isize
}

fn vk_to_ascii_char(vk: u32, shift_down: bool) -> Option<char> {
    match vk {
        0x41..=0x5A => {
            let base = if shift_down { b'A' } else { b'a' };
            Some((base + (vk - 0x41) as u8) as char)
        }
        0x30..=0x39 if !shift_down => Some((b'0' + (vk - 0x30) as u8) as char),
        0x20 => Some(' '),
        0xBD if !shift_down => Some('-'),
        0xBE if !shift_down => Some('.'),
        _ => None,
    }
}

pub fn dispatch_action_to_targets(
    action: &SyncInputAction,
    targets: &[(String, SyncWindowTarget)],
) -> usize {
    let mut delivered = 0usize;
    for (_id, tgt) in targets {
        if !is_window_alive(tgt.top_hwnd) || !is_window_alive(tgt.input_hwnd) {
            continue;
        }
        let hwnd = tgt.input_hwnd as HWND;
        let ok = match action {
            SyncInputAction::MouseButton {
                msg,
                nx,
                ny,
                wparam,
            } => {
                if let Some((cx, cy)) = normalized_to_client(tgt.input_hwnd, *nx, *ny) {
                    unsafe { PostMessageW(hwnd, *msg, *wparam, make_lparam(cx, cy)) != 0 }
                } else {
                    false
                }
            }
            SyncInputAction::MouseMove { nx, ny, wparam } => {
                if let Some((cx, cy)) = normalized_to_client(tgt.input_hwnd, *nx, *ny) {
                    unsafe { PostMessageW(hwnd, WM_MOUSEMOVE, *wparam, make_lparam(cx, cy)) != 0 }
                } else {
                    false
                }
            }
            SyncInputAction::MouseWheel { delta, nx, ny } => {
                if let Some((sx, sy)) = normalized_to_screen(tgt.input_hwnd, *nx, *ny) {
                    let wp = ((*delta as u16 as usize) << 16) as WPARAM;
                    unsafe { PostMessageW(hwnd, WM_MOUSEWHEEL, wp, make_lparam(sx, sy)) != 0 }
                } else {
                    false
                }
            }
            SyncInputAction::Key { msg, vk, scan } => {
                let is_up = *msg == WM_KEYUP;
                let lp = (1usize
                    | ((*scan as usize & 0xff) << 16)
                    | if is_up {
                        (1usize << 30) | (1usize << 31)
                    } else {
                        0
                    }) as LPARAM;
                unsafe { PostMessageW(hwnd, *msg, *vk as WPARAM, lp) != 0 }
            }
            SyncInputAction::CharInput { ch } => unsafe {
                PostMessageW(hwnd, WM_CHAR, *ch as WPARAM, 1) != 0
            },
        };
        if ok {
            delivered += 1;
        }
    }
    delivered
}

// Single-process low-level hook state guarded cleanly with atomics (zero blocking inside OS callbacks)
static HOOK_ACTIVE: AtomicBool = AtomicBool::new(false);
static MASTER_TOP_HWND: AtomicIsize = AtomicIsize::new(0);
static MASTER_INPUT_HWND: AtomicIsize = AtomicIsize::new(0);
static HOOK_THREAD_ID: AtomicU32 = AtomicU32::new(0);
static HOOK_TX: OnceLock<Mutex<Option<SyncSender<SyncInputAction>>>> = OnceLock::new();
type StopCallback = Arc<dyn Fn(&str) + Send + Sync>;
static PANIC_STOP_CB: OnceLock<Mutex<Option<StopCallback>>> = OnceLock::new();

fn trigger_emergency_stop(reason: &str) {
    HOOK_ACTIVE.store(false, Ordering::SeqCst);
    let tid = HOOK_THREAD_ID.load(Ordering::SeqCst);
    if tid != 0 {
        unsafe {
            let _ = PostThreadMessageW(tid, WM_QUIT, 0, 0);
        }
    }
    if let Some(m) = PANIC_STOP_CB.get() {
        if let Some(cb) = m.lock().unwrap_or_else(|e| e.into_inner()).as_ref() {
            cb(reason);
        }
    }
}

unsafe extern "system" fn ll_mouse_proc(code: i32, wparam: WPARAM, lparam: LPARAM) -> LRESULT {
    if code >= 0 && HOOK_ACTIVE.load(Ordering::Relaxed) {
        let master_top = MASTER_TOP_HWND.load(Ordering::Relaxed);
        let master_input = MASTER_INPUT_HWND.load(Ordering::Relaxed);
        let fg = GetForegroundWindow() as isize;
        if master_top != 0 && fg == master_top && lparam != 0 {
            let info = &*(lparam as *const MSLLHOOKSTRUCT);
            // Ignore injected events to prevent echo feedback loops
            if (info.flags & 0x01) == 0 {
                if let Some((nx, ny)) = screen_to_normalized(master_input, info.pt.x, info.pt.y) {
                    let msg = wparam as u32;
                    let ev = match msg {
                        WM_LBUTTONDOWN => Some(SyncInputAction::MouseButton {
                            msg,
                            nx,
                            ny,
                            wparam: 1,
                        }),
                        WM_LBUTTONUP => Some(SyncInputAction::MouseButton {
                            msg,
                            nx,
                            ny,
                            wparam: 0,
                        }),
                        WM_RBUTTONDOWN => Some(SyncInputAction::MouseButton {
                            msg,
                            nx,
                            ny,
                            wparam: 2,
                        }),
                        WM_RBUTTONUP => Some(SyncInputAction::MouseButton {
                            msg,
                            nx,
                            ny,
                            wparam: 0,
                        }),
                        WM_MOUSEWHEEL => {
                            let delta = ((info.mouseData >> 16) & 0xffff) as i16;
                            Some(SyncInputAction::MouseWheel { delta, nx, ny })
                        }
                        _ => None,
                    };
                    if let Some(action) = ev {
                        if let Some(m) = HOOK_TX.get() {
                            if let Ok(guard) = m.try_lock() {
                                if let Some(tx) = guard.as_ref() {
                                    let _ = tx.try_send(action);
                                }
                            }
                        }
                    }
                }
            }
        }
    }
    CallNextHookEx(std::ptr::null_mut(), code, wparam, lparam)
}

unsafe extern "system" fn ll_kbd_proc(code: i32, wparam: WPARAM, lparam: LPARAM) -> LRESULT {
    if code >= 0 && HOOK_ACTIVE.load(Ordering::Relaxed) && lparam != 0 {
        let info = &*(lparam as *const KBDLLHOOKSTRUCT);
        let msg = wparam as u32;
        // Built-in panic stop hotkey Ctrl+Alt+S (VK_S = 0x53) regardless of foreground window
        if (msg == WM_KEYDOWN || msg == WM_SYSKEYDOWN) && info.vkCode == 0x53 {
            let ctrl = (GetAsyncKeyState(VK_CONTROL as i32) as u16 & 0x8000) != 0;
            let alt = (GetAsyncKeyState(VK_MENU as i32) as u16 & 0x8000) != 0;
            if ctrl && alt {
                trigger_emergency_stop("panic_hotkey_ctrl_alt_s");
                return CallNextHookEx(std::ptr::null_mut(), code, wparam, lparam);
            }
        }

        let master_top = MASTER_TOP_HWND.load(Ordering::Relaxed);
        let fg = GetForegroundWindow() as isize;
        if master_top != 0
            && fg == master_top
            && (info.flags & 0x10) == 0
            && (msg == WM_KEYDOWN || msg == WM_KEYUP)
        {
            if let Some(m) = HOOK_TX.get() {
                if let Ok(guard) = m.try_lock() {
                    if let Some(tx) = guard.as_ref() {
                        let _ = tx.try_send(SyncInputAction::Key {
                            msg,
                            vk: info.vkCode,
                            scan: info.scanCode,
                        });
                        if msg == WM_KEYDOWN {
                            let shift = (GetAsyncKeyState(0x10) as u16 & 0x8000) != 0;
                            if let Some(ch) = vk_to_ascii_char(info.vkCode, shift) {
                                let _ = tx.try_send(SyncInputAction::CharInput { ch });
                            }
                        }
                    }
                }
            }
        }
    }
    CallNextHookEx(std::ptr::null_mut(), code, wparam, lparam)
}

pub struct HookSessionHandle {
    hook_thread: Option<JoinHandle<()>>,
    disp_thread: Option<JoinHandle<()>>,
    state: Arc<Mutex<SyncRuntimeData>>,
    seq: Arc<AtomicU64>,
}

struct SyncRuntimeData {
    active: bool,
    master_profile_id: Option<String>,
    master: Option<SyncWindowTarget>,
    followers: Vec<(String, SyncWindowTarget)>,
    stop_reason: Option<String>,
    recent_events: VecDeque<SyncEventRecord>,
}

#[derive(Clone)]
pub struct SyncCoordinator {
    inner: Arc<Mutex<Option<HookSessionHandle>>>,
    last_snapshot: Arc<Mutex<SyncStatusSnapshot>>,
}

impl Default for SyncCoordinator {
    fn default() -> Self {
        Self::new()
    }
}

impl SyncCoordinator {
    pub fn new() -> Self {
        Self {
            inner: Arc::new(Mutex::new(None)),
            last_snapshot: Arc::new(Mutex::new(SyncStatusSnapshot {
                active: false,
                master_profile_id: None,
                master_hwnd: None,
                follower_profile_ids: Vec::new(),
                follower_hwnds: Vec::new(),
                emergency_hotkey: "Ctrl+Alt+S".to_string(),
                stop_reason: None,
                total_events_dispatched: 0,
                recent_events: Vec::new(),
            })),
        }
    }

    pub fn start_sync(
        &self,
        master_id: String,
        master: SyncWindowTarget,
        followers: Vec<(String, SyncWindowTarget)>,
    ) -> Result<SyncStatusSnapshot, DomainError> {
        if followers.is_empty() {
            return Err(DomainError::new(
                ErrorCode::SyncError,
                "至少需要 1 个受控 Follower 运行中窗口",
            ));
        }
        self.stop_sync("replaced_by_new_session");

        let runtime = Arc::new(Mutex::new(SyncRuntimeData {
            active: true,
            master_profile_id: Some(master_id.clone()),
            master: Some(master.clone()),
            followers: followers.clone(),
            stop_reason: None,
            recent_events: VecDeque::with_capacity(64),
        }));
        let seq = Arc::new(AtomicU64::new(0));
        let (tx, rx) = mpsc::sync_channel::<SyncInputAction>(512);

        *HOOK_TX.get_or_init(|| Mutex::new(None)).lock().unwrap() = Some(tx);
        MASTER_TOP_HWND.store(master.top_hwnd, Ordering::SeqCst);
        MASTER_INPUT_HWND.store(master.input_hwnd, Ordering::SeqCst);
        HOOK_ACTIVE.store(true, Ordering::SeqCst);

        let rt_cb = runtime.clone();
        let last_cb = self.last_snapshot.clone();
        let seq_cb = seq.clone();
        *PANIC_STOP_CB
            .get_or_init(|| Mutex::new(None))
            .lock()
            .unwrap() = Some(Arc::new(move |why| {
            let mut g = rt_cb.lock().unwrap_or_else(|e| e.into_inner());
            g.active = false;
            g.stop_reason = Some(why.to_string());
            *last_cb.lock().unwrap_or_else(|e| e.into_inner()) =
                snapshot_from(&g, seq_cb.load(Ordering::Relaxed));
        }));

        let hook_thread = thread::spawn(move || unsafe {
            let tid = GetCurrentThreadId();
            HOOK_THREAD_ID.store(tid, Ordering::SeqCst);
            let _ = RegisterHotKey(std::ptr::null_mut(), 1, MOD_CONTROL | MOD_ALT, 0x53);
            let h_mouse: HHOOK =
                SetWindowsHookExW(WH_MOUSE_LL, Some(ll_mouse_proc), std::ptr::null_mut(), 0);
            let h_kbd: HHOOK =
                SetWindowsHookExW(WH_KEYBOARD_LL, Some(ll_kbd_proc), std::ptr::null_mut(), 0);
            let mut msg: MSG = std::mem::zeroed();
            while HOOK_ACTIVE.load(Ordering::Acquire) {
                let res = GetMessageW(&mut msg, std::ptr::null_mut(), 0, 0);
                if res <= 0 {
                    break;
                }
                if msg.message == WM_HOTKEY {
                    trigger_emergency_stop("panic_hotkey_ctrl_alt_s");
                    break;
                }
                TranslateMessage(&msg);
                DispatchMessageW(&msg);
            }
            if !h_mouse.is_null() {
                let _ = UnhookWindowsHookEx(h_mouse);
            }
            if !h_kbd.is_null() {
                let _ = UnhookWindowsHookEx(h_kbd);
            }
            let _ = UnregisterHotKey(std::ptr::null_mut(), 1);
            HOOK_THREAD_ID.store(0, Ordering::SeqCst);
        });

        let rt_disp = runtime.clone();
        let seq_disp = seq.clone();
        let last_disp = self.last_snapshot.clone();
        let disp_thread = thread::spawn(move || loop {
            if !HOOK_ACTIVE.load(Ordering::Acquire) {
                break;
            }
            match rx.recv_timeout(Duration::from_millis(250)) {
                Ok(action) => {
                    let targets = {
                        let mut g = rt_disp.lock().unwrap_or_else(|e| e.into_inner());
                        if let Some(ref m) = g.master {
                            if !is_window_alive(m.top_hwnd) {
                                g.active = false;
                                g.stop_reason = Some("master_window_closed".into());
                                *last_disp.lock().unwrap_or_else(|e| e.into_inner()) =
                                    snapshot_from(&g, seq_disp.load(Ordering::Relaxed));
                                trigger_emergency_stop("master_window_closed");
                                break;
                            }
                        }
                        g.followers.retain(|(_, w)| is_window_alive(w.top_hwnd));
                        if g.followers.is_empty() {
                            g.active = false;
                            g.stop_reason = Some("all_follower_windows_closed".into());
                            *last_disp.lock().unwrap_or_else(|e| e.into_inner()) =
                                snapshot_from(&g, seq_disp.load(Ordering::Relaxed));
                            trigger_emergency_stop("all_follower_windows_closed");
                            break;
                        }
                        g.followers.clone()
                    };
                    let delivered = dispatch_action_to_targets(&action, &targets);
                    let n = seq_disp.fetch_add(1, Ordering::Relaxed) + 1;
                    let rec = action_to_record(n, &action, delivered);
                    let mut g = rt_disp.lock().unwrap_or_else(|e| e.into_inner());
                    if g.recent_events.len() >= 50 {
                        g.recent_events.pop_front();
                    }
                    g.recent_events.push_back(rec);
                }
                Err(mpsc::RecvTimeoutError::Timeout) => {
                    // Periodic watchdog checking window aliveness
                    let g = rt_disp.lock().unwrap_or_else(|e| e.into_inner());
                    if let Some(ref m) = g.master {
                        if !is_window_alive(m.top_hwnd) {
                            drop(g);
                            trigger_emergency_stop("master_window_closed");
                            break;
                        }
                    }
                }
                Err(mpsc::RecvTimeoutError::Disconnected) => break,
            }
        });

        let snap = {
            let g = runtime.lock().unwrap();
            let s = snapshot_from(&g, 0);
            *self.last_snapshot.lock().unwrap() = s.clone();
            s
        };

        *self.inner.lock().unwrap() = Some(HookSessionHandle {
            hook_thread: Some(hook_thread),
            disp_thread: Some(disp_thread),
            state: runtime,
            seq,
        });
        Ok(snap)
    }

    /// Programmatic injection path (also supports API/automated E2E verification without hijacking physical mouse).
    pub fn inject_synthetic_event(
        &self,
        action: SyncInputAction,
    ) -> Result<SyncEventRecord, DomainError> {
        let mut guard = self.inner.lock().unwrap();
        let Some(ref mut sess) = *guard else {
            return Err(DomainError::new(ErrorCode::SyncError, "sync is not active"));
        };
        let (active, targets) = {
            let mut g = sess.state.lock().unwrap();
            g.followers.retain(|(_, w)| is_window_alive(w.top_hwnd));
            (g.active, g.followers.clone())
        };
        if !active {
            return Err(DomainError::new(
                ErrorCode::SyncError,
                "sync session is inactive",
            ));
        }
        let delivered = dispatch_action_to_targets(&action, &targets);
        let n = sess.seq.fetch_add(1, Ordering::Relaxed) + 1;
        let rec = action_to_record(n, &action, delivered);
        let mut g = sess.state.lock().unwrap();
        if g.recent_events.len() >= 50 {
            g.recent_events.pop_front();
        }
        g.recent_events.push_back(rec.clone());
        *self.last_snapshot.lock().unwrap() = snapshot_from(&g, n);
        Ok(rec)
    }

    pub fn stop_sync(&self, reason: &str) -> SyncStatusSnapshot {
        HOOK_ACTIVE.store(false, Ordering::SeqCst);
        let tid = HOOK_THREAD_ID.load(Ordering::SeqCst);
        if tid != 0 {
            unsafe {
                let _ = PostThreadMessageW(tid, WM_QUIT, 0, 0);
            }
        }
        if let Some(m) = HOOK_TX.get() {
            *m.lock().unwrap_or_else(|e| e.into_inner()) = None;
        }
        if let Some(mut sess) = self.inner.lock().unwrap().take() {
            if let Some(h) = sess.hook_thread.take() {
                let _ = h.join();
            }
            if let Some(d) = sess.disp_thread.take() {
                let _ = d.join();
            }
            let total = sess.seq.load(Ordering::Relaxed);
            let mut g = sess.state.lock().unwrap();
            g.active = false;
            g.stop_reason = Some(reason.to_string());
            let snap = snapshot_from(&g, total);
            *self.last_snapshot.lock().unwrap() = snap.clone();
            return snap;
        }
        let mut last = self.last_snapshot.lock().unwrap();
        last.active = false;
        if last.stop_reason.is_none() {
            last.stop_reason = Some(reason.to_string());
        }
        last.clone()
    }

    pub fn status(&self) -> SyncStatusSnapshot {
        let guard = self.inner.lock().unwrap();
        if let Some(ref sess) = *guard {
            let g = sess.state.lock().unwrap();
            if g.active {
                let snap = snapshot_from(&g, sess.seq.load(Ordering::Relaxed));
                *self.last_snapshot.lock().unwrap() = snap.clone();
                return snap;
            }
        }
        self.last_snapshot.lock().unwrap().clone()
    }
}

impl Drop for SyncCoordinator {
    fn drop(&mut self) {
        if Arc::strong_count(&self.inner) == 1 {
            let _ = self.stop_sync("coordinator_dropped");
        }
    }
}

fn snapshot_from(g: &SyncRuntimeData, total: u64) -> SyncStatusSnapshot {
    SyncStatusSnapshot {
        active: g.active && HOOK_ACTIVE.load(Ordering::Relaxed),
        master_profile_id: g.master_profile_id.clone(),
        master_hwnd: g.master.as_ref().map(|m| m.top_hwnd),
        follower_profile_ids: g.followers.iter().map(|(id, _)| id.clone()).collect(),
        follower_hwnds: g.followers.iter().map(|(_, w)| w.top_hwnd).collect(),
        emergency_hotkey: "Ctrl+Alt+S".to_string(),
        stop_reason: g.stop_reason.clone(),
        total_events_dispatched: total,
        recent_events: g.recent_events.iter().cloned().collect(),
    }
}

fn action_to_record(seq: u64, action: &SyncInputAction, delivered: usize) -> SyncEventRecord {
    match action {
        SyncInputAction::MouseButton { msg, nx, ny, .. } => SyncEventRecord {
            seq,
            ts_ms: now_ms(),
            kind: format!("mouse_msg_0x{msg:x}"),
            norm_x: Some(*nx),
            norm_y: Some(*ny),
            detail: format!("normalized ({nx:.3}, {ny:.3})"),
            delivered_targets: delivered,
        },
        SyncInputAction::MouseMove { nx, ny, .. } => SyncEventRecord {
            seq,
            ts_ms: now_ms(),
            kind: "mouse_move".into(),
            norm_x: Some(*nx),
            norm_y: Some(*ny),
            detail: format!("({nx:.3}, {ny:.3})"),
            delivered_targets: delivered,
        },
        SyncInputAction::MouseWheel { delta, nx, ny } => SyncEventRecord {
            seq,
            ts_ms: now_ms(),
            kind: "mouse_wheel".into(),
            norm_x: Some(*nx),
            norm_y: Some(*ny),
            detail: format!("delta={delta}"),
            delivered_targets: delivered,
        },
        SyncInputAction::Key { msg, vk, .. } => SyncEventRecord {
            seq,
            ts_ms: now_ms(),
            kind: format!("key_msg_0x{msg:x}"),
            norm_x: None,
            norm_y: None,
            detail: format!("vk=0x{vk:02X}"),
            delivered_targets: delivered,
        },
        SyncInputAction::CharInput { ch } => SyncEventRecord {
            seq,
            ts_ms: now_ms(),
            kind: "wm_char".into(),
            norm_x: None,
            norm_y: None,
            detail: format!("char='{ch}'"),
            delivered_targets: delivered,
        },
    }
}
