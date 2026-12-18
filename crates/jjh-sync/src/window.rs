use serde::{Deserialize, Serialize};
use std::ffi::OsString;
use std::os::windows::ffi::OsStringExt;
use windows_sys::Win32::Foundation::{BOOL, HWND, LPARAM, POINT, RECT};
use windows_sys::Win32::Graphics::Gdi::{ClientToScreen, ScreenToClient};
use windows_sys::Win32::UI::WindowsAndMessaging::{
    EnumChildWindows, EnumWindows, GetClassNameW, GetClientRect, GetWindowThreadProcessId,
    IsWindow, IsWindowVisible,
};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SyncWindowTarget {
    pub pid: u32,
    pub top_hwnd: isize,
    pub input_hwnd: isize,
    pub class_name: String,
}

unsafe fn read_window_class(hwnd: HWND) -> String {
    let mut buf = [0u16; 128];
    let len = GetClassNameW(hwnd, buf.as_mut_ptr(), buf.len() as i32);
    if len <= 0 {
        return String::new();
    }
    OsString::from_wide(&buf[..len as usize])
        .to_string_lossy()
        .into_owned()
}

struct EnumTopCtx {
    target_pid: u32,
    found: Vec<(isize, String)>,
}

unsafe extern "system" fn enum_top_proc(hwnd: HWND, lparam: LPARAM) -> BOOL {
    let ctx = &mut *(lparam as *mut EnumTopCtx);
    let mut pid: u32 = 0;
    GetWindowThreadProcessId(hwnd, &mut pid);
    if pid == ctx.target_pid && IsWindowVisible(hwnd) != 0 {
        let cls = read_window_class(hwnd);
        if cls.starts_with("Chrome_WidgetWin_") || cls == "MozillaWindowClass" {
            let mut rc = RECT {
                left: 0,
                top: 0,
                right: 0,
                bottom: 0,
            };
            if GetClientRect(hwnd, &mut rc) != 0
                && (rc.right - rc.left) > 50
                && (rc.bottom - rc.top) > 50
            {
                ctx.found.push((hwnd as isize, cls));
            }
        }
    }
    1
}

struct EnumChildCtx {
    render_hwnd: Option<isize>,
}

unsafe extern "system" fn enum_child_proc(hwnd: HWND, lparam: LPARAM) -> BOOL {
    let ctx = &mut *(lparam as *mut EnumChildCtx);
    let cls = read_window_class(hwnd);
    if cls == "Chrome_RenderWidgetHostHWND" {
        let mut rc = RECT {
            left: 0,
            top: 0,
            right: 0,
            bottom: 0,
        };
        if GetClientRect(hwnd, &mut rc) != 0
            && (rc.right - rc.left) > 10
            && (rc.bottom - rc.top) > 10
        {
            ctx.render_hwnd = Some(hwnd as isize);
            return 0;
        }
    }
    1
}

/// Discovers the main Chromium top-level window + its inner `Chrome_RenderWidgetHostHWND` input target for `pid`.
pub fn find_sync_window_for_pid(pid: u32) -> Option<SyncWindowTarget> {
    let mut top_ctx = EnumTopCtx {
        target_pid: pid,
        found: Vec::new(),
    };
    unsafe {
        let _ = EnumWindows(Some(enum_top_proc), (&raw mut top_ctx) as isize);
    }
    let (top_hwnd, class_name) = top_ctx.found.into_iter().next()?;
    let mut child_ctx = EnumChildCtx { render_hwnd: None };
    unsafe {
        let _ = EnumChildWindows(
            top_hwnd as HWND,
            Some(enum_child_proc),
            (&raw mut child_ctx) as isize,
        );
    }
    let input_hwnd = child_ctx.render_hwnd.unwrap_or(top_hwnd);
    Some(SyncWindowTarget {
        pid,
        top_hwnd,
        input_hwnd,
        class_name,
    })
}

pub fn is_window_alive(hwnd: isize) -> bool {
    hwnd != 0 && unsafe { IsWindow(hwnd as HWND) } != 0
}

pub fn client_size(hwnd: isize) -> Option<(i32, i32)> {
    let mut rc = RECT {
        left: 0,
        top: 0,
        right: 0,
        bottom: 0,
    };
    if unsafe { GetClientRect(hwnd as HWND, &mut rc) } == 0 {
        return None;
    }
    let w = rc.right - rc.left;
    let h = rc.bottom - rc.top;
    (w > 0 && h > 0).then_some((w, h))
}

pub fn screen_to_normalized(hwnd: isize, sx: i32, sy: i32) -> Option<(f64, f64)> {
    let (w, h) = client_size(hwnd)?;
    let mut pt = POINT { x: sx, y: sy };
    if unsafe { ScreenToClient(hwnd as HWND, &mut pt) } == 0 {
        return None;
    }
    if pt.x < 0 || pt.y < 0 || pt.x > w || pt.y > h {
        return None;
    }
    Some((
        (pt.x as f64 / w as f64).clamp(0.0, 1.0),
        (pt.y as f64 / h as f64).clamp(0.0, 1.0),
    ))
}

pub fn normalized_to_client(hwnd: isize, nx: f64, ny: f64) -> Option<(i32, i32)> {
    let (w, h) = client_size(hwnd)?;
    let x = ((nx.clamp(0.0, 1.0)) * (w as f64)).round() as i32;
    let y = ((ny.clamp(0.0, 1.0)) * (h as f64)).round() as i32;
    Some((
        x.clamp(0, w.saturating_sub(1)),
        y.clamp(0, h.saturating_sub(1)),
    ))
}

pub fn normalized_to_screen(hwnd: isize, nx: f64, ny: f64) -> Option<(i32, i32)> {
    let (cx, cy) = normalized_to_client(hwnd, nx, ny)?;
    let mut pt = POINT { x: cx, y: cy };
    if unsafe { ClientToScreen(hwnd as HWND, &mut pt) } == 0 {
        return None;
    }
    Some((pt.x, pt.y))
}
