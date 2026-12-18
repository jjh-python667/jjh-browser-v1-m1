use crate::handle::bool_ok;
use std::collections::HashSet;
use windows_sys::Win32::Foundation::{BOOL, HWND, LPARAM, TRUE};
use windows_sys::Win32::UI::WindowsAndMessaging::{
    EnumWindows, GetClassNameW, GetWindowTextW, GetWindowThreadProcessId, IsWindowVisible,
    SendMessageTimeoutW, SMTO_ABORTIFHUNG, SMTO_NORMAL, WM_CLOSE,
};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TopWindow {
    pub hwnd: isize,
    pub pid: u32,
    pub visible: bool,
    pub class_name: String,
    pub title: String,
}

struct EnumCtx {
    pids: HashSet<u32>,
    found: Vec<TopWindow>,
}

unsafe extern "system" fn enum_cb(hwnd: HWND, lparam: LPARAM) -> BOOL {
    let ctx = &mut *(lparam as *mut EnumCtx);
    let mut pid: u32 = 0;
    GetWindowThreadProcessId(hwnd, &mut pid);
    if pid != 0 && ctx.pids.contains(&pid) {
        let visible = bool_ok(IsWindowVisible(hwnd));
        let mut cls_buf = [0u16; 128];
        let clen = GetClassNameW(hwnd, cls_buf.as_mut_ptr(), cls_buf.len() as i32);
        let class_name = if clen > 0 {
            String::from_utf16_lossy(&cls_buf[..clen as usize])
        } else {
            String::new()
        };
        let mut title_buf = [0u16; 256];
        let len = GetWindowTextW(hwnd, title_buf.as_mut_ptr(), title_buf.len() as i32);
        let title = if len > 0 {
            String::from_utf16_lossy(&title_buf[..len as usize])
        } else {
            String::new()
        };
        ctx.found.push(TopWindow {
            hwnd: hwnd as isize,
            pid,
            visible,
            class_name,
            title,
        });
    }
    TRUE
}

pub fn enum_top_level_windows_for_pids(target_pids: &[u32]) -> Vec<TopWindow> {
    let mut ctx = EnumCtx {
        pids: target_pids.iter().copied().collect(),
        found: Vec::new(),
    };
    unsafe {
        let _ = EnumWindows(Some(enum_cb), (&raw mut ctx) as isize);
    }
    ctx.found
}

fn is_auxiliary_system_window_class(cls: &str) -> bool {
    matches!(
        cls,
        "UAC_InputIndicatorOverlayWnd"
            | "UAC Input Indicator"
            | "CiceroUIWndFrame"
            | "CicLoaderWndClass"
            | "IME"
            | "MSCTFIME UI"
            | "Touch Tooltip Window"
            | "MozillaHiddenWindowClass"
            | "MozillaBatteryClass"
            | "MozillaDropShadowWindowClass"
            | "Chrome_MessageWindow"
    ) || cls.starts_with("SoPY_")
        || cls.starts_with("Sogou_")
        || cls.starts_with("Mozilla_camoufox_")
}

/// Filters top-level windows to prefer visible Chrome_WidgetWin_* or MozillaWindowClass windows,
/// then any other visible non-IME/non-auxiliary windows, falling back to hidden browser widget windows
/// only if no visible browser window exists yet.
pub fn select_wm_close_targets(windows: &[TopWindow]) -> Vec<TopWindow> {
    let is_browser_top_class =
        |cls: &str| cls.starts_with("Chrome_WidgetWin") || cls == "MozillaWindowClass";
    let visible_widget: Vec<TopWindow> = windows
        .iter()
        .filter(|w| w.visible && is_browser_top_class(&w.class_name))
        .cloned()
        .collect();
    if !visible_widget.is_empty() {
        return visible_widget;
    }
    let any_visible: Vec<TopWindow> = windows
        .iter()
        .filter(|w| w.visible && !is_auxiliary_system_window_class(&w.class_name))
        .cloned()
        .collect();
    if !any_visible.is_empty() {
        return any_visible;
    }
    windows
        .iter()
        .filter(|w| is_browser_top_class(&w.class_name))
        .cloned()
        .collect()
}

pub fn send_wm_close_to_windows(windows: &[TopWindow], timeout_ms: u32) -> usize {
    let mut sent = 0usize;
    for win in windows {
        let mut res: usize = 0;
        let ok = unsafe {
            SendMessageTimeoutW(
                win.hwnd as HWND,
                WM_CLOSE,
                0,
                0,
                SMTO_ABORTIFHUNG | SMTO_NORMAL,
                timeout_ms,
                &mut res,
            )
        };
        if ok != 0 {
            sent += 1;
        }
    }
    sent
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn wm_close_filter_prefers_visible_chrome_widget_windows() {
        let all = vec![
            TopWindow {
                hwnd: 1,
                pid: 100,
                visible: false,
                class_name: "Chrome_MessageWindow".into(),
                title: "".into(),
            },
            TopWindow {
                hwnd: 2,
                pid: 100,
                visible: false,
                class_name: "Chrome_WidgetWin_0".into(),
                title: "".into(),
            },
            TopWindow {
                hwnd: 3,
                pid: 100,
                visible: true,
                class_name: "Chrome_WidgetWin_1".into(),
                title: "New Tab".into(),
            },
        ];
        let picked = select_wm_close_targets(&all);
        assert_eq!(picked.len(), 1);
        assert_eq!(picked[0].hwnd, 3);
    }

    #[test]
    fn wm_close_filter_ignores_uac_input_indicator_overlay_for_gecko() {
        let all = vec![
            TopWindow {
                hwnd: 10,
                pid: 200,
                visible: true,
                class_name: "UAC_InputIndicatorOverlayWnd".into(),
                title: "".into(),
            },
            TopWindow {
                hwnd: 11,
                pid: 200,
                visible: true,
                class_name: "UAC Input Indicator".into(),
                title: "".into(),
            },
            TopWindow {
                hwnd: 12,
                pid: 200,
                visible: false,
                class_name: "MozillaWindowClass".into(),
                title: "".into(),
            },
        ];
        let picked = select_wm_close_targets(&all);
        assert_eq!(picked.len(), 1);
        assert_eq!(picked[0].hwnd, 12);
    }
}
