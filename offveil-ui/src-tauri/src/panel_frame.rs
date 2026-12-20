// Tao rewrites both styles on visibility changes. Strip the native frame
// before Windows paints it, including when a hidden panel is shown again.
use windows_sys::Win32::{
    Foundation::{HWND, LPARAM, LRESULT, WPARAM},
    UI::{
        Shell::{DefSubclassProc, RemoveWindowSubclass, SetWindowSubclass},
        WindowsAndMessaging::*,
    },
};

fn style(index: i32, bits: u32) -> u32 {
    match index {
        GWL_STYLE => {
            (bits & !(WS_CAPTION | WS_THICKFRAME | WS_SYSMENU | WS_MINIMIZEBOX | WS_MAXIMIZEBOX))
                | WS_POPUP
        }
        GWL_EXSTYLE => {
            (bits
                & !(WS_EX_CLIENTEDGE
                    | WS_EX_WINDOWEDGE
                    | WS_EX_DLGMODALFRAME
                    | WS_EX_STATICEDGE
                    | WS_EX_APPWINDOW))
                | WS_EX_TOOLWINDOW
        }
        _ => bits,
    }
}

// Called on the panel's owning thread, once per HWND.
pub(super) unsafe fn install(hwnd: HWND) {
    if SetWindowSubclass(hwnd, Some(filter), 1, 0) == 0 {
        eprintln!("offveil: failed to install panel frame filter");
    }
}

unsafe extern "system" fn filter(
    hwnd: HWND,
    msg: u32,
    wp: WPARAM,
    lp: LPARAM,
    id: usize,
    _: usize,
) -> LRESULT {
    // Windows can paint a classic caption during activation even on a
    // custom frame. Keep Tao's focus handling but skip DefWindowProc's paint.
    // The two undocumented UAH messages are also handled by Chromium's
    // ui/views/win/hwnd_message_handler.h for custom frames.
    const WM_NCUAHDRAWCAPTION: u32 = 0x00AE;
    const WM_NCUAHDRAWFRAME: u32 = 0x00AF;
    match msg {
        WM_NCACTIVATE => return DefSubclassProc(hwnd, msg, wp, -1),
        WM_NCPAINT | WM_NCUAHDRAWCAPTION | WM_NCUAHDRAWFRAME => return 0,
        _ => {}
    }
    if msg == WM_STYLECHANGING && lp != 0 {
        // Windows supplies a writable STYLESTRUCT for the duration of this message.
        let change = &mut *(lp as *mut STYLESTRUCT);
        change.styleNew = style(wp as i32, change.styleNew);
    } else if msg == WM_NCDESTROY {
        RemoveWindowSubclass(hwnd, Some(filter), id);
    }
    DefSubclassProc(hwnd, msg, wp, lp)
}

// Apply the initial styles and retain a fallback if subclass registration fails.
pub(super) unsafe fn ensure(hwnd: HWND) {
    let mut changed = false;
    for index in [GWL_STYLE, GWL_EXSTYLE] {
        let old = GetWindowLongW(hwnd, index) as u32;
        let new = style(index, old);
        if new != old {
            SetWindowLongW(hwnd, index, new as i32);
            changed = true;
        }
    }
    if changed {
        SetWindowPos(
            hwnd,
            std::ptr::null_mut(),
            0,
            0,
            0,
            0,
            SWP_NOMOVE | SWP_NOSIZE | SWP_NOZORDER | SWP_NOACTIVATE | SWP_FRAMECHANGED,
        );
    }
}

#[test]
fn preserves_visibility_and_webview_transparency() {
    for visible in [0, WS_VISIBLE] {
        let bits = visible | WS_CLIPSIBLINGS;
        assert_eq!(
            style(GWL_STYLE, bits | WS_OVERLAPPEDWINDOW),
            bits | WS_POPUP
        );
    }
    let ex = WS_EX_NOREDIRECTIONBITMAP | WS_EX_TOPMOST;
    assert_eq!(
        style(GWL_EXSTYLE, ex | WS_EX_APPWINDOW | WS_EX_WINDOWEDGE),
        ex | WS_EX_TOOLWINDOW
    );
}

#[test]
fn filters_native_style_rewrites_on_hidden_window() {
    use std::ptr::{null, null_mut};
    unsafe {
        let hwnd = CreateWindowExW(
            0,
            windows_sys::w!("STATIC"),
            null(),
            WS_POPUP,
            0,
            0,
            1,
            1,
            null_mut(),
            null_mut(),
            null_mut(),
            null(),
        );
        assert!(!hwnd.is_null());
        install(hwnd);
        SetWindowLongW(
            hwnd,
            GWL_STYLE,
            (WS_OVERLAPPEDWINDOW | WS_CLIPSIBLINGS) as i32,
        );
        SetWindowLongW(
            hwnd,
            GWL_EXSTYLE,
            (WS_EX_WINDOWEDGE | WS_EX_APPWINDOW) as i32,
        );
        let normal = GetWindowLongW(hwnd, GWL_STYLE) as u32;
        let extended = GetWindowLongW(hwnd, GWL_EXSTYLE) as u32;
        DestroyWindow(hwnd);
        assert_eq!(normal & WS_OVERLAPPEDWINDOW, 0);
        assert_eq!(normal & WS_POPUP, WS_POPUP);
        assert_eq!(extended & (WS_EX_APPWINDOW | WS_EX_WINDOWEDGE), 0);
        assert_eq!(extended & WS_EX_TOOLWINDOW, WS_EX_TOOLWINDOW);
    }
}
