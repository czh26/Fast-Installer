//! Windows 11 一体化无边框主题标题栏子类化模块（SafeGuard Hub）。
//!
//! ## 设计要点
//! 1. **保留原生 Win32 窗口能力**：保留 `WS_CAPTION | WS_THICKFRAME | WS_SYSMENU | WS_MINIMIZEBOX | WS_MAXIMIZEBOX`
//!    样式位，确保 Windows 11 原生圆角（`DWMWCP_ROUND`）、DWM 投影、Aero Snap 边缘贴靠、
//!    `Win + 方向键` 分屏以及任务栏最小化/还原动画全部原生可用。
//! 2. **通过 `WM_NCCALCSIZE` 消除默认白色标题条**：返回 `0` 让 Slint 客户端区无缝延伸至窗口最顶端，
//!    最大化（`IsZoomed`）时按当前窗口 DPI 的系统框架厚度精准内缩，绝不裁切内容或遮挡任务栏。
//! 3. **边缘缩放 + 拖拽 + 双击最大化 + 右键系统菜单**：
//!    - `WM_NCHITTEST` 在非最大化态为四边与四角保留 DPI 自适应缩放热区；
//!    - 标题栏空白区按住拖动 >= 3px 通过 `ReleaseCapture + PostMessageW(WM_NCLBUTTONDOWN, HTCAPTION)` 异步移交原生拖拽，
//!      拖拽结束后自动向 winit/Slint 离屏补发释放并同步指针悬停状态，彻底杜绝 `TouchArea` 捕获残留导致的按钮无 hover 问题；
//!      双击直接切换最大化/还原（异步 `WM_SYSCOMMAND` 零重入），右键弹出原生系统窗口菜单，绝不与 Slint 搜索框和顶部按钮冲突；
//!    - `WM_NCACTIVATE` 透传 `LPARAM(-1)` 避免失焦/聚焦时闪烁旧版系统标题框。

use std::cell::RefCell;
use std::ffi::c_void;
use std::mem::size_of;
use std::rc::Rc;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicIsize, AtomicU8, AtomicUsize, Ordering};

use windows::Win32::Foundation::{HWND, LPARAM, LRESULT, POINT, RECT, WPARAM};
use windows::Win32::Graphics::Dwm::{
    DWM_WINDOW_CORNER_PREFERENCE, DWMWA_USE_IMMERSIVE_DARK_MODE, DWMWA_WINDOW_CORNER_PREFERENCE,
    DWMWCP_ROUND, DwmExtendFrameIntoClientArea, DwmSetWindowAttribute,
};
use windows::Win32::Graphics::Gdi::{ClientToScreen, ScreenToClient};
use windows::Win32::UI::Controls::{MARGINS, WM_MOUSELEAVE};
use windows::Win32::UI::HiDpi::{GetDpiForWindow, GetSystemMetricsForDpi};
use windows::Win32::UI::Input::KeyboardAndMouse::{
    GetAsyncKeyState, ReleaseCapture, VK_LBUTTON, VK_MBUTTON, VK_RBUTTON,
};
use windows::Win32::UI::Shell::{DefSubclassProc, RemoveWindowSubclass, SetWindowSubclass};
use windows::Win32::UI::WindowsAndMessaging::{
    EnableMenuItem, GWL_STYLE, GetClientRect, GetCursorPos, GetSystemMenu, GetSystemMetrics,
    GetWindowLongPtrW, GetWindowRect, HTBOTTOM, HTBOTTOMLEFT, HTBOTTOMRIGHT, HTCAPTION, HTLEFT,
    HTRIGHT, HTTOP, HTTOPLEFT, HTTOPRIGHT, IsWindow, IsZoomed, MF_BYCOMMAND, MF_ENABLED,
    MF_GRAYED, MSG, NCCALCSIZE_PARAMS, PM_NOREMOVE, PeekMessageW, PostMessageW, SC_CLOSE,
    SC_MAXIMIZE, SC_MINIMIZE, SC_MOVE, SC_RESTORE, SC_SIZE, SIZE_MAXIMIZED, SIZE_MINIMIZED,
    SIZE_RESTORED, SM_CXPADDEDBORDER, SM_CXSIZEFRAME, SM_CYSIZEFRAME, SM_SWAPBUTTON,
    SWP_FRAMECHANGED, SWP_NOACTIVATE, SWP_NOMOVE, SWP_NOSIZE, SWP_NOZORDER, SetForegroundWindow,
    SetWindowLongPtrW, SetWindowPos, TPM_LEFTALIGN, TPM_RETURNCMD, TPM_RIGHTBUTTON, TPM_TOPALIGN,
    TrackPopupMenu, WM_CANCELMODE, WM_CAPTURECHANGED, WM_CLOSE, WM_EXITSIZEMOVE, WM_LBUTTONDOWN,
    WM_LBUTTONUP, WM_MBUTTONDOWN, WM_MBUTTONUP, WM_MOUSEMOVE, WM_NCACTIVATE, WM_NCCALCSIZE,
    WM_NCDESTROY, WM_NCHITTEST, WM_NCLBUTTONDOWN, WM_RBUTTONDOWN, WM_RBUTTONUP, WM_SIZE,
    WM_SYSCOMMAND, WS_CAPTION, WS_MAXIMIZEBOX, WS_MINIMIZEBOX, WS_SYSMENU, WS_THICKFRAME,
    WindowFromPoint,
};
use windows::core::BOOL;

/// 独立子类 UID 起始值（与 `drag_drop` 的 `0x5032_0001` 隔离，互不冲突）。
static NEXT_CHROME_SUBCLASS_UID: AtomicUsize = AtomicUsize::new(0x5035_0001);

/// 当前已挂载一体化标题栏的主窗口原始 `HWND`（供主题切换时无锁同步 DWM 沉浸边框，避免 `RefCell` 重入）。
static ACTIVE_CHROME_HWND: AtomicIsize = AtomicIsize::new(0);

/// 客户端鼠标按键跟踪位掩码（用于识别原生拖拽或捕获丢失后遗漏 `*BUTTONUP` 的卡死状态）。
const BTN_LEFT: u8 = 1 << 0;
const BTN_RIGHT: u8 = 1 << 1;
const BTN_MIDDLE: u8 = 1 << 2;

/// Win32 `WM_MOUSEMOVE` `wParam` 按键标志位。
const MK_LBUTTON_MASK: usize = 0x0001;
const MK_RBUTTON_MASK: usize = 0x0002;
const MK_MBUTTON_MASK: usize = 0x0010;

/// 离屏客户区坐标：合成取消按下/释放捕获消息时将指针置于窗口几何外，
/// 确保 Slint `TouchArea` 清理 `grabbed`/`pressed` 而绝不误触发 `clicked`/`double-clicked`。
const OFFSCREEN_CLIENT_COORD: i16 = -10_000;

struct ChromeInputState {
    active: AtomicBool,
    /// 已投递给 winit/Slint 但尚未收到对应 `*BUTTONUP` 的鼠标按键位掩码。
    pressed_buttons: AtomicU8,
    /// 是否正处于由 `begin_drag()` 移交给原生 `WM_NCLBUTTONDOWN(HTCAPTION)` 的窗口拖拽中。
    client_drag_active: AtomicBool,
    /// 最近一次 `WM_SIZE` 的 `wParam`（用于仅在最大化/还原/最小化状态切换时主动刷新 hover）。
    last_size_type: AtomicUsize,
}

/// 从 Slint 顶层窗口精确提取底层 Win32 `HWND`（借助 `raw-window-handle-06`，
/// 避免在 winit 事件循环尚未 `resumed` 创建主窗口前误命中 `Winit Thread Event Target`）。
pub fn hwnd_from_slint_window(window: &slint::Window) -> Option<HWND> {
    use raw_window_handle::{HasWindowHandle, RawWindowHandle};

    let win_handle = window.window_handle();
    let handle = win_handle.window_handle().ok()?;
    match handle.as_raw() {
        RawWindowHandle::Win32(win32) => Some(HWND(win32.hwnd.get() as *mut c_void)),
        _ => None,
    }
}

/// 同步当前主窗口的 Windows 11 DWM 深浅色沉浸边框属性（可在任意主题更新路径安全调用）。
pub fn sync_active_window_dark_mode(use_dark: bool) {
    let raw = ACTIVE_CHROME_HWND.load(Ordering::Acquire);
    if raw == 0 {
        return;
    }
    let hwnd = HWND(raw as *mut c_void);
    // SAFETY: 仅在通过 `IsWindow` 验证窗口仍有效时写入 DWM 深浅色属性。
    if unsafe { IsWindow(Some(hwnd)).as_bool() } {
        apply_dwm_dark_mode(hwnd, use_dark);
    }
}

struct ChromeSubclassState {
    on_maximized_changed: RefCell<Box<dyn FnMut(bool) + 'static>>,
    input: Arc<ChromeInputState>,
}

/// 一体化主题标题栏子类注册凭证（RAII）：生命周期由 `State` 持有，退出时自动卸载。
pub struct WindowChromeRegistration {
    hwnd_raw: isize,
    uid_subclass: usize,
    state_ptr: usize,
    input: Arc<ChromeInputState>,
}

impl WindowChromeRegistration {
    fn hwnd(&self) -> HWND {
        HWND(self.hwnd_raw as *mut c_void)
    }

    fn is_valid_window(&self) -> bool {
        if !self.input.active.load(Ordering::Acquire) || self.hwnd_raw == 0 {
            return false;
        }
        // SAFETY: 校验当前 `HWND` 仍为有效窗口句柄。
        unsafe { IsWindow(Some(self.hwnd())).as_bool() }
    }

    /// 返回当前主窗口是否处于最大化状态。
    pub fn is_maximized(&self) -> bool {
        if !self.is_valid_window() {
            return false;
        }
        // SAFETY: `self.hwnd()` 已经过 `IsWindow` 校验。
        unsafe { IsZoomed(self.hwnd()).as_bool() }
    }

    /// 最小化主窗口（异步 `WM_SYSCOMMAND`，避免在 Slint `TouchArea::clicked` 栈内同步重入）。
    pub fn minimize(&self) {
        if !self.is_valid_window() {
            return;
        }
        // SAFETY: `self.hwnd()` 已经过 `IsWindow` 校验，投递标准原生最小化命令。
        unsafe {
            let _ = PostMessageW(
                Some(self.hwnd()),
                WM_SYSCOMMAND,
                WPARAM(SC_MINIMIZE as usize),
                LPARAM(0),
            );
        }
    }

    /// 切换最大化 / 还原主窗口（异步 `WM_SYSCOMMAND`，避免在 Slint 回调栈内同步重入）。
    pub fn toggle_maximize(&self) {
        if !self.is_valid_window() {
            return;
        }
        let hwnd = self.hwnd();
        // SAFETY: `hwnd` 为有效顶层窗口句柄，异步投递原生最大化/还原命令。
        unsafe {
            let cmd = if IsZoomed(hwnd).as_bool() {
                SC_RESTORE
            } else {
                SC_MAXIMIZE
            };
            let _ = PostMessageW(Some(hwnd), WM_SYSCOMMAND, WPARAM(cmd as usize), LPARAM(0));
        }
    }

    /// 正常请求关闭主窗口（触发 Slint 事件循环与资源清理）。
    pub fn close(&self) {
        if !self.is_valid_window() {
            return;
        }
        // SAFETY: 向已校验的有效主窗口投递标准 `WM_CLOSE`。
        unsafe {
            let _ = PostMessageW(Some(self.hwnd()), WM_CLOSE, WPARAM(0), LPARAM(0));
        }
    }

    /// 启动 Win32 原生 `HTCAPTION` 窗口拖拽（在用户按住标题栏空白区移动 >= 3px 时触发，
    /// 原生支持 Windows 11 Aero Snap 边缘贴靠、顶部 Snap Bar 分屏以及最大化态拖离自动还原）。
    ///
    /// 使用异步 `PostMessageW(WM_NCLBUTTONDOWN, HTCAPTION)` 让 Slint `process_mouse_input` 先安全返回，
    /// 并在原生拖拽循环结束后由子类补发离屏 `WM_LBUTTONUP` + 当前指针 hover 同步，
    /// 避免 winit `pressed` 与 Slint `TouchArea` 捕获锁死导致顶部控制按钮悬停失效。
    pub fn begin_drag(&self) {
        if !self.is_valid_window() {
            return;
        }
        let hwnd = self.hwnd();
        if !is_logical_mouse_button_down(BTN_LEFT) {
            self.input.client_drag_active.store(false, Ordering::Release);
            let stuck = self.input.pressed_buttons.swap(0, Ordering::AcqRel);
            if stuck != 0 {
                post_cancel_pressed_buttons_and_sync_hover(hwnd, stuck);
            }
            return;
        }

        self.input.client_drag_active.store(true, Ordering::Release);

        let mut pt = POINT::default();
        // SAFETY: `pt` 为栈上有效可写 `POINT`。
        let screen_lparam = if unsafe { GetCursorPos(&mut pt).is_ok() } {
            pack_i16_lparam(pt.x as i16, pt.y as i16)
        } else {
            LPARAM(0)
        };

        // SAFETY: 先释放客户区鼠标捕获，再异步投递 `WM_NCLBUTTONDOWN(HTCAPTION)` 启动原生拖拽。
        unsafe {
            let _ = ReleaseCapture();
            let _ = PostMessageW(
                Some(hwnd),
                WM_NCLBUTTONDOWN,
                WPARAM(HTCAPTION as usize),
                screen_lparam,
            );
        }
    }

    /// 在标题栏空白区右键处弹出 Windows 原生系统窗口菜单（还原 / 移动 / 大小 / 最小化 / 最大化 / 关闭）。
    pub fn show_system_menu(&self, logical_x: f32, logical_y: f32) {
        if !self.is_valid_window() {
            return;
        }
        let hwnd = self.hwnd();
        let dpi = safe_dpi_for_window(hwnd);
        let scale = dpi as f32 / 96.0;
        let mut pt = POINT {
            x: (logical_x * scale).round() as i32,
            y: (logical_y * scale).round() as i32,
        };
        // SAFETY: `hwnd` 有效，`pt` 为栈上可写客户区坐标，转换为屏幕坐标后弹出原生系统菜单。
        unsafe {
            if !ClientToScreen(hwnd, &mut pt).as_bool() {
                return;
            }
            let hmenu = GetSystemMenu(hwnd, false);
            if hmenu.is_invalid() {
                return;
            }
            let zoomed = IsZoomed(hwnd).as_bool();
            let _ = EnableMenuItem(
                hmenu,
                SC_RESTORE,
                MF_BYCOMMAND | if zoomed { MF_ENABLED } else { MF_GRAYED },
            );
            let _ = EnableMenuItem(
                hmenu,
                SC_MAXIMIZE,
                MF_BYCOMMAND | if zoomed { MF_GRAYED } else { MF_ENABLED },
            );
            let _ = EnableMenuItem(
                hmenu,
                SC_MOVE,
                MF_BYCOMMAND | if zoomed { MF_GRAYED } else { MF_ENABLED },
            );
            let _ = EnableMenuItem(
                hmenu,
                SC_SIZE,
                MF_BYCOMMAND | if zoomed { MF_GRAYED } else { MF_ENABLED },
            );
            let _ = EnableMenuItem(hmenu, SC_MINIMIZE, MF_BYCOMMAND | MF_ENABLED);
            let _ = EnableMenuItem(hmenu, SC_CLOSE, MF_BYCOMMAND | MF_ENABLED);

            let _ = SetForegroundWindow(hwnd);
            let cmd = TrackPopupMenu(
                hmenu,
                TPM_RETURNCMD | TPM_LEFTALIGN | TPM_TOPALIGN | TPM_RIGHTBUTTON,
                pt.x,
                pt.y,
                Some(0),
                hwnd,
                None,
            );
            if cmd.0 != 0 {
                let _ = PostMessageW(Some(hwnd), WM_SYSCOMMAND, WPARAM(cmd.0 as usize), LPARAM(0));
            }
        }
        // 系统菜单关闭后刷新当前指针下的 hover 状态，防止菜单吞掉鼠标移动事件。
        if self.is_valid_window() && self.input.pressed_buttons.load(Ordering::Acquire) == 0 {
            post_sync_cursor_hover(hwnd, true);
        }
    }
}

impl Drop for WindowChromeRegistration {
    fn drop(&mut self) {
        if self.input.active.swap(false, Ordering::AcqRel) {
            let _ = ACTIVE_CHROME_HWND.compare_exchange(
                self.hwnd_raw,
                0,
                Ordering::AcqRel,
                Ordering::Relaxed,
            );
            let hwnd = self.hwnd();
            // SAFETY: 与 `install_window_chrome_subclass` 中的 `Rc::into_raw` 一一配对释放。
            unsafe {
                if IsWindow(Some(hwnd)).as_bool() {
                    let _ = RemoveWindowSubclass(
                        hwnd,
                        Some(window_chrome_subclass_proc),
                        self.uid_subclass,
                    );
                }
                let _ = Rc::from_raw(self.state_ptr as *const ChromeSubclassState);
            }
        }
    }
}

fn pack_i16_lparam(x: i16, y: i16) -> LPARAM {
    let lo = (x as u16) as usize;
    let hi = ((y as u16) as usize) << 16;
    LPARAM((hi | lo) as isize)
}

fn is_logical_mouse_button_down(btn: u8) -> bool {
    // SAFETY: `GetSystemMetrics` 与 `GetAsyncKeyState` 无指针参数与前置条件。
    unsafe {
        let swapped = GetSystemMetrics(SM_SWAPBUTTON) != 0;
        let vkey = match btn {
            BTN_LEFT => {
                if swapped {
                    VK_RBUTTON
                } else {
                    VK_LBUTTON
                }
            }
            BTN_RIGHT => {
                if swapped {
                    VK_LBUTTON
                } else {
                    VK_RBUTTON
                }
            }
            BTN_MIDDLE => VK_MBUTTON,
            _ => return false,
        };
        (GetAsyncKeyState(vkey.0 as i32) as u16 & 0x8000) != 0
    }
}

fn has_queued_message(hwnd: HWND, msg_id: u32) -> bool {
    let mut msg = MSG::default();
    // SAFETY: `msg` 为栈上有效可写 `MSG`，`PM_NOREMOVE` 仅只读窥探消息队列。
    unsafe { PeekMessageW(&mut msg, Some(hwnd), msg_id, msg_id, PM_NOREMOVE).as_bool() }
}

/// 根据跟踪到的按下位掩码、`WM_MOUSEMOVE` 的 `wParam` 标志、硬件按键状态与队列中待处理的抬起消息，
/// 计算已经失步（丢失 `*BUTTONUP`）的按键掩码。
#[allow(clippy::too_many_arguments)]
fn detect_stale_buttons_on_mousemove(
    tracked: u8,
    wparam_flags: usize,
    phys_left_down: bool,
    phys_right_down: bool,
    phys_middle_down: bool,
    queued_left_up: bool,
    queued_right_up: bool,
    queued_middle_up: bool,
) -> u8 {
    let mut stale = 0u8;
    if (tracked & BTN_LEFT) != 0
        && (wparam_flags & MK_LBUTTON_MASK) == 0
        && !phys_left_down
        && !queued_left_up
    {
        stale |= BTN_LEFT;
    }
    if (tracked & BTN_RIGHT) != 0
        && (wparam_flags & MK_RBUTTON_MASK) == 0
        && !phys_right_down
        && !queued_right_up
    {
        stale |= BTN_RIGHT;
    }
    if (tracked & BTN_MIDDLE) != 0
        && (wparam_flags & MK_MBUTTON_MASK) == 0
        && !phys_middle_down
        && !queued_middle_up
    {
        stale |= BTN_MIDDLE;
    }
    stale
}

/// 向窗口异步投递离屏坐标下的 `*BUTTONUP` 释放卡死的 winit/Slint 抓取，并紧接着同步真实指针 hover。
fn post_cancel_pressed_buttons_and_sync_hover(hwnd: HWND, buttons: u8) {
    let offscreen = pack_i16_lparam(OFFSCREEN_CLIENT_COORD, OFFSCREEN_CLIENT_COORD);
    // SAFETY: 异步投递离屏坐标 `WM_MOUSEMOVE` 与对应 `*BUTTONUP`，
    // 使 winit 复位 `pressed`、Slint `TouchArea` 释放 `grabbed` 且绝不触发任何按钮的 `clicked`。
    unsafe {
        let _ = PostMessageW(Some(hwnd), WM_MOUSEMOVE, WPARAM(0), offscreen);
        if (buttons & BTN_LEFT) != 0 {
            let _ = PostMessageW(Some(hwnd), WM_LBUTTONUP, WPARAM(0), offscreen);
        }
        if (buttons & BTN_RIGHT) != 0 {
            let _ = PostMessageW(Some(hwnd), WM_RBUTTONUP, WPARAM(0), offscreen);
        }
        if (buttons & BTN_MIDDLE) != 0 {
            let _ = PostMessageW(Some(hwnd), WM_MBUTTONUP, WPARAM(0), offscreen);
        }
    }
    // 刚刚投递过离屏 `WM_MOUSEMOVE` 已击穿 winit `last_position` 缓存，此处无需重复离屏消息。
    post_sync_cursor_hover(hwnd, false);
}

/// 根据当前屏幕光标实际位置，向窗口异步投递 `WM_MOUSEMOVE`（或 `WM_MOUSELEAVE`）以立即刷新 hover 样式。
/// 当 `bust_position_cache` 为 `true` 时先投递离屏坐标，确保即使客户区坐标与 winit 缓存相同也能触发重算并重挂 `TME_LEAVE`。
fn post_sync_cursor_hover(hwnd: HWND, bust_position_cache: bool) {
    let mut screen_pt = POINT::default();
    // SAFETY: `screen_pt` 为栈上有效可写 `POINT`。
    if unsafe { GetCursorPos(&mut screen_pt).is_err() } {
        return;
    }
    // SAFETY: 仅当光标正下方窗口仍为本主窗口且落入客户区矩形内时才投递客户区 `WM_MOUSEMOVE`。
    let under_cursor = unsafe { WindowFromPoint(screen_pt) };
    if under_cursor == hwnd {
        let mut client_pt = screen_pt;
        let mut client_rect = RECT::default();
        let in_client = unsafe {
            ScreenToClient(hwnd, &mut client_pt).as_bool()
                && GetClientRect(hwnd, &mut client_rect).is_ok()
                && client_pt.x >= client_rect.left
                && client_pt.x < client_rect.right
                && client_pt.y >= client_rect.top
                && client_pt.y < client_rect.bottom
        };
        if in_client {
            let lparam = pack_i16_lparam(client_pt.x as i16, client_pt.y as i16);
            unsafe {
                if bust_position_cache {
                    let offscreen =
                        pack_i16_lparam(OFFSCREEN_CLIENT_COORD, OFFSCREEN_CLIENT_COORD);
                    let _ = PostMessageW(Some(hwnd), WM_MOUSEMOVE, WPARAM(0), offscreen);
                }
                let _ = PostMessageW(Some(hwnd), WM_MOUSEMOVE, WPARAM(0), lparam);
            }
            return;
        }
    }
    // SAFETY: 光标已离开客户区或被其他窗口覆盖，通知 winit/Slint 清理残留 hover。
    unsafe {
        let _ = PostMessageW(Some(hwnd), WM_MOUSELEAVE, WPARAM(0), LPARAM(0));
    }
}

/// 从 `dwrefdata` 安全克隆一份 `Rc<ChromeSubclassState>`，防止消息透传期间窗口销毁导致悬垂访问。
fn clone_subclass_state(dwrefdata: usize) -> Option<Rc<ChromeSubclassState>> {
    if dwrefdata == 0 {
        return None;
    }
    let raw_ptr = dwrefdata as *const ChromeSubclassState;
    // SAFETY: 仅在子类尚未释放初始强引用前调用，先递增计数再构造拥有所有权的 `Rc`。
    let state = unsafe {
        Rc::increment_strong_count(raw_ptr);
        Rc::from_raw(raw_ptr)
    };
    Some(state)
}

fn safe_dpi_for_window(hwnd: HWND) -> u32 {
    // SAFETY: `GetDpiForWindow` 读取指定窗口的逻辑 DPI，无效时回退标准 96 DPI。
    let dpi = unsafe { GetDpiForWindow(hwnd) };
    if dpi == 0 { 96 } else { dpi }
}

fn apply_dwm_dark_mode(hwnd: HWND, use_dark: bool) {
    let val = BOOL(i32::from(use_dark));
    // SAFETY: 传入有效 `HWND` 与栈上 `BOOL` 指针，旧版 Windows 不支持该属性时静默忽略。
    unsafe {
        let _ = DwmSetWindowAttribute(
            hwnd,
            DWMWA_USE_IMMERSIVE_DARK_MODE,
            (&raw const val).cast::<c_void>(),
            size_of::<BOOL>() as u32,
        );
    }
}

fn apply_dwm_frame_and_round_corners(hwnd: HWND, use_dark: bool) {
    apply_dwm_dark_mode(hwnd, use_dark);

    let corner = DWMWCP_ROUND;
    // SAFETY: 在 Windows 11 上启用系统原生圆角，Windows 10 不支持时安全返回错误并忽略。
    unsafe {
        let _ = DwmSetWindowAttribute(
            hwnd,
            DWMWA_WINDOW_CORNER_PREFERENCE,
            (&raw const corner).cast::<c_void>(),
            size_of::<DWM_WINDOW_CORNER_PREFERENCE>() as u32,
        );
    }

    // 顶部扩展 1px 透明帧使 DWM 绘制原生窗口投影与圆角裁切，同时由 Slint 客户端区无缝覆盖绘制。
    let margins = MARGINS {
        cxLeftWidth: 0,
        cxRightWidth: 0,
        cyTopHeight: 1,
        cyBottomHeight: 0,
    };
    // SAFETY: `hwnd` 已校验有效，`margins` 为栈上有效结构体。
    unsafe {
        let _ = DwmExtendFrameIntoClientArea(hwnd, &margins);
    }
}

/// 根据屏幕坐标与窗口矩形计算非最大化态四边/四角缩放命中区；内部区域返回 `None` 交给 Slint。
fn compute_resize_hit_test(rect: RECT, x: i32, y: i32, dpi: u32) -> Option<u32> {
    let edge = ((6 * dpi as i32) / 96).max(5);
    let top_edge = ((4 * dpi as i32) / 96).max(4);

    let on_left = x >= rect.left && x < rect.left + edge;
    let on_right = x <= rect.right && x > rect.right - edge;
    let on_top = y >= rect.top && y < rect.top + top_edge;
    let on_bottom = y <= rect.bottom && y > rect.bottom - edge;

    // 右上角收敛为 4px 窄角，避免误触抢占右上角 46x56px 关闭按钮点击
    let on_top_right = x <= rect.right && x > rect.right - top_edge && on_top;

    match (on_left, on_right, on_top, on_bottom) {
        (true, _, true, _) => Some(HTTOPLEFT),
        (_, _, true, _) if on_top_right => Some(HTTOPRIGHT),
        (true, _, _, true) => Some(HTBOTTOMLEFT),
        (_, true, _, true) => Some(HTBOTTOMRIGHT),
        (true, _, _, _) => Some(HTLEFT),
        (_, true, _, _) => Some(HTRIGHT),
        (_, _, true, _) => Some(HTTOP),
        (_, _, _, true) => Some(HTBOTTOM),
        _ => None,
    }
}

/// 按系统边框与填充宽度内缩最大化态的 `WM_NCCALCSIZE` 矩形，防止内容超出屏幕或遮挡任务栏。
fn inset_maximized_rect(rect: &mut RECT, pad_x: i32, pad_y: i32) {
    rect.left += pad_x.max(0);
    rect.right -= pad_x.max(0);
    rect.top += pad_y.max(0);
    rect.bottom -= pad_y.max(0);
}

/// 为主窗口挂载一体化无边框主题标题栏子类，立即去除系统默认白色标题条并启用 Win11 圆角与阴影。
pub fn install_window_chrome_subclass<F>(
    hwnd: HWND,
    use_dark: bool,
    on_maximized_changed: F,
) -> Result<WindowChromeRegistration, String>
where
    F: FnMut(bool) + 'static,
{
    if hwnd.0.is_null() {
        return Err("主窗口句柄为空，无法安装一体化主题标题栏".to_owned());
    }
    // SAFETY: 校验 `hwnd` 为有效 Win32 窗口。
    if !unsafe { IsWindow(Some(hwnd)).as_bool() } {
        return Err("主窗口 HWND 无效，无法安装一体化主题标题栏".to_owned());
    }

    // 保留原生标题栏相关窗口样式位，使 Aero Snap / 圆角 / 任务栏动画完整生效
    // SAFETY: 仅追加标准顶层可缩放窗口样式位。
    unsafe {
        let cur_style = GetWindowLongPtrW(hwnd, GWL_STYLE);
        let required =
            (WS_CAPTION.0 | WS_THICKFRAME.0 | WS_SYSMENU.0 | WS_MINIMIZEBOX.0 | WS_MAXIMIZEBOX.0)
                as isize;
        if (cur_style & required) != required {
            let _ = SetWindowLongPtrW(hwnd, GWL_STYLE, cur_style | required);
        }
    }

    let uid_subclass = NEXT_CHROME_SUBCLASS_UID.fetch_add(1, Ordering::Relaxed);
    let initial_size_type = if unsafe { IsZoomed(hwnd).as_bool() } {
        SIZE_MAXIMIZED as usize
    } else {
        SIZE_RESTORED as usize
    };
    let input = Arc::new(ChromeInputState {
        active: AtomicBool::new(true),
        pressed_buttons: AtomicU8::new(0),
        client_drag_active: AtomicBool::new(false),
        last_size_type: AtomicUsize::new(initial_size_type),
    });
    let state = Rc::new(ChromeSubclassState {
        on_maximized_changed: RefCell::new(Box::new(on_maximized_changed)),
        input: Arc::clone(&input),
    });
    let state_ptr = Rc::into_raw(state) as usize;

    // SAFETY: `hwnd` 有效，`state_ptr` 指向合法的 `Rc<ChromeSubclassState>`。
    let ok = unsafe {
        SetWindowSubclass(
            hwnd,
            Some(window_chrome_subclass_proc),
            uid_subclass,
            state_ptr,
        )
    };
    if !ok.as_bool() {
        input.active.store(false, Ordering::Release);
        // SAFETY: 注册失败时收回刚刚转出的强引用。
        unsafe {
            let _ = Rc::from_raw(state_ptr as *const ChromeSubclassState);
        }
        return Err(format!(
            "SetWindowSubclass 注册一体化标题栏失败（HWND={:?}）",
            hwnd.0
        ));
    }

    ACTIVE_CHROME_HWND.store(hwnd.0 as isize, Ordering::Release);
    apply_dwm_frame_and_round_corners(hwnd, use_dark);

    // 触发一次 `WM_NCCALCSIZE` 重算非客户端区，立即移除默认白色标题条
    // SAFETY: 有效 `HWND`，仅刷新非客户端区框架而不移动或改变窗口尺寸。
    unsafe {
        let _ = SetWindowPos(
            hwnd,
            None,
            0,
            0,
            0,
            0,
            SWP_FRAMECHANGED | SWP_NOMOVE | SWP_NOSIZE | SWP_NOZORDER | SWP_NOACTIVATE,
        );
    }

    Ok(WindowChromeRegistration {
        hwnd_raw: hwnd.0 as isize,
        uid_subclass,
        state_ptr,
        input,
    })
}

/// # Safety
/// 由 Windows `SetWindowSubclass` 机制同步调用，`dwrefdata` 为有效的 `Rc<ChromeSubclassState>` 原始指针。
unsafe extern "system" fn window_chrome_subclass_proc(
    hwnd: HWND,
    umsg: u32,
    wparam: WPARAM,
    lparam: LPARAM,
    uidsubclass: usize,
    dwrefdata: usize,
) -> LRESULT {
    let res = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        if umsg == WM_NCCALCSIZE {
            if wparam.0 != 0 && lparam.0 != 0 {
                // SAFETY: 当 `wparam != 0` 时，Win32 契约保证 `lparam` 指向有效的 `NCCALCSIZE_PARAMS`。
                unsafe {
                    let params = &mut *(lparam.0 as *mut NCCALCSIZE_PARAMS);
                    if IsZoomed(hwnd).as_bool() {
                        let dpi = safe_dpi_for_window(hwnd);
                        let padded = GetSystemMetricsForDpi(SM_CXPADDEDBORDER, dpi);
                        let pad_x = GetSystemMetricsForDpi(SM_CXSIZEFRAME, dpi) + padded;
                        let pad_y = GetSystemMetricsForDpi(SM_CYSIZEFRAME, dpi) + padded;
                        inset_maximized_rect(&mut params.rgrc[0], pad_x, pad_y);
                    }
                }
            }
            return LRESULT(0);
        }

        if umsg == WM_NCACTIVATE {
            // 传入 `LPARAM(-1)` 阻止 Win32 重绘旧版非客户端标题栏，同时保留激活态流转
            // SAFETY: 标准 Win32 无边框窗口抑制非客户端区闪烁写法。
            return unsafe { DefSubclassProc(hwnd, umsg, wparam, LPARAM(-1)) };
        }

        if umsg == WM_NCHITTEST {
            // SAFETY: 查询窗口是否最大化及外框矩形以提供边缘/四角原生缩放热区。
            let zoomed = unsafe { IsZoomed(hwnd).as_bool() };
            if !zoomed {
                let mut rect = RECT::default();
                // SAFETY: `rect` 为栈上有效可写 `RECT`。
                if unsafe { GetWindowRect(hwnd, &mut rect).is_ok() } {
                    let x = (lparam.0 & 0xFFFF) as u16 as i16 as i32;
                    let y = ((lparam.0 >> 16) & 0xFFFF) as u16 as i16 as i32;
                    let dpi = safe_dpi_for_window(hwnd);
                    if let Some(hit) = compute_resize_hit_test(rect, x, y, dpi) {
                        return LRESULT(hit as isize);
                    }
                }
            }
            // SAFETY: 客户端区全部透传给 Slint/winit 正常响应交互。
            return unsafe { DefSubclassProc(hwnd, umsg, wparam, lparam) };
        }

        if umsg == WM_LBUTTONDOWN {
            if let Some(state) = clone_subclass_state(dwrefdata) {
                state.input.pressed_buttons.fetch_or(BTN_LEFT, Ordering::AcqRel);
            }
            return unsafe { DefSubclassProc(hwnd, umsg, wparam, lparam) };
        }
        if umsg == WM_LBUTTONUP {
            if let Some(state) = clone_subclass_state(dwrefdata) {
                state.input.pressed_buttons.fetch_and(!BTN_LEFT, Ordering::AcqRel);
            }
            return unsafe { DefSubclassProc(hwnd, umsg, wparam, lparam) };
        }
        if umsg == WM_RBUTTONDOWN {
            if let Some(state) = clone_subclass_state(dwrefdata) {
                state.input.pressed_buttons.fetch_or(BTN_RIGHT, Ordering::AcqRel);
            }
            return unsafe { DefSubclassProc(hwnd, umsg, wparam, lparam) };
        }
        if umsg == WM_RBUTTONUP {
            if let Some(state) = clone_subclass_state(dwrefdata) {
                state.input.pressed_buttons.fetch_and(!BTN_RIGHT, Ordering::AcqRel);
            }
            return unsafe { DefSubclassProc(hwnd, umsg, wparam, lparam) };
        }
        if umsg == WM_MBUTTONDOWN {
            if let Some(state) = clone_subclass_state(dwrefdata) {
                state.input.pressed_buttons.fetch_or(BTN_MIDDLE, Ordering::AcqRel);
            }
            return unsafe { DefSubclassProc(hwnd, umsg, wparam, lparam) };
        }
        if umsg == WM_MBUTTONUP {
            if let Some(state) = clone_subclass_state(dwrefdata) {
                state.input.pressed_buttons.fetch_and(!BTN_MIDDLE, Ordering::AcqRel);
            }
            return unsafe { DefSubclassProc(hwnd, umsg, wparam, lparam) };
        }

        if umsg == WM_NCLBUTTONDOWN && wparam.0 == HTCAPTION as usize {
            if let Some(state) = clone_subclass_state(dwrefdata) {
                let from_client_drag = state.input.client_drag_active.load(Ordering::Acquire);
                let ret = if from_client_drag && !is_logical_mouse_button_down(BTN_LEFT) {
                    LRESULT(0)
                } else {
                    // SAFETY: 透传给 winit / DefWindowProcW 执行原生标题栏 Aero Snap 拖拽循环。
                    unsafe { DefSubclassProc(hwnd, umsg, wparam, lparam) }
                };
                if state.input.client_drag_active.swap(false, Ordering::AcqRel)
                    && state.input.active.load(Ordering::Acquire)
                {
                    let stuck = state.input.pressed_buttons.swap(0, Ordering::AcqRel);
                    if stuck != 0 {
                        post_cancel_pressed_buttons_and_sync_hover(hwnd, stuck);
                    } else {
                        post_sync_cursor_hover(hwnd, true);
                    }
                }
                return ret;
            }
            return unsafe { DefSubclassProc(hwnd, umsg, wparam, lparam) };
        }

        if umsg == WM_EXITSIZEMOVE {
            let state = clone_subclass_state(dwrefdata);
            // SAFETY: 先透传给 winit 结束尺寸/移动状态标记。
            let ret = unsafe { DefSubclassProc(hwnd, umsg, wparam, lparam) };
            if let Some(state) = state
                && state.input.active.load(Ordering::Acquire)
                && !state.input.client_drag_active.load(Ordering::Acquire)
                && state.input.pressed_buttons.load(Ordering::Acquire) == 0
            {
                post_sync_cursor_hover(hwnd, true);
            }
            return ret;
        }

        if umsg == WM_CAPTURECHANGED {
            let state = clone_subclass_state(dwrefdata);
            // SAFETY: 先透传给 winit 复位其内部 `capture_count`。
            let ret = unsafe { DefSubclassProc(hwnd, umsg, wparam, lparam) };
            // 若捕获意外丢失给其他窗口/系统（且非主动移交 HTCAPTION 拖拽），向 winit/Slint
            // 补发离屏抬起消息以解除残留的 `pressed` / `TouchArea` 抓取，避免后续无 hover。
            if lparam.0 != hwnd.0 as isize
                && let Some(state) = state
                && state.input.active.load(Ordering::Acquire)
                && !state.input.client_drag_active.load(Ordering::Acquire)
            {
                let stuck = state.input.pressed_buttons.swap(0, Ordering::AcqRel);
                if stuck != 0 {
                    post_cancel_pressed_buttons_and_sync_hover(hwnd, stuck);
                }
            }
            return ret;
        }

        if umsg == WM_CANCELMODE {
            let state = clone_subclass_state(dwrefdata);
            let ret = unsafe { DefSubclassProc(hwnd, umsg, wparam, lparam) };
            if let Some(state) = state
                && state.input.active.load(Ordering::Acquire)
                && !state.input.client_drag_active.load(Ordering::Acquire)
            {
                let stuck = state.input.pressed_buttons.swap(0, Ordering::AcqRel);
                if stuck != 0 {
                    post_cancel_pressed_buttons_and_sync_hover(hwnd, stuck);
                }
            }
            return ret;
        }

        if umsg == WM_MOUSEMOVE {
            if let Some(state) = clone_subclass_state(dwrefdata)
                && !state.input.client_drag_active.load(Ordering::Acquire)
            {
                let tracked = state.input.pressed_buttons.load(Ordering::Acquire);
                if tracked != 0 {
                    let check_left =
                        (tracked & BTN_LEFT) != 0 && (wparam.0 & MK_LBUTTON_MASK) == 0;
                    let check_right =
                        (tracked & BTN_RIGHT) != 0 && (wparam.0 & MK_RBUTTON_MASK) == 0;
                    let check_middle =
                        (tracked & BTN_MIDDLE) != 0 && (wparam.0 & MK_MBUTTON_MASK) == 0;
                    if check_left || check_right || check_middle {
                        let stale = detect_stale_buttons_on_mousemove(
                            tracked,
                            wparam.0,
                            if check_left {
                                is_logical_mouse_button_down(BTN_LEFT)
                            } else {
                                true
                            },
                            if check_right {
                                is_logical_mouse_button_down(BTN_RIGHT)
                            } else {
                                true
                            },
                            if check_middle {
                                is_logical_mouse_button_down(BTN_MIDDLE)
                            } else {
                                true
                            },
                            if check_left {
                                has_queued_message(hwnd, WM_LBUTTONUP)
                            } else {
                                true
                            },
                            if check_right {
                                has_queued_message(hwnd, WM_RBUTTONUP)
                            } else {
                                true
                            },
                            if check_middle {
                                has_queued_message(hwnd, WM_MBUTTONUP)
                            } else {
                                true
                            },
                        );
                        if stale != 0 {
                            state.input.pressed_buttons.fetch_and(!stale, Ordering::AcqRel);
                            let offscreen =
                                pack_i16_lparam(OFFSCREEN_CLIENT_COORD, OFFSCREEN_CLIENT_COORD);
                            // SAFETY: 仅在确认遗漏 `*BUTTONUP` 时同步先离屏释放卡死抓取，
                            // 再将本次真实 `WM_MOUSEMOVE` 透传给 winit/Slint 立即恢复 hover。
                            unsafe {
                                let _ = DefSubclassProc(hwnd, WM_MOUSEMOVE, WPARAM(0), offscreen);
                                if (stale & BTN_LEFT) != 0 {
                                    let _ =
                                        DefSubclassProc(hwnd, WM_LBUTTONUP, WPARAM(0), offscreen);
                                }
                                if (stale & BTN_RIGHT) != 0 {
                                    let _ =
                                        DefSubclassProc(hwnd, WM_RBUTTONUP, WPARAM(0), offscreen);
                                }
                                if (stale & BTN_MIDDLE) != 0 {
                                    let _ =
                                        DefSubclassProc(hwnd, WM_MBUTTONUP, WPARAM(0), offscreen);
                                }
                            }
                        }
                    }
                }
            }
            return unsafe { DefSubclassProc(hwnd, umsg, wparam, lparam) };
        }

        if umsg == WM_SIZE {
            // SAFETY: 先透传给 Slint/winit 完成尺寸同步。
            let ret = unsafe { DefSubclassProc(hwnd, umsg, wparam, lparam) };
            if let Some(state) = clone_subclass_state(dwrefdata)
                && state.input.active.load(Ordering::Acquire)
            {
                let prev_size_type = state.input.last_size_type.swap(wparam.0, Ordering::AcqRel);
                if wparam.0 == SIZE_MINIMIZED as usize {
                    if !state.input.client_drag_active.load(Ordering::Acquire)
                        && state.input.pressed_buttons.load(Ordering::Acquire) == 0
                    {
                        // SAFETY: 最小化时清理最小化按钮上可能残留的 hover 样式。
                        unsafe {
                            let _ = PostMessageW(Some(hwnd), WM_MOUSELEAVE, WPARAM(0), LPARAM(0));
                        }
                    }
                } else if wparam.0 == SIZE_MAXIMIZED as usize || wparam.0 == SIZE_RESTORED as usize
                {
                    let zoomed = unsafe { IsZoomed(hwnd).as_bool() };
                    if let Ok(mut cb) = state.on_maximized_changed.try_borrow_mut() {
                        (cb)(zoomed);
                    }
                    if prev_size_type != wparam.0
                        && !state.input.client_drag_active.load(Ordering::Acquire)
                        && state.input.pressed_buttons.load(Ordering::Acquire) == 0
                    {
                        post_sync_cursor_hover(hwnd, true);
                    }
                }
            }
            return ret;
        }

        if umsg == WM_NCDESTROY {
            let _ = ACTIVE_CHROME_HWND.compare_exchange(
                hwnd.0 as isize,
                0,
                Ordering::AcqRel,
                Ordering::Relaxed,
            );
            if dwrefdata != 0 {
                let raw_ptr = dwrefdata as *const ChromeSubclassState;
                // SAFETY: 窗口销毁阶段原子标记失效，先移除子类并透传，最后收回唯一初始引用。
                let should_free = unsafe { (&*raw_ptr).input.active.swap(false, Ordering::AcqRel) };
                // SAFETY: `SetWindowSubclass` 契约要求在 `WM_NCDESTROY` 移除自身。
                let _ = unsafe {
                    RemoveWindowSubclass(hwnd, Some(window_chrome_subclass_proc), uidsubclass)
                };
                // SAFETY: 透传 `WM_NCDESTROY`。
                let ret = unsafe { DefSubclassProc(hwnd, umsg, wparam, lparam) };
                if should_free {
                    // SAFETY: 回收初始强引用。
                    unsafe {
                        let _ = Rc::from_raw(raw_ptr);
                    }
                }
                return ret;
            }
            // SAFETY: 无数据时直接透传。
            return unsafe { DefSubclassProc(hwnd, umsg, wparam, lparam) };
        }

        // SAFETY: 其余所有 Win32 消息按子类链透传。
        unsafe { DefSubclassProc(hwnd, umsg, wparam, lparam) }
    }));

    match res {
        Ok(val) => val,
        Err(_) => {
            // SAFETY: 绝不跨越 FFI 边界展开 panic，回退至默认子类处理。
            unsafe { DefSubclassProc(hwnd, umsg, wparam, lparam) }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn resize_hit_test_detects_edges_corners_and_preserves_close_button_area() {
        let rect = RECT {
            left: 100,
            top: 50,
            right: 1480,
            bottom: 870,
        };
        assert_eq!(compute_resize_hit_test(rect, 101, 51, 96), Some(HTTOPLEFT));
        assert_eq!(
            compute_resize_hit_test(rect, 1479, 51, 96),
            Some(HTTOPRIGHT)
        );
        assert_eq!(
            compute_resize_hit_test(rect, 101, 868, 96),
            Some(HTBOTTOMLEFT)
        );
        assert_eq!(
            compute_resize_hit_test(rect, 1478, 868, 96),
            Some(HTBOTTOMRIGHT)
        );
        assert_eq!(compute_resize_hit_test(rect, 102, 400, 96), Some(HTLEFT));
        assert_eq!(compute_resize_hit_test(rect, 1477, 400, 96), Some(HTRIGHT));
        assert_eq!(compute_resize_hit_test(rect, 600, 51, 96), Some(HTTOP));
        assert_eq!(compute_resize_hit_test(rect, 600, 868, 96), Some(HTBOTTOM));
        // 右上角关闭按钮主体区域（距离顶部 12px、距离右缘 20px）必须交给 Slint 客户端区
        assert_eq!(compute_resize_hit_test(rect, 1460, 62, 96), None);
        // 中央内容区交给 Slint
        assert_eq!(compute_resize_hit_test(rect, 700, 300, 96), None);
    }

    #[test]
    fn inset_maximized_rect_shrinks_by_frame_thickness() {
        let mut r = RECT {
            left: -8,
            top: -8,
            right: 1928,
            bottom: 1048,
        };
        inset_maximized_rect(&mut r, 8, 8);
        assert_eq!(r.left, 0);
        assert_eq!(r.top, 0);
        assert_eq!(r.right, 1920);
        assert_eq!(r.bottom, 1040);
    }

    #[test]
    fn pack_i16_lparam_roundtrips_negative_and_positive_coords() {
        let off = pack_i16_lparam(OFFSCREEN_CLIENT_COORD, OFFSCREEN_CLIENT_COORD);
        let x = (off.0 & 0xFFFF) as u16 as i16;
        let y = ((off.0 >> 16) & 0xFFFF) as u16 as i16;
        assert_eq!(x, OFFSCREEN_CLIENT_COORD);
        assert_eq!(y, OFFSCREEN_CLIENT_COORD);

        let pos = pack_i16_lparam(1350, 28);
        assert_eq!((pos.0 & 0xFFFF) as u16 as i16, 1350);
        assert_eq!(((pos.0 >> 16) & 0xFFFF) as u16 as i16, 28);
    }

    #[test]
    fn detect_stale_buttons_only_flags_truly_dropped_releases() {
        // 1. 左键仍按住（wParam 含 MK_LBUTTON）-> 不误判
        assert_eq!(
            detect_stale_buttons_on_mousemove(
                BTN_LEFT,
                MK_LBUTTON_MASK,
                true,
                false,
                false,
                false,
                false,
                false,
            ),
            0
        );
        // 2. wParam 无 MK_LBUTTON 但队列中已有真实 WM_LBUTTONUP -> 不误判
        assert_eq!(
            detect_stale_buttons_on_mousemove(
                BTN_LEFT, 0, false, false, false, true, false, false,
            ),
            0
        );
        // 3. wParam 无 MK_LBUTTON、物理按键已松开、队列无待处理抬起 -> 精准识别左键卡死
        assert_eq!(
            detect_stale_buttons_on_mousemove(
                BTN_LEFT, 0, false, false, false, false, false, false,
            ),
            BTN_LEFT
        );
        // 4. 多键同时跟踪时仅释放已经松开的键
        assert_eq!(
            detect_stale_buttons_on_mousemove(
                BTN_LEFT | BTN_RIGHT,
                MK_RBUTTON_MASK,
                false,
                true,
                false,
                false,
                false,
                false,
            ),
            BTN_LEFT
        );
    }
}
