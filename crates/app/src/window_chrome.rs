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
//!    - 标题栏空白区按住拖动 >= 3px 触发 `ReleaseCapture + SendMessageW(WM_NCLBUTTONDOWN, HTCAPTION)` 原生拖拽，
//!      双击直接切换最大化/还原（零模态阻塞），右键弹出原生系统窗口菜单，绝不与 Slint 搜索框和顶部按钮冲突；
//!    - `WM_NCACTIVATE` 透传 `LPARAM(-1)` 避免失焦/聚焦时闪烁旧版系统标题框。

use std::cell::RefCell;
use std::ffi::c_void;
use std::mem::size_of;
use std::rc::Rc;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicIsize, AtomicUsize, Ordering};

use windows::Win32::Foundation::{HWND, LPARAM, LRESULT, POINT, RECT, WPARAM};
use windows::Win32::Graphics::Dwm::{
    DWM_WINDOW_CORNER_PREFERENCE, DWMWCP_ROUND, DWMWA_USE_IMMERSIVE_DARK_MODE,
    DWMWA_WINDOW_CORNER_PREFERENCE, DwmExtendFrameIntoClientArea, DwmSetWindowAttribute,
};
use windows::Win32::Graphics::Gdi::ClientToScreen;
use windows::Win32::UI::Controls::MARGINS;
use windows::Win32::UI::HiDpi::{GetDpiForWindow, GetSystemMetricsForDpi};
use windows::Win32::UI::Input::KeyboardAndMouse::ReleaseCapture;
use windows::Win32::UI::Shell::{DefSubclassProc, RemoveWindowSubclass, SetWindowSubclass};
use windows::Win32::UI::WindowsAndMessaging::{
    EnableMenuItem, GWL_STYLE, GetSystemMenu, GetWindowLongPtrW, GetWindowRect, HTBOTTOM,
    HTBOTTOMLEFT, HTBOTTOMRIGHT, HTCAPTION, HTLEFT, HTRIGHT, HTTOP, HTTOPLEFT, HTTOPRIGHT,
    IsWindow, IsZoomed, MF_BYCOMMAND, MF_ENABLED, MF_GRAYED, NCCALCSIZE_PARAMS, PostMessageW,
    SC_CLOSE, SC_MAXIMIZE, SC_MINIMIZE, SC_MOVE, SC_RESTORE, SC_SIZE, SIZE_MAXIMIZED,
    SIZE_RESTORED, SM_CXPADDEDBORDER, SM_CXSIZEFRAME, SM_CYSIZEFRAME, SW_MAXIMIZE, SW_MINIMIZE,
    SW_RESTORE, SWP_FRAMECHANGED, SWP_NOACTIVATE, SWP_NOMOVE, SWP_NOSIZE, SWP_NOZORDER,
    SendMessageW, SetForegroundWindow, SetWindowLongPtrW, SetWindowPos, ShowWindow, TPM_LEFTALIGN,
    TPM_RETURNCMD, TPM_RIGHTBUTTON, TPM_TOPALIGN, TrackPopupMenu, WM_CLOSE, WM_NCACTIVATE,
    WM_NCCALCSIZE, WM_NCDESTROY, WM_NCHITTEST, WM_NCLBUTTONDOWN, WM_SIZE, WM_SYSCOMMAND,
    WS_CAPTION, WS_MAXIMIZEBOX, WS_MINIMIZEBOX, WS_SYSMENU, WS_THICKFRAME,
};
use windows::core::BOOL;

/// 独立子类 UID 起始值（与 `drag_drop` 的 `0x5032_0001` 隔离，互不冲突）。
static NEXT_CHROME_SUBCLASS_UID: AtomicUsize = AtomicUsize::new(0x5035_0001);

/// 当前已挂载一体化标题栏的主窗口原始 `HWND`（供主题切换时无锁同步 DWM 沉浸边框，避免 `RefCell` 重入）。
static ACTIVE_CHROME_HWND: AtomicIsize = AtomicIsize::new(0);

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
    active: Arc<AtomicBool>,
}

/// 一体化主题标题栏子类注册凭证（RAII）：生命周期由 `State` 持有，退出时自动卸载。
pub struct WindowChromeRegistration {
    hwnd_raw: isize,
    uid_subclass: usize,
    state_ptr: usize,
    active: Arc<AtomicBool>,
}

impl WindowChromeRegistration {
    fn hwnd(&self) -> HWND {
        HWND(self.hwnd_raw as *mut c_void)
    }

    fn is_valid_window(&self) -> bool {
        if !self.active.load(Ordering::Acquire) || self.hwnd_raw == 0 {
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

    /// 最小化主窗口。
    pub fn minimize(&self) {
        if !self.is_valid_window() {
            return;
        }
        // SAFETY: `self.hwnd()` 已经过 `IsWindow` 校验。
        unsafe {
            let _ = ShowWindow(self.hwnd(), SW_MINIMIZE);
        }
    }

    /// 切换最大化 / 还原主窗口。
    pub fn toggle_maximize(&self) {
        if !self.is_valid_window() {
            return;
        }
        let hwnd = self.hwnd();
        // SAFETY: `hwnd` 为有效顶层窗口句柄。
        unsafe {
            let cmd = if IsZoomed(hwnd).as_bool() {
                SW_RESTORE
            } else {
                SW_MAXIMIZE
            };
            let _ = ShowWindow(hwnd, cmd);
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
    /// 原生支持 Windows 11 Aero Snap 边缘贴靠、顶部 Snap Bar 分屏以及最大化态拖离自动还原，
    /// 同时不会阻塞单击或干扰标题栏双击最大化）。
    pub fn begin_drag(&self) {
        if !self.is_valid_window() {
            return;
        }
        let hwnd = self.hwnd();
        // SAFETY: 释放 Slint `TouchArea` 捕获并将拖动交还给 Win32 窗口管理器（原生 Aero Snap）。
        unsafe {
            let _ = ReleaseCapture();
            let _ = SendMessageW(
                hwnd,
                WM_NCLBUTTONDOWN,
                Some(WPARAM(HTCAPTION as usize)),
                Some(LPARAM(0)),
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
                let _ = PostMessageW(
                    Some(hwnd),
                    WM_SYSCOMMAND,
                    WPARAM(cmd.0 as usize),
                    LPARAM(0),
                );
            }
        }
    }
}

impl Drop for WindowChromeRegistration {
    fn drop(&mut self) {
        if self.active.swap(false, Ordering::AcqRel) {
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
        let required = (WS_CAPTION.0
            | WS_THICKFRAME.0
            | WS_SYSMENU.0
            | WS_MINIMIZEBOX.0
            | WS_MAXIMIZEBOX.0) as isize;
        if (cur_style & required) != required {
            let _ = SetWindowLongPtrW(hwnd, GWL_STYLE, cur_style | required);
        }
    }

    let uid_subclass = NEXT_CHROME_SUBCLASS_UID.fetch_add(1, Ordering::Relaxed);
    let active = Arc::new(AtomicBool::new(true));
    let state = Rc::new(ChromeSubclassState {
        on_maximized_changed: RefCell::new(Box::new(on_maximized_changed)),
        active: Arc::clone(&active),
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
        active.store(false, Ordering::Release);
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
        active,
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

        if umsg == WM_SIZE {
            // SAFETY: 先透传给 Slint/winit 完成尺寸同步。
            let ret = unsafe { DefSubclassProc(hwnd, umsg, wparam, lparam) };
            if (wparam.0 == SIZE_MAXIMIZED as usize || wparam.0 == SIZE_RESTORED as usize)
                && dwrefdata != 0
            {
                let zoomed = unsafe { IsZoomed(hwnd).as_bool() };
                let raw_ptr = dwrefdata as *const ChromeSubclassState;
                // SAFETY: 参照 `drag_drop` 模式递增引用计数防止回调重入释放凭证。
                let state = unsafe {
                    Rc::increment_strong_count(raw_ptr);
                    Rc::from_raw(raw_ptr)
                };
                if state.active.load(Ordering::Acquire)
                    && let Ok(mut cb) = state.on_maximized_changed.try_borrow_mut()
                {
                    (cb)(zoomed);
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
                let should_free = unsafe { (&*raw_ptr).active.swap(false, Ordering::AcqRel) };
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
        assert_eq!(compute_resize_hit_test(rect, 1479, 51, 96), Some(HTTOPRIGHT));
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
}
