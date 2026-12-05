//! 猎人模式（Hunter Mode）全屏准星拾取器、窗口进程定位与安全处置模块（P3-4 子任务 B）。
//!
//! 本模块刻意与 `app.slint` / `main.rs` 解耦编译，由协调者在合并阶段按下方指南接入主窗口：
//!
//! # 主窗口挂接指南（协调者合并参考）
//! 1. **在 `crates/app/ui/app.slint` 中**：
//!    - 导入：`import { HunterDialog } from "./hunter_dialog.slint";`
//!    - 顶部工具栏增加「猎人模式」按钮（或按住拖出/点击拾取按钮），触发 `hunter-pick-requested()`；
//!    - 在 `AppWindow` 根节点挂载 `<HunterDialog>` 覆层，绑定 `hunter-dialog-open`、
//!      `hunter-is-picking`、`hunter-is-ending-process`、`hunter-result-kind` 等属性与回调
//!      （`repick-requested` / `locate-app-requested` / `uninstall-app-requested` /
//!      `force-clean-requested` / `open-dir-requested` / `end-process-requested` /
//!      `force-kill-process-requested` / `close-requested`）。
//! 2. **在 `crates/app/src/main.rs` 中**：
//!    - 添加 `mod hunter;` 并在 `State` 中持有 `hunter_controller: Arc<Mutex<hunter::HunterController>>`；
//!    - 点击「猎人模式」或 `hunter-repick-requested` 时：
//!      1) 可选最小化主窗口（传递 `drag_drop::find_main_window_on_current_thread()` 作为 `owner_hwnd_raw`）；
//!      2) 将 `HunterController::open_picking()` 同步到 UI；
//!      3) 调用 `hunter::spawn_hunter_picker(apps, HunterPickerOptions::for_owner(owner_hwnd), move |res| { ... })`，
//!         通过 `weak.upgrade_in_event_loop` 回到 UI 线程：
//!         - 若为 `HunterPickStatus::MatchedApp { instruction, .. }`，立即调用 `apply_ui_locate_instruction(&ui, instruction.clone())`
//!           完成主列表切换分类、清空筛选、滚动选中并展开右侧 `DetailsDrawer`，同时更新 `HunterController::apply_outcome`
//!           以提供「卸载软件 / 打开目录 / 结束进程」快捷操作；
//!         - 若为 `HunterPickStatus::UnmatchedForceClean { prefill, .. }`，展示引导提示并支持点击
//!           「强制清理此程序所在目录」直接调用 `update_force_clean_in_memory(&ui, |c| c.open_from_drop_prompt(&prefill))`；
//!         - 若为 `TaskbarTrayHint` / `SelfProcessBlocked` / `ExplorerBlocked` / `CriticalProcessBlocked` 等，
//!           仅展示清晰中文提示与「重新拾取窗口」，绝不提供结束进程或清理按钮；
//!      4) 点击「结束进程」时，在后台线程调用
//!         `hunter::end_hunter_target_process_with_options(pid, &exe_path, force_kill, false, client.as_deref())`，
//!         经 `upgrade_in_event_loop` 回填 `HunterController::apply_end_process_result`。

#![allow(dead_code)]

use std::cell::{Cell, RefCell};
use std::collections::HashMap;
use std::ffi::{OsString, c_void};
use std::mem::size_of;
use std::os::windows::ffi::OsStringExt;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

use uninstaller_core::ipc::ElevatedClient;
use uninstaller_core::model::{AppFlags, InstalledApp};
use uninstaller_core::{
    CoreWhitelist, EndProcessOutcome, LockerAppType, ProcessEndTarget, UnlockError, end_process,
    ensure_process_action_allowed, is_critical_system_process, normalize_path,
};
use windows::Win32::Foundation::{
    COLORREF, CloseHandle, ERROR_ACCESS_DENIED, ERROR_INSUFFICIENT_BUFFER, HANDLE, HINSTANCE, HWND,
    LPARAM, LRESULT, POINT, RECT, WPARAM,
};
use windows::Win32::Graphics::Gdi::{
    BeginPaint, CLEARTYPE_QUALITY, CLIP_DEFAULT_PRECIS, CreateFontW, CreateSolidBrush,
    DEFAULT_CHARSET, DEFAULT_PITCH, DT_END_ELLIPSIS, DT_LEFT, DT_NOPREFIX, DT_SINGLELINE,
    DT_VCENTER, DeleteObject, DrawTextW, EndPaint, FF_DONTCARE, FW_BOLD, FillRect, HBRUSH, HDC,
    HFONT, HGDIOBJ, InvalidateRect, OUT_DEFAULT_PRECIS, PAINTSTRUCT, SelectObject, SetBkMode,
    SetTextColor, TRANSPARENT,
};
use windows::Win32::System::Diagnostics::ToolHelp::{
    CreateToolhelp32Snapshot, PROCESSENTRY32W, Process32FirstW, Process32NextW, TH32CS_SNAPPROCESS,
};
use windows::Win32::System::Threading::{
    GetCurrentProcessId, OpenProcess, PROCESS_NAME_WIN32, PROCESS_QUERY_LIMITED_INFORMATION,
    QueryFullProcessImageNameW,
};
use windows::Win32::UI::WindowsAndMessaging::{
    CS_HREDRAW, CS_VREDRAW, CallNextHookEx, CreateWindowExW, DefWindowProcW, DestroyWindow,
    DispatchMessageW, EnumChildWindows, GA_PARENT, GA_ROOT, GWL_EXSTYLE, GWLP_USERDATA,
    GetAncestor, GetClassNameW, GetCursorPos, GetMessageW, GetSystemMetrics, GetWindowLongPtrW,
    GetWindowRect, GetWindowTextW, GetWindowThreadProcessId, HCURSOR, HHOOK, HMENU, IDC_CROSS,
    IsWindow, IsWindowVisible, KBDLLHOOKSTRUCT, KillTimer, LWA_ALPHA, LWA_COLORKEY, LoadCursorW,
    MSG, MSLLHOOKSTRUCT, PostMessageW, PostQuitMessage, RegisterClassExW, SM_CXVIRTUALSCREEN,
    SM_CYVIRTUALSCREEN, SM_XVIRTUALSCREEN, SM_YVIRTUALSCREEN, SW_HIDE, SW_MINIMIZE, SW_RESTORE,
    SW_SHOW, SW_SHOWNA, SWP_FRAMECHANGED, SWP_NOACTIVATE, SWP_NOMOVE, SWP_NOSIZE, SWP_NOZORDER,
    SetCursor, SetForegroundWindow, SetLayeredWindowAttributes, SetTimer, SetWindowLongPtrW,
    SetWindowPos, SetWindowsHookExW, ShowWindow, TranslateMessage, UnhookWindowsHookEx,
    UnregisterClassW, WH_KEYBOARD_LL, WH_MOUSE_LL, WM_APP, WM_CANCELMODE, WM_CLOSE, WM_DESTROY,
    WM_ERASEBKGND, WM_KEYDOWN, WM_LBUTTONDOWN, WM_LBUTTONUP, WM_MOUSEMOVE, WM_PAINT,
    WM_RBUTTONDOWN, WM_RBUTTONUP, WM_SETCURSOR, WM_TIMER, WNDCLASSEXW, WS_EX_LAYERED,
    WS_EX_NOACTIVATE, WS_EX_TOOLWINDOW, WS_EX_TOPMOST, WS_EX_TRANSPARENT, WS_POPUP,
    WindowFromPoint,
};
use windows::core::{BOOL, HSTRING, PCWSTR, PWSTR, w};

use crate::drag_drop::{
    DropLocateAction, ForceCleanPrefillPrompt, UiLocateInstruction, dispatch_locate_path,
};

/// 命中任务栏或系统托盘区域时的引导提示文本。
pub const TASKBAR_TRAY_HINT_MSG: &str =
    "未能从任务栏/系统托盘图标直接定位进程，请将准星拖放到该软件的主窗口或弹窗上。";

/// 命中本工具自身窗口时的阻断提示文本。
pub const SELF_PROCESS_BLOCKED_MSG: &str = "目标为 Fast Uninstaller 自身窗口，已跳过操作";

/// 命中 Windows 资源管理器（`explorer.exe`）时的阻断提示文本。
pub const EXPLORER_BLOCKED_MSG: &str =
    "目标为 Windows 资源管理器（explorer.exe），不允许卸载或强行结束";

/// 命中系统关键进程时的阻断提示文本。
pub const CRITICAL_PROCESS_BLOCKED_MSG: &str = "目标为系统关键进程，禁止结束进程或强制清理";

/// 用户取消拾取时的状态文案。
pub const HUNTER_CANCELLED_MSG: &str = "已取消猎人模式窗口拾取";

/// 准星位置未检测到任何有效窗口时的提示文案。
pub const HUNTER_NO_WINDOW_MSG: &str = "未在准星位置检测到有效窗口，请将准星放到目标软件的窗口上。";

/// `HunterDialog.result-kind` 常量：无结果 / 空闲 / 已取消。
pub const HUNTER_KIND_NONE: i32 = 0;
/// `HunterDialog.result-kind` 常量：命中已安装列表软件。
pub const HUNTER_KIND_MATCHED_APP: i32 = 1;
/// `HunterDialog.result-kind` 常量：未命中已安装列表，可引导进入强制清理。
pub const HUNTER_KIND_UNMATCHED_FORCE_CLEAN: i32 = 2;
/// `HunterDialog.result-kind` 常量：命中任务栏/系统托盘图标区域提示。
pub const HUNTER_KIND_TASKBAR_HINT: i32 = 3;
/// `HunterDialog.result-kind` 常量：被安全策略阻断（自身 / `explorer.exe` / 系统关键进程）。
pub const HUNTER_KIND_BLOCKED: i32 = 4;
/// `HunterDialog.result-kind` 常量：普通提示信息（未找到窗口或权限不足无法读取路径）。
pub const HUNTER_KIND_INFO: i32 = 5;

const VK_ESCAPE_CODE: usize = 0x1B;
const WM_HUNTER_HOVER: u32 = WM_APP + 0x41;
const WM_HUNTER_LBUTTONDOWN: u32 = WM_APP + 0x42;
const WM_HUNTER_LBUTTONUP: u32 = WM_APP + 0x43;
const WM_HUNTER_CANCEL: u32 = WM_APP + 0x44;
const HOVER_THROTTLE: Duration = Duration::from_millis(25);
const BORDER_THICKNESS_PX: i32 = 3;
const HUNTER_TIMEOUT_TIMER_ID: usize = 0x4855_4E54;

const TASKBAR_TRAY_CLASSES: &[&str] = &[
    "shell_traywnd",
    "shell_secondarytraywnd",
    "traynotifywnd",
    "notifyiconoverflowwindow",
    "topleveloverflowwindow",
    "toplevelwindowforoverflowxamlisland",
    "tasklistthumbnailwnd",
    "mstasklistwclass",
    "mstaskswclass",
    "mstaskswwclass",
    "trayclockwclass",
    "trayshowdesktopbuttonwclass",
    "syspager",
    "traybutton",
];

const PROTECTED_WINDOWS_HOST_EXES: &[&str] = &[
    "applicationframehost.exe",
    "ctfmon.exe",
    "textinputhost.exe",
    "sihost.exe",
    "startmenuexperiencehost.exe",
    "shellexperiencehost.exe",
    "searchhost.exe",
    "searchapp.exe",
    "systemsettings.exe",
    "securityhealthsystray.exe",
    "securityhealthhost.exe",
    "runtimebroker.exe",
    "lockapp.exe",
    "dllhost.exe",
    "conhost.exe",
    "openconsole.exe",
    "searchindexer.exe",
    "svchost.exe",
    "taskhostw.exe",
];

const TOOLHELP_CACHE_TTL: Duration = Duration::from_millis(500);

static OVERLAY_CLASS_SEQ: AtomicU64 = AtomicU64::new(1);
static HUNTER_PICK_ACTIVE: AtomicBool = AtomicBool::new(false);

struct HunterSessionActiveGuard;

impl HunterSessionActiveGuard {
    fn try_acquire() -> Result<Self, String> {
        if HUNTER_PICK_ACTIVE
            .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
            .is_err()
        {
            return Err("猎人模式拾取器已在运行中，请先完成或取消当前拾取".to_owned());
        }
        Ok(Self)
    }
}

impl Drop for HunterSessionActiveGuard {
    fn drop(&mut self) {
        HUNTER_PICK_ACTIVE.store(false, Ordering::Release);
    }
}

fn is_protected_windows_host_exe(exe_path: &Path) -> bool {
    let raw = exe_path.to_string_lossy();
    let trimmed = raw.trim().trim_matches('"');
    if trimmed.is_empty() {
        return false;
    }

    if let Ok(norm) = normalize_path(Path::new(trimmed)) {
        let wl = CoreWhitelist::new_builtin();
        if wl.check_path(&norm).is_some() {
            return true;
        }
    }

    let normalized = trimmed
        .replace('/', "\\")
        .strip_prefix(r"\\?\")
        .unwrap_or(trimmed)
        .to_ascii_lowercase();
    let sys_root = std::env::var("SystemRoot")
        .unwrap_or_else(|_| r"C:\Windows".to_owned())
        .trim_end_matches('\\')
        .to_ascii_lowercase();
    let sys_prefix = format!("{sys_root}\\");
    if !normalized.starts_with(&sys_prefix) {
        return false;
    }
    let rel = &normalized[sys_prefix.len()..];
    if rel.starts_with(r"systemapps\") || rel.starts_with(r"immersivecontrolpanel\") {
        return true;
    }
    let file_name = normalized.rsplit('\\').next().unwrap_or("");
    PROTECTED_WINDOWS_HOST_EXES.contains(&file_name)
}

thread_local! {
    static ACTIVE_HOOK_CAPTURE_HWND: Cell<isize> = const { Cell::new(0) };
    static HOVER_POST_PENDING: Cell<bool> = const { Cell::new(false) };
    static TOOLHELP_NAME_CACHE: RefCell<Option<(Instant, HashMap<u32, String>)>> = const { RefCell::new(None) };
}

const fn rgb(r: u8, g: u8, b: u8) -> COLORREF {
    COLORREF((r as u32) | ((g as u32) << 8) | ((b as u32) << 16))
}

const COLORKEY_MAGENTA: COLORREF = rgb(255, 0, 255);
const COLOR_ACCENT_GREEN: COLORREF = rgb(34, 197, 94);
const COLOR_ACCENT_AMBER: COLORREF = rgb(245, 158, 11);
const COLOR_ACCENT_RED: COLORREF = rgb(239, 68, 68);
const COLOR_HUD_BG: COLORREF = rgb(24, 24, 27);
const COLOR_HUD_TEXT: COLORREF = rgb(244, 244, 245);
const COLOR_HUD_MUTED: COLORREF = rgb(161, 161, 170);

/// 判断窗口类名是否属于 Windows 任务栏或系统托盘通知区域。
pub fn is_taskbar_or_tray_class(class_name: &str) -> bool {
    let trimmed = class_name.trim();
    if trimmed.is_empty() {
        return false;
    }
    let lower = trimmed.to_ascii_lowercase();
    TASKBAR_TRAY_CLASSES.contains(&lower.as_str())
}

/// 准星坐标命中窗口后的底层 Win32 探测详情。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WindowInspectInfo {
    /// `WindowFromPoint` 命中的原始窗口句柄值（`0` 表示无效）。
    pub hit_hwnd_raw: isize,
    /// 经 `GetAncestor(GA_ROOT)` 解析后的顶层根窗口句柄值。
    pub root_hwnd_raw: isize,
    /// 命中窗口的 Win32 类名。
    pub hit_class_name: String,
    /// 顶层根窗口的 Win32 类名。
    pub root_class_name: String,
    /// 窗口标题（优先根窗口标题，回退命中窗口标题）。
    pub window_title: String,
    /// 根窗口在虚拟屏幕坐标系下的矩形 `(left, top, right, bottom)`。
    pub window_rect: (i32, i32, i32, i32),
    /// 是否命中任务栏或系统托盘通知区域。
    pub is_taskbar_or_tray: bool,
    /// 归属进程 PID。
    pub pid: u32,
    /// 通过受限查询（`PROCESS_QUERY_LIMITED_INFORMATION` + `QueryFullProcessImageNameW`）获得的程序路径。
    pub exe_path: Option<PathBuf>,
    /// 若受限于系统保护或权限不足无法打开进程查询路径，标记为 `true`。
    pub access_denied: bool,
    /// 当 `OpenProcess` 失败时，通过 ToolHelp32 快照回退查询到的可执行文件名。
    pub fallback_process_name: Option<String>,
}

/// 猎人模式目标安全校验与软件匹配分类结果。
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HunterPickStatus {
    /// 用户按 `Esc` 或右键取消拾取。
    Cancelled,
    /// 准星所在坐标未命中任何有效窗口。
    NoWindowFound { message: String },
    /// 准星落在任务栏或系统托盘通知区域，提示用户改拖至软件主窗口或弹窗。
    TaskbarTrayHint { class_name: String, message: String },
    /// 无法打开目标进程或权限不足读取映像路径（且未匹配到已知关键系统进程名）。
    ProcessAccessDenied {
        pid: u32,
        process_name: String,
        window_title: String,
        message: String,
    },
    /// 目标为 Fast Uninstaller 自身窗口。
    SelfProcessBlocked {
        pid: u32,
        exe_path: PathBuf,
        window_title: String,
        message: String,
    },
    /// 目标为 Windows 资源管理器（`explorer.exe`）。
    ExplorerBlocked {
        pid: u32,
        exe_path: PathBuf,
        window_title: String,
        message: String,
    },
    /// 目标为系统关键进程（`csrss.exe`、`dwm.exe`、`winlogon.exe` 等）。
    CriticalProcessBlocked {
        pid: u32,
        exe_path: PathBuf,
        process_name: String,
        window_title: String,
        message: String,
    },
    /// 成功通过 P2-3 最长前缀匹配定位到已安装列表软件。
    MatchedApp {
        pid: u32,
        exe_path: PathBuf,
        window_title: String,
        instruction: UiLocateInstruction,
        /// 命中的软件是否为受保护的系统组件/不可移除组件/白名单核心软件（若是则禁用卸载与结束进程）。
        is_protected_system_app: bool,
        protected_reason: Option<String>,
    },
    /// 未命中已安装列表，引导进入强制清理此程序所在目录。
    UnmatchedForceClean {
        pid: u32,
        exe_path: PathBuf,
        window_title: String,
        prefill: ForceCleanPrefillPrompt,
    },
}

/// 一次猎人模式拾取动作的完整输出记录。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HunterPickOutcome {
    /// 最终松开或确认拾取时的屏幕坐标。
    pub point: Option<(i32, i32)>,
    /// 对应坐标的窗口探测详情（取消或未找到窗口时可能为 `None`）。
    pub inspection: Option<WindowInspectInfo>,
    /// 经安全分类与最长前缀匹配后的处置状态。
    pub status: HunterPickStatus,
}

/// 猎人模式拾取器启动选项。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct HunterPickerOptions {
    /// 可选宿主主窗口 `HWND` 原始整数值（用于在拾取期间自动最小化、结束后恢复）。
    pub owner_hwnd_raw: Option<isize>,
    /// 是否在进入拾取模式前自动最小化主窗口。
    pub minimize_owner: bool,
    /// 是否在拾取结束或取消后自动恢复主窗口。
    pub restore_owner_on_finish: bool,
    /// 若由“按住按钮拖出”触发，设为 `true` 以便直接响应左键松开。
    pub start_in_drag_mode: bool,
    /// 可选超时自动取消毫秒数（生产默认 `None`，供自动化测试防挂起兜底）。
    pub timeout_ms: Option<u64>,
}

impl HunterPickerOptions {
    /// 构造带宿主主窗口自动最小化/恢复行为的默认拾取配置。
    pub fn for_owner(owner_hwnd_raw: Option<isize>) -> Self {
        let has_owner = owner_hwnd_raw.is_some_and(|raw| raw != 0);
        Self {
            owner_hwnd_raw,
            minimize_owner: has_owner,
            restore_owner_on_finish: has_owner,
            start_in_drag_mode: false,
            timeout_ms: None,
        }
    }
}

/// 最小化指定宿主主窗口（供猎人模式开始拾取前让出桌面空间）。
pub fn minimize_owner_window(owner_hwnd_raw: isize) -> bool {
    if owner_hwnd_raw == 0 {
        return false;
    }
    let hwnd = HWND(owner_hwnd_raw as *mut c_void);
    // SAFETY: 仅在校验 `IsWindow` 返回合法句柄后调用 `ShowWindow(SW_MINIMIZE)`。
    unsafe {
        if !IsWindow(Some(hwnd)).as_bool() {
            return false;
        }
        let _ = ShowWindow(hwnd, SW_MINIMIZE);
    }
    true
}

/// 恢复并前置指定宿主主窗口（供猎人模式拾取完成或取消后还原主窗口）。
pub fn restore_owner_window(owner_hwnd_raw: isize) -> bool {
    if owner_hwnd_raw == 0 {
        return false;
    }
    let hwnd = HWND(owner_hwnd_raw as *mut c_void);
    // SAFETY: 仅在校验 `IsWindow` 返回合法句柄后调用 `ShowWindow(SW_RESTORE)` 与 `SetForegroundWindow`。
    unsafe {
        if !IsWindow(Some(hwnd)).as_bool() {
            return false;
        }
        let _ = ShowWindow(hwnd, SW_RESTORE);
        let _ = SetForegroundWindow(hwnd);
    }
    true
}

struct OwnedWin32Handle(HANDLE);

impl OwnedWin32Handle {
    fn from_raw(raw: HANDLE) -> Option<Self> {
        if raw.0.is_null() || raw.0 as isize == -1 {
            None
        } else {
            Some(Self(raw))
        }
    }
}

impl Drop for OwnedWin32Handle {
    fn drop(&mut self) {
        if !self.0.0.is_null() {
            // SAFETY: `self.0` 由 `OpenProcess` 或 `CreateToolhelp32Snapshot` 成功返回，析构时仅释放一次。
            unsafe {
                let _ = CloseHandle(self.0);
            }
        }
    }
}

struct OverlayHitTestBypassGuard {
    transparent_restored: Vec<(isize, isize)>,
    hidden_restored: Vec<isize>,
}

impl OverlayHitTestBypassGuard {
    fn engage(overlay_hwnds: &[isize], check_point: POINT) -> Self {
        let mut guard = Self {
            transparent_restored: Vec::new(),
            hidden_restored: Vec::new(),
        };

        // 第一阶段：对非点击穿透的覆层窗口临时加上 `WS_EX_TRANSPARENT`，避免 `ShowWindow(SW_HIDE)` 引发焦点闪烁。
        for &raw in overlay_hwnds {
            if raw == 0 {
                continue;
            }
            let hwnd = HWND(raw as *mut c_void);
            // SAFETY: 仅对调用方传入且经 `IsWindow` 校验有效的覆层 HWND 读取/切换 `GWL_EXSTYLE`。
            unsafe {
                if !IsWindow(Some(hwnd)).as_bool() || !IsWindowVisible(hwnd).as_bool() {
                    continue;
                }
                let prev_ex = GetWindowLongPtrW(hwnd, GWL_EXSTYLE);
                if (prev_ex & (WS_EX_TRANSPARENT.0 as isize)) == 0 {
                    SetWindowLongPtrW(hwnd, GWL_EXSTYLE, prev_ex | (WS_EX_TRANSPARENT.0 as isize));
                    let _ = SetWindowPos(
                        hwnd,
                        None,
                        0,
                        0,
                        0,
                        0,
                        SWP_NOMOVE | SWP_NOSIZE | SWP_NOZORDER | SWP_NOACTIVATE | SWP_FRAMECHANGED,
                    );
                    guard.transparent_restored.push((raw, prev_ex));
                }
            }
        }

        // 第二阶段：若系统命中测试缓存仍返回覆层本身，退化为极短暂 `SW_HIDE` 并在析构时以 `SW_SHOWNA` 恢复。
        // SAFETY: `WindowFromPoint` 仅读取屏幕坐标下窗口句柄。
        let probe = unsafe { WindowFromPoint(check_point) };
        let probe_raw = probe.0 as isize;
        if probe_raw != 0 && overlay_hwnds.contains(&probe_raw) {
            for &raw in overlay_hwnds {
                if raw == 0 {
                    continue;
                }
                let hwnd = HWND(raw as *mut c_void);
                // SAFETY: 临时隐藏自身覆层以保证 `WindowFromPoint` 穿透至真实目标窗口。
                unsafe {
                    if IsWindow(Some(hwnd)).as_bool() && IsWindowVisible(hwnd).as_bool() {
                        let _ = ShowWindow(hwnd, SW_HIDE);
                        guard.hidden_restored.push(raw);
                    }
                }
            }
        }

        guard
    }
}

impl Drop for OverlayHitTestBypassGuard {
    fn drop(&mut self) {
        for &raw in &self.hidden_restored {
            let hwnd = HWND(raw as *mut c_void);
            // SAFETY: 恢复由本守卫临时隐藏的覆层窗口，`SW_SHOWNA` 不抢占激活焦点。
            unsafe {
                if IsWindow(Some(hwnd)).as_bool() {
                    let _ = ShowWindow(hwnd, SW_SHOWNA);
                }
            }
        }
        for &(raw, prev_ex) in &self.transparent_restored {
            let hwnd = HWND(raw as *mut c_void);
            // SAFETY: 还原覆层窗口原本的 `GWL_EXSTYLE` 并刷新系统命中测试样式缓存。
            unsafe {
                if IsWindow(Some(hwnd)).as_bool() {
                    SetWindowLongPtrW(hwnd, GWL_EXSTYLE, prev_ex);
                    let _ = SetWindowPos(
                        hwnd,
                        None,
                        0,
                        0,
                        0,
                        0,
                        SWP_NOMOVE | SWP_NOSIZE | SWP_NOZORDER | SWP_NOACTIVATE | SWP_FRAMECHANGED,
                    );
                }
            }
        }
    }
}

/// 根据屏幕坐标执行实时窗口与归属进程探测（`WindowFromPoint` -> 任务栏检查 -> `GetAncestor(GA_ROOT)` -> `QueryFullProcessImageNameW`）。
///
/// 对无效坐标、桌面空白点或无权限访问的受保护进程均安全返回而绝不 panic。
pub fn inspect_window_at_point(point: POINT) -> Option<WindowInspectInfo> {
    inspect_window_at_point_excluding(point, &[])
}

/// 与 [`inspect_window_at_point`] 相同，但在调用 `WindowFromPoint` 前临时绕过或隐藏指定的自身覆层窗口句柄。
pub fn inspect_window_at_point_excluding(
    point: POINT,
    overlay_hwnds: &[isize],
) -> Option<WindowInspectInfo> {
    let _bypass_guard = OverlayHitTestBypassGuard::engage(overlay_hwnds, point);

    // SAFETY: `WindowFromPoint` 对任意整数坐标均安全，无窗口时返回空 `HWND`。
    let hit_hwnd = unsafe { WindowFromPoint(point) };
    if hit_hwnd.0.is_null() || overlay_hwnds.contains(&(hit_hwnd.0 as isize)) {
        return None;
    }
    inspect_window_hwnd(hit_hwnd)
}

/// 直接对指定 Win32 窗口句柄执行根宿主回溯、任务栏判定与进程/路径解析。
pub fn inspect_window_hwnd(hit_hwnd: HWND) -> Option<WindowInspectInfo> {
    if hit_hwnd.0.is_null() {
        return None;
    }
    // SAFETY: `hit_hwnd` 非空，先校验是否为当前有效窗口句柄。
    if !unsafe { IsWindow(Some(hit_hwnd)).as_bool() } {
        return None;
    }

    let hit_class_name = read_window_class_name(hit_hwnd);

    // SAFETY: `hit_hwnd` 已校验为有效窗口句柄；`GetAncestor(..., GA_ROOT)` 返回其顶层根窗口或空句柄。
    let root_cand = unsafe { GetAncestor(hit_hwnd, GA_ROOT) };
    // SAFETY: 仅当 `root_cand` 非空时调用 `IsWindow` 验证根窗口有效性。
    let root_is_valid = !root_cand.0.is_null() && unsafe { IsWindow(Some(root_cand)).as_bool() };
    let root_hwnd = if root_is_valid { root_cand } else { hit_hwnd };
    let root_class_name = read_window_class_name(root_hwnd);

    let is_taskbar_or_tray = is_taskbar_or_tray_class(&hit_class_name)
        || is_taskbar_or_tray_class(&root_class_name)
        || has_taskbar_tray_ancestor(hit_hwnd);

    let mut window_title = read_window_text(root_hwnd);
    if window_title.is_empty() && hit_hwnd != root_hwnd {
        window_title = read_window_text(hit_hwnd);
    }

    let window_rect = read_window_rect(root_hwnd)
        .or_else(|| read_window_rect(hit_hwnd))
        .unwrap_or((0, 0, 0, 0));

    let mut pid = 0u32;
    // SAFETY: `root_hwnd` 有效，`&raw mut pid` 指向栈上有效 `u32`。
    unsafe {
        GetWindowThreadProcessId(root_hwnd, Some(&raw mut pid));
    }
    if pid == 0 {
        // SAFETY: 若根窗口未返回 PID，回退查询原始命中子窗口的归属 PID。
        unsafe {
            GetWindowThreadProcessId(hit_hwnd, Some(&raw mut pid));
        }
    }

    let (mut exe_path, mut access_denied) = query_process_image_path_limited(pid);

    // 对 Windows 10/11 UWP 应用（`ApplicationFrameWindow` 由 `ApplicationFrameHost.exe` 托管）：
    // 若顶层根窗口属于 `ApplicationFrameHost.exe`，继续从命中子窗口或 `CoreWindow` 子窗口解析真实 UWP 进程。
    if !is_taskbar_or_tray
        && exe_path
            .as_deref()
            .is_some_and(is_application_frame_host_exe)
        && let Some((uwp_pid, uwp_exe, uwp_denied)) =
            resolve_uwp_hosted_process(hit_hwnd, root_hwnd, pid)
    {
        pid = uwp_pid;
        exe_path = uwp_exe;
        access_denied = uwp_denied;
    }

    let fallback_process_name = if exe_path.is_none() && pid != 0 {
        lookup_process_name_toolhelp(pid)
    } else {
        None
    };

    Some(WindowInspectInfo {
        hit_hwnd_raw: hit_hwnd.0 as isize,
        root_hwnd_raw: root_hwnd.0 as isize,
        hit_class_name,
        root_class_name,
        window_title,
        window_rect,
        is_taskbar_or_tray,
        pid,
        exe_path,
        access_denied,
        fallback_process_name,
    })
}

/// 对目标进程 PID 与可执行文件路径执行猎人模式安全分级与软件匹配。
pub fn classify_hunter_target(
    pid: u32,
    exe_path: &Path,
    current_pid: u32,
    apps: &[InstalledApp],
) -> HunterPickStatus {
    classify_hunter_target_with_title(pid, exe_path, "", current_pid, apps)
}

/// 带窗口标题上下文的猎人模式目标安全分级与软件匹配入口。
pub fn classify_hunter_target_with_title(
    pid: u32,
    exe_path: &Path,
    window_title: &str,
    current_pid: u32,
    apps: &[InstalledApp],
) -> HunterPickStatus {
    if pid == current_pid && current_pid != 0 {
        return HunterPickStatus::SelfProcessBlocked {
            pid,
            exe_path: exe_path.to_path_buf(),
            window_title: window_title.to_owned(),
            message: SELF_PROCESS_BLOCKED_MSG.to_owned(),
        };
    }

    let exe_name = exe_path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("")
        .trim();

    if exe_name.eq_ignore_ascii_case("explorer.exe") {
        return HunterPickStatus::ExplorerBlocked {
            pid,
            exe_path: exe_path.to_path_buf(),
            window_title: window_title.to_owned(),
            message: EXPLORER_BLOCKED_MSG.to_owned(),
        };
    }

    let exe_str = exe_path.to_string_lossy();
    let exe_opt = (!exe_str.trim().is_empty()).then_some(exe_str.as_ref());
    if is_critical_system_process(pid, exe_name, exe_opt) || is_protected_windows_host_exe(exe_path)
    {
        return HunterPickStatus::CriticalProcessBlocked {
            pid,
            exe_path: exe_path.to_path_buf(),
            process_name: if exe_name.is_empty() {
                format!("PID {pid}")
            } else {
                exe_name.to_owned()
            },
            window_title: window_title.to_owned(),
            message: CRITICAL_PROCESS_BLOCKED_MSG.to_owned(),
        };
    }

    match dispatch_locate_path(exe_path, apps) {
        DropLocateAction::LocateExistingApp(instruction) => {
            let protected_reason = apps.get(instruction.app_index).and_then(|app| {
                if app.flags.contains(AppFlags::SYSTEM_COMPONENT)
                    || app.flags.contains(AppFlags::NO_REMOVE)
                    || app.flags.contains(AppFlags::UPDATE_OR_HOTFIX)
                {
                    return Some(format!(
                        "「{}」属于系统组件、系统更新或受系统保护条目，已禁用猎人模式一键卸载与结束进程",
                        app.name
                    ));
                }
                CoreWhitelist::new_builtin()
                    .check_app_metadata(app)
                    .map(|hit| hit.reason)
            });
            let is_protected_system_app = protected_reason.is_some();
            HunterPickStatus::MatchedApp {
                pid,
                exe_path: exe_path.to_path_buf(),
                window_title: window_title.to_owned(),
                instruction,
                is_protected_system_app,
                protected_reason,
            }
        }
        DropLocateAction::PromptForceClean(prefill) => HunterPickStatus::UnmatchedForceClean {
            pid,
            exe_path: exe_path.to_path_buf(),
            window_title: window_title.to_owned(),
            prefill,
        },
    }
}

/// 将 [`inspect_window_at_point`] 产出的窗口探测信息转换为 [`HunterPickStatus`]。
pub fn classify_window_inspection(
    inspection: Option<WindowInspectInfo>,
    current_pid: u32,
    apps: &[InstalledApp],
) -> HunterPickStatus {
    let Some(info) = inspection else {
        return HunterPickStatus::NoWindowFound {
            message: HUNTER_NO_WINDOW_MSG.to_owned(),
        };
    };

    if info.is_taskbar_or_tray {
        let class_name = if !info.hit_class_name.is_empty() {
            info.hit_class_name
        } else {
            info.root_class_name
        };
        return HunterPickStatus::TaskbarTrayHint {
            class_name,
            message: TASKBAR_TRAY_HINT_MSG.to_owned(),
        };
    }

    if let Some(exe_path) = info.exe_path.as_deref() {
        return classify_hunter_target_with_title(
            info.pid,
            exe_path,
            &info.window_title,
            current_pid,
            apps,
        );
    }

    if info.pid == current_pid && current_pid != 0 {
        return HunterPickStatus::SelfProcessBlocked {
            pid: info.pid,
            exe_path: PathBuf::new(),
            window_title: info.window_title,
            message: SELF_PROCESS_BLOCKED_MSG.to_owned(),
        };
    }

    let fallback_name = info
        .fallback_process_name
        .clone()
        .unwrap_or_else(|| format!("PID {}", info.pid));

    if fallback_name.eq_ignore_ascii_case("explorer.exe") {
        return HunterPickStatus::ExplorerBlocked {
            pid: info.pid,
            exe_path: PathBuf::from("explorer.exe"),
            window_title: info.window_title,
            message: EXPLORER_BLOCKED_MSG.to_owned(),
        };
    }

    if is_critical_system_process(info.pid, &fallback_name, None) {
        return HunterPickStatus::CriticalProcessBlocked {
            pid: info.pid,
            exe_path: PathBuf::from(&fallback_name),
            process_name: fallback_name,
            window_title: info.window_title,
            message: CRITICAL_PROCESS_BLOCKED_MSG.to_owned(),
        };
    }

    HunterPickStatus::ProcessAccessDenied {
        pid: info.pid,
        process_name: fallback_name.clone(),
        window_title: info.window_title,
        message: format!(
            "无法读取目标进程「{fallback_name}」(PID={}) 的可执行路径（权限不足或受系统保护），请尝试以管理员身份运行或改用拖放程序文件定位。",
            info.pid
        ),
    }
}

/// 猎人模式目标进程安全结束入口（默认先平滑关闭并等待 3 秒，不盲目强杀）。
///
/// 在执行任何操作前重新校验目标并非自身进程、`explorer.exe` 或受保护系统关键进程。
pub fn end_hunter_target_process(
    pid: u32,
    exe_path: &Path,
) -> Result<EndProcessOutcome, UnlockError> {
    end_hunter_target_process_with_options(pid, exe_path, false, false, None)
}

/// 猎人模式带完整选项的目标进程结束入口（支持强杀确认、`dry_run` 演练与提权 Worker）。
pub fn end_hunter_target_process_with_options(
    pid: u32,
    exe_path: &Path,
    force_kill: bool,
    dry_run: bool,
    client: Option<&ElevatedClient>,
) -> Result<EndProcessOutcome, UnlockError> {
    let current_pid = std::process::id();
    if pid == current_pid {
        return Err(UnlockError::InvalidArgument(
            SELF_PROCESS_BLOCKED_MSG.to_owned(),
        ));
    }

    let exe_name = exe_path
        .file_name()
        .and_then(|n| n.to_str())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or("unknown.exe");

    if exe_name.eq_ignore_ascii_case("explorer.exe") {
        return Err(UnlockError::ProtectedProcess {
            pid,
            name: exe_name.to_owned(),
            reason: EXPLORER_BLOCKED_MSG.to_owned(),
        });
    }

    let exe_str = exe_path.to_string_lossy();
    let exe_opt = (!exe_str.trim().is_empty()).then_some(exe_str.as_ref());
    if is_critical_system_process(pid, exe_name, exe_opt) || is_protected_windows_host_exe(exe_path)
    {
        return Err(UnlockError::CriticalSystemProcessProtected {
            pid,
            name: exe_name.to_owned(),
        });
    }

    // 二次实时进程与 PPL 校验，防止传入伪造路径绕过对真实 explorer / 系统关键进程的保护。
    let safety_info = ensure_process_action_allowed(pid, Some(exe_name), exe_opt)?;
    if safety_info
        .exe_path
        .as_deref()
        .map(Path::new)
        .is_some_and(is_protected_windows_host_exe)
    {
        return Err(UnlockError::CriticalSystemProcessProtected {
            pid,
            name: safety_info.name,
        });
    }
    if safety_info.name.eq_ignore_ascii_case("explorer.exe")
        || safety_info
            .exe_path
            .as_deref()
            .and_then(|p| Path::new(p).file_name())
            .and_then(|n| n.to_str())
            .is_some_and(|n| n.eq_ignore_ascii_case("explorer.exe"))
    {
        return Err(UnlockError::ProtectedProcess {
            pid,
            name: safety_info.name,
            reason: EXPLORER_BLOCKED_MSG.to_owned(),
        });
    }

    let target = ProcessEndTarget {
        pid,
        creation_time: safety_info.creation_time,
        process_name: safety_info.name,
        exe_path: safety_info.exe_path.or_else(|| exe_opt.map(str::to_owned)),
        app_type: LockerAppType::MainWindow,
        service_short_name: None,
    };

    end_process(&target, force_kill, dry_run, client)
}

/// 在当前线程同步启动全屏透明置顶准星拾取器，直到用户确认窗口或取消退出。
pub fn run_hunter_picker(
    apps: &[InstalledApp],
    options: HunterPickerOptions,
) -> Result<HunterPickOutcome, String> {
    run_hunter_picker_with_hook(apps, options, |_| {})
}

/// 启动全屏透明置顶准星拾取器，并在覆层窗口显示与钩子就绪后回调 `on_ready(capture_hwnd_raw)`。
///
/// `run_hunter_picker` 直接复用此入口（传入空回调）；提供给自动化测试安全验证真实 Win32 覆层交互。
pub fn run_hunter_picker_with_hook<F>(
    apps: &[InstalledApp],
    options: HunterPickerOptions,
    on_ready: F,
) -> Result<HunterPickOutcome, String>
where
    F: FnOnce(isize),
{
    // SAFETY: `GetCurrentProcessId` 为无副作用只读系统调用。
    let current_pid = unsafe { GetCurrentProcessId() };

    let owner_minimized = if options.minimize_owner
        && let Some(owner) = options.owner_hwnd_raw
    {
        let minimized = minimize_owner_window(owner);
        if minimized {
            thread::sleep(Duration::from_millis(80));
        }
        minimized
    } else {
        false
    };

    let res = run_overlay_picker_session(
        apps,
        current_pid,
        options.start_in_drag_mode,
        options.timeout_ms,
        on_ready,
    );

    if options.restore_owner_on_finish
        && let Some(owner) = options.owner_hwnd_raw
        && (owner_minimized || owner != 0)
    {
        let _ = restore_owner_window(owner);
    }

    res
}

/// 在独立后台线程启动猎人模式拾取器（不阻塞 Slint 主事件循环），完成后回调 `on_done`。
pub fn spawn_hunter_picker<C>(apps: Vec<InstalledApp>, options: HunterPickerOptions, on_done: C)
where
    C: FnOnce(Result<HunterPickOutcome, String>) + Send + 'static,
{
    let cb_slot = Arc::new(Mutex::new(Some(on_done)));
    let cb_worker = Arc::clone(&cb_slot);
    let spawn_res = thread::Builder::new()
        .name("fu-hunter-picker".to_owned())
        .spawn(move || {
            let result = run_hunter_picker(&apps, options);
            if let Ok(mut guard) = cb_worker.lock()
                && let Some(cb) = guard.take()
            {
                cb(result);
            }
        });
    if let Err(err) = spawn_res
        && let Ok(mut guard) = cb_slot.lock()
        && let Some(cb) = guard.take()
    {
        cb(Err(format!("启动猎人拾取线程失败：{err}")));
    }
}

/// 对应 `crates/app/ui/hunter_dialog.slint` 的不可变 UI 状态快照。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HunterDialogSnapshot {
    pub dialog_open: bool,
    pub is_picking: bool,
    pub is_ending_process: bool,
    pub result_kind: i32,
    pub badge_text: String,
    pub title_text: String,
    pub status_message: String,
    pub pid: i32,
    pub exe_path: String,
    pub target_dir: String,
    pub window_title: String,
    pub matched_source_label: String,
    pub matched_app_name: String,
    pub matched_app_index: i32,
    pub can_locate_and_uninstall: bool,
    pub can_force_clean: bool,
    pub can_open_dir: bool,
    pub can_end_process: bool,
    pub needs_force_kill_confirm: bool,
    pub action_feedback: String,
}

impl Default for HunterDialogSnapshot {
    fn default() -> Self {
        Self {
            dialog_open: false,
            is_picking: false,
            is_ending_process: false,
            result_kind: HUNTER_KIND_NONE,
            badge_text: String::new(),
            title_text: "猎人模式（窗口准星拾取）".to_owned(),
            status_message: String::new(),
            pid: 0,
            exe_path: String::new(),
            target_dir: String::new(),
            window_title: String::new(),
            matched_source_label: String::new(),
            matched_app_name: String::new(),
            matched_app_index: -1,
            can_locate_and_uninstall: false,
            can_force_clean: false,
            can_open_dir: false,
            can_end_process: false,
            needs_force_kill_confirm: false,
            action_feedback: String::new(),
        }
    }
}

/// 猎人模式结果对话框控制器（管理拾取状态、匹配结果、进程结束反馈与动作载荷）。
#[derive(Debug, Clone, Default)]
pub struct HunterController {
    snapshot: HunterDialogSnapshot,
    matched_instruction: Option<UiLocateInstruction>,
    force_clean_prefill: Option<ForceCleanPrefillPrompt>,
    target_pid: Option<u32>,
    target_exe_path: Option<PathBuf>,
    target_dir_path: Option<PathBuf>,
}

impl HunterController {
    /// 创建初始空闲态控制器。
    pub fn new() -> Self {
        Self::default()
    }

    /// 标记进入准星拾取阶段。
    pub fn open_picking(&mut self) -> HunterDialogSnapshot {
        self.matched_instruction = None;
        self.force_clean_prefill = None;
        self.target_pid = None;
        self.target_exe_path = None;
        self.target_dir_path = None;
        self.snapshot = HunterDialogSnapshot {
            dialog_open: false,
            is_picking: true,
            title_text: "猎人模式（窗口准星拾取）".to_owned(),
            badge_text: "拾取中".to_owned(),
            status_message: "请将准星移动到目标窗口并点击/松开左键，按 Esc 或右键取消。".to_owned(),
            ..Default::default()
        };
        self.snapshot.clone()
    }

    /// 应用 [`run_hunter_picker`] / [`spawn_hunter_picker`] 返回的结果。
    pub fn apply_outcome(&mut self, outcome: HunterPickOutcome) -> HunterDialogSnapshot {
        self.matched_instruction = None;
        self.force_clean_prefill = None;
        self.target_pid = None;
        self.target_exe_path = None;
        self.target_dir_path = None;

        match outcome.status {
            HunterPickStatus::Cancelled => {
                self.snapshot = HunterDialogSnapshot {
                    dialog_open: false,
                    is_picking: false,
                    result_kind: HUNTER_KIND_NONE,
                    status_message: HUNTER_CANCELLED_MSG.to_owned(),
                    ..Default::default()
                };
            }
            HunterPickStatus::NoWindowFound { message } => {
                self.snapshot = HunterDialogSnapshot {
                    dialog_open: true,
                    is_picking: false,
                    result_kind: HUNTER_KIND_INFO,
                    badge_text: "未命中窗口".to_owned(),
                    title_text: "猎人模式".to_owned(),
                    status_message: message,
                    ..Default::default()
                };
            }
            HunterPickStatus::TaskbarTrayHint {
                class_name,
                message,
            } => {
                self.snapshot = HunterDialogSnapshot {
                    dialog_open: true,
                    is_picking: false,
                    result_kind: HUNTER_KIND_TASKBAR_HINT,
                    badge_text: "任务栏/托盘区域".to_owned(),
                    title_text: "请改拖至程序窗口".to_owned(),
                    status_message: message,
                    window_title: format!("窗口类：{class_name}"),
                    ..Default::default()
                };
            }
            HunterPickStatus::ProcessAccessDenied {
                pid,
                process_name,
                window_title,
                message,
            } => {
                self.snapshot = HunterDialogSnapshot {
                    dialog_open: true,
                    is_picking: false,
                    result_kind: HUNTER_KIND_INFO,
                    badge_text: "访问受限".to_owned(),
                    title_text: process_name,
                    status_message: message,
                    pid: i32::try_from(pid).unwrap_or(i32::MAX),
                    window_title,
                    ..Default::default()
                };
            }
            HunterPickStatus::SelfProcessBlocked {
                pid,
                exe_path,
                window_title,
                message,
            } => {
                self.snapshot = HunterDialogSnapshot {
                    dialog_open: true,
                    is_picking: false,
                    result_kind: HUNTER_KIND_BLOCKED,
                    badge_text: "自身窗口保护".to_owned(),
                    title_text: "Fast Uninstaller 自身窗口".to_owned(),
                    status_message: message,
                    pid: i32::try_from(pid).unwrap_or(i32::MAX),
                    exe_path: exe_path.display().to_string(),
                    window_title,
                    ..Default::default()
                };
            }
            HunterPickStatus::ExplorerBlocked {
                pid,
                exe_path,
                window_title,
                message,
            } => {
                self.snapshot = HunterDialogSnapshot {
                    dialog_open: true,
                    is_picking: false,
                    result_kind: HUNTER_KIND_BLOCKED,
                    badge_text: "系统外壳保护".to_owned(),
                    title_text: "Windows 资源管理器 (explorer.exe)".to_owned(),
                    status_message: message,
                    pid: i32::try_from(pid).unwrap_or(i32::MAX),
                    exe_path: exe_path.display().to_string(),
                    window_title,
                    ..Default::default()
                };
            }
            HunterPickStatus::CriticalProcessBlocked {
                pid,
                exe_path,
                process_name,
                window_title,
                message,
            } => {
                self.snapshot = HunterDialogSnapshot {
                    dialog_open: true,
                    is_picking: false,
                    result_kind: HUNTER_KIND_BLOCKED,
                    badge_text: "系统关键进程".to_owned(),
                    title_text: format!("系统关键进程 ({process_name})"),
                    status_message: message,
                    pid: i32::try_from(pid).unwrap_or(i32::MAX),
                    exe_path: exe_path.display().to_string(),
                    window_title,
                    ..Default::default()
                };
            }
            HunterPickStatus::MatchedApp {
                pid,
                exe_path,
                window_title,
                instruction,
                is_protected_system_app,
                protected_reason,
            } => {
                let dir = exe_path
                    .parent()
                    .map(Path::to_path_buf)
                    .filter(|p| !p.as_os_str().is_empty())
                    .unwrap_or_else(|| instruction.matched_dir.clone());
                self.target_pid = (!is_protected_system_app).then_some(pid);
                self.target_exe_path = Some(exe_path.clone());
                self.target_dir_path = Some(dir.clone());
                self.matched_instruction = Some(instruction.clone());

                self.snapshot = HunterDialogSnapshot {
                    dialog_open: true,
                    is_picking: false,
                    result_kind: HUNTER_KIND_MATCHED_APP,
                    badge_text: if is_protected_system_app {
                        "系统受保护组件".to_owned()
                    } else {
                        "已定位已安装软件".to_owned()
                    },
                    title_text: instruction.app_name.clone(),
                    status_message: protected_reason.unwrap_or(instruction.status_message),
                    pid: i32::try_from(pid).unwrap_or(i32::MAX),
                    exe_path: exe_path.display().to_string(),
                    target_dir: dir.display().to_string(),
                    window_title,
                    matched_source_label: format!(
                        "{}（{}）",
                        instruction.matched_source_label,
                        instruction.matched_dir.display()
                    ),
                    matched_app_name: instruction.app_name.clone(),
                    matched_app_index: instruction.app_id,
                    can_locate_and_uninstall: !is_protected_system_app,
                    can_force_clean: false,
                    can_open_dir: !dir.as_os_str().is_empty(),
                    can_end_process: pid != 0 && !is_protected_system_app,
                    ..Default::default()
                };
            }
            HunterPickStatus::UnmatchedForceClean {
                pid,
                exe_path,
                window_title,
                prefill,
            } => {
                let dir = exe_path
                    .parent()
                    .map(Path::to_path_buf)
                    .unwrap_or_else(|| prefill.prefill_path.clone());
                let exe_name = exe_path
                    .file_name()
                    .and_then(|n| n.to_str())
                    .unwrap_or("未知程序")
                    .to_owned();
                self.target_pid = Some(pid);
                self.target_exe_path = Some(exe_path.clone());
                self.target_dir_path = Some(dir.clone());
                self.force_clean_prefill = Some(prefill);

                self.snapshot = HunterDialogSnapshot {
                    dialog_open: true,
                    is_picking: false,
                    result_kind: HUNTER_KIND_UNMATCHED_FORCE_CLEAN,
                    badge_text: "未在已安装列表中找到".to_owned(),
                    title_text: exe_name,
                    status_message: "未在已安装列表中找到对应软件，可通过「强制清理此程序所在目录」扫描并清理该程序文件及关联残留。".to_owned(),
                    pid: i32::try_from(pid).unwrap_or(i32::MAX),
                    exe_path: exe_path.display().to_string(),
                    target_dir: dir.display().to_string(),
                    window_title,
                    can_locate_and_uninstall: false,
                    can_force_clean: true,
                    can_open_dir: !dir.as_os_str().is_empty(),
                    can_end_process: pid != 0,
                    ..Default::default()
                };
            }
        }

        self.snapshot.clone()
    }

    /// 记录拾取器启动或执行异常错误。
    pub fn apply_error(&mut self, err: &str) -> HunterDialogSnapshot {
        self.snapshot = HunterDialogSnapshot {
            dialog_open: true,
            is_picking: false,
            result_kind: HUNTER_KIND_INFO,
            badge_text: "拾取失败".to_owned(),
            title_text: "猎人模式错误".to_owned(),
            status_message: err.to_owned(),
            ..Default::default()
        };
        self.snapshot.clone()
    }

    /// 标记开始在后台结束目标进程。
    pub fn mark_ending_process(&mut self, force_kill: bool) -> HunterDialogSnapshot {
        self.snapshot.is_ending_process = true;
        self.snapshot.needs_force_kill_confirm = false;
        self.snapshot.action_feedback = if force_kill {
            "正在强制结束目标进程…".to_owned()
        } else {
            "正在向目标进程发送平滑关闭请求（最多等待 3 秒）…".to_owned()
        };
        self.snapshot.clone()
    }

    /// 应用 [`end_hunter_target_process_with_options`] 的执行结果。
    pub fn apply_end_process_result(
        &mut self,
        result: Result<EndProcessOutcome, UnlockError>,
    ) -> HunterDialogSnapshot {
        self.snapshot.is_ending_process = false;
        match result {
            Ok(outcome) => {
                self.snapshot.action_feedback = outcome.message;
                self.snapshot.needs_force_kill_confirm = outcome.needs_force_confirmation;
                if outcome.exited {
                    self.snapshot.can_end_process = false;
                }
            }
            Err(err) => {
                self.snapshot.needs_force_kill_confirm = false;
                self.snapshot.action_feedback = format!("结束进程失败：{err}");
            }
        }
        self.snapshot.clone()
    }

    /// 关闭猎人模式结果对话框。
    pub fn close(&mut self) -> HunterDialogSnapshot {
        self.snapshot.dialog_open = false;
        self.snapshot.is_picking = false;
        self.snapshot.is_ending_process = false;
        self.snapshot.clone()
    }

    /// 返回当前不可变快照。
    pub fn snapshot(&self) -> HunterDialogSnapshot {
        self.snapshot.clone()
    }

    /// 获取命中的已安装软件 UI 定位指令（若当前结果为 `MatchedApp`）。
    pub fn matched_instruction(&self) -> Option<&UiLocateInstruction> {
        self.matched_instruction.as_ref()
    }

    /// 获取未命中时的强制清理预填载荷（若当前结果为 `UnmatchedForceClean`）。
    pub fn force_clean_prefill(&self) -> Option<&ForceCleanPrefillPrompt> {
        self.force_clean_prefill.as_ref()
    }

    /// 获取供「结束进程」使用的 `(pid, exe_path)`（阻断状态下始终为 `None`）。
    pub fn target_process_for_end(&self) -> Option<(u32, PathBuf)> {
        if !self.snapshot.can_end_process {
            return None;
        }
        Some((self.target_pid?, self.target_exe_path.clone()?))
    }

    /// 获取供「打开目录」使用的目录路径。
    pub fn target_dir_to_open(&self) -> Option<&Path> {
        self.target_dir_path.as_deref()
    }
}

// ============================================================================
// Win32 底层窗口/进程查询辅助函数
// ============================================================================

fn read_window_class_name(hwnd: HWND) -> String {
    let mut buf = [0u16; 256];
    // SAFETY: `hwnd` 经调用前校验非空；`GetClassNameW` 写入长度严格不超过缓冲区容量。
    let len = unsafe { GetClassNameW(hwnd, &mut buf) };
    if len <= 0 {
        return String::new();
    }
    let slice = &buf[..(len as usize).min(buf.len())];
    String::from_utf16_lossy(slice).trim().to_owned()
}

fn read_window_text(hwnd: HWND) -> String {
    let mut buf = [0u16; 512];
    // SAFETY: `hwnd` 有效，`GetWindowTextW` 写入长度不超过缓冲区大小。
    let len = unsafe { GetWindowTextW(hwnd, &mut buf) };
    if len <= 0 {
        return String::new();
    }
    let slice = &buf[..(len as usize).min(buf.len())];
    String::from_utf16_lossy(slice).trim().to_owned()
}

fn read_window_rect(hwnd: HWND) -> Option<(i32, i32, i32, i32)> {
    let mut rc = RECT::default();
    // SAFETY: `hwnd` 有效，`&raw mut rc` 指向有效的栈上 `RECT`。
    unsafe { GetWindowRect(hwnd, &raw mut rc) }.ok()?;
    Some((rc.left, rc.top, rc.right, rc.bottom))
}

fn has_taskbar_tray_ancestor(mut hwnd: HWND) -> bool {
    for _ in 0..16 {
        // SAFETY: `hwnd` 合法，`GetAncestor(..., GA_PARENT)` 返回父窗口或空句柄；非空时再验证 `IsWindow`。
        let parent = unsafe { GetAncestor(hwnd, GA_PARENT) };
        if parent.0.is_null()
            || parent == hwnd
            // SAFETY: 已排除空句柄，检查父窗口句柄有效性。
            || !unsafe { IsWindow(Some(parent)).as_bool() }
        {
            break;
        }
        let cls = read_window_class_name(parent);
        if is_taskbar_or_tray_class(&cls) {
            return true;
        }
        hwnd = parent;
    }
    false
}

fn query_process_image_path_limited(pid: u32) -> (Option<PathBuf>, bool) {
    if pid == 0 || pid == 4 {
        return (None, false);
    }
    // SAFETY: 仅申请 `PROCESS_QUERY_LIMITED_INFORMATION` 权限查询进程可执行路径，并交由 RAII `OwnedWin32Handle` 关闭。
    let open_res = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, pid) };
    let handle = match open_res {
        Ok(raw) => match OwnedWin32Handle::from_raw(raw) {
            Some(h) => h,
            None => return (None, false),
        },
        Err(err) => {
            let denied = err.code() == ERROR_ACCESS_DENIED.to_hresult();
            return (None, denied);
        }
    };

    let mut cap = 1024usize;
    loop {
        let mut buf = vec![0u16; cap];
        let mut len = buf.len() as u32;
        // SAFETY: `handle` 持有有效的 `PROCESS_QUERY_LIMITED_INFORMATION` 进程句柄，`buf` 容量为 `len`。
        match unsafe {
            QueryFullProcessImageNameW(
                handle.0,
                PROCESS_NAME_WIN32,
                PWSTR(buf.as_mut_ptr()),
                &raw mut len,
            )
        } {
            Ok(()) => {
                let actual = (len as usize).min(buf.len());
                if actual == 0 {
                    return (None, false);
                }
                let os_str = OsString::from_wide(&buf[..actual]);
                if os_str.is_empty() {
                    return (None, false);
                }
                return (Some(PathBuf::from(os_str)), false);
            }
            Err(err) if err.code() == ERROR_INSUFFICIENT_BUFFER.to_hresult() && cap < 32_768 => {
                cap *= 2;
            }
            Err(_) => return (None, false),
        }
    }
}

fn lookup_process_name_toolhelp(target_pid: u32) -> Option<String> {
    if target_pid == 0 {
        return Some("System Idle Process".to_owned());
    }
    if target_pid == 4 {
        return Some("System".to_owned());
    }
    TOOLHELP_NAME_CACHE.with(|cache_cell| {
        let mut cache = cache_cell.borrow_mut();
        let needs_refresh = match cache.as_ref() {
            Some((ts, _)) => ts.elapsed() >= TOOLHELP_CACHE_TTL,
            None => true,
        };
        if needs_refresh {
            let mut map = HashMap::new();
            // SAFETY: 创建进程快照，句柄交由 `OwnedWin32Handle` 自动关闭。
            if let Ok(raw_snap) = unsafe { CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0) }
                && let Some(snap) = OwnedWin32Handle::from_raw(raw_snap)
            {
                let mut entry = PROCESSENTRY32W {
                    dwSize: size_of::<PROCESSENTRY32W>() as u32,
                    ..Default::default()
                };
                // SAFETY: `snap.0` 为有效快照句柄且 `entry.dwSize` 已正确初始化。
                if unsafe { Process32FirstW(snap.0, &raw mut entry) }.is_ok() {
                    loop {
                        let end = entry
                            .szExeFile
                            .iter()
                            .position(|&c| c == 0)
                            .unwrap_or(entry.szExeFile.len());
                        let name = String::from_utf16_lossy(&entry.szExeFile[..end])
                            .trim()
                            .to_owned();
                        if !name.is_empty() {
                            map.insert(entry.th32ProcessID, name);
                        }
                        // SAFETY: 枚举下一条系统进程记录。
                        if unsafe { Process32NextW(snap.0, &raw mut entry) }.is_err() {
                            break;
                        }
                    }
                }
            }
            *cache = Some((Instant::now(), map));
        }
        cache
            .as_ref()
            .and_then(|(_, map)| map.get(&target_pid).cloned())
    })
}

fn is_application_frame_host_exe(path: &Path) -> bool {
    path.file_name()
        .and_then(|n| n.to_str())
        .is_some_and(|n| n.eq_ignore_ascii_case("applicationframehost.exe"))
}

fn resolve_uwp_hosted_process(
    hit_hwnd: HWND,
    root_hwnd: HWND,
    host_pid: u32,
) -> Option<(u32, Option<PathBuf>, bool)> {
    // 1) 若 `hit_hwnd` 自身已经由实际 UWP 应用进程持有，直接采用。
    if hit_hwnd != root_hwnd {
        let mut hit_pid = 0u32;
        // SAFETY: `hit_hwnd` 有效，`&raw mut hit_pid` 合法。
        unsafe {
            GetWindowThreadProcessId(hit_hwnd, Some(&raw mut hit_pid));
        }
        if hit_pid != 0 && hit_pid != host_pid {
            let (exe, denied) = query_process_image_path_limited(hit_pid);
            if exe
                .as_deref()
                .is_none_or(|p| !is_application_frame_host_exe(p))
            {
                return Some((hit_pid, exe, denied));
            }
        }
    }

    // 2) 遍历 `ApplicationFrameWindow` 的子窗口查找真实 UWP 宿主子窗口（如 `Windows.UI.Core.CoreWindow`）。
    struct ChildSearch {
        host_pid: u32,
        found_pid: Option<u32>,
    }

    /// # Safety
    /// 由 `EnumChildWindows` 同步枚举回调调用，`lparam` 须指向仍存活的 [`ChildSearch`]。
    unsafe extern "system" fn enum_child_proc(hwnd: HWND, lparam: LPARAM) -> BOOL {
        if lparam.0 == 0 {
            return BOOL(0);
        }
        // SAFETY: `lparam` 指向同步 `EnumChildWindows` 期间栈上存活的 `ChildSearch`。
        let state = unsafe { &mut *(lparam.0 as *mut ChildSearch) };
        let mut child_pid = 0u32;
        // SAFETY: `hwnd` 为系统传入有效子窗口句柄。
        unsafe {
            GetWindowThreadProcessId(hwnd, Some(&raw mut child_pid));
        }
        if child_pid != 0 && child_pid != state.host_pid {
            state.found_pid = Some(child_pid);
            return BOOL(0);
        }
        BOOL(1)
    }

    let mut search = ChildSearch {
        host_pid,
        found_pid: None,
    };
    // SAFETY: `root_hwnd` 有效，`EnumChildWindows` 同步执行完毕才返回。
    unsafe {
        let _ = EnumChildWindows(
            Some(root_hwnd),
            Some(enum_child_proc),
            LPARAM((&raw mut search) as isize),
        );
    }

    let uwp_pid = search.found_pid?;
    let (exe, denied) = query_process_image_path_limited(uwp_pid);
    Some((uwp_pid, exe, denied))
}

// ============================================================================
// 全屏透明置顶准星覆层实现（Win32 双层：点击捕获层 + 透明边框/HUD 渲染层）
// ============================================================================

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum HoverVisualTone {
    Normal,
    Warning,
    Blocked,
}

impl HoverVisualTone {
    fn accent_color(self) -> COLORREF {
        match self {
            Self::Normal => COLOR_ACCENT_GREEN,
            Self::Warning => COLOR_ACCENT_AMBER,
            Self::Blocked => COLOR_ACCENT_RED,
        }
    }
}

struct HoverVisualState {
    target_rect_screen: Option<(i32, i32, i32, i32)>,
    tone: HoverVisualTone,
    headline: String,
    subtitle: String,
    cursor_screen: POINT,
    last_root_hwnd: isize,
}

impl Default for HoverVisualState {
    fn default() -> Self {
        Self {
            target_rect_screen: None,
            tone: HoverVisualTone::Normal,
            headline: "[猎人准星] 移动准星选择目标窗口".to_owned(),
            subtitle: "左键点击/松开确认选择 · 右键或 Esc 取消".to_owned(),
            cursor_screen: POINT { x: 0, y: 0 },
            last_root_hwnd: 0,
        }
    }
}

struct OverlaySessionState<'a> {
    apps: &'a [InstalledApp],
    current_pid: u32,
    virtual_origin: (i32, i32),
    virtual_size: (i32, i32),
    capture_hwnd: HWND,
    highlight_hwnd: HWND,
    cross_cursor: HCURSOR,
    start_in_drag_mode: bool,
    saw_left_down: bool,
    finished: Arc<AtomicBool>,
    last_hover_tick: Option<Instant>,
    hover: HoverVisualState,
    outcome: Option<HunterPickOutcome>,
    hud_font: Option<GdiFontGuard>,
    hud_bold_font: Option<GdiFontGuard>,
}

struct OwnedOverlayState<'a>(*mut OverlaySessionState<'a>);

impl Drop for OwnedOverlayState<'_> {
    fn drop(&mut self) {
        if !self.0.is_null() {
            // SAFETY: `self.0` 由 `Box::into_raw` 创建，且在窗口、钩子与窗口类全部注销后最后释放，绝无悬垂引用。
            unsafe {
                drop(Box::from_raw(self.0));
            }
            self.0 = std::ptr::null_mut();
        }
    }
}

struct GdiFontGuard(HFONT);

impl Drop for GdiFontGuard {
    fn drop(&mut self) {
        if !self.0.0.is_null() {
            // SAFETY: `self.0` 由 `CreateFontW` 分配且仅在此释放一次。
            unsafe {
                let _ = DeleteObject(HGDIOBJ(self.0.0));
            }
        }
    }
}

struct GdiBrushGuard(HBRUSH);

impl Drop for GdiBrushGuard {
    fn drop(&mut self) {
        if !self.0.0.is_null() {
            // SAFETY: `self.0` 由 `CreateSolidBrush` 分配且仅在此释放一次。
            unsafe {
                let _ = DeleteObject(HGDIOBJ(self.0.0));
            }
        }
    }
}

struct WindowClassGuard {
    name: HSTRING,
}

impl WindowClassGuard {
    /// # Safety
    /// 调用方须确保传入的 `wndproc` 签名与生命周期在整个窗口类存在期间有效且不会跨 FFI panic。
    fn register(
        class_name: &str,
        wndproc: unsafe extern "system" fn(HWND, u32, WPARAM, LPARAM) -> LRESULT,
        cursor: HCURSOR,
    ) -> Result<Self, String> {
        let name = HSTRING::from(class_name);
        let wc = WNDCLASSEXW {
            cbSize: size_of::<WNDCLASSEXW>() as u32,
            style: CS_HREDRAW | CS_VREDRAW,
            lpfnWndProc: Some(wndproc),
            hInstance: HINSTANCE::default(),
            hCursor: cursor,
            lpszClassName: PCWSTR(name.as_ptr()),
            ..Default::default()
        };
        // SAFETY: `wc.cbSize` 准确设置，`lpszClassName` 在 `name` 存活期间有效。
        let atom = unsafe { RegisterClassExW(&raw const wc) };
        if atom == 0 {
            return Err(format!("注册 Win32 覆层窗口类 `{class_name}` 失败"));
        }
        Ok(Self { name })
    }
}

impl Drop for WindowClassGuard {
    fn drop(&mut self) {
        // SAFETY: 所有同类的窗口已先销毁，安全注销窗口类。
        unsafe {
            let _ = UnregisterClassW(PCWSTR(self.name.as_ptr()), None);
        }
    }
}

struct WindowGuard(HWND);

impl Drop for WindowGuard {
    fn drop(&mut self) {
        if !self.0.0.is_null() {
            // SAFETY: 仅销毁当前线程创建且仍存在的覆层窗口。
            unsafe {
                if IsWindow(Some(self.0)).as_bool() {
                    let _ = DestroyWindow(self.0);
                }
            }
        }
    }
}

struct HookGuard {
    hook: HHOOK,
    clear_thread_target: bool,
}

impl HookGuard {
    /// # Safety
    /// `proc_fn` 必须为合法的低级钩子过程函数且在钩子卸载前有效（内部捕获 panic 避免跨越 FFI 边界）。
    fn install(
        hook_id: windows::Win32::UI::WindowsAndMessaging::WINDOWS_HOOK_ID,
        proc_fn: unsafe extern "system" fn(i32, WPARAM, LPARAM) -> LRESULT,
    ) -> Option<Self> {
        // SAFETY: 低级全局钩子（`WH_MOUSE_LL`/`WH_KEYBOARD_LL`）在当前线程消息循环运行，
        // 不需要外部 DLL，`dwThreadId = 0`。
        let hook = unsafe { SetWindowsHookExW(hook_id, Some(proc_fn), None, 0) }.ok()?;
        Some(Self {
            hook,
            clear_thread_target: true,
        })
    }
}

impl Drop for HookGuard {
    fn drop(&mut self) {
        if self.clear_thread_target {
            ACTIVE_HOOK_CAPTURE_HWND.with(|c| c.set(0));
        }
        if !self.hook.0.is_null() {
            // SAFETY: `self.hook` 由 `SetWindowsHookExW` 成功返回且仅卸载一次。
            unsafe {
                let _ = UnhookWindowsHookEx(self.hook);
            }
        }
    }
}

struct TimerGuard {
    hwnd: HWND,
    timer_id: usize,
    active: bool,
}

impl TimerGuard {
    fn start(hwnd: HWND, timer_id: usize, timeout_ms: Option<u64>) -> Self {
        let active = if let Some(ms) = timeout_ms {
            let clamped = ms.clamp(1, u32::MAX as u64) as u32;
            // SAFETY: `hwnd` 为当前线程创建的有效窗口，`timer_id` 为唯一标识。
            unsafe { SetTimer(Some(hwnd), timer_id, clamped, None) != 0 }
        } else {
            false
        };
        Self {
            hwnd,
            timer_id,
            active,
        }
    }
}

impl Drop for TimerGuard {
    fn drop(&mut self) {
        if self.active {
            self.active = false;
            // SAFETY: 若窗口仍在生命周期内，停止并清除超时定时器。
            unsafe {
                if IsWindow(Some(self.hwnd)).as_bool() {
                    let _ = KillTimer(Some(self.hwnd), self.timer_id);
                }
            }
        }
    }
}

fn create_hud_font(height: i32, bold: bool) -> Option<GdiFontGuard> {
    let weight = if bold { FW_BOLD.0 as i32 } else { 400 };
    // SAFETY: `CreateFontW` 传入标准系统字体参数与静态 UTF-16 字面量。
    let hfont = unsafe {
        CreateFontW(
            height,
            0,
            0,
            0,
            weight,
            0,
            0,
            0,
            DEFAULT_CHARSET,
            OUT_DEFAULT_PRECIS,
            CLIP_DEFAULT_PRECIS,
            CLEARTYPE_QUALITY,
            (DEFAULT_PITCH.0 as u32) | (FF_DONTCARE.0 as u32),
            w!("Microsoft YaHei UI"),
        )
    };
    if hfont.0.is_null() {
        None
    } else {
        Some(GdiFontGuard(hfont))
    }
}

fn run_overlay_picker_session<F>(
    apps: &[InstalledApp],
    current_pid: u32,
    start_in_drag_mode: bool,
    timeout_ms: Option<u64>,
    on_ready: F,
) -> Result<HunterPickOutcome, String>
where
    F: FnOnce(isize),
{
    let _active_guard = HunterSessionActiveGuard::try_acquire()?;
    // SAFETY: `GetSystemMetrics` 为无前置条件的只读屏幕尺寸查询。
    let (vx, vy, vw, vh) = unsafe {
        (
            GetSystemMetrics(SM_XVIRTUALSCREEN),
            GetSystemMetrics(SM_YVIRTUALSCREEN),
            GetSystemMetrics(SM_CXVIRTUALSCREEN).max(1),
            GetSystemMetrics(SM_CYVIRTUALSCREEN).max(1),
        )
    };

    // SAFETY: 加载系统内置 `IDC_CROSS` 十字准星共享光标（系统光标不需要手动销毁）。
    let cross_cursor = unsafe { LoadCursorW(None, IDC_CROSS) }
        .map_err(|e| format!("加载系统十字准星光标失败：{e}"))?;

    let seq = OVERLAY_CLASS_SEQ.fetch_add(1, Ordering::Relaxed);
    let highlight_cls_name = format!("FastUninstallerHunterHighlight_{seq}");
    let capture_cls_name = format!("FastUninstallerHunterCapture_{seq}");

    let mut initial_pt = POINT {
        x: vx + vw / 2,
        y: vy + vh / 2,
    };
    // SAFETY: 读取初始鼠标位置失败时沿用虚拟屏幕中心兜底。
    let _ = unsafe { GetCursorPos(&raw mut initial_pt) };

    let finished_flag = Arc::new(AtomicBool::new(false));
    let state = Box::new(OverlaySessionState {
        apps,
        current_pid,
        virtual_origin: (vx, vy),
        virtual_size: (vw, vh),
        capture_hwnd: HWND::default(),
        highlight_hwnd: HWND::default(),
        cross_cursor,
        start_in_drag_mode,
        saw_left_down: false,
        finished: Arc::clone(&finished_flag),
        last_hover_tick: None,
        hover: HoverVisualState {
            cursor_screen: initial_pt,
            ..Default::default()
        },
        outcome: None,
        hud_font: create_hud_font(-14, false),
        hud_bold_font: create_hud_font(-15, true),
    });
    let state_raw = Box::into_raw(state);
    // 确保 `OwnedOverlayState` 声明在窗口/窗口类之前（或在它们显式清理后才释放），绝不产生悬垂指针。
    let mut state_owner = OwnedOverlayState(state_raw);

    let highlight_cls =
        WindowClassGuard::register(&highlight_cls_name, highlight_wndproc, cross_cursor)?;
    let capture_cls = WindowClassGuard::register(&capture_cls_name, capture_wndproc, cross_cursor)?;

    // 1) 创建视觉高亮边框 + 状态提示 HUD 覆层（100% 透明色键 + 鼠标穿透 + 不抢焦点）。
    // SAFETY: 参数全部由本函数构建且在销毁后才释放 `highlight_cls`。
    let highlight_hwnd = unsafe {
        CreateWindowExW(
            WS_EX_TOPMOST | WS_EX_TOOLWINDOW | WS_EX_LAYERED | WS_EX_TRANSPARENT | WS_EX_NOACTIVATE,
            PCWSTR(highlight_cls.name.as_ptr()),
            w!("Fast Uninstaller Hunter Highlight"),
            WS_POPUP,
            vx,
            vy,
            vw,
            vh,
            None,
            Some(HMENU::default()),
            None,
            None,
        )
    }
    .map_err(|e| format!("创建猎人模式高亮覆层窗口失败：{e}"))?;
    let highlight_guard = WindowGuard(highlight_hwnd);

    // 2) 创建输入捕获层（极低透明度 `alpha = 1`，全屏承接十字光标与鼠标/Esc 事件）。
    // SAFETY: 参数全部合法，`capture_guard` 在 `state_owner` 与 `capture_cls` 之前析构。
    let capture_hwnd = unsafe {
        CreateWindowExW(
            WS_EX_TOPMOST | WS_EX_TOOLWINDOW | WS_EX_LAYERED,
            PCWSTR(capture_cls.name.as_ptr()),
            w!("Fast Uninstaller Hunter Capture"),
            WS_POPUP,
            vx,
            vy,
            vw,
            vh,
            None,
            Some(HMENU::default()),
            None,
            None,
        )
    }
    .map_err(|e| format!("创建猎人模式输入捕获覆层失败：{e}"))?;
    let capture_guard = WindowGuard(capture_hwnd);

    // SAFETY: 此时消息循环尚未启动，`state_raw` 仅在本函数独占访问。
    unsafe {
        let s = &mut *state_raw;
        s.highlight_hwnd = highlight_hwnd;
        s.capture_hwnd = capture_hwnd;
        refresh_hover_preview(s, initial_pt, true);
    }

    let state_ptr = state_raw as isize;
    // SAFETY: `state_owner` 在两个 `WindowGuard` 与 `HookGuard` 之后才析构；`GWLP_USERDATA` 仅在同线程窗口过程访问。
    unsafe {
        SetWindowLongPtrW(highlight_hwnd, GWLP_USERDATA, state_ptr);
        SetWindowLongPtrW(capture_hwnd, GWLP_USERDATA, state_ptr);
        SetLayeredWindowAttributes(highlight_hwnd, COLORKEY_MAGENTA, 0, LWA_COLORKEY)
            .map_err(|e| format!("设置高亮覆层透明色键失败：{e}"))?;
        SetLayeredWindowAttributes(capture_hwnd, COLORREF(0), 1, LWA_ALPHA)
            .map_err(|e| format!("设置捕获覆层透明度失败：{e}"))?;
    }

    // 绑定线程级低级钩子目标并在显示窗口前初始化就绪状态。
    HOVER_POST_PENDING.with(|p| p.set(false));
    ACTIVE_HOOK_CAPTURE_HWND.with(|c| c.set(capture_hwnd.0 as isize));
    let _kb_hook = HookGuard::install(WH_KEYBOARD_LL, low_level_keyboard_hook);
    let _mouse_hook = HookGuard::install(WH_MOUSE_LL, low_level_mouse_hook);
    let _timer_guard = TimerGuard::start(capture_hwnd, HUNTER_TIMEOUT_TIMER_ID, timeout_ms);

    // SAFETY: 按 Z 序先显示透明捕获层，再以 `SW_SHOWNA` 显示视觉高亮层保证边框与 HUD 位于最顶层。
    unsafe {
        let _ = ShowWindow(capture_hwnd, SW_SHOW);
        let _ = ShowWindow(highlight_hwnd, SW_SHOWNA);
        let _ = SetForegroundWindow(capture_hwnd);
        let _ = SetCursor(Some(cross_cursor));
    }

    on_ready(capture_hwnd.0 as isize);

    // 3) 阻塞运行本线程独立 Win32 消息循环直至选定窗口或取消。
    let mut msg = MSG::default();
    while !finished_flag.load(Ordering::Acquire) {
        // SAFETY: `msg` 指向当前线程栈上有效 `MSG`，循环仅在完成拾取、取消或收到 `WM_QUIT`/异常时结束。
        let ret = unsafe { GetMessageW(&raw mut msg, None, 0, 0) };
        if ret.0 == -1 {
            break;
        }
        if ret.0 == 0 {
            // 若外部宿主投递了 `WM_QUIT`，补投退出码以免吞掉外层退出信号。
            // SAFETY: 透传 `WM_QUIT` 原始退出码。
            unsafe { PostQuitMessage(msg.wParam.0 as i32) };
            break;
        }
        // SAFETY: 将标准 Win32 消息翻译并分发至本线程的窗口过程。
        unsafe {
            let _ = TranslateMessage(&raw const msg);
            let _ = DispatchMessageW(&raw const msg);
        }
    }

    // 显式清空窗口 `GWLP_USERDATA` 后再按顺序销毁钩子、定时器、窗口与窗口类。
    // SAFETY: 此时消息循环已退出，清空 `GWLP_USERDATA` 避免销毁期残留回调访问状态。
    unsafe {
        if IsWindow(Some(capture_hwnd)).as_bool() {
            SetWindowLongPtrW(capture_hwnd, GWLP_USERDATA, 0);
        }
        if IsWindow(Some(highlight_hwnd)).as_bool() {
            SetWindowLongPtrW(highlight_hwnd, GWLP_USERDATA, 0);
        }
    }
    drop(_timer_guard);
    drop(_mouse_hook);
    drop(_kb_hook);
    ACTIVE_HOOK_CAPTURE_HWND.with(|c| c.set(0));
    HOVER_POST_PENDING.with(|p| p.set(false));
    drop(capture_guard);
    drop(highlight_guard);
    drop(capture_cls);
    drop(highlight_cls);

    let outcome = {
        // SAFETY: 所有窗口与钩子已销毁并卸载，`state_owner` 独占拥有该状态指针直到转为 `Box`。
        let mut boxed_state = unsafe { Box::from_raw(state_owner.0) };
        state_owner.0 = std::ptr::null_mut();
        boxed_state.outcome.take().unwrap_or(HunterPickOutcome {
            point: None,
            inspection: None,
            status: HunterPickStatus::Cancelled,
        })
    };

    Ok(outcome)
}

fn current_cursor_or_fallback(fallback: POINT) -> POINT {
    let mut pt = fallback;
    // SAFETY: `&raw mut pt` 指向有效栈变量。
    let _ = unsafe { GetCursorPos(&raw mut pt) };
    pt
}

fn overlay_hwnds_from_state(state: &OverlaySessionState<'_>) -> [isize; 2] {
    [
        state.capture_hwnd.0 as isize,
        state.highlight_hwnd.0 as isize,
    ]
}

fn refresh_hover_preview(state: &mut OverlaySessionState<'_>, pt: POINT, force: bool) {
    if state.finished.load(Ordering::Acquire) {
        return;
    }
    if !force
        && let Some(prev) = state.last_hover_tick
        && prev.elapsed() < HOVER_THROTTLE
    {
        return;
    }
    state.last_hover_tick = Some(Instant::now());

    let excludes = overlay_hwnds_from_state(state);
    let info = inspect_window_at_point_excluding(pt, &excludes);
    let new_root = info.as_ref().map_or(0, |i| i.root_hwnd_raw);

    let hud = build_hover_hud_content(state, info);
    let cursor_moved_far = (state.hover.cursor_screen.x - pt.x).abs() >= 2
        || (state.hover.cursor_screen.y - pt.y).abs() >= 2;
    let content_changed = state.hover.last_root_hwnd != new_root
        || state.hover.target_rect_screen != hud.target_rect_screen
        || state.hover.headline != hud.headline
        || state.hover.tone != hud.tone;

    state.hover.target_rect_screen = hud.target_rect_screen;
    state.hover.tone = hud.tone;
    state.hover.headline = hud.headline;
    state.hover.subtitle = hud.subtitle;
    state.hover.cursor_screen = pt;
    state.hover.last_root_hwnd = new_root;

    if (force || content_changed || cursor_moved_far) && !state.highlight_hwnd.0.is_null() {
        // SAFETY: 校验高亮渲染层窗口仍有效后通知其重绘边框与悬浮提示卡。
        unsafe {
            if IsWindow(Some(state.highlight_hwnd)).as_bool() {
                let _ = InvalidateRect(Some(state.highlight_hwnd), None, false);
            }
        }
    }
}

struct HoverHudContent {
    target_rect_screen: Option<(i32, i32, i32, i32)>,
    tone: HoverVisualTone,
    headline: String,
    subtitle: String,
}

fn build_hover_hud_content(
    state: &OverlaySessionState<'_>,
    info: Option<WindowInspectInfo>,
) -> HoverHudContent {
    let Some(info) = info else {
        return HoverHudContent {
            target_rect_screen: None,
            tone: HoverVisualTone::Warning,
            headline: "[猎人准星] 当前位置无有效窗口".to_owned(),
            subtitle: "移动至软件主窗口或弹窗 · 右键或 Esc 取消".to_owned(),
        };
    };

    let rect = Some(info.window_rect);
    if info.is_taskbar_or_tray {
        return HoverHudContent {
            target_rect_screen: rect,
            tone: HoverVisualTone::Warning,
            headline: "[任务栏/托盘区域] 无法直接定位进程".to_owned(),
            subtitle: "请改拖至该软件主窗口或弹窗 · Esc 取消".to_owned(),
        };
    }

    if info.pid == state.current_pid {
        return HoverHudContent {
            target_rect_screen: rect,
            tone: HoverVisualTone::Blocked,
            headline: "[已保护] Fast Uninstaller 自身窗口".to_owned(),
            subtitle: "目标为自身进程，已禁用操作 · Esc 取消".to_owned(),
        };
    }

    let exe_name = info
        .exe_path
        .as_deref()
        .and_then(|p| p.file_name())
        .and_then(|n| n.to_str())
        .or(info.fallback_process_name.as_deref())
        .unwrap_or("未知进程");

    let exe_str = info
        .exe_path
        .as_ref()
        .map(|p| p.to_string_lossy().into_owned());
    let is_explorer = exe_name.eq_ignore_ascii_case("explorer.exe");
    let is_critical = is_critical_system_process(info.pid, exe_name, exe_str.as_deref())
        || info
            .exe_path
            .as_deref()
            .is_some_and(is_protected_windows_host_exe);

    let tone = if is_explorer || is_critical {
        HoverVisualTone::Blocked
    } else if info.exe_path.is_none() {
        HoverVisualTone::Warning
    } else {
        HoverVisualTone::Normal
    };

    let prefix = if is_explorer {
        "[系统保护] "
    } else if is_critical {
        "[关键进程] "
    } else {
        "[靶心] "
    };

    let headline = format!("{prefix}{exe_name} (PID {})", info.pid);
    let subtitle = if !info.window_title.is_empty() {
        format!("{} · 左键确认 / Esc 取消", info.window_title)
    } else {
        "左键点击/松开确认选择 · 右键或 Esc 取消".to_owned()
    };

    HoverHudContent {
        target_rect_screen: rect,
        tone,
        headline,
        subtitle,
    }
}

fn hide_overlay_windows(state: &OverlaySessionState<'_>) {
    // SAFETY: 在执行最终拾取或取消退出时隐藏两层覆层窗口。
    unsafe {
        if !state.capture_hwnd.0.is_null() && IsWindow(Some(state.capture_hwnd)).as_bool() {
            let _ = ShowWindow(state.capture_hwnd, SW_HIDE);
        }
        if !state.highlight_hwnd.0.is_null() && IsWindow(Some(state.highlight_hwnd)).as_bool() {
            let _ = ShowWindow(state.highlight_hwnd, SW_HIDE);
        }
    }
}

fn complete_cancel(state: &mut OverlaySessionState<'_>) {
    if state.finished.swap(true, Ordering::AcqRel) {
        return;
    }
    hide_overlay_windows(state);
    state.outcome = Some(HunterPickOutcome {
        point: None,
        inspection: None,
        status: HunterPickStatus::Cancelled,
    });
}

fn complete_pick(state: &mut OverlaySessionState<'_>, point: POINT) {
    if state.finished.swap(true, Ordering::AcqRel) {
        return;
    }
    hide_overlay_windows(state);

    let excludes = overlay_hwnds_from_state(state);
    let inspection = inspect_window_at_point_excluding(point, &excludes);
    let status = classify_window_inspection(inspection.clone(), state.current_pid, state.apps);

    state.outcome = Some(HunterPickOutcome {
        point: Some((point.x, point.y)),
        inspection,
        status,
    });
}

/// # Safety
/// 由 Windows 低级键盘钩子机制回调；参数 `ncode`/`wparam`/`lparam` 遵循 `WH_KEYBOARD_LL` ABI 约定。
unsafe extern "system" fn low_level_keyboard_hook(
    ncode: i32,
    wparam: WPARAM,
    lparam: LPARAM,
) -> LRESULT {
    let res = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        if ncode >= 0 && lparam.0 != 0 {
            // SAFETY: 当 `ncode >= 0` 时，Windows 保证 `lparam` 指向有效的 `KBDLLHOOKSTRUCT`。
            let kb = unsafe { &*(lparam.0 as *const KBDLLHOOKSTRUCT) };
            if kb.vkCode as usize == VK_ESCAPE_CODE && wparam.0 as u32 == WM_KEYDOWN {
                let target_raw = ACTIVE_HOOK_CAPTURE_HWND.with(Cell::get);
                if target_raw != 0 {
                    let target = HWND(target_raw as *mut c_void);
                    // SAFETY: 通过异步 `PostMessageW` 通知捕获窗口退出，不在低级钩子中执行耗时逻辑。
                    unsafe {
                        let _ = PostMessageW(Some(target), WM_HUNTER_CANCEL, WPARAM(0), LPARAM(0));
                    }
                }
            }
        }
        // SAFETY: 必须将钩子事件继续传递给下一级钩子链。
        unsafe { CallNextHookEx(None, ncode, wparam, lparam) }
    }));
    res.unwrap_or_else(|_| {
        // SAFETY: 异常兜底透传钩子链，防止 panic 跨越 FFI 边界。
        unsafe { CallNextHookEx(None, ncode, wparam, lparam) }
    })
}

/// # Safety
/// 由 Windows 低级鼠标钩子机制回调；参数 `ncode`/`wparam`/`lparam` 遵循 `WH_MOUSE_LL` ABI 约定。
unsafe extern "system" fn low_level_mouse_hook(
    ncode: i32,
    wparam: WPARAM,
    lparam: LPARAM,
) -> LRESULT {
    let res = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        if ncode >= 0 && lparam.0 != 0 {
            let msg = wparam.0 as u32;
            // SAFETY: 当 `ncode >= 0` 时，`lparam` 指向系统传入的 `MSLLHOOKSTRUCT`。
            let ms = unsafe { &*(lparam.0 as *const MSLLHOOKSTRUCT) };
            let target_raw = ACTIVE_HOOK_CAPTURE_HWND.with(Cell::get);
            if target_raw != 0 {
                let target = HWND(target_raw as *mut c_void);
                let (post_msg, consume_event) = match msg {
                    WM_MOUSEMOVE => {
                        if HOVER_POST_PENDING.with(|p| p.replace(true)) {
                            (None, false)
                        } else {
                            (Some(WM_HUNTER_HOVER), false)
                        }
                    }
                    WM_LBUTTONDOWN => (Some(WM_HUNTER_LBUTTONDOWN), true),
                    WM_LBUTTONUP => (Some(WM_HUNTER_LBUTTONUP), true),
                    WM_RBUTTONDOWN | WM_RBUTTONUP => (Some(WM_HUNTER_CANCEL), true),
                    _ => (None, false),
                };
                if let Some(custom_msg) = post_msg {
                    // SAFETY: 异步投递屏幕坐标（实际逻辑中仍会再调 `GetCursorPos` 保证 DPI 一致）。
                    unsafe {
                        if PostMessageW(
                            Some(target),
                            custom_msg,
                            WPARAM(ms.pt.x as isize as usize),
                            LPARAM(ms.pt.y as isize),
                        )
                        .is_err()
                            && custom_msg == WM_HUNTER_HOVER
                        {
                            HOVER_POST_PENDING.with(|p| p.set(false));
                        }
                    }
                }
                if consume_event {
                    // 吞掉左/右键点击，防止覆层隐藏瞬间发生点击穿透误触底层软件按钮。
                    return LRESULT(1);
                }
            }
        }
        // SAFETY: 立即透传给下一级鼠标钩子。
        unsafe { CallNextHookEx(None, ncode, wparam, lparam) }
    }));
    res.unwrap_or_else(|_| {
        // SAFETY: 异常兜底透传钩子链，绝不跨 FFI 展开 panic。
        unsafe { CallNextHookEx(None, ncode, wparam, lparam) }
    })
}

/// # Safety
/// 由 Win32 窗口消息循环回调，遵守标准 `WNDPROC` ABI 与 `GWLP_USERDATA` 状态约定。
unsafe extern "system" fn capture_wndproc(
    hwnd: HWND,
    msg: u32,
    wparam: WPARAM,
    lparam: LPARAM,
) -> LRESULT {
    let res = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        // SAFETY: `GWLP_USERDATA` 在窗口存活期间由同线程 `run_overlay_picker_session` 设为 `OverlaySessionState` 指针。
        let state_ptr =
            unsafe { GetWindowLongPtrW(hwnd, GWLP_USERDATA) } as *mut OverlaySessionState;
        if state_ptr.is_null() {
            // SAFETY: 状态尚未绑定或正在销毁时透传默认窗口过程。
            return unsafe { DefWindowProcW(hwnd, msg, wparam, lparam) };
        }
        // SAFETY: 指针由 `run_overlay_picker_session` 在栈外堆固定分配且独占在当前 UI/拾取线程内访问。
        let state = unsafe { &mut *state_ptr };

        match msg {
            WM_SETCURSOR => {
                // SAFETY: 强制在整个全屏捕获层上保持十字准星 `IDC_CROSS`。
                unsafe {
                    let _ = SetCursor(Some(state.cross_cursor));
                }
                LRESULT(1)
            }
            WM_ERASEBKGND => LRESULT(1),
            WM_KEYDOWN => {
                if wparam.0 == VK_ESCAPE_CODE {
                    complete_cancel(state);
                    return LRESULT(0);
                }
                // SAFETY: 其余按键透传默认处理。
                unsafe { DefWindowProcW(hwnd, msg, wparam, lparam) }
            }
            WM_MOUSEMOVE | WM_HUNTER_HOVER => {
                if msg == WM_HUNTER_HOVER {
                    HOVER_POST_PENDING.with(|p| p.set(false));
                }
                let pt = current_cursor_or_fallback(state.hover.cursor_screen);
                refresh_hover_preview(state, pt, false);
                LRESULT(0)
            }
            WM_LBUTTONDOWN | WM_HUNTER_LBUTTONDOWN => {
                state.saw_left_down = true;
                let pt = current_cursor_or_fallback(state.hover.cursor_screen);
                refresh_hover_preview(state, pt, true);
                LRESULT(0)
            }
            WM_LBUTTONUP | WM_HUNTER_LBUTTONUP => {
                if state.saw_left_down || state.start_in_drag_mode {
                    let pt = current_cursor_or_fallback(state.hover.cursor_screen);
                    complete_pick(state, pt);
                }
                LRESULT(0)
            }
            WM_RBUTTONDOWN | WM_RBUTTONUP | WM_HUNTER_CANCEL | WM_CANCELMODE | WM_CLOSE => {
                complete_cancel(state);
                LRESULT(0)
            }
            WM_TIMER => {
                if wparam.0 == HUNTER_TIMEOUT_TIMER_ID {
                    complete_cancel(state);
                    return LRESULT(0);
                }
                // SAFETY: 其余定时器消息透传默认处理。
                unsafe { DefWindowProcW(hwnd, msg, wparam, lparam) }
            }
            WM_DESTROY => {
                complete_cancel(state);
                LRESULT(0)
            }
            // SAFETY: 未拦截的窗口消息交由 `DefWindowProcW` 处理。
            _ => unsafe { DefWindowProcW(hwnd, msg, wparam, lparam) },
        }
    }));

    match res {
        Ok(val) => val,
        Err(_) => {
            // SAFETY: 极端情况下捕获 panic 并透传默认过程，避免跨越 FFI 边界。
            unsafe { DefWindowProcW(hwnd, msg, wparam, lparam) }
        }
    }
}

/// # Safety
/// 由 Win32 窗口消息循环回调，遵守标准 `WNDPROC` ABI 与 `GWLP_USERDATA` 状态约定。
unsafe extern "system" fn highlight_wndproc(
    hwnd: HWND,
    msg: u32,
    wparam: WPARAM,
    lparam: LPARAM,
) -> LRESULT {
    let res = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        // SAFETY: 读取同线程绑定的 `OverlaySessionState` 指针。
        let state_ptr =
            unsafe { GetWindowLongPtrW(hwnd, GWLP_USERDATA) } as *mut OverlaySessionState;
        if state_ptr.is_null() {
            // SAFETY: 状态尚未绑定时走默认过程。
            return unsafe { DefWindowProcW(hwnd, msg, wparam, lparam) };
        }
        // SAFETY: 同线程内唯一可变/只读访问，且生命周期严格包裹本窗口。
        let state = unsafe { &*state_ptr };

        match msg {
            WM_ERASEBKGND => LRESULT(1),
            WM_PAINT => {
                paint_highlight_overlay(hwnd, state);
                LRESULT(0)
            }
            WM_DESTROY => LRESULT(0),
            // SAFETY: 其余消息透传默认处理。
            _ => unsafe { DefWindowProcW(hwnd, msg, wparam, lparam) },
        }
    }));

    match res {
        Ok(val) => val,
        Err(_) => {
            // SAFETY: 捕获到 Rust panic 时安全透传默认过程。
            unsafe { DefWindowProcW(hwnd, msg, wparam, lparam) }
        }
    }
}

fn paint_highlight_overlay(hwnd: HWND, state: &OverlaySessionState<'_>) {
    let mut ps = PAINTSTRUCT::default();
    // SAFETY: `hwnd` 有效，`BeginPaint` 与下方 `EndPaint` 严格成对调用。
    let hdc = unsafe { BeginPaint(hwnd, &raw mut ps) };
    if hdc.0.is_null() {
        return;
    }

    let (vx, vy) = state.virtual_origin;
    let (vw, vh) = state.virtual_size;

    // 1) 使用透明色键（品红）填充全屏背景，确保非绘制区完全透出下方桌面窗口。
    if let Some(bg_brush) = create_solid_brush_guard(COLORKEY_MAGENTA) {
        let full_rc = RECT {
            left: 0,
            top: 0,
            right: vw,
            bottom: vh,
        };
        // SAFETY: `hdc` 与 `bg_brush` 有效，`full_rc` 为合法矩形。
        unsafe {
            let _ = FillRect(hdc, &raw const full_rc, bg_brush.0);
        }
    }

    let accent = state.hover.tone.accent_color();

    // 2) 为当前悬停的目标窗口绘制高亮边框（4 条实心矩形条构成，避免 GDI 画笔对齐偏移）。
    if let Some((l, t, r, b)) = state.hover.target_rect_screen {
        let cl = (l - vx).clamp(0, vw - 1);
        let ct = (t - vy).clamp(0, vh - 1);
        let cr = (r - vx).clamp(0, vw);
        let cb = (b - vy).clamp(0, vh);

        if cr - cl >= BORDER_THICKNESS_PX * 2
            && cb - ct >= BORDER_THICKNESS_PX * 2
            && let Some(border_brush) = create_solid_brush_guard(accent)
        {
            let bars = [
                RECT {
                    left: cl,
                    top: ct,
                    right: cr,
                    bottom: (ct + BORDER_THICKNESS_PX).min(cb),
                },
                RECT {
                    left: cl,
                    top: (cb - BORDER_THICKNESS_PX).max(ct),
                    right: cr,
                    bottom: cb,
                },
                RECT {
                    left: cl,
                    top: ct,
                    right: (cl + BORDER_THICKNESS_PX).min(cr),
                    bottom: cb,
                },
                RECT {
                    left: (cr - BORDER_THICKNESS_PX).max(cl),
                    top: ct,
                    right: cr,
                    bottom: cb,
                },
            ];
            for bar in &bars {
                // SAFETY: `hdc` 与 `border_brush` 均在本绘制周期内有效。
                unsafe {
                    let _ = FillRect(hdc, bar, border_brush.0);
                }
            }
        }
    }

    // 3) 在准星旁绘制悬浮状态 HUD 提示卡（自动钳位到虚拟屏幕边界内防止被截断）。
    paint_cursor_hud(hdc, state, accent, vx, vy, vw, vh);

    // SAFETY: 与 `BeginPaint` 配对结束绘制。
    unsafe {
        let _ = EndPaint(hwnd, &raw const ps);
    }
}

fn create_solid_brush_guard(color: COLORREF) -> Option<GdiBrushGuard> {
    // SAFETY: `CreateSolidBrush` 对任意 `COLORREF` 返回新画刷或空句柄，由 `GdiBrushGuard` 释放。
    let br = unsafe { CreateSolidBrush(color) };
    if br.0.is_null() {
        None
    } else {
        Some(GdiBrushGuard(br))
    }
}

fn paint_cursor_hud(
    hdc: HDC,
    state: &OverlaySessionState<'_>,
    accent: COLORREF,
    vx: i32,
    vy: i32,
    vw: i32,
    vh: i32,
) {
    let card_w = 390.min((vw - 16).max(160));
    let card_h = 54;
    let cx = state.hover.cursor_screen.x - vx;
    let cy = state.hover.cursor_screen.y - vy;

    let mut card_x = cx + 20;
    if card_x + card_w > vw - 8 {
        card_x = (cx - card_w - 16).max(8);
    }
    let mut card_y = cy + 24;
    if card_y + card_h > vh - 8 {
        card_y = (cy - card_h - 16).max(8);
    }

    let outer = RECT {
        left: card_x,
        top: card_y,
        right: card_x + card_w,
        bottom: card_y + card_h,
    };
    let inner = RECT {
        left: card_x + 1,
        top: card_y + 1,
        right: card_x + card_w - 1,
        bottom: card_y + card_h - 1,
    };

    if let Some(accent_brush) = create_solid_brush_guard(accent) {
        // SAFETY: 绘制 1px 状态强调外框。
        unsafe {
            let _ = FillRect(hdc, &raw const outer, accent_brush.0);
        }
    }
    if let Some(bg_brush) = create_solid_brush_guard(COLOR_HUD_BG) {
        // SAFETY: 用深色不透明背景填充提示卡，防止 ClearType 文本在透明色键上产生边缘杂色。
        unsafe {
            let _ = FillRect(hdc, &raw const inner, bg_brush.0);
        }
    }

    // SAFETY: 设置透明文字背景模式，并在结束前恢复旧字体。
    let prev_font = unsafe {
        SetBkMode(hdc, TRANSPARENT);
        state
            .hud_bold_font
            .as_ref()
            .map(|f| SelectObject(hdc, HGDIOBJ(f.0.0)))
    };

    let mut title_rc = RECT {
        left: card_x + 10,
        top: card_y + 6,
        right: card_x + card_w - 10,
        bottom: card_y + 27,
    };
    draw_text_utf16(hdc, &state.hover.headline, &mut title_rc, COLOR_HUD_TEXT);

    if let Some(font) = state.hud_font.as_ref() {
        // SAFETY: 切换常规字体绘制第二行窗口标题与操作提示。
        unsafe {
            let _ = SelectObject(hdc, HGDIOBJ(font.0.0));
        }
    }

    let mut sub_rc = RECT {
        left: card_x + 10,
        top: card_y + 27,
        right: card_x + card_w - 10,
        bottom: card_y + 48,
    };
    draw_text_utf16(hdc, &state.hover.subtitle, &mut sub_rc, COLOR_HUD_MUTED);

    if let Some(old) = prev_font
        && !old.0.is_null()
    {
        // SAFETY: 恢复 GDI 设备上下文原有字体对象。
        unsafe {
            let _ = SelectObject(hdc, old);
        }
    }
}

fn draw_text_utf16(hdc: HDC, text: &str, rc: &mut RECT, color: COLORREF) {
    let mut wide: Vec<u16> = text.encode_utf16().collect();
    if wide.is_empty() {
        return;
    }
    let flags = DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS | DT_NOPREFIX;
    // SAFETY: `hdc` 有效，`wide` 为可写 UTF-16 切片（`DT_END_ELLIPSIS` 可能原地截断写入 `...`），`rc` 有效。
    unsafe {
        SetTextColor(hdc, color);
        let _ = DrawTextW(hdc, &mut wide, rc, flags);
    }
}
