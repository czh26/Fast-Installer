//! 轻量级自启动托盘监控进程（`uninstaller.exe --tray-monitor`）。
//!
//! 设计原则：
//! - **零主界面开销**：在 `main.rs` 创建 Slint `AppWindow`、加载图标缓存和扫描已安装软件前即刻旁路；
//! - **单实例与外部优雅退出**：通过局部命名互斥量（`SingleInstance`）防止重复运行，并监听命名退出事件
//!   使主程序设置开关关闭时能无感终止后台守护进程；
//! - **Win32 原生托盘 + 气泡通知**：使用 `Shell_NotifyIconW` 驻留系统托盘，捕获到新增启动项后弹出
//!   `NIF_INFO` 气泡提示，并在右键托盘菜单提供「保留」「立即禁用」「打开主程序」「退出监控」。

use std::ffi::OsStr;
use std::mem::size_of;
use std::path::Path;
use std::process::Command;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::thread;

use uninstaller_core::ipc::ElevatedClient;
use uninstaller_core::startup::{
    DEFAULT_TRAY_MONITOR_EVENT_NAME, DEFAULT_TRAY_MONITOR_MUTEX_NAME, DetectionActionState,
    StartupDetection, StartupMonitorConfig, StartupMonitorHandle, set_startup_item_enabled,
    start_startup_monitor,
};
use windows::Win32::Foundation::{
    CloseHandle, ERROR_ALREADY_EXISTS, GetLastError, HANDLE, HINSTANCE, HWND, LPARAM, LRESULT,
    POINT, WPARAM,
};
use windows::Win32::Graphics::Gdi::HBRUSH;
use windows::Win32::System::LibraryLoader::GetModuleHandleW;
use windows::Win32::System::Threading::{
    CreateEventW, CreateMutexW, EVENT_MODIFY_STATE, OpenEventW, OpenMutexW, ResetEvent,
    SYNCHRONIZATION_ACCESS_RIGHTS, SetEvent, WaitForSingleObject,
};
use windows::Win32::UI::Shell::{
    NIF_ICON, NIF_INFO, NIF_MESSAGE, NIF_TIP, NIIF_INFO, NIM_ADD, NIM_DELETE, NIM_MODIFY,
    NOTIFYICONDATAW, Shell_NotifyIconW,
};
use windows::Win32::UI::WindowsAndMessaging::{
    AppendMenuW, CW_USEDEFAULT, CreatePopupMenu, CreateWindowExW, DefWindowProcW, DestroyMenu,
    DestroyWindow, DispatchMessageW, GetCursorPos, GetMessageW, HICON, HMENU, IDI_APPLICATION,
    LoadIconW, MF_DISABLED, MF_GRAYED, MF_SEPARATOR, MF_STRING, MSG, PostMessageW, PostQuitMessage,
    RegisterClassExW, RegisterWindowMessageW, SetForegroundWindow, TPM_BOTTOMALIGN,
    TPM_RIGHTBUTTON, TrackPopupMenu, TranslateMessage, WINDOW_EX_STYLE, WM_APP, WM_COMMAND,
    WM_CONTEXTMENU, WM_DESTROY, WM_NULL, WM_RBUTTONUP, WNDCLASSEXW, WS_OVERLAPPEDWINDOW,
};
use windows::core::{HSTRING, PCWSTR};

const WM_TRAYICON: u32 = WM_APP + 101;
const WM_APP_NEW_DETECTION: u32 = WM_APP + 102;
const WM_APP_EXTERNAL_STOP: u32 = WM_APP + 103;
const TRAY_ICON_ID: u32 = 1;

const IDM_OPEN_MAIN: u16 = 1001;
const IDM_EXIT: u16 = 1002;
const IDM_KEEP_BASE: u16 = 2000;
const IDM_DISABLE_BASE: u16 = 3000;
const MAX_MENU_DETECTIONS: usize = 8;

struct TrayRuntimeState {
    hwnd_raw: isize,
    hinstance_raw: isize,
    recent_detections: Vec<StartupDetection>,
    elevated_client: Arc<ElevatedClient>,
}

static TRAY_STATE: OnceLock<Mutex<TrayRuntimeState>> = OnceLock::new();
static TRAY_ICON_ACTIVE: AtomicBool = AtomicBool::new(false);
static WM_TASKBAR_CREATED: OnceLock<u32> = OnceLock::new();

struct TrayIconGuard {
    hwnd: HWND,
}

impl Drop for TrayIconGuard {
    fn drop(&mut self) {
        if TRAY_ICON_ACTIVE.swap(false, Ordering::AcqRel) {
            let nid = base_notify_icon_data(self.hwnd, None);
            // SAFETY: 进程/窗口销毁时注销已注册的托盘图标。
            let _ = unsafe { Shell_NotifyIconW(NIM_DELETE, &nid) };
        }
    }
}

struct MenuGuard(HMENU);

impl Drop for MenuGuard {
    fn drop(&mut self) {
        if !self.0.is_invalid() {
            // SAFETY: 销毁当前临时构建的弹出式 `HMENU`。
            let _ = unsafe { DestroyMenu(self.0) };
        }
    }
}

const WIN32_SYNCHRONIZE: u32 = 0x0010_0000;

struct KernelHandle(HANDLE);

// SAFETY: Win32 内核事件/互斥量句柄可跨线程安全等待、触发与关闭。
unsafe impl Send for KernelHandle {}
// SAFETY: 内部仅保存句柄标识，对内核对象的同步操作由 Windows 内核保障。
unsafe impl Sync for KernelHandle {}

impl KernelHandle {
    fn from_raw(handle: HANDLE) -> Option<Self> {
        if handle.is_invalid() || handle.0.is_null() {
            None
        } else {
            Some(Self(handle))
        }
    }

    fn raw(&self) -> HANDLE {
        self.0
    }
}

impl Drop for KernelHandle {
    fn drop(&mut self) {
        if !self.0.is_invalid() && !self.0.0.is_null() {
            // SAFETY: 句柄在构造时已校验非空与有效，析构时释放内核句柄所有权。
            let _ = unsafe { CloseHandle(self.0) };
        }
    }
}

/// 检查命令行参数是否命中 `--tray-monitor`（区分其它 CLI/GUI 参数）。
pub fn is_tray_monitor_args<I, S>(args: I) -> bool
where
    I: IntoIterator<Item = S>,
    S: AsRef<OsStr>,
{
    args.into_iter().any(|arg| {
        arg.as_ref()
            .to_string_lossy()
            .eq_ignore_ascii_case("--tray-monitor")
    })
}

/// 若命令行包含 `--tray-monitor`，直接运行轻量级 Win32 托盘监控并阻断进入任何 Slint UI。
pub fn maybe_run_from_args<I, S>(args: I) -> Option<Result<(), String>>
where
    I: IntoIterator<Item = S>,
    S: AsRef<OsStr>,
{
    if !is_tray_monitor_args(args) {
        return None;
    }
    Some(run_tray_monitor())
}

/// 确保后台 `--tray-monitor` 进程已拉起；若单实例互斥量已存在则跳过，避免多开。
pub fn ensure_tray_monitor_running(exe_path: &Path) -> Result<bool, String> {
    let mutex_name = HSTRING::from(DEFAULT_TRAY_MONITOR_MUTEX_NAME);
    // SAFETY: 仅查询单实例互斥量是否存在，返回句柄由 `KernelHandle` 释放。
    if let Ok(existing) = unsafe {
        OpenMutexW(
            SYNCHRONIZATION_ACCESS_RIGHTS(WIN32_SYNCHRONIZE),
            false,
            &mutex_name,
        )
    } {
        let _guard = KernelHandle::from_raw(existing);
        return Ok(false);
    }

    // 若上一次退出残留同名手动重置停止事件处于有信号状态，先清除后再拉起
    let event_name = HSTRING::from(DEFAULT_TRAY_MONITOR_EVENT_NAME);
    // SAFETY: 检查已有退出事件并复位（若存在）。
    if let Ok(ev) = unsafe {
        OpenEventW(
            SYNCHRONIZATION_ACCESS_RIGHTS(WIN32_SYNCHRONIZE | EVENT_MODIFY_STATE.0),
            false,
            &event_name,
        )
    } {
        let guard = KernelHandle::from_raw(ev);
        if let Some(g) = guard {
            // SAFETY: 复位已有事件；若本进程权限不足忽略错误（新进程也会执行 ResetEvent）。
            let _ = unsafe { ResetEvent(g.raw()) };
        }
    }

    Command::new(exe_path)
        .arg("--tray-monitor")
        .spawn()
        .map_err(|e| format!("启动后台托盘监控进程失败：{e}"))?;
    Ok(true)
}

/// 向正在运行的 `--tray-monitor` 进程发送命名退出事件使其优雅销毁。
pub fn stop_tray_monitor_process() -> bool {
    let event_name = HSTRING::from(DEFAULT_TRAY_MONITOR_EVENT_NAME);
    // SAFETY: 打开跨进程停止事件（需 `EVENT_MODIFY_STATE` 权限 = `0x0002`）。
    let Ok(raw) = (unsafe { OpenEventW(EVENT_MODIFY_STATE, false, &event_name) }) else {
        return false;
    };
    let Some(ev) = KernelHandle::from_raw(raw) else {
        return false;
    };
    // SAFETY: `ev.raw()` 为有效的本地命名事件句柄。
    unsafe { SetEvent(ev.raw()) }.is_ok()
}

/// 运行轻量级 Win32 托盘消息循环与实时自启动监控线程。
pub fn run_tray_monitor() -> Result<(), String> {
    let mutex_h = HSTRING::from(DEFAULT_TRAY_MONITOR_MUTEX_NAME);
    // SAFETY: 创建单实例互斥量并在本函数退出前由 `KernelHandle` 自动释放。
    let raw_mutex = unsafe { CreateMutexW(None, false, &mutex_h) }
        .map_err(|e| format!("创建托盘单实例互斥量失败：{e}"))?;
    let _mutex_guard = KernelHandle::from_raw(raw_mutex);
    // SAFETY: `GetLastError` 检查是否已存在另一实例。
    if unsafe { GetLastError() } == ERROR_ALREADY_EXISTS {
        return Ok(());
    }

    let stop_event_h = HSTRING::from(DEFAULT_TRAY_MONITOR_EVENT_NAME);
    // SAFETY: 创建跨进程优雅退出事件，启动时主动复位确保不会刚启动即退出。
    let raw_stop_ev = unsafe { CreateEventW(None, true, false, &stop_event_h) }
        .map_err(|e| format!("创建托盘停止事件失败：{e}"))?;
    let stop_event = Arc::new(
        KernelHandle::from_raw(raw_stop_ev)
            .ok_or_else(|| "创建托盘停止事件返回空句柄".to_owned())?,
    );
    // SAFETY: 复位命名事件状态。
    let _ = unsafe { ResetEvent(stop_event.raw()) };

    // SAFETY: 获取当前模块实例句柄用于注册窗口类与加载资源图标。
    let hmodule =
        unsafe { GetModuleHandleW(None) }.map_err(|e| format!("GetModuleHandleW 失败：{e}"))?;
    let hinstance: HINSTANCE = hmodule.into();

    let class_name = HSTRING::from("FastUninstallerTrayMonitorClass");
    let wc = WNDCLASSEXW {
        cbSize: size_of::<WNDCLASSEXW>() as u32,
        lpfnWndProc: Some(tray_wnd_proc),
        hInstance: hinstance,
        hbrBackground: HBRUSH::default(),
        lpszClassName: PCWSTR(class_name.as_ptr()),
        ..Default::default()
    };
    // SAFETY: `wc` 字段完整有效，窗口过程 `tray_wnd_proc` 静态有效。
    let atom = unsafe { RegisterClassExW(&wc) };
    if atom == 0 {
        return Err("RegisterClassExW 注册托盘消息窗口类失败".to_owned());
    }

    let window_title = HSTRING::from("FastUninstaller Tray Monitor");
    // SAFETY: 创建隐藏消息接收窗口（绝不调用 `ShowWindow`），不占用渲染或 Slint 内存。
    let hwnd = unsafe {
        CreateWindowExW(
            WINDOW_EX_STYLE::default(),
            &class_name,
            &window_title,
            WS_OVERLAPPEDWINDOW,
            CW_USEDEFAULT,
            CW_USEDEFAULT,
            0,
            0,
            None,
            None,
            Some(hinstance),
            None,
        )
    }
    .map_err(|e| format!("创建隐藏托盘窗口失败：{e}"))?;

    let tb_name = HSTRING::from("TaskbarCreated");
    // SAFETY: 注册系统 `TaskbarCreated` 广播消息，确保开机阶段 Explorer 晚于托盘启动或 Explorer 重启后可自动恢复托盘图标。
    let wm_tb = unsafe { RegisterWindowMessageW(&tb_name) };
    if wm_tb != 0 {
        let _ = WM_TASKBAR_CREATED.set(wm_tb);
    }

    let _ = TRAY_STATE.set(Mutex::new(TrayRuntimeState {
        hwnd_raw: hwnd.0 as isize,
        hinstance_raw: hinstance.0 as isize,
        recent_detections: Vec::new(),
        elevated_client: Arc::new(ElevatedClient::new()),
    }));

    TRAY_ICON_ACTIVE.store(false, Ordering::Release);
    let _ = try_add_tray_icon(hwnd, hinstance);
    let _tray_guard = TrayIconGuard { hwnd };

    let hwnd_raw = hwnd.0 as isize;
    let monitor_handle: StartupMonitorHandle =
        match start_startup_monitor(StartupMonitorConfig::default(), move |detection| {
            if let Some(lock) = TRAY_STATE.get() {
                let mut st = lock.lock().unwrap_or_else(|e| e.into_inner());
                st.recent_detections.insert(0, detection);
                if st.recent_detections.len() > MAX_MENU_DETECTIONS {
                    st.recent_detections.truncate(MAX_MENU_DETECTIONS);
                }
            }
            let target = HWND(hwnd_raw as *mut core::ffi::c_void);
            // SAFETY: 仅投递无指针附加参数的自定义窗口通知消息。
            let _ =
                unsafe { PostMessageW(Some(target), WM_APP_NEW_DETECTION, WPARAM(0), LPARAM(0)) };
        }) {
            Ok(handle) => handle,
            Err(err) => {
                // SAFETY: 后台监控启动失败时销毁已创建的隐藏窗口避免资源泄露。
                let _ = unsafe { DestroyWindow(hwnd) };
                return Err(format!("启动后台自启动监控线程失败：{err}"));
            }
        };

    // 监听外部关闭事件，确保在设置里关闭监控开关时立即停止
    let stop_ev_clone = Arc::clone(&stop_event);
    let stop_watch = thread::Builder::new()
        .name("fu-tray-stop-watch".to_owned())
        .spawn(move || {
            // SAFETY: 阻塞等待外部停止信号事件。
            let _ = unsafe { WaitForSingleObject(stop_ev_clone.raw(), u32::MAX) };
            let target = HWND(hwnd_raw as *mut core::ffi::c_void);
            // SAFETY: 通知消息循环线程退出。
            let _ =
                unsafe { PostMessageW(Some(target), WM_APP_EXTERNAL_STOP, WPARAM(0), LPARAM(0)) };
        })
        .ok();

    let mut msg = MSG::default();
    // SAFETY: 标准当前线程 Win32 消息循环。
    while unsafe { GetMessageW(&mut msg, None, 0, 0) }.as_bool() {
        // SAFETY: 分发已取得的有效消息结构体。
        unsafe {
            let _ = TranslateMessage(&msg);
            DispatchMessageW(&msg);
        }
    }

    // 确保设置线程能立刻终止 stop_watch 并回收全部监控线程句柄
    // SAFETY: 若循环因用户点击托盘“退出监控”结束，主动触发 `stop_event` 唤醒 stop_watch。
    let _ = unsafe { SetEvent(stop_event.raw()) };
    if let Some(th) = stop_watch {
        let _ = th.join();
    }
    monitor_handle.stop();
    Ok(())
}

fn try_add_tray_icon(hwnd: HWND, hinstance: HINSTANCE) -> bool {
    if TRAY_ICON_ACTIVE.load(Ordering::Acquire) {
        return true;
    }
    let icon = load_app_or_fallback_icon(hinstance);
    let mut nid = base_notify_icon_data(hwnd, Some(icon));
    nid.uFlags = NIF_MESSAGE | NIF_ICON | NIF_TIP;
    write_utf16_fixed(&mut nid.szTip, "极速软件卸载器 - 自启动监控中");

    // SAFETY: 尝试向桌面任务栏通知区域注册托盘图标；若当前无任务栏壳层（如开机竞争期或无桌面会话），返回 false 等待 `TaskbarCreated` 重试。
    let added = unsafe { Shell_NotifyIconW(NIM_ADD, &nid) }.as_bool();
    if added {
        TRAY_ICON_ACTIVE.store(true, Ordering::Release);
    }
    added
}

/// Win32 托盘消息窗口回调。
///
/// # Safety
/// 由 Windows `DispatchMessageW` / `SendMessageW` 按 Win32 `WNDPROC` ABI 调用；
/// `hwnd` 为由本模块创建的有效隐藏消息窗口句柄。
unsafe extern "system" fn tray_wnd_proc(
    hwnd: HWND,
    msg: u32,
    wparam: WPARAM,
    lparam: LPARAM,
) -> LRESULT {
    match msg {
        WM_APP_NEW_DETECTION => {
            if !TRAY_ICON_ACTIVE.load(Ordering::Acquire)
                && let Some(hinst_raw) = TRAY_STATE
                    .get()
                    .map(|l| l.lock().unwrap_or_else(|e| e.into_inner()).hinstance_raw)
            {
                let hinst = HINSTANCE(hinst_raw as *mut core::ffi::c_void);
                let _ = try_add_tray_icon(hwnd, hinst);
            }
            if TRAY_ICON_ACTIVE.load(Ordering::Acquire) {
                show_latest_detection_balloon(hwnd);
            }
            LRESULT(0)
        }
        _ if msg != 0 && WM_TASKBAR_CREATED.get().copied() == Some(msg) => {
            TRAY_ICON_ACTIVE.store(false, Ordering::Release);
            if let Some(hinst_raw) = TRAY_STATE
                .get()
                .map(|l| l.lock().unwrap_or_else(|e| e.into_inner()).hinstance_raw)
            {
                let hinst = HINSTANCE(hinst_raw as *mut core::ffi::c_void);
                let _ = try_add_tray_icon(hwnd, hinst);
            }
            LRESULT(0)
        }
        WM_APP_EXTERNAL_STOP => {
            // SAFETY: 收到外部退出信号，主动销毁隐藏窗口并退出消息循环。
            let _ = unsafe { DestroyWindow(hwnd) };
            LRESULT(0)
        }
        WM_TRAYICON => {
            let event = (lparam.0 as u32) & 0xFFFF;
            if event == WM_RBUTTONUP || event == WM_CONTEXTMENU {
                show_tray_context_menu(hwnd);
            }
            LRESULT(0)
        }
        WM_COMMAND => {
            let cmd_id = (wparam.0 & 0xFFFF) as u16;
            handle_menu_command(hwnd, cmd_id);
            LRESULT(0)
        }
        WM_DESTROY => {
            // SAFETY: 投递 `WM_QUIT` 终止消息循环。
            unsafe { PostQuitMessage(0) };
            LRESULT(0)
        }
        // SAFETY: 其余未处理窗口消息交由 `DefWindowProcW` 默认处置。
        _ => unsafe { DefWindowProcW(hwnd, msg, wparam, lparam) },
    }
}

fn show_latest_detection_balloon(hwnd: HWND) {
    let latest = TRAY_STATE.get().and_then(|lock| {
        lock.lock()
            .unwrap_or_else(|e| e.into_inner())
            .recent_detections
            .first()
            .cloned()
    });
    let Some(det) = latest else {
        return;
    };

    let mut nid = base_notify_icon_data(hwnd, None);
    nid.uFlags = NIF_INFO;
    nid.dwInfoFlags = NIIF_INFO;
    write_utf16_fixed(&mut nid.szInfoTitle, "检测到新增开机启动项");
    let body = format!(
        "{}（{}）\n右键点击托盘图标可选择「保留」或「立即禁用」",
        det.name, det.source_label
    );
    write_utf16_fixed(&mut nid.szInfo, &body);
    // SAFETY: 向已注册的托盘图标推送系统气球通知。
    let _ = unsafe { Shell_NotifyIconW(NIM_MODIFY, &nid) };
}

fn show_tray_context_menu(hwnd: HWND) {
    // SAFETY: 创建临时弹出式菜单。
    let Ok(raw_menu) = (unsafe { CreatePopupMenu() }) else {
        return;
    };
    let menu = MenuGuard(raw_menu);

    let detections = TRAY_STATE
        .get()
        .map(|lock| {
            lock.lock()
                .unwrap_or_else(|e| e.into_inner())
                .recent_detections
                .clone()
        })
        .unwrap_or_default();

    if detections.is_empty() {
        append_menu_text(menu.0, 0, true, "暂无新增开机启动项");
    } else {
        for (idx, det) in detections.iter().take(MAX_MENU_DETECTIONS).enumerate() {
            let status_tag = match det.state {
                DetectionActionState::Pending => "待处理",
                DetectionActionState::Kept => "已保留",
                DetectionActionState::Disabled => "已禁用",
            };
            let title = format!("新增：{} [{}]", det.name, status_tag);
            append_menu_text(menu.0, 0, true, &title);
            if det.state != DetectionActionState::Disabled {
                append_menu_text(
                    menu.0,
                    IDM_KEEP_BASE + idx as u16,
                    false,
                    &format!("  ✓ 保留「{}」", det.name),
                );
                append_menu_text(
                    menu.0,
                    IDM_DISABLE_BASE + idx as u16,
                    false,
                    &format!("  ⛔ 立即禁用「{}」", det.name),
                );
            }
        }
    }

    // SAFETY: 向弹出菜单追加分割线。
    let _ = unsafe { AppendMenuW(menu.0, MF_SEPARATOR, 0, None) };
    append_menu_text(menu.0, IDM_OPEN_MAIN, false, "打开主程序");
    append_menu_text(menu.0, IDM_EXIT, false, "退出自启动监控");

    let mut pt = POINT::default();
    // SAFETY: 获取当前鼠标指针屏幕坐标。
    if unsafe { GetCursorPos(&mut pt) }.is_ok() {
        // SAFETY: 遵循 Win32 规范先将隐藏宿主窗口置前再弹出菜单，并在之后发送 `WM_NULL`。
        unsafe {
            let _ = SetForegroundWindow(hwnd);
            let _ = TrackPopupMenu(
                menu.0,
                TPM_RIGHTBUTTON | TPM_BOTTOMALIGN,
                pt.x,
                pt.y,
                Some(0),
                hwnd,
                None,
            );
            let _ = PostMessageW(Some(hwnd), WM_NULL, WPARAM(0), LPARAM(0));
        }
    }
}

fn append_menu_text(menu: HMENU, id: u16, disabled: bool, text: &str) {
    let text_h = HSTRING::from(text);
    let flags = if disabled {
        MF_STRING | MF_DISABLED | MF_GRAYED
    } else {
        MF_STRING
    };
    // SAFETY: `menu` 为有效 `HMENU`，`text_h` 为存活以 `\0` 结尾宽字符串。
    let _ = unsafe { AppendMenuW(menu, flags, usize::from(id), PCWSTR(text_h.as_ptr())) };
}

fn handle_menu_command(hwnd: HWND, cmd_id: u16) {
    if cmd_id == IDM_EXIT {
        // SAFETY: 关闭托盘监视器隐藏窗口触发退出。
        let _ = unsafe { DestroyWindow(hwnd) };
        return;
    }

    if cmd_id == IDM_OPEN_MAIN {
        if let Ok(exe) = std::env::current_exe() {
            let _ = Command::new(exe).spawn();
        }
        return;
    }

    if (IDM_KEEP_BASE..IDM_KEEP_BASE + MAX_MENU_DETECTIONS as u16).contains(&cmd_id) {
        let idx = (cmd_id - IDM_KEEP_BASE) as usize;
        if let Some(lock) = TRAY_STATE.get() {
            let mut st = lock.lock().unwrap_or_else(|e| e.into_inner());
            if let Some(det) = st.recent_detections.get_mut(idx) {
                det.state = DetectionActionState::Kept;
            }
        }
        return;
    }

    if (IDM_DISABLE_BASE..IDM_DISABLE_BASE + MAX_MENU_DETECTIONS as u16).contains(&cmd_id) {
        let idx = (cmd_id - IDM_DISABLE_BASE) as usize;
        let maybe_req = TRAY_STATE.get().and_then(|lock| {
            let st = lock.lock().unwrap_or_else(|e| e.into_inner());
            st.recent_detections
                .get(idx)
                .map(|d| (d.clone(), Arc::clone(&st.elevated_client)))
        });
        if let Some((det, client)) = maybe_req {
            let hwnd_val = TRAY_STATE
                .get()
                .map(|l| l.lock().unwrap_or_else(|e| e.into_inner()).hwnd_raw)
                .unwrap_or(hwnd.0 as isize);
            let _ = thread::Builder::new()
                .name("fu-tray-disable".to_owned())
                .spawn(move || {
                    let res = set_startup_item_enabled(&det.item, false, false, Some(&client));
                    if let Some(lock) = TRAY_STATE.get() {
                        let mut st = lock.lock().unwrap_or_else(|e| e.into_inner());
                        if res.is_ok()
                            && let Some(item) = st.recent_detections.get_mut(idx)
                        {
                            item.state = DetectionActionState::Disabled;
                        }
                    }
                    let target = HWND(hwnd_val as *mut core::ffi::c_void);
                    // SAFETY: 若后台操作期间托盘隐藏窗口正在销毁，Win32 `Shell_NotifyIconW(NIM_MODIFY)` 将安全返回失败并在此忽略。
                    let mut nid = base_notify_icon_data(target, None);
                    nid.uFlags = NIF_INFO;
                    nid.dwInfoFlags = NIIF_INFO;
                    match res {
                        Ok(out) => {
                            write_utf16_fixed(&mut nid.szInfoTitle, "已禁用新增启动项");
                            write_utf16_fixed(&mut nid.szInfo, &out.message);
                        }
                        Err(err) => {
                            write_utf16_fixed(&mut nid.szInfoTitle, "禁用启动项失败");
                            write_utf16_fixed(&mut nid.szInfo, &err.to_string());
                        }
                    }
                    // SAFETY: `nid` 在栈上有效填充，推送禁用结果系统气球提示并忽略失效窗口导致的错误。
                    let _ = unsafe { Shell_NotifyIconW(NIM_MODIFY, &nid) };
                });
        }
    }
}

fn load_app_or_fallback_icon(hinstance: HINSTANCE) -> HICON {
    // SAFETY: `MAKEINTRESOURCEW(1)` 约定通过低 16 位资源 ID `1` 从当前可执行文件内嵌资源加载图标，Windows API 不会将其解引用为字符串指针。
    unsafe {
        LoadIconW(
            Some(hinstance),
            PCWSTR(std::ptr::without_provenance::<u16>(1)),
        )
    }
    .or_else(|_| {
        // SAFETY: 若内嵌图标加载失败，回退系统内置标准应用程序图标 `IDI_APPLICATION`。
        unsafe { LoadIconW(None, IDI_APPLICATION) }
    })
    .unwrap_or_default()
}

fn base_notify_icon_data(hwnd: HWND, icon: Option<HICON>) -> NOTIFYICONDATAW {
    let mut nid = NOTIFYICONDATAW {
        cbSize: size_of::<NOTIFYICONDATAW>() as u32,
        hWnd: hwnd,
        uID: TRAY_ICON_ID,
        uCallbackMessage: WM_TRAYICON,
        ..Default::default()
    };
    if let Some(ic) = icon {
        nid.hIcon = ic;
    }
    nid
}

fn write_utf16_fixed(dst: &mut [u16], text: &str) {
    dst.fill(0);
    if dst.is_empty() {
        return;
    }
    let max_units = dst.len() - 1;
    for (idx, code_unit) in text.encode_utf16().take(max_units).enumerate() {
        dst[idx] = code_unit;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::ffi::OsString;

    #[test]
    fn recognizes_tray_monitor_cli_flag() {
        assert!(is_tray_monitor_args([OsString::from("--tray-monitor")]));
        assert!(is_tray_monitor_args([OsString::from("--TRAY-MONITOR")]));
        assert!(!is_tray_monitor_args([
            OsString::from("list"),
            OsString::from("--json")
        ]));
        assert!(!is_tray_monitor_args(Vec::<OsString>::new()));
    }
}
