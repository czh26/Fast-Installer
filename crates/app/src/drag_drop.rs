//! 桌面拖放（`WM_DROPFILES`）与 `--locate` 命令行定位统一分发模块（P2-3）。
//!
//! ## 架构选型说明：为什么采用 `SetWindowSubclass` + `WM_DROPFILES`？
//!
//! 1. **Slint 1.19 `winit` 默认未暴露原生外部文件拖放完整路径事件**：
//!    本应用桌面界面基于 Slint 1.19，标准 `.slint` 控件树与默认窗口后端不直接把来自资源管理器的
//!    跨进程文件/文件夹拖放完整磁盘路径作为组件回调暴露给上层 Rust 业务逻辑；若强行绕行底层
//!    窗口后端补丁或自 fork 后端会导致升级与维护成本失控。
//! 2. **轻量级 `comctl32!SetWindowSubclass` + `WM_DROPFILES` 不侵入 Slint 内部事件循环**：
//!    使用 `EnumThreadWindows` 在当前 UI 线程精确定位主窗口 `HWND`，调用 `DragAcceptFiles(hwnd, true)`
//!    启用拖放接收，并通过 `SetWindowSubclass` 仅拦截 `WM_DROPFILES` 与 `WM_NCDESTROY`，其余消息全部
//!    透传 `DefSubclassProc`。相较 `SetWindowLongPtrW(GWLP_WNDPROC)` 直接覆盖窗口过程，`SetWindowSubclass`
//!    由系统维护子类链，安全兼容 Slint/winit 内部的 DPI 缩放、输入法、重绘与关闭清理流程，
//!    且无需引入任何额外外部 crate。
//! 3. **天然兼容本应用 `asInvoker`（PLAN §1.1）非提权进程模型与 RAII 资源保护**：
//!    主界面以普通用户权限运行，Windows UIPI 不会屏蔽普通权限资源管理器投递的 `WM_DROPFILES`；
//!    配合 RAII 守卫 `HdropGuard` 在任意控制流下自动调用 `DragFinish(hdrop)`，并通过
//!    `Rc<SubclassState>` + `AtomicBool` 在 `WM_NCDESTROY` 与 `DropTargetRegistration::drop` 之间
//!    协调移除子类与引用计数释放，即使回调内重入释放注册句柄也不会触发悬垂引用或二次释放。

use std::cell::RefCell;
use std::ffi::{OsString, c_void};
use std::os::windows::ffi::OsStringExt;
use std::path::{Path, PathBuf};
use std::rc::Rc;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

use uninstaller_core::force_clean::{LocateMatch, LocateMatchSource, locate_installed_app_by_path};
use uninstaller_core::leftovers::resolve_lnk_target;
use uninstaller_core::model::{AppCategory, InstalledApp};
use windows::Win32::Foundation::{HWND, LPARAM, LRESULT, WPARAM};
use windows::Win32::System::Threading::GetCurrentThreadId;
use windows::Win32::UI::Shell::{
    DefSubclassProc, DragAcceptFiles, DragFinish, DragQueryFileW, HDROP, RemoveWindowSubclass,
    SetWindowSubclass,
};
use windows::Win32::UI::WindowsAndMessaging::{
    EnumThreadWindows, GWL_EXSTYLE, GetClassNameW, GetWindowLongPtrW, GetWindowTextW, IsWindow,
    IsWindowVisible, WM_DROPFILES, WM_NCDESTROY, WS_EX_TOOLWINDOW,
};
use windows::core::BOOL;

/// 当拖入或 `--locate` 传入的路径未命中已安装软件列表时展示的引导文案。
pub const FORCE_CLEAN_NOT_FOUND_PROMPT: &str = "未在已安装列表中找到，是否按此路径强制清理？";

/// 单次 `DragAcceptFiles` / `SetWindowSubclass` 唯一递增子类 ID，避免与其他子类冲突。
static NEXT_SUBCLASS_UID: AtomicUsize = AtomicUsize::new(0x5032_0001);

/// 拖放 / `--locate` 原始输入经过 `.lnk` 解析后的结构。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResolvedDropInput {
    pub raw_path: PathBuf,
    pub resolved_path: PathBuf,
    pub shortcut_path: Option<PathBuf>,
}

/// 命中已安装列表后向主界面下发的统一 UI 定位动作指令。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UiLocateInstruction {
    /// 供主窗口切换的目标分类标签索引（常规应用为 `0`「全部应用」，商店/便携/系统组件等为对应标签以保证行可见）。
    pub category_index: i32,
    /// 该软件在模型中真实所属的分类及其对应标签页索引（与 `app.slint` 标签顺序 0..=5 严格对齐）。
    pub actual_category: AppCategory,
    pub actual_category_index: i32,
    /// 是否切换至「全部应用」视图（当 `actual_category == AppCategory::Apps` 时为 `true`）。
    pub switch_to_all_apps: bool,
    /// 是否清空搜索框文本。
    pub clear_search: bool,
    /// 是否重置全部快捷筛选开关。
    pub clear_quick_filters: bool,
    /// 命中的软件在当前 `apps` 切片中的下标与 Slint `app_id`。
    pub app_index: usize,
    pub app_id: i32,
    pub key_name: String,
    pub app_name: String,
    /// 是否将该软件条目高亮选中并滚动到可视区域。
    pub scroll_to_item: bool,
    /// 是否自动展开右侧详情面板。
    pub open_details_drawer: bool,
    /// 最长前缀匹配的来源（例如 `安装目录（InstallLocation）` / `主图标目录（DisplayIcon）` 等）。
    pub matched_source_label: String,
    /// 最长前缀命中的根目录。
    pub matched_dir: PathBuf,
    /// 经过 `.lnk` 解析后的真实目标路径。
    pub resolved_target: PathBuf,
    /// 若入口为 `.lnk` 快捷方式，记录其路径。
    pub shortcut_path: Option<PathBuf>,
    /// 底部或弹窗可供展示的中文定位结果提示。
    pub status_message: String,
}

/// 未命中已安装列表时，用于唤醒并预填 `ForceCleanDialog` 的数据模型。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ForceCleanPrefillPrompt {
    pub prompt_message: String,
    pub prefill_path: PathBuf,
    pub raw_path: PathBuf,
    pub shortcut_path: Option<PathBuf>,
}

/// 拖放文件或 `--locate` 启动参数解析后的统一动作分发结果。
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DropLocateAction {
    /// 成功通过最长前缀反查命中已安装列表，指示主界面定位并展开详情。
    LocateExistingApp(UiLocateInstruction),
    /// 未在已安装列表中找到，引导用户进入强制清理对话流程。
    PromptForceClean(ForceCleanPrefillPrompt),
}

/// 从命令行参数迭代序列中解析 `--locate "<path>"` 或 `--locate=<path>` 参数。
///
/// 会自动跳过空值并清理包裹路径的多余双引号（如从注册表右键菜单 `%1` 传入时产生的引号）。
pub fn parse_locate_arg<I, S>(args: I) -> Option<PathBuf>
where
    I: IntoIterator<Item = S>,
    S: AsRef<str>,
{
    let mut iter = args.into_iter();
    while let Some(arg) = iter.next() {
        let s = arg.as_ref().trim();
        if s.eq_ignore_ascii_case("--locate") {
            let next = iter.next()?;
            return clean_cli_locate_path(next.as_ref());
        }
        if s.len() > "--locate=".len()
            && let Some((flag, val)) = s.split_once('=')
            && flag.eq_ignore_ascii_case("--locate")
        {
            return clean_cli_locate_path(val);
        }
    }
    None
}

/// 直接读取当前进程启动参数中的 `--locate` 目标路径（自动跳过进程可执行文件名 `argv[0]`）。
pub fn parse_locate_arg_from_env() -> Option<PathBuf> {
    parse_locate_arg(std::env::args().skip(1))
}

fn clean_cli_locate_path(raw: &str) -> Option<PathBuf> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    let unquoted = trimmed
        .strip_prefix('"')
        .and_then(|s| s.strip_suffix('"'))
        .unwrap_or(trimmed)
        .trim();
    if unquoted.is_empty() {
        None
    } else {
        Some(PathBuf::from(unquoted))
    }
}

/// 将外部输入的拖放/`--locate` 路径进行 `.lnk` 快捷方式解引用（若为 `.lnk`）。
pub fn resolve_drop_or_locate_input(raw_path: &Path) -> ResolvedDropInput {
    let is_lnk = raw_path
        .extension()
        .and_then(|e| e.to_str())
        .is_some_and(|e| e.eq_ignore_ascii_case("lnk"));
    if is_lnk && let Ok(Some(target)) = resolve_lnk_target(raw_path) {
        return ResolvedDropInput {
            raw_path: raw_path.to_path_buf(),
            resolved_path: target,
            shortcut_path: Some(raw_path.to_path_buf()),
        };
    }
    ResolvedDropInput {
        raw_path: raw_path.to_path_buf(),
        resolved_path: raw_path.to_path_buf(),
        shortcut_path: None,
    }
}

/// 将 `AppCategory` 映射为主界面顶部标签索引（与 `app.slint` / `main.rs::category_from_index` 严格一致）。
///
/// - `0`: 全部应用 (`Apps`)
/// - `1`: 系统组件 (`SystemComponents`)
/// - `2`: Windows 商店 (`Store`)
/// - `3`: 绿色便携 (`Portable`)
/// - `4`: 隐藏与更新 (`HiddenAndUpdates`)
/// - `5`: 失效条目 (`Broken`)
pub fn category_to_tab_index(category: AppCategory) -> i32 {
    match category {
        AppCategory::Apps => 0,
        AppCategory::SystemComponents => 1,
        AppCategory::Store => 2,
        AppCategory::Portable => 3,
        AppCategory::HiddenAndUpdates => 4,
        AppCategory::Broken => 5,
    }
}

fn locate_source_label(source: LocateMatchSource) -> &'static str {
    match source {
        LocateMatchSource::InstallLocation => "安装目录（InstallLocation）",
        LocateMatchSource::DisplayIconDir => "主图标目录（DisplayIcon）",
        LocateMatchSource::UninstallStringDir => "卸载程序目录（UninstallString）",
        LocateMatchSource::QuietUninstallStringDir => "静默卸载目录（QuietUninstallString）",
    }
}

/// 将核心层 [`LocateMatch`] 转换为供主界面执行的 [`UiLocateInstruction`]。
pub fn locate_match_to_instruction(m: LocateMatch) -> UiLocateInstruction {
    let actual_category = m.app.category();
    let actual_category_index = category_to_tab_index(actual_category);
    let matched_source_label = locate_source_label(m.matched_source).to_owned();
    let status_message = format!(
        "已通过最长前缀定位到软件「{}」（匹配来源：{}）",
        m.app.display_name(),
        matched_source_label
    );

    UiLocateInstruction {
        category_index: actual_category_index,
        actual_category,
        actual_category_index,
        switch_to_all_apps: actual_category == AppCategory::Apps,
        clear_search: true,
        clear_quick_filters: true,
        app_index: m.app_index,
        app_id: i32::try_from(m.app_index).unwrap_or(-1),
        key_name: m.app.key_name.clone(),
        app_name: m.app.display_name().to_owned(),
        scroll_to_item: true,
        open_details_drawer: true,
        matched_source_label,
        matched_dir: m.matched_dir,
        resolved_target: m.resolved_target,
        shortcut_path: m.shortcut_path,
        status_message,
    }
}

fn resolve_and_locate_once(
    raw_path: &Path,
    apps: &[InstalledApp],
) -> (ResolvedDropInput, Option<LocateMatch>) {
    let resolved = resolve_drop_or_locate_input(raw_path);
    let mut matched = locate_installed_app_by_path(&resolved.resolved_path, apps);
    if let Some(ref mut m) = matched
        && m.shortcut_path.is_none()
    {
        m.shortcut_path = resolved.shortcut_path.clone();
    }
    (resolved, matched)
}

fn resolved_to_force_clean_prompt(resolved: ResolvedDropInput) -> DropLocateAction {
    DropLocateAction::PromptForceClean(ForceCleanPrefillPrompt {
        prompt_message: FORCE_CLEAN_NOT_FOUND_PROMPT.to_owned(),
        prefill_path: resolved.resolved_path,
        raw_path: resolved.raw_path,
        shortcut_path: resolved.shortcut_path,
    })
}

/// 统一分发单个路径（适用于拖入单个项目或命令行 `--locate` 参数）。
///
/// - 仅解析 `.lnk` 一次后调用 `locate_installed_app_by_path` 做最长前缀匹配；
/// - 命中时生成 [`UiLocateInstruction`] 指示主界面切至对应标签（常规软件为「全部应用」）、清空搜索与筛选、滚动选中并展开详情；
/// - 未命中时返回 [`ForceCleanPrefillPrompt`]，携带提示 `"未在已安装列表中找到，是否按此路径强制清理？"` 与预填路径。
pub fn dispatch_locate_path(raw_path: &Path, apps: &[InstalledApp]) -> DropLocateAction {
    let (resolved, matched) = resolve_and_locate_once(raw_path, apps);
    if let Some(m) = matched {
        return DropLocateAction::LocateExistingApp(locate_match_to_instruction(m));
    }
    resolved_to_force_clean_prompt(resolved)
}

/// 统一分发一次 `WM_DROPFILES` 投递的多个路径。
///
/// 若批量拖入多个对象中存在命中已安装列表的条目，优先定位命中最深的那一个；
/// 否则使用第一个非空路径引导进入强制清理弹窗。
pub fn dispatch_dropped_paths(
    paths: &[PathBuf],
    apps: &[InstalledApp],
) -> Option<DropLocateAction> {
    let mut best_match: Option<LocateMatch> = None;
    let mut first_resolved: Option<ResolvedDropInput> = None;

    for p in paths {
        if p.as_os_str().is_empty() {
            continue;
        }
        let (resolved, matched) = resolve_and_locate_once(p, apps);
        if first_resolved.is_none() {
            first_resolved = Some(resolved);
        }
        if let Some(m) = matched {
            let take = best_match
                .as_ref()
                .is_none_or(|cur| m.matched_depth > cur.matched_depth);
            if take {
                best_match = Some(m);
            }
        }
    }

    if let Some(m) = best_match {
        return Some(DropLocateAction::LocateExistingApp(
            locate_match_to_instruction(m),
        ));
    }
    first_resolved.map(resolved_to_force_clean_prompt)
}

/// 窗口子类化拖放注册凭证（RAII）：离开作用域时自动撤销子类化并停止接收拖放。
pub struct DropTargetRegistration {
    hwnd_raw: isize,
    uid_subclass: usize,
    state_ptr: usize,
    active: Arc<AtomicBool>,
}

impl DropTargetRegistration {
    /// 获取已挂载拖放处理的主窗口原始句柄整数值（可用于日志/调试）。
    pub fn hwnd_raw(&self) -> isize {
        self.hwnd_raw
    }

    /// 返回当前子类化回调是否仍处于激活状态（窗口销毁或凭证释放后自动变为 `false`）。
    pub fn is_active(&self) -> bool {
        self.active.load(Ordering::Acquire)
    }
}

impl Drop for DropTargetRegistration {
    fn drop(&mut self) {
        if self.active.swap(false, Ordering::AcqRel) {
            let hwnd = HWND(self.hwnd_raw as *mut c_void);
            // SAFETY: `self.active` 原先为 `true` 说明 `WM_NCDESTROY` 尚未回收本注册句柄持有的 `Rc<SubclassState>` 强引用；
            // 若窗口依然存在则先卸载同签名 `drop_files_subclass_proc` 并关闭 `DragAcceptFiles`，再交回唯一注册引用计数。
            unsafe {
                if IsWindow(Some(hwnd)).as_bool() {
                    let _ = RemoveWindowSubclass(
                        hwnd,
                        Some(drop_files_subclass_proc),
                        self.uid_subclass,
                    );
                    DragAcceptFiles(hwnd, false);
                }
                let _ = Rc::from_raw(self.state_ptr as *const SubclassState);
            }
        }
    }
}

struct SubclassState {
    callback: RefCell<Box<dyn FnMut(Vec<PathBuf>) + 'static>>,
    active: Arc<AtomicBool>,
}

struct HdropGuard(HDROP);

impl Drop for HdropGuard {
    fn drop(&mut self) {
        if !self.0.0.is_null() {
            // SAFETY: `self.0` 是 Win32 通过 `WM_DROPFILES` 的 `WPARAM` 传入的有效 `HDROP` 句柄，
            // 在消息处理结束时必须且仅能调用一次 `DragFinish` 释放系统拖放缓冲。
            unsafe {
                DragFinish(self.0);
            }
        }
    }
}

/// 判断枚举到的 Win32 窗口类名是否属于事件循环/输入法/渲染驱动等非应用主窗口辅助类。
fn is_ignored_helper_window_class(class_name: &str) -> bool {
    matches!(
        class_name,
        "Winit Thread Event Target"
            | "ConsoleWindowClass"
            | "IME"
            | "MSCTFIME UI"
            | "tooltips_class32"
            | "NVOpenGLPbuffer"
    )
}

/// 借助 `EnumThreadWindows` 枚举当前 UI 线程，寻找主窗口 `HWND`。
///
/// 会显式过滤 winit 事件目标窗口、IME、OpenGL 离屏占位窗口与控制台窗口等内部辅助类，
/// 优先返回可见且拥有非空标题的顶层应用窗口，其次返回排除辅助类后的首个可见非工具窗口。
pub fn find_main_window_on_current_thread() -> Option<HWND> {
    struct SearchState {
        titled_visible: Option<isize>,
        any_visible: Option<isize>,
        titled_hidden: Option<isize>,
    }

    /// # Safety
    /// 由 `EnumThreadWindows` 同步回调调用，`lparam` 须指向有效的 [`SearchState`]。
    unsafe extern "system" fn enum_proc(hwnd: HWND, lparam: LPARAM) -> BOOL {
        if lparam.0 == 0 {
            return BOOL(0);
        }
        // SAFETY: `lparam` 由本函数栈上的 `&mut SearchState` 传入，在整个同步 `EnumThreadWindows` 调用期间有效。
        let state = unsafe { &mut *(lparam.0 as *mut SearchState) };
        let raw = hwnd.0 as isize;

        let mut cls_buf = [0u16; 128];
        // SAFETY: 传入有效 `hwnd` 与已分配的可写 UTF-16 缓冲区读取窗口类名。
        let cls_len = unsafe { GetClassNameW(hwnd, &mut cls_buf) };
        if cls_len > 0 {
            let cls_name = String::from_utf16_lossy(&cls_buf[..cls_len as usize]);
            if is_ignored_helper_window_class(cls_name.trim()) {
                return BOOL(1);
            }
        }

        let mut title_buf = [0u16; 128];
        // SAFETY: 传入有效 `hwnd` 与已分配的可写 UTF-16 缓冲区。
        let title_len = unsafe { GetWindowTextW(hwnd, &mut title_buf) };

        // SAFETY: `hwnd` 为 `EnumThreadWindows` 传入的当前线程有效窗口句柄。
        let visible = unsafe { IsWindowVisible(hwnd).as_bool() };
        if visible {
            if title_len > 0 {
                state.titled_visible = Some(raw);
                return BOOL(0);
            }
            // SAFETY: 读取扩展样式过滤无标题工具浮窗。
            let ex_style = unsafe { GetWindowLongPtrW(hwnd, GWL_EXSTYLE) } as u32;
            if (ex_style & WS_EX_TOOLWINDOW.0) == 0 && state.any_visible.is_none() {
                state.any_visible = Some(raw);
            }
        } else if title_len > 0 && state.titled_hidden.is_none() {
            state.titled_hidden = Some(raw);
        }
        BOOL(1)
    }

    let mut state = SearchState {
        titled_visible: None,
        any_visible: None,
        titled_hidden: None,
    };
    // SAFETY: `GetCurrentThreadId` 无前置条件；`EnumThreadWindows` 同步调用 `enum_proc`，
    // 传入的 `SearchState` 指针生命周期完全覆盖枚举执行过程。
    unsafe {
        let tid = GetCurrentThreadId();
        let _ = EnumThreadWindows(tid, Some(enum_proc), LPARAM(&mut state as *mut _ as isize));
    }

    state
        .titled_visible
        .or(state.any_visible)
        .or(state.titled_hidden)
        .map(|raw| HWND(raw as *mut c_void))
}

/// 为指定窗口句柄启用 `DragAcceptFiles(true)` 并挂载 `SetWindowSubclass` 拦截 `WM_DROPFILES`。
pub fn install_drop_files_subclass<F>(
    hwnd: HWND,
    on_drop: F,
) -> Result<DropTargetRegistration, String>
where
    F: FnMut(Vec<PathBuf>) + 'static,
{
    if hwnd.0.is_null() {
        return Err("目标窗口句柄无效（空 HWND），无法挂载拖放子类".to_owned());
    }
    // SAFETY: `hwnd` 非空，校验是否为当前存在的合法 Win32 窗口句柄。
    if !unsafe { IsWindow(Some(hwnd)).as_bool() } {
        return Err("目标 HWND 不是有效窗口句柄，无法挂载拖放子类".to_owned());
    }

    let uid_subclass = NEXT_SUBCLASS_UID.fetch_add(1, Ordering::Relaxed);
    let active = Arc::new(AtomicBool::new(true));
    let state = Rc::new(SubclassState {
        callback: RefCell::new(Box::new(on_drop)),
        active: Arc::clone(&active),
    });
    let state_ptr = Rc::into_raw(state) as usize;

    // SAFETY: `hwnd` 为有效窗口；`state_ptr` 为 `Rc::into_raw` 产生的合法共享引用指针，
    // 若 `SetWindowSubclass` 返回失败（`FALSE`），立即用 `Rc::from_raw` 收回并释放。
    let ok = unsafe {
        SetWindowSubclass(
            hwnd,
            Some(drop_files_subclass_proc),
            uid_subclass,
            state_ptr,
        )
    };
    if !ok.as_bool() {
        active.store(false, Ordering::Release);
        // SAFETY: `SetWindowSubclass` 失败时回调未注册，此处回收刚刚转出的唯一强引用。
        unsafe {
            let _ = Rc::from_raw(state_ptr as *const SubclassState);
        }
        return Err(format!(
            "SetWindowSubclass 注册拖放子类失败（HWND={:?}, uid={uid_subclass}）",
            hwnd.0
        ));
    }

    // SAFETY: `hwnd` 已成功挂载拖放子类，调用 `DragAcceptFiles(hwnd, true)` 激活系统拖放投递。
    unsafe {
        DragAcceptFiles(hwnd, true);
    }

    Ok(DropTargetRegistration {
        hwnd_raw: hwnd.0 as isize,
        uid_subclass,
        state_ptr,
        active,
    })
}

/// 在当前线程寻找主窗口并自动挂载 `WM_DROPFILES` 拖放支持（供 `main.rs` 集成调用）。
#[allow(dead_code)]
pub fn install_drop_files_on_current_thread<F>(on_drop: F) -> Result<DropTargetRegistration, String>
where
    F: FnMut(Vec<PathBuf>) + 'static,
{
    let hwnd = find_main_window_on_current_thread()
        .ok_or_else(|| "当前 UI 线程未找到已创建的顶层窗口，无法绑定 WM_DROPFILES".to_owned())?;
    install_drop_files_subclass(hwnd, on_drop)
}

/// # Safety
/// 调用方须确保 `hdrop` 是来自 `WM_DROPFILES` 且尚未调用 `DragFinish` 释放的有效拖放句柄。
unsafe fn extract_paths_from_hdrop(hdrop: HDROP) -> Vec<PathBuf> {
    if hdrop.0.is_null() {
        return Vec::new();
    }
    // SAFETY: `hdrop` 为系统在 `WM_DROPFILES` 中传入的有效 `HDROP`；`ifile = u32::MAX` 用于查询拖入文件总数。
    let count = unsafe { DragQueryFileW(hdrop, u32::MAX, None) };
    if count == 0 || count == u32::MAX {
        return Vec::new();
    }

    let mut out = Vec::with_capacity((count as usize).min(1024));
    for idx in 0..count {
        // SAFETY: 传入 `None` 查询第 `idx` 项所需的 UTF-16 字符数（不含末尾 NUL）。
        let needed = unsafe { DragQueryFileW(hdrop, idx, None) };
        if needed == 0 || needed > 32_768 {
            continue;
        }
        let mut buf = vec![0u16; needed as usize + 1];
        // SAFETY: 缓冲区长度严格等于 `needed + 1`，可完整容纳第 `idx` 条路径及其结尾 NUL。
        let copied = unsafe { DragQueryFileW(hdrop, idx, Some(&mut buf)) };
        if copied > 0 {
            let slice = &buf[..(copied as usize).min(buf.len())];
            let os = OsString::from_wide(slice);
            if !os.is_empty() {
                out.push(PathBuf::from(os));
            }
        }
    }
    out
}

/// # Safety
/// 由 Windows `SetWindowSubclass` 子类化机制回调，`dwrefdata` 为有效的 `Rc<SubclassState>` 原始指针。
unsafe extern "system" fn drop_files_subclass_proc(
    hwnd: HWND,
    umsg: u32,
    wparam: WPARAM,
    lparam: LPARAM,
    uidsubclass: usize,
    dwrefdata: usize,
) -> LRESULT {
    let res = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        if umsg == WM_DROPFILES {
            let hdrop = HDROP(wparam.0 as *mut c_void);
            let _finish_guard = HdropGuard(hdrop);
            // SAFETY: `_finish_guard` 保证离开作用域前必定调用 `DragFinish(hdrop)`；`hdrop` 来自 `WM_DROPFILES`。
            let paths = unsafe { extract_paths_from_hdrop(hdrop) };
            if dwrefdata != 0 && !paths.is_empty() {
                let raw_ptr = dwrefdata as *const SubclassState;
                // SAFETY: 当 `active` 仍为 `true` 时，UI 线程注册表尚持有至少 1 个 `Rc<SubclassState>` 强引用；
                // 先读取一次增量引用保证即使回调内部释放 `DropTargetRegistration` 也不会出现悬垂指针。
                let state = unsafe {
                    Rc::increment_strong_count(raw_ptr);
                    Rc::from_raw(raw_ptr)
                };
                if state.active.load(Ordering::Acquire)
                    && let Ok(mut cb) = state.callback.try_borrow_mut()
                {
                    (cb)(paths);
                }
            }
            return LRESULT(0);
        }

        if umsg == WM_NCDESTROY {
            if dwrefdata != 0 {
                let raw_ptr = dwrefdata as *const SubclassState;
                // SAFETY: 窗口正在销毁，先通过借用读取 `active` 状态；若此前尚未由 `Drop` 回收，
                // 在调用 `DefSubclassProc` 之后再以 `Rc::from_raw` 释放注册表所持有的强引用。
                let should_free = unsafe {
                    let state_ref = &*raw_ptr;
                    state_ref.active.swap(false, Ordering::AcqRel)
                };
                // SAFETY: Win32 `SetWindowSubclass` 契约要求在 `WM_NCDESTROY` 时显式移除自身子类。
                let _ = unsafe {
                    RemoveWindowSubclass(hwnd, Some(drop_files_subclass_proc), uidsubclass)
                };
                // SAFETY: 继续将 `WM_NCDESTROY` 透传给窗口原始过程链。
                let ret = unsafe { DefSubclassProc(hwnd, umsg, wparam, lparam) };
                if should_free {
                    // SAFETY: `should_free` 确保注册表最初的强引用计数最多在此处回收一次。
                    unsafe {
                        let _ = Rc::from_raw(raw_ptr);
                    }
                }
                return ret;
            }
            // SAFETY: 无状态数据时透传默认子类处理。
            return unsafe { DefSubclassProc(hwnd, umsg, wparam, lparam) };
        }

        // SAFETY: 所有其余 Win32 消息按子类链原样透传，不干扰 Slint/winit 事件循环。
        unsafe { DefSubclassProc(hwnd, umsg, wparam, lparam) }
    }));

    match res {
        Ok(val) => val,
        Err(_) => {
            // SAFETY: 极端情况下捕获到 Rust panic 时安全透传默认窗口过程，绝不跨越 FFI 边界展开。
            unsafe { DefSubclassProc(hwnd, umsg, wparam, lparam) }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_locate_arg_handles_both_forms_and_quotes() {
        assert_eq!(
            parse_locate_arg(["app.exe", "--locate", r#""D:\Apps\MyApp\app.exe""#]),
            Some(PathBuf::from(r"D:\Apps\MyApp\app.exe"))
        );
        assert_eq!(
            parse_locate_arg([r"--locate=C:\Program Files\Demo Tool"]),
            Some(PathBuf::from(r"C:\Program Files\Demo Tool"))
        );
        assert_eq!(parse_locate_arg(["app.exe", "--locate", "  "]), None);
        assert_eq!(parse_locate_arg(["app.exe"]), None);
    }

    #[test]
    fn helper_window_classes_are_filtered_out() {
        assert!(is_ignored_helper_window_class("Winit Thread Event Target"));
        assert!(is_ignored_helper_window_class("IME"));
        assert!(is_ignored_helper_window_class("MSCTFIME UI"));
        assert!(is_ignored_helper_window_class("NVOpenGLPbuffer"));
        assert!(is_ignored_helper_window_class("ConsoleWindowClass"));
        assert!(!is_ignored_helper_window_class("Window Class"));
    }
}
