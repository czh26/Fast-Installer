// release 下不弹出控制台窗口；debug 下保留控制台方便看日志
#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

mod batch_ui;
mod cli;
mod drag_drop;
mod enrich_worker;
mod force_clean_ui;
mod hunter;
mod i18n;
mod startup_ui;
mod trace_ui;
mod tray_monitor;
mod undo_ui;
mod unlock_ui;
mod window_chrome;
mod worker;

use std::cell::RefCell;
use std::cmp::Ordering;
use std::collections::HashSet;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::rc::Rc;
use std::sync::atomic::{AtomicBool, Ordering as AtomicOrdering};
use std::sync::{Arc, Mutex};
use std::time::{Instant, SystemTime, UNIX_EPOCH};

use enrich_worker::{
    EnrichBatch, EnrichScheduler, format_dir_size_bytes, icon_pixels_to_slint_image,
};
use slint::{Image, Model, ModelRc, SharedString, VecModel};
use uninstaller_core::cache::IconPixels;
use uninstaller_core::ipc::{ElevatedClient, IpcError};
use uninstaller_core::model::format_size_kb;
use uninstaller_core::safety::{EvaluatedItem, SafetyContext, evaluate_leftovers};
use uninstaller_core::uninstall::{
    BatchItemStatus, BatchLockerPolicy, BatchQueueConfig, expand_env,
};
use uninstaller_core::{
    AppCategory, AppFlags, AppLanguage, AppSettings, AppTheme, BrokenEntryError,
    CleanupExecutionResult, CleanupOptions, CommandSpec, DeleteMode, ExportFormat,
    FailedCleanupItem, HALF_YEAR_UNUSED_DAYS, InstalledApp, LeftoverItem, LeftoverKind,
    LeftoverLocation, LeftoverSession, Locker, LockerAppType, LogEntry, LogOutcome, LogStep,
    MftPortableSettings, QuarantineError, ReportMetadata, RunOptions, SafetyGroup, ScanContext,
    Scope, SearchIndex, ShellMenuActiveMode, SignatureStatus, SourceKind, UninstallError,
    UninstallPreflight, UninstallerStepDisposition, Win11ContextMenuOptions, WorkflowError,
    build_report_entries_with_kinds, check_broken_entry_eligible, collect_report_icons,
    collect_report_installer_kinds, create_restore_point_async, current_operation_log_path,
    data_dir, default_log_dir, disable_win11_context_menu, enable_win11_context_menu_with_fallback,
    execute_checked_cleanup, find_lockers, format_bytes_human, global_logger, is_portable_mode,
    is_unused_over_days, normalize_for_compare, open_in_regedit, prepare_uninstall,
    query_win11_context_menu_status, remove_broken_entry, run_uninstaller_and_assess,
    scan_leftovers, scan_portable_apps, scan_primary_sources, schedule_reboot_deletes_for_tx,
    search_mft_leftovers_via_worker_or_local, shutdown_lockers,
    uninstall_uwp_package_with_progress, write_report_to_file,
};
use windows::Win32::Foundation::ERROR_CANCELLED;
use windows::Win32::System::Com::{
    CLSCTX_ALL, COINIT_APARTMENTTHREADED, CoCreateInstance, CoInitializeEx, CoTaskMemFree,
    CoUninitialize,
};
use windows::Win32::System::SystemInformation::GetLocalTime;
use windows::Win32::UI::Shell::Common::COMDLG_FILTERSPEC;
use windows::Win32::UI::Shell::{
    FOS_OVERWRITEPROMPT, FOS_PATHMUSTEXIST, FileSaveDialog, IFileSaveDialog, SIGDN_FILESYSPATH,
    ShellExecuteW,
};
use windows::Win32::UI::WindowsAndMessaging::SW_SHOWNORMAL;
use windows::core::{HSTRING, PCWSTR, PWSTR, w};

slint::include_modules!();

/// `AppRowUi::row_status`：普通条目。
const ROW_STATUS_NORMAL: i32 = 0;
/// `AppRowUi::row_status`：最近 7 天新安装。
const ROW_STATUS_RECENT: i32 = 1;
/// `AppRowUi::row_status`：失效条目。
const ROW_STATUS_BROKEN: i32 = 2;
/// `AppRowUi::row_status`：无签名或签名无效。
const ROW_STATUS_UNSIGNED: i32 = 3;
/// `AppRowUi::row_status`：已通过 Install & Trace 追踪安装。
const ROW_STATUS_TRACED: i32 = trace_ui::ROW_STATUS_TRACED;

/// 体积筛选阈值：`1 GB = 1024 * 1024 KB`。
const SIZE_1GB_KB: u64 = 1024 * 1024;
/// 体积筛选字节阈值：`1 GB`。
const SIZE_1GB_BYTES: u64 = SIZE_1GB_KB * 1024;
/// 最近安装高亮与筛选天数上限。
const RECENT_INSTALL_DAYS: i64 = 7;

/// 预先构建的小写排序键，避免每次排序重复调用 `to_lowercase()`。
#[derive(Debug, Clone)]
struct SortKeys {
    name_lc: String,
    publisher_lc: String,
    version_lc: String,
}

/// 顶部分类标签统计计数（六者之和严格等于总扫描条目数）。
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
struct CategoryCounts {
    apps: usize,
    system_components: usize,
    store: usize,
    portable: usize,
    hidden_and_updates: usize,
    broken: usize,
}

impl CategoryCounts {
    fn for_category(self, category: AppCategory) -> usize {
        match category {
            AppCategory::Apps => self.apps,
            AppCategory::SystemComponents => self.system_components,
            AppCategory::Store => self.store,
            AppCategory::Portable => self.portable,
            AppCategory::HiddenAndUpdates => self.hidden_and_updates,
            AppCategory::Broken => self.broken,
        }
    }

    #[cfg(test)]
    fn total(self) -> usize {
        self.apps
            + self.system_components
            + self.store
            + self.portable
            + self.hidden_and_updates
            + self.broken
    }
}

/// 快捷筛选胶囊组合状态（支持多选叠加）。
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
struct QuickFilters {
    recent_7d: bool,
    gt_1gb: bool,
    broken: bool,
    unused_180d: bool,
    unsigned: bool,
    traced: bool,
}

/// 等待用户确认占用的待卸载上下文。
struct PendingUninstall {
    app: InstalledApp,
    spec: CommandSpec,
    check_paths: Vec<PathBuf>,
    lockers: Vec<(Locker, bool)>,
}

/// UI 线程上的应用状态。
struct State {
    apps: Vec<InstalledApp>,
    /// 预先构建的基础 UI 行缓存，搜索/排序/切标签时直接复用，避免重复 `format!`。
    cached_rows: Vec<AppRowUi>,
    /// 后台提取或缓存命中的图标 RGBA8 像素（供离线 HTML 报告导出直接复用）。
    cached_icon_pixels: Vec<Option<IconPixels>>,
    /// 后台计算得到的真实安装目录字节数（`None` 表示尚未计算或回退 `EstimatedSize`）。
    real_size_bytes: Vec<Option<u64>>,
    /// 多音字拼音 + `nucleo` 模糊打分索引。
    search_index: SearchIndex,
    /// 预先算好的小写排序键。
    sort_keys: Vec<SortKeys>,
    /// 各分类计数。
    counts: CategoryCounts,
    /// 当前激活的分类标签。
    active_category: AppCategory,
    /// 当前激活的快捷筛选胶囊。
    filters: QuickFilters,
    /// 本地当前日期 `(year, month, day)`，用于计算最近 7 天安装。
    today: (i32, u32, u32),
    /// 当前 Unix 秒时间戳，用于判定「半年未用（>180 天）」。
    now_unix_secs: u64,
    /// 勾选状态集合（保存 `app_id`，即 `apps` 下标），搜索过滤/排序/清空搜索/切换分类后不丢失。
    checked: HashSet<usize>,
    /// 单层扁平列表模型，直接交给 Slint `ListView` 虚拟化渲染。
    rows_model: Rc<VecModel<AppRowUi>>,
    /// 当前显示的行 -> `apps` 下标
    visible: Vec<usize>,
    /// 当前选中的 `app_id`（`apps` 下标）。
    selected_app_id: Option<usize>,
    query: String,
    sort: Option<(i32, bool)>,
    scan_ms: f64,
    /// 后台图标与目录真实体积富化调度器。
    enrich_scheduler: EnrichScheduler,
    /// 后台目录大小计算状态（如 `正在计算大小 12/63`）。
    enrich_size_status: Option<String>,
    /// 会话级提权 Worker 客户端（按需拉起一次 UAC 并复用）。
    elevated_client: Arc<ElevatedClient>,
    /// 等待占用确认弹窗的数据。
    pending_uninstall: Option<PendingUninstall>,
    /// 等待确认删除的失效条目。
    pending_broken_removal: Option<InstalledApp>,
    /// 缺失卸载器（`BROKEN_UNINSTALLER`）引导弹窗中的目标软件。
    pending_broken_uninstaller: Option<InstalledApp>,
    /// 等待用户决定「卸载似乎未完成，是否仍要扫描残留？」的目标软件。
    pending_incomplete_app: Option<InstalledApp>,
    /// 当前正在交互勾选确认清理的残留会话。
    active_leftover_session: Option<LeftoverSession>,
    /// 当前选择的残留清理方式（默认自管事务隔离区）。
    active_delete_mode: DeleteMode,
    /// 最近一次清理事务的执行结果（用于结果弹窗展示、安排重启后删除与打开撤销中心）。
    active_cleanup_result: Option<CleanupExecutionResult>,
    /// 当前正在等待的卸载器取消令牌。
    uninstall_cancel: Option<Arc<AtomicBool>>,
    /// 撤销中心状态控制器。
    undo_controller: Arc<Mutex<undo_ui::UndoCenterController>>,
    /// 批量卸载队列控制器（每次打开「批量卸载」弹窗创建）。
    batch_controller: Arc<Mutex<Option<batch_ui::BatchQueueController>>>,
    /// 按文件夹 / `.exe` 强制清理弹窗状态控制器（P2-3 `ForceCleanDialog`）。
    force_clean_controller: Arc<Mutex<force_clean_ui::ForceCleanController>>,
    /// Install & Trace 安装追踪向导控制器（P3-1 `TraceDialog`）。
    trace_controller: Arc<Mutex<trace_ui::TraceDialogController>>,
    /// 猎人模式（P3-4B `HunterDialog`）准星拾取与处置控制器。
    hunter_controller: Arc<Mutex<hunter::HunterController>>,
    /// 启动命令行 `--locate "<path>"` 待首轮扫描完成后执行的目标定位路径。
    pending_locate_path: Option<PathBuf>,
    /// 主窗口 `WM_DROPFILES` 拖放子类化注册凭证（持有一生直到主窗口退出）。
    drop_target_reg: Option<drag_drop::DropTargetRegistration>,
    /// 主窗口一体化主题标题栏子类化注册凭证（持有一生直到主窗口退出；`Rc` 便于回调释放借用后再调用 Win32）。
    window_chrome_reg: Option<Rc<window_chrome::WindowChromeRegistration>>,
    /// 主程序内部「查看占用并解锁」复用窗口句柄（保活以防止局部变量提前析构关闭窗口）。
    active_unlock_window: Option<unlock_ui::slint_ui::UnlockWindow>,
    /// 持久化应用设置（主题、语言框架、隔离区保留策略、批量还原点）。
    settings: AppSettings,
    /// P3-4A 全盘 MFT 深度扫描与便携扫描扩展设置。
    mft_settings: MftPortableSettings,
    /// 窗口初始创建时从操作系统检测到的默认深浅色状态（用于切换「跟随系统」）。
    system_is_dark: bool,
    /// P3-3 启动项枚举缓存及当前筛选视图。
    startup_items: Vec<uninstaller_core::startup::StartupItem>,
    startup_visible: Vec<usize>,
    startup_filter_index: i32,
    startup_search: String,
    startup_loaded_once: bool,
    /// P3-3 Explorer 右键菜单枚举缓存及当前筛选视图。
    cm_items: Vec<uninstaller_core::startup::ContextMenuItem>,
    cm_visible: Vec<usize>,
    cm_filter_index: i32,
    cm_search: String,
    cm_loaded_once: bool,
}

impl Default for State {
    fn default() -> Self {
        let settings = AppSettings::load_default();
        let mft_settings = MftPortableSettings::load_default();
        let retention = settings.retention_policy();
        Self {
            apps: Vec::new(),
            cached_rows: Vec::new(),
            cached_icon_pixels: Vec::new(),
            real_size_bytes: Vec::new(),
            search_index: SearchIndex::new(&[]),
            sort_keys: Vec::new(),
            counts: CategoryCounts::default(),
            active_category: AppCategory::Apps,
            filters: QuickFilters::default(),
            today: local_today(),
            now_unix_secs: current_unix_secs(),
            checked: HashSet::new(),
            rows_model: Rc::new(VecModel::default()),
            visible: Vec::new(),
            selected_app_id: None,
            query: String::new(),
            sort: None,
            scan_ms: 0.0,
            enrich_scheduler: EnrichScheduler::new(),
            enrich_size_status: None,
            elevated_client: Arc::new(ElevatedClient::new()),
            pending_uninstall: None,
            pending_broken_removal: None,
            pending_broken_uninstaller: None,
            pending_incomplete_app: None,
            active_leftover_session: None,
            active_delete_mode: DeleteMode::Quarantine,
            active_cleanup_result: None,
            uninstall_cancel: None,
            undo_controller: Arc::new(Mutex::new(undo_ui::UndoCenterController::with_config(
                None, retention,
            ))),
            batch_controller: Arc::new(Mutex::new(None)),
            force_clean_controller: Arc::new(Mutex::new(
                force_clean_ui::ForceCleanController::new(),
            )),
            trace_controller: Arc::new(Mutex::new(trace_ui::TraceDialogController::new())),
            hunter_controller: Arc::new(Mutex::new(hunter::HunterController::new())),
            pending_locate_path: None,
            drop_target_reg: None,
            window_chrome_reg: None,
            active_unlock_window: None,
            settings,
            mft_settings,
            system_is_dark: false,
            startup_items: Vec::new(),
            startup_visible: Vec::new(),
            startup_filter_index: 0,
            startup_search: String::new(),
            startup_loaded_once: false,
            cm_items: Vec::new(),
            cm_visible: Vec::new(),
            cm_filter_index: 0,
            cm_search: String::new(),
            cm_loaded_once: false,
        }
    }
}

thread_local! {
    // 状态只在 UI 线程访问；后台线程通过 upgrade_in_event_loop 把结果送回 UI 线程
    static STATE: RefCell<State> = RefCell::new(State::default());
}

fn with_state<R>(f: impl FnOnce(&mut State) -> R) -> R {
    STATE.with(|s| f(&mut s.borrow_mut()))
}

fn local_today() -> (i32, u32, u32) {
    // SAFETY: `GetLocalTime` 为线程安全、无前置条件的 Win32 本地时间读取。
    let st = unsafe { GetLocalTime() };
    (
        i32::from(st.wYear),
        u32::from(st.wMonth),
        u32::from(st.wDay),
    )
}

fn days_from_civil(year: i32, month: u32, day: u32) -> i64 {
    let y = i64::from(year) - if month <= 2 { 1 } else { 0 };
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = y - era * 400;
    let m = i64::from(month);
    let doy = (153 * (m + if m > 2 { -3 } else { 9 }) + 2) / 5 + i64::from(day) - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

fn parse_ymd(raw: &str) -> Option<(i32, u32, u32)> {
    let trimmed = raw.trim();
    let mut parts = trimmed.split('-');
    let y: i32 = parts.next()?.parse().ok()?;
    let m: u32 = parts.next()?.parse().ok()?;
    let d: u32 = parts.next()?.parse().ok()?;
    if parts.next().is_some() || !(1..=12).contains(&m) {
        return None;
    }
    let max_day = match m {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 => {
            if (y % 4 == 0 && y % 100 != 0) || (y % 400 == 0) {
                29
            } else {
                28
            }
        }
        _ => return None,
    };
    if d == 0 || d > max_day {
        return None;
    }
    Some((y, m, d))
}

fn is_installed_within_days(install_date: &str, today: (i32, u32, u32), max_days: i64) -> bool {
    let Some((y, m, d)) = parse_ymd(install_date) else {
        return false;
    };
    let diff = days_from_civil(today.0, today.1, today.2) - days_from_civil(y, m, d);
    (0..=max_days).contains(&diff)
}

fn current_unix_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

fn category_from_index(idx: i32) -> AppCategory {
    match idx {
        1 => AppCategory::SystemComponents,
        2 => AppCategory::Store,
        3 => AppCategory::Portable,
        4 => AppCategory::HiddenAndUpdates,
        5 => AppCategory::Broken,
        _ => AppCategory::Apps,
    }
}

fn category_label(category: AppCategory) -> &'static str {
    match category {
        AppCategory::Apps => "全部应用",
        AppCategory::SystemComponents => "系统组件",
        AppCategory::Store => "Windows 商店",
        AppCategory::Portable => "绿色便携",
        AppCategory::HiddenAndUpdates => "隐藏与更新",
        AppCategory::Broken => "失效条目",
    }
}

fn format_source_badge(app: &InstalledApp) -> String {
    let mut extra_badges: Vec<String> = app
        .source_badges
        .iter()
        .map(|b| b.trim())
        .filter(|b| !b.is_empty())
        .map(|b| format!("[{b}]"))
        .collect();
    if app.is_traced() && !extra_badges.iter().any(|b| b.contains("已追踪")) {
        extra_badges.push("[已追踪]".to_owned());
    }

    match app.source_kind {
        SourceKind::Registry => {
            let scope_text = app.scope.map(|s| s.to_string()).unwrap_or_default();
            if extra_badges.is_empty() {
                scope_text
            } else if scope_text.is_empty() {
                extra_badges.join(" ")
            } else {
                format!("{scope_text} · {}", extra_badges.join(" "))
            }
        }
        SourceKind::Uwp => {
            let mut extra_non_store: Vec<String> = app
                .source_badges
                .iter()
                .map(|b| b.trim())
                .filter(|b| !b.is_empty() && *b != "商店" && !b.eq_ignore_ascii_case("UWP"))
                .map(|b| format!("[{b}]"))
                .collect();
            if app.is_traced() && !extra_non_store.iter().any(|b| b.contains("已追踪")) {
                extra_non_store.push("[已追踪]".to_owned());
            }
            if app.flags.contains(AppFlags::SYSTEM_COMPONENT) {
                if extra_non_store.is_empty() {
                    "系统 · [UWP]".to_owned()
                } else {
                    format!("系统 · [UWP] {}", extra_non_store.join(" "))
                }
            } else if extra_non_store.is_empty() {
                "商店".to_owned()
            } else {
                format!("商店 · {}", extra_non_store.join(" "))
            }
        }
        SourceKind::Scoop => {
            if extra_badges.is_empty() {
                "便携 · [scoop]".to_owned()
            } else {
                format!("便携 · {}", extra_badges.join(" "))
            }
        }
        SourceKind::Chocolatey => {
            if extra_badges.is_empty() {
                "便携 · [choco]".to_owned()
            } else {
                format!("便携 · {}", extra_badges.join(" "))
            }
        }
        SourceKind::Portable => {
            if extra_badges.is_empty() {
                "便携".to_owned()
            } else {
                format!("便携 · {}", extra_badges.join(" "))
            }
        }
        SourceKind::Winget => {
            if extra_badges.is_empty() {
                "[winget]".to_owned()
            } else {
                extra_badges.join(" ")
            }
        }
    }
}

fn format_source_detail_text(app: &InstalledApp) -> String {
    let base = app.source_kind.label();
    let mut badges: Vec<String> = app
        .source_badges
        .iter()
        .filter(|b| !b.trim().is_empty())
        .map(|b| format!("[{}]", b.trim()))
        .collect();
    if app.is_traced() && !badges.iter().any(|b| b.contains("已追踪")) {
        badges.push("[已追踪]".to_owned());
    }
    if badges.is_empty() {
        base.to_owned()
    } else {
        format!("{base} · {}", badges.join(" "))
    }
}

fn compute_row_status(app: &InstalledApp, today: (i32, u32, u32)) -> i32 {
    if app.flags.contains(AppFlags::BROKEN_UNINSTALLER) {
        ROW_STATUS_BROKEN
    } else if app.is_traced() {
        ROW_STATUS_TRACED
    } else if matches!(
        app.signature_status,
        SignatureStatus::Unsigned | SignatureStatus::Invalid
    ) {
        ROW_STATUS_UNSIGNED
    } else if is_installed_within_days(&app.install_date, today, RECENT_INSTALL_DAYS) {
        ROW_STATUS_RECENT
    } else {
        ROW_STATUS_NORMAL
    }
}

fn can_uninstall_app(app: &InstalledApp) -> bool {
    if app.source_kind == SourceKind::Uwp {
        return !app.package_id.trim().is_empty()
            && !app.flags.contains(AppFlags::SYSTEM_COMPONENT);
    }
    CommandSpec::from_installed_app(app).is_ok() || app.flags.contains(AppFlags::BROKEN_UNINSTALLER)
}

fn app_identity_key(app: &InstalledApp) -> String {
    if !app.registry_path.trim().is_empty() {
        return app.registry_path.clone();
    }
    if !app.package_id.trim().is_empty() {
        return format!("{:?}:{}", app.source_kind, app.package_id);
    }
    if !app.key_name.trim().is_empty() {
        return format!("{:?}:{}", app.source_kind, app.key_name);
    }
    String::new()
}

fn resolve_existing_install_location(raw: &str) -> Option<PathBuf> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    let direct = Path::new(trimmed);
    if direct.exists() {
        return Some(direct.to_path_buf());
    }
    let unquoted = trimmed.trim_matches('"').trim();
    if !unquoted.is_empty() {
        let p = Path::new(unquoted);
        if p.exists() {
            return Some(p.to_path_buf());
        }
        let expanded = expand_env(unquoted);
        if !expanded.is_empty() {
            let ep = Path::new(&expanded);
            if ep.exists() {
                return Some(ep.to_path_buf());
            }
        }
    }
    None
}

fn resolve_homepage_url(app: &InstalledApp) -> Option<String> {
    for raw in [&app.url_info_about, &app.help_link] {
        let candidate = raw.trim();
        if candidate.is_empty()
            || candidate
                .chars()
                .any(|c| c.is_whitespace() || c.is_control())
        {
            continue;
        }
        let lower = candidate.to_ascii_lowercase();
        if lower.starts_with("https://") || lower.starts_with("http://") {
            return Some(candidate.to_owned());
        }
        if !candidate.contains("://") && !candidate.contains(':') && candidate.contains('.') {
            return Some(format!("https://{candidate}"));
        }
    }
    None
}

fn percent_encode_query(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for byte in input.bytes() {
        match byte {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                out.push(byte as char);
            }
            b' ' => out.push('+'),
            other => {
                use std::fmt::Write;
                let _ = write!(&mut out, "%{other:02X}");
            }
        }
    }
    out
}

fn build_detail_ui(
    app_id: usize,
    app: &InstalledApp,
    row: Option<&AppRowUi>,
    size_display: String,
) -> AppDetailUi {
    let broken_check = check_broken_entry_eligible(app);
    let (broken_eligible, broken_ineligible_reason) = match broken_check {
        Ok(()) => (true, SharedString::default()),
        Err(err) => (false, SharedString::from(err.to_string())),
    };

    let (icon, has_icon) = row
        .map(|r| (r.icon.clone(), r.has_icon))
        .unwrap_or_default();

    let signature_alert = matches!(
        app.signature_status,
        SignatureStatus::Unsigned | SignatureStatus::Invalid
    );
    let inst = batch_ui::detect_app_installer_info(app);
    let installer_kind_text = format!(
        "[{}] {} · {}",
        inst.short_label,
        inst.label,
        if inst.supports_silent {
            "支持静默"
        } else {
            "仅交互"
        }
    );
    let installer_kind_note = if inst.silent_command_preview.is_empty() {
        inst.note.clone()
    } else {
        format!("{}（静默命令：{}）", inst.note, inst.silent_command_preview)
    };
    let _ = inst.kind;

    AppDetailUi {
        app_id: app_id as i32,
        has_selection: true,
        icon,
        has_icon,
        name: SharedString::from(app.display_name()),
        key_name: SharedString::from(app.key_name.as_str()),
        publisher: SharedString::from(app.publisher.as_str()),
        version: SharedString::from(app.version.as_str()),
        size_text: SharedString::from(size_display),
        install_date: SharedString::from(app.install_date.as_str()),
        date_inferred: app.install_date_inferred,
        scope_text: SharedString::from(app.scope.map(|s| s.to_string()).unwrap_or_default()),
        category_text: SharedString::from(category_label(app.category())),
        source_text: SharedString::from(format_source_detail_text(app)),
        installer_kind_text: SharedString::from(installer_kind_text),
        installer_kind_note: SharedString::from(installer_kind_note),
        package_id: SharedString::from(app.package_id.as_str()),
        signature_status: SharedString::from(app.signature_status.label()),
        signature_signer: SharedString::from(app.signature_signer.as_str()),
        signature_alert,
        is_traced: app.is_traced(),
        last_used_date: SharedString::from(app.last_used_date.as_str()),
        registry_path: SharedString::from(app.registry_path.as_str()),
        install_location: SharedString::from(app.install_location.as_str()),
        install_location_exists: resolve_existing_install_location(&app.install_location).is_some(),
        uninstall_string: SharedString::from(app.uninstall_string.as_str()),
        quiet_uninstall_string: SharedString::from(app.quiet_uninstall_string.as_str()),
        modify_path: SharedString::from(app.modify_path.as_str()),
        install_source: SharedString::from(app.install_source.as_str()),
        url_info_about: SharedString::from(app.url_info_about.as_str()),
        help_link: SharedString::from(app.help_link.as_str()),
        comments: SharedString::from(app.comments.as_str()),
        can_open_homepage: resolve_homepage_url(app).is_some(),
        can_uninstall: can_uninstall_app(app),
        is_broken: app.flags.contains(AppFlags::BROKEN_UNINSTALLER),
        broken_eligible,
        broken_ineligible_reason,
    }
}

/// 将软件体积映射为视觉占比条长度（平方根平滑压缩，避免 10GB 巨头把 500MB 软件压成不可见细线）。
fn compute_size_ratio(bytes: u64, max_bytes: u64) -> f32 {
    if bytes == 0 || max_bytes == 0 {
        return 0.0;
    }
    let ratio = (bytes as f64 / max_bytes as f64).clamp(0.0, 1.0).sqrt();
    ratio.clamp(0.05, 1.0) as f32
}

/// SafeGuard Hub 顶部 4 枚 KPI 卡片实时聚合摘要。
#[derive(Debug, Clone, Default)]
struct KpiSummary {
    total_apps: i32,
    total_size_text: String,
    scan_ms_text: String,
    large_unused_count: i32,
    large_unused_size_text: String,
    unsigned_count: i32,
    risk_count: i32,
    checked_size_text: String,
}

fn build_cached_entry(
    idx: usize,
    app: &InstalledApp,
    checked: bool,
    today: (i32, u32, u32),
    now_unix_secs: u64,
) -> (AppRowUi, SortKeys) {
    let display_name = app.display_name();
    let name_lc = display_name.to_lowercase();
    let publisher_lc = app.publisher.to_lowercase();
    let version_lc = app.version.to_lowercase();

    let row_status = compute_row_status(app, today);
    let source_badge = format_source_badge(app);
    let bytes = app.size_kb.saturating_mul(1024);
    let is_unused_180d = is_unused_over_days(
        app.last_used_timestamp,
        now_unix_secs,
        HALF_YEAR_UNUSED_DAYS,
    );

    let row = AppRowUi {
        app_id: idx as i32,
        checked,
        icon: Image::default(),
        has_icon: false,
        name: SharedString::from(display_name),
        publisher: SharedString::from(app.publisher.as_str()),
        version: SharedString::from(app.version.as_str()),
        size_text: SharedString::from(app.size_display()),
        size_ratio: 0.0,
        is_large: bytes >= SIZE_1GB_BYTES,
        is_unused_180d,
        install_date: SharedString::from(app.install_date.as_str()),
        date_inferred: app.install_date_inferred,
        last_used_date: SharedString::from(app.last_used_date.as_str()),
        source_badge: SharedString::from(source_badge),
        signature_text: SharedString::from(if app.signature_status == SignatureStatus::Unknown {
            ""
        } else {
            app.signature_status.label()
        }),
        row_status,
    };

    let keys = SortKeys {
        name_lc,
        publisher_lc,
        version_lc,
    };

    (row, keys)
}

impl State {
    fn rows_model_rc(&self) -> ModelRc<AppRowUi> {
        ModelRc::from(self.rows_model.clone())
    }

    fn checked_count(&self) -> usize {
        self.checked.len()
    }

    fn effective_size_bytes(&self, idx: usize) -> u64 {
        self.real_size_bytes
            .get(idx)
            .copied()
            .flatten()
            .unwrap_or_else(|| self.apps[idx].size_kb.saturating_mul(1024))
    }

    fn effective_size_display(&self, idx: usize) -> String {
        if let Some(bytes) = self.real_size_bytes.get(idx).copied().flatten() {
            format_dir_size_bytes(bytes)
        } else {
            self.apps[idx].size_display()
        }
    }

    fn current_detail_ui(&self) -> AppDetailUi {
        let Some(app_id) = self.selected_app_id else {
            return AppDetailUi::default();
        };
        let Some(app) = self.apps.get(app_id) else {
            return AppDetailUi::default();
        };
        build_detail_ui(
            app_id,
            app,
            self.cached_rows.get(app_id),
            self.effective_size_display(app_id),
        )
    }

    fn selected_visible_row(&self) -> i32 {
        let Some(app_id) = self.selected_app_id else {
            return -1;
        };
        self.visible
            .iter()
            .position(|&i| i == app_id)
            .and_then(|pos| i32::try_from(pos).ok())
            .unwrap_or(-1)
    }

    fn set_apps(&mut self, apps: Vec<InstalledApp>, scan_ms: f64) {
        // 刷新列表时尽量按稳定唯一键保留尚存条目的勾选与选中状态
        let prev_checked_keys: HashSet<String> = self
            .checked
            .iter()
            .filter_map(|&idx| self.apps.get(idx).map(app_identity_key))
            .filter(|k| !k.is_empty())
            .collect();
        let prev_selected_key = self
            .selected_app_id
            .and_then(|idx| self.apps.get(idx))
            .map(app_identity_key)
            .filter(|k| !k.is_empty());

        let mut new_checked = HashSet::new();
        let mut new_selected = None;
        let mut counts = CategoryCounts::default();
        let mut cached_rows = Vec::with_capacity(apps.len());
        let mut sort_keys = Vec::with_capacity(apps.len());

        for (idx, app) in apps.iter().enumerate() {
            match app.category() {
                AppCategory::Apps => counts.apps += 1,
                AppCategory::SystemComponents => counts.system_components += 1,
                AppCategory::Store => counts.store += 1,
                AppCategory::Portable => counts.portable += 1,
                AppCategory::HiddenAndUpdates => counts.hidden_and_updates += 1,
                AppCategory::Broken => counts.broken += 1,
            }

            let id_key = app_identity_key(app);
            let is_checked = !id_key.is_empty() && prev_checked_keys.contains(id_key.as_str());
            if is_checked {
                new_checked.insert(idx);
            }
            if new_selected.is_none()
                && let Some(sel_key) = &prev_selected_key
                && id_key == *sel_key
            {
                new_selected = Some(idx);
            }
            let (row, keys) =
                build_cached_entry(idx, app, is_checked, self.today, self.now_unix_secs);
            cached_rows.push(row);
            sort_keys.push(keys);
        }

        self.checked = new_checked;
        self.selected_app_id = new_selected;
        self.counts = counts;
        self.search_index = SearchIndex::new(&apps);
        self.cached_icon_pixels = vec![None; apps.len()];
        self.real_size_bytes = vec![None; apps.len()];
        self.enrich_size_status = None;
        self.apps = apps;
        self.cached_rows = cached_rows;
        self.sort_keys = sort_keys;
        self.scan_ms = scan_ms;
        self.recompute_size_ratios(false);
        self.recompute();
    }

    /// 依据当前已知最大软件体积刷新每行的视觉占比条长度与 `is_large` 标志。
    fn recompute_size_ratios(&mut self, notify_visible: bool) {
        let max_bytes = (0..self.apps.len())
            .map(|i| self.effective_size_bytes(i))
            .max()
            .unwrap_or(0);
        for idx in 0..self.cached_rows.len() {
            let bytes = self.effective_size_bytes(idx);
            let next_ratio = compute_size_ratio(bytes, max_bytes);
            let next_large = bytes >= SIZE_1GB_BYTES;
            let changed = (self.cached_rows[idx].size_ratio - next_ratio).abs() > 0.005
                || self.cached_rows[idx].is_large != next_large;
            self.cached_rows[idx].size_ratio = next_ratio;
            self.cached_rows[idx].is_large = next_large;
            if notify_visible
                && changed
                && let Some(vis_idx) = self.visible.iter().position(|&i| i == idx)
            {
                self.rows_model
                    .set_row_data(vis_idx, self.cached_rows[idx].clone());
            }
        }
    }

    /// 计算 SafeGuard Hub 顶部 4 张 KPI 卡片与已勾选总占用摘要。
    fn kpi_summary(&self) -> KpiSummary {
        let mut total_bytes: u64 = 0;
        let mut large_unused_count: usize = 0;
        let mut large_unused_bytes: u64 = 0;
        let mut unsigned_count: usize = 0;
        let mut checked_bytes: u64 = 0;

        for (idx, app) in self.apps.iter().enumerate() {
            let bytes = self.effective_size_bytes(idx);
            total_bytes = total_bytes.saturating_add(bytes);

            let is_large = bytes >= SIZE_1GB_BYTES;
            let is_unused = is_unused_over_days(
                app.last_used_timestamp,
                self.now_unix_secs,
                HALF_YEAR_UNUSED_DAYS,
            );
            if is_large || is_unused {
                large_unused_count += 1;
                large_unused_bytes = large_unused_bytes.saturating_add(bytes);
            }

            if matches!(
                app.signature_status,
                SignatureStatus::Unsigned | SignatureStatus::Invalid
            ) {
                unsigned_count += 1;
            }

            if self.checked.contains(&idx) {
                checked_bytes = checked_bytes.saturating_add(bytes);
            }
        }

        let scan_ms_text = if self.scan_ms > 0.0 {
            format!("{:.1} ms", self.scan_ms)
        } else {
            "—".to_owned()
        };

        let checked_size_text = if self.checked.is_empty() || checked_bytes == 0 {
            String::new()
        } else {
            format_bytes_human(checked_bytes)
        };

        KpiSummary {
            total_apps: self.apps.len() as i32,
            total_size_text: format_bytes_human(total_bytes),
            scan_ms_text,
            large_unused_count: large_unused_count as i32,
            large_unused_size_text: format_bytes_human(large_unused_bytes),
            unsigned_count: unsigned_count as i32,
            risk_count: (self.counts.broken + unsigned_count) as i32,
            checked_size_text,
        }
    }

    fn matches_category_and_filters(&self, i: usize) -> bool {
        let app = &self.apps[i];
        if app.category() != self.active_category {
            return false;
        }
        if self.filters.recent_7d
            && !is_installed_within_days(&app.install_date, self.today, RECENT_INSTALL_DAYS)
        {
            return false;
        }
        if self.filters.gt_1gb && self.effective_size_bytes(i) < SIZE_1GB_BYTES {
            return false;
        }
        if self.filters.broken && !app.flags.contains(AppFlags::BROKEN_UNINSTALLER) {
            return false;
        }
        if self.filters.unused_180d
            && !is_unused_over_days(
                app.last_used_timestamp,
                self.now_unix_secs,
                HALF_YEAR_UNUSED_DAYS,
            )
        {
            return false;
        }
        if self.filters.unsigned
            && !matches!(
                app.signature_status,
                SignatureStatus::Unsigned | SignatureStatus::Invalid
            )
        {
            return false;
        }
        if !trace_ui::matches_traced_filter(self.filters.traced, app) {
            return false;
        }
        true
    }

    /// 根据当前分类标签、快捷筛选胶囊、拼音/模糊搜索词和排序重新计算可见行，并刷新单层扁平 `VecModel`。
    fn recompute(&mut self) {
        let t0 = Instant::now();
        let trimmed_q = self.query.trim();

        let mut search_scores = if trimmed_q.is_empty() {
            self.visible = (0..self.apps.len())
                .filter(|&i| self.matches_category_and_filters(i))
                .collect();
            None
        } else {
            let hits = self.search_index.search(trimmed_q);
            let mut score_map = vec![0u32; self.apps.len()];
            let mut filtered = Vec::with_capacity(hits.len());
            for (idx, score) in hits {
                if self.matches_category_and_filters(idx) {
                    score_map[idx] = score;
                    filtered.push(idx);
                }
            }
            self.visible = filtered;
            Some(score_map)
        };

        if let Some((col, asc)) = self.sort {
            let apps = &self.apps;
            let sort_keys = &self.sort_keys;
            let real_sizes = &self.real_size_bytes;
            let scores_ref = search_scores.take();
            self.visible.sort_by(|&a, &b| {
                let ord = match col {
                    0 => sort_keys[a].name_lc.cmp(&sort_keys[b].name_lc),
                    1 => sort_keys[a].publisher_lc.cmp(&sort_keys[b].publisher_lc),
                    2 => sort_keys[a].version_lc.cmp(&sort_keys[b].version_lc),
                    3 => {
                        let sa = real_sizes
                            .get(a)
                            .copied()
                            .flatten()
                            .unwrap_or_else(|| apps[a].size_kb.saturating_mul(1024));
                        let sb = real_sizes
                            .get(b)
                            .copied()
                            .flatten()
                            .unwrap_or_else(|| apps[b].size_kb.saturating_mul(1024));
                        sa.cmp(&sb)
                    }
                    4 => apps[a].install_date.cmp(&apps[b].install_date),
                    5 => apps[a]
                        .last_used_timestamp
                        .unwrap_or(0)
                        .cmp(&apps[b].last_used_timestamp.unwrap_or(0)),
                    6 => apps[a]
                        .source_kind
                        .cmp(&apps[b].source_kind)
                        .then_with(|| apps[a].scope.cmp(&apps[b].scope))
                        .then_with(|| apps[a].source_badges.cmp(&apps[b].source_badges)),
                    _ => Ordering::Equal,
                };
                let primary = if asc { ord } else { ord.reverse() };
                if primary != Ordering::Equal {
                    return primary;
                }
                if let Some(ref scores) = scores_ref {
                    scores[b].cmp(&scores[a])
                } else {
                    Ordering::Equal
                }
            });
        }

        if let Some(sel) = self.selected_app_id
            && !self.visible.contains(&sel)
        {
            self.selected_app_id = None;
        }

        let rows: Vec<AppRowUi> = self
            .visible
            .iter()
            .map(|&i| self.cached_rows[i].clone())
            .collect();
        self.rows_model.set_vec(rows);

        if cfg!(debug_assertions) {
            eprintln!(
                "[debug] recompute({:?}) + set_vec({} / {} 条, query={:?}, filters={:?}, sort={:?}) 用时 {:?}",
                self.active_category,
                self.visible.len(),
                self.apps.len(),
                self.query,
                self.filters,
                self.sort,
                t0.elapsed()
            );
        }
    }

    /// 增量应用后台图标、目录体积、数字签名、最近使用时间及 Winget 注解批次；
    /// 返回 `(是否是当前代次, 是否刷新了当前选中详情)`。
    fn apply_enrich_batch(&mut self, batch: EnrichBatch) -> (bool, bool) {
        if batch.generation != self.enrich_scheduler.current_generation() {
            return (false, false);
        }

        let mut selected_updated = false;
        let mut need_recompute = false;
        let mut need_rebuild_search = false;
        let mut any_size_updated = false;

        for upd in batch.updates {
            let idx = upd.app_id;
            if idx >= self.cached_rows.len() || idx >= self.apps.len() {
                continue;
            }
            let mut row_changed = false;
            if let Some(pixels) = upd.icon
                && let Some(img) = icon_pixels_to_slint_image(&pixels)
            {
                if let Some(slot) = self.cached_icon_pixels.get_mut(idx) {
                    *slot = Some(pixels);
                }
                self.cached_rows[idx].icon = img;
                self.cached_rows[idx].has_icon = true;
                row_changed = true;
            }
            if let Some(bytes) = upd.dir_size_bytes {
                if let Some(slot) = self.real_size_bytes.get_mut(idx) {
                    *slot = Some(bytes);
                }
                self.cached_rows[idx].size_text = SharedString::from(format_dir_size_bytes(bytes));
                self.cached_rows[idx].is_large = bytes >= SIZE_1GB_BYTES;
                any_size_updated = true;
                row_changed = true;
                if self.filters.gt_1gb || matches!(self.sort, Some((3, _))) {
                    need_recompute = true;
                }
            }
            if let Some((status, signer)) = upd.signature {
                self.apps[idx].signature_status = status;
                self.apps[idx].signature_signer = signer;
                self.cached_rows[idx].row_status = compute_row_status(&self.apps[idx], self.today);
                self.cached_rows[idx].signature_text =
                    SharedString::from(if status == SignatureStatus::Unknown {
                        ""
                    } else {
                        status.label()
                    });
                row_changed = true;
                if self.filters.unsigned {
                    need_recompute = true;
                }
            }
            if let Some((date_str, ts)) = upd.last_used {
                self.apps[idx].last_used_date = date_str.clone();
                self.apps[idx].last_used_timestamp = ts;
                self.cached_rows[idx].last_used_date = SharedString::from(date_str);
                self.cached_rows[idx].is_unused_180d =
                    is_unused_over_days(ts, self.now_unix_secs, HALF_YEAR_UNUSED_DAYS);
                row_changed = true;
                if self.filters.unused_180d || matches!(self.sort, Some((5, _))) {
                    need_recompute = true;
                }
            }
            if let Some((pkg_id, badges)) = upd.winget_annotation {
                if self.apps[idx].package_id != pkg_id {
                    self.apps[idx].package_id = pkg_id;
                    need_rebuild_search = true;
                }
                self.apps[idx].source_badges = badges;
                self.cached_rows[idx].source_badge =
                    SharedString::from(format_source_badge(&self.apps[idx]));
                row_changed = true;
                if matches!(self.sort, Some((6, _))) {
                    need_recompute = true;
                }
            }

            if row_changed {
                if let Some(vis_idx) = self.visible.iter().position(|&i| i == idx) {
                    self.rows_model
                        .set_row_data(vis_idx, self.cached_rows[idx].clone());
                }
                if self.selected_app_id == Some(idx) {
                    selected_updated = true;
                }
            }
        }

        if any_size_updated {
            self.recompute_size_ratios(!need_recompute);
        }
        if need_rebuild_search {
            self.search_index = SearchIndex::new(&self.apps);
            if !self.query.trim().is_empty() {
                need_recompute = true;
            }
        }
        if need_recompute {
            self.recompute();
        }

        self.enrich_size_status = batch.progress.size_status_text();
        (true, selected_updated)
    }

    /// 更新单个条目的勾选状态，并仅局部刷新对应的可见行。
    fn set_checked(&mut self, app_id: i32, checked: bool) -> bool {
        let Ok(idx) = usize::try_from(app_id) else {
            return false;
        };
        if idx >= self.apps.len() {
            return false;
        }
        if checked {
            self.checked.insert(idx);
        } else {
            self.checked.remove(&idx);
        }
        self.cached_rows[idx].checked = checked;
        if let Some(vis_idx) = self.visible.iter().position(|&i| i == idx) {
            self.rows_model
                .set_row_data(vis_idx, self.cached_rows[idx].clone());
        }
        true
    }

    fn status(&self) -> String {
        let cat_total = self.counts.for_category(self.active_category);
        let cat_name = category_label(self.active_category);
        let mut base = if self.visible.len() == cat_total {
            format!(
                "{cat_name} {cat_total} 项（总计 {} 项）· 注册表扫描 {:.1} ms",
                self.apps.len(),
                self.scan_ms
            )
        } else {
            format!(
                "{cat_name} 显示 {} / {cat_total} 项（总计 {} 项）· 注册表扫描 {:.1} ms",
                self.visible.len(),
                self.apps.len(),
                self.scan_ms
            )
        };
        if let Some(size_status) = &self.enrich_size_status {
            base.push_str(" · ");
            base.push_str(size_status);
        }
        base
    }
}

fn sync_kpi_to_ui(ui: &AppWindow, kpi: &KpiSummary) {
    ui.set_kpi_total_apps(kpi.total_apps);
    ui.set_kpi_total_size_text(kpi.total_size_text.clone().into());
    ui.set_kpi_scan_ms_text(kpi.scan_ms_text.clone().into());
    ui.set_kpi_large_unused_count(kpi.large_unused_count);
    ui.set_kpi_large_unused_size_text(kpi.large_unused_size_text.clone().into());
    ui.set_kpi_unsigned_count(kpi.unsigned_count);
    ui.set_kpi_risk_count(kpi.risk_count);
    ui.set_checked_size_text(kpi.checked_size_text.clone().into());
}

/// 把 State 摘要状态推送到 UI（列表数据由 `State::rows_model` 原地通知刷新）。
fn refresh_view(ui: &AppWindow, state: &State) {
    ui.set_count_apps(state.counts.apps as i32);
    ui.set_count_system(state.counts.system_components as i32);
    ui.set_count_store(state.counts.store as i32);
    ui.set_count_portable(state.counts.portable as i32);
    ui.set_count_hidden(state.counts.hidden_and_updates as i32);
    ui.set_count_broken(state.counts.broken as i32);
    ui.set_current_row(state.selected_visible_row());
    ui.set_detail(state.current_detail_ui());
    let checked_cnt = state.checked_count();
    ui.set_checked_count(checked_cnt as i32);
    ui.set_batch_button_text(batch_ui::batch_button_label(checked_cnt).into());
    ui.set_batch_button_enabled(batch_ui::batch_button_enabled(false, checked_cnt));
    let kpi = state.kpi_summary();
    sync_kpi_to_ui(ui, &kpi);
    ui.set_status_text(state.status().into());
}

/// 在后台线程多源扫描已安装程序（注册表 + UWP + Scoop + Choco + Winget 缓存 + 便携目录/MFT），完成后回到 UI 线程更新。
fn start_scan(ui: &AppWindow) {
    start_scan_with_portable_options(ui, None, false);
}

fn start_scan_with_notice(ui: &AppWindow, notice: Option<String>) {
    start_scan_with_portable_options(ui, notice, false);
}

fn start_scan_with_portable_options(
    ui: &AppWindow,
    notice: Option<String>,
    allow_mft_elevation: bool,
) {
    ui.set_busy(true);
    if notice.is_none() {
        ui.set_status_text("正在读取已安装程序（注册表 / 商店 / 便携包）…".into());
    }
    let (portable_dirs, use_mft, client) = with_state(|st| {
        st.enrich_scheduler.cancel();
        st.enrich_size_status = None;
        (
            st.mft_settings.portable_dir_paths(),
            st.mft_settings.enable_mft_deep_scan,
            st.elevated_client.clone(),
        )
    });

    let weak = ui.as_weak();
    std::thread::spawn(move || {
        let result = scan_primary_sources();
        let mut scan_ms = result.elapsed.as_secs_f64() * 1000.0;
        let mut apps = result.apps;
        let mut portable_summary: Option<String> = None;

        if !portable_dirs.is_empty() || use_mft || allow_mft_elevation {
            let mft_active = use_mft || allow_mft_elevation;
            let portable_res = scan_portable_apps(
                &portable_dirs,
                &apps,
                Some(&client),
                mft_active,
                allow_mft_elevation,
            );
            scan_ms += portable_res.elapsed.as_secs_f64() * 1000.0;
            let added = portable_res.apps.len();
            if added > 0 {
                apps.extend(portable_res.apps);
            }
            if allow_mft_elevation {
                let mut detail = format!(
                    "便携目录 {} 个 · MFT 候选 {} 个 · 新增便携软件 {} 项",
                    portable_res.scanned_configured_roots,
                    portable_res.mft_candidate_dir_count,
                    added
                );
                if let Some(first_note) = portable_res.notes.first() {
                    detail.push_str(&format!("（{first_note}）"));
                }
                portable_summary = Some(detail);
            }
        }

        let traced_logs = trace_ui::load_traced_app_logs_for_list();
        let _ = trace_ui::annotate_apps_with_traces(&traced_logs, &mut apps);

        let merged_notice = match (notice, portable_summary) {
            (Some(base), Some(summary)) => Some(format!("{base}（{summary}）")),
            (Some(base), None) => Some(base),
            (None, Some(summary)) => Some(summary),
            (None, None) => None,
        };

        let _ = weak.upgrade_in_event_loop(move |ui| {
            let (apps_for_enrich, visible_for_enrich, pending_locate) = with_state(|st| {
                st.today = local_today();
                st.now_unix_secs = current_unix_secs();
                st.set_apps(apps, scan_ms);
                if st.selected_app_id.is_none()
                    && let Some(&first_id) = st.visible.first()
                {
                    st.selected_app_id = Some(first_id);
                }
                refresh_view(&ui, st);
                if let Some(msg) = merged_notice {
                    ui.set_status_text(format!("{msg} · {}", st.status()).into());
                }
                (
                    st.apps.clone(),
                    st.visible.clone(),
                    st.pending_locate_path.take(),
                )
            });
            ui.set_busy(false);
            if let Some(loc_path) = pending_locate {
                let action = drag_drop::dispatch_locate_path(&loc_path, &apps_for_enrich);
                apply_drop_locate_action(&ui, action);
            }
            start_enrichment(&ui, apps_for_enrich, visible_for_enrich);
        });
    });
}

fn start_enrichment(ui: &AppWindow, apps: Vec<InstalledApp>, visible_order: Vec<usize>) {
    let weak = ui.as_weak();
    with_state(|st| {
        st.enrich_scheduler
            .start(apps, visible_order, move |batch| {
                let weak_ui = weak.clone();
                let _ =
                    weak.upgrade_in_event_loop(move |ui| {
                        let _ = &weak_ui;
                        let (
                            applied,
                            detail_updated,
                            detail_ui,
                            status_text,
                            visible_row,
                            counts,
                            kpi,
                        ) = with_state(|st| {
                            let (applied, detail_updated) = st.apply_enrich_batch(batch);
                            if !applied {
                                return (
                                    false,
                                    false,
                                    AppDetailUi::default(),
                                    String::new(),
                                    -1,
                                    st.counts,
                                    KpiSummary::default(),
                                );
                            }
                            let detail = if detail_updated {
                                st.current_detail_ui()
                            } else {
                                AppDetailUi::default()
                            };
                            (
                                true,
                                detail_updated,
                                detail,
                                st.status(),
                                st.selected_visible_row(),
                                st.counts,
                                st.kpi_summary(),
                            )
                        });
                        if applied {
                            ui.set_current_row(visible_row);
                            ui.set_count_apps(counts.apps as i32);
                            ui.set_count_system(counts.system_components as i32);
                            ui.set_count_store(counts.store as i32);
                            ui.set_count_portable(counts.portable as i32);
                            ui.set_count_hidden(counts.hidden_and_updates as i32);
                            ui.set_count_broken(counts.broken as i32);
                            sync_kpi_to_ui(&ui, &kpi);
                            if detail_updated {
                                ui.set_detail(detail_ui);
                            }
                            ui.set_status_text(status_text.into());
                        }
                    });
            });
    });
}

fn locker_type_label(app_type: LockerAppType) -> &'static str {
    match app_type {
        LockerAppType::MainWindow => "桌面窗口",
        LockerAppType::OtherWindow => "辅助/托盘窗口",
        LockerAppType::Service => "Windows 服务",
        LockerAppType::Explorer => "资源管理器",
        LockerAppType::Console => "控制台程序",
        LockerAppType::Critical => "系统关键组件",
        LockerAppType::Unknown => "其他进程",
    }
}

fn build_locker_rows(lockers: &[(Locker, bool)]) -> ModelRc<LockerRowUi> {
    let rows: Vec<LockerRowUi> = lockers
        .iter()
        .map(|(l, checked)| LockerRowUi {
            pid: l.pid as i32,
            name: SharedString::from(l.name.as_str()),
            path: SharedString::from(l.exe_path.as_deref().unwrap_or("（未知路径）")),
            app_type: SharedString::from(locker_type_label(l.app_type)),
            checked: *checked && !l.is_critical_system,
            critical: l.is_critical_system,
        })
        .collect();
    ModelRc::new(VecModel::from(rows))
}

fn format_uninstall_error(app_name: &str, err: &UninstallError) -> String {
    match err {
        UninstallError::Ipc(IpcError::ElevationCancelled) => {
            format!("已取消提权，未启动「{app_name}」的卸载程序")
        }
        UninstallError::MsiBusy => "其他 Windows Installer 安装或更新正在进行中，请稍后重试".into(),
        other => format!("卸载「{app_name}」失败：{other}"),
    }
}

fn spawn_uwp_uninstall_runner(ui: &AppWindow, app: InstalledApp, package_id: String) {
    let app_name = app.display_name().to_owned();
    if package_id.is_empty() {
        ui.set_status_text(format!("无法卸载 UWP 应用「{app_name}」：缺少 PackageFullName").into());
        return;
    }

    ui.set_busy(true);
    ui.set_waiting_uninstall(true);
    ui.set_waiting_uninstall_text(format!("正在卸载 UWP 应用「{app_name}」…").into());
    ui.set_status_text(format!("正在通过 Windows PackageManager 卸载「{app_name}」…").into());

    let all_apps = with_state(|st| st.apps.clone());
    let weak = ui.as_weak();
    let weak_prog = weak.clone();
    let app_name_prog = app_name.clone();
    std::thread::spawn(move || {
        let res = uninstall_uwp_package_with_progress(
            &package_id,
            false,
            Some(move |pct: u32| {
                let name = app_name_prog.clone();
                let _ = weak_prog.upgrade_in_event_loop(move |ui| {
                    ui.set_waiting_uninstall_text(
                        format!("正在卸载 UWP 应用「{name}」… {pct}%").into(),
                    );
                });
            }),
        );

        let _ = weak.upgrade_in_event_loop(move |ui| {
            ui.set_waiting_uninstall(false);
            ui.set_waiting_uninstall_text("".into());
            match res {
                Ok(report) => {
                    global_logger().log_best_effort(&LogEntry {
                        app_name: &app_name,
                        step: LogStep::UwpUninstall,
                        outcome: LogOutcome::Success,
                        tx_id: None,
                        detail: &report.message,
                    });
                    spawn_interactive_leftovers(&ui, app, all_apps, Some(report.message));
                }
                Err(err) => {
                    let msg = format!("卸载 UWP 应用「{app_name}」失败：{err}");
                    global_logger().log_best_effort(&LogEntry {
                        app_name: &app_name,
                        step: LogStep::UwpUninstall,
                        outcome: LogOutcome::Failed,
                        tx_id: None,
                        detail: &msg,
                    });
                    ui.set_busy(false);
                    ui.set_status_text(msg.into());
                }
            }
        });
    });
}

fn spawn_uninstall_precheck(ui: &AppWindow, app: InstalledApp) {
    match prepare_uninstall(&app, None) {
        UninstallPreflight::Blocked { reason } => {
            ui.set_status_text(reason.into());
        }
        UninstallPreflight::BrokenUninstaller { prompt } => {
            with_state(|st| {
                st.pending_broken_uninstaller = Some(app);
            });
            ui.set_broken_uninstaller_app_name(prompt.app_name.into());
            ui.set_broken_uninstaller_command(prompt.uninstall_command.into());
            ui.set_broken_uninstaller_install_location(prompt.install_location.into());
            ui.set_broken_uninstaller_registry_path(prompt.registry_path.into());
            ui.set_broken_uninstaller_reason(prompt.reason.into());
            ui.set_broken_uninstaller_warning(prompt.risk_warning.into());
            ui.set_broken_uninstaller_visible(true);
        }
        UninstallPreflight::Uwp { package_full_name } => {
            spawn_uwp_uninstall_runner(ui, app, package_full_name);
        }
        UninstallPreflight::Standard {
            spec,
            precheck_paths,
        } => {
            if precheck_paths.is_empty() {
                spawn_uninstall_runner(ui, app, spec, None);
                return;
            }

            ui.set_busy(true);
            ui.set_status_text(format!("正在检查「{}」的进程占用…", app.display_name()).into());

            let weak = ui.as_weak();
            let check_paths_bg = precheck_paths.clone();
            let app_name_bg = app.display_name().to_owned();
            std::thread::spawn(move || {
                let lockers = match find_lockers(&check_paths_bg) {
                    Ok(list) => {
                        global_logger().log_best_effort(&LogEntry {
                            app_name: &app_name_bg,
                            step: LogStep::LockerPrecheck,
                            outcome: if list.is_empty() {
                                LogOutcome::Success
                            } else {
                                LogOutcome::Warning
                            },
                            tx_id: None,
                            detail: &format!("占用预检完成：发现 {} 个占用进程", list.len()),
                        });
                        list
                    }
                    Err(err) => {
                        global_logger().log_best_effort(&LogEntry {
                            app_name: &app_name_bg,
                            step: LogStep::LockerPrecheck,
                            outcome: LogOutcome::Warning,
                            tx_id: None,
                            detail: &format!("占用预检受限或失败：{err}"),
                        });
                        Vec::new()
                    }
                };
                let _ = weak.upgrade_in_event_loop(move |ui| {
                    if lockers.is_empty() {
                        ui.set_busy(false);
                        spawn_uninstall_runner(&ui, app, spec, None);
                        return;
                    }
                    let items: Vec<(Locker, bool)> = lockers
                        .into_iter()
                        .map(|l| {
                            let default_checked = !l.is_critical_system;
                            (l, default_checked)
                        })
                        .collect();
                    let ui_rows = build_locker_rows(&items);
                    let app_name = app.display_name().to_owned();
                    with_state(|st| {
                        st.pending_uninstall = Some(PendingUninstall {
                            app,
                            spec,
                            check_paths: precheck_paths,
                            lockers: items,
                        });
                    });
                    ui.set_locker_app_name(app_name.into());
                    ui.set_locker_rows(ui_rows);
                    ui.set_locker_dialog_visible(true);
                });
            });
        }
    }
}

fn spawn_uninstall_runner(
    ui: &AppWindow,
    app: InstalledApp,
    spec: CommandSpec,
    shutdown_targets: Option<(Vec<PathBuf>, Vec<Locker>)>,
) {
    let cancel = Arc::new(AtomicBool::new(false));
    let (client, all_apps) = with_state(|st| {
        st.uninstall_cancel = Some(cancel.clone());
        (st.elevated_client.clone(), st.apps.clone())
    });

    let app_name = app.display_name().to_owned();
    ui.set_busy(true);
    ui.set_waiting_uninstall(true);
    ui.set_waiting_uninstall_text(
        format!("正在等待「{app_name}」的卸载程序结束…（可取消等待）").into(),
    );
    ui.set_status_text(format!("正在运行「{app_name}」的卸载程序…").into());

    let weak = ui.as_weak();
    std::thread::spawn(move || {
        let mut shutdown_warn: Option<String> = None;
        if let Some((paths, lockers)) = shutdown_targets
            && !lockers.is_empty()
        {
            match shutdown_lockers(&paths, &lockers, false) {
                Ok(_) => {
                    global_logger().log_best_effort(&LogEntry {
                        app_name: &app_name,
                        step: LogStep::LockerShutdown,
                        outcome: LogOutcome::Success,
                        tx_id: None,
                        detail: &format!("已安全关闭 {} 个占用进程", lockers.len()),
                    });
                }
                Err(e) => {
                    let msg = format!("部分占用进程未能自动关闭（{e}），");
                    global_logger().log_best_effort(&LogEntry {
                        app_name: &app_name,
                        step: LogStep::LockerShutdown,
                        outcome: LogOutcome::Warning,
                        tx_id: None,
                        detail: &msg,
                    });
                    shutdown_warn = Some(msg);
                }
            }
        }

        let opts = RunOptions {
            cancel: Some(cancel),
            ..Default::default()
        };
        let res = run_uninstaller_and_assess(&app, &spec, &opts, Some(client.as_ref()), None);

        let _ = weak.upgrade_in_event_loop(move |ui| {
            with_state(|st| {
                st.uninstall_cancel = None;
            });
            ui.set_waiting_uninstall(false);
            ui.set_waiting_uninstall_text("".into());

            let prefix = shutdown_warn.unwrap_or_default();
            match res {
                Ok((_outcome, assessment)) => {
                    if assessment.disposition
                        == UninstallerStepDisposition::NeedsIncompleteConfirmation
                    {
                        with_state(|st| {
                            st.pending_incomplete_app = Some(app);
                        });
                        ui.set_busy(false);
                        ui.set_incomplete_dialog_title(assessment.prompt_title.into());
                        ui.set_incomplete_dialog_message(
                            format!("{prefix}{}", assessment.prompt_message).into(),
                        );
                        ui.set_incomplete_dialog_visible(true);
                        ui.set_status_text(format!("{prefix}{}", assessment.summary_text).into());
                    } else {
                        let notice = format!("{prefix}{}", assessment.summary_text);
                        spawn_interactive_leftovers(&ui, app, all_apps, Some(notice));
                    }
                }
                Err(WorkflowError::Uninstall(err)) => {
                    let msg = format!("{prefix}{}", format_uninstall_error(&app_name, &err));
                    ui.set_status_text(msg.into());
                    ui.set_busy(false);
                }
                Err(err) => {
                    let msg = format!("{prefix}卸载「{app_name}」异常：{err}");
                    ui.set_status_text(msg.into());
                    ui.set_busy(false);
                }
            }
        });
    });
}

fn open_url_in_browser(ui: &AppWindow, url: String, action_label: String) {
    let weak = ui.as_weak();
    std::thread::spawn(move || {
        let url_h = HSTRING::from(url.as_str());
        // SAFETY: `url_h` 为栈上有效 `HSTRING`，在后台线程打开默认浏览器。
        let ret = unsafe {
            ShellExecuteW(
                None,
                w!("open"),
                &url_h,
                PCWSTR::null(),
                PCWSTR::null(),
                SW_SHOWNORMAL,
            )
        };
        let code = ret.0 as isize;
        let _ = weak.upgrade_in_event_loop(move |ui| {
            if code > 32 {
                ui.set_status_text(format!("已{action_label}：{url}").into());
            } else {
                ui.set_status_text(format!("{action_label}失败（错误码 {code}）").into());
            }
        });
    });
}

fn release_worker_mft_session_best_effort(client: std::sync::Arc<ElevatedClient>) {
    if !client.has_active_session() {
        return;
    }
    std::thread::spawn(move || {
        let _ = client.call(uninstaller_core::ipc::Request::MftReleaseSession);
    });
}

fn open_dir_in_explorer(ui: &AppWindow, path: PathBuf) {
    let weak = ui.as_weak();
    std::thread::spawn(move || {
        if !path.exists() {
            let _ = weak.upgrade_in_event_loop(move |ui| {
                ui.set_status_text(format!("目标路径不存在：{}", path.display()).into());
            });
            return;
        }
        let res = if path.is_file() {
            let select_arg = format!("/select,{}", path.display());
            Command::new("explorer.exe").arg(select_arg).spawn()
        } else {
            Command::new("explorer.exe").arg(&path).spawn()
        };
        let _ = weak.upgrade_in_event_loop(move |ui| match res {
            Ok(_) => ui.set_status_text(format!("已在资源管理器中打开：{}", path.display()).into()),
            Err(e) => ui.set_status_text(format!("打开安装目录失败：{e}").into()),
        });
    });
}

fn spawn_open_regedit(ui: &AppWindow, app: InstalledApp) {
    let app_name = app.display_name().to_owned();
    ui.set_status_text(format!("正在注册表编辑器中定位「{app_name}」…").into());
    let weak = ui.as_weak();
    std::thread::spawn(move || {
        let res = open_in_regedit(&app);
        let _ = weak.upgrade_in_event_loop(move |ui| match res {
            Ok(last_key) => {
                ui.set_status_text(format!("已打开 regedit 并定位到：{last_key}").into());
            }
            Err(err) => {
                ui.set_status_text(format!("在注册表中定位失败：{err}").into());
            }
        });
    });
}

fn start_broken_removal_confirm(ui: &AppWindow, app_id: i32) {
    let Some(app) = with_state(|st| {
        usize::try_from(app_id)
            .ok()
            .and_then(|idx| st.apps.get(idx))
            .cloned()
    }) else {
        return;
    };

    if let Err(err) = check_broken_entry_eligible(&app) {
        ui.set_status_text(format!("不可直接删除此条目：{err}").into());
        return;
    }

    let weak = ui.as_weak();
    std::thread::spawn(move || {
        let preview_res = remove_broken_entry(&app, None, true, None);
        let _ = weak.upgrade_in_event_loop(move |ui| match preview_res {
            Ok(preview) => {
                let app_name = app.display_name().to_owned();
                let needs_elevation =
                    matches!(app.scope, Some(Scope::MachineX64 | Scope::MachineX86));
                with_state(|st| {
                    st.pending_broken_removal = Some(app);
                });
                ui.set_broken_dialog_app_name(app_name.into());
                ui.set_broken_dialog_registry_path(preview.registry_path.into());
                ui.set_broken_dialog_backup_path(preview.backup_file.display().to_string().into());
                ui.set_broken_dialog_needs_elevation(needs_elevation);
                ui.set_broken_dialog_visible(true);
            }
            Err(err) => {
                ui.set_status_text(format!("无法准备失效条目清理：{err}").into());
            }
        });
    });
}

fn spawn_broken_removal_execute(ui: &AppWindow) {
    let Some((app, client)) = with_state(|st| {
        st.pending_broken_removal
            .take()
            .map(|app| (app, st.elevated_client.clone()))
    }) else {
        return;
    };

    let app_name = app.display_name().to_owned();
    ui.set_busy(true);
    ui.set_status_text(format!("正在备份并删除失效条目「{app_name}」…").into());

    let weak = ui.as_weak();
    std::thread::spawn(move || {
        let res = remove_broken_entry(&app, None, false, Some(client.as_ref()));
        let _ = weak.upgrade_in_event_loop(move |ui| match res {
            Ok(report) => {
                let notice = if report.deleted {
                    format!(
                        "已删除失效条目「{app_name}」（已备份至 {}）",
                        report.backup_file.display()
                    )
                } else {
                    format!(
                        "失效条目「{app_name}」处理完成：{}（已备份至 {}）",
                        report.message,
                        report.backup_file.display()
                    )
                };
                start_scan_with_notice(&ui, Some(notice));
            }
            Err(BrokenEntryError::ElevationCancelled) => {
                ui.set_busy(false);
                ui.set_status_text("已取消提权，未删除失效注册表条目".into());
            }
            Err(err) => {
                ui.set_busy(false);
                ui.set_status_text(format!("删除失效条目失败：{err}").into());
            }
        });
    });
}

fn leftover_kind_label(kind: LeftoverKind) -> &'static str {
    kind.label()
}

fn leftover_size_text(size_bytes: u64, kind: LeftoverKind) -> String {
    if size_bytes == 0
        && !matches!(
            kind,
            LeftoverKind::File | LeftoverKind::Dir | LeftoverKind::Shortcut
        )
    {
        return String::new();
    }
    if size_bytes == 0 {
        return "0 KB".to_owned();
    }
    format_size_kb(size_bytes.div_ceil(1024).max(1))
}

fn delete_mode_from_index(idx: i32) -> DeleteMode {
    match idx {
        1 => DeleteMode::RecycleBin,
        2 => DeleteMode::PermanentDelete,
        _ => DeleteMode::Quarantine,
    }
}

fn delete_mode_to_index(mode: DeleteMode) -> i32 {
    match mode {
        DeleteMode::Quarantine => 0,
        DeleteMode::RecycleBin => 1,
        DeleteMode::PermanentDelete | DeleteMode::Shred => 2,
    }
}

fn safety_group_from_index(idx: i32) -> Option<SafetyGroup> {
    match idx {
        0 => Some(SafetyGroup::HighProgramResidue),
        1 => Some(SafetyGroup::PersonalData),
        2 => Some(SafetyGroup::MediumSuspected),
        3 => Some(SafetyGroup::LowConfidence),
        4 => Some(SafetyGroup::Blocked),
        _ => None,
    }
}

fn to_leftover_row_ui_checked(
    entry: &EvaluatedItem,
    group_idx: i32,
    checked: bool,
) -> LeftoverRowUi {
    let evidence_list: Vec<String> = entry
        .item
        .evidence
        .iter()
        .map(|e| e.description())
        .collect();
    let evidence_summary = evidence_list
        .first()
        .cloned()
        .unwrap_or_else(|| "候选残留".to_owned());
    let mut evidence_full = if evidence_list.is_empty() {
        "无附加证据".to_owned()
    } else {
        evidence_list.join("；")
    };
    let blocked = !entry.verdict.allowed;
    let show_alert_reason = blocked || entry.verdict.danger_warning;
    let reason = if show_alert_reason {
        entry.verdict.reasons.join("；")
    } else {
        if !entry.verdict.reasons.is_empty() {
            let notes = entry.verdict.reasons.join("；");
            if evidence_list.is_empty() {
                evidence_full = notes;
            } else {
                evidence_full = format!("{evidence_full}\n裁决说明：{notes}");
            }
        }
        String::new()
    };

    LeftoverRowUi {
        id: SharedString::from(entry.item.id.as_str()),
        kind_label: SharedString::from(leftover_kind_label(entry.item.kind)),
        location: SharedString::from(entry.item.location.display_path()),
        size_text: SharedString::from(leftover_size_text(entry.item.size_bytes, entry.item.kind)),
        evidence_summary: SharedString::from(evidence_summary),
        evidence_full: SharedString::from(evidence_full),
        group: group_idx,
        checked: entry.verdict.allowed && checked,
        blocked,
        reason: SharedString::from(reason),
    }
}

fn to_leftover_row_ui(entry: &EvaluatedItem, group_idx: i32) -> LeftoverRowUi {
    to_leftover_row_ui_checked(entry, group_idx, entry.verdict.default_checked)
}

fn build_leftover_group_model(items: &[EvaluatedItem], group_idx: i32) -> ModelRc<LeftoverRowUi> {
    let rows: Vec<LeftoverRowUi> = items
        .iter()
        .map(|e| to_leftover_row_ui(e, group_idx))
        .collect();
    ModelRc::new(VecModel::from(rows))
}

fn build_session_group_model(
    items: &[EvaluatedItem],
    group_idx: i32,
    session: &LeftoverSession,
) -> ModelRc<LeftoverRowUi> {
    let rows: Vec<LeftoverRowUi> = items
        .iter()
        .map(|e| to_leftover_row_ui_checked(e, group_idx, session.is_checked(&e.item.id)))
        .collect();
    ModelRc::new(VecModel::from(rows))
}

fn build_failed_cleanup_rows(items: &[FailedCleanupItem]) -> ModelRc<CleanupFailedRowUi> {
    let rows: Vec<CleanupFailedRowUi> = items
        .iter()
        .map(|item| CleanupFailedRowUi {
            id: SharedString::from(item.item_id.as_str()),
            kind_label: SharedString::from(leftover_kind_label(item.kind)),
            location: SharedString::from(item.location_display.as_str()),
            error_message: SharedString::from(item.error_message.as_str()),
            can_schedule_reboot: item.can_schedule_reboot_delete,
            scheduled_reboot: item.scheduled_reboot,
        })
        .collect();
    ModelRc::new(VecModel::from(rows))
}

fn sync_leftover_session_to_ui(
    ui: &AppWindow,
    session: &LeftoverSession,
    delete_mode: DeleteMode,
    prefix_notice: Option<&str>,
    reset_collapse: bool,
) {
    let eval = &session.evaluated;
    let ms = session.scan_elapsed.as_secs_f64() * 1000.0;
    let counts_summary = format!(
        "共扫出 {} 项候选（用时 {ms:.1} ms）：🟢 程序残留 {} · 🛡️ 个人数据 {} · 🟡 疑似 {} · 🔴 低置信 {} · ⛔ 已阻止 {}",
        eval.items.len(),
        eval.high_program_residue.len(),
        eval.personal_data.len(),
        eval.medium_suspected.len(),
        eval.low_confidence.len(),
        eval.blocked.len(),
    );
    let summary = match prefix_notice {
        Some(p) if !p.trim().is_empty() => format!("{} ｜ {counts_summary}", p.trim()),
        _ => counts_summary,
    };
    let stats = session.selection_stats();

    ui.set_leftover_preview_mode(false);
    ui.set_leftover_result_mode(false);
    ui.set_leftover_cleanup_busy(false);
    ui.set_leftover_app_name(session.app.display_name().into());
    ui.set_leftover_summary_text(summary.into());
    ui.set_leftover_footer_note(stats.format_footer_text(delete_mode).into());
    ui.set_leftover_selected_count(stats.selected_count as i32);
    ui.set_leftover_delete_mode_index(delete_mode_to_index(delete_mode));
    if reset_collapse {
        ui.set_leftover_show_low(false);
    }
    ui.set_leftover_high_rows(build_session_group_model(
        &eval.high_program_residue,
        0,
        session,
    ));
    ui.set_leftover_personal_rows(build_session_group_model(&eval.personal_data, 1, session));
    ui.set_leftover_medium_rows(build_session_group_model(
        &eval.medium_suspected,
        2,
        session,
    ));
    ui.set_leftover_low_rows(build_session_group_model(&eval.low_confidence, 3, session));
    ui.set_leftover_blocked_rows(build_session_group_model(&eval.blocked, 4, session));
}

fn apply_cleanup_result_to_ui(
    ui: &AppWindow,
    result: &CleanupExecutionResult,
    delete_mode: DeleteMode,
    status_banner: &str,
) {
    let tx_id = result.report.manifest.tx_id.clone();
    let log_path_text = result
        .log_file
        .clone()
        .unwrap_or_else(|| current_operation_log_path(None))
        .display()
        .to_string();

    ui.set_leftover_preview_mode(false);
    ui.set_leftover_cleanup_busy(false);
    ui.set_leftover_result_mode(true);
    ui.set_leftover_app_name(result.report.manifest.app.display_name().into());
    ui.set_leftover_result_succeeded_count(result.report.succeeded_count as i32);
    ui.set_leftover_result_failed_count(result.report.failed_count as i32);
    ui.set_leftover_result_freed_text(
        format_bytes_human(result.report.manifest.total_bytes_freed).into(),
    );
    ui.set_leftover_result_tx_id(tx_id.clone().into());
    ui.set_leftover_result_log_path(log_path_text.into());
    ui.set_leftover_result_headline(status_banner.into());
    ui.set_leftover_result_failed_rows(build_failed_cleanup_rows(&result.failed_items));
    ui.set_leftover_result_can_schedule_reboot(result.has_reboot_candidates());
    ui.set_leftover_result_reboot_busy(false);
    ui.set_leftover_result_reboot_status("".into());
    ui.set_leftover_result_can_open_undo(!tx_id.is_empty() && delete_mode != DeleteMode::Shred);
}

fn normalize_leftover_path_key(p: &Path) -> String {
    normalize_for_compare(p).unwrap_or_else(|_| p.to_string_lossy().to_ascii_lowercase())
}

fn merge_mft_items_dedup(
    items: &mut Vec<LeftoverItem>,
    skipped_reasons: &mut Vec<String>,
    mft_items: Vec<LeftoverItem>,
    fallback_note: Option<String>,
    mft_skipped_reasons: Vec<String>,
) -> usize {
    let mut seen_paths: HashSet<String> = items
        .iter()
        .filter_map(|item| match &item.location {
            LeftoverLocation::Path(p) => Some(normalize_leftover_path_key(p)),
            _ => None,
        })
        .collect();
    let mut added = 0usize;
    for item in mft_items {
        if let LeftoverLocation::Path(ref p) = item.location {
            let key = normalize_leftover_path_key(p);
            if key.is_empty() || !seen_paths.insert(key) {
                continue;
            }
        }
        items.push(item);
        added += 1;
    }
    if let Some(note) = fallback_note {
        let trimmed = note.trim();
        if !trimmed.is_empty() && !skipped_reasons.iter().any(|s| s == trimmed) {
            skipped_reasons.push(note);
        }
    }
    for reason in mft_skipped_reasons {
        let trimmed = reason.trim();
        if !trimmed.is_empty() && !skipped_reasons.iter().any(|s| s == trimmed) {
            skipped_reasons.push(reason);
        }
    }
    added
}

fn scan_and_evaluate_with_optional_mft(
    app: &InstalledApp,
    all_apps: Vec<InstalledApp>,
    include_mft: bool,
    client: &ElevatedClient,
    allow_elevation: bool,
) -> Result<LeftoverSession, WorkflowError> {
    let total_started = Instant::now();
    let scan_ctx = ScanContext::capture_current(all_apps)?;
    let safety_ctx = SafetyContext::from_scan_context(app, &scan_ctx);
    let mut report = scan_leftovers(app, &scan_ctx);
    if include_mft {
        let mft_out =
            search_mft_leftovers_via_worker_or_local(app, &scan_ctx, Some(client), allow_elevation);
        let _ = merge_mft_items_dedup(
            &mut report.items,
            &mut report.skipped_reasons,
            mft_out.items,
            mft_out.fallback_note,
            mft_out.skipped_reasons,
        );
    }
    let evaluated = evaluate_leftovers(report.items, &safety_ctx);
    Ok(LeftoverSession::new(
        app.clone(),
        evaluated,
        total_started.elapsed(),
        report.skipped_reasons,
    ))
}

fn spawn_interactive_leftovers(
    ui: &AppWindow,
    app: InstalledApp,
    all_apps: Vec<InstalledApp>,
    prefix_notice: Option<String>,
) {
    let app_name = app.display_name().to_owned();
    let (include_mft, client) = with_state(|st| {
        (
            st.mft_settings.enable_mft_deep_scan,
            st.elevated_client.clone(),
        )
    });
    ui.set_busy(true);
    ui.set_status_text(
        if include_mft {
            format!("正在深度扫描「{app_name}」的潜在残留（含 NTFS MFT 全盘索引）…")
        } else {
            format!("正在深度扫描「{app_name}」的潜在残留与安全评估…")
        }
        .into(),
    );

    let weak = ui.as_weak();
    std::thread::spawn(move || {
        let res =
            scan_and_evaluate_with_optional_mft(&app, all_apps, include_mft, &client, include_mft);
        let _ = weak.upgrade_in_event_loop(move |ui| match res {
            Ok(session) => {
                let delete_mode = DeleteMode::Quarantine;
                sync_leftover_session_to_ui(
                    &ui,
                    &session,
                    delete_mode,
                    prefix_notice.as_deref(),
                    true,
                );
                let found_count = session.evaluated.items.len();
                with_state(|st| {
                    st.active_delete_mode = delete_mode;
                    st.active_cleanup_result = None;
                    st.active_leftover_session = Some(session);
                });
                ui.set_busy(false);
                ui.set_leftover_dialog_visible(true);
                ui.set_status_text(
                    format!("「{app_name}」残留扫描完成：发现 {found_count} 项候选，请确认后清理")
                        .into(),
                );
            }
            Err(err) => {
                start_scan_with_notice(
                    &ui,
                    Some(format!(
                        "「{app_name}」卸载后扫描残留失败：{err}；已刷新软件列表"
                    )),
                );
            }
        });
    });
}

fn spawn_execute_leftover_cleanup(ui: &AppWindow) {
    let payload = with_state(|st| {
        let session = st.active_leftover_session.as_ref()?;
        let selected_ids = session.selected_ids();
        if selected_ids.is_empty() {
            return None;
        }
        Some((
            session.app.clone(),
            session.evaluated.clone(),
            selected_ids,
            st.active_delete_mode,
            st.settings.retention_policy(),
            st.elevated_client.clone(),
        ))
    });

    let Some((app, evaluated, selected_ids, delete_mode, retention_policy, client)) = payload
    else {
        ui.set_status_text("请先勾选至少一条需要清理的残留项目".into());
        return;
    };

    let app_name = app.display_name().to_owned();
    ui.set_leftover_cleanup_busy(true);
    ui.set_status_text(
        format!(
            "正在清理「{app_name}」选中的 {} 项残留（模式：{}）…",
            selected_ids.len(),
            delete_mode.label()
        )
        .into(),
    );

    let weak = ui.as_weak();
    std::thread::spawn(move || {
        let opts = CleanupOptions {
            delete_mode,
            retention_policy: Some(retention_policy),
            ..Default::default()
        };
        let res = execute_checked_cleanup(
            &app,
            &evaluated,
            &selected_ids,
            &opts,
            Some(client.as_ref()),
            None,
        );

        let _ = weak.upgrade_in_event_loop(move |ui| match res {
            Ok(exec_result) => {
                let banner = if exec_result.report.failed_count == 0 {
                    format!(
                        "已完成清理：成功 {} 项（释放 {}），已写入事务清单与操作日志。",
                        exec_result.report.succeeded_count,
                        format_bytes_human(exec_result.report.manifest.total_bytes_freed)
                    )
                } else {
                    format!(
                        "清理结束：成功 {} 项，失败 {} 项；若因文件被占用失败，可点击下方「安排重启后删除」。",
                        exec_result.report.succeeded_count, exec_result.report.failed_count
                    )
                };
                apply_cleanup_result_to_ui(&ui, &exec_result, delete_mode, &banner);
                with_state(|st| {
                    st.active_leftover_session = None;
                    st.active_cleanup_result = Some(exec_result);
                });
                spawn_undo_refresh(&ui, false);
                start_scan_with_notice(&ui, Some(format!("「{app_name}」{banner}")));
            }
            Err(WorkflowError::Quarantine(QuarantineError::ElevationCancelled)) => {
                ui.set_leftover_cleanup_busy(false);
                ui.set_status_text("已取消管理员提权授权，未执行残留清理".into());
            }
            Err(err) => {
                ui.set_leftover_cleanup_busy(false);
                ui.set_status_text(format!("执行残留清理失败：{err}").into());
            }
        });
    });
}

fn spawn_schedule_reboot_deletes(ui: &AppWindow) {
    let payload = with_state(|st| {
        let res = st.active_cleanup_result.as_ref()?;
        let paths = res.reboot_candidate_paths();
        if paths.is_empty() {
            return None;
        }
        Some((
            res.report.manifest.app.display_name().to_owned(),
            res.report.manifest.tx_id.clone(),
            paths,
            st.elevated_client.clone(),
        ))
    });

    let Some((app_name, tx_id, paths, client)) = payload else {
        ui.set_leftover_result_reboot_status("当前没有需要安排重启后删除的文件项".into());
        return;
    };

    ui.set_leftover_result_reboot_busy(true);
    ui.set_leftover_result_reboot_status(
        "正在向系统登记重启后删除（必要时将请求管理员提权）…".into(),
    );

    let weak = ui.as_weak();
    std::thread::spawn(move || {
        let res = schedule_reboot_deletes_for_tx(
            &app_name,
            None,
            &tx_id,
            &paths,
            false,
            Some(client.as_ref()),
            None,
        );

        let _ = weak.upgrade_in_event_loop(move |ui| {
            ui.set_leftover_result_reboot_busy(false);
            match res {
                Ok(summary) => {
                    let updated = with_state(|st| {
                        let res_mut = st.active_cleanup_result.as_mut()?;
                        for item in &mut res_mut.failed_items {
                            if let Some(p) = &item.path
                                && summary
                                    .scheduled_paths
                                    .iter()
                                    .any(|sp| sp.to_string_lossy().eq_ignore_ascii_case(&p.to_string_lossy()))
                            {
                                item.scheduled_reboot = true;
                            }
                        }
                        Some((
                            build_failed_cleanup_rows(&res_mut.failed_items),
                            res_mut.has_reboot_candidates(),
                        ))
                    });
                    if let Some((rows, still_has_candidates)) = updated {
                        ui.set_leftover_result_failed_rows(rows);
                        ui.set_leftover_result_can_schedule_reboot(still_has_candidates);
                    }

                    let msg = if summary.failed.is_empty() {
                        format!(
                            "已为 {} 个被占用/受限项目登记「重启后删除」，将在下次系统重启时自动清理。",
                            summary.scheduled_paths.len()
                        )
                    } else {
                        let first_err = summary
                            .failed
                            .first()
                            .map(|(_, e)| e.as_str())
                            .unwrap_or("未知错误");
                        format!(
                            "已登记 {} 项，另有 {} 项失败（{first_err}）",
                            summary.scheduled_paths.len(),
                            summary.failed.len()
                        )
                    };
                    ui.set_leftover_result_reboot_status(msg.clone().into());
                    ui.set_status_text(msg.into());
                    spawn_undo_refresh(&ui, false);
                }
                Err(WorkflowError::Quarantine(QuarantineError::ElevationCancelled)) => {
                    ui.set_leftover_result_reboot_status(
                        "用户取消了管理员提权，未能登记重启后删除".into(),
                    );
                }
                Err(err) => {
                    ui.set_leftover_result_reboot_status(
                        format!("安排重启后删除失败：{err}").into(),
                    );
                }
            }
        });
    });
}

fn spawn_preview_leftovers(ui: &AppWindow, app: InstalledApp, all_apps: Vec<InstalledApp>) {
    let app_name = app.display_name().to_owned();
    let (include_mft, client) = with_state(|st| {
        (
            st.mft_settings.enable_mft_deep_scan,
            st.elevated_client.clone(),
        )
    });
    ui.set_busy(true);
    ui.set_status_text(
        if include_mft {
            format!("正在扫描「{app_name}」的潜在残留（只读预览 + NTFS MFT）…")
        } else {
            format!("正在扫描「{app_name}」的潜在残留（只读预览）…")
        }
        .into(),
    );

    let weak = ui.as_weak();
    std::thread::spawn(move || {
        let result =
            scan_and_evaluate_with_optional_mft(&app, all_apps, include_mft, &client, include_mft)
                .map(|session| {
                    (
                        session.scan_elapsed,
                        session.skipped_reasons,
                        session.evaluated,
                    )
                });

        let _ = weak.upgrade_in_event_loop(move |ui| {
            ui.set_busy(false);
            match result {
                Ok((elapsed, skipped_reasons, evaluated)) => {
                    with_state(|st| {
                        st.active_leftover_session = None;
                        st.active_cleanup_result = None;
                    });
                    let ms = elapsed.as_secs_f64() * 1000.0;
                    let total_default_bytes: u64 = evaluated
                        .high_program_residue
                        .iter()
                        .filter(|e| e.verdict.default_checked)
                        .map(|e| e.item.size_bytes)
                        .sum();

                    let summary = format!(
                        "共扫出 {} 项候选（用时 {ms:.1} ms）：🟢 程序残留 {} · 🛡️ 个人数据 {} · 🟡 疑似 {} · 🔴 低置信 {} · ⛔ 已阻止 {}",
                        evaluated.items.len(),
                        evaluated.high_program_residue.len(),
                        evaluated.personal_data.len(),
                        evaluated.medium_suspected.len(),
                        evaluated.low_confidence.len(),
                        evaluated.blocked.len(),
                    );
                    let footer = if skipped_reasons.is_empty() {
                        format!(
                            "默认建议清理：{} 项（约 {}）；只读预览模式不会执行任何删除",
                            evaluated.high_program_residue.len(),
                            format_dir_size_bytes(total_default_bytes)
                        )
                    } else {
                        format!(
                            "只读预览模式 · 跳过提示：{}",
                            skipped_reasons.join("；")
                        )
                    };

                    ui.set_leftover_preview_mode(true);
                    ui.set_leftover_result_mode(false);
                    ui.set_leftover_cleanup_busy(false);
                    ui.set_leftover_selected_count(0);
                    ui.set_leftover_delete_mode_index(0);
                    ui.set_leftover_app_name(app_name.clone().into());
                    ui.set_leftover_summary_text(summary.clone().into());
                    ui.set_leftover_footer_note(footer.into());
                    ui.set_leftover_show_low(false);
                    ui.set_leftover_high_rows(build_leftover_group_model(
                        &evaluated.high_program_residue,
                        0,
                    ));
                    ui.set_leftover_personal_rows(build_leftover_group_model(
                        &evaluated.personal_data,
                        1,
                    ));
                    ui.set_leftover_medium_rows(build_leftover_group_model(
                        &evaluated.medium_suspected,
                        2,
                    ));
                    ui.set_leftover_low_rows(build_leftover_group_model(
                        &evaluated.low_confidence,
                        3,
                    ));
                    ui.set_leftover_blocked_rows(build_leftover_group_model(
                        &evaluated.blocked,
                        4,
                    ));
                    ui.set_leftover_dialog_visible(true);
                    ui.set_status_text(format!("「{app_name}」残留预览完成：{summary}").into());
                }
                Err(err) => {
                    ui.set_status_text(format!("残留预览扫描失败：{err}").into());
                }
            }
        });
    });
}

fn open_leftover_location(ui: &AppWindow, loc: &str) {
    let trimmed = loc.trim();
    if trimmed.is_empty() {
        return;
    }

    let upper = trimmed.to_ascii_uppercase();
    if upper.starts_with("HKLM\\")
        || upper.starts_with("HKCU\\")
        || upper.starts_with("HKCR\\")
        || upper.starts_with("HKEY_LOCAL_MACHINE\\")
        || upper.starts_with("HKEY_CURRENT_USER\\")
        || upper.starts_with("HKEY_CLASSES_ROOT\\")
    {
        let reg_part = trimmed
            .split(" -> ")
            .next()
            .unwrap_or(trimmed)
            .split(" [")
            .next()
            .unwrap_or(trimmed);
        let dummy_app = InstalledApp {
            registry_path: reg_part.to_owned(),
            ..Default::default()
        };
        spawn_open_regedit(ui, dummy_app);
        return;
    }

    if trimmed.starts_with("服务")
        || trimmed.starts_with("计划任务:")
        || trimmed.starts_with("防火墙规则")
    {
        let owned_trimmed = trimmed.to_owned();
        let rhs_candidate = trimmed
            .split_once(" -> ")
            .map(|(_, rhs)| rhs.trim().to_owned());
        let svc_name = if trimmed.starts_with("服务")
            && let Some((_, rest)) = trimmed.split_once(':')
        {
            let clean = rest
                .trim()
                .split(" -> ")
                .next()
                .unwrap_or("")
                .split(" [")
                .next()
                .unwrap_or("")
                .trim()
                .to_owned();
            (!clean.is_empty()).then_some(clean)
        } else {
            None
        };
        let weak = ui.as_weak();
        std::thread::spawn(move || {
            let resolved_path = rhs_candidate.and_then(|cand| {
                let p = PathBuf::from(&cand);
                if p.exists() {
                    Some(p)
                } else {
                    p.parent()
                        .filter(|parent| parent.exists())
                        .map(Path::to_path_buf)
                }
            });
            let _ = weak.upgrade_in_event_loop(move |ui| {
                if let Some(p) = resolved_path {
                    open_dir_in_explorer(&ui, p);
                } else if let Some(svc) = svc_name {
                    let dummy_app = InstalledApp {
                        registry_path: format!(r"HKLM\SYSTEM\CurrentControlSet\Services\{svc}"),
                        ..Default::default()
                    };
                    spawn_open_regedit(&ui, dummy_app);
                } else {
                    ui.set_status_text(
                        format!("系统级对象暂不支持直接定位文件：{owned_trimmed}").into(),
                    );
                }
            });
        });
        return;
    }

    let owned_trimmed = trimmed.to_owned();
    let p = PathBuf::from(&owned_trimmed);
    let weak = ui.as_weak();
    std::thread::spawn(move || {
        let resolved = if p.exists() {
            Some(p)
        } else {
            p.parent()
                .filter(|parent| parent.exists())
                .map(Path::to_path_buf)
        };
        let _ = weak.upgrade_in_event_loop(move |ui| {
            if let Some(target) = resolved {
                open_dir_in_explorer(&ui, target);
            } else {
                let _ = LeftoverLocation::Path(PathBuf::from(&owned_trimmed));
                ui.set_status_text(format!("目标路径已不存在：{owned_trimmed}").into());
            }
        });
    });
}

fn select_app_for_detail(ui: &AppWindow, app_id: Option<usize>) {
    with_state(|st| {
        st.selected_app_id = app_id;
        ui.set_current_row(st.selected_visible_row());
        ui.set_detail(st.current_detail_ui());
    });
}

fn force_clean_row_to_ui(row: &force_clean_ui::ForceCleanLeftoverRowView) -> LeftoverRowUi {
    LeftoverRowUi {
        id: row.id.clone().into(),
        kind_label: row.kind_label.clone().into(),
        location: row.location.clone().into(),
        size_text: row.size_text.clone().into(),
        evidence_summary: row.evidence_summary.clone().into(),
        evidence_full: row.evidence_full.clone().into(),
        group: row.group,
        checked: row.checked,
        blocked: row.blocked,
        reason: row.reason.clone().into(),
    }
}

fn apply_force_clean_snapshot(ui: &AppWindow, snap: &force_clean_ui::ForceCleanDialogSnapshot) {
    let rows: Vec<LeftoverRowUi> = snap
        .leftover_rows
        .iter()
        .map(force_clean_row_to_ui)
        .collect();
    ui.set_force_clean_open(snap.dialog_open);
    ui.set_force_clean_target_path(snap.target_path_input.clone().into());
    ui.set_force_clean_from_drop_not_found(snap.from_drop_not_found);
    ui.set_force_clean_drop_guidance(snap.drop_guidance_text.clone().into());
    ui.set_force_clean_analyzing(snap.is_analyzing);
    ui.set_force_clean_cleaning(snap.is_cleaning);
    ui.set_force_clean_status_text(snap.status_text.clone().into());
    ui.set_force_clean_precheck_blocked(snap.precheck_blocked);
    ui.set_force_clean_blocked_kind(snap.blocked_kind_label.clone().into());
    ui.set_force_clean_blocked_reason(snap.blocked_reason.clone().into());
    ui.set_force_clean_conflicting_apps(snap.conflicting_apps_text.clone().into());
    ui.set_force_clean_has_located_match(snap.has_located_match);
    ui.set_force_clean_located_app_name(snap.located_app_name.clone().into());
    ui.set_force_clean_located_app_detail(snap.located_app_detail.clone().into());
    ui.set_force_clean_preview(ForceCleanPreviewUi {
        has_preview: snap.preview.has_preview,
        app_name: snap.preview.app_name.clone().into(),
        publisher: snap.preview.publisher.clone().into(),
        version: snap.preview.version.clone().into(),
        file_description: snap.preview.file_description.clone().into(),
        main_exe: snap.preview.main_exe.clone().into(),
        target_dir: snap.preview.target_dir.clone().into(),
        resolved_target: snap.preview.resolved_target.clone().into(),
        shortcut_path: snap.preview.shortcut_path.clone().into(),
        inferred_terms: snap.preview.inferred_terms.clone().into(),
        pe_source_note: snap.preview.pe_source_note.clone().into(),
    });
    ui.set_force_clean_has_scan_result(snap.has_scan_result);
    ui.set_force_clean_rows(ModelRc::new(VecModel::from(rows)));
    ui.set_force_clean_high_count(snap.high_count);
    ui.set_force_clean_personal_count(snap.personal_count);
    ui.set_force_clean_medium_count(snap.medium_count);
    ui.set_force_clean_low_count(snap.low_count);
    ui.set_force_clean_blocked_count(snap.blocked_count);
    ui.set_force_clean_selected_count(snap.selected_count);
    ui.set_force_clean_selected_size_text(snap.selected_size_text.clone().into());
    ui.set_force_clean_use_recycle_bin(snap.use_recycle_bin);
    ui.set_force_clean_show_low_confidence(snap.show_low_confidence);
    ui.set_force_clean_has_cleanup_result(snap.has_cleanup_result);
    ui.set_force_clean_cleanup_summary(snap.cleanup_summary_text.clone().into());
    ui.set_force_clean_tx_id(snap.tx_id.clone().into());
}

fn update_force_clean_in_memory<F>(ui: &AppWindow, op: F)
where
    F: FnOnce(
        &mut force_clean_ui::ForceCleanController,
    ) -> force_clean_ui::ForceCleanDialogSnapshot,
{
    let controller = with_state(|st| st.force_clean_controller.clone());
    let mut guard = controller.lock().unwrap_or_else(|e| e.into_inner());
    let snap = op(&mut guard);
    apply_force_clean_snapshot(ui, &snap);
}

fn spawn_force_clean_inspect(ui: &AppWindow, raw_path: String, preview_only: bool) {
    let trimmed = raw_path.trim().to_owned();
    if trimmed.is_empty() {
        update_force_clean_in_memory(ui, |ctrl| ctrl.set_target_path_input(""));
        return;
    }

    let (controller, all_apps) =
        with_state(|st| (st.force_clean_controller.clone(), st.apps.clone()));
    {
        let mut guard = controller.lock().unwrap_or_else(|e| e.into_inner());
        let snap = guard.mark_analyzing(&trimmed, preview_only);
        apply_force_clean_snapshot(ui, &snap);
    }

    let weak = ui.as_weak();
    force_clean_ui::spawn_force_clean_inspect_task(
        PathBuf::from(&trimmed),
        all_apps,
        preview_only,
        None,
        move |res| {
            let _ = weak.upgrade_in_event_loop(move |ui| match res {
                Ok(inspect_res) => {
                    update_force_clean_in_memory(&ui, move |ctrl| {
                        ctrl.apply_inspect_result(inspect_res, preview_only)
                    });
                }
                Err(err) => {
                    update_force_clean_in_memory(&ui, move |ctrl| {
                        let mut snap = ctrl.set_target_path_input(&trimmed);
                        snap.is_analyzing = false;
                        snap.status_text = format!("检查目标失败：{err}");
                        snap
                    });
                }
            });
        },
    );
}

fn spawn_force_clean_cleanup(ui: &AppWindow) {
    let (controller, client) = with_state(|st| {
        (
            st.force_clean_controller.clone(),
            st.elevated_client.clone(),
        )
    });
    let (payload, snap_cleaning) = {
        let mut guard = controller.lock().unwrap_or_else(|e| e.into_inner());
        let Some(payload) = guard.build_cleanup_payload() else {
            return;
        };
        let snap = guard.mark_cleaning();
        (payload, snap)
    };
    apply_force_clean_snapshot(ui, &snap_cleaning);

    let (app, evaluated, selected_ids, delete_mode) = payload;
    let opts = CleanupOptions {
        delete_mode,
        ..CleanupOptions::default()
    };
    let weak = ui.as_weak();
    force_clean_ui::spawn_force_clean_cleanup_task(
        app,
        evaluated,
        selected_ids,
        opts,
        Some(client),
        move |res| {
            let _ = weak.upgrade_in_event_loop(move |ui| {
                let snap = {
                    let controller = with_state(|st| st.force_clean_controller.clone());
                    let mut guard = controller.lock().unwrap_or_else(|e| e.into_inner());
                    let snap = guard.apply_cleanup_result(res);
                    apply_force_clean_snapshot(&ui, &snap);
                    snap
                };
                if snap.has_cleanup_result {
                    ui.set_status_text(snap.cleanup_summary_text.into());
                    spawn_undo_refresh(&ui, false);
                    start_scan(&ui);
                }
            });
        },
    );
}

fn apply_ui_locate_instruction(ui: &AppWindow, instr: drag_drop::UiLocateInstruction) {
    ui.set_ctx_menu_visible(false);
    ui.set_active_category(instr.category_index);
    if instr.clear_search {
        ui.set_search_text("".into());
    }
    if instr.clear_quick_filters {
        ui.set_filter_recent_7d(false);
        ui.set_filter_gt_1gb(false);
        ui.set_filter_broken(false);
        ui.set_filter_unused_180d(false);
        ui.set_filter_unsigned(false);
        ui.set_filter_traced(false);
    }

    let vis_row = with_state(|st| {
        st.active_category = instr.actual_category;
        if instr.clear_search {
            st.query.clear();
        }
        if instr.clear_quick_filters {
            st.filters = QuickFilters::default();
        }
        if instr.app_index < st.apps.len() {
            st.selected_app_id = Some(instr.app_index);
        }
        st.recompute();
        refresh_view(ui, st);
        st.visible
            .iter()
            .position(|&id| id == instr.app_index)
            .map(|i| i as i32)
    });

    if instr.scroll_to_item
        && let Some(row_idx) = vis_row
    {
        ui.invoke_select_visible_row(row_idx);
    }
    if instr.open_details_drawer {
        ui.set_drawer_open(true);
    }
    ui.set_status_text(instr.status_message.into());
}

fn apply_drop_locate_action(ui: &AppWindow, action: drag_drop::DropLocateAction) {
    match action {
        drag_drop::DropLocateAction::LocateExistingApp(instr) => {
            apply_ui_locate_instruction(ui, instr);
        }
        drag_drop::DropLocateAction::PromptForceClean(prompt) => {
            let preview_path = prompt.prefill_path.display().to_string();
            update_force_clean_in_memory(ui, |ctrl| ctrl.open_from_drop_prompt(&prompt));
            spawn_force_clean_inspect(ui, preview_path, true);
        }
    }
}

fn apply_hunter_snapshot(ui: &AppWindow, snap: &hunter::HunterDialogSnapshot) {
    ui.set_hunter_dialog_open(snap.dialog_open);
    ui.set_hunter_is_picking(snap.is_picking);
    ui.set_hunter_is_ending_process(snap.is_ending_process);
    ui.set_hunter_result_kind(snap.result_kind);
    ui.set_hunter_badge_text(snap.badge_text.clone().into());
    ui.set_hunter_title_text(snap.title_text.clone().into());
    ui.set_hunter_status_message(snap.status_message.clone().into());
    ui.set_hunter_pid(snap.pid);
    ui.set_hunter_exe_path(snap.exe_path.clone().into());
    ui.set_hunter_target_dir(snap.target_dir.clone().into());
    ui.set_hunter_window_title(snap.window_title.clone().into());
    ui.set_hunter_matched_source_label(snap.matched_source_label.clone().into());
    ui.set_hunter_matched_app_name(snap.matched_app_name.clone().into());
    ui.set_hunter_matched_app_index(snap.matched_app_index);
    ui.set_hunter_can_locate_and_uninstall(snap.can_locate_and_uninstall);
    ui.set_hunter_can_force_clean(snap.can_force_clean);
    ui.set_hunter_can_open_dir(snap.can_open_dir);
    ui.set_hunter_can_end_process(snap.can_end_process);
    ui.set_hunter_needs_force_kill_confirm(snap.needs_force_kill_confirm);
    ui.set_hunter_action_feedback(snap.action_feedback.clone().into());
}

fn update_hunter_in_memory<F>(ui: &AppWindow, f: F)
where
    F: FnOnce(&mut hunter::HunterController) -> hunter::HunterDialogSnapshot,
{
    let snap = with_state(|st| {
        let mut guard = st
            .hunter_controller
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        f(&mut guard)
    });
    apply_hunter_snapshot(ui, &snap);
}

fn start_hunter_pick_session(ui: &AppWindow) {
    let apps = with_state(|st| st.apps.clone());
    let owner_hwnd = drag_drop::find_main_window_on_current_thread().map(|h| h.0 as isize);
    update_hunter_in_memory(ui, |ctrl| ctrl.open_picking());
    ui.set_status_text("已进入猎人模式：请点击或松开目标程序窗口，按 Esc 或右键取消".into());

    let weak = ui.as_weak();
    hunter::spawn_hunter_picker(
        apps,
        hunter::HunterPickerOptions::for_owner(owner_hwnd),
        move |res| {
            let _ = weak.upgrade_in_event_loop(move |ui| match res {
                Ok(outcome) => {
                    let matched_instr = match &outcome.status {
                        hunter::HunterPickStatus::MatchedApp { instruction, .. } => {
                            Some(instruction.clone())
                        }
                        _ => None,
                    };
                    update_hunter_in_memory(&ui, |ctrl| ctrl.apply_outcome(outcome));
                    if let Some(instr) = matched_instr {
                        ui.set_main_nav_tab(0);
                        apply_ui_locate_instruction(&ui, instr);
                    } else {
                        let status = ui.get_hunter_status_message().to_string();
                        if !status.is_empty() {
                            ui.set_status_text(status.into());
                        }
                    }
                }
                Err(err) => {
                    update_hunter_in_memory(&ui, |ctrl| ctrl.apply_error(&err));
                    ui.set_status_text(format!("猎人模式启动失败：{err}").into());
                }
            });
        },
    );
}

fn spawn_hunter_end_process(ui: &AppWindow, force_kill: bool) {
    let target = with_state(|st| {
        let guard = st
            .hunter_controller
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        guard
            .target_process_for_end()
            .map(|t| (t, st.elevated_client.clone()))
    });
    let Some(((pid, exe_path), client)) = target else {
        return;
    };
    update_hunter_in_memory(ui, |ctrl| ctrl.mark_ending_process(force_kill));
    let weak = ui.as_weak();
    std::thread::spawn(move || {
        let res = hunter::end_hunter_target_process_with_options(
            pid,
            &exe_path,
            force_kill,
            false,
            Some(client.as_ref()),
        );
        let _ = weak.upgrade_in_event_loop(move |ui| {
            update_hunter_in_memory(&ui, |ctrl| ctrl.apply_end_process_result(res));
            let feedback = ui.get_hunter_action_feedback().to_string();
            if !feedback.is_empty() {
                ui.set_status_text(feedback.into());
            }
        });
    });
}

fn apply_trace_snapshot(ui: &AppWindow, snap: &trace_ui::TraceDialogSnapshot) {
    let file_rows: Vec<TraceFileRowUi> = snap
        .file_rows
        .iter()
        .map(|f| TraceFileRowUi {
            action_label: f.action_label.clone().into(),
            action_code: f.action_code,
            path: f.path.clone().into(),
            file_name: f.file_name.clone().into(),
            kind_label: f.kind_label.clone().into(),
            size_text: f.size_text.clone().into(),
            is_temp: f.is_temp,
            source_label: f.source_label.clone().into(),
        })
        .collect();
    let reg_rows: Vec<TraceRegRowUi> = snap
        .reg_rows
        .iter()
        .map(|r| TraceRegRowUi {
            action_label: r.action_label.clone().into(),
            action_code: r.action_code,
            full_path: r.full_path.clone().into(),
            value_name: r.value_name.clone().into(),
            is_hotspot: r.is_hotspot,
        })
        .collect();
    let archive_rows: Vec<TraceArchiveRowUi> = snap
        .archive_rows
        .iter()
        .map(|a| TraceArchiveRowUi {
            trace_id: a.trace_id.clone().into(),
            app_name: a.app_name.clone().into(),
            app_id: a.app_id.clone().into(),
            version: a.version.clone().into(),
            integrity_label: a.integrity_label.clone().into(),
            integrity_code: a.integrity_code,
            finished_at: a.finished_at.clone().into(),
            changes_summary: a.changes_summary.clone().into(),
            installer_name: a.installer_name.clone().into(),
        })
        .collect();

    ui.set_trace_dialog_visible(snap.visible);
    ui.set_trace_installer_path(snap.installer_path.clone().into());
    ui.set_trace_extra_args(snap.extra_args.clone().into());
    ui.set_trace_keep_temp_files(snap.keep_temp_files);
    ui.set_trace_phase_code(snap.phase_code);
    ui.set_trace_engine_usn_elevated(snap.engine_usn_elevated);
    ui.set_trace_engine_mode_label(snap.engine_mode_label.clone().into());
    ui.set_trace_engine_mode_detail(snap.engine_mode_detail.clone().into());
    ui.set_trace_status_banner_title(snap.status_banner_title.clone().into());
    ui.set_trace_status_banner_detail(snap.status_banner_detail.clone().into());
    ui.set_trace_error_message(snap.error_message.clone().into());
    ui.set_trace_associated_app_name(snap.associated_app_name.clone().into());
    ui.set_trace_associated_app_id(snap.associated_app_id.clone().into());
    ui.set_trace_installer_sha256(snap.installer_sha256.clone().into());
    ui.set_trace_integrity_label(snap.integrity_label.clone().into());
    ui.set_trace_integrity_code(snap.integrity_code);
    ui.set_trace_duration_text(snap.trace_duration_text.clone().into());
    ui.set_trace_created_files_count(snap.created_files_count);
    ui.set_trace_reg_changes_count(snap.reg_changes_count);
    ui.set_trace_filtered_noise_count(snap.filtered_noise_count);
    ui.set_trace_file_rows(ModelRc::new(VecModel::from(file_rows)));
    ui.set_trace_reg_rows(ModelRc::new(VecModel::from(reg_rows)));
    ui.set_trace_archive_rows(ModelRc::new(VecModel::from(archive_rows)));
}

fn update_trace_in_memory<F>(ui: &AppWindow, op: F)
where
    F: FnOnce(&mut trace_ui::TraceDialogController) -> trace_ui::TraceDialogSnapshot,
{
    let controller = with_state(|st| st.trace_controller.clone());
    let mut guard = controller.lock().unwrap_or_else(|e| e.into_inner());
    let snap = op(&mut guard);
    apply_trace_snapshot(ui, &snap);
}

fn spawn_trace_run(ui: &AppWindow, installer_path: String, extra_args: String, keep_temp: bool) {
    let (controller, client) =
        with_state(|st| (st.trace_controller.clone(), st.elevated_client.clone()));
    let elevated_worker = client.has_active_session();
    let is_elevated = uninstaller_core::is_current_process_elevated();

    let begin_res = {
        let mut guard = controller.lock().unwrap_or_else(|e| e.into_inner());
        guard.set_engine_mode(elevated_worker, is_elevated);
        let res = guard.begin_trace(&installer_path, &extra_args, keep_temp);
        let snap = guard.snapshot();
        apply_trace_snapshot(ui, &snap);
        res
    };

    let Ok((opts, _cancel)) = begin_res else {
        return;
    };

    ui.set_status_text("正在追踪安装包运行并采集变更…".into());
    let weak = ui.as_weak();
    trace_ui::spawn_install_and_trace_task(opts, Some(client), move |result| {
        let _ = weak.upgrade_in_event_loop(move |ui| match result {
            Ok(log) => {
                let app_title = if log.app_name.trim().is_empty() {
                    log.app_id.clone()
                } else {
                    log.app_name.clone()
                };
                let files = log.created_files_count();
                let regs = log.reg_changes_count();
                update_trace_in_memory(&ui, move |ctrl| {
                    ctrl.apply_completed(log);
                    ctrl.snapshot()
                });
                ui.set_trace_active_tab(0);
                start_scan_with_notice(
                    &ui,
                    Some(format!(
                        "「{app_title}」安装追踪完成（新增 {files} 文件 · {regs} 注册表），正在刷新列表"
                    )),
                );
            }
            Err(err) => {
                let msg = format!("安装追踪失败：{err}");
                update_trace_in_memory(&ui, move |ctrl| {
                    ctrl.apply_failed(err);
                    ctrl.snapshot()
                });
                ui.set_status_text(msg.into());
            }
        });
    });
}

fn apply_undo_snapshot(ui: &AppWindow, snap: &undo_ui::UndoCenterSnapshot) {
    let tx_rows: Vec<UndoTxRowUi> = snap
        .transactions
        .iter()
        .map(|t| UndoTxRowUi {
            tx_id: t.tx_id.clone().into(),
            app_name: t.app_name.clone().into(),
            created_at: t.created_at.clone().into(),
            size_text: t.size_text.clone().into(),
            item_count: t.item_count,
            done_count: t.done_count,
            failed_count: t.failed_count,
            restored_count: t.restored_count,
            status_code: t.status_code,
            status_label: t.status_label.clone().into(),
            delete_mode_label: t.delete_mode_label.clone().into(),
            can_restore: t.can_restore,
        })
        .collect();
    let item_rows: Vec<UndoItemRowUi> = snap
        .selected_items
        .iter()
        .map(|item| UndoItemRowUi {
            item_id: item.item_id.clone().into(),
            kind_label: item.kind_label.clone().into(),
            original_location: item.original_location.clone().into(),
            backup_location: item.backup_location.clone().into(),
            size_text: item.size_text.clone().into(),
            status_code: item.status_code,
            status_label: item.status_label.clone().into(),
            error_message: item.error_message.clone().into(),
            pending_reboot: item.pending_reboot,
            checked: item.checked,
            can_restore: item.can_restore,
        })
        .collect();

    ui.set_undo_total_size_text(snap.total_size_text.clone().into());
    ui.set_undo_tx_count(snap.transactions.len() as i32);
    ui.set_undo_policy_summary_text(snap.policy_summary_text.clone().into());
    ui.set_undo_status_message(snap.status_message.clone().into());
    ui.set_undo_has_pending_crash(snap.has_pending_crash);
    ui.set_undo_pending_crash_tx_id(snap.pending_crash_tx_id.clone().into());
    ui.set_undo_pending_crash_summary(snap.pending_crash_summary.clone().into());
    ui.set_undo_transactions(ModelRc::new(VecModel::from(tx_rows)));
    ui.set_undo_selected_tx_id(snap.selected_tx_id.clone().into());
    ui.set_undo_selected_tx_title(snap.selected_tx_title.clone().into());
    ui.set_undo_selected_tx_meta(snap.selected_tx_meta.clone().into());
    ui.set_undo_selected_tx_can_restore(snap.selected_tx_can_restore);
    ui.set_undo_selected_items(ModelRc::new(VecModel::from(item_rows)));
    ui.set_undo_selected_checked_count(snap.selected_checked_count);
    ui.set_undo_overwrite_conflicts(snap.overwrite_conflicts);
}

fn update_undo_in_memory<F>(ui: &AppWindow, op: F)
where
    F: FnOnce(&mut undo_ui::UndoCenterController) -> undo_ui::UndoCenterSnapshot,
{
    let controller = with_state(|st| st.undo_controller.clone());
    let mut guard = controller.lock().unwrap_or_else(|e| e.into_inner());
    let snap = op(&mut guard);
    apply_undo_snapshot(ui, &snap);
}

fn spawn_undo_refresh(ui: &AppWindow, startup_check: bool) {
    spawn_undo_refresh_with_select(ui, startup_check, None);
}

fn spawn_undo_refresh_with_select(
    ui: &AppWindow,
    startup_check: bool,
    select_tx_id: Option<String>,
) {
    let controller = with_state(|st| st.undo_controller.clone());
    if !startup_check {
        ui.set_undo_busy(true);
    }
    let weak = ui.as_weak();
    undo_ui::spawn_undo_task(
        None,
        move |_| {
            let mut guard = controller.lock().unwrap_or_else(|e| e.into_inner());
            let snap = guard.refresh()?;
            if let Some(ref tx_id) = select_tx_id
                && !tx_id.trim().is_empty()
            {
                return Ok(guard.select_transaction(tx_id));
            }
            Ok(snap)
        },
        move |res| {
            let _ = weak.upgrade_in_event_loop(move |ui| {
                ui.set_undo_busy(false);
                match res {
                    Ok(snap) => {
                        let has_crash = snap.has_pending_crash;
                        let summary = snap.pending_crash_summary.clone();
                        apply_undo_snapshot(&ui, &snap);
                        if startup_check && has_crash {
                            ui.set_status_text(format!("检测到未完成隔离事务：{summary}").into());
                        } else if !startup_check {
                            ui.set_status_text(
                                format!(
                                    "撤销中心已刷新：{} 笔事务，隔离区共 {}（{} 字节）",
                                    snap.transactions.len(),
                                    snap.total_size_text,
                                    snap.total_bytes
                                )
                                .into(),
                            );
                        }
                    }
                    Err(err) => {
                        if !startup_check {
                            ui.set_undo_status_message(format!("刷新撤销中心失败：{err}").into());
                        }
                    }
                }
            });
        },
    );
}

fn spawn_undo_action<F>(ui: &AppWindow, pass_client: bool, rescan_after: bool, op: F)
where
    F: FnOnce(
            &mut undo_ui::UndoCenterController,
            Option<&ElevatedClient>,
        )
            -> Result<undo_ui::UndoActionOutput, uninstaller_core::quarantine::QuarantineError>
        + Send
        + 'static,
{
    let (controller, client) = with_state(|st| {
        (
            st.undo_controller.clone(),
            pass_client.then(|| st.elevated_client.clone()),
        )
    });
    ui.set_undo_busy(true);
    let weak = ui.as_weak();
    undo_ui::spawn_undo_task(
        client,
        move |cli| {
            let mut guard = controller.lock().unwrap_or_else(|e| e.into_inner());
            op(&mut guard, cli)
        },
        move |res| {
            let _ = weak.upgrade_in_event_loop(move |ui| {
                ui.set_undo_busy(false);
                match res {
                    Ok(out) => {
                        apply_undo_snapshot(&ui, &out.snapshot);
                        ui.set_status_text(out.message.clone().into());
                        if rescan_after && !out.needs_conflict_confirmation {
                            start_scan(&ui);
                        }
                    }
                    Err(err) => {
                        let msg = format!("撤销中心操作失败：{err}");
                        ui.set_undo_status_message(msg.clone().into());
                        ui.set_status_text(msg.into());
                    }
                }
            });
        },
    );
}

fn batch_leftover_rows_to_model(rows: &[batch_ui::BatchLeftoverRowView]) -> ModelRc<LeftoverRowUi> {
    let ui_rows: Vec<LeftoverRowUi> = rows
        .iter()
        .map(|r| LeftoverRowUi {
            id: SharedString::from(r.id.as_str()),
            kind_label: SharedString::from(r.kind_label.as_str()),
            location: SharedString::from(r.location.as_str()),
            size_text: SharedString::from(r.size_text.as_str()),
            evidence_summary: SharedString::from(r.evidence_summary.as_str()),
            evidence_full: SharedString::from(r.evidence_full.as_str()),
            group: r.group,
            checked: r.checked,
            blocked: r.blocked,
            reason: SharedString::from(r.reason.as_str()),
        })
        .collect();
    ModelRc::new(VecModel::from(ui_rows))
}

fn apply_batch_snapshot(ui: &AppWindow, snap: &batch_ui::BatchQueueDialogSnapshot) {
    let queue_rows: Vec<BatchQueueItemUi> = snap
        .queue_items
        .iter()
        .map(|it| BatchQueueItemUi {
            item_id: SharedString::from(it.item_id.as_str()),
            app_name: SharedString::from(it.app_name.as_str()),
            version: SharedString::from(it.version.as_str()),
            installer_kind_label: SharedString::from(it.installer_kind_label.as_str()),
            installer_kind_full: SharedString::from(it.installer_kind_full.as_str()),
            can_silent: it.can_silent,
            is_silent: it.is_silent,
            mode_label: SharedString::from(it.mode_label.as_str()),
            mode_locked_reason: SharedString::from(it.mode_locked_reason.as_str()),
            status_code: it.status_code,
            status_label: SharedString::from(it.status_label.as_str()),
            status_detail: SharedString::from(it.status_detail.as_str()),
            exit_code_text: SharedString::from(it.exit_code_text.as_str()),
            can_toggle_mode: it.can_toggle_mode,
        })
        .collect();

    let group_rows: Vec<BatchLeftoverGroupUi> = snap
        .leftover_groups
        .iter()
        .map(|g| BatchLeftoverGroupUi {
            item_id: SharedString::from(g.item_id.as_str()),
            app_name: SharedString::from(g.app_name.as_str()),
            installer_kind_label: SharedString::from(g.installer_kind_label.as_str()),
            uninstall_status_label: SharedString::from(g.uninstall_status_label.as_str()),
            high_count: g.high_count,
            personal_count: g.personal_count,
            medium_count: g.medium_count,
            low_count: g.low_count,
            blocked_count: g.blocked_count,
            total_count: g.total_count,
            selected_count: g.selected_count,
            selected_size_text: SharedString::from(g.selected_size_text.as_str()),
            skipped_note: SharedString::from(g.skipped_note.as_str()),
            tx_status_text: SharedString::from(g.tx_status_text.as_str()),
        })
        .collect();

    ui.set_batch_active_phase(snap.active_phase);
    ui.set_batch_queue_started(snap.queue_started);
    ui.set_batch_queue_running(snap.queue_running);
    ui.set_batch_queue_finished(snap.queue_finished);
    ui.set_batch_scanning_leftovers(snap.scanning_leftovers);
    ui.set_batch_cleanup_running(snap.cleanup_running);
    ui.set_batch_cleanup_finished(snap.cleanup_finished);
    ui.set_batch_can_skip_current(snap.can_skip_current);
    ui.set_batch_cancel_requested(snap.cancel_requested);
    ui.set_batch_queue_summary_text(SharedString::from(snap.queue_summary_text.as_str()));
    ui.set_batch_interactive_prompt(SharedString::from(snap.interactive_prompt.as_str()));
    ui.set_batch_msi_wait_message(SharedString::from(snap.msi_wait_message.as_str()));
    ui.set_batch_leftover_summary_text(SharedString::from(snap.leftover_summary_text.as_str()));
    ui.set_batch_transaction_notice_text(SharedString::from(snap.transaction_notice_text.as_str()));
    ui.set_batch_status_message(SharedString::from(snap.status_message.as_str()));
    ui.set_batch_queue_items(ModelRc::new(VecModel::from(queue_rows)));
    ui.set_batch_leftover_groups(ModelRc::new(VecModel::from(group_rows)));
    ui.set_batch_active_leftover_group_id(SharedString::from(
        snap.active_leftover_group_id.as_str(),
    ));
    ui.set_batch_active_leftover_group_title(SharedString::from(
        snap.active_leftover_group_title.as_str(),
    ));
    ui.set_batch_active_high_rows(batch_leftover_rows_to_model(&snap.active_high_rows));
    ui.set_batch_active_personal_rows(batch_leftover_rows_to_model(&snap.active_personal_rows));
    ui.set_batch_active_medium_rows(batch_leftover_rows_to_model(&snap.active_medium_rows));
    ui.set_batch_active_low_rows(batch_leftover_rows_to_model(&snap.active_low_rows));
    ui.set_batch_active_blocked_rows(batch_leftover_rows_to_model(&snap.active_blocked_rows));
    ui.set_batch_total_selected_leftovers(snap.total_selected_leftovers);
    ui.set_batch_total_selected_size_text(SharedString::from(
        snap.total_selected_size_text.as_str(),
    ));
    ui.set_batch_selected_apps_for_cleanup(snap.selected_apps_for_cleanup);
}

fn update_batch_in_memory<F>(ui: &AppWindow, op: F)
where
    F: FnOnce(&mut batch_ui::BatchQueueController) -> Option<batch_ui::BatchQueueDialogSnapshot>,
{
    let batch_holder = with_state(|st| st.batch_controller.clone());
    let snap = {
        let mut guard = batch_holder.lock().unwrap_or_else(|e| e.into_inner());
        guard.as_mut().and_then(op)
    };
    if let Some(snap) = snap {
        apply_batch_snapshot(ui, &snap);
    }
}

fn open_batch_queue_dialog(ui: &AppWindow) {
    let (selected_apps, all_apps, batch_holder) = with_state(|st| {
        let mut ordered_ids: Vec<usize> = st
            .visible
            .iter()
            .copied()
            .filter(|id| st.checked.contains(id))
            .collect();
        let mut rest: Vec<usize> = st
            .checked
            .iter()
            .copied()
            .filter(|id| !ordered_ids.contains(id))
            .collect();
        rest.sort_unstable();
        ordered_ids.extend(rest);

        let selected: Vec<InstalledApp> = ordered_ids
            .into_iter()
            .filter_map(|id| st.apps.get(id).cloned())
            .collect();
        (selected, st.apps.clone(), st.batch_controller.clone())
    });

    if selected_apps.is_empty() {
        ui.set_status_text("请先勾选至少一款需要批量卸载的软件".into());
        return;
    }

    let controller = batch_ui::BatchQueueController::from_apps(selected_apps, all_apps);
    let snap = controller.snapshot();
    {
        let mut guard = batch_holder.lock().unwrap_or_else(|e| e.into_inner());
        *guard = Some(controller);
    }
    ui.set_batch_active_show_low(false);
    apply_batch_snapshot(ui, &snap);
    ui.set_batch_dialog_visible(true);
}

fn start_batch_queue(ui: &AppWindow) {
    let (batch_holder, client, create_rp) = with_state(|st| {
        (
            st.batch_controller.clone(),
            st.elevated_client.clone(),
            st.settings.create_restore_point_before_batch,
        )
    });
    let launch = {
        let mut guard = batch_holder.lock().unwrap_or_else(|e| e.into_inner());
        guard.as_mut().map(|ctrl| {
            let snap = ctrl.mark_queue_started();
            let cfg = BatchQueueConfig {
                locker_policy: BatchLockerPolicy::CloseNonCriticalGracefully,
                all_installed_apps: ctrl.all_installed_apps().to_vec(),
                ..Default::default()
            };
            (snap, ctrl.control(), cfg)
        })
    };

    let Some((snap, control, cfg)) = launch else {
        return;
    };
    apply_batch_snapshot(ui, &snap);

    // 若用户开启了「批量卸载前自动创建系统还原点」，后台异步触发绝不阻塞队列
    let rp_handle = if create_rp {
        let handle = create_restore_point_async("Fast Uninstaller 批量卸载前还原点");
        global_logger().log_best_effort(&LogEntry {
            app_name: "批量卸载队列",
            step: LogStep::Preflight,
            outcome: LogOutcome::Info,
            tx_id: None,
            detail: "已按设置异步触发创建 Windows 系统还原点（绝不阻塞队列）",
        });
        Some(handle)
    } else {
        None
    };

    let weak_ev = ui.as_weak();
    let weak_done = ui.as_weak();
    let holder_ev = batch_holder.clone();
    let holder_done = batch_holder;

    batch_ui::spawn_batch_queue_task(
        control,
        cfg,
        Some(client),
        move |event| {
            let holder = holder_ev.clone();
            let _ = weak_ev.upgrade_in_event_loop(move |ui| {
                let mut guard = holder.lock().unwrap_or_else(|e| e.into_inner());
                if let Some(ctrl) = guard.as_mut() {
                    let snap = ctrl.apply_queue_event(event);
                    apply_batch_snapshot(&ui, &snap);
                }
            });
        },
        move |report| {
            if let Some(rp) = rp_handle
                && let Some(rp_outcome) = rp.try_get()
            {
                global_logger().log_best_effort(&LogEntry {
                    app_name: "批量卸载队列",
                    step: LogStep::Preflight,
                    outcome: LogOutcome::Info,
                    tx_id: None,
                    detail: &rp_outcome.summary(),
                });
            }
            for item in &report.items {
                let outcome = match item.status {
                    BatchItemStatus::Succeeded => LogOutcome::Success,
                    BatchItemStatus::RebootRequired | BatchItemStatus::Skipped => {
                        LogOutcome::Warning
                    }
                    BatchItemStatus::Failed => LogOutcome::Failed,
                    BatchItemStatus::Pending | BatchItemStatus::Running => continue,
                };
                global_logger().log_best_effort(&LogEntry {
                    app_name: item.app.display_name(),
                    step: LogStep::Uninstaller,
                    outcome,
                    tx_id: None,
                    detail: &format!("批量队列[{}]：{}", item.mode.label(), item.status_detail),
                });
            }

            let any_uninstalled = report
                .items
                .iter()
                .any(|it| it.status.is_uninstall_success());
            let _ = holder_done;
            let _ = weak_done.upgrade_in_event_loop(move |ui| {
                if any_uninstalled {
                    ui.set_status_text(ui.get_batch_status_message());
                }
            });
        },
    );
}

fn start_batch_cleanup(ui: &AppWindow) {
    let (batch_holder, client, retention_policy) = with_state(|st| {
        (
            st.batch_controller.clone(),
            st.elevated_client.clone(),
            st.settings.retention_policy(),
        )
    });
    let launch = {
        let mut guard = batch_holder.lock().unwrap_or_else(|e| e.into_inner());
        guard.as_mut().and_then(|ctrl| {
            let selections = ctrl.build_cleanup_selections();
            if selections.is_empty() {
                return None;
            }
            let groups = ctrl.leftover_groups().to_vec();
            let snap = ctrl.mark_cleanup_started();
            Some((snap, groups, selections))
        })
    };

    let Some((snap, groups, selections)) = launch else {
        ui.set_batch_status_message("请至少勾选一项可清理残留后再提交".into());
        return;
    };
    apply_batch_snapshot(ui, &snap);

    let weak = ui.as_weak();
    let holder_done = batch_holder;
    batch_ui::spawn_batch_cleanup_task(
        groups,
        selections,
        CleanupOptions {
            retention_policy: Some(retention_policy),
            ..Default::default()
        },
        Some(client),
        move |outcomes| {
            for out in &outcomes {
                match &out.result {
                    Ok(rep) => {
                        global_logger().log_best_effort(&LogEntry {
                            app_name: &out.app_name,
                            step: LogStep::QuarantineCleanup,
                            outcome: if rep.failed_count > 0 {
                                LogOutcome::Warning
                            } else {
                                LogOutcome::Success
                            },
                            tx_id: Some(&rep.manifest.tx_id),
                            detail: &format!(
                                "批量残留清理：成功 {} 项，失败 {} 项，释放 {}",
                                rep.succeeded_count,
                                rep.failed_count,
                                format_bytes_human(rep.manifest.total_bytes_freed)
                            ),
                        });
                    }
                    Err(err) => {
                        global_logger().log_best_effort(&LogEntry {
                            app_name: &out.app_name,
                            step: LogStep::QuarantineCleanup,
                            outcome: LogOutcome::Failed,
                            tx_id: None,
                            detail: &format!("批量残留清理失败：{err}"),
                        });
                    }
                }
            }

            let holder = holder_done;
            let _ = weak.upgrade_in_event_loop(move |ui| {
                let snap = {
                    let mut guard = holder.lock().unwrap_or_else(|e| e.into_inner());
                    guard
                        .as_mut()
                        .map(|ctrl| ctrl.apply_cleanup_outcomes(outcomes))
                };
                if let Some(snap) = snap {
                    apply_batch_snapshot(&ui, &snap);
                    ui.set_status_text(snap.status_message.into());
                }
                spawn_undo_refresh(&ui, true);
                start_scan(&ui);
            });
        },
    );
}

struct ComApartmentGuard(bool);

impl ComApartmentGuard {
    fn init() -> Self {
        // SAFETY: 在当前工作线程初始化 STA COM 套间，析构时成对调用 `CoUninitialize`。
        let hr = unsafe { CoInitializeEx(None, COINIT_APARTMENTTHREADED) };
        Self(hr.is_ok())
    }
}

impl Drop for ComApartmentGuard {
    fn drop(&mut self) {
        if self.0 {
            // SAFETY: 仅当 `CoInitializeEx` 成功返回时才释放该线程的 COM 套间引用。
            unsafe { CoUninitialize() };
        }
    }
}

struct CoTaskStrGuard(PWSTR);

impl Drop for CoTaskStrGuard {
    fn drop(&mut self) {
        if !self.0.is_null() {
            // SAFETY: `self.0` 由 `IShellItem::GetDisplayName` 分配，必须用 `CoTaskMemFree` 释放。
            unsafe {
                CoTaskMemFree(Some(self.0.0.cast()));
            }
        }
    }
}

fn export_format_from_index(idx: i32) -> ExportFormat {
    match idx {
        1 => ExportFormat::Json,
        2 => ExportFormat::Html,
        _ => ExportFormat::Csv,
    }
}

fn pick_save_report_path(format: ExportFormat) -> Result<Option<PathBuf>, String> {
    let _com = ComApartmentGuard::init();

    // SAFETY: `FileSaveDialog` 为标准 Windows Shell COM 类，当前线程已初始化 COM 套间。
    let dialog: IFileSaveDialog = unsafe { CoCreateInstance(&FileSaveDialog, None, CLSCTX_ALL) }
        .map_err(|e| format!("创建系统保存文件对话框失败：{e}"))?;

    let (filter_name, filter_pattern, default_ext, default_file) = match format {
        ExportFormat::Csv => (
            "CSV 表格 (*.csv)",
            "*.csv",
            "csv",
            "FastUninstaller_Report.csv",
        ),
        ExportFormat::Json => (
            "JSON 报告 (*.json)",
            "*.json",
            "json",
            "FastUninstaller_Report.json",
        ),
        ExportFormat::Html => (
            "离线 HTML 报告 (*.html)",
            "*.html",
            "html",
            "FastUninstaller_Report.html",
        ),
    };

    let name_h = HSTRING::from(filter_name);
    let spec_h = HSTRING::from(filter_pattern);
    let ext_h = HSTRING::from(default_ext);
    let file_h = HSTRING::from(default_file);
    let title_h = HSTRING::from("导出 Fast Uninstaller 软件清单报告");
    let filters = [COMDLG_FILTERSPEC {
        pszName: PCWSTR(name_h.as_ptr()),
        pszSpec: PCWSTR(spec_h.as_ptr()),
    }];

    // SAFETY: 所有 `HSTRING` 与 `filters` 数组在本作用域 `Show` 调用期间均保持有效。
    unsafe {
        let _ = dialog.SetTitle(&title_h);
        let _ = dialog.SetFileTypes(&filters);
        let _ = dialog.SetDefaultExtension(&ext_h);
        let _ = dialog.SetFileName(&file_h);
        let _ = dialog.SetOptions(FOS_OVERWRITEPROMPT | FOS_PATHMUSTEXIST);

        match dialog.Show(None) {
            Ok(()) => {
                let item = dialog
                    .GetResult()
                    .map_err(|e| format!("读取保存路径失败：{e}"))?;
                let raw = item
                    .GetDisplayName(SIGDN_FILESYSPATH)
                    .map_err(|e| format!("解析保存路径失败：{e}"))?;
                let guard = CoTaskStrGuard(raw);
                let text = guard
                    .0
                    .to_string()
                    .map_err(|e| format!("转换路径编码失败：{e}"))?;
                Ok(Some(PathBuf::from(text)))
            }
            Err(err) if err.code() == ERROR_CANCELLED.to_hresult() => Ok(None),
            Err(err) => Err(format!("打开保存对话框失败：{err}")),
        }
    }
}

fn spawn_export_report(ui: &AppWindow, format_idx: i32, scope_all: bool) {
    let format = export_format_from_index(format_idx);
    let (apps, real_sizes, cached_icons, filter_summary) = with_state(|st| {
        let indices: Vec<usize> = if scope_all {
            (0..st.apps.len()).collect()
        } else {
            st.visible.clone()
        };
        let apps: Vec<InstalledApp> = indices.iter().map(|&i| st.apps[i].clone()).collect();
        let sizes: Vec<Option<u64>> = indices
            .iter()
            .map(|&i| st.real_size_bytes.get(i).copied().flatten())
            .collect();
        let icons: Vec<Option<IconPixels>> = indices
            .iter()
            .map(|&i| st.cached_icon_pixels.get(i).cloned().flatten())
            .collect();
        let scope_desc = if scope_all {
            format!("全部已安装软件（{} 项）", apps.len())
        } else {
            format!(
                "当前视图：{}（{} 项）",
                category_label(st.active_category),
                apps.len()
            )
        };
        (apps, sizes, icons, scope_desc)
    });

    ui.set_export_busy(true);
    ui.set_status_text(
        format!(
            "请选择导出 {} 报告保存路径（{} 项）…",
            format.as_str().to_uppercase(),
            apps.len()
        )
        .into(),
    );

    let weak = ui.as_weak();
    std::thread::spawn(move || {
        let picked = pick_save_report_path(format);
        let target_path = match picked {
            Ok(Some(p)) => p,
            Ok(None) => {
                let _ = weak.upgrade_in_event_loop(|ui| {
                    ui.set_export_busy(false);
                    ui.set_status_text("已取消导出报告".into());
                });
                return;
            }
            Err(err) => {
                let _ = weak.upgrade_in_event_loop(move |ui| {
                    ui.set_export_busy(false);
                    ui.set_status_text(err.into());
                });
                return;
            }
        };

        let weak_prog = weak.clone();
        let path_display = target_path.display().to_string();
        let _ = weak_prog.upgrade_in_event_loop(move |ui| {
            ui.set_status_text(format!("正在生成并写入报告：{path_display}…").into());
        });

        let final_icons: Option<Vec<Option<IconPixels>>> = if format == ExportFormat::Html {
            let has_missing = cached_icons.iter().any(Option::is_none);
            if has_missing {
                let disk_or_extracted = collect_report_icons(&apps, 32, true);
                let merged = cached_icons
                    .into_iter()
                    .zip(disk_or_extracted)
                    .map(|(mem, disk)| mem.or(disk))
                    .collect();
                Some(merged)
            } else {
                Some(cached_icons)
            }
        } else {
            None
        };

        let kinds = collect_report_installer_kinds(&apps);
        let entries = build_report_entries_with_kinds(
            &apps,
            Some(&real_sizes),
            final_icons.as_deref(),
            Some(&kinds),
        );
        let meta = ReportMetadata {
            title: "Fast Uninstaller 软件清单报告".to_owned(),
            filter_summary: Some(filter_summary),
            ..Default::default()
        };
        let write_res = write_report_to_file(&target_path, format, &entries, &meta);
        let count = entries.len();
        let path_for_ui = target_path.display().to_string();

        let _ = weak.upgrade_in_event_loop(move |ui| {
            ui.set_export_busy(false);
            match write_res {
                Ok(()) => {
                    ui.set_status_text(format!("已导出 {count} 条软件记录至 {path_for_ui}").into());
                }
                Err(err) => {
                    ui.set_status_text(format!("导出报告失败：{err}").into());
                }
            }
        });
    });
}

fn resolve_use_dark(theme: AppTheme, system_is_dark: bool) -> bool {
    match theme {
        AppTheme::System => system_is_dark,
        AppTheme::Light => false,
        AppTheme::Dark => true,
    }
}

fn apply_theme_to_ui(ui: &AppWindow, theme: AppTheme, system_is_dark: bool) {
    let use_dark = resolve_use_dark(theme, system_is_dark);
    ui.invoke_apply_dark_scheme(use_dark);
    window_chrome::sync_active_window_dark_mode(use_dark);
}

fn parse_portable_dirs_input(raw: &str) -> Vec<String> {
    raw.split([';', '|', '\r', '\n'])
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToOwned::to_owned)
        .collect()
}

fn format_portable_dirs_input(dirs: &[String]) -> String {
    dirs.join("; ")
}

fn sync_mft_settings_to_ui(ui: &AppWindow, mft: &MftPortableSettings) {
    ui.set_settings_mft_deep_scan_enabled(mft.enable_mft_deep_scan);
    ui.set_settings_portable_scan_dirs_text(
        format_portable_dirs_input(&mft.portable_scan_dirs).into(),
    );
}

fn win11_menu_mode_label(mode: ShellMenuActiveMode) -> &'static str {
    match mode {
        ShellMenuActiveMode::Win11SparsePackage => "Win11 原生一级菜单（Sparse Package）",
        ShellMenuActiveMode::ClassicHkcuFallback => "经典 HKCU 静态右键菜单（兼容回退）",
        ShellMenuActiveMode::DryRunPlannedSparse => "演练模式（计划使用 Sparse Package）",
        ShellMenuActiveMode::Disabled => "未启用",
    }
}

fn apply_win11_menu_status_to_ui(
    ui: &AppWindow,
    status: Option<&uninstaller_core::Win11MenuStatus>,
) {
    match status {
        Some(status) => {
            ui.set_settings_unlock_menu_enabled(status.classic_status.is_fully_registered());
            ui.set_settings_win11_shell_menu_enabled(status.is_any_menu_enabled());
            ui.set_settings_win11_shell_menu_mode_text(
                win11_menu_mode_label(status.active_mode()).into(),
            );
        }
        None => {
            ui.set_settings_win11_shell_menu_enabled(false);
            ui.set_settings_win11_shell_menu_mode_text("无法读取程序路径".into());
        }
    }
}

fn spawn_refresh_settings_integration_status(ui: &AppWindow, tray_monitor_setting: bool) {
    let weak = ui.as_weak();
    std::thread::spawn(move || {
        let portable = is_portable_mode();
        let tray_enabled =
            tray_monitor_setting && uninstaller_core::is_tray_monitor_autostart_enabled();
        let menu_status = std::env::current_exe()
            .ok()
            .map(|exe| query_win11_context_menu_status(&Win11ContextMenuOptions::for_exe(exe)));
        let classic_fallback = if menu_status.is_none() {
            Some(unlock_ui::is_explorer_context_menu_enabled())
        } else {
            None
        };
        let _ = weak.upgrade_in_event_loop(move |ui| {
            ui.set_portable_mode(portable);
            ui.set_settings_tray_monitor_enabled(tray_enabled);
            apply_win11_menu_status_to_ui(&ui, menu_status.as_ref());
            if let Some(classic) = classic_fallback {
                ui.set_settings_unlock_menu_enabled(classic);
            }
        });
    });
}

fn sync_settings_to_ui(ui: &AppWindow, settings: &AppSettings) {
    ui.set_settings_title_text(i18n::settings_drawer_title(settings.language).into());
    ui.set_settings_theme_index(settings.theme.to_index());
    ui.set_settings_language_index(settings.language.to_index());
    ui.set_settings_retention_days(settings.quarantine_retention_days as i32);
    ui.set_settings_max_gb(settings.quarantine_max_gb as i32);
    ui.set_settings_restore_point_before_batch(settings.create_restore_point_before_batch);
    let tray_active =
        settings.startup_tray_monitor && uninstaller_core::is_tray_monitor_autostart_enabled();
    ui.set_settings_tray_monitor_enabled(tray_active);
}

fn apply_startup_view(ui: &AppWindow, st: &mut State) {
    st.startup_visible = startup_ui::filter_startup_indices(
        &st.startup_items,
        st.startup_filter_index,
        &st.startup_search,
    );
    let counts = startup_ui::summarize_startup_items(&st.startup_items);
    let rows: Vec<StartupRowUi> = st
        .startup_visible
        .iter()
        .filter_map(|&idx| st.startup_items.get(idx))
        .map(|it| {
            let kind_idx = match it.source_kind {
                uninstaller_core::startup::StartupSourceKind::RegistryRun => 0,
                uninstaller_core::startup::StartupSourceKind::StartupFolder => 1,
                uninstaller_core::startup::StartupSourceKind::ScheduledTask => 2,
                uninstaller_core::startup::StartupSourceKind::AutoService => 3,
            };
            StartupRowUi {
                row_id: it.id.clone().into(),
                name: it.name.clone().into(),
                command: it.command.clone().into(),
                target_path: it
                    .target_path
                    .as_ref()
                    .map(|p| p.display().to_string())
                    .unwrap_or_default()
                    .into(),
                source_label: it.source_label.clone().into(),
                source_kind_index: kind_idx,
                signature_text: startup_ui::format_signature_label(
                    it.signature_status,
                    it.publisher.as_deref(),
                )
                .into(),
                associated_app: it.associated_app_name.clone().unwrap_or_default().into(),
                enabled: it.enabled,
                target_exists: it.target_exists,
                needs_elevation: it.needs_elevation,
                can_toggle: it.approved_key.is_some()
                    || matches!(
                        it.source_kind,
                        uninstaller_core::startup::StartupSourceKind::ScheduledTask
                            | uninstaller_core::startup::StartupSourceKind::AutoService
                    ),
            }
        })
        .collect();
    ui.set_startup_rows(ModelRc::new(VecModel::from(rows)));
    ui.set_startup_total_count(counts.total as i32);
    ui.set_startup_enabled_count(counts.enabled as i32);
    ui.set_startup_broken_count(counts.broken as i32);
    sync_startup_detail_selection(ui, st, -1);
}

fn sync_startup_detail_selection(ui: &AppWindow, st: &State, visible_idx: i32) {
    let selected = usize::try_from(visible_idx)
        .ok()
        .and_then(|pos| st.startup_visible.get(pos).copied())
        .and_then(|idx| st.startup_items.get(idx));
    if let Some(it) = selected {
        ui.set_startup_detail_title(format!("{}（{}）", it.name, it.source_label).into());
        ui.set_startup_detail_command(it.command.clone().into());
        ui.set_startup_detail_target_path(
            it.target_path
                .as_ref()
                .map(|p| p.display().to_string())
                .unwrap_or_default()
                .into(),
        );
        ui.set_startup_detail_signature(
            startup_ui::format_signature_label(it.signature_status, it.publisher.as_deref()).into(),
        );
    } else {
        ui.set_startup_selected_index(-1);
        ui.set_startup_detail_title("".into());
        ui.set_startup_detail_command("".into());
        ui.set_startup_detail_target_path("".into());
        ui.set_startup_detail_signature("".into());
    }
}

fn apply_cm_view(ui: &AppWindow, st: &mut State) {
    st.cm_visible =
        startup_ui::filter_context_menu_indices(&st.cm_items, st.cm_filter_index, &st.cm_search);
    let counts = startup_ui::summarize_context_menu_items(&st.cm_items);
    let rows: Vec<ContextMenuRowUi> = st
        .cm_visible
        .iter()
        .filter_map(|&idx| st.cm_items.get(idx))
        .map(|it| ContextMenuRowUi {
            row_id: it.id.clone().into(),
            label: it.label.clone().into(),
            key_name: it.key_name.clone().into(),
            raw_target: it.raw_target.clone().into(),
            container_label: it.container_label.clone().into(),
            kind_label: it.kind.label().into(),
            is_com: it.kind == uninstaller_core::startup::ContextMenuKind::ComHandler,
            scope_label: it.scope.label().into(),
            signature_text: startup_ui::format_signature_label(
                it.signature_status,
                it.publisher.as_deref(),
            )
            .into(),
            associated_app: it.associated_app_name.clone().unwrap_or_default().into(),
            enabled: it.enabled,
            is_broken: it.is_broken,
            needs_elevation: it.needs_elevation,
        })
        .collect();
    ui.set_cm_rows(ModelRc::new(VecModel::from(rows)));
    ui.set_cm_total_count(counts.total as i32);
    ui.set_cm_enabled_count(counts.enabled as i32);
    ui.set_cm_broken_count(counts.broken as i32);
    sync_cm_detail_selection(ui, st, -1);
}

fn sync_cm_detail_selection(ui: &AppWindow, st: &State, visible_idx: i32) {
    let selected = usize::try_from(visible_idx)
        .ok()
        .and_then(|pos| st.cm_visible.get(pos).copied())
        .and_then(|idx| st.cm_items.get(idx));
    if let Some(it) = selected {
        let reg_display = match &it.location {
            LeftoverLocation::Registry { hive, key_path, .. } => format!(
                "{}\\{key_path}",
                if *hive == uninstaller_core::ipc::RegistryHive::Hkcu {
                    "HKCU"
                } else {
                    "HKLM"
                }
            ),
            _ => it.location.display_path(),
        };
        ui.set_cm_detail_title(format!("{} · {}", it.label, it.container_label).into());
        ui.set_cm_detail_reg_path(reg_display.into());
        ui.set_cm_detail_target(it.raw_target.clone().into());
    } else {
        ui.set_cm_selected_index(-1);
        ui.set_cm_detail_title("".into());
        ui.set_cm_detail_reg_path("".into());
        ui.set_cm_detail_target("".into());
    }
}

fn spawn_startup_scan(ui: &AppWindow) {
    ui.set_startup_loading(true);
    ui.set_startup_status_text("正在扫描系统启动项（Run/启动文件夹/计划任务/第三方服务）…".into());
    let apps = with_state(|st| st.apps.clone());
    let weak = ui.as_weak();
    std::thread::spawn(move || {
        let t0 = Instant::now();
        let opts = uninstaller_core::startup::StartupScanOptions {
            installed_apps: apps,
            ..Default::default()
        };
        let items = uninstaller_core::scan_startup_items(&opts);
        let elapsed_ms = t0.elapsed().as_secs_f64() * 1000.0;
        let _ = weak.upgrade_in_event_loop(move |ui| {
            let count = items.len();
            with_state(|st| {
                st.startup_items = items;
                st.startup_loaded_once = true;
                apply_startup_view(&ui, st);
            });
            ui.set_startup_loading(false);
            ui.set_startup_status_text(
                format!("启动项枚举完成（共 {count} 项，耗时 {elapsed_ms:.0} ms）").into(),
            );
        });
    });
}

fn spawn_cm_scan(ui: &AppWindow) {
    ui.set_cm_loading(true);
    ui.set_cm_status_text("正在枚举 HKCU / HKLM 右键菜单扩展与解析本地化标签…".into());
    let apps = with_state(|st| st.apps.clone());
    let weak = ui.as_weak();
    std::thread::spawn(move || {
        let t0 = Instant::now();
        let items = uninstaller_core::scan_context_menu_items(&apps);
        let elapsed_ms = t0.elapsed().as_secs_f64() * 1000.0;
        let _ = weak.upgrade_in_event_loop(move |ui| {
            let count = items.len();
            with_state(|st| {
                st.cm_items = items;
                st.cm_loaded_once = true;
                apply_cm_view(&ui, st);
            });
            ui.set_cm_loading(false);
            ui.set_cm_status_text(
                format!("右键菜单扫描完成（共 {count} 项，耗时 {elapsed_ms:.0} ms）").into(),
            );
        });
    });
}

fn spawn_startup_toggle(ui: &AppWindow, id: String, target_enabled: bool) {
    let maybe = with_state(|st| {
        st.startup_items
            .iter()
            .find(|i| i.id == id)
            .cloned()
            .map(|item| (item, st.elevated_client.clone()))
    });
    let Some((item, client)) = maybe else {
        return;
    };
    ui.set_startup_loading(true);
    let weak = ui.as_weak();
    std::thread::spawn(move || {
        let res =
            uninstaller_core::set_startup_item_enabled(&item, target_enabled, false, Some(&client));
        let _ = weak.upgrade_in_event_loop(move |ui| {
            ui.set_startup_loading(false);
            match res {
                Ok(out) => {
                    with_state(|st| {
                        if let Some(found) = st.startup_items.iter_mut().find(|i| i.id == id) {
                            found.enabled = out.enabled;
                        }
                        apply_startup_view(&ui, st);
                    });
                    ui.set_startup_status_text(out.message.clone().into());
                    ui.set_status_text(out.message.into());
                }
                Err(err) => {
                    let msg = format!("切换启动项状态失败：{err}");
                    ui.set_startup_status_text(msg.clone().into());
                    ui.set_status_text(msg.into());
                }
            }
        });
    });
}

fn spawn_startup_delete(ui: &AppWindow, id: String) {
    let maybe = with_state(|st| {
        st.startup_items
            .iter()
            .find(|i| i.id == id)
            .cloned()
            .map(|item| (item, st.elevated_client.clone()))
    });
    let Some((item, client)) = maybe else {
        return;
    };
    ui.set_startup_loading(true);
    let weak = ui.as_weak();
    std::thread::spawn(move || {
        let res = uninstaller_core::delete_startup_items(&[item], false, Some(&client));
        let _ = weak.upgrade_in_event_loop(move |ui| {
            ui.set_startup_loading(false);
            match res {
                Ok(rep) if rep.deleted_count > 0 => {
                    with_state(|st| {
                        st.startup_items.retain(|i| i.id != id);
                        apply_startup_view(&ui, st);
                    });
                    spawn_undo_refresh(&ui, false);
                    let msg = "已将启动项备份并移入自管隔离区（可在「撤销中心」一键还原）";
                    ui.set_startup_status_text(msg.into());
                    ui.set_status_text(msg.into());
                }
                Ok(rep) => {
                    let reason = rep
                        .failed_items
                        .first()
                        .map(|(_, r)| r.as_str())
                        .unwrap_or("未删除任何条目");
                    let msg = format!("删除启动项未执行：{reason}");
                    ui.set_startup_status_text(msg.clone().into());
                    ui.set_status_text(msg.into());
                }
                Err(err) => {
                    let msg = format!("隔离删除启动项失败：{err}");
                    ui.set_startup_status_text(msg.clone().into());
                    ui.set_status_text(msg.into());
                }
            }
        });
    });
}

fn spawn_cm_toggle(ui: &AppWindow, id: String, target_enabled: bool) {
    let maybe = with_state(|st| {
        st.cm_items
            .iter()
            .find(|i| i.id == id)
            .cloned()
            .map(|item| (item, st.elevated_client.clone()))
    });
    let Some((item, client)) = maybe else {
        return;
    };
    ui.set_cm_loading(true);
    let weak = ui.as_weak();
    std::thread::spawn(move || {
        let res =
            uninstaller_core::set_context_menu_enabled(&item, target_enabled, false, Some(&client));
        let _ = weak.upgrade_in_event_loop(move |ui| {
            ui.set_cm_loading(false);
            match res {
                Ok(out) => {
                    with_state(|st| {
                        if let Some(found) = st.cm_items.iter_mut().find(|i| i.id == id) {
                            found.enabled = out.enabled;
                        }
                        apply_cm_view(&ui, st);
                    });
                    ui.set_cm_status_text(out.message.clone().into());
                    ui.set_status_text(out.message.into());
                }
                Err(err) => {
                    let msg = format!("切换右键菜单状态失败：{err}");
                    ui.set_cm_status_text(msg.clone().into());
                    ui.set_status_text(msg.into());
                }
            }
        });
    });
}

fn spawn_cm_delete_items(
    ui: &AppWindow,
    items_to_delete: Vec<uninstaller_core::startup::ContextMenuItem>,
    action_label: String,
) {
    if items_to_delete.is_empty() {
        return;
    }
    let client = with_state(|st| st.elevated_client.clone());
    let deleted_ids: HashSet<String> = items_to_delete.iter().map(|i| i.id.clone()).collect();
    ui.set_cm_loading(true);
    let weak = ui.as_weak();
    std::thread::spawn(move || {
        let res = uninstaller_core::delete_broken_context_menu_items(
            &items_to_delete,
            false,
            Some(&client),
        );
        let _ = weak.upgrade_in_event_loop(move |ui| {
            ui.set_cm_loading(false);
            match res {
                Ok(rep) if rep.deleted_count > 0 => {
                    let failed_set: HashSet<String> =
                        rep.failed_items.iter().map(|(id, _)| id.clone()).collect();
                    with_state(|st| {
                        st.cm_items.retain(|it| {
                            !deleted_ids.contains(&it.id) || failed_set.contains(&it.id)
                        });
                        apply_cm_view(&ui, st);
                    });
                    spawn_undo_refresh(&ui, false);
                    let msg = format!(
                        "{action_label}完成（共移入隔离区 {} 项，支持在「撤销中心」还原）",
                        rep.deleted_count
                    );
                    ui.set_cm_status_text(msg.clone().into());
                    ui.set_status_text(msg.into());
                }
                Ok(rep) => {
                    let reason = rep
                        .failed_items
                        .first()
                        .map(|(_, r)| r.as_str())
                        .unwrap_or("未删除任何条目");
                    let msg = format!("{action_label}未执行：{reason}");
                    ui.set_cm_status_text(msg.clone().into());
                    ui.set_status_text(msg.into());
                }
                Err(err) => {
                    let msg = format!("{action_label}失败：{err}");
                    ui.set_cm_status_text(msg.clone().into());
                    ui.set_status_text(msg.into());
                }
            }
        });
    });
}

fn main() -> Result<(), slint::PlatformError> {
    if let Some(worker_res) = worker::maybe_run_from_args(std::env::args().skip(1)) {
        if let Err(err) = worker_res {
            eprintln!("[elevated-worker] 退出：{err}");
            std::process::exit(1);
        }
        return Ok(());
    }

    if let Some(tray_res) = tray_monitor::maybe_run_from_args(std::env::args_os().skip(1)) {
        if let Err(err) = tray_res {
            eprintln!("[tray-monitor] 退出：{err}");
            std::process::exit(1);
        }
        return Ok(());
    }

    if let Some(unlock_res) = unlock_ui::try_handle_unlock_args(std::env::args_os().skip(1)) {
        if let Err(err) = unlock_res {
            eprintln!("[unlock] {err}");
            std::process::exit(1);
        }
        return Ok(());
    }

    if let Some(cli_exit) = cli::maybe_run_from_args() {
        std::process::exit(cli_exit);
    }

    let t0 = Instant::now();
    let ui = AppWindow::new()?;
    let system_is_dark = ui.invoke_is_system_dark();

    ui.set_portable_mode(is_portable_mode());
    ui.set_settings_data_dir_text(data_dir().display().to_string().into());
    ui.set_settings_log_dir_text(default_log_dir().display().to_string().into());

    let locate_arg = drag_drop::parse_locate_arg_from_env();
    with_state(|st| {
        st.system_is_dark = system_is_dark;
        st.pending_locate_path = locate_arg;
        let settings_snapshot = st.settings.clone();
        let mft_snapshot = st.mft_settings.clone();
        apply_theme_to_ui(&ui, settings_snapshot.theme, system_is_dark);
        sync_settings_to_ui(&ui, &settings_snapshot);
        sync_mft_settings_to_ui(&ui, &mft_snapshot);
        ui.set_rows(st.rows_model_rc());
        refresh_view(&ui, st);
    });

    // 搜索：每次输入都在内存里过滤，复用预缓存 AppRowUi
    let weak = ui.as_weak();
    ui.on_search_changed(move |text: SharedString| {
        let Some(ui) = weak.upgrade() else {
            return;
        };
        with_state(|st| {
            st.query = text.to_string();
            st.recompute();
            refresh_view(&ui, st);
        });
    });

    // 切换分类标签页
    let weak = ui.as_weak();
    ui.on_category_changed(move |cat_idx| {
        let Some(ui) = weak.upgrade() else {
            return;
        };
        with_state(|st| {
            st.active_category = category_from_index(cat_idx);
            st.recompute();
            refresh_view(&ui, st);
        });
    });

    // 切换快捷筛选胶囊（多选叠加）
    let weak = ui.as_weak();
    ui.on_filter_changed(
        move |recent_7d, gt_1gb, broken, unused_180d, unsigned, traced| {
            let Some(ui) = weak.upgrade() else {
                return;
            };
            with_state(|st| {
                st.filters = QuickFilters {
                    recent_7d,
                    gt_1gb,
                    broken,
                    unused_180d,
                    unsigned,
                    traced,
                };
                st.recompute();
                refresh_view(&ui, st);
            });
        },
    );

    // 点击表头排序
    let weak = ui.as_weak();
    ui.on_sort_column(move |col, asc| {
        let Some(ui) = weak.upgrade() else {
            return;
        };
        with_state(|st| {
            st.sort = Some((col, asc));
            st.recompute();
            refresh_view(&ui, st);
        });
    });

    // 勾选复选框
    let weak = ui.as_weak();
    ui.on_row_checked_changed(move |app_id, checked| {
        let Some(ui) = weak.upgrade() else {
            return;
        };
        with_state(|st| {
            if st.set_checked(app_id, checked) {
                let cnt = st.checked_count();
                ui.set_checked_count(cnt as i32);
                ui.set_batch_button_text(batch_ui::batch_button_label(cnt).into());
                ui.set_batch_button_enabled(batch_ui::batch_button_enabled(ui.get_busy(), cnt));
                let kpi = st.kpi_summary();
                ui.set_checked_size_text(kpi.checked_size_text.into());
            }
        });
    });

    // SafeGuard Hub 顶部 KPI 指标卡片一键联动筛选
    let weak = ui.as_weak();
    ui.on_kpi_preset_clicked(move |preset| {
        let Some(ui) = weak.upgrade() else {
            return;
        };
        with_state(|st| {
            match preset {
                // 0: 重置至「全部应用」并清空筛选
                0 => {
                    st.active_category = AppCategory::Apps;
                    st.filters = QuickFilters::default();
                    ui.set_active_category(0);
                    ui.set_filter_recent_7d(false);
                    ui.set_filter_gt_1gb(false);
                    ui.set_filter_broken(false);
                    ui.set_filter_unused_180d(false);
                    ui.set_filter_unsigned(false);
                    ui.set_filter_traced(false);
                }
                // 1: 聚焦大体积（>1GB）或半年未用软件，并按体积降序排列
                1 => {
                    st.active_category = AppCategory::Apps;
                    let has_gt_1gb = (0..st.apps.len()).any(|i| {
                        st.apps[i].category() == AppCategory::Apps
                            && st.effective_size_bytes(i) >= SIZE_1GB_BYTES
                    });
                    st.filters = QuickFilters {
                        gt_1gb: has_gt_1gb,
                        unused_180d: !has_gt_1gb,
                        ..QuickFilters::default()
                    };
                    st.sort = Some((3, false));
                    ui.set_active_category(0);
                    ui.set_filter_recent_7d(false);
                    ui.set_filter_gt_1gb(has_gt_1gb);
                    ui.set_filter_broken(false);
                    ui.set_filter_unused_180d(!has_gt_1gb);
                    ui.set_filter_unsigned(false);
                    ui.set_filter_traced(false);
                    ui.set_current_sort_column(3);
                    ui.set_current_sort_ascending(false);
                }
                // 2: 聚焦失效条目或无数字签名待查软件
                2 => {
                    if st.counts.broken > 0 {
                        st.active_category = AppCategory::Broken;
                        st.filters = QuickFilters::default();
                        ui.set_active_category(5);
                        ui.set_filter_recent_7d(false);
                        ui.set_filter_gt_1gb(false);
                        ui.set_filter_broken(false);
                        ui.set_filter_unused_180d(false);
                        ui.set_filter_unsigned(false);
                        ui.set_filter_traced(false);
                    } else {
                        st.active_category = AppCategory::Apps;
                        st.filters = QuickFilters {
                            unsigned: true,
                            ..QuickFilters::default()
                        };
                        ui.set_active_category(0);
                        ui.set_filter_recent_7d(false);
                        ui.set_filter_gt_1gb(false);
                        ui.set_filter_broken(false);
                        ui.set_filter_unused_180d(false);
                        ui.set_filter_unsigned(true);
                        ui.set_filter_traced(false);
                    }
                }
                _ => {}
            }
            st.recompute();
            refresh_view(&ui, st);
        });
    });

    // 侧栏「解除文件占用」快捷启动：选文件 / 选文件夹 / 当前软件安装目录
    let weak = ui.as_weak();
    ui.on_unlocker_pick_file_requested(move || {
        let Some(ui) = weak.upgrade() else {
            return;
        };
        let owner = drag_drop::find_main_window_on_current_thread().map(|h| h.0 as isize);
        match force_clean_ui::pick_unlock_file_dialog(owner) {
            Ok(Some(chosen)) => {
                let client = with_state(|st| st.elevated_client.clone());
                match unlock_ui::open_unlock_window_for_paths(vec![chosen.clone()], Some(client)) {
                    Ok(win) => {
                        with_state(|st| {
                            st.active_unlock_window = Some(win);
                        });
                        ui.set_status_text(
                            format!("已打开「解除文件占用」检测：{}", chosen.display()).into(),
                        );
                    }
                    Err(err) => {
                        ui.set_status_text(format!("打开解除占用窗口失败：{err}").into());
                    }
                }
            }
            Ok(None) => {}
            Err(err) => {
                ui.set_status_text(format!("打开文件选择框失败：{err}").into());
            }
        }
    });

    let weak = ui.as_weak();
    ui.on_unlocker_pick_folder_requested(move || {
        let Some(ui) = weak.upgrade() else {
            return;
        };
        let owner = drag_drop::find_main_window_on_current_thread().map(|h| h.0 as isize);
        match force_clean_ui::pick_unlock_folder_dialog(owner) {
            Ok(Some(chosen)) => {
                let client = with_state(|st| st.elevated_client.clone());
                match unlock_ui::open_unlock_window_for_paths(vec![chosen.clone()], Some(client)) {
                    Ok(win) => {
                        with_state(|st| {
                            st.active_unlock_window = Some(win);
                        });
                        ui.set_status_text(
                            format!("已打开「解除文件占用」检测目录：{}", chosen.display()).into(),
                        );
                    }
                    Err(err) => {
                        ui.set_status_text(format!("打开解除占用窗口失败：{err}").into());
                    }
                }
            }
            Ok(None) => {}
            Err(err) => {
                ui.set_status_text(format!("打开文件夹选择框失败：{err}").into());
            }
        }
    });

    let weak = ui.as_weak();
    ui.on_unlocker_open_selected_dir_requested(move || {
        let Some(ui) = weak.upgrade() else {
            return;
        };
        let (target_dir, client) = with_state(|st| {
            let dir = st
                .selected_app_id
                .and_then(|idx| st.apps.get(idx))
                .and_then(|app| resolve_existing_install_location(&app.install_location));
            (dir, st.elevated_client.clone())
        });
        let Some(path) = target_dir else {
            ui.set_status_text("当前选中软件没有可用的磁盘安装目录".into());
            return;
        };
        match unlock_ui::open_unlock_window_for_paths(vec![path.clone()], Some(client)) {
            Ok(win) => {
                with_state(|st| {
                    st.active_unlock_window = Some(win);
                });
                ui.set_status_text(
                    format!("已打开「解除文件占用」检测：{}", path.display()).into(),
                );
            }
            Err(err) => {
                ui.set_status_text(format!("打开解除占用窗口失败：{err}").into());
            }
        }
    });

    // 单击行：更新右侧详情面板
    let weak = ui.as_weak();
    ui.on_row_clicked(move |row_idx| {
        let Some(ui) = weak.upgrade() else {
            return;
        };
        let app_id = with_state(|st| {
            usize::try_from(row_idx)
                .ok()
                .and_then(|r| st.visible.get(r).copied())
        });
        select_app_for_detail(&ui, app_id);
    });

    // 双击行：打开详情抽屉并加载详情
    let weak = ui.as_weak();
    ui.on_row_double_clicked(move |app_id| {
        let Some(ui) = weak.upgrade() else {
            return;
        };
        let valid_id = usize::try_from(app_id).ok();
        select_app_for_detail(&ui, valid_id);
    });

    // 右键行：同步选中状态并在鼠标坐标附近弹出上下文菜单
    let weak = ui.as_weak();
    ui.on_row_right_clicked(move |app_id, pointer_x, pointer_y| {
        let Some(ui) = weak.upgrade() else {
            return;
        };
        let valid_id = usize::try_from(app_id).ok();
        let menu_info = with_state(|st| {
            st.selected_app_id = valid_id.filter(|&id| id < st.apps.len());
            let detail = st.current_detail_ui();
            ui.set_current_row(st.selected_visible_row());
            ui.set_detail(detail.clone());
            st.selected_app_id.map(|id| {
                (
                    id as i32,
                    detail.name,
                    detail.can_uninstall,
                    detail.install_location_exists,
                    !detail.registry_path.is_empty(),
                    detail.broken_eligible,
                    detail.broken_ineligible_reason,
                )
            })
        });
        if let Some((
            id,
            name,
            can_uninstall,
            can_open_dir,
            can_open_regedit,
            broken_eligible,
            broken_reason,
        )) = menu_info
        {
            ui.set_ctx_menu_app_id(id);
            ui.set_ctx_menu_name(name);
            ui.set_ctx_menu_can_uninstall(can_uninstall);
            ui.set_ctx_menu_can_open_dir(can_open_dir);
            ui.set_ctx_menu_can_open_regedit(can_open_regedit);
            ui.set_ctx_menu_broken_eligible(broken_eligible);
            ui.set_ctx_menu_broken_reason(broken_reason);
            ui.set_ctx_menu_x(pointer_x);
            ui.set_ctx_menu_y(pointer_y);
            ui.set_ctx_menu_visible(true);
        }
    });

    // 复制文本到剪贴板
    let weak = ui.as_weak();
    ui.on_copy_text(move |text: SharedString| {
        let Some(ui) = weak.upgrade() else {
            return;
        };
        let raw = text.to_string();
        if raw.is_empty() {
            return;
        }
        match arboard::Clipboard::new().and_then(|mut cb| cb.set_text(raw.clone())) {
            Ok(()) => {
                let preview: String = raw.chars().take(48).collect();
                let suffix = if raw.chars().count() > 48 { "…" } else { "" };
                ui.set_status_text(format!("已复制：{preview}{suffix}").into());
            }
            Err(err) => {
                ui.set_status_text(format!("写入剪贴板失败：{err}").into());
            }
        }
    });

    // 打开安装目录
    let weak = ui.as_weak();
    ui.on_open_install_dir(move |app_id| {
        let Some(ui) = weak.upgrade() else {
            return;
        };
        let dir = with_state(|st| {
            usize::try_from(app_id)
                .ok()
                .and_then(|idx| st.apps.get(idx))
                .and_then(|app| resolve_existing_install_location(&app.install_location))
        });
        if let Some(path) = dir {
            open_dir_in_explorer(&ui, path);
        } else {
            ui.set_status_text("安装目录不存在或未配置".into());
        }
    });

    // 在注册表中定位
    let weak = ui.as_weak();
    ui.on_open_regedit(move |app_id| {
        let Some(ui) = weak.upgrade() else {
            return;
        };
        let app = with_state(|st| {
            usize::try_from(app_id)
                .ok()
                .and_then(|idx| st.apps.get(idx))
                .cloned()
        });
        if let Some(app) = app {
            spawn_open_regedit(&ui, app);
        }
    });

    // 打开官网
    let weak = ui.as_weak();
    ui.on_open_homepage(move |app_id| {
        let Some(ui) = weak.upgrade() else {
            return;
        };
        let url = with_state(|st| {
            usize::try_from(app_id)
                .ok()
                .and_then(|idx| st.apps.get(idx))
                .and_then(resolve_homepage_url)
        });
        if let Some(url) = url {
            open_url_in_browser(&ui, url, "打开官网".to_owned());
        } else {
            ui.set_status_text("该程序未提供有效的官网或帮助链接".into());
        }
    });

    // 在线搜索
    let weak = ui.as_weak();
    ui.on_search_online(move |app_id| {
        let Some(ui) = weak.upgrade() else {
            return;
        };
        let query = with_state(|st| {
            usize::try_from(app_id)
                .ok()
                .and_then(|idx| st.apps.get(idx))
                .map(|app| app.display_name().trim().to_owned())
        });
        if let Some(name) = query
            && !name.is_empty()
        {
            let encoded = percent_encode_query(&name);
            let url = format!("https://www.bing.com/search?q={encoded}");
            open_url_in_browser(&ui, url, format!("在线搜索「{name}」"));
        }
    });

    // 扫描残留（只读分组预览：P1-3 扫描 + P1-4 安全裁决）
    let weak = ui.as_weak();
    ui.on_preview_leftovers_requested(move |app_id| {
        let Some(ui) = weak.upgrade() else {
            return;
        };
        let target = with_state(|st| {
            usize::try_from(app_id)
                .ok()
                .and_then(|idx| st.apps.get(idx).cloned())
                .map(|app| (app, st.apps.clone()))
        });
        if let Some((app, all_apps)) = target {
            spawn_preview_leftovers(&ui, app, all_apps);
        } else {
            ui.set_status_text("未找到对应软件条目，无法扫描残留".into());
        }
    });

    let weak = ui.as_weak();
    ui.on_leftover_open_location(move |loc| {
        let Some(ui) = weak.upgrade() else {
            return;
        };
        open_leftover_location(&ui, loc.as_str());
    });

    let weak = ui.as_weak();
    ui.on_leftover_close_requested(move || {
        let Some(ui) = weak.upgrade() else {
            return;
        };
        let was_interactive = !ui.get_leftover_preview_mode() && !ui.get_leftover_result_mode();
        let (skipped_info, client) = with_state(|st| {
            st.active_cleanup_result = None;
            let info = st.active_leftover_session.take().map(|s| {
                (
                    s.app.display_name().to_owned(),
                    s.evaluated.items.is_empty(),
                )
            });
            (info, st.elevated_client.clone())
        });
        release_worker_mft_session_best_effort(client);
        ui.set_leftover_result_mode(false);
        ui.set_leftover_cleanup_busy(false);
        if was_interactive {
            let mut empty_scan = false;
            if let Some((app_name, is_empty)) = skipped_info {
                empty_scan = is_empty;
                global_logger().log_best_effort(&LogEntry {
                    app_name: &app_name,
                    step: LogStep::LeftoverConfirm,
                    outcome: if is_empty {
                        LogOutcome::Info
                    } else {
                        LogOutcome::Skipped
                    },
                    tx_id: None,
                    detail: if is_empty {
                        "未检测到残留项目，直接完成并刷新软件列表"
                    } else {
                        "用户跳过残留清理阶段"
                    },
                });
            }
            let notice = if empty_scan {
                "未发现可清理残留；正在刷新软件列表…"
            } else {
                "已跳过残留清理；正在刷新软件列表…"
            };
            start_scan_with_notice(&ui, Some(notice.to_owned()));
        }
    });

    let weak = ui.as_weak();
    ui.on_leftover_toggle_item(move |item_id, checked| {
        let Some(ui) = weak.upgrade() else {
            return;
        };
        let snapshot = with_state(|st| {
            let mode = st.active_delete_mode;
            let session = st.active_leftover_session.as_mut()?;
            session.set_checked(item_id.as_str(), checked);
            let eval = &session.evaluated;
            Some((
                build_session_group_model(&eval.high_program_residue, 0, session),
                build_session_group_model(&eval.personal_data, 1, session),
                build_session_group_model(&eval.medium_suspected, 2, session),
                build_session_group_model(&eval.low_confidence, 3, session),
                session.selection_stats(),
                mode,
            ))
        });
        if let Some((h, p, m, l, stats, mode)) = snapshot {
            ui.set_leftover_high_rows(h);
            ui.set_leftover_personal_rows(p);
            ui.set_leftover_medium_rows(m);
            ui.set_leftover_low_rows(l);
            ui.set_leftover_selected_count(stats.selected_count as i32);
            ui.set_leftover_footer_note(stats.format_footer_text(mode).into());
        }
    });

    let weak = ui.as_weak();
    ui.on_leftover_toggle_group(move |group_idx, checked| {
        let Some(ui) = weak.upgrade() else {
            return;
        };
        let Some(group) = safety_group_from_index(group_idx) else {
            return;
        };
        let snapshot = with_state(|st| {
            let mode = st.active_delete_mode;
            let session = st.active_leftover_session.as_mut()?;
            session.set_group_checked(group, checked);
            let eval = &session.evaluated;
            Some((
                build_session_group_model(&eval.high_program_residue, 0, session),
                build_session_group_model(&eval.personal_data, 1, session),
                build_session_group_model(&eval.medium_suspected, 2, session),
                build_session_group_model(&eval.low_confidence, 3, session),
                session.selection_stats(),
                mode,
            ))
        });
        if let Some((h, p, m, l, stats, mode)) = snapshot {
            ui.set_leftover_high_rows(h);
            ui.set_leftover_personal_rows(p);
            ui.set_leftover_medium_rows(m);
            ui.set_leftover_low_rows(l);
            ui.set_leftover_selected_count(stats.selected_count as i32);
            ui.set_leftover_footer_note(stats.format_footer_text(mode).into());
        }
    });

    let weak = ui.as_weak();
    ui.on_leftover_delete_mode_changed(move |mode_idx| {
        let Some(ui) = weak.upgrade() else {
            return;
        };
        let mode = delete_mode_from_index(mode_idx);
        let footer = with_state(|st| {
            st.active_delete_mode = mode;
            st.active_leftover_session
                .as_ref()
                .map(|s| s.selection_stats().format_footer_text(mode))
        });
        if let Some(note) = footer {
            ui.set_leftover_footer_note(note.into());
        }
    });

    let weak = ui.as_weak();
    ui.on_leftover_confirm_cleanup(move || {
        let Some(ui) = weak.upgrade() else {
            return;
        };
        spawn_execute_leftover_cleanup(&ui);
    });

    let weak = ui.as_weak();
    ui.on_leftover_schedule_reboot(move || {
        let Some(ui) = weak.upgrade() else {
            return;
        };
        spawn_schedule_reboot_deletes(&ui);
    });

    let weak = ui.as_weak();
    ui.on_leftover_open_undo_center(move || {
        let Some(ui) = weak.upgrade() else {
            return;
        };
        let tx_id = ui.get_leftover_result_tx_id().to_string();
        ui.set_leftover_dialog_visible(false);
        ui.set_leftover_result_mode(false);
        let client = with_state(|st| {
            st.active_leftover_session = None;
            st.active_cleanup_result = None;
            st.elevated_client.clone()
        });
        release_worker_mft_session_best_effort(client);
        ui.set_undo_drawer_visible(true);
        spawn_undo_refresh_with_select(&ui, false, (!tx_id.is_empty()).then_some(tx_id));
    });

    let weak = ui.as_weak();
    ui.on_leftover_open_log_location(move || {
        let Some(ui) = weak.upgrade() else {
            return;
        };
        let log_dir = default_log_dir();
        let _ = std::fs::create_dir_all(&log_dir);
        open_dir_in_explorer(&ui, log_dir);
    });

    let weak = ui.as_weak();
    ui.on_leftover_open_unlocker(move || {
        let Some(ui) = weak.upgrade() else {
            return;
        };
        let (paths, client) = with_state(|st| {
            let paths: Vec<PathBuf> = st
                .active_cleanup_result
                .as_ref()
                .map(|res| {
                    res.failed_items
                        .iter()
                        .filter_map(|item| item.path.clone())
                        .collect()
                })
                .unwrap_or_default();
            (paths, st.elevated_client.clone())
        });
        if paths.is_empty() {
            ui.set_status_text("当前失败项中没有可解除占用的磁盘文件或目录路径".into());
            return;
        }
        match unlock_ui::open_unlock_window_for_paths(paths, Some(client)) {
            Ok(win) => {
                with_state(|st| {
                    st.active_unlock_window = Some(win);
                });
                ui.set_status_text("已打开「解除文件占用」窗口检测锁定位点".into());
            }
            Err(err) => {
                ui.set_status_text(format!("打开解除占用窗口失败：{err}").into());
            }
        }
    });

    // 缺失卸载器引导弹窗回调
    let weak = ui.as_weak();
    ui.on_broken_uninstaller_cancel(move || {
        let Some(ui) = weak.upgrade() else {
            return;
        };
        ui.set_broken_uninstaller_visible(false);
        if let Some(app) = with_state(|st| st.pending_broken_uninstaller.take()) {
            global_logger().log_best_effort(&LogEntry {
                app_name: app.display_name(),
                step: LogStep::BrokenGuide,
                outcome: LogOutcome::Cancelled,
                tx_id: None,
                detail: "用户取消缺失卸载器的残留扫描",
            });
        }
        ui.set_status_text("已取消缺失卸载器的强制扫描".into());
    });

    let weak = ui.as_weak();
    ui.on_broken_uninstaller_force_scan(move || {
        let Some(ui) = weak.upgrade() else {
            return;
        };
        ui.set_broken_uninstaller_visible(false);
        let payload = with_state(|st| {
            st.pending_broken_uninstaller
                .take()
                .map(|app| (app, st.apps.clone()))
        });
        if let Some((app, all_apps)) = payload {
            global_logger().log_best_effort(&LogEntry {
                app_name: app.display_name(),
                step: LogStep::BrokenGuide,
                outcome: LogOutcome::Warning,
                tx_id: None,
                detail: "跳过失效卸载器，用户确认「强制扫描残留」",
            });
            spawn_interactive_leftovers(
                &ui,
                app,
                all_apps,
                Some("已跳过缺失卸载器，正在执行强制残留扫描…".to_owned()),
            );
        }
    });

    let weak = ui.as_weak();
    ui.on_broken_uninstaller_open_force_clean(move || {
        let Some(ui) = weak.upgrade() else {
            return;
        };
        ui.set_broken_uninstaller_visible(false);
        let target_dir = with_state(|st| {
            st.pending_broken_uninstaller
                .take()
                .map(|app| expand_env(app.install_location.trim()))
                .filter(|s| !s.is_empty())
        });
        if let Some(dir) = target_dir {
            update_force_clean_in_memory(&ui, |ctrl| {
                ctrl.open_empty();
                ctrl.set_target_path_input(&dir)
            });
            spawn_force_clean_inspect(&ui, dir, false);
        }
    });

    // 卸载似乎未完成确认弹窗回调（默认暂不扫描）
    let weak = ui.as_weak();
    ui.on_incomplete_uninstall_skip_scan(move || {
        let Some(ui) = weak.upgrade() else {
            return;
        };
        ui.set_incomplete_dialog_visible(false);
        if let Some(app) = with_state(|st| st.pending_incomplete_app.take()) {
            global_logger().log_best_effort(&LogEntry {
                app_name: app.display_name(),
                step: LogStep::CompletionCheck,
                outcome: LogOutcome::Skipped,
                tx_id: None,
                detail: "用户选择「暂不扫描（默认）」，中止后续残留清理",
            });
        }
        start_scan_with_notice(
            &ui,
            Some("已按安全默认停止继续扫描；正在刷新列表…".to_owned()),
        );
    });

    let weak = ui.as_weak();
    ui.on_incomplete_uninstall_continue_scan(move || {
        let Some(ui) = weak.upgrade() else {
            return;
        };
        ui.set_incomplete_dialog_visible(false);
        let payload = with_state(|st| {
            st.pending_incomplete_app
                .take()
                .map(|app| (app, st.apps.clone()))
        });
        if let Some((app, all_apps)) = payload {
            global_logger().log_best_effort(&LogEntry {
                app_name: app.display_name(),
                step: LogStep::CompletionCheck,
                outcome: LogOutcome::Warning,
                tx_id: None,
                detail: "卸载似乎未完成，但用户手动选择「仍要扫描残留」",
            });
            spawn_interactive_leftovers(
                &ui,
                app,
                all_apps,
                Some("卸载似乎未完成（用户确认继续）：正在扫描残留…".to_owned()),
            );
        }
    });

    // 失效条目删除确认弹窗触发 / 确认 / 取消
    let weak = ui.as_weak();
    ui.on_request_remove_broken(move |app_id| {
        let Some(ui) = weak.upgrade() else {
            return;
        };
        start_broken_removal_confirm(&ui, app_id);
    });

    let weak = ui.as_weak();
    ui.on_confirm_remove_broken(move || {
        let Some(ui) = weak.upgrade() else {
            return;
        };
        ui.set_broken_dialog_visible(false);
        spawn_broken_removal_execute(&ui);
    });

    let weak = ui.as_weak();
    ui.on_cancel_remove_broken(move || {
        let Some(ui) = weak.upgrade() else {
            return;
        };
        ui.set_broken_dialog_visible(false);
        with_state(|st| {
            st.pending_broken_removal = None;
        });
        ui.set_status_text("已取消删除失效条目".into());
    });

    // 卸载（工具栏按当前可见行号）
    let weak = ui.as_weak();
    ui.on_uninstall_clicked(move |row| {
        let Some(ui) = weak.upgrade() else {
            return;
        };
        let app = with_state(|st| {
            usize::try_from(row)
                .ok()
                .and_then(|r| st.visible.get(r))
                .map(|&i| st.apps[i].clone())
        });
        if let Some(app) = app {
            spawn_uninstall_precheck(&ui, app);
        }
    });

    // 卸载（详情抽屉 / 右键菜单按 app_id）
    let weak = ui.as_weak();
    ui.on_uninstall_app_requested(move |app_id| {
        let Some(ui) = weak.upgrade() else {
            return;
        };
        let app = with_state(|st| {
            usize::try_from(app_id)
                .ok()
                .and_then(|idx| st.apps.get(idx))
                .cloned()
        });
        if let Some(app) = app {
            spawn_uninstall_precheck(&ui, app);
        }
    });

    // 占用确认弹窗：切换勾选
    let weak = ui.as_weak();
    ui.on_locker_toggled(move |idx, checked| {
        let Some(ui) = weak.upgrade() else {
            return;
        };
        let rows = with_state(|st| {
            let pending = st.pending_uninstall.as_mut()?;
            let i = usize::try_from(idx).ok()?;
            let entry = pending.lockers.get_mut(i)?;
            if !entry.0.is_critical_system {
                entry.1 = checked;
            }
            Some(build_locker_rows(&pending.lockers))
        });
        if let Some(rows) = rows {
            ui.set_locker_rows(rows);
        }
    });

    // 占用确认弹窗：关闭勾选进程并继续
    let weak = ui.as_weak();
    ui.on_locker_close_and_continue(move || {
        let Some(ui) = weak.upgrade() else {
            return;
        };
        ui.set_locker_dialog_visible(false);
        if let Some(pending) = with_state(|st| st.pending_uninstall.take()) {
            let selected: Vec<Locker> = pending
                .lockers
                .into_iter()
                .filter_map(|(l, checked)| (checked && !l.is_critical_system).then_some(l))
                .collect();
            spawn_uninstall_runner(
                &ui,
                pending.app,
                pending.spec,
                Some((pending.check_paths, selected)),
            );
        }
    });

    // 占用确认弹窗：忽略占用直接继续
    let weak = ui.as_weak();
    ui.on_locker_skip_and_continue(move || {
        let Some(ui) = weak.upgrade() else {
            return;
        };
        ui.set_locker_dialog_visible(false);
        if let Some(pending) = with_state(|st| st.pending_uninstall.take()) {
            global_logger().log_best_effort(&LogEntry {
                app_name: pending.app.display_name(),
                step: LogStep::LockerShutdown,
                outcome: LogOutcome::Skipped,
                tx_id: None,
                detail: "用户选择忽略占用进程直接继续卸载",
            });
            spawn_uninstall_runner(&ui, pending.app, pending.spec, None);
        }
    });

    // 占用确认弹窗：取消本次卸载
    let weak = ui.as_weak();
    ui.on_locker_cancel(move || {
        let Some(ui) = weak.upgrade() else {
            return;
        };
        ui.set_locker_dialog_visible(false);
        if let Some(pending) = with_state(|st| st.pending_uninstall.take()) {
            global_logger().log_best_effort(&LogEntry {
                app_name: pending.app.display_name(),
                step: LogStep::LockerShutdown,
                outcome: LogOutcome::Cancelled,
                tx_id: None,
                detail: "用户在占用预检弹窗中取消了卸载",
            });
        }
        ui.set_busy(false);
        ui.set_status_text("已取消卸载".into());
    });

    // 取消等待卸载器进程树退出（仅停止等待，不杀进程）
    let weak = ui.as_weak();
    ui.on_cancel_uninstall_wait(move || {
        let Some(ui) = weak.upgrade() else {
            return;
        };
        with_state(|st| {
            if let Some(cancel) = &st.uninstall_cancel {
                cancel.store(true, AtomicOrdering::Relaxed);
            }
        });
        ui.set_waiting_uninstall_text("正在停止等待…".into());
    });

    // 撤销中心（事务隔离区）
    let weak = ui.as_weak();
    ui.on_undo_open_requested(move || {
        let Some(ui) = weak.upgrade() else {
            return;
        };
        ui.set_undo_drawer_visible(true);
        spawn_undo_refresh(&ui, false);
    });

    ui.on_undo_close_requested(|| {});

    let weak = ui.as_weak();
    ui.on_undo_refresh_requested(move || {
        let Some(ui) = weak.upgrade() else {
            return;
        };
        spawn_undo_refresh(&ui, false);
    });

    let weak = ui.as_weak();
    ui.on_undo_select_transaction(move |tx_id| {
        let Some(ui) = weak.upgrade() else {
            return;
        };
        update_undo_in_memory(&ui, move |ctrl| ctrl.select_transaction(tx_id.as_str()));
    });

    let weak = ui.as_weak();
    ui.on_undo_toggle_item(move |item_id, checked| {
        let Some(ui) = weak.upgrade() else {
            return;
        };
        update_undo_in_memory(&ui, move |ctrl| ctrl.toggle_item(item_id.as_str(), checked));
    });

    let weak = ui.as_weak();
    ui.on_undo_select_all_items(move |checked| {
        let Some(ui) = weak.upgrade() else {
            return;
        };
        update_undo_in_memory(&ui, move |ctrl| ctrl.select_all_items(checked));
    });

    let weak = ui.as_weak();
    ui.on_undo_restore_all_requested(move |tx_id, overwrite| {
        let Some(ui) = weak.upgrade() else {
            return;
        };
        let tx_id = tx_id.to_string();
        spawn_undo_action(&ui, true, true, move |ctrl, cli| {
            let res = ctrl.restore_all_tx(&tx_id, overwrite, cli);
            if let Ok(ref out) = res {
                let app_title = out.snapshot.selected_tx_title.clone();
                global_logger().log_best_effort(&LogEntry {
                    app_name: &app_title,
                    step: LogStep::UndoRestore,
                    outcome: if out.needs_conflict_confirmation {
                        LogOutcome::Warning
                    } else {
                        LogOutcome::Success
                    },
                    tx_id: Some(&tx_id),
                    detail: &out.message,
                });
            }
            res
        });
    });

    let weak = ui.as_weak();
    ui.on_undo_restore_selected_requested(move |tx_id, overwrite| {
        let Some(ui) = weak.upgrade() else {
            return;
        };
        let tx_id = tx_id.to_string();
        spawn_undo_action(&ui, true, true, move |ctrl, cli| {
            let res = ctrl.restore_selected_items(&tx_id, overwrite, cli);
            if let Ok(ref out) = res {
                let app_title = out.snapshot.selected_tx_title.clone();
                global_logger().log_best_effort(&LogEntry {
                    app_name: &app_title,
                    step: LogStep::UndoRestore,
                    outcome: if out.needs_conflict_confirmation {
                        LogOutcome::Warning
                    } else {
                        LogOutcome::Success
                    },
                    tx_id: Some(&tx_id),
                    detail: &out.message,
                });
            }
            res
        });
    });

    let weak = ui.as_weak();
    ui.on_undo_delete_tx_requested(move |tx_id| {
        let Some(ui) = weak.upgrade() else {
            return;
        };
        let tx_id = tx_id.to_string();
        spawn_undo_action(&ui, false, false, move |ctrl, _| ctrl.delete_tx(&tx_id));
    });

    let weak = ui.as_weak();
    ui.on_undo_purge_expired_requested(move || {
        let Some(ui) = weak.upgrade() else {
            return;
        };
        spawn_undo_action(&ui, false, false, |ctrl, _| ctrl.purge_expired());
    });

    let weak = ui.as_weak();
    ui.on_undo_clear_all_requested(move || {
        let Some(ui) = weak.upgrade() else {
            return;
        };
        spawn_undo_action(&ui, false, false, |ctrl, _| ctrl.clear_all_quarantine());
    });

    let weak = ui.as_weak();
    ui.on_undo_resume_pending_requested(move |tx_id| {
        let Some(ui) = weak.upgrade() else {
            return;
        };
        let tx_id = tx_id.to_string();
        spawn_undo_action(&ui, true, true, move |ctrl, cli| {
            let res = ctrl.resume_pending_tx(&tx_id, cli);
            if let Ok(ref out) = res {
                let app_title = out.snapshot.selected_tx_title.clone();
                global_logger().log_best_effort(&LogEntry {
                    app_name: &app_title,
                    step: LogStep::QuarantineCleanup,
                    outcome: LogOutcome::Info,
                    tx_id: Some(&tx_id),
                    detail: &out.message,
                });
            }
            res
        });
    });

    let weak = ui.as_weak();
    ui.on_undo_rollback_pending_requested(move |tx_id| {
        let Some(ui) = weak.upgrade() else {
            return;
        };
        let tx_id = tx_id.to_string();
        let overwrite = ui.get_undo_overwrite_conflicts();
        spawn_undo_action(&ui, true, true, move |ctrl, cli| {
            let res = ctrl.rollback_pending_tx(&tx_id, overwrite, cli);
            if let Ok(ref out) = res {
                let app_title = out.snapshot.selected_tx_title.clone();
                global_logger().log_best_effort(&LogEntry {
                    app_name: &app_title,
                    step: LogStep::UndoRestore,
                    outcome: if out.needs_conflict_confirmation {
                        LogOutcome::Warning
                    } else {
                        LogOutcome::Success
                    },
                    tx_id: Some(&tx_id),
                    detail: &out.message,
                });
            }
            res
        });
    });

    let weak = ui.as_weak();
    ui.on_undo_overwrite_conflicts_changed(move |overwrite| {
        let Some(ui) = weak.upgrade() else {
            return;
        };
        update_undo_in_memory(&ui, move |ctrl| ctrl.set_overwrite_conflicts(overwrite));
    });

    // 批量串行静默卸载队列（BatchQueueDialog）
    let weak = ui.as_weak();
    ui.on_batch_open_requested(move || {
        let Some(ui) = weak.upgrade() else {
            return;
        };
        open_batch_queue_dialog(&ui);
    });

    let weak = ui.as_weak();
    ui.on_batch_start_queue_requested(move || {
        let Some(ui) = weak.upgrade() else {
            return;
        };
        start_batch_queue(&ui);
    });

    let weak = ui.as_weak();
    ui.on_batch_set_item_mode(move |item_id, silent| {
        let Some(ui) = weak.upgrade() else {
            return;
        };
        update_batch_in_memory(&ui, move |ctrl| {
            match ctrl.set_item_silent_mode(item_id.as_str(), silent) {
                Ok(snap) => Some(snap),
                Err(_) => Some(ctrl.snapshot()),
            }
        });
    });

    let weak = ui.as_weak();
    ui.on_batch_skip_current_requested(move || {
        let Some(ui) = weak.upgrade() else {
            return;
        };
        update_batch_in_memory(&ui, |ctrl| Some(ctrl.skip_current()));
    });

    let weak = ui.as_weak();
    ui.on_batch_cancel_remaining_requested(move || {
        let Some(ui) = weak.upgrade() else {
            return;
        };
        update_batch_in_memory(&ui, |ctrl| Some(ctrl.cancel_remaining()));
    });

    let weak = ui.as_weak();
    ui.on_batch_select_leftover_group(move |item_id| {
        let Some(ui) = weak.upgrade() else {
            return;
        };
        update_batch_in_memory(&ui, move |ctrl| {
            Some(ctrl.select_leftover_group(item_id.as_str()))
        });
    });

    let weak = ui.as_weak();
    ui.on_batch_toggle_leftover_item(move |group_id, leftover_id, checked| {
        let Some(ui) = weak.upgrade() else {
            return;
        };
        update_batch_in_memory(&ui, move |ctrl| {
            Some(ctrl.toggle_leftover_item(group_id.as_str(), leftover_id.as_str(), checked))
        });
    });

    let weak = ui.as_weak();
    ui.on_batch_toggle_leftover_group(move |group_id, safety_idx, checked| {
        let Some(ui) = weak.upgrade() else {
            return;
        };
        update_batch_in_memory(&ui, move |ctrl| {
            Some(ctrl.toggle_leftover_group(group_id.as_str(), safety_idx, checked))
        });
    });

    let weak = ui.as_weak();
    ui.on_batch_confirm_cleanup_requested(move || {
        let Some(ui) = weak.upgrade() else {
            return;
        };
        start_batch_cleanup(&ui);
    });

    let weak = ui.as_weak();
    ui.on_batch_open_undo_center_requested(move || {
        let Some(ui) = weak.upgrade() else {
            return;
        };
        ui.set_batch_dialog_visible(false);
        ui.set_undo_drawer_visible(true);
        spawn_undo_refresh(&ui, false);
    });

    let weak = ui.as_weak();
    ui.on_batch_close_requested(move || {
        let Some(ui) = weak.upgrade() else {
            return;
        };
        let should_rescan = with_state(|st| {
            let guard = st
                .batch_controller
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            guard
                .as_ref()
                .is_some_and(|ctrl| ctrl.snapshot().queue_finished)
        });
        if should_rescan {
            start_scan(&ui);
        }
    });

    let weak = ui.as_weak();
    ui.on_batch_phase_changed(move |phase| {
        let Some(ui) = weak.upgrade() else {
            return;
        };
        update_batch_in_memory(&ui, move |ctrl| Some(ctrl.set_active_phase(phase)));
    });

    // 刷新
    let weak = ui.as_weak();
    ui.on_refresh_clicked(move || {
        let Some(ui) = weak.upgrade() else {
            return;
        };
        start_scan(&ui);
    });

    // 导出报告弹窗与执行
    let weak = ui.as_weak();
    ui.on_export_open_requested(move || {
        let Some(ui) = weak.upgrade() else {
            return;
        };
        let (vis_cnt, total_cnt) = with_state(|st| (st.visible.len(), st.apps.len()));
        ui.set_export_visible_count(vis_cnt as i32);
        ui.set_export_total_count(total_cnt as i32);
        ui.set_export_scope_all(false);
        ui.set_export_dialog_visible(true);
    });

    let weak = ui.as_weak();
    ui.on_export_execute_requested(move |format_idx, scope_all| {
        let Some(ui) = weak.upgrade() else {
            return;
        };
        spawn_export_report(&ui, format_idx, scope_all);
    });

    // 设置抽屉（外观主题 / 语言框架 / 便携模式 / 隔离区保留策略 / 批量还原点）
    let weak = ui.as_weak();
    ui.on_settings_open_requested(move || {
        let Some(ui) = weak.upgrade() else {
            return;
        };
        let (settings, mft_settings) =
            with_state(|st| (st.settings.clone(), st.mft_settings.clone()));
        ui.set_settings_data_dir_text(data_dir().display().to_string().into());
        ui.set_settings_log_dir_text(default_log_dir().display().to_string().into());
        sync_settings_to_ui(&ui, &settings);
        sync_mft_settings_to_ui(&ui, &mft_settings);
        ui.set_settings_win11_shell_menu_mode_text("正在后台检测菜单与托盘集成状态…".into());
        ui.set_settings_tray_monitor_enabled(settings.startup_tray_monitor);
        ui.set_settings_status_message("".into());
        ui.set_settings_drawer_visible(true);
        spawn_refresh_settings_integration_status(&ui, settings.startup_tray_monitor);
    });

    let weak = ui.as_weak();
    ui.on_settings_theme_preview(move |theme_idx| {
        let Some(ui) = weak.upgrade() else {
            return;
        };
        let sys_dark = with_state(|st| st.system_is_dark);
        apply_theme_to_ui(&ui, AppTheme::from_index(theme_idx), sys_dark);
    });

    let weak = ui.as_weak();
    ui.on_settings_language_preview(move |lang_idx| {
        let Some(ui) = weak.upgrade() else {
            return;
        };
        let lang = AppLanguage::from_index(lang_idx);
        ui.set_settings_title_text(i18n::settings_drawer_title(lang).into());
        ui.set_settings_status_message(i18n::language_switch_notice(lang).into());
    });

    let weak = ui.as_weak();
    ui.on_settings_close_requested(move || {
        let Some(ui) = weak.upgrade() else {
            return;
        };
        let (saved_theme, saved_lang, sys_dark, saved_mft) = with_state(|st| {
            (
                st.settings.theme,
                st.settings.language,
                st.system_is_dark,
                st.mft_settings.clone(),
            )
        });
        apply_theme_to_ui(&ui, saved_theme, sys_dark);
        ui.set_settings_title_text(i18n::settings_drawer_title(saved_lang).into());
        sync_mft_settings_to_ui(&ui, &saved_mft);
    });

    let weak = ui.as_weak();
    ui.on_settings_reset_defaults_requested(move || {
        let Some(ui) = weak.upgrade() else {
            return;
        };
        let defaults = AppSettings::default();
        let mft_defaults = MftPortableSettings::default();
        let sys_dark = with_state(|st| st.system_is_dark);
        apply_theme_to_ui(&ui, defaults.theme, sys_dark);
        sync_settings_to_ui(&ui, &defaults);
        sync_mft_settings_to_ui(&ui, &mft_defaults);
        ui.set_settings_status_message("已恢复默认参数（点击「保存并应用」写入配置）".into());
    });

    let weak = ui.as_weak();
    ui.on_settings_save_requested(move |theme_idx, lang_idx, days, gb, rp| {
        let Some(ui) = weak.upgrade() else {
            return;
        };
        let (tray_monitor_flag, prev_portable_dirs) = with_state(|st| {
            (
                st.settings.startup_tray_monitor,
                st.mft_settings.portable_scan_dirs.clone(),
            )
        });
        let next_settings = AppSettings {
            theme: AppTheme::from_index(theme_idx),
            language: AppLanguage::from_index(lang_idx),
            quarantine_retention_days: u64::try_from(days.max(1)).unwrap_or(14),
            quarantine_max_gb: u64::try_from(gb.max(1)).unwrap_or(5),
            create_restore_point_before_batch: rp,
            startup_tray_monitor: tray_monitor_flag,
        }
        .normalized();
        let next_mft = MftPortableSettings {
            enable_mft_deep_scan: ui.get_settings_mft_deep_scan_enabled(),
            portable_scan_dirs: parse_portable_dirs_input(
                ui.get_settings_portable_scan_dirs_text().as_str(),
            ),
        }
        .normalized();
        let portable_dirs_changed = prev_portable_dirs != next_mft.portable_scan_dirs;

        match (next_settings.save_default(), next_mft.save_default()) {
            (Ok(()), Ok(())) => {
                let (sys_dark, controller) = with_state(|st| {
                    st.settings = next_settings.clone();
                    st.mft_settings = next_mft.clone();
                    (st.system_is_dark, st.undo_controller.clone())
                });
                apply_theme_to_ui(&ui, next_settings.theme, sys_dark);
                sync_settings_to_ui(&ui, &next_settings);
                sync_mft_settings_to_ui(&ui, &next_mft);

                // 联动更新撤销中心保留策略并同步摘要显示
                let undo_snap = {
                    let mut guard = controller.lock().unwrap_or_else(|e| e.into_inner());
                    guard.set_retention_policy(next_settings.retention_policy())
                };
                apply_undo_snapshot(&ui, &undo_snap);

                let lang_note = i18n::language_switch_notice(next_settings.language);
                let saved_msg = format!(
                    "设置已保存（主题：{} · {lang_note} · 隔离区 {} 天 / {} GB · MFT {}）",
                    next_settings.theme.label(),
                    next_settings.quarantine_retention_days,
                    next_settings.quarantine_max_gb,
                    if next_mft.enable_mft_deep_scan {
                        "开启"
                    } else {
                        "关闭"
                    }
                );
                ui.set_settings_drawer_visible(false);
                if portable_dirs_changed {
                    start_scan_with_notice(&ui, Some(saved_msg));
                } else {
                    ui.set_status_text(saved_msg.into());
                }
            }
            (Err(err), _) | (_, Err(err)) => {
                ui.set_settings_status_message(format!("保存配置失败：{err}").into());
            }
        }
    });

    let weak = ui.as_weak();
    ui.on_settings_open_data_dir_requested(move || {
        let Some(ui) = weak.upgrade() else {
            return;
        };
        let dir = data_dir();
        let _ = std::fs::create_dir_all(&dir);
        open_dir_in_explorer(&ui, dir);
    });

    let weak = ui.as_weak();
    ui.on_settings_open_log_dir_requested(move || {
        let Some(ui) = weak.upgrade() else {
            return;
        };
        let dir = default_log_dir();
        let _ = std::fs::create_dir_all(&dir);
        open_dir_in_explorer(&ui, dir);
    });

    let weak = ui.as_weak();
    ui.on_settings_toggle_unlock_menu(move |enabled| {
        let Some(ui) = weak.upgrade() else {
            return;
        };
        ui.set_settings_status_message("正在后台更新资源管理器右键菜单…".into());
        let weak_done = ui.as_weak();
        std::thread::spawn(move || {
            let toggle_res = unlock_ui::set_explorer_context_menu_enabled(enabled);
            let menu_status = std::env::current_exe()
                .ok()
                .map(|exe| query_win11_context_menu_status(&Win11ContextMenuOptions::for_exe(exe)));
            let fallback_unlock_flag = unlock_ui::is_explorer_context_menu_enabled();
            let _ = weak_done.upgrade_in_event_loop(move |ui| {
                apply_win11_menu_status_to_ui(&ui, menu_status.as_ref());
                if menu_status.is_none() {
                    ui.set_settings_unlock_menu_enabled(fallback_unlock_flag);
                }
                match toggle_res {
                    Ok(status) => {
                        let msg = if status.is_fully_registered() {
                            "已将「解除文件占用」添加到当前用户 Explorer 右键菜单（无需管理员权限）"
                        } else {
                            "已从当前用户 Explorer 右键菜单移除「解除文件占用」"
                        };
                        ui.set_settings_status_message(msg.into());
                        ui.set_status_text(msg.into());
                    }
                    Err(err) => {
                        let msg = format!("更新 Explorer 右键菜单失败：{err}");
                        ui.set_settings_status_message(msg.clone().into());
                        ui.set_status_text(msg.into());
                    }
                }
            });
        });
    });

    // Win11 新版一级右键菜单（Sparse Package，不可用或无证书时自动回退 P3-2 经典 HKCU 菜单）
    let weak = ui.as_weak();
    ui.on_settings_toggle_win11_shell_menu(move |enabled| {
        let Some(ui) = weak.upgrade() else {
            return;
        };
        ui.set_settings_status_message(
            if enabled {
                "正在注册 Win11 新版右键菜单（必要时自动回退经典 HKCU 菜单）…"
            } else {
                "正在卸载 Win11 新版与经典右键菜单集成…"
            }
            .into(),
        );
        let weak_done = ui.as_weak();
        std::thread::spawn(move || {
            let exe_opt = std::env::current_exe().ok();
            let outcome = exe_opt
                .as_ref()
                .ok_or_else(|| "无法获取当前程序路径".to_owned())
                .and_then(|exe| {
                    let opts = Win11ContextMenuOptions::for_exe(exe.clone());
                    if enabled {
                        enable_win11_context_menu_with_fallback(&opts).map_err(|e| e.to_string())
                    } else {
                        disable_win11_context_menu(&opts).map_err(|e| e.to_string())
                    }
                });
            let next_status = exe_opt
                .map(|exe| query_win11_context_menu_status(&Win11ContextMenuOptions::for_exe(exe)));
            let _ = weak_done.upgrade_in_event_loop(move |ui| {
                apply_win11_menu_status_to_ui(&ui, next_status.as_ref());
                let msg = match outcome {
                    Ok(res) => res.summary_message,
                    Err(err) => format!("更新 Win11 右键菜单失败：{err}"),
                };
                ui.set_settings_status_message(msg.clone().into());
                ui.set_status_text(msg.into());
            });
        });
    });

    // 自启动轻量托盘监控开关（可选、默认关闭，修改 HKCU\...\Run 并实时启停 --tray-monitor）
    let weak = ui.as_weak();
    ui.on_settings_toggle_tray_monitor(move |enabled| {
        let Some(ui) = weak.upgrade() else {
            return;
        };
        ui.set_settings_status_message("正在后台更新自启动托盘监控状态…".into());
        let mut settings_snapshot = with_state(|st| st.settings.clone());
        let weak_done = ui.as_weak();
        std::thread::spawn(move || {
            let res: Result<String, String> = (|| {
                let exe =
                    std::env::current_exe().map_err(|e| format!("无法获取当前程序路径：{e}"))?;
                uninstaller_core::set_tray_monitor_autostart(&exe, enabled)
                    .map_err(|e| e.to_string())?;
                settings_snapshot.startup_tray_monitor = enabled;
                let _ = settings_snapshot.save_default();
                if enabled {
                    let _ = tray_monitor::ensure_tray_monitor_running(&exe);
                    Ok("已开启开机自启动监控并激活系统托盘守护（--tray-monitor）".to_owned())
                } else {
                    let _ = tray_monitor::stop_tray_monitor_process();
                    Ok("已关闭开机自启动监控并退出托盘守护".to_owned())
                }
            })();
            let actual_if_err = if res.is_err() {
                Some(uninstaller_core::is_tray_monitor_autostart_enabled())
            } else {
                None
            };
            let _ = weak_done.upgrade_in_event_loop(move |ui| match res {
                Ok(msg) => {
                    with_state(|st| {
                        st.settings.startup_tray_monitor = enabled;
                        st.startup_loaded_once = false;
                    });
                    ui.set_settings_tray_monitor_enabled(enabled);
                    ui.set_settings_status_message(msg.clone().into());
                    ui.set_status_text(msg.into());
                }
                Err(err) => {
                    ui.set_settings_tray_monitor_enabled(actual_if_err.unwrap_or(false));
                    let msg = format!("切换自启动监控失败：{err}");
                    ui.set_settings_status_message(msg.clone().into());
                    ui.set_status_text(msg.into());
                }
            });
        });
    });

    // Tier 2 NTFS MFT 深度扫描开关与全盘便携软件探索重扫
    let weak = ui.as_weak();
    ui.on_settings_toggle_mft_deep_scan(move |enabled| {
        let Some(ui) = weak.upgrade() else { return; };
        let next_mft = with_state(|st| {
            let mut next = st.mft_settings.clone();
            next.enable_mft_deep_scan = enabled;
            next.normalized()
        });
        match next_mft.save_default() {
            Ok(()) => {
                with_state(|st| {
                    st.mft_settings = next_mft.clone();
                });
                let msg = if enabled {
                    "已开启 NTFS MFT 全盘深度残留扫描（后续扫描残留时将按需请求提权索引，结果均经安全引擎复核）"
                } else {
                    "已关闭 NTFS MFT 全盘深度残留扫描（仅保留 Tier 1 热点残留扫描）"
                };
                ui.set_settings_mft_deep_scan_enabled(enabled);
                ui.set_settings_status_message(msg.into());
                ui.set_status_text(msg.into());
            }
            Err(err) => {
                let prev = with_state(|st| st.mft_settings.enable_mft_deep_scan);
                ui.set_settings_mft_deep_scan_enabled(prev);
                let msg = format!("保存 MFT 深度扫描设置失败：{err}");
                ui.set_settings_status_message(msg.clone().into());
                ui.set_status_text(msg.into());
            }
        }
    });

    let weak = ui.as_weak();
    ui.on_settings_scan_portable_with_mft_requested(move |raw_dirs: SharedString| {
        let Some(ui) = weak.upgrade() else {
            return;
        };
        let next_mft = with_state(|st| {
            let mut next = st.mft_settings.clone();
            next.portable_scan_dirs = parse_portable_dirs_input(raw_dirs.as_str());
            next.normalized()
        });
        match next_mft.save_default() {
            Ok(()) => {
                with_state(|st| {
                    st.mft_settings = next_mft.clone();
                });
                sync_mft_settings_to_ui(&ui, &next_mft);
                ui.set_settings_drawer_visible(false);
                start_scan_with_portable_options(
                    &ui,
                    Some("已完成便携目录与 MFT 全盘探索".to_owned()),
                    true,
                );
            }
            Err(err) => {
                let msg = format!("保存便携扫描目录失败：{err}");
                ui.set_settings_status_message(msg.clone().into());
                ui.set_status_text(msg.into());
            }
        }
    });

    // 顶层视图切换与启动项 / 右键菜单交互回调
    let weak = ui.as_weak();
    ui.on_main_nav_tab_changed(move |tab_idx| {
        let Some(ui) = weak.upgrade() else {
            return;
        };
        if tab_idx == 1 {
            let need_scan = with_state(|st| !st.startup_loaded_once);
            if need_scan {
                spawn_startup_scan(&ui);
            }
        } else if tab_idx == 2 {
            let need_scan = with_state(|st| !st.cm_loaded_once);
            if need_scan {
                spawn_cm_scan(&ui);
            }
        }
    });

    let weak = ui.as_weak();
    ui.on_startup_refresh_requested(move || {
        let Some(ui) = weak.upgrade() else {
            return;
        };
        spawn_startup_scan(&ui);
    });

    let weak = ui.as_weak();
    ui.on_startup_filter_changed(move |filter_idx| {
        let Some(ui) = weak.upgrade() else {
            return;
        };
        with_state(|st| {
            st.startup_filter_index = filter_idx;
            apply_startup_view(&ui, st);
        });
    });

    let weak = ui.as_weak();
    ui.on_startup_search_changed(move |q: SharedString| {
        let Some(ui) = weak.upgrade() else {
            return;
        };
        with_state(|st| {
            st.startup_search = q.to_string();
            apply_startup_view(&ui, st);
        });
    });

    let weak = ui.as_weak();
    ui.on_startup_row_selected(move |vis_idx| {
        let Some(ui) = weak.upgrade() else {
            return;
        };
        with_state(|st| sync_startup_detail_selection(&ui, st, vis_idx));
    });

    let weak = ui.as_weak();
    ui.on_startup_toggle_enabled_requested(move |id: SharedString, enabled| {
        let Some(ui) = weak.upgrade() else {
            return;
        };
        spawn_startup_toggle(&ui, id.to_string(), enabled);
    });

    let weak = ui.as_weak();
    ui.on_startup_delete_requested(move |id: SharedString| {
        let Some(ui) = weak.upgrade() else {
            return;
        };
        spawn_startup_delete(&ui, id.to_string());
    });

    let weak = ui.as_weak();
    ui.on_startup_locate_target_requested(move |id: SharedString| {
        let Some(ui) = weak.upgrade() else {
            return;
        };
        let target_str = with_state(|st| {
            st.startup_items
                .iter()
                .find(|i| i.id == id.as_str())
                .and_then(|i| i.target_path.as_ref())
                .map(|p| p.display().to_string())
        });
        if let Some(path_str) = target_str {
            open_leftover_location(&ui, &path_str);
        }
    });

    let weak = ui.as_weak();
    ui.on_cm_refresh_requested(move || {
        let Some(ui) = weak.upgrade() else {
            return;
        };
        spawn_cm_scan(&ui);
    });

    let weak = ui.as_weak();
    ui.on_cm_filter_changed(move |filter_idx| {
        let Some(ui) = weak.upgrade() else {
            return;
        };
        with_state(|st| {
            st.cm_filter_index = filter_idx;
            apply_cm_view(&ui, st);
        });
    });

    let weak = ui.as_weak();
    ui.on_cm_search_changed(move |q: SharedString| {
        let Some(ui) = weak.upgrade() else {
            return;
        };
        with_state(|st| {
            st.cm_search = q.to_string();
            apply_cm_view(&ui, st);
        });
    });

    let weak = ui.as_weak();
    ui.on_cm_row_selected(move |vis_idx| {
        let Some(ui) = weak.upgrade() else {
            return;
        };
        with_state(|st| sync_cm_detail_selection(&ui, st, vis_idx));
    });

    let weak = ui.as_weak();
    ui.on_cm_toggle_enabled_requested(move |id: SharedString, enabled| {
        let Some(ui) = weak.upgrade() else {
            return;
        };
        spawn_cm_toggle(&ui, id.to_string(), enabled);
    });

    let weak = ui.as_weak();
    ui.on_cm_delete_requested(move |id: SharedString| {
        let Some(ui) = weak.upgrade() else {
            return;
        };
        let maybe_item = with_state(|st| st.cm_items.iter().find(|i| i.id == id.as_str()).cloned());
        if let Some(it) = maybe_item {
            spawn_cm_delete_items(&ui, vec![it], "清理右键菜单项".to_owned());
        }
    });

    let weak = ui.as_weak();
    ui.on_cm_cleanup_broken_requested(move || {
        let Some(ui) = weak.upgrade() else {
            return;
        };
        let broken: Vec<_> = with_state(|st| {
            st.cm_items
                .iter()
                .filter(|i| i.is_broken)
                .cloned()
                .collect()
        });
        spawn_cm_delete_items(&ui, broken, "一键清理失效断链右键菜单".to_owned());
    });

    // 按文件夹 / .exe 强制清理（P2-3 ForceCleanDialog）
    let weak = ui.as_weak();
    ui.on_force_clean_open_requested(move || {
        let Some(ui) = weak.upgrade() else {
            return;
        };
        update_force_clean_in_memory(&ui, |ctrl| ctrl.open_empty());
    });

    let weak = ui.as_weak();
    ui.on_force_clean_target_path_changed(move |path: SharedString| {
        let Some(ui) = weak.upgrade() else {
            return;
        };
        let path_str = path.to_string();
        update_force_clean_in_memory(&ui, move |ctrl| ctrl.set_target_path_input(&path_str));
    });

    let weak = ui.as_weak();
    ui.on_force_clean_browse_folder_requested(move || {
        let Some(ui) = weak.upgrade() else {
            return;
        };
        let owner = drag_drop::find_main_window_on_current_thread().map(|h| h.0 as isize);
        match force_clean_ui::pick_folder_dialog(owner) {
            Ok(Some(chosen)) => {
                let s = chosen.display().to_string();
                update_force_clean_in_memory(&ui, |ctrl| ctrl.set_target_path_input(&s));
                spawn_force_clean_inspect(&ui, s, true);
            }
            Ok(None) => {}
            Err(err) => {
                ui.set_force_clean_status_text(format!("打开文件夹选择框失败：{err}").into());
            }
        }
    });

    let weak = ui.as_weak();
    ui.on_force_clean_browse_exe_requested(move || {
        let Some(ui) = weak.upgrade() else {
            return;
        };
        let owner = drag_drop::find_main_window_on_current_thread().map(|h| h.0 as isize);
        match force_clean_ui::pick_exe_or_shortcut_dialog(owner) {
            Ok(Some(chosen)) => {
                let s = chosen.display().to_string();
                update_force_clean_in_memory(&ui, |ctrl| ctrl.set_target_path_input(&s));
                spawn_force_clean_inspect(&ui, s, true);
            }
            Ok(None) => {}
            Err(err) => {
                ui.set_force_clean_status_text(format!("打开程序选择框失败：{err}").into());
            }
        }
    });

    let weak = ui.as_weak();
    ui.on_force_clean_preview_only_requested(move |path: SharedString| {
        let Some(ui) = weak.upgrade() else {
            return;
        };
        spawn_force_clean_inspect(&ui, path.to_string(), true);
    });

    let weak = ui.as_weak();
    ui.on_force_clean_start_scan_requested(move |path: SharedString| {
        let Some(ui) = weak.upgrade() else {
            return;
        };
        spawn_force_clean_inspect(&ui, path.to_string(), false);
    });

    let weak = ui.as_weak();
    ui.on_force_clean_locate_existing_app_requested(move || {
        let Some(ui) = weak.upgrade() else {
            return;
        };
        let instr = with_state(|st| {
            let mut guard = st
                .force_clean_controller
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            let instr = guard.located_locate_instruction();
            let snap = guard.close();
            apply_force_clean_snapshot(&ui, &snap);
            instr
        });
        if let Some(instr) = instr {
            apply_ui_locate_instruction(&ui, instr);
        }
    });

    let weak = ui.as_weak();
    ui.on_force_clean_toggle_item_requested(move |id: SharedString| {
        let Some(ui) = weak.upgrade() else {
            return;
        };
        let show_low = ui.get_force_clean_show_low_confidence();
        update_force_clean_in_memory(&ui, move |ctrl| {
            ctrl.set_show_low_confidence(show_low);
            ctrl.toggle_item(id.as_str())
        });
    });

    let weak = ui.as_weak();
    ui.on_force_clean_select_group_requested(move |group_idx, checked| {
        let Some(ui) = weak.upgrade() else {
            return;
        };
        let show_low = ui.get_force_clean_show_low_confidence();
        update_force_clean_in_memory(&ui, move |ctrl| {
            ctrl.set_show_low_confidence(show_low);
            ctrl.select_group(group_idx, checked)
        });
    });

    let weak = ui.as_weak();
    ui.on_force_clean_delete_mode_changed(move |use_recycle_bin| {
        let Some(ui) = weak.upgrade() else {
            return;
        };
        let show_low = ui.get_force_clean_show_low_confidence();
        update_force_clean_in_memory(&ui, move |ctrl| {
            ctrl.set_show_low_confidence(show_low);
            ctrl.set_use_recycle_bin(use_recycle_bin)
        });
    });

    let weak = ui.as_weak();
    ui.on_force_clean_confirm_cleanup_requested(move || {
        let Some(ui) = weak.upgrade() else {
            return;
        };
        spawn_force_clean_cleanup(&ui);
    });

    let weak = ui.as_weak();
    ui.on_force_clean_open_undo_center_requested(move || {
        let Some(ui) = weak.upgrade() else {
            return;
        };
        let tx_id = with_state(|st| {
            let mut guard = st
                .force_clean_controller
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            let tx = guard.active_tx_id().to_owned();
            let snap = guard.close();
            apply_force_clean_snapshot(&ui, &snap);
            tx
        });
        ui.set_undo_drawer_visible(true);
        let select = (!tx_id.trim().is_empty()).then_some(tx_id);
        spawn_undo_refresh_with_select(&ui, false, select);
    });

    let weak = ui.as_weak();
    ui.on_force_clean_close_requested(move || {
        let Some(ui) = weak.upgrade() else {
            return;
        };
        update_force_clean_in_memory(&ui, |ctrl| ctrl.close());
    });

    // Install & Trace（安装并追踪）向导回调
    let weak = ui.as_weak();
    ui.on_trace_open_requested(move || {
        let Some(ui) = weak.upgrade() else {
            return;
        };
        let has_worker = with_state(|st| st.elevated_client.has_active_session());
        let is_elevated = uninstaller_core::is_current_process_elevated();
        update_trace_in_memory(&ui, move |ctrl| {
            ctrl.open_with_engine_status(has_worker, is_elevated);
            ctrl.snapshot()
        });
        let weak_archives = ui.as_weak();
        std::thread::spawn(move || {
            let archives = uninstaller_core::list_all_traces().unwrap_or_default();
            let _ = weak_archives.upgrade_in_event_loop(move |ui| {
                update_trace_in_memory(&ui, |ctrl| {
                    ctrl.set_archives(archives);
                    ctrl.snapshot()
                });
            });
        });
    });

    let weak = ui.as_weak();
    ui.on_trace_browse_installer_requested(move || {
        let Some(ui) = weak.upgrade() else {
            return;
        };
        let owner = drag_drop::find_main_window_on_current_thread().map(|h| h.0 as isize);
        match force_clean_ui::pick_installer_dialog(owner) {
            Ok(Some(chosen)) => {
                ui.set_trace_installer_path(chosen.display().to_string().into());
            }
            Ok(None) => {}
            Err(err) => {
                ui.set_trace_error_message(format!("打开安装包选择框失败：{err}").into());
            }
        }
    });

    let weak = ui.as_weak();
    ui.on_trace_start_requested(move |path: SharedString, args: SharedString, keep_temp| {
        let Some(ui) = weak.upgrade() else {
            return;
        };
        spawn_trace_run(&ui, path.to_string(), args.to_string(), keep_temp);
    });

    let weak = ui.as_weak();
    ui.on_trace_cancel_wait_requested(move || {
        let Some(ui) = weak.upgrade() else {
            return;
        };
        let stopped = with_state(|st| {
            let mut guard = st
                .trace_controller
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            guard.request_cancel_wait()
        });
        if stopped {
            ui.set_trace_status_banner_title("正在收尾并保存当前追踪快照…".into());
            ui.set_status_text("已请求停止等待安装向导（绝不强杀安装器进程）".into());
        }
    });

    let weak = ui.as_weak();
    ui.on_trace_locate_path_requested(move |path: SharedString| {
        let Some(ui) = weak.upgrade() else {
            return;
        };
        open_leftover_location(&ui, path.as_str());
    });

    let weak = ui.as_weak();
    ui.on_trace_select_archive_requested(move |trace_id: SharedString| {
        let Some(ui) = weak.upgrade() else {
            return;
        };
        let selected = with_state(|st| {
            let mut guard = st
                .trace_controller
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            let ok = guard.select_archive(trace_id.as_str());
            if ok {
                let snap = guard.snapshot();
                apply_trace_snapshot(&ui, &snap);
            }
            ok
        });
        if selected {
            ui.set_trace_active_tab(0);
        }
    });

    let weak = ui.as_weak();
    ui.on_trace_refresh_archives_requested(move || {
        let Some(ui) = weak.upgrade() else {
            return;
        };
        update_trace_in_memory(&ui, |ctrl| {
            ctrl.refresh_archives();
            ctrl.snapshot()
        });
    });

    let weak = ui.as_weak();
    ui.on_trace_refresh_apps_requested(move || {
        let Some(ui) = weak.upgrade() else {
            return;
        };
        start_scan(&ui);
    });

    let weak = ui.as_weak();
    ui.on_trace_close_requested(move || {
        let Some(ui) = weak.upgrade() else {
            return;
        };
        update_trace_in_memory(&ui, |ctrl| {
            let _ = ctrl.close();
            ctrl.snapshot()
        });
    });

    // 猎人模式（P3-4B 准星窗口拾取与定位处置）回调
    let weak = ui.as_weak();
    ui.on_hunter_pick_requested(move || {
        let Some(ui) = weak.upgrade() else {
            return;
        };
        start_hunter_pick_session(&ui);
    });

    let weak = ui.as_weak();
    ui.on_hunter_repick_requested(move || {
        let Some(ui) = weak.upgrade() else {
            return;
        };
        start_hunter_pick_session(&ui);
    });

    let weak = ui.as_weak();
    ui.on_hunter_locate_app_requested(move || {
        let Some(ui) = weak.upgrade() else {
            return;
        };
        let instr = with_state(|st| {
            let mut guard = st
                .hunter_controller
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            let found = guard.matched_instruction().cloned();
            let snap = guard.close();
            (found, snap)
        });
        apply_hunter_snapshot(&ui, &instr.1);
        if let Some(loc) = instr.0 {
            ui.set_main_nav_tab(0);
            apply_ui_locate_instruction(&ui, loc);
        }
    });

    let weak = ui.as_weak();
    ui.on_hunter_uninstall_app_requested(move || {
        let Some(ui) = weak.upgrade() else {
            return;
        };
        let (target_app, snap) = with_state(|st| {
            let mut guard = st
                .hunter_controller
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            let app = guard
                .matched_instruction()
                .and_then(|instr| st.apps.get(instr.app_index).cloned());
            let snap = guard.close();
            (app, snap)
        });
        apply_hunter_snapshot(&ui, &snap);
        if let Some(app) = target_app {
            ui.set_main_nav_tab(0);
            spawn_uninstall_precheck(&ui, app);
        }
    });

    let weak = ui.as_weak();
    ui.on_hunter_force_clean_requested(move || {
        let Some(ui) = weak.upgrade() else {
            return;
        };
        let (prefill, snap) = with_state(|st| {
            let mut guard = st
                .hunter_controller
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            let pre = guard.force_clean_prefill().cloned();
            let snap = guard.close();
            (pre, snap)
        });
        apply_hunter_snapshot(&ui, &snap);
        if let Some(prompt) = prefill {
            let preview_path = prompt.prefill_path.display().to_string();
            update_force_clean_in_memory(&ui, |ctrl| ctrl.open_from_drop_prompt(&prompt));
            spawn_force_clean_inspect(&ui, preview_path, true);
        }
    });

    let weak = ui.as_weak();
    ui.on_hunter_open_dir_requested(move || {
        let Some(ui) = weak.upgrade() else {
            return;
        };
        let dir = with_state(|st| {
            let guard = st
                .hunter_controller
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            guard.target_dir_to_open().map(Path::to_path_buf)
        });
        if let Some(path) = dir {
            open_dir_in_explorer(&ui, path);
        }
    });

    let weak = ui.as_weak();
    ui.on_hunter_end_process_requested(move || {
        let Some(ui) = weak.upgrade() else {
            return;
        };
        spawn_hunter_end_process(&ui, false);
    });

    let weak = ui.as_weak();
    ui.on_hunter_force_kill_process_requested(move || {
        let Some(ui) = weak.upgrade() else {
            return;
        };
        spawn_hunter_end_process(&ui, true);
    });

    let weak = ui.as_weak();
    ui.on_hunter_close_requested(move || {
        let Some(ui) = weak.upgrade() else {
            return;
        };
        update_hunter_in_memory(&ui, |ctrl| ctrl.close());
    });

    // 一体化主题标题栏交互回调（先克隆 Rc 释放 RefCell 借用，避免拖拽/最大化同步消息重入 panic）
    ui.on_window_drag_requested(move || {
        if let Some(chrome) = with_state(|st| st.window_chrome_reg.clone()) {
            chrome.begin_drag();
        }
    });

    ui.on_window_system_menu_requested(move |lx, ly| {
        if let Some(chrome) = with_state(|st| st.window_chrome_reg.clone()) {
            chrome.show_system_menu(lx, ly);
        }
    });

    ui.on_window_minimize_requested(move || {
        if let Some(chrome) = with_state(|st| st.window_chrome_reg.clone()) {
            chrome.minimize();
        }
    });

    ui.on_window_toggle_maximize_requested(move || {
        if let Some(chrome) = with_state(|st| st.window_chrome_reg.clone()) {
            chrome.toggle_maximize();
        }
    });

    ui.on_window_close_requested(move || {
        if let Some(chrome) = with_state(|st| st.window_chrome_reg.clone()) {
            chrome.close();
        }
    });

    ui.show()?;

    // Slint 1.19 (winit 0.30+) 中 `ui.show()` 仅标记待显示，真实 Win32 主窗口直到 `ui.run()`
    // 触发 `ApplicationHandler::resumed` 才会创建。必须通过 `raw-window-handle` + 事件循环首帧
    // 精确挂载 `WM_DROPFILES` 与一体化主题标题栏子类，避免误挂到 `Winit Thread Event Target`。
    fn attach_native_hooks(ui: &AppWindow) -> bool {
        let already_done =
            with_state(|st| st.drop_target_reg.is_some() && st.window_chrome_reg.is_some());
        if already_done {
            return true;
        }

        let Some(hwnd) = window_chrome::hwnd_from_slint_window(ui.window())
            .or_else(drag_drop::find_main_window_on_current_thread)
        else {
            return false;
        };

        if with_state(|st| st.drop_target_reg.is_none()) {
            let drop_weak = ui.as_weak();
            match drag_drop::install_drop_files_subclass(hwnd, move |paths| {
                let w = drop_weak.clone();
                let _ = w.upgrade_in_event_loop(move |ui| {
                    let apps = with_state(|st| st.apps.clone());
                    if let Some(action) = drag_drop::dispatch_dropped_paths(&paths, &apps) {
                        apply_drop_locate_action(&ui, action);
                    }
                });
            }) {
                Ok(reg) => {
                    if cfg!(debug_assertions) {
                        eprintln!(
                            "[drag_drop] 已挂载 WM_DROPFILES (hwnd=0x{:x}, active={})",
                            reg.hwnd_raw(),
                            reg.is_active()
                        );
                    }
                    with_state(|st| {
                        st.drop_target_reg = Some(reg);
                    });
                }
                Err(err) => {
                    eprintln!("[drag_drop] 挂载 WM_DROPFILES 失败：{err}");
                }
            }
        }

        if with_state(|st| st.window_chrome_reg.is_none()) {
            let initial_dark =
                with_state(|st| resolve_use_dark(st.settings.theme, st.system_is_dark));
            let chrome_weak = ui.as_weak();
            match window_chrome::install_window_chrome_subclass(hwnd, initial_dark, move |zoomed| {
                let w = chrome_weak.clone();
                let _ = w.upgrade_in_event_loop(move |ui| {
                    ui.set_window_maximized(zoomed);
                });
            }) {
                Ok(reg) => {
                    if cfg!(debug_assertions) {
                        eprintln!(
                            "[window_chrome] 已挂载一体化主题标题栏 (hwnd=0x{:x}, maximized={})",
                            hwnd.0 as usize,
                            reg.is_maximized()
                        );
                    }
                    ui.set_window_maximized(reg.is_maximized());
                    with_state(|st| {
                        st.window_chrome_reg = Some(Rc::new(reg));
                    });
                }
                Err(err) => {
                    eprintln!("[window_chrome] 挂载一体化主题标题栏失败：{err}");
                }
            }
        }

        with_state(|st| st.window_chrome_reg.is_some())
    }

    // 1) 渲染器首帧就绪时立刻排队挂载，确保最高优先级消除默认白色标题条
    let setup_weak = ui.as_weak();
    let setup_dispatched = std::cell::Cell::new(false);
    let _ = ui.window().set_rendering_notifier(move |state, _| {
        if matches!(
            state,
            slint::RenderingState::RenderingSetup | slint::RenderingState::BeforeRendering
        ) && !setup_dispatched.get()
        {
            setup_dispatched.set(true);
            let w = setup_weak.clone();
            let _ = slint::invoke_from_event_loop(move || {
                if let Some(ui) = w.upgrade() {
                    let _ = attach_native_hooks(&ui);
                }
            });
        }
    });

    // 2) 事件循环兜底重试定时器（兼容软件渲染器等不触发 RenderingSetup 的后端）
    let retry_timer = Rc::new(RefCell::new(Some(slint::Timer::default())));
    let retry_weak = ui.as_weak();
    let retry_timer_slot = Rc::clone(&retry_timer);
    let retry_attempts = Rc::new(std::cell::Cell::new(0u32));
    if let Some(timer) = retry_timer.borrow().as_ref() {
        timer.start(
            slint::TimerMode::Repeated,
            std::time::Duration::from_millis(16),
            move || {
                let done = retry_weak
                    .upgrade()
                    .is_none_or(|ui| attach_native_hooks(&ui));
                let tries = retry_attempts.get().saturating_add(1);
                retry_attempts.set(tries);
                if (done || tries >= 120)
                    && let Some(t) = retry_timer_slot.borrow_mut().take()
                {
                    t.stop();
                }
            },
        );
    }

    let first_tick_weak = ui.as_weak();
    let _ = slint::invoke_from_event_loop(move || {
        if let Some(ui) = first_tick_weak.upgrade() {
            let _ = attach_native_hooks(&ui);
        }
    });

    start_scan(&ui);
    spawn_undo_refresh(&ui, true);

    if cfg!(debug_assertions) {
        eprintln!("[debug] 窗口创建用时 {:?}", t0.elapsed());
    }

    ui.run()
}

#[cfg(test)]
mod tests {
    use super::*;
    use uninstaller_core::Scope;

    fn make_fake_app(idx: usize) -> InstalledApp {
        let scopes = [Scope::MachineX64, Scope::MachineX86, Scope::User];
        let scope = scopes[idx % scopes.len()];
        let key_name = format!("FakeApp_{idx:04}");
        InstalledApp {
            key_name: key_name.clone(),
            scope: Some(scope),
            registry_path: scope.registry_path(&key_name),
            name: format!("Test App {:04}", (idx * 37) % 1200),
            publisher: format!("Publisher {:02}", idx % 20),
            version: format!("{}.{}.{}", (idx % 9) + 1, idx % 10, idx % 100),
            install_date: format!("2026-{:02}-{:02}", (idx % 12) + 1, (idx % 28) + 1),
            install_date_inferred: idx.is_multiple_of(3),
            size_kb: ((idx as u64 * 1543) % 2_000_000) + 1024,
            uninstall_string: format!(r"C:\Apps\{key_name}\uninstall.exe"),
            ..Default::default()
        }
    }

    #[test]
    fn recompute_search_sort_and_checked_persistence() {
        let mut apps = vec![
            InstalledApp {
                key_name: "zeta".into(),
                scope: Some(Scope::User),
                registry_path: Scope::User.registry_path("zeta"),
                name: "zeta Tool".into(),
                publisher: "Beta Corp".into(),
                version: "2.1.0".into(),
                install_date: "2026-01-15".into(),
                install_date_inferred: true,
                size_kb: 5120,
                uninstall_string: r"C:\zeta\uninst.exe".into(),
                ..Default::default()
            },
            InstalledApp {
                key_name: "alpha".into(),
                scope: Some(Scope::MachineX64),
                registry_path: Scope::MachineX64.registry_path("alpha"),
                name: "Alpha Studio".into(),
                publisher: "alpha Lab".into(),
                version: "10.0.1".into(),
                install_date: "2026-06-01".into(),
                install_date_inferred: false,
                size_kb: 20480,
                uninstall_string: r"C:\alpha\uninst.exe".into(),
                ..Default::default()
            },
            InstalledApp {
                key_name: "mid".into(),
                scope: Some(Scope::MachineX86),
                registry_path: Scope::MachineX86.registry_path("mid"),
                name: "Mid Helper".into(),
                publisher: "Gamma Inc".into(),
                version: "1.9.0".into(),
                install_date: "2025-12-20".into(),
                install_date_inferred: false,
                size_kb: 1024,
                uninstall_string: r"C:\mid\uninst.exe".into(),
                ..Default::default()
            },
        ];

        let mut st = State {
            today: (2026, 8, 1),
            ..Default::default()
        };
        st.set_apps(std::mem::take(&mut apps), 12.5);
        assert_eq!(st.rows_model.row_count(), 3);
        assert_eq!(st.checked_count(), 0);
        assert_eq!(st.counts.total(), 3);

        // 验证预构建字段与占位状态
        let row0 = st.rows_model.row_data(0).unwrap();
        assert_eq!(row0.app_id, 0);
        assert!(!row0.has_icon);
        assert!(row0.date_inferred);
        assert_eq!(row0.source_badge, "当前用户");
        assert_eq!(row0.size_text, "5.0 MB");

        // 勾选第 0 项（zeta）和第 2 项（mid）
        assert!(st.set_checked(0, true));
        assert!(st.set_checked(2, true));
        assert_eq!(st.checked_count(), 2);
        assert!(st.rows_model.row_data(0).unwrap().checked);
        assert!(!st.rows_model.row_data(1).unwrap().checked);
        assert!(st.rows_model.row_data(2).unwrap().checked);

        // 搜索过滤仅剩 Alpha，再勾选 Alpha（app_id=1）
        st.query = "alpha".into();
        st.recompute();
        assert_eq!(st.rows_model.row_count(), 1);
        let filtered_row = st.rows_model.row_data(0).unwrap();
        assert_eq!(filtered_row.app_id, 1);
        assert!(!filtered_row.checked);
        assert_eq!(st.checked_count(), 2);

        assert!(st.set_checked(1, true));
        assert_eq!(st.checked_count(), 3);
        assert!(st.rows_model.row_data(0).unwrap().checked);

        // 清空搜索并按名称升序排序：Alpha (1), Mid (2), zeta (0)
        st.query.clear();
        st.sort = Some((0, true));
        st.recompute();
        assert_eq!(st.rows_model.row_count(), 3);
        let sorted_ids: Vec<i32> = (0..3)
            .map(|r| st.rows_model.row_data(r).unwrap().app_id)
            .collect();
        assert_eq!(sorted_ids, vec![1, 2, 0]);
        for r in 0..3 {
            assert!(
                st.rows_model.row_data(r).unwrap().checked,
                "排序并清空搜索后，row {r} 的勾选状态应当保留"
            );
        }

        // 按大小降序排序：Alpha (20480) -> zeta (5120) -> Mid (1024)
        st.sort = Some((3, false));
        st.recompute();
        let size_sorted: Vec<i32> = (0..3)
            .map(|r| st.rows_model.row_data(r).unwrap().app_id)
            .collect();
        assert_eq!(size_sorted, vec![1, 0, 2]);

        // 按日期升序排序：Mid (2025-12-20) -> zeta (2026-01-15) -> Alpha (2026-06-01)
        st.sort = Some((4, true));
        st.recompute();
        let date_sorted: Vec<i32> = (0..3)
            .map(|r| st.rows_model.row_data(r).unwrap().app_id)
            .collect();
        assert_eq!(date_sorted, vec![2, 0, 1]);

        // 按发布者升序排序：alpha Lab (1) -> Beta Corp (0) -> Gamma Inc (2)
        st.sort = Some((1, true));
        st.recompute();
        let pub_sorted: Vec<i32> = (0..3)
            .map(|r| st.rows_model.row_data(r).unwrap().app_id)
            .collect();
        assert_eq!(pub_sorted, vec![1, 0, 2]);

        // 按版本升序排序："1.9.0" (2) -> "10.0.1" (1) -> "2.1.0" (0)
        st.sort = Some((2, true));
        st.recompute();
        let ver_sorted: Vec<i32> = (0..3)
            .map(|r| st.rows_model.row_data(r).unwrap().app_id)
            .collect();
        assert_eq!(ver_sorted, vec![2, 1, 0]);

        // 按来源升序排序：col 6 对应来源（MachineX64 (1) -> MachineX86 (2) -> User (0)）
        st.sort = Some((6, true));
        st.recompute();
        let scope_sorted: Vec<i32> = (0..3)
            .map(|r| st.rows_model.row_data(r).unwrap().app_id)
            .collect();
        assert_eq!(scope_sorted, vec![1, 2, 0]);

        // 非法 app_id 不应 panic 或破坏状态
        assert!(!st.set_checked(-1, true));
        assert!(!st.set_checked(999, true));
        assert_eq!(st.checked_count(), 3);
    }

    #[test]
    fn category_counts_sum_equals_total_and_tab_switching() {
        let apps = vec![
            // Apps (2)
            InstalledApp {
                key_name: "app1".into(),
                name: "Normal App".into(),
                uninstall_string: r"C:\App1\uninst.exe".into(),
                ..Default::default()
            },
            InstalledApp {
                key_name: "app2".into(),
                name: "Edge Like".into(),
                uninstall_string: r"C:\Edge\setup.exe".into(),
                flags: AppFlags::NO_REMOVE,
                ..Default::default()
            },
            // SystemComponents (2，其中一个同时带 BROKEN_UNINSTALLER 仍归入系统组件)
            InstalledApp {
                key_name: "sys1".into(),
                name: "System Runtime".into(),
                uninstall_string: r"C:\Sys\uninst.exe".into(),
                flags: AppFlags::SYSTEM_COMPONENT,
                ..Default::default()
            },
            InstalledApp {
                key_name: "sys_broken".into(),
                name: "System Broken Driver".into(),
                uninstall_string: r"C:\Missing\drv.exe".into(),
                flags: AppFlags::SYSTEM_COMPONENT | AppFlags::BROKEN_UNINSTALLER,
                ..Default::default()
            },
            // Store (2：普通商店 UWP)
            InstalledApp {
                key_name: "Contoso.StoreApp_1.0.0.0_x64__8wekyb3d8bbwe".into(),
                name: "Contoso Store".into(),
                source_kind: SourceKind::Uwp,
                source_badges: vec!["商店".into()],
                package_id: "Contoso.StoreApp_1.0.0.0_x64__8wekyb3d8bbwe".into(),
                ..Default::default()
            },
            InstalledApp {
                key_name: "Fabrikam.Photo_2.0.0.0_x64__8wekyb3d8bbwe".into(),
                name: "Fabrikam Photo".into(),
                source_kind: SourceKind::Uwp,
                source_badges: vec!["商店".into()],
                package_id: "Fabrikam.Photo_2.0.0.0_x64__8wekyb3d8bbwe".into(),
                ..Default::default()
            },
            // Portable (2：独立 Scoop 与 Chocolatey)
            InstalledApp {
                key_name: "scoop:ripgrep".into(),
                name: "ripgrep".into(),
                source_kind: SourceKind::Scoop,
                source_badges: vec!["scoop".into()],
                package_id: "ripgrep".into(),
                ..Default::default()
            },
            InstalledApp {
                key_name: "choco:7zip.portable".into(),
                name: "7-Zip Portable".into(),
                source_kind: SourceKind::Chocolatey,
                source_badges: vec!["choco".into()],
                package_id: "7zip.portable".into(),
                ..Default::default()
            },
            // HiddenAndUpdates (3：更新补丁、无 DisplayName、无卸载命令)
            InstalledApp {
                key_name: "upd1".into(),
                name: "KB5001234 Update".into(),
                uninstall_string: r"C:\Windows\wusa.exe".into(),
                flags: AppFlags::UPDATE_OR_HOTFIX,
                ..Default::default()
            },
            InstalledApp {
                key_name: "nameless".into(),
                name: String::new(),
                uninstall_string: r"C:\Hidden\uninst.exe".into(),
                flags: AppFlags::NO_DISPLAY_NAME,
                ..Default::default()
            },
            InstalledApp {
                key_name: "no_cmd".into(),
                name: "No Uninstaller Entry".into(),
                flags: AppFlags::NO_REMOVE,
                ..Default::default()
            },
            // Broken (2)
            InstalledApp {
                key_name: "broken1".into(),
                name: "Ghost App 1".into(),
                uninstall_string: r"C:\Missing\ghost1.exe".into(),
                flags: AppFlags::BROKEN_UNINSTALLER,
                ..Default::default()
            },
            InstalledApp {
                key_name: "broken2".into(),
                name: "Ghost App 2".into(),
                uninstall_string: r"C:\Missing\ghost2.exe".into(),
                flags: AppFlags::BROKEN_UNINSTALLER,
                ..Default::default()
            },
        ];

        let total = apps.len();
        let mut st = State::default();
        st.set_apps(apps, 8.2);

        assert_eq!(st.counts.apps, 2);
        assert_eq!(st.counts.system_components, 2);
        assert_eq!(st.counts.store, 2);
        assert_eq!(st.counts.portable, 2);
        assert_eq!(st.counts.hidden_and_updates, 3);
        assert_eq!(st.counts.broken, 2);
        assert_eq!(st.counts.total(), total);

        let mut tab_rows_sum = 0usize;
        for (tab_idx, expected_cat, expected_len) in [
            (0, AppCategory::Apps, 2),
            (1, AppCategory::SystemComponents, 2),
            (2, AppCategory::Store, 2),
            (3, AppCategory::Portable, 2),
            (4, AppCategory::HiddenAndUpdates, 3),
            (5, AppCategory::Broken, 2),
        ] {
            st.active_category = category_from_index(tab_idx);
            assert_eq!(st.active_category, expected_cat);
            st.recompute();
            assert_eq!(st.rows_model.row_count(), expected_len);
            tab_rows_sum += st.rows_model.row_count();
        }
        assert_eq!(tab_rows_sum, st.apps.len());
    }

    #[test]
    fn filter_pills_stacking_and_recent_install_row_status() {
        let mut st = State {
            today: (2026, 6, 10),
            ..Default::default()
        };

        let apps = vec![
            // 0: 0 天前安装（2026-06-10），体积 1.5 GB -> 最近7天 + >1GB + row_status=1
            InstalledApp {
                key_name: "recent_big".into(),
                name: "Recent Big Studio".into(),
                install_date: "2026-06-10".into(),
                size_kb: 1_572_864,
                uninstall_string: r"C:\A\uninst.exe".into(),
                ..Default::default()
            },
            // 1: 7 天前安装（2026-06-03），体积 500 MB -> 最近7天 + row_status=1
            InstalledApp {
                key_name: "recent_small".into(),
                name: "Recent Small Tool".into(),
                install_date: "2026-06-03".into(),
                size_kb: 512_000,
                uninstall_string: r"C:\B\uninst.exe".into(),
                ..Default::default()
            },
            // 2: 8 天前安装（2026-06-02），体积 2 GB -> 非最近7天 + >1GB + row_status=0
            InstalledApp {
                key_name: "old_big".into(),
                name: "Old Big Suite".into(),
                install_date: "2026-06-02".into(),
                size_kb: 2_097_152,
                uninstall_string: r"C:\C\uninst.exe".into(),
                ..Default::default()
            },
            // 3: 系统组件且带 BROKEN_UNINSTALLER（2026-06-09）-> row_status=2（失效优先于新装）
            InstalledApp {
                key_name: "sys_broken".into(),
                name: "System Broken Comp".into(),
                install_date: "2026-06-09".into(),
                size_kb: SIZE_1GB_KB,
                uninstall_string: r"C:\D\missing.exe".into(),
                flags: AppFlags::SYSTEM_COMPONENT | AppFlags::BROKEN_UNINSTALLER,
                ..Default::default()
            },
            // 4: 失效条目（2026-06-05，2GB）
            InstalledApp {
                key_name: "broken_big".into(),
                name: "Broken Big Game".into(),
                install_date: "2026-06-05".into(),
                size_kb: 2 * SIZE_1GB_KB,
                uninstall_string: r"C:\E\missing.exe".into(),
                flags: AppFlags::BROKEN_UNINSTALLER,
                ..Default::default()
            },
        ];

        st.set_apps(apps, 5.0);

        // 验证 row_status：前两条 Apps 为 1（新安装），第 3 条为 0，后两条失效为 2
        assert_eq!(st.cached_rows[0].row_status, ROW_STATUS_RECENT);
        assert_eq!(st.cached_rows[1].row_status, ROW_STATUS_RECENT);
        assert_eq!(st.cached_rows[2].row_status, ROW_STATUS_NORMAL);
        assert_eq!(st.cached_rows[3].row_status, ROW_STATUS_BROKEN);
        assert_eq!(st.cached_rows[4].row_status, ROW_STATUS_BROKEN);

        // 1) 仅开启「最近 7 天安装」
        st.filters = QuickFilters {
            recent_7d: true,
            ..Default::default()
        };
        st.recompute();
        assert_eq!(st.visible, vec![0, 1]);

        // 2) 仅开启「体积 > 1GB」
        st.filters = QuickFilters {
            gt_1gb: true,
            ..Default::default()
        };
        st.recompute();
        assert_eq!(st.visible, vec![0, 2]);

        // 3) 叠加「最近 7 天安装」+「体积 > 1GB」
        st.filters = QuickFilters {
            recent_7d: true,
            gt_1gb: true,
            ..Default::default()
        };
        st.recompute();
        assert_eq!(st.visible, vec![0]);

        // 4) 切换到系统组件页 + 叠加「最近 7 天」「> 1GB」「失效条目」
        st.active_category = AppCategory::SystemComponents;
        st.filters.broken = true;
        st.recompute();
        assert_eq!(st.visible, vec![3]);

        // 5) 切换到失效条目页 + 搜索词叠加
        st.active_category = AppCategory::Broken;
        st.query = "game".into();
        st.recompute();
        assert_eq!(st.visible, vec![4]);
    }

    #[test]
    fn detail_ui_exposes_all_fields_and_broken_eligibility() {
        let app = InstalledApp {
            key_name: "DemoKey".into(),
            scope: Some(Scope::MachineX86),
            registry_path: Scope::MachineX86.registry_path("DemoKey"),
            name: "Demo Broken App".into(),
            publisher: "Demo Publisher".into(),
            version: "3.1.4".into(),
            install_date: "2026-05-20".into(),
            install_date_inferred: true,
            install_location: r"C:\NonExistent_FastUninstaller_Detail_Test".into(),
            size_kb: 4096,
            uninstall_string: r"C:\NonExistent_FastUninstaller_Detail_Test\uninst.exe".into(),
            quiet_uninstall_string: r"C:\NonExistent_FastUninstaller_Detail_Test\uninst.exe /S"
                .into(),
            modify_path: r"C:\NonExistent_FastUninstaller_Detail_Test\modify.exe".into(),
            install_source: r"D:\Installers\".into(),
            url_info_about: "https://example.com/about".into(),
            help_link: "https://example.com/help".into(),
            comments: "Test comment".into(),
            flags: AppFlags::BROKEN_UNINSTALLER,
            ..Default::default()
        };

        let detail = build_detail_ui(7, &app, None, app.size_display());
        assert!(detail.has_selection);
        assert_eq!(detail.app_id, 7);
        assert_eq!(detail.key_name, "DemoKey");
        assert_eq!(detail.scope_text, "系统 (32位)");
        assert_eq!(detail.category_text, "失效条目");
        assert!(detail.date_inferred);
        assert!(!detail.install_location_exists);
        assert!(detail.can_open_homepage);
        assert!(detail.is_broken);
        assert!(detail.broken_eligible);
        assert_eq!(detail.broken_ineligible_reason, "");
        assert_eq!(detail.modify_path, app.modify_path);
        assert_eq!(detail.install_source, app.install_source);
        assert_eq!(detail.url_info_about, app.url_info_about);
        assert_eq!(detail.help_link, app.help_link);
        assert_eq!(detail.comments, app.comments);
    }

    #[test]
    fn recompute_1200_items_benchmark() {
        const COUNT: usize = 1200;
        let fake_apps: Vec<InstalledApp> = (0..COUNT).map(make_fake_app).collect();

        let mut st = State::default();
        let t_init = Instant::now();
        st.set_apps(fake_apps, 10.0);
        let init_elapsed = t_init.elapsed();
        assert_eq!(st.rows_model.row_count(), COUNT);

        // 勾选几项并验证搜索过滤、排序、清空搜索下不丢失
        assert!(st.set_checked(5, true));
        assert!(st.set_checked(500, true));
        assert!(st.set_checked(1199, true));

        let t_search = Instant::now();
        st.query = "publisher 05".into();
        st.recompute();
        let search_elapsed = t_search.elapsed();
        assert!(st.rows_model.row_count() >= COUNT / 20);
        // 精确命中 "Publisher 05" 的 60 项应排在最前面，且勾选的 idx=5 在可见列表中
        assert_eq!(st.apps[st.visible[0]].publisher, "Publisher 05");
        assert!(
            st.visible[..COUNT / 20]
                .iter()
                .all(|&id| st.apps[id].publisher == "Publisher 05")
        );
        assert!(st.visible.contains(&5));
        assert_eq!(st.checked_count(), 3);

        let t_sort = Instant::now();
        st.query.clear();
        st.sort = Some((0, true));
        st.recompute();
        let sort_elapsed = t_sort.elapsed();
        assert_eq!(st.rows_model.row_count(), COUNT);
        assert_eq!(st.checked_count(), 3);
        let checked_in_model = (0..COUNT)
            .filter(|&r| st.rows_model.row_data(r).unwrap().checked)
            .count();
        assert_eq!(checked_in_model, 3);

        eprintln!(
            "[bench] {COUNT} 条假数据: set_apps={init_elapsed:?}, filter={search_elapsed:?}, sort+set_vec={sort_elapsed:?}"
        );
    }

    #[test]
    fn search_index_pinyin_and_real_size_sort_integration() {
        use enrich_worker::{EnrichProgress, EnrichUpdate};
        use uninstaller_core::cache::IconPixels;

        let apps = vec![
            InstalledApp {
                key_name: "qqmusic".into(),
                name: "QQ音乐".into(),
                publisher: "Tencent".into(),
                size_kb: 10_000,
                uninstall_string: r"C:\QQMusic\uninst.exe".into(),
                ..Default::default()
            },
            InstalledApp {
                key_name: "wechat".into(),
                name: "微信".into(),
                publisher: "Tencent".into(),
                size_kb: 50_000,
                uninstall_string: r"C:\WeChat\uninst.exe".into(),
                ..Default::default()
            },
            InstalledApp {
                key_name: "vscode".into(),
                name: "Visual Studio Code".into(),
                publisher: "Microsoft".into(),
                size_kb: 100_000,
                uninstall_string: r"C:\VSCode\uninst.exe".into(),
                ..Default::default()
            },
        ];

        let mut st = State::default();
        st.set_apps(apps, 4.0);
        st.selected_app_id = Some(0);

        // 多音字拼音搜索：qqyy / qqyl 均能命中 QQ音乐
        st.query = "qqyl".into();
        st.recompute();
        assert_eq!(st.visible, vec![0]);

        st.query = "wx".into();
        st.recompute();
        assert_eq!(st.visible, vec![1]);

        st.query = "vscode".into();
        st.recompute();
        assert_eq!(st.visible, vec![2]);

        // 清空搜索后选中 QQ音乐，再模拟后台富化回填：把 idx=0 (QQ音乐) 真实大小回填为 2 GB，并附带 2x2 图标
        st.query.clear();
        st.recompute();
        st.selected_app_id = Some(0);
        let generation = st.enrich_scheduler.current_generation();
        let (applied, detail_updated) = st.apply_enrich_batch(EnrichBatch {
            generation,
            updates: vec![EnrichUpdate {
                app_id: 0,
                icon: Some(IconPixels {
                    width: 2,
                    height: 2,
                    rgba: vec![255; 16],
                }),
                dir_size_bytes: Some(2 * 1024 * 1024 * 1024),
                ..Default::default()
            }],
            progress: EnrichProgress {
                generation,
                icons_done: 1,
                icons_total: 3,
                sizes_done: 1,
                sizes_total: 3,
                finished: false,
                ..Default::default()
            },
        });
        assert!(applied);
        assert!(detail_updated);
        assert!(st.cached_rows[0].has_icon);
        assert_eq!(st.cached_rows[0].size_text, "2.00 GB");
        assert!(st.status().contains("正在计算大小 1/3"));

        // 按大小降序排序：真实体积 2 GB 的 QQ音乐 (idx=0) 应当排在估算 100MB 的 VSCode (idx=2) 前面
        st.sort = Some((3, false));
        st.recompute();
        assert_eq!(st.visible, vec![0, 2, 1]);

        // 体积 > 1GB 筛选也应生效于真实大小回填结果
        st.filters.gt_1gb = true;
        st.recompute();
        assert_eq!(st.visible, vec![0]);
    }

    #[test]
    fn unsigned_and_unused_180d_filters_badges_and_enrich_backfill() {
        let now = 1_800_000_000u64;
        let apps = vec![
            // 0: 未校验签名 (Unknown)，无最近使用记录 -> 不得被「无有效签名」或「半年未用」误命中
            InstalledApp {
                key_name: "unknown_app".into(),
                scope: Some(Scope::MachineX64),
                name: "Unknown Sig App".into(),
                uninstall_string: r"C:\Unknown\uninst.exe".into(),
                source_badges: vec!["winget".into()],
                package_id: "Vendor.UnknownApp".into(),
                ..Default::default()
            },
            // 1: 无签名 (Unsigned)，200 天前使用 -> row_status=3 + 命中「无有效签名」+ 命中「半年未用」
            InstalledApp {
                key_name: "unsigned_old".into(),
                scope: Some(Scope::User),
                name: "Unsigned Old Tool".into(),
                uninstall_string: r"C:\Unsigned\uninst.exe".into(),
                signature_status: SignatureStatus::Unsigned,
                last_used_date: "2025-11-01".into(),
                last_used_timestamp: Some(now - 200 * 86_400),
                ..Default::default()
            },
            // 2: 签名无效 (Invalid)，10 天前使用 -> row_status=3 + 命中「无有效签名」，不命中「半年未用」
            InstalledApp {
                key_name: "invalid_recent".into(),
                scope: Some(Scope::MachineX64),
                name: "Invalid Recent App".into(),
                uninstall_string: r"C:\Invalid\uninst.exe".into(),
                signature_status: SignatureStatus::Invalid,
                last_used_date: "2026-06-01".into(),
                last_used_timestamp: Some(now - 10 * 86_400),
                ..Default::default()
            },
            // 3: 有效签名 (Valid)，190 天前使用 -> row_status=0 + 命中「半年未用」
            InstalledApp {
                key_name: "valid_old".into(),
                scope: Some(Scope::MachineX64),
                name: "Valid Old App".into(),
                uninstall_string: r"C:\Valid\uninst.exe".into(),
                signature_status: SignatureStatus::Valid,
                signature_signer: "Contoso Corp".into(),
                last_used_date: "2025-11-11".into(),
                last_used_timestamp: Some(now - 190 * 86_400),
                ..Default::default()
            },
        ];

        assert_eq!(format_source_badge(&apps[0]), "系统 (64位) · [winget]");
        let store_demo = InstalledApp {
            source_kind: SourceKind::Uwp,
            source_badges: vec!["商店".into()],
            ..Default::default()
        };
        assert_eq!(format_source_badge(&store_demo), "商店");
        let scoop_demo = InstalledApp {
            source_kind: SourceKind::Scoop,
            source_badges: vec!["scoop".into()],
            ..Default::default()
        };
        assert_eq!(format_source_badge(&scoop_demo), "便携 · [scoop]");

        let mut st = State {
            now_unix_secs: now,
            ..Default::default()
        };
        st.set_apps(apps, 3.5);

        assert_eq!(st.cached_rows[0].row_status, ROW_STATUS_NORMAL);
        assert_eq!(st.cached_rows[1].row_status, ROW_STATUS_UNSIGNED);
        assert_eq!(st.cached_rows[2].row_status, ROW_STATUS_UNSIGNED);
        assert_eq!(st.cached_rows[3].row_status, ROW_STATUS_NORMAL);

        // 1) 「无有效签名」仅匹配明确校验为 Unsigned / Invalid 的条目（Unknown 绝不被误筛选）
        st.filters = QuickFilters {
            unsigned: true,
            ..Default::default()
        };
        st.recompute();
        assert_eq!(st.visible, vec![1, 2]);

        // 2) 「半年未用」仅匹配明确具有 last_used_timestamp 且距今 > 180 天的条目
        st.filters = QuickFilters {
            unused_180d: true,
            ..Default::default()
        };
        st.recompute();
        assert_eq!(st.visible, vec![1, 3]);

        // 3) 叠加「无有效签名」+「半年未用」
        st.filters = QuickFilters {
            unsigned: true,
            unused_180d: true,
            ..Default::default()
        };
        st.recompute();
        assert_eq!(st.visible, vec![1]);

        // 4) 后台回填：把 idx=0 的签名从 Unknown 更新为 Unsigned，应立即刷新 row_status=3 并重新入筛
        use enrich_worker::{EnrichProgress, EnrichUpdate};
        let generation = st.enrich_scheduler.current_generation();
        st.apply_enrich_batch(EnrichBatch {
            generation,
            updates: vec![EnrichUpdate {
                app_id: 0,
                signature: Some((SignatureStatus::Unsigned, String::new())),
                last_used: Some(("2025-10-01".into(), Some(now - 220 * 86_400))),
                ..Default::default()
            }],
            progress: EnrichProgress {
                generation,
                finished: true,
                ..Default::default()
            },
        });
        assert_eq!(st.cached_rows[0].row_status, ROW_STATUS_UNSIGNED);
        assert_eq!(st.visible, vec![0, 1]);
    }

    #[test]
    fn broken_uninstaller_remains_uninstallable_in_detail_ui() {
        let broken_no_cmd = InstalledApp {
            key_name: "GhostEntry".into(),
            name: "Ghost Entry".into(),
            flags: AppFlags::BROKEN_UNINSTALLER | AppFlags::NO_REMOVE,
            ..Default::default()
        };
        assert!(can_uninstall_app(&broken_no_cmd));
        let detail = build_detail_ui(0, &broken_no_cmd, None, broken_no_cmd.size_display());
        assert!(detail.can_uninstall);
        assert!(detail.is_broken);

        let sys_uwp = InstalledApp {
            key_name: "Sys.Uwp".into(),
            source_kind: SourceKind::Uwp,
            package_id: "Sys.Uwp_1.0_x64__abc".into(),
            flags: AppFlags::SYSTEM_COMPONENT,
            ..Default::default()
        };
        assert!(!can_uninstall_app(&sys_uwp));
    }

    #[test]
    fn settings_drawer_slint_compiles_cleanly() {
        slint::slint! {
            #[edition = "1.19"]
            import { SettingsDrawer } from "ui/settings_drawer.slint";
            export component SettingsDrawerHarness inherits Window {
                width: 800px;
                height: 680px;
                SettingsDrawer {
                    visible-drawer: true;
                    portable-mode: true;
                    data-dir-text: "E:\\Portable\\FastUninstaller\\data";
                    log-dir-text: "E:\\Portable\\FastUninstaller\\data\\logs";
                    mft-deep-scan-enabled: true;
                    portable-scan-dirs-text: "D:\\Tools; E:\\Portable";
                }
            }
        }
        let _ = std::any::type_name::<SettingsDrawerHarness>();
    }

    #[test]
    fn portable_dirs_input_roundtrip_parses_and_formats_cleanly() {
        let parsed = parse_portable_dirs_input(" D:\\Tools ; \"E:\\Portable\" | D:/Tools \n ; ");
        assert_eq!(parsed, vec!["D:\\Tools", "\"E:\\Portable\"", "D:/Tools"]);
        let mft = MftPortableSettings {
            enable_mft_deep_scan: true,
            portable_scan_dirs: parsed,
        }
        .normalized();
        assert_eq!(mft.portable_scan_dirs, vec![r"D:\Tools", r"E:\Portable"]);
        assert_eq!(
            format_portable_dirs_input(&mft.portable_scan_dirs),
            r"D:\Tools; E:\Portable"
        );
    }

    #[test]
    fn merge_mft_items_dedup_prevents_duplicates_and_collects_notes() {
        let mut items = vec![LeftoverItem {
            id: "tier1:demo".to_owned(),
            kind: LeftoverKind::Dir,
            location: LeftoverLocation::Path(PathBuf::from(r"C:\ProgramData\DemoApp")),
            size_bytes: 128,
            evidence: vec![],
            confidence: uninstaller_core::Confidence::Unknown,
            data_nature: uninstaller_core::DataNature::Unknown,
        }];
        let mut skipped = vec!["已有提示".to_owned()];

        let dup = LeftoverItem {
            id: "mft:dup".to_owned(),
            kind: LeftoverKind::Dir,
            location: LeftoverLocation::Path(PathBuf::from(r"c:\programdata\demoapp\")),
            size_bytes: 0,
            evidence: vec![],
            confidence: uninstaller_core::Confidence::Unknown,
            data_nature: uninstaller_core::DataNature::Unknown,
        };
        let fresh = LeftoverItem {
            id: "mft:fresh".to_owned(),
            kind: LeftoverKind::Dir,
            location: LeftoverLocation::Path(PathBuf::from(r"D:\Cache\DemoApp")),
            size_bytes: 0,
            evidence: vec![],
            confidence: uninstaller_core::Confidence::Unknown,
            data_nature: uninstaller_core::DataNature::Unknown,
        };

        let added = merge_mft_items_dedup(
            &mut items,
            &mut skipped,
            vec![dup, fresh],
            Some("未提权已跳过 MFT".to_owned()),
            vec!["已有提示".to_owned(), "跳过 D: 非 NTFS".to_owned()],
        );
        assert_eq!(added, 1);
        assert_eq!(items.len(), 2);
        assert_eq!(items[1].id, "mft:fresh");
        assert_eq!(skipped.len(), 3);
    }

    #[test]
    fn traced_filter_pill_and_row_status_work() {
        let mut st = State {
            today: (2026, 6, 10),
            ..Default::default()
        };
        let mut traced_app = InstalledApp {
            key_name: "TracedApp".into(),
            name: "Traced Demo".into(),
            install_date: "2026-06-09".into(),
            uninstall_string: r"C:\Traced\uninst.exe".into(),
            ..Default::default()
        };
        traced_app.set_traced(true, Some("trace_demo_001"));

        let plain_app = InstalledApp {
            key_name: "PlainApp".into(),
            name: "Plain Demo".into(),
            install_date: "2026-06-09".into(),
            uninstall_string: r"C:\Plain\uninst.exe".into(),
            ..Default::default()
        };

        st.set_apps(vec![traced_app, plain_app], 2.0);
        assert_eq!(st.cached_rows[0].row_status, ROW_STATUS_TRACED);
        assert!(st.cached_rows[0].source_badge.contains("已追踪"));
        assert_eq!(st.cached_rows[1].row_status, ROW_STATUS_RECENT);

        st.filters = QuickFilters {
            traced: true,
            ..Default::default()
        };
        st.recompute();
        assert_eq!(st.visible, vec![0]);
    }

    #[test]
    fn startup_and_context_menu_views_compile_cleanly() {
        slint::slint! {
            #[edition = "1.19"]
            import { StartupView, StartupRowUi } from "ui/startup_view.slint";
            import { ContextMenuView, ContextMenuRowUi } from "ui/context_menu_view.slint";
            export component P33ViewsHarness inherits Window {
                width: 960px;
                height: 640px;
                StartupView {
                    width: 480px;
                    height: 640px;
                    total-count: 1;
                }
                ContextMenuView {
                    x: 480px;
                    width: 480px;
                    height: 640px;
                    broken-count: 1;
                }
            }
        }
        let _ = std::any::type_name::<P33ViewsHarness>();
    }

    #[test]
    fn win11_menu_mode_label_maps_all_variants() {
        assert!(
            win11_menu_mode_label(ShellMenuActiveMode::Win11SparsePackage)
                .contains("Sparse Package")
        );
        assert!(win11_menu_mode_label(ShellMenuActiveMode::ClassicHkcuFallback).contains("HKCU"));
        assert!(win11_menu_mode_label(ShellMenuActiveMode::DryRunPlannedSparse).contains("演练"));
        assert_eq!(
            win11_menu_mode_label(ShellMenuActiveMode::Disabled),
            "未启用"
        );
    }

    #[test]
    fn danger_warning_only_sets_reason_on_blocked_or_driver_service_rows() {
        let sandbox =
            std::env::temp_dir().join(format!("fu_danger_warn_ui_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&sandbox);
        let install_dir = sandbox.join("DemoApp");
        std::fs::create_dir_all(&install_dir).unwrap();

        let app = InstalledApp {
            key_name: "DemoApp".into(),
            name: "DemoApp".into(),
            install_location: install_dir.display().to_string(),
            ..Default::default()
        };
        let blacklist = uninstaller_core::safety::KnownFoldersBlacklist::default();
        let ctx = uninstaller_core::safety::SafetyContext::for_test(app, vec![], blacklist);

        let normal_item = uninstaller_core::LeftoverItem {
            id: "normal_dir".into(),
            kind: LeftoverKind::Dir,
            location: LeftoverLocation::Path(install_dir.join("cache")),
            size_bytes: 2048,
            evidence: vec![uninstaller_core::Evidence::PathEqualsInstallLocation],
            confidence: uninstaller_core::Confidence::High,
            data_nature: uninstaller_core::DataNature::ProgramResidue,
        };
        let driver_item = uninstaller_core::LeftoverItem {
            id: "drv_svc".into(),
            kind: LeftoverKind::Service,
            location: LeftoverLocation::Service {
                name: "DemoDrv".into(),
                display_name: "Demo Driver".into(),
                binary_path: install_dir.join("demo.sys").display().to_string(),
                service_type: 1,
                is_driver: true,
            },
            size_bytes: 0,
            evidence: vec![uninstaller_core::Evidence::ServiceBinaryInInstallDir {
                service_name: "DemoDrv".into(),
                binary_path: install_dir.join("demo.sys").display().to_string(),
                is_driver: true,
            }],
            confidence: uninstaller_core::Confidence::High,
            data_nature: uninstaller_core::DataNature::ProgramResidue,
        };

        let eval = uninstaller_core::evaluate_leftovers(vec![normal_item, driver_item], &ctx);
        let normal_eval = eval
            .items
            .iter()
            .find(|e| e.item.id == "normal_dir")
            .unwrap();
        let driver_eval = eval.items.iter().find(|e| e.item.id == "drv_svc").unwrap();

        assert!(!normal_eval.verdict.danger_warning);
        assert!(driver_eval.verdict.danger_warning);

        let normal_ui = to_leftover_row_ui(normal_eval, 0);
        let driver_ui = to_leftover_row_ui(driver_eval, 3);
        assert!(
            normal_ui.reason.is_empty(),
            "普通程序残留不应触发红色 high-risk reason: {}",
            normal_ui.reason
        );
        assert!(
            driver_ui.reason.contains("高风险警告"),
            "内核驱动服务必须保留红色高风险 BSOD 警告: {}",
            driver_ui.reason
        );

        let _ = std::fs::remove_dir_all(&sandbox);
    }

    #[test]
    fn safeguard_hub_size_ratio_and_kpi_summary_work() {
        assert_eq!(compute_size_ratio(0, 1024), 0.0);
        assert_eq!(compute_size_ratio(1024, 0), 0.0);
        assert!((compute_size_ratio(1024, 1024) - 1.0).abs() < 1e-5);
        assert!(compute_size_ratio(1, 10_000_000) >= 0.05);

        let now = 1_800_000_000u64;
        let old_ts = now - 200 * 86_400;
        let apps = vec![
            InstalledApp {
                key_name: "big_app".into(),
                scope: Some(Scope::MachineX64),
                registry_path: Scope::MachineX64.registry_path("big_app"),
                name: "Big Studio".into(),
                size_kb: 2 * 1024 * 1024, // 2 GiB
                signature_status: SignatureStatus::Valid,
                uninstall_string: r"C:\Big\uninst.exe".into(),
                ..Default::default()
            },
            InstalledApp {
                key_name: "old_unsigned".into(),
                scope: Some(Scope::User),
                registry_path: Scope::User.registry_path("old_unsigned"),
                name: "Old Tool".into(),
                size_kb: 100 * 1024, // 100 MiB
                last_used_timestamp: Some(old_ts),
                signature_status: SignatureStatus::Unsigned,
                uninstall_string: r"C:\Old\uninst.exe".into(),
                ..Default::default()
            },
            InstalledApp {
                key_name: "broken_app".into(),
                scope: Some(Scope::User),
                registry_path: Scope::User.registry_path("broken_app"),
                name: "Broken Entry".into(),
                flags: AppFlags::BROKEN_UNINSTALLER,
                ..Default::default()
            },
        ];

        let mut st = State {
            today: (2026, 12, 5),
            now_unix_secs: now,
            ..Default::default()
        };
        st.set_apps(apps, 14.2);
        assert!(st.set_checked(0, true));

        let kpi = st.kpi_summary();
        assert_eq!(kpi.total_apps, 3);
        assert_eq!(kpi.large_unused_count, 2);
        assert_eq!(kpi.unsigned_count, 1);
        assert_eq!(kpi.risk_count, 2);
        assert_eq!(kpi.scan_ms_text, "14.2 ms");
        assert!(!kpi.checked_size_text.is_empty());
        assert!(st.cached_rows[0].is_large);
        assert!((st.cached_rows[0].size_ratio - 1.0).abs() < 1e-5);
        assert!(st.cached_rows[1].is_unused_180d);
    }
}
