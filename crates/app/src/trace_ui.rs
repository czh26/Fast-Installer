//! P3-1 Install & Trace 对话框纯 Rust 状态控制器、后台运行调度与主界面集成辅助。
//!
//! 本模块刻意与 `main.rs` 和 `app.slint` 解耦编译，由协调者在合并波次按下方指引挂接主窗口：
//!
//! # 主界面挂接指南（协调者合并参考）
//! 1. **在 `crates/app/ui/app.slint` 中**：
//!    - 导入：`import { TraceDialog, TraceArchiveRowUi, TraceFileRowUi, TraceRegRowUi } from "./trace_dialog.slint";`
//!    - 主窗口顶层工具栏增加操作按钮：`用追踪器安装…` / `安装并追踪…`（触发 `open-trace-dialog-requested()`）；
//!    - 启用主筛选栏的 `"已追踪"` 胶囊：`FilterPill { label: "已追踪"; enabled-pill: true; checked: root.filter-traced; toggled => { ... } }`
//!      （对应行状态 `ROW_STATUS_TRACED = 4`，由 [`matches_traced_filter`] 配合筛选）；
//!    - 在 `AppWindow` 根节点覆层挂载 `<TraceDialog>`，绑定 `trace-dialog-visible`、引擎模式状态属性（`engine-usn-elevated` /
//!      `engine-mode-label` / `engine-mode-detail`，来自 [`detect_trace_engine_mode`]）、`archive-rows`、进度状态属性与回调。
//! 2. **在 `crates/app/src/main.rs` 中**：
//!    - 在模块声明处加入 `mod trace_ui;`；
//!    - 刷新列表时调用 `uninstaller_core::trace::annotate_traced_apps(&mut apps)` 或 [`load_traced_app_logs_for_list`] +
//!      [`matches_traced_app`]，为命中的软件设置 `AppFlags::TRACED_INSTALL`、`row_status = ROW_STATUS_TRACED`（4，在
//!      `custom_table.slint` 中已原生预留蓝色高亮条 `#3B82F6`）以及展示徽章 [`format_traced_badge`]；
//!    - 打开弹窗时调用 [`TraceDialogController::open_with_engine_status`] 检测当前是 **USN 提权实时模式** 还是
//!      **用户态 `ReadDirectoryChangesW` + 快照降级模式**，并调用 [`TraceDialogController::refresh_archives`] 加载历史已关联软件档案；
//!    - 当用户点击 `"浏览…"` 或 `"开始安装并追踪"` 时，通过 [`spawn_install_and_trace_task`]
//!      在后台线程执行安装与追踪，回调 `slint::invoke_from_event_loop` 刷新 [`TraceDialogController`]
//!      视图属性，并在完成后重新扫描主列表更新 `"已追踪"` 徽章与 `"已追踪"` 筛选胶囊。

#![allow(dead_code)]

use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread;

use uninstaller_core::ipc::ElevatedClient;
use uninstaller_core::model::InstalledApp;
use uninstaller_core::trace::{
    NoiseFilterConfig, RegistryChangeAction, TraceChangeSource, TraceFileAction, TraceIntegrity,
    TraceLog, TraceOptions, is_app_traced, list_all_traces, list_all_traces_in,
    run_install_and_trace, traces_dir,
};

/// `custom_table.slint` 约定的「已追踪」行状态码（对应蓝色状态栏）。
pub const ROW_STATUS_TRACED: i32 = 4;

/// 界面列表每类详情最多展示的记录条数，避免超大型安装包一次渲染上万行卡顿 UI。
const MAX_UI_DETAIL_ROWS: usize = 500;

/// Install & Trace 向导对话框当前阶段。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TraceDialogPhase {
    /// 空闲待输入安装程序路径。
    Idle,
    /// 正在监控安装程序进程树与 USN/注册表追踪。
    Running,
    /// 追踪完成并展示摘要结果。
    Completed,
    /// 启动或等待过程发生错误。
    Failed,
}

impl TraceDialogPhase {
    /// 转换为 `TraceDialog.phase-code` 约定整型码。
    pub fn as_code(self) -> i32 {
        match self {
            Self::Idle => 0,
            Self::Running => 1,
            Self::Completed => 2,
            Self::Failed => 3,
        }
    }
}

/// 对应 Slint `TraceFileRowUi` 的纯 Rust 数据视图。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TraceFileRowView {
    pub action_label: String,
    pub action_code: i32,
    pub path: String,
    pub file_name: String,
    pub kind_label: String,
    pub size_text: String,
    pub is_temp: bool,
    pub source_label: String,
}

/// 对应 Slint `TraceRegRowUi` 的纯 Rust 数据视图。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TraceRegRowView {
    pub action_label: String,
    pub action_code: i32,
    pub full_path: String,
    pub value_name: String,
    pub is_hotspot: bool,
}

/// Install & Trace 引擎运行模式信息（USN 提权模式 vs 用户态监控降级模式）。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TraceEngineModeView {
    /// 是否处于可读取 NTFS USN 日志的提权/Worker 模式。
    pub usn_elevated: bool,
    /// 短标签（例如 `"NTFS USN 提权实时追踪"` 或 `"用户态实时监控降级模式"`）。
    pub label: String,
    /// 解释当前引擎采集路径与降级机制的说明文字。
    pub detail: String,
}

/// 根据当前是否具备提权 Worker 或管理员令牌，探测前端展示的追踪引擎模式。
pub fn detect_trace_engine_mode(
    has_elevated_worker: bool,
    is_elevated: bool,
) -> TraceEngineModeView {
    if is_elevated || has_elevated_worker {
        TraceEngineModeView {
            usn_elevated: true,
            label: "NTFS USN 提权实时追踪".to_owned(),
            detail: "已启用管理员提权 / Worker IPC，安装前后将读取各固定 NTFS 卷 USN 日志游标并辅以注册表快照对比。".to_owned(),
        }
    } else {
        TraceEngineModeView {
            usn_elevated: false,
            label: "用户态监控降级模式".to_owned(),
            detail: "当前以标准用户权限运行，将自动降级启用用户态 ReadDirectoryChangesW 实时监控 + 注册表/目录快照对比。".to_owned(),
        }
    }
}

/// 对应 Slint `TraceArchiveRowUi` 的纯 Rust 数据视图（已关联软件追踪档案清单）。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TraceArchiveRowView {
    pub trace_id: String,
    pub app_name: String,
    pub app_id: String,
    pub version: String,
    pub integrity_label: String,
    pub integrity_code: i32,
    pub finished_at: String,
    pub changes_summary: String,
    pub installer_name: String,
}

/// 供主窗口一次批量同步到 `TraceDialog` 的不可变视图快照。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TraceDialogSnapshot {
    pub visible: bool,
    pub installer_path: String,
    pub extra_args: String,
    pub keep_temp_files: bool,
    pub phase_code: i32,
    pub engine_usn_elevated: bool,
    pub engine_mode_label: String,
    pub engine_mode_detail: String,
    pub status_banner_title: String,
    pub status_banner_detail: String,
    pub error_message: String,
    pub associated_app_name: String,
    pub associated_app_id: String,
    pub installer_sha256: String,
    pub integrity_label: String,
    pub integrity_code: i32,
    pub trace_duration_text: String,
    pub created_files_count: i32,
    pub reg_changes_count: i32,
    pub filtered_noise_count: i32,
    pub file_rows: Vec<TraceFileRowView>,
    pub reg_rows: Vec<TraceRegRowView>,
    pub archive_rows: Vec<TraceArchiveRowView>,
}

/// Install & Trace 对话框纯 Rust 状态控制器（不直接依赖 Win32 GUI 句柄，便于全覆盖单测）。
#[derive(Debug, Clone)]
pub struct TraceDialogController {
    visible: bool,
    installer_path: String,
    extra_args: String,
    keep_temp_files: bool,
    phase: TraceDialogPhase,
    engine_mode: TraceEngineModeView,
    error_message: String,
    last_log: Option<TraceLog>,
    archives: Vec<TraceLog>,
    cancel_flag: Option<Arc<AtomicBool>>,
}

impl Default for TraceDialogController {
    fn default() -> Self {
        Self::new()
    }
}

impl TraceDialogController {
    /// 创建处于关闭/空闲状态的控制器。
    pub fn new() -> Self {
        Self {
            visible: false,
            installer_path: String::new(),
            extra_args: String::new(),
            keep_temp_files: false,
            phase: TraceDialogPhase::Idle,
            engine_mode: detect_trace_engine_mode(false, false),
            error_message: String::new(),
            last_log: None,
            archives: Vec::new(),
            cancel_flag: None,
        }
    }

    /// 打开向导弹窗。
    pub fn open(&mut self) {
        self.visible = true;
    }

    /// 打开向导弹窗并同步当前追踪引擎模式（USN 提权 vs 用户态降级）。
    pub fn open_with_engine_status(&mut self, has_elevated_worker: bool, is_elevated: bool) {
        self.set_engine_mode(has_elevated_worker, is_elevated);
        self.visible = true;
    }

    /// 更新当前追踪引擎运行模式展示。
    pub fn set_engine_mode(&mut self, has_elevated_worker: bool, is_elevated: bool) {
        self.engine_mode = detect_trace_engine_mode(has_elevated_worker, is_elevated);
    }

    /// 从默认 `traces_dir()` 刷新已保存的追踪软件档案列表。
    pub fn refresh_archives(&mut self) {
        self.refresh_archives_in(&traces_dir());
    }

    /// 从指定目录加载已保存的追踪软件档案列表（按完成时间降序）。
    pub fn refresh_archives_in(&mut self, dir: &Path) {
        self.archives = list_all_traces_in(dir).unwrap_or_default();
    }

    /// 替换当前缓存的追踪软件档案列表（供后台异步加载回填使用）。
    pub fn set_archives(&mut self, archives: Vec<TraceLog>) {
        self.archives = archives;
    }

    /// 选中某条历史追踪档案并将其展示为当前追踪结果明细。
    pub fn select_archive(&mut self, trace_id: &str) -> bool {
        let Some(found) = self
            .archives
            .iter()
            .find(|l| l.trace_id == trace_id)
            .cloned()
        else {
            return false;
        };
        self.phase = TraceDialogPhase::Completed;
        self.error_message.clear();
        self.last_log = Some(found);
        true
    }

    /// 关闭向导弹窗（若正在运行追踪则保持拒绝关闭并返回 `false`）。
    pub fn close(&mut self) -> bool {
        if self.phase == TraceDialogPhase::Running {
            return false;
        }
        self.visible = false;
        true
    }

    /// 重置向导状态到初始空闲态。
    pub fn reset(&mut self) {
        if self.phase == TraceDialogPhase::Running {
            return;
        }
        self.phase = TraceDialogPhase::Idle;
        self.error_message.clear();
        self.last_log = None;
        self.cancel_flag = None;
    }

    /// 记录用户在安装前提交的路径与参数，切换状态为 `Running`，并返回用于构造 [`TraceOptions`] 的参数与取消令牌。
    pub fn begin_trace(
        &mut self,
        installer_path: &str,
        extra_args: &str,
        keep_temp_files: bool,
    ) -> Result<(TraceOptions, Arc<AtomicBool>), String> {
        let trimmed = installer_path.trim().trim_matches('"');
        if trimmed.is_empty() {
            let msg = "请先选择要追踪安装的安装包文件路径（.exe 或 .msi）".to_owned();
            self.phase = TraceDialogPhase::Failed;
            self.error_message = msg.clone();
            return Err(msg);
        }

        let cancel = Arc::new(AtomicBool::new(false));
        self.visible = true;
        self.installer_path = trimmed.to_owned();
        self.extra_args = extra_args.trim().to_owned();
        self.keep_temp_files = keep_temp_files;
        self.phase = TraceDialogPhase::Running;
        self.error_message.clear();
        self.last_log = None;
        self.cancel_flag = Some(Arc::clone(&cancel));

        let mut opts = TraceOptions {
            installer_path: PathBuf::from(trimmed),
            installer_args: self.extra_args.clone(),
            cancel: Some(Arc::clone(&cancel)),
            ..Default::default()
        };
        opts.noise_filter = NoiseFilterConfig {
            filter_temp_by_default: !keep_temp_files,
            ..Default::default()
        };

        Ok((opts, cancel))
    }

    /// 用户点击「停止等待」时触发取消令牌（绝不强杀安装器进程，仅结束前端等待）。
    pub fn request_cancel_wait(&mut self) -> bool {
        if let Some(flag) = &self.cancel_flag {
            flag.store(true, Ordering::Relaxed);
            return true;
        }
        false
    }

    /// 追踪任务成功返回完整 [`TraceLog`] 后更新视图状态为 `Completed`，并将记录合入已关联档案列表前端。
    pub fn apply_completed(&mut self, log: TraceLog) {
        self.phase = TraceDialogPhase::Completed;
        self.error_message.clear();
        self.cancel_flag = None;
        self.archives.retain(|a| a.trace_id != log.trace_id);
        self.archives.insert(0, log.clone());
        self.last_log = Some(log);
    }

    /// 追踪任务失败时记录错误消息并切换到 `Failed`。
    pub fn apply_failed(&mut self, err_msg: impl Into<String>) {
        self.phase = TraceDialogPhase::Failed;
        self.error_message = err_msg.into();
        self.cancel_flag = None;
    }

    /// 读取最近一次完成的追踪档案引用。
    pub fn last_trace_log(&self) -> Option<&TraceLog> {
        self.last_log.as_ref()
    }

    /// 导出可一比一绑定到 Slint `TraceDialog` 的视图快照。
    pub fn snapshot(&self) -> TraceDialogSnapshot {
        let mut snap = TraceDialogSnapshot {
            visible: self.visible,
            installer_path: self.installer_path.clone(),
            extra_args: self.extra_args.clone(),
            keep_temp_files: self.keep_temp_files,
            phase_code: self.phase.as_code(),
            engine_usn_elevated: self.engine_mode.usn_elevated,
            engine_mode_label: self.engine_mode.label.clone(),
            engine_mode_detail: self.engine_mode.detail.clone(),
            status_banner_title: "正在追踪安装（请完成安装向导）…".to_owned(),
            status_banner_detail: if self.engine_mode.usn_elevated {
                "混合引擎：已采集安装前 NTFS USN 日志游标与注册表基线快照，正在等待进程树归零及 Global\\_MSIExecute 空闲…".to_owned()
            } else {
                "用户态降级引擎：已启动 ReadDirectoryChangesW 实时目录监控与注册表/目录快照基线，正在等待进程树归零及 Global\\_MSIExecute 空闲…".to_owned()
            },
            error_message: self.error_message.clone(),
            associated_app_name: String::new(),
            associated_app_id: String::new(),
            installer_sha256: String::new(),
            integrity_label: String::new(),
            integrity_code: 0,
            trace_duration_text: String::new(),
            created_files_count: 0,
            reg_changes_count: 0,
            filtered_noise_count: 0,
            file_rows: Vec::new(),
            reg_rows: Vec::new(),
            archive_rows: self
                .archives
                .iter()
                .map(|a| TraceArchiveRowView {
                    trace_id: a.trace_id.clone(),
                    app_name: if a.app_name.trim().is_empty() {
                        a.app_id.clone()
                    } else {
                        a.app_name.clone()
                    },
                    app_id: a.app_id.clone(),
                    version: a.version.clone(),
                    integrity_label: a.integrity.label().to_owned(),
                    integrity_code: integrity_to_code(a.integrity),
                    finished_at: a.finished_at_iso.clone(),
                    changes_summary: format!(
                        "{} 文件 / {} 注册表",
                        a.created_files_count(),
                        a.reg_changes_count()
                    ),
                    installer_name: a
                        .installer_path
                        .file_name()
                        .map(|n| n.to_string_lossy().into_owned())
                        .unwrap_or_default(),
                })
                .collect(),
        };

        if let Some(log) = &self.last_log {
            snap.associated_app_name = if log.app_name.trim().is_empty() {
                "未匹配到显式软件名（已按安装包命名保存）".to_owned()
            } else {
                log.app_name.clone()
            };
            snap.associated_app_id = log.app_id.clone();
            snap.installer_sha256 = log.installer_sha256.clone().unwrap_or_default();
            snap.integrity_label = log.integrity.label().to_owned();
            snap.integrity_code = integrity_to_code(log.integrity);
            snap.trace_duration_text = format_duration_ms(log.elapsed_ms);
            snap.created_files_count = log.created_files_count() as i32;
            snap.reg_changes_count = log.reg_changes_count() as i32;
            snap.filtered_noise_count = log.filtered_noise_count as i32;

            let mut sorted_files: Vec<_> = log.file_changes.iter().collect();
            sorted_files.sort_by_key(|f| (file_action_code(f.action), f.path.clone()));

            snap.file_rows = sorted_files
                .into_iter()
                .take(MAX_UI_DETAIL_ROWS)
                .map(|f| TraceFileRowView {
                    action_label: f.action.label().to_owned(),
                    action_code: file_action_code(f.action),
                    path: f.path.display().to_string(),
                    file_name: f.file_name.clone(),
                    kind_label: if f.is_dir { "目录" } else { "文件" }.to_owned(),
                    size_text: if f.is_dir || f.action == TraceFileAction::Deleted {
                        "-".to_owned()
                    } else {
                        format_bytes_human(f.size_bytes)
                    },
                    is_temp: f.is_temp,
                    source_label: match f.source {
                        TraceChangeSource::UsnJournal => "USN 日志".to_owned(),
                        TraceChangeSource::DirectoryWatcher => "实时目录监控".to_owned(),
                        TraceChangeSource::DirectorySnapshot => "目录快照".to_owned(),
                    },
                })
                .collect();

            snap.reg_rows = log
                .reg_changes
                .iter()
                .take(MAX_UI_DETAIL_ROWS)
                .map(|r| TraceRegRowView {
                    action_label: r.action.label().to_owned(),
                    action_code: reg_action_code(r.action),
                    full_path: r.full_path.clone(),
                    value_name: r.value_name.clone().unwrap_or_default(),
                    is_hotspot: r.is_hotspot,
                })
                .collect();
        }

        snap
    }
}

/// 在独立后台线程启动 `run_install_and_trace`，完成后将结果交由 `on_done` 回调。
pub fn spawn_install_and_trace_task<F>(
    opts: TraceOptions,
    client: Option<Arc<ElevatedClient>>,
    on_done: F,
) where
    F: FnOnce(Result<TraceLog, String>) + Send + 'static,
{
    thread::Builder::new()
        .name("install-trace-worker".to_owned())
        .spawn(move || {
            let result = run_install_and_trace(opts, client.as_deref()).map_err(|e| e.to_string());
            on_done(result);
        })
        .ok();
}

/// 加载全部已保存的追踪档案供主窗口列表刷新「已追踪」角标与筛选胶囊使用。
pub fn load_traced_app_logs_for_list() -> Vec<TraceLog> {
    list_all_traces().unwrap_or_default()
}

/// 判断主列表中某个 [`InstalledApp`] 是否拥有安装追踪档案。
pub fn matches_traced_app(app: &InstalledApp, traced_logs: &[TraceLog]) -> bool {
    is_app_traced(app, traced_logs)
}

/// 批量为软件列表标注 `AppFlags::TRACED_INSTALL` 与 `trace_id`，返回命中数量。
pub fn annotate_apps_with_traces(traced_logs: &[TraceLog], apps: &mut [InstalledApp]) -> usize {
    let mut matched = 0usize;
    for app in apps.iter_mut() {
        let best = traced_logs
            .iter()
            .filter(|log| is_app_traced(app, std::slice::from_ref(log)))
            .max_by_key(|log| log.finished_at_unix);
        if let Some(log) = best {
            app.set_traced(true, Some(&log.trace_id));
            matched += 1;
        } else {
            app.set_traced(false, None);
        }
    }
    matched
}

/// 从指定目录加载持久化追踪记录并对软件列表标注「已追踪」状态。
pub fn annotate_apps_from_traces_in(dir: &Path, apps: &mut [InstalledApp]) -> usize {
    uninstaller_core::trace::annotate_traced_apps_in(dir, apps)
}

/// 主界面筛选胶囊「已追踪」过滤判断。
pub fn matches_traced_filter(traced_only: bool, app: &InstalledApp) -> bool {
    !traced_only || app.is_traced()
}

/// 生成主界面软件行上的「已追踪」徽章文字。
pub fn format_traced_badge(log: Option<&TraceLog>) -> String {
    match log {
        Some(l) if l.integrity == TraceIntegrity::Complete => "已追踪".to_owned(),
        Some(_) => "已追踪(降级)".to_owned(),
        None => String::new(),
    }
}

fn integrity_to_code(i: TraceIntegrity) -> i32 {
    match i {
        TraceIntegrity::Complete => 0,
        TraceIntegrity::PartialUnsupported => 1,
        TraceIntegrity::Degraded => 2,
    }
}

fn file_action_code(action: TraceFileAction) -> i32 {
    match action {
        TraceFileAction::Created => 0,
        TraceFileAction::Modified => 1,
        TraceFileAction::Deleted => 2,
        TraceFileAction::Renamed => 3,
    }
}

fn reg_action_code(action: RegistryChangeAction) -> i32 {
    match action {
        RegistryChangeAction::AddedKey | RegistryChangeAction::AddedValue => 0,
        RegistryChangeAction::ModifiedKey | RegistryChangeAction::ModifiedValue => 1,
        RegistryChangeAction::RemovedKey | RegistryChangeAction::RemovedValue => 2,
    }
}

fn format_duration_ms(ms: u64) -> String {
    if ms < 1_000 {
        format!("{ms} ms")
    } else if ms < 60_000 {
        format!("{:.1} 秒", ms as f64 / 1_000.0)
    } else {
        let secs = ms / 1_000;
        format!("{} 分 {} 秒", secs / 60, secs % 60)
    }
}

fn format_bytes_human(bytes: u64) -> String {
    const KB: f64 = 1024.0;
    const MB: f64 = KB * 1024.0;
    const GB: f64 = MB * 1024.0;
    let b = bytes as f64;
    if bytes < 1024 {
        format!("{bytes} B")
    } else if b < MB {
        format!("{:.1} KB", b / KB)
    } else if b < GB {
        format!("{:.1} MB", b / MB)
    } else {
        format!("{:.2} GB", b / GB)
    }
}
