//! 批量串行静默/交互卸载队列与安装器识别 UI 独立控制器（P2-1）。
//!
//! 本模块刻意不直接引用 `crate::BatchQueueItemUi` 等由 `app.slint` 生成的类型
//! （待波次合并由协调者在 `app.slint` / `main.rs` 挂载），所有字段与
//! [`batch_queue_dialog.slint`](../ui/batch_queue_dialog.slint) 严格 1:1 对齐：
//! - 工具栏「批量卸载 (N)」接入辅助：[`batch_button_label`]、[`batch_button_enabled`]；
//! - `DetailsDrawer` 接入辅助：[`detect_app_installer_info`] / [`InstallerDetailInfo`]；
//! - 队列与分软件残留合并确认控制器：[`BatchQueueController`]；
//! - 后台线程调度辅助：[`spawn_batch_queue_task`]、[`spawn_batch_cleanup_task`]（完成后通过
//!   `slint::Weak::upgrade_in_event_loop` 回填 [`BatchQueueDialogSnapshot`] 到 `BatchQueueDialog`）。
//!
//! # 主窗口（`app.slint` / `main.rs`）挂接回调接口对照
//!
//! 1. **主工具栏 & 详情抽屉**
//!    - 工具栏「批量卸载」按钮文本绑定 [`batch_button_label`]，可用性绑定 [`batch_button_enabled`]；
//!      点击后收集已勾选软件调用 [`BatchQueueController::from_apps`] 初始化队列并展示弹窗。
//!    - 选中行打开 `DetailsDrawer` 时调用 [`detect_app_installer_info`] 展示安装器类型、静默支持与命令行预览。
//!
//! 2. **`BatchQueueDialog` 回调 → [`BatchQueueController`] / 后台任务**
//!    - `start-queue-requested()`：调用 [`BatchQueueController::mark_queue_started`] 刷新 UI，
//!      随后调用 [`spawn_batch_queue_task`] 在后台执行串行队列，事件与完成回调通过
//!      `upgrade_in_event_loop` 喂入 [`BatchQueueController::apply_queue_event`] 并同步 [`BatchQueueDialogSnapshot`]。
//!    - `set-item-mode(item_id, silent)`：调用 [`BatchQueueController::set_item_silent_mode`]
//!      （`Unknown` 或运行中条目将返回 `Err` 并保持交互锁定）。
//!    - `skip-current-requested()`：调用 [`BatchQueueController::skip_current`]（仅停止等待当前项，不强杀子进程）。
//!    - `cancel-remaining-requested()`：调用 [`BatchQueueController::cancel_remaining`]（跳过后续等待项）。
//!    - `select-leftover-group(item_id)`：调用 [`BatchQueueController::select_leftover_group`]。
//!    - `toggle-leftover-item(group_id, leftover_id, checked)`：调用 [`BatchQueueController::toggle_leftover_item`]。
//!    - `toggle-leftover-group(group_id, safety_group_idx, checked)`：调用 [`BatchQueueController::toggle_leftover_group`]。
//!    - `open-location(path)`：复用主窗口现有的资源管理器 / `regedit` 定位辅助函数。
//!    - `confirm-batch-cleanup-requested()`：调用 [`BatchQueueController::build_cleanup_selections`] 与
//!      [`BatchQueueController::mark_cleanup_started`]，然后调用 [`spawn_batch_cleanup_task`]
//!      为每款软件独立创建隔离区事务，完成后调用 [`BatchQueueController::apply_cleanup_outcomes`]。
//!    - `open-undo-center-requested()`：关闭批量弹窗并打开主窗口 `UndoDrawer`（刷新事务列表）。
//!    - `close-requested()`：隐藏 `BatchQueueDialog`，若已有成功卸载软件则触发主窗口刷新已安装列表。

use std::collections::{HashMap, HashSet};
use std::sync::Arc;
use std::thread;

use uninstaller_core::ipc::ElevatedClient;
use uninstaller_core::model::{AppFlags, InstalledApp, LeftoverKind, SourceKind};
use uninstaller_core::quarantine::{CleanupOptions, format_bytes_human};
use uninstaller_core::safety::EvaluatedItem;
use uninstaller_core::uninstall::{
    BatchAppCleanupOutcome, BatchAppCleanupSelection, BatchAppLeftovers, BatchItemStatus,
    BatchQueueConfig, BatchQueueControl, BatchQueueEvent, BatchQueueItem, BatchQueueReport,
    BatchUninstallMode, INTERACTIVE_UNINSTALL_PROMPT, InstallerKind, detect,
    execute_batch_leftover_cleanups, run_batch_queue, silent_command,
};

/// 构造主工具栏「批量卸载 (N)」按钮展示文案。
pub fn batch_button_label(checked_count: usize) -> String {
    if checked_count == 0 {
        "批量卸载".to_owned()
    } else {
        format!("批量卸载 ({checked_count})")
    }
}

/// 判断主工具栏「批量卸载 (N)」按钮是否可点击。
pub fn batch_button_enabled(busy: bool, checked_count: usize) -> bool {
    !busy && checked_count > 0
}

/// 供 `DetailsDrawer` 展示安装器指纹与静默卸载支持情况的结构化信息。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InstallerDetailInfo {
    /// 识别到的安装器指纹分类。
    pub kind: InstallerKind,
    /// 面向详情面板展示的完整简体中文类型名称。
    pub label: String,
    /// 简短徽章文案（如 `MSI` / `NSIS` / `Inno Setup` / `未知`）。
    pub short_label: String,
    /// 是否支持静默卸载（受保护系统 UWP 与无 `QuietUninstallString` 的 `Unknown` 返回 `false`）。
    pub supports_silent: bool,
    /// 若支持静默卸载，返回拟执行的静默命令行预览；否则为空串。
    pub silent_command_preview: String,
    /// 解释静默能力或交互锁定原因的简体中文说明。
    pub note: String,
}

/// 识别单款软件的安装器类型并生成供 `DetailsDrawer` 使用的详情摘要。
pub fn detect_app_installer_info(app: &InstalledApp) -> InstallerDetailInfo {
    if app.source_kind == SourceKind::Uwp {
        let protected = app.flags.contains(AppFlags::SYSTEM_COMPONENT);
        let note = if protected {
            "受保护系统 UWP 组件，不支持批量静默移除".to_owned()
        } else {
            "Windows 商店 / MSIX 应用，支持通过 PackageManager 静默移除".to_owned()
        };
        return InstallerDetailInfo {
            kind: InstallerKind::Unknown,
            label: "Windows 商店 (MSIX / UWP)".to_owned(),
            short_label: "UWP".to_owned(),
            supports_silent: !protected && !app.package_id.trim().is_empty(),
            silent_command_preview: String::new(),
            note,
        };
    }

    let kind = detect(app);
    let silent_spec = silent_command(app, kind);
    let supports_silent = silent_spec.is_some();
    let silent_command_preview = silent_spec
        .as_ref()
        .map(|s| s.format_command_line())
        .unwrap_or_default();

    let note = match (kind, &silent_spec) {
        (InstallerKind::Nsis, Some(spec)) if spec.residual_uninstaller.is_some() => {
            "支持静默卸载；执行 NSIS `/S _?=` 后将自动把遗留卸载程序加入残留清理候选".to_owned()
        }
        (InstallerKind::Unknown, Some(_)) => {
            "安装器类型未知，但注册表提供了 QuietUninstallString，可按其参数静默卸载".to_owned()
        }
        (InstallerKind::Unknown, None) => {
            "未检测到已知安装器特征且无 QuietUninstallString，批量卸载将强制使用交互模式".to_owned()
        }
        (_, Some(_)) => "已识别安装器指纹，支持无交互静默卸载".to_owned(),
        (_, None) => {
            "已识别安装器类型，但当前卸载命令缺少可用静默参数，将回退为交互模式".to_owned()
        }
    };

    InstallerDetailInfo {
        kind,
        label: kind.label().to_owned(),
        short_label: kind.short_label().to_owned(),
        supports_silent,
        silent_command_preview,
        note,
    }
}

/// 对应 `batch_queue_dialog.slint` 中 `BatchQueueItemUi` 的纯 Rust 视图数据。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BatchQueueItemView {
    /// 队列唯一 ID。
    pub item_id: String,
    /// 软件展示名称。
    pub app_name: String,
    /// 软件版本。
    pub version: String,
    /// 安装器短标签。
    pub installer_kind_label: String,
    /// 安装器完整中文描述。
    pub installer_kind_full: String,
    /// 是否支持静默模式。
    pub can_silent: bool,
    /// 当前是否处于静默模式。
    pub is_silent: bool,
    /// 模式展示标签（`"静默"` / `"交互"` / `"仅交互 (锁定)"`）。
    pub mode_label: String,
    /// 当 `can_silent == false` 时，说明仅交互锁定的中文原因。
    pub mode_locked_reason: String,
    /// 状态码（`0=等待, 1=进行中, 2=成功, 3=需要重启, 4=失败, 5=已跳过`）。
    pub status_code: i32,
    /// 状态中文标签。
    pub status_label: String,
    /// 实时状态明细文案（交互模式运行中为 `"请在弹出的卸载窗口中完成操作"`）。
    pub status_detail: String,
    /// 退出码展示文本（如 `"退出码 0"`）。
    pub exit_code_text: String,
    /// 当前是否允许在 UI 中切换「静默 / 交互」。
    pub can_toggle_mode: bool,
}

impl BatchQueueItemView {
    /// 从核心层 [`BatchQueueItem`] 构造 UI 行视图。
    pub fn from_item(item: &BatchQueueItem) -> Self {
        let is_silent = item.mode == BatchUninstallMode::Silent;
        let mode_locked_reason = if !item.can_silent {
            if item.app.source_kind == SourceKind::Uwp {
                "受保护系统 UWP 组件不支持静默批量移除".to_owned()
            } else if item.installer_kind == InstallerKind::Unknown {
                "未知安装器未提供静默参数，强制仅允许交互卸载".to_owned()
            } else {
                format!(
                    "{} 未提供可用静默参数，强制仅允许交互卸载",
                    item.installer_kind.short_label()
                )
            }
        } else {
            String::new()
        };

        let mode_label = if !item.can_silent {
            "仅交互 (锁定)".to_owned()
        } else {
            item.mode.label().to_owned()
        };

        let (installer_kind_label, installer_kind_full) = if item.app.source_kind == SourceKind::Uwp
        {
            ("UWP".to_owned(), "Windows 商店 (MSIX / UWP)".to_owned())
        } else {
            (
                item.installer_kind.short_label().to_owned(),
                item.installer_kind.label().to_owned(),
            )
        };

        Self {
            item_id: item.item_id.clone(),
            app_name: item.app.display_name().to_owned(),
            version: item.app.version.clone(),
            installer_kind_label,
            installer_kind_full,
            can_silent: item.can_silent,
            is_silent,
            mode_label,
            mode_locked_reason,
            status_code: batch_status_code(item.status),
            status_label: item.status.label().to_owned(),
            status_detail: item.status_detail.clone(),
            exit_code_text: item
                .exit_code
                .map(|code| format!("退出码 {code}"))
                .unwrap_or_default(),
            can_toggle_mode: item.can_silent && item.status == BatchItemStatus::Pending,
        }
    }
}

/// 对应 `batch_queue_dialog.slint` 中 `BatchLeftoverGroupUi` 的纯 Rust 视图数据。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BatchLeftoverGroupView {
    /// 对应队列条目 ID。
    pub item_id: String,
    /// 软件名称。
    pub app_name: String,
    /// 安装器短标签。
    pub installer_kind_label: String,
    /// 卸载结果状态标签（`"成功"` / `"需要重启"`）。
    pub uninstall_status_label: String,
    /// 高置信程序残留数量。
    pub high_count: i32,
    /// 个人数据条目数量。
    pub personal_count: i32,
    /// 中置信疑似条目数量。
    pub medium_count: i32,
    /// 低置信条目数量。
    pub low_count: i32,
    /// 安全策略已阻止条目数量。
    pub blocked_count: i32,
    /// 该软件扫描到的总条目数。
    pub total_count: i32,
    /// 当前勾选准备清理的条目数。
    pub selected_count: i32,
    /// 当前勾选条目的预计释放体积文本。
    pub selected_size_text: String,
    /// 扫描期间产生的权限或目录跳过提示。
    pub skipped_note: String,
    /// 每软件独立事务的计划/结果说明。
    pub tx_status_text: String,
}

/// 对应 `leftover_dialog.slint` 中 `LeftoverRowUi` 的纯 Rust 视图数据。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BatchLeftoverRowView {
    /// 条目 ID。
    pub id: String,
    /// 资源类别中文标签（目录 / 文件 / 快捷方式 / 注册表键 / 注册表值）。
    pub kind_label: String,
    /// 磁盘路径或注册表路径。
    pub location: String,
    /// 格式化体积文本。
    pub size_text: String,
    /// 证据首条摘要。
    pub evidence_summary: String,
    /// 完整证据拼接。
    pub evidence_full: String,
    /// 安全分组编号（0..=4）。
    pub group: i32,
    /// 当前是否勾选。
    pub checked: bool,
    /// 是否被安全策略阻断。
    pub blocked: bool,
    /// 阻断原因（未阻断时为空）。
    pub reason: String,
}

impl BatchLeftoverRowView {
    /// 从核心层 [`EvaluatedItem`]、分组编号与当前勾选状态构造行视图。
    pub fn from_evaluated(entry: &EvaluatedItem, group_idx: i32, checked: bool) -> Self {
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

        let size_text = if entry.item.size_bytes == 0
            && !matches!(
                entry.item.kind,
                LeftoverKind::File | LeftoverKind::Dir | LeftoverKind::Shortcut
            ) {
            String::new()
        } else {
            format_bytes_human(entry.item.size_bytes)
        };

        Self {
            id: entry.item.id.clone(),
            kind_label: entry.item.kind.label().to_owned(),
            location: entry.item.location.display_path(),
            size_text,
            evidence_summary,
            evidence_full,
            group: group_idx,
            checked: !blocked && checked,
            blocked,
            reason,
        }
    }
}

/// 绑定到 `BatchQueueDialog` 的完整状态快照。
#[derive(Debug, Clone, Default)]
pub struct BatchQueueDialogSnapshot {
    /// 当前活动页签：`0 = 队列进度`, `1 = 分软件残留合并确认`。
    pub active_phase: i32,
    /// 队列是否已开始过。
    pub queue_started: bool,
    /// 队列是否正在运行中。
    pub queue_running: bool,
    /// 队列及残留汇总是否全部结束。
    pub queue_finished: bool,
    /// 是否正处于队列结束后的残留扫描阶段。
    pub scanning_leftovers: bool,
    /// 是否正在执行批量隔离区清理。
    pub cleanup_running: bool,
    /// 批量隔离区清理是否已执行完成。
    pub cleanup_finished: bool,
    /// 当前是否允许触发「跳过当前」。
    pub can_skip_current: bool,
    /// 是否已请求「取消剩余」。
    pub cancel_requested: bool,
    /// 队列汇总文本（各状态计数）。
    pub queue_summary_text: String,
    /// 交互模式高亮提示文案（存在交互运行项时为 `"「软件名」：请在弹出的卸载窗口中完成操作"`）。
    pub interactive_prompt: String,
    /// MSI 全局锁等待 / 1618 重试提示文案。
    pub msi_wait_message: String,
    /// 残留合并确认顶部摘要文案。
    pub leftover_summary_text: String,
    /// 每软件独立事务说明文案。
    pub transaction_notice_text: String,
    /// 底部状态栏反馈信息。
    pub status_message: String,
    /// 队列清单行视图。
    pub queue_items: Vec<BatchQueueItemView>,
    /// 分软件残留合并统计分组列表。
    pub leftover_groups: Vec<BatchLeftoverGroupView>,
    /// 当前右侧展开查看的软件分组 ID。
    pub active_leftover_group_id: String,
    /// 当前右侧展开查看的软件分组标题。
    pub active_leftover_group_title: String,
    /// 右侧高置信程序残留列表。
    pub active_high_rows: Vec<BatchLeftoverRowView>,
    /// 右侧个人数据列表。
    pub active_personal_rows: Vec<BatchLeftoverRowView>,
    /// 右侧中置信疑似列表。
    pub active_medium_rows: Vec<BatchLeftoverRowView>,
    /// 右侧低置信列表。
    pub active_low_rows: Vec<BatchLeftoverRowView>,
    /// 右侧安全阻止列表。
    pub active_blocked_rows: Vec<BatchLeftoverRowView>,
    /// 全部软件合计已勾选清理的残留条目数。
    pub total_selected_leftovers: i32,
    /// 全部软件合计已勾选清理的预计释放体积文本。
    pub total_selected_size_text: String,
    /// 至少勾选了 1 条残留并将触发独立事务的软件数。
    pub selected_apps_for_cleanup: i32,
}

/// 批量卸载队列与分软件残留合并确认状态控制器。
#[derive(Debug)]
pub struct BatchQueueController {
    control: Arc<BatchQueueControl>,
    all_installed_apps: Vec<InstalledApp>,
    active_phase: i32,
    queue_started: bool,
    queue_running: bool,
    queue_finished: bool,
    scanning_leftovers: bool,
    cleanup_running: bool,
    cleanup_finished: bool,
    interactive_prompt: String,
    msi_wait_message: String,
    status_message: String,
    leftover_groups: Vec<BatchAppLeftovers>,
    selected_leftovers_by_group: HashMap<String, HashSet<String>>,
    active_leftover_group_id: String,
    cleanup_outcomes: HashMap<String, BatchAppCleanupOutcome>,
}

impl BatchQueueController {
    /// 根据用户勾选的软件列表及全量已安装软件列表构造控制器。
    pub fn from_apps(apps: Vec<InstalledApp>, all_installed_apps: Vec<InstalledApp>) -> Self {
        let items: Vec<BatchQueueItem> = apps
            .into_iter()
            .enumerate()
            .map(|(i, app)| BatchQueueItem::from_app(format!("batch_{i}"), app))
            .collect();
        let control = BatchQueueControl::new(items);
        Self::from_control(control, all_installed_apps)
    }

    /// 使用外部构建好的 [`BatchQueueControl`] 构造控制器（便于单测或自定义预置队列）。
    pub fn from_control(
        control: Arc<BatchQueueControl>,
        all_installed_apps: Vec<InstalledApp>,
    ) -> Self {
        let count = control.items_snapshot().len();
        Self {
            control,
            all_installed_apps,
            active_phase: 0,
            queue_started: false,
            queue_running: false,
            queue_finished: false,
            scanning_leftovers: false,
            cleanup_running: false,
            cleanup_finished: false,
            interactive_prompt: String::new(),
            msi_wait_message: String::new(),
            status_message: if count == 0 {
                "当前未选择任何软件".to_owned()
            } else {
                format!("已就绪：共 {count} 款软件待批量卸载，可按需调整静默/交互模式后开始")
            },
            leftover_groups: Vec::new(),
            selected_leftovers_by_group: HashMap::new(),
            active_leftover_group_id: String::new(),
            cleanup_outcomes: HashMap::new(),
        }
    }

    /// 获取底层共享控制句柄（传给 [`spawn_batch_queue_task`]）。
    pub fn control(&self) -> Arc<BatchQueueControl> {
        Arc::clone(&self.control)
    }

    /// 获取完整已安装软件快照引用（用于构造 [`BatchQueueConfig::all_installed_apps`]）。
    pub fn all_installed_apps(&self) -> &[InstalledApp] {
        &self.all_installed_apps
    }

    /// 获取当前已扫描到的分软件残留分组切片（供发起每软件独立事务清理）。
    pub fn leftover_groups(&self) -> &[BatchAppLeftovers] {
        &self.leftover_groups
    }

    /// 切换指定队列条目的「静默 / 交互」模式（`Unknown` 仅交互锁定时返回 `Err`）。
    pub fn set_item_silent_mode(
        &mut self,
        item_id: &str,
        silent: bool,
    ) -> Result<BatchQueueDialogSnapshot, String> {
        let mode = if silent {
            BatchUninstallMode::Silent
        } else {
            BatchUninstallMode::Interactive
        };
        match self.control.set_item_mode(item_id, mode) {
            Ok(updated) => {
                self.status_message = format!(
                    "已将「{}」设置为{}模式",
                    updated.app.display_name(),
                    updated.mode.label()
                );
                Ok(self.snapshot())
            }
            Err(err) => {
                self.status_message = err.clone();
                Err(err)
            }
        }
    }

    /// 标记队列已启动（UI 点击「开始批量卸载」后调用，避免重复触发）。
    pub fn mark_queue_started(&mut self) -> BatchQueueDialogSnapshot {
        self.queue_started = true;
        self.queue_running = true;
        self.queue_finished = false;
        self.scanning_leftovers = false;
        self.active_phase = 0;
        self.interactive_prompt.clear();
        self.msi_wait_message.clear();
        self.status_message = "正在启动批量串行卸载队列…".to_owned();
        self.snapshot()
    }

    /// 消费来自后台队列执行线程的一条 [`BatchQueueEvent`] 并刷新视图快照。
    pub fn apply_queue_event(&mut self, event: BatchQueueEvent) -> BatchQueueDialogSnapshot {
        match event {
            BatchQueueEvent::QueueStarted { total } => {
                self.queue_started = true;
                self.queue_running = true;
                self.queue_finished = false;
                self.scanning_leftovers = false;
                self.active_phase = 0;
                self.interactive_prompt.clear();
                self.msi_wait_message.clear();
                self.status_message = format!("批量卸载已开始：共 {total} 款软件串行排队执行…");
            }
            BatchQueueEvent::ItemUpdated { index, total, item } => {
                if item.status == BatchItemStatus::Running {
                    if item.mode == BatchUninstallMode::Interactive
                        && item.status_detail == INTERACTIVE_UNINSTALL_PROMPT
                    {
                        self.interactive_prompt = format!(
                            "「{}」：{INTERACTIVE_UNINSTALL_PROMPT}",
                            item.app.display_name()
                        );
                    }
                } else {
                    self.interactive_prompt.clear();
                    self.msi_wait_message.clear();
                }
                self.status_message = format!(
                    "队列进度 ({}/{}): {} [{}] — {}",
                    index + 1,
                    total,
                    item.app.display_name(),
                    item.status.label(),
                    item.status_detail
                );
            }
            BatchQueueEvent::InteractivePrompt {
                app_name, message, ..
            } => {
                self.msi_wait_message.clear();
                self.interactive_prompt = format!("「{app_name}」：{message}");
                self.status_message = self.interactive_prompt.clone();
            }
            BatchQueueEvent::MsiWaiting {
                app_name, message, ..
            } => {
                self.msi_wait_message = format!("「{app_name}」：{message}");
                self.status_message = self.msi_wait_message.clone();
            }
            BatchQueueEvent::ScanningLeftovers {
                index,
                total,
                app_name,
                ..
            } => {
                self.scanning_leftovers = true;
                self.interactive_prompt.clear();
                self.msi_wait_message.clear();
                self.status_message = format!(
                    "卸载队列已完成，正在扫描残留 ({}/{}): {app_name}…",
                    index + 1,
                    total
                );
            }
            BatchQueueEvent::QueueCompleted { report } => {
                self.apply_completed_report(report);
            }
        }
        self.snapshot()
    }

    fn apply_completed_report(&mut self, report: BatchQueueReport) {
        self.queue_running = false;
        self.queue_finished = true;
        self.scanning_leftovers = false;
        self.interactive_prompt.clear();
        self.msi_wait_message.clear();
        self.cleanup_outcomes.clear();
        self.cleanup_finished = false;
        self.cleanup_running = false;

        self.selected_leftovers_by_group.clear();
        for group in &report.leftover_groups {
            let mut default_ids = HashSet::new();
            for entry in &group.evaluated.items {
                // 铁律：个人数据默认绝对不勾选，仅 default_checked && allowed 才默认入列
                if entry.verdict.allowed && entry.verdict.default_checked {
                    default_ids.insert(entry.item.id.clone());
                }
            }
            self.selected_leftovers_by_group
                .insert(group.item_id.clone(), default_ids);
        }

        self.active_leftover_group_id = report
            .leftover_groups
            .first()
            .map(|g| g.item_id.clone())
            .unwrap_or_default();
        self.active_phase = if report.leftover_groups.is_empty() {
            0
        } else {
            1
        };

        let succeeded_cnt = report
            .items
            .iter()
            .filter(|i| i.status == BatchItemStatus::Succeeded)
            .count();
        let reboot_cnt = report
            .items
            .iter()
            .filter(|i| i.status == BatchItemStatus::RebootRequired)
            .count();
        let failed_cnt = report
            .items
            .iter()
            .filter(|i| i.status == BatchItemStatus::Failed)
            .count();
        let skipped_cnt = report
            .items
            .iter()
            .filter(|i| i.status == BatchItemStatus::Skipped)
            .count();

        self.status_message = if report.leftover_groups.is_empty() {
            format!(
                "批量队列结束（用时 {:.1}s）：成功 {succeeded_cnt} · 需要重启 {reboot_cnt} · 失败 {failed_cnt} · 已跳过 {skipped_cnt}",
                report.elapsed.as_secs_f64()
            )
        } else {
            format!(
                "批量卸载完成（成功 {succeeded_cnt} · 需要重启 {reboot_cnt} · 失败 {failed_cnt} · 已跳过 {skipped_cnt}），请复核 {} 款软件的残留汇总并一次确认清理",
                report.leftover_groups.len()
            )
        };
        self.leftover_groups = report.leftover_groups;
    }

    /// 触发「跳过当前」：仅停止等待当前项并推进后续项，绝不强杀正在运行的卸载器。
    pub fn skip_current(&mut self) -> BatchQueueDialogSnapshot {
        self.control.skip_current();
        self.interactive_prompt.clear();
        self.msi_wait_message.clear();
        self.status_message = "已请求跳过当前卸载任务（运行中的原卸载器不会被强杀）".to_owned();
        self.snapshot()
    }

    /// 触发「取消剩余」：停止等待当前项并跳过所有尚未执行的后续项。
    pub fn cancel_remaining(&mut self) -> BatchQueueDialogSnapshot {
        self.control.cancel_remaining();
        self.interactive_prompt.clear();
        self.msi_wait_message.clear();
        self.status_message = "已请求取消剩余批量卸载任务".to_owned();
        self.snapshot()
    }

    /// 在队列列表（`0`）与分软件残留合并确认（`1`）之间切换视图页签。
    pub fn set_active_phase(&mut self, phase: i32) -> BatchQueueDialogSnapshot {
        self.active_phase = if phase == 1 && !self.leftover_groups.is_empty() {
            1
        } else {
            0
        };
        self.snapshot()
    }

    /// 在残留汇总确认页选择一款软件以展开其 5 分组残留明细。
    pub fn select_leftover_group(&mut self, group_item_id: &str) -> BatchQueueDialogSnapshot {
        if self
            .leftover_groups
            .iter()
            .any(|g| g.item_id == group_item_id)
        {
            self.active_leftover_group_id = group_item_id.to_owned();
        }
        self.snapshot()
    }

    /// 切换指定软件分组下某条残留项的勾选状态（已被安全策略阻断的条目禁止勾选）。
    pub fn toggle_leftover_item(
        &mut self,
        group_item_id: &str,
        leftover_id: &str,
        checked: bool,
    ) -> BatchQueueDialogSnapshot {
        let Some(group) = self
            .leftover_groups
            .iter()
            .find(|g| g.item_id == group_item_id)
        else {
            return self.snapshot();
        };
        let Some(entry) = group.evaluated.find_by_id(leftover_id) else {
            return self.snapshot();
        };
        if !entry.verdict.allowed {
            return self.snapshot();
        }

        let set = self
            .selected_leftovers_by_group
            .entry(group_item_id.to_owned())
            .or_default();
        if checked {
            set.insert(leftover_id.to_owned());
        } else {
            set.remove(leftover_id);
        }
        self.snapshot()
    }

    /// 对指定软件的某一安全分组执行全选/全不选（`0=高置信程序残留, 1=个人数据, 2=疑似, 3=低置信`）。
    pub fn toggle_leftover_group(
        &mut self,
        group_item_id: &str,
        safety_group_idx: i32,
        checked: bool,
    ) -> BatchQueueDialogSnapshot {
        let Some(group) = self
            .leftover_groups
            .iter()
            .find(|g| g.item_id == group_item_id)
        else {
            return self.snapshot();
        };
        let items: &[EvaluatedItem] = match safety_group_idx {
            0 => &group.evaluated.high_program_residue,
            1 => &group.evaluated.personal_data,
            2 => &group.evaluated.medium_suspected,
            3 => &group.evaluated.low_confidence,
            _ => return self.snapshot(),
        };

        let set = self
            .selected_leftovers_by_group
            .entry(group_item_id.to_owned())
            .or_default();
        for entry in items {
            if !entry.verdict.allowed {
                continue;
            }
            if checked {
                if !entry.verdict.danger_warning {
                    set.insert(entry.item.id.clone());
                }
            } else {
                set.remove(&entry.item.id);
            }
        }
        self.snapshot()
    }

    /// 根据当前全部软件的勾选状态生成提交给 [`execute_batch_leftover_cleanups`] 的清单。
    pub fn build_cleanup_selections(&self) -> Vec<BatchAppCleanupSelection> {
        self.leftover_groups
            .iter()
            .filter_map(|g| {
                let set = self.selected_leftovers_by_group.get(&g.item_id)?;
                if set.is_empty() {
                    return None;
                }
                let selected_item_ids: Vec<String> = g
                    .evaluated
                    .items
                    .iter()
                    .filter(|e| e.verdict.allowed && set.contains(&e.item.id))
                    .map(|e| e.item.id.clone())
                    .collect();
                if selected_item_ids.is_empty() {
                    None
                } else {
                    Some(BatchAppCleanupSelection {
                        item_id: g.item_id.clone(),
                        selected_item_ids,
                    })
                }
            })
            .collect()
    }

    /// 标记开始执行分软件独立事务清理。
    pub fn mark_cleanup_started(&mut self) -> BatchQueueDialogSnapshot {
        self.cleanup_running = true;
        self.cleanup_finished = false;
        self.status_message = "正在按软件逐一创建独立隔离区事务并清理勾选残留…".to_owned();
        self.snapshot()
    }

    /// 应用 [`execute_batch_leftover_cleanups`] 返回的每软件独立事务执行结果。
    pub fn apply_cleanup_outcomes(
        &mut self,
        outcomes: Vec<BatchAppCleanupOutcome>,
    ) -> BatchQueueDialogSnapshot {
        self.cleanup_running = false;
        self.cleanup_finished = true;
        self.cleanup_outcomes.clear();

        let mut ok_txs = 0usize;
        let mut fail_txs = 0usize;
        let mut total_freed: u64 = 0;

        for out in outcomes {
            match &out.result {
                Ok(rep) => {
                    ok_txs += 1;
                    total_freed = total_freed.saturating_add(rep.manifest.total_bytes_freed);
                }
                Err(_) => {
                    fail_txs += 1;
                }
            }
            self.cleanup_outcomes.insert(out.item_id.clone(), out);
        }

        self.status_message = if fail_txs == 0 {
            format!(
                "残留清理完成：共为 {ok_txs} 款软件分别创建独立隔离区事务，合计释放 {}",
                format_bytes_human(total_freed)
            )
        } else {
            format!(
                "残留清理完成：{ok_txs} 款软件已创建独立事务（释放 {}），{fail_txs} 款软件清理失败",
                format_bytes_human(total_freed)
            )
        };
        self.snapshot()
    }

    /// 生成供 `BatchQueueDialog` 绑定的完整不可变视图快照。
    pub fn snapshot(&self) -> BatchQueueDialogSnapshot {
        let raw_items = self.control.items_snapshot();
        let queue_items: Vec<BatchQueueItemView> = raw_items
            .iter()
            .map(BatchQueueItemView::from_item)
            .collect();

        let total = raw_items.len();
        let pending_cnt = raw_items
            .iter()
            .filter(|i| i.status == BatchItemStatus::Pending)
            .count();
        let running_cnt = raw_items
            .iter()
            .filter(|i| i.status == BatchItemStatus::Running)
            .count();
        let ok_cnt = raw_items
            .iter()
            .filter(|i| i.status == BatchItemStatus::Succeeded)
            .count();
        let reboot_cnt = raw_items
            .iter()
            .filter(|i| i.status == BatchItemStatus::RebootRequired)
            .count();
        let fail_cnt = raw_items
            .iter()
            .filter(|i| i.status == BatchItemStatus::Failed)
            .count();
        let skip_cnt = raw_items
            .iter()
            .filter(|i| i.status == BatchItemStatus::Skipped)
            .count();

        let queue_summary_text = format!(
            "共 {total} 项 · 等待 {pending_cnt} · 进行中 {running_cnt} · 成功 {ok_cnt} · 需要重启 {reboot_cnt} · 失败 {fail_cnt} · 已跳过 {skip_cnt}"
        );

        let mut total_selected_leftovers = 0i32;
        let mut total_selected_bytes = 0u64;
        let mut selected_apps_for_cleanup = 0i32;
        let mut total_personal_count = 0usize;

        let mut leftover_groups = Vec::with_capacity(self.leftover_groups.len());
        for group in &self.leftover_groups {
            let empty_set = HashSet::new();
            let selected_set = self
                .selected_leftovers_by_group
                .get(&group.item_id)
                .unwrap_or(&empty_set);

            let mut grp_selected_count = 0i32;
            let mut grp_selected_bytes = 0u64;
            for entry in &group.evaluated.items {
                if entry.verdict.allowed && selected_set.contains(&entry.item.id) {
                    grp_selected_count += 1;
                    grp_selected_bytes = grp_selected_bytes.saturating_add(entry.item.size_bytes);
                }
            }

            if grp_selected_count > 0 {
                selected_apps_for_cleanup += 1;
            }
            total_selected_leftovers += grp_selected_count;
            total_selected_bytes = total_selected_bytes.saturating_add(grp_selected_bytes);
            total_personal_count += group.evaluated.personal_data.len();

            let tx_status_text = if let Some(outcome) = self.cleanup_outcomes.get(&group.item_id) {
                match &outcome.result {
                    Ok(rep) => format!(
                        "已创建独立事务 {}（成功 {} 项，失败 {} 项，释放 {}）",
                        rep.manifest.tx_id,
                        rep.succeeded_count,
                        rep.failed_count,
                        format_bytes_human(rep.manifest.total_bytes_freed)
                    ),
                    Err(err) => format!("事务创建/清理失败：{err}"),
                }
            } else if grp_selected_count > 0 {
                format!("确认后将独立生成 1 笔隔离事务（已选 {grp_selected_count} 项）")
            } else {
                "当前未勾选条目，不会创建清理事务".to_owned()
            };

            let installer_kind_label = if group.app.source_kind == SourceKind::Uwp {
                "UWP".to_owned()
            } else {
                group.installer_kind.short_label().to_owned()
            };

            leftover_groups.push(BatchLeftoverGroupView {
                item_id: group.item_id.clone(),
                app_name: group.app.display_name().to_owned(),
                installer_kind_label,
                uninstall_status_label: group.uninstall_status.label().to_owned(),
                high_count: group.evaluated.high_program_residue.len() as i32,
                personal_count: group.evaluated.personal_data.len() as i32,
                medium_count: group.evaluated.medium_suspected.len() as i32,
                low_count: group.evaluated.low_confidence.len() as i32,
                blocked_count: group.evaluated.blocked.len() as i32,
                total_count: group.evaluated.items.len() as i32,
                selected_count: grp_selected_count,
                selected_size_text: format_bytes_human(grp_selected_bytes),
                skipped_note: group.skipped_reasons.join("；"),
                tx_status_text,
            });
        }

        let leftover_summary_text = if self.leftover_groups.is_empty() {
            String::new()
        } else {
            format!(
                "已合并扫描 {} 款成功卸载软件的残留：当前合计选中 {} 项（约 {}），涉及 {} 款软件；其中 🛡️ 个人数据共 {} 项（默认保护不勾选）",
                self.leftover_groups.len(),
                total_selected_leftovers,
                format_bytes_human(total_selected_bytes),
                selected_apps_for_cleanup,
                total_personal_count
            )
        };

        let active_group = self
            .leftover_groups
            .iter()
            .find(|g| g.item_id == self.active_leftover_group_id)
            .or_else(|| self.leftover_groups.first());

        let (
            active_leftover_group_id,
            active_leftover_group_title,
            active_high_rows,
            active_personal_rows,
            active_medium_rows,
            active_low_rows,
            active_blocked_rows,
        ) = match active_group {
            Some(grp) => {
                let empty_set = HashSet::new();
                let sel = self
                    .selected_leftovers_by_group
                    .get(&grp.item_id)
                    .unwrap_or(&empty_set);
                let title = format!(
                    "{} — 卸载状态：{} · 扫描用时 {:.1} ms（共 {} 项）",
                    grp.app.display_name(),
                    grp.uninstall_status.label(),
                    grp.scan_elapsed.as_secs_f64() * 1000.0,
                    grp.evaluated.items.len()
                );
                (
                    grp.item_id.clone(),
                    title,
                    build_group_rows(&grp.evaluated.high_program_residue, 0, sel),
                    build_group_rows(&grp.evaluated.personal_data, 1, sel),
                    build_group_rows(&grp.evaluated.medium_suspected, 2, sel),
                    build_group_rows(&grp.evaluated.low_confidence, 3, sel),
                    build_group_rows(&grp.evaluated.blocked, 4, sel),
                )
            }
            None => (
                String::new(),
                String::new(),
                Vec::new(),
                Vec::new(),
                Vec::new(),
                Vec::new(),
                Vec::new(),
            ),
        };

        BatchQueueDialogSnapshot {
            active_phase: self.active_phase,
            queue_started: self.queue_started,
            queue_running: self.queue_running,
            queue_finished: self.queue_finished,
            scanning_leftovers: self.scanning_leftovers,
            cleanup_running: self.cleanup_running,
            cleanup_finished: self.cleanup_finished,
            can_skip_current: self.queue_running && !self.scanning_leftovers,
            cancel_requested: self.control.is_cancel_remaining(),
            queue_summary_text,
            interactive_prompt: self.interactive_prompt.clone(),
            msi_wait_message: self.msi_wait_message.clone(),
            leftover_summary_text,
            transaction_notice_text: "确认统一清理后，系统将为每款勾选残留的软件分别创建一条独立的事务隔离区记录（TxManifest），便于后续在撤销中心按软件单独还原。".to_owned(),
            status_message: self.status_message.clone(),
            queue_items,
            leftover_groups,
            active_leftover_group_id,
            active_leftover_group_title,
            active_high_rows,
            active_personal_rows,
            active_medium_rows,
            active_low_rows,
            active_blocked_rows,
            total_selected_leftovers,
            total_selected_size_text: format_bytes_human(total_selected_bytes),
            selected_apps_for_cleanup,
        }
    }
}

/// 在后台线程运行批量串行卸载队列，实时推送 [`BatchQueueEvent`] 并在完成后回调 `on_done`。
pub fn spawn_batch_queue_task<E, D>(
    control: Arc<BatchQueueControl>,
    config: BatchQueueConfig,
    client: Option<Arc<ElevatedClient>>,
    mut on_event: E,
    on_done: D,
) where
    E: FnMut(BatchQueueEvent) + Send + 'static,
    D: FnOnce(BatchQueueReport) + Send + 'static,
{
    let _ = thread::Builder::new()
        .name("fu-batch-queue".to_owned())
        .spawn(move || {
            let report = run_batch_queue(&control, &config, client.as_deref(), None, |ev| {
                on_event(ev);
            });
            on_done(report);
        });
}

/// 在后台线程按软件独立执行批量残留隔离区清理事务，完成后回调 `on_done`。
pub fn spawn_batch_cleanup_task<D>(
    groups: Vec<BatchAppLeftovers>,
    selections: Vec<BatchAppCleanupSelection>,
    cleanup_opts: CleanupOptions,
    client: Option<Arc<ElevatedClient>>,
    on_done: D,
) where
    D: FnOnce(Vec<BatchAppCleanupOutcome>) + Send + 'static,
{
    let _ = thread::Builder::new()
        .name("fu-batch-cleanup".to_owned())
        .spawn(move || {
            let outcomes = execute_batch_leftover_cleanups(
                &groups,
                &selections,
                &cleanup_opts,
                client.as_deref(),
            );
            on_done(outcomes);
        });
}

/// 将核心层 [`BatchItemStatus`] 映射为 Slint UI 使用的整数状态码（`0..=5`）。
pub fn batch_status_code(status: BatchItemStatus) -> i32 {
    match status {
        BatchItemStatus::Pending => 0,
        BatchItemStatus::Running => 1,
        BatchItemStatus::Succeeded => 2,
        BatchItemStatus::RebootRequired => 3,
        BatchItemStatus::Failed => 4,
        BatchItemStatus::Skipped => 5,
    }
}

fn build_group_rows(
    entries: &[EvaluatedItem],
    group_idx: i32,
    selected_ids: &HashSet<String>,
) -> Vec<BatchLeftoverRowView> {
    entries
        .iter()
        .map(|entry| {
            let checked = selected_ids.contains(&entry.item.id);
            BatchLeftoverRowView::from_evaluated(entry, group_idx, checked)
        })
        .collect()
}
