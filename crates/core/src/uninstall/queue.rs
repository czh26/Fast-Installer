//! 批量串行静默/交互卸载队列引擎（P2-1）。
//!
//! # 核心流程（对应 PLAN.md 第四章 4.2）
//! 1. **逐项识别与模式约束**：借助 [`detector::detect`] 识别每款软件的安装器类型，
//!    优先通过 [`detector::silent_command`] 构造静默卸载命令；对于未提供 `QuietUninstallString`
//!    的 [`InstallerKind::Unknown`] 安装器，强制锁定仅允许交互卸载（严禁盲传 `/S`）。
//! 2. **严格串行队列调度**：
//!    - 占用预检（`unlock::find_lockers`）：支持自定义回调或预设策略处理占用进程（系统关键进程永不强杀）；
//!    - MSI 互斥锁协同：执行 MSI 任务前等待 `Global\_MSIExecute` 释放（带超时与取消检查）；
//!      若遇退出码 `1618`（`ERROR_INSTALL_ALREADY_RUNNING`）或 `MsiBusy`，自动退避等待后重试一次；
//!    - 退出码映射：`3010` / `1641` 标记为「需要重启」并视为卸载成功；
//!    - 交互模式发出清晰状态文案 [`INTERACTIVE_UNINSTALL_PROMPT`]（`"请在弹出的卸载窗口中完成操作"`）；
//!    - 基于 Windows Job Object 等待完整进程树归零（支持「跳过当前」与「取消剩余」，绝不误杀运行中卸载器）。
//! 3. **汇总分软件残留扫描与逐软件独立事务清理**：
//!    - 队列完成后，针对每个「成功 / 需要重启」的软件分别调用 `leftovers::scan_leftovers` 与 `safety::evaluate_leftovers`
//!      （含对 NSIS `_?=` 模式遗留 `uninst.exe` 本体的兜底扫描）；
//!    - 汇总输出按软件分组的 [`BatchAppLeftovers`] 供合并确认弹窗展示；
//!    - 用户确认后调用 [`execute_batch_leftover_cleanups`]，为**每款软件单独开启一个 `quarantine` 事务**，便于在撤销中心按软件独立回滚。

use std::collections::HashMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};

use crate::ipc::ElevatedClient;
use crate::leftovers::{ScanContext, ScanReport, scan_leftovers};
use crate::model::{
    AppFlags, Confidence, DataNature, Evidence, InstalledApp, LeftoverItem, LeftoverKind,
    LeftoverLocation, SourceKind,
};
use crate::quarantine::{CleanupOptions, TxReport, execute_cleanup};
use crate::safety::{
    CoreWhitelist, EvaluatedItem, EvaluatedLeftovers, SafetyContext, evaluate_leftovers,
};
use crate::sources::uninstall_uwp_package;
use crate::sources::uwp::is_protected_uwp_package_name;
use crate::uninstall::detector::{InstallerKind, detect, silent_command};
use crate::uninstall::runner::{
    CommandSpec, IPC_ERR_CODE_MSI_BUSY, RunOptions, RunOutcome, UninstallCompletionStatus,
    UninstallError, is_msi_command, is_msi_installer_busy, run_and_wait_tree, sleep_interruptible,
};
use crate::unlock::{Locker, find_lockers, shutdown_lockers};

/// 交互式卸载向导激活时向 UI 发出的标准提示文案。
pub const INTERACTIVE_UNINSTALL_PROMPT: &str = "请在弹出的卸载窗口中完成操作";

/// Windows Installer 退出码：成功。
pub const MSI_EXIT_SUCCESS: u32 = 0;
/// Windows Installer 退出码：成功，但需要重启完成文件替换（`ERROR_SUCCESS_REBOOT_REQUIRED`）。
pub const MSI_EXIT_REBOOT_REQUIRED: u32 = 3010;
/// Windows Installer 退出码：成功，已发起重启（`ERROR_SUCCESS_REBOOT_INITIATED`）。
pub const MSI_EXIT_REBOOT_INITIATED: u32 = 1641;
/// Windows Installer 退出码：另一项安装正在进行中（`ERROR_INSTALL_ALREADY_RUNNING`）。
pub const MSI_EXIT_ALREADY_RUNNING: u32 = IPC_ERR_CODE_MSI_BUSY;
/// Windows Installer 退出码：用户取消了安装向导（`ERROR_INSTALL_USEREXIT`）。
pub const MSI_EXIT_USER_CANCELLED: u32 = 1602;

const DEFAULT_MSI_MUTEX_WAIT_TIMEOUT: Duration = Duration::from_secs(60);
const DEFAULT_MSI_MUTEX_POLL_INTERVAL: Duration = Duration::from_millis(150);
const DEFAULT_MSI_1618_RETRY_BACKOFF: Duration = Duration::from_secs(2);

/// 单个队列项的卸载执行模式。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum BatchUninstallMode {
    /// 静默卸载（不弹窗或极简无交互卸载）。
    Silent,
    /// 交互卸载（弹出原安装器窗口，由用户手动完成）。
    Interactive,
}

impl BatchUninstallMode {
    /// 返回简体中文模式标签。
    pub fn label(self) -> &'static str {
        match self {
            BatchUninstallMode::Silent => "静默",
            BatchUninstallMode::Interactive => "交互",
        }
    }
}

/// 批量卸载队列中单条项目的执行状态。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum BatchItemStatus {
    /// 等待排队执行。
    Pending,
    /// 正在执行中（占用预检 / 等待 MSI 互斥量 / 等待进程树退出）。
    Running,
    /// 卸载成功完成。
    Succeeded,
    /// 卸载成功完成，但返回 `3010` / `1641`（需要重启系统生效，视为卸载成功）。
    RebootRequired,
    /// 卸载失败或用户在交互向导中取消。
    Failed,
    /// 已被用户跳过或因「取消剩余」跳过。
    Skipped,
}

impl BatchItemStatus {
    /// 返回简体中文状态文案（严格对齐界面标签）。
    pub fn label(self) -> &'static str {
        match self {
            BatchItemStatus::Pending => "等待",
            BatchItemStatus::Running => "进行中",
            BatchItemStatus::Succeeded => "成功",
            BatchItemStatus::RebootRequired => "需要重启",
            BatchItemStatus::Failed => "失败",
            BatchItemStatus::Skipped => "已跳过",
        }
    }

    /// 是否视为卸载成功（`Succeeded` 与 `RebootRequired` 均纳入后续残留扫描）。
    pub fn is_uninstall_success(self) -> bool {
        matches!(
            self,
            BatchItemStatus::Succeeded | BatchItemStatus::RebootRequired
        )
    }

    /// 是否已到达终态。
    pub fn is_terminal(self) -> bool {
        !matches!(self, BatchItemStatus::Pending | BatchItemStatus::Running)
    }
}

/// 队列中的单个软件条目及其识别/模式/执行状态。
#[derive(Debug, Clone)]
pub struct BatchQueueItem {
    /// 队列内唯一 ID（如 `batch_0`）。
    pub item_id: String,
    /// 待卸载软件完整元数据。
    pub app: InstalledApp,
    /// 识别到的安装器类型。
    pub installer_kind: InstallerKind,
    /// 是否支持静默卸载（`Unknown` 无 `QuietUninstallString` 时强制为 `false`）。
    pub can_silent: bool,
    /// 当前选定的卸载模式（`can_silent == false` 时强制为 `Interactive`）。
    pub mode: BatchUninstallMode,
    /// 当前排队状态。
    pub status: BatchItemStatus,
    /// 面向 UI 展示的实时明细或引导提示（如 `"请在弹出的卸载窗口中完成操作"`）。
    pub status_detail: String,
    /// 子进程退出码（若已执行进程）。
    pub exit_code: Option<u32>,
    /// 本次执行中 NSIS `_?=` 保留在磁盘上的卸载器路径（若有）。
    pub residual_uninstaller: Option<PathBuf>,
    /// 失败或跳过原因说明。
    pub error_message: Option<String>,
}

fn protected_batch_uninstall_reason(app: &InstalledApp) -> Option<String> {
    if app.source_kind == SourceKind::Uwp
        && (app.flags.contains(AppFlags::SYSTEM_COMPONENT)
            || app.flags.contains(AppFlags::NO_REMOVE)
            || app.flags.contains(AppFlags::UPDATE_OR_HOTFIX)
            || is_protected_uwp_package_name(&app.package_id))
    {
        return Some("受保护系统 UWP 组件不支持批量卸载".to_owned());
    }
    if app.flags.contains(AppFlags::SYSTEM_COMPONENT)
        || app.flags.contains(AppFlags::NO_REMOVE)
        || app.flags.contains(AppFlags::UPDATE_OR_HOTFIX)
    {
        return Some("受保护系统组件、系统更新或不可移除条目不支持批量卸载".to_owned());
    }
    if let Some(hit) = CoreWhitelist::new_builtin().check_app_metadata(app) {
        return Some(format!("命中核心保护白名单，禁止批量卸载：{}", hit.reason));
    }
    None
}

impl BatchQueueItem {
    /// 基于已安装软件自动识别安装器类型并构建默认队列项。
    pub fn from_app(item_id: impl Into<String>, app: InstalledApp) -> Self {
        let kind = detect(&app);
        Self::from_app_with_kind(item_id, app, kind)
    }

    /// 使用显式指定的 [`InstallerKind`] 构建队列项（便于测试与上层复用已有识别缓存）。
    pub fn from_app_with_kind(
        item_id: impl Into<String>,
        app: InstalledApp,
        kind: InstallerKind,
    ) -> Self {
        let protected_reason = protected_batch_uninstall_reason(&app);
        let can_silent = if protected_reason.is_some() {
            false
        } else if app.source_kind == SourceKind::Uwp {
            true
        } else {
            silent_command(&app, kind).is_some()
        };
        let mode = if can_silent {
            BatchUninstallMode::Silent
        } else {
            BatchUninstallMode::Interactive
        };

        let (status, status_detail, error_message) = if let Some(reason) = protected_reason {
            (BatchItemStatus::Failed, reason.clone(), Some(reason))
        } else if can_silent {
            (
                BatchItemStatus::Pending,
                format!("已识别为 {}，准备静默卸载", kind.short_label()),
                None,
            )
        } else if kind == InstallerKind::Unknown {
            (
                BatchItemStatus::Pending,
                "未知安装器（未提供静默参数），仅允许交互卸载".to_owned(),
                None,
            )
        } else {
            (
                BatchItemStatus::Pending,
                format!(
                    "已识别为 {}（未提供静默参数），仅允许交互卸载",
                    kind.short_label()
                ),
                None,
            )
        };

        Self {
            item_id: item_id.into(),
            app,
            installer_kind: kind,
            can_silent,
            mode,
            status,
            status_detail,
            exit_code: None,
            residual_uninstaller: None,
            error_message,
        }
    }
}

/// 队列运行期进度与状态变更事件（供 UI 线程经事件循环或通道消费）。
#[derive(Debug, Clone)]
pub enum BatchQueueEvent {
    /// 批量队列开始执行。
    QueueStarted { total: usize },
    /// 正在切换单条目模式或刷新条目状态（对大结构体装箱以平衡事件枚举体积）。
    ItemUpdated {
        index: usize,
        total: usize,
        item: Box<BatchQueueItem>,
    },
    /// 交互式卸载窗口已弹出，提醒用户在窗口中完成操作。
    InteractivePrompt {
        index: usize,
        total: usize,
        item_id: String,
        app_name: String,
        message: String,
    },
    /// MSI 安装器正在等待 `Global\_MSIExecute` 互斥量释放或处于 1618 退避重试中。
    MsiWaiting {
        index: usize,
        total: usize,
        item_id: String,
        app_name: String,
        message: String,
    },
    /// 卸载队列全部结束后，正在按软件逐一扫描潜在残留。
    ScanningLeftovers {
        index: usize,
        total: usize,
        item_id: String,
        app_name: String,
    },
    /// 整个批量队列及残留汇总完成。
    QueueCompleted { report: BatchQueueReport },
}

/// 检测到文件占用进程时的预设处置策略。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum BatchLockerPolicy {
    /// 不自动关闭进程，直接继续执行卸载。
    #[default]
    IgnoreAndContinue,
    /// 平滑关闭非系统关键的占用进程后继续（系统关键进程永不关闭）。
    CloseNonCriticalGracefully,
    /// 先平滑关闭、无响应再强杀非系统关键占用进程后继续（系统关键进程永不关闭）。
    CloseNonCriticalForce,
    /// 若检测到任意占用进程，则跳过该软件。
    SkipIfLocked,
}

/// 自定义占用弹窗回调对当前条目返回的动作。
#[derive(Debug, Clone)]
pub enum BatchLockerAction {
    /// 关闭选定非系统关键进程后继续卸载。
    ShutdownSelected { lockers: Vec<Locker>, force: bool },
    /// 忽略占用直接继续卸载。
    ContinueWithoutClosing,
    /// 跳过当前软件。
    SkipApp,
    /// 取消剩余批量任务。
    CancelQueue,
}

/// 自定义占用弹窗回调类型别名（入参为当前队列项与占用进程列表，返回处置动作）。
pub type BatchLockerResolver<'a> = &'a dyn Fn(&BatchQueueItem, &[Locker]) -> BatchLockerAction;

/// 运行期共享控制句柄：支持「跳过当前」「取消剩余」以及在等待期间切换后续待执行项的「静默 / 交互」模式。
#[derive(Debug)]
pub struct BatchQueueControl {
    items: Mutex<Vec<BatchQueueItem>>,
    cancel_remaining: AtomicBool,
    skip_seq: AtomicU64,
    active_cancel: Mutex<Option<Arc<AtomicBool>>>,
}

impl BatchQueueControl {
    /// 使用初始队列条目构建共享控制句柄。
    pub fn new(items: Vec<BatchQueueItem>) -> Arc<Self> {
        Arc::new(Self {
            items: Mutex::new(items),
            cancel_remaining: AtomicBool::new(false),
            skip_seq: AtomicU64::new(0),
            active_cancel: Mutex::new(None),
        })
    }

    /// 返回当前队列所有条目的实时快照。
    pub fn items_snapshot(&self) -> Vec<BatchQueueItem> {
        self.items.lock().unwrap_or_else(|e| e.into_inner()).clone()
    }

    /// 对指定 `Pending` 条目切换「静默 / 交互」模式。
    ///
    /// - 对不支持静默的条目（如未提供 `QuietUninstallString` 的 `Unknown` 安装器），
    ///   强制拒绝切换为 `Silent`；
    /// - 已经进入 `Running` 或终态的条目不允许再修改模式。
    pub fn set_item_mode(
        &self,
        item_id: &str,
        mode: BatchUninstallMode,
    ) -> Result<BatchQueueItem, String> {
        let mut guard = self.items.lock().unwrap_or_else(|e| e.into_inner());
        let Some(item) = guard.iter_mut().find(|it| it.item_id == item_id) else {
            return Err(format!("未找到队列条目：{item_id}"));
        };
        if item.status != BatchItemStatus::Pending {
            return Err(format!(
                "「{}」当前状态为「{}」，仅等待中的条目允许切换模式",
                item.app.display_name(),
                item.status.label()
            ));
        }
        if mode == BatchUninstallMode::Silent && !item.can_silent {
            item.mode = BatchUninstallMode::Interactive;
            return Err(format!(
                "「{}」为未知/不支持静默参数的安装器，强制仅允许交互卸载",
                item.app.display_name()
            ));
        }
        item.mode = mode;
        item.status_detail = match mode {
            BatchUninstallMode::Silent => {
                format!("已切换为静默模式（{}）", item.installer_kind.short_label())
            }
            BatchUninstallMode::Interactive => "已切换为交互模式（将弹出卸载窗口）".to_owned(),
        };
        Ok(item.clone())
    }

    /// 请求「跳过当前」正在执行的卸载任务并继续队列中剩余软件。
    ///
    /// 注意：触发当前等待取消令牌仅停止等待，绝不会强杀正在收尾的子进程。
    pub fn skip_current(&self) {
        self.skip_seq.fetch_add(1, Ordering::SeqCst);
        if let Some(flag) = self
            .active_cancel
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .as_ref()
        {
            flag.store(true, Ordering::SeqCst);
        }
    }

    /// 请求「取消剩余」所有尚未完成的批量任务。
    pub fn cancel_remaining(&self) {
        self.cancel_remaining.store(true, Ordering::SeqCst);
        if let Some(flag) = self
            .active_cancel
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .as_ref()
        {
            flag.store(true, Ordering::SeqCst);
        }
    }

    /// 判断是否已触发「取消剩余」。
    pub fn is_cancel_remaining(&self) -> bool {
        self.cancel_remaining.load(Ordering::SeqCst)
    }

    fn current_skip_seq(&self) -> u64 {
        self.skip_seq.load(Ordering::SeqCst)
    }

    fn install_active_cancel(&self, token: Arc<AtomicBool>) {
        *self.active_cancel.lock().unwrap_or_else(|e| e.into_inner()) = Some(token);
    }

    fn clear_active_cancel(&self) {
        *self.active_cancel.lock().unwrap_or_else(|e| e.into_inner()) = None;
    }

    fn update_item_at<F>(&self, index: usize, f: F) -> BatchQueueItem
    where
        F: FnOnce(&mut BatchQueueItem),
    {
        let mut guard = self.items.lock().unwrap_or_else(|e| e.into_inner());
        f(&mut guard[index]);
        guard[index].clone()
    }

    fn take_pending_item(&self, index: usize) -> BatchQueueItem {
        self.items.lock().unwrap_or_else(|e| e.into_inner())[index].clone()
    }
}

/// 单个成功卸载软件的残留扫描与安全评估汇总（供分组确认弹窗使用）。
#[derive(Debug, Clone)]
pub struct BatchAppLeftovers {
    /// 对应队列条目 ID。
    pub item_id: String,
    /// 软件元数据。
    pub app: InstalledApp,
    /// 卸载完成状态（`Succeeded` 或 `RebootRequired`）。
    pub uninstall_status: BatchItemStatus,
    /// 安装器识别类型。
    pub installer_kind: InstallerKind,
    /// 残留扫描耗时。
    pub scan_elapsed: Duration,
    /// 扫描过程中因权限或元信息受限产生的跳过提示。
    pub skipped_reasons: Vec<String>,
    /// 经 P1-4 安全引擎五分组评估后的结果。
    pub evaluated: EvaluatedLeftovers,
}

/// 批量卸载队列执行结束后的完整汇总报告。
#[derive(Debug, Clone)]
pub struct BatchQueueReport {
    /// 全部队列条目的最终状态。
    pub items: Vec<BatchQueueItem>,
    /// 所有卸载成功/需要重启软件的分软件残留评估分组。
    pub leftover_groups: Vec<BatchAppLeftovers>,
    /// 是否触发了「取消剩余」。
    pub cancelled_remaining: bool,
    /// 队列整体耗时。
    pub elapsed: Duration,
}

/// 单款软件残留确认后的清理勾选请求。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BatchAppCleanupSelection {
    /// 对应队列条目 ID。
    pub item_id: String,
    /// 用户确认清理的残留条目 ID 列表。
    pub selected_item_ids: Vec<String>,
}

/// 单款软件独立开启的隔离区清理事务结果。
#[derive(Debug, Clone)]
pub struct BatchAppCleanupOutcome {
    /// 对应队列条目 ID。
    pub item_id: String,
    /// 软件名称。
    pub app_name: String,
    /// 该软件专属的隔离区清理事务执行结果（每款软件独立一个 `TxManifest`）。
    pub result: Result<TxReport, String>,
}

/// 批量队列执行配置参数。
#[derive(Clone)]
pub struct BatchQueueConfig {
    /// 底层进程树运行选项。
    pub run_options: RunOptions,
    /// 等待 `Global\_MSIExecute` 互斥量释放的最大超时时间。
    pub msi_mutex_wait_timeout: Duration,
    /// 轮询 `Global\_MSIExecute` 互斥量的间隔时间。
    pub msi_mutex_poll_interval: Duration,
    /// MSI 返回 `1618` 后自动重试前的退避等待时间。
    pub msi_1618_retry_backoff: Duration,
    /// 占用预检发现锁进程时的默认处理策略（未提供自定义回调时生效）。
    pub locker_policy: BatchLockerPolicy,
    /// 队列结束后是否自动对成功项执行残留扫描与安全评估。
    pub scan_leftovers_after_queue: bool,
    /// 本机完整已安装软件列表（用于构建跨软件 `PathPrefixTrie` 防误删）。
    pub all_installed_apps: Vec<InstalledApp>,
    /// 单元测试隔离用：注入自定义 [`ScanContext`]，跳过读取真实系统目录/注册表。
    pub scan_context_override: Option<ScanContext>,
}

impl Default for BatchQueueConfig {
    fn default() -> Self {
        Self {
            run_options: RunOptions::default(),
            msi_mutex_wait_timeout: DEFAULT_MSI_MUTEX_WAIT_TIMEOUT,
            msi_mutex_poll_interval: DEFAULT_MSI_MUTEX_POLL_INTERVAL,
            msi_1618_retry_backoff: DEFAULT_MSI_1618_RETRY_BACKOFF,
            locker_policy: BatchLockerPolicy::IgnoreAndContinue,
            scan_leftovers_after_queue: true,
            all_installed_apps: Vec::new(),
            scan_context_override: None,
        }
    }
}

/// 批量队列底层系统操作抽象（默认由 [`RealBatchBackend`] 接入真实 Win32 / P1-2 / P1-3，单测可注入模拟后端）。
pub trait BatchBackend {
    /// 探测指定路径列表的进程占用。
    fn find_lockers(&self, paths: &[PathBuf]) -> Vec<Locker>;
    /// 关闭指定占用进程。
    fn shutdown_lockers(
        &self,
        paths: &[PathBuf],
        lockers: &[Locker],
        force: bool,
    ) -> Result<(), String>;
    /// 探测全局 `Global\_MSIExecute` 互斥量是否正被占用。
    fn is_msi_busy(&self) -> bool;
    /// 启动命令行卸载器并基于 Job Object 等待整个进程树退出。
    fn run_command(
        &self,
        item: &BatchQueueItem,
        spec: &CommandSpec,
        opts: &RunOptions,
        client: Option<&ElevatedClient>,
    ) -> Result<RunOutcome, UninstallError>;
    /// 卸载 UWP / MSIX 应用。
    fn uninstall_uwp(&self, package_full_name: &str) -> Result<String, String>;
    /// 为残留扫描构造扫描上下文。
    fn capture_scan_context(&self, all_apps: &[InstalledApp]) -> ScanContext;
    /// 对单个软件执行只读残留扫描。
    fn scan_app_leftovers(&self, app: &InstalledApp, ctx: &ScanContext) -> ScanReport;
}

/// 真实 Windows 运行时后端实现。
#[derive(Debug, Default, Clone, Copy)]
pub struct RealBatchBackend;

impl BatchBackend for RealBatchBackend {
    fn find_lockers(&self, paths: &[PathBuf]) -> Vec<Locker> {
        if paths.is_empty() {
            return Vec::new();
        }
        find_lockers(paths).unwrap_or_default()
    }

    fn shutdown_lockers(
        &self,
        paths: &[PathBuf],
        lockers: &[Locker],
        force: bool,
    ) -> Result<(), String> {
        if lockers.is_empty() {
            return Ok(());
        }
        shutdown_lockers(paths, lockers, force)
            .map(|_| ())
            .map_err(|e| e.to_string())
    }

    fn is_msi_busy(&self) -> bool {
        is_msi_installer_busy()
    }

    fn run_command(
        &self,
        _item: &BatchQueueItem,
        spec: &CommandSpec,
        opts: &RunOptions,
        client: Option<&ElevatedClient>,
    ) -> Result<RunOutcome, UninstallError> {
        run_and_wait_tree(spec, opts, client)
    }

    fn uninstall_uwp(&self, package_full_name: &str) -> Result<String, String> {
        uninstall_uwp_package(package_full_name, false)
            .map(|r| r.message)
            .map_err(|e| e.to_string())
    }

    fn capture_scan_context(&self, all_apps: &[InstalledApp]) -> ScanContext {
        ScanContext::capture_current(all_apps.to_vec()).unwrap_or_else(|_| ScanContext {
            installed_apps: all_apps.to_vec(),
            ..Default::default()
        })
    }

    fn scan_app_leftovers(&self, app: &InstalledApp, ctx: &ScanContext) -> ScanReport {
        scan_leftovers(app, ctx)
    }
}

/// 使用真实 Windows 运行时后端执行批量串行卸载队列并汇总残留结果。
pub fn run_batch_queue<F>(
    control: &BatchQueueControl,
    config: &BatchQueueConfig,
    client: Option<&ElevatedClient>,
    locker_resolver: Option<BatchLockerResolver<'_>>,
    mut on_event: F,
) -> BatchQueueReport
where
    F: FnMut(BatchQueueEvent),
{
    run_batch_queue_with_backend(
        control,
        config,
        client,
        &RealBatchBackend,
        locker_resolver,
        &mut on_event,
    )
}

fn emit_item_updated<F: FnMut(BatchQueueEvent)>(
    on_event: &mut F,
    index: usize,
    total: usize,
    item: BatchQueueItem,
) {
    on_event(BatchQueueEvent::ItemUpdated {
        index,
        total,
        item: Box::new(item),
    });
}

/// 可注入 [`BatchBackend`] 的核心串行队列执行器（生产与单元测试共用同一套调度与状态机）。
pub fn run_batch_queue_with_backend<B, F>(
    control: &BatchQueueControl,
    config: &BatchQueueConfig,
    client: Option<&ElevatedClient>,
    backend: &B,
    locker_resolver: Option<BatchLockerResolver<'_>>,
    on_event: &mut F,
) -> BatchQueueReport
where
    B: BatchBackend,
    F: FnMut(BatchQueueEvent),
{
    let started = Instant::now();
    let total = control.items_snapshot().len();
    on_event(BatchQueueEvent::QueueStarted { total });

    for index in 0..total {
        if control.is_cancel_remaining() {
            let skipped = control.update_item_at(index, |it| {
                it.status = BatchItemStatus::Skipped;
                it.status_detail = "已取消剩余批量卸载任务".to_owned();
                it.error_message = Some("用户取消剩余队列".to_owned());
            });
            emit_item_updated(on_event, index, total, skipped);
            continue;
        }

        let skip_seq_before = control.current_skip_seq();
        let current_item = control.take_pending_item(index);
        let item_cancel = Arc::new(AtomicBool::new(false));
        control.install_active_cancel(Arc::clone(&item_cancel));

        // 1) 进入 Running 状态
        let running_item = control.update_item_at(index, |it| {
            it.status = BatchItemStatus::Running;
            it.status_detail = "正在准备卸载前占用预检…".to_owned();
        });
        emit_item_updated(on_event, index, total, running_item.clone());

        // 1.5) 硬性阻断受保护的系统组件、系统更新、NO_REMOVE 或核心白名单软件进入批量卸载执行
        if let Some(reason) = protected_batch_uninstall_reason(&current_item.app) {
            let failed = control.update_item_at(index, |it| {
                it.status = BatchItemStatus::Failed;
                it.status_detail = reason.clone();
                it.error_message = Some(reason);
            });
            emit_item_updated(on_event, index, total, failed);
            control.clear_active_cancel();
            continue;
        }

        // 2) UWP / MSIX 应用走 PackageManager 分支
        if current_item.app.source_kind == SourceKind::Uwp {
            execute_uwp_item(
                index,
                total,
                &current_item,
                control,
                backend,
                skip_seq_before,
                on_event,
            );
            control.clear_active_cancel();
            continue;
        }

        // 3) 按条目当前模式（静默/交互）构造 CommandSpec
        let spec_res = build_spec_for_item(&current_item);
        let spec = match spec_res {
            Ok(s) => s,
            Err(err_msg) => {
                let failed = control.update_item_at(index, |it| {
                    it.status = BatchItemStatus::Failed;
                    it.status_detail = err_msg.clone();
                    it.error_message = Some(err_msg);
                });
                emit_item_updated(on_event, index, total, failed);
                control.clear_active_cancel();
                continue;
            }
        };

        // 4) 卸载前进程占用预检（Restart Manager）
        let precheck_paths = collect_precheck_paths(&current_item.app, &spec);
        if !precheck_paths.is_empty() {
            let lockers = backend.find_lockers(&precheck_paths);
            if !lockers.is_empty() {
                let action = match locker_resolver {
                    Some(cb) => cb(&current_item, &lockers),
                    None => default_locker_action(config.locker_policy, &lockers),
                };
                match action {
                    BatchLockerAction::ShutdownSelected {
                        lockers: sel,
                        force,
                    } => {
                        let non_critical: Vec<Locker> =
                            sel.into_iter().filter(|l| !l.is_critical_system).collect();
                        if !non_critical.is_empty()
                            && let Err(warn) =
                                backend.shutdown_lockers(&precheck_paths, &non_critical, force)
                        {
                            let updated = control.update_item_at(index, |it| {
                                it.status_detail =
                                    format!("部分占用进程未能关闭（{warn}），继续尝试卸载…");
                            });
                            emit_item_updated(on_event, index, total, updated);
                        }
                    }
                    BatchLockerAction::ContinueWithoutClosing => {}
                    BatchLockerAction::SkipApp => {
                        let skipped = control.update_item_at(index, |it| {
                            it.status = BatchItemStatus::Skipped;
                            it.status_detail = "检测到文件占用，已按选择跳过此软件".to_owned();
                            it.error_message = Some("存在占用进程且用户选择跳过".to_owned());
                        });
                        emit_item_updated(on_event, index, total, skipped);
                        control.clear_active_cancel();
                        continue;
                    }
                    BatchLockerAction::CancelQueue => {
                        control.cancel_remaining();
                        let skipped = control.update_item_at(index, |it| {
                            it.status = BatchItemStatus::Skipped;
                            it.status_detail = "检测到文件占用，已取消剩余任务".to_owned();
                            it.error_message = Some("存在占用进程并取消剩余队列".to_owned());
                        });
                        emit_item_updated(on_event, index, total, skipped);
                        control.clear_active_cancel();
                        continue;
                    }
                }
            }
        }

        if check_skip_or_cancel(control, skip_seq_before) != SkipOrCancel::None {
            let (detail, err) = skip_or_cancel_messages(control, skip_seq_before);
            let skipped = control.update_item_at(index, |it| {
                it.status = BatchItemStatus::Skipped;
                it.status_detail = detail;
                it.error_message = Some(err);
            });
            emit_item_updated(on_event, index, total, skipped);
            control.clear_active_cancel();
            continue;
        }

        // 5) MSI 互斥量等待（Global\_MSIExecute）
        let is_msi = current_item.installer_kind == InstallerKind::Msi || is_msi_command(&spec);
        if is_msi {
            match wait_for_msi_mutex_release(
                index,
                total,
                &current_item,
                control,
                config,
                backend,
                skip_seq_before,
                &item_cancel,
                on_event,
            ) {
                MsiWaitResult::Ready => {}
                MsiWaitResult::SkippedOrCancelled => {
                    let (detail, err) = skip_or_cancel_messages(control, skip_seq_before);
                    let skipped = control.update_item_at(index, |it| {
                        it.status = BatchItemStatus::Skipped;
                        it.status_detail = detail;
                        it.error_message = Some(err);
                    });
                    emit_item_updated(on_event, index, total, skipped);
                    control.clear_active_cancel();
                    continue;
                }
                MsiWaitResult::TimedOut => {
                    let failed = control.update_item_at(index, |it| {
                        it.status = BatchItemStatus::Failed;
                        it.status_detail =
                            "等待 Windows Installer 互斥量 (Global\\_MSIExecute) 释放超时"
                                .to_owned();
                        it.error_message = Some("MSI 互斥锁长时间被其他安装任务占用".to_owned());
                    });
                    emit_item_updated(on_event, index, total, failed);
                    control.clear_active_cancel();
                    continue;
                }
            }
        }

        // 6) 若为交互模式，向 UI 发出明确提示 `"请在弹出的卸载窗口中完成操作"`
        let running_detail = if current_item.mode == BatchUninstallMode::Interactive {
            on_event(BatchQueueEvent::InteractivePrompt {
                index,
                total,
                item_id: current_item.item_id.clone(),
                app_name: current_item.app.display_name().to_owned(),
                message: INTERACTIVE_UNINSTALL_PROMPT.to_owned(),
            });
            INTERACTIVE_UNINSTALL_PROMPT.to_owned()
        } else {
            format!(
                "正在静默卸载（{}）…",
                current_item.installer_kind.short_label()
            )
        };
        let launched_item = control.update_item_at(index, |it| {
            it.status_detail = running_detail;
            it.residual_uninstaller = spec.residual_uninstaller.clone();
        });
        emit_item_updated(on_event, index, total, launched_item);

        // 7) 执行卸载进程树并等待归零（MSI 遇 1618 / MsiBusy 自动退避重试一次）
        let run_opts = RunOptions {
            cancel: Some(Arc::clone(&item_cancel)),
            wait_msi_mutex: is_msi,
            ..config.run_options.clone()
        };

        let exec_res = execute_with_msi_1618_retry(
            index,
            total,
            &current_item,
            &spec,
            &run_opts,
            is_msi,
            control,
            config,
            client,
            backend,
            skip_seq_before,
            &item_cancel,
            on_event,
        );

        control.clear_active_cancel();

        let final_item = match exec_res {
            Ok(outcome) => {
                let skip_hit = control.current_skip_seq() != skip_seq_before;
                let cancel_hit = control.is_cancel_remaining();
                let (status, detail) = map_uninstall_outcome(
                    current_item.installer_kind,
                    current_item.mode,
                    &outcome,
                    skip_hit,
                    cancel_hit,
                );
                let err_msg =
                    if matches!(status, BatchItemStatus::Failed | BatchItemStatus::Skipped) {
                        Some(detail.clone())
                    } else {
                        None
                    };
                control.update_item_at(index, |it| {
                    it.status = status;
                    it.status_detail = detail;
                    it.exit_code = Some(outcome.root_exit_code);
                    it.residual_uninstaller = spec.residual_uninstaller.clone();
                    it.error_message = err_msg;
                })
            }
            Err(err) => {
                let skip_hit = control.current_skip_seq() != skip_seq_before;
                let cancel_hit = control.is_cancel_remaining();
                if skip_hit || cancel_hit {
                    let (detail, msg) = skip_or_cancel_messages(control, skip_seq_before);
                    control.update_item_at(index, |it| {
                        it.status = BatchItemStatus::Skipped;
                        it.status_detail = detail;
                        it.error_message = Some(msg);
                    })
                } else {
                    let msg = format!("执行卸载失败：{err}");
                    control.update_item_at(index, |it| {
                        it.status = BatchItemStatus::Failed;
                        it.status_detail = msg.clone();
                        it.error_message = Some(msg);
                    })
                }
            }
        };

        emit_item_updated(on_event, index, total, final_item);
    }

    let final_items = control.items_snapshot();
    let leftover_groups = if config.scan_leftovers_after_queue {
        scan_batch_leftovers(&final_items, config, backend, on_event)
    } else {
        Vec::new()
    };

    let report = BatchQueueReport {
        items: final_items,
        leftover_groups,
        cancelled_remaining: control.is_cancel_remaining(),
        elapsed: started.elapsed(),
    };
    on_event(BatchQueueEvent::QueueCompleted {
        report: report.clone(),
    });
    report
}

/// 纯函数：将单次卸载执行结果与退出码映射为队列状态与中文说明。
///
/// - MSI 返回 `0` → [`BatchItemStatus::Succeeded`]；
/// - MSI / Burn / Inno / InstallShield 返回 `3010` / `1641` → [`BatchItemStatus::RebootRequired`]（视为卸载成功）；
/// - 遇取消 / 跳过 → [`BatchItemStatus::Skipped`]；
/// - 非零失败码或交互向导被取消 → [`BatchItemStatus::Failed`]。
pub fn map_uninstall_outcome(
    kind: InstallerKind,
    mode: BatchUninstallMode,
    outcome: &RunOutcome,
    skip_requested: bool,
    cancel_requested: bool,
) -> (BatchItemStatus, String) {
    if skip_requested {
        return (
            BatchItemStatus::Skipped,
            "已跳过当前卸载任务（运行中的原卸载器未被强杀）".to_owned(),
        );
    }
    if cancel_requested && outcome.cancelled {
        return (
            BatchItemStatus::Skipped,
            "已取消剩余队列（停止等待当前卸载任务）".to_owned(),
        );
    }
    if outcome.cancelled {
        return (
            BatchItemStatus::Skipped,
            "已停止等待当前卸载进程树".to_owned(),
        );
    }
    if outcome.timed_out {
        return (BatchItemStatus::Failed, "等待卸载进程树归零超时".to_owned());
    }

    let code = outcome.root_exit_code;
    if code == MSI_EXIT_REBOOT_REQUIRED || code == MSI_EXIT_REBOOT_INITIATED {
        return (
            BatchItemStatus::RebootRequired,
            format!("卸载成功，需要重启计算机以完成最终清理（退出码 {code}）"),
        );
    }

    if code == 0 {
        if outcome.completion_status == UninstallCompletionStatus::CancelledOrStillPresent
            || outcome.uninstall_key_gone == Some(false)
        {
            let mode_hint = if mode == BatchUninstallMode::Interactive {
                "卸载窗口已关闭，但原注册表卸载项仍存在（疑似在向导中取消）"
            } else {
                "卸载进程返回退出码 0，但原注册表卸载项仍存在（卸载可能未实际完成）"
            };
            return (BatchItemStatus::Failed, mode_hint.to_owned());
        }
        if outcome.install_dir_quiet == Some(false) {
            return (
                BatchItemStatus::Failed,
                "卸载进程已退出，但安装目录仍在写入变化（可能存在异步卸载尚未完成）".to_owned(),
            );
        }
    }

    if kind == InstallerKind::Msi {
        return match code {
            MSI_EXIT_SUCCESS => (
                BatchItemStatus::Succeeded,
                "MSI 卸载完成（退出码 0）".to_owned(),
            ),
            MSI_EXIT_USER_CANCELLED => (
                BatchItemStatus::Failed,
                "用户在 MSI 安装向导中取消了卸载（退出码 1602）".to_owned(),
            ),
            MSI_EXIT_ALREADY_RUNNING => (
                BatchItemStatus::Failed,
                "Windows Installer 互斥锁持续被占用（退出码 1618）".to_owned(),
            ),
            other => (
                BatchItemStatus::Failed,
                format!("MSI 卸载返回失败退出码 {other}"),
            ),
        };
    }

    if code == 0 {
        return (
            BatchItemStatus::Succeeded,
            format!(
                "卸载完成（共 {} 个进程，用时 {:.1}s）",
                outcome.total_processes_spawned,
                outcome.elapsed.as_secs_f64()
            ),
        );
    }

    (
        BatchItemStatus::Failed,
        format!("卸载程序返回非零退出码 {code}"),
    )
}

/// 在全部排队完成后，对用户确认保留清理的软件**每款软件单独开启一个 `quarantine` 事务**。
pub fn execute_batch_leftover_cleanups(
    groups: &[BatchAppLeftovers],
    selections: &[BatchAppCleanupSelection],
    cleanup_opts: &CleanupOptions,
    client: Option<&ElevatedClient>,
) -> Vec<BatchAppCleanupOutcome> {
    let sel_map: HashMap<&str, &[String]> = selections
        .iter()
        .map(|s| (s.item_id.as_str(), s.selected_item_ids.as_slice()))
        .collect();

    let mut outcomes = Vec::new();
    for group in groups {
        let Some(&selected_ids) = sel_map.get(group.item_id.as_str()) else {
            continue;
        };
        if selected_ids.is_empty() {
            continue;
        }
        let app_name = group.app.display_name().to_owned();
        let res = match group.evaluated.approve_by_ids(selected_ids) {
            Ok(approved) => {
                if approved.is_empty() {
                    continue;
                }
                let plan =
                    crate::quarantine::CleanupPlan::from_approved(group.app.clone(), approved);
                execute_cleanup(plan, cleanup_opts, client).map_err(|e| e.to_string())
            }
            Err(err) => Err(err.to_string()),
        };

        outcomes.push(BatchAppCleanupOutcome {
            item_id: group.item_id.clone(),
            app_name,
            result: res,
        });
    }
    outcomes
}

fn scan_batch_leftovers<B, F>(
    items: &[BatchQueueItem],
    config: &BatchQueueConfig,
    backend: &B,
    on_event: &mut F,
) -> Vec<BatchAppLeftovers>
where
    B: BatchBackend,
    F: FnMut(BatchQueueEvent),
{
    let succeeded: Vec<&BatchQueueItem> = items
        .iter()
        .filter(|it| it.status.is_uninstall_success())
        .collect();
    if succeeded.is_empty() {
        return Vec::new();
    }

    let scan_ctx = match &config.scan_context_override {
        Some(custom) => custom.clone(),
        None => backend.capture_scan_context(&config.all_installed_apps),
    };

    let total = succeeded.len();
    let mut groups = Vec::with_capacity(total);

    for (idx, item) in succeeded.into_iter().enumerate() {
        on_event(BatchQueueEvent::ScanningLeftovers {
            index: idx,
            total,
            item_id: item.item_id.clone(),
            app_name: item.app.display_name().to_owned(),
        });

        let mut report = backend.scan_app_leftovers(&item.app, &scan_ctx);
        let safety_ctx = SafetyContext::from_scan_context(&item.app, &scan_ctx);
        let mut evaluated = evaluate_leftovers(std::mem::take(&mut report.items), &safety_ctx);

        // 若采用 NSIS `/S _?=<安装目录>`，卸载器退出后 `uninst.exe` 本体仍留在磁盘上，
        // 必须确保该文件本身已被覆盖（整目录已入高置信且允许删除，或单独作为 File 项纳入清理候选）。
        if let Some(uninst_path) = &item.residual_uninstaller {
            ensure_nsis_uninstaller_residual_included(uninst_path, &safety_ctx, &mut evaluated);
        }

        groups.push(BatchAppLeftovers {
            item_id: item.item_id.clone(),
            app: item.app.clone(),
            uninstall_status: item.status,
            installer_kind: item.installer_kind,
            scan_elapsed: report.elapsed,
            skipped_reasons: report.skipped_reasons,
            evaluated,
        });
    }

    groups
}

fn ensure_nsis_uninstaller_residual_included(
    uninst_path: &Path,
    safety_ctx: &SafetyContext,
    evaluated: &mut EvaluatedLeftovers,
) {
    if !uninst_path.is_file() {
        return;
    }

    let uninst_canon_lc = normalize_simple_path(uninst_path);

    // 若已存在针对 uninst.exe 自身的候选条目，无需重复追加
    let already_exact = evaluated.items.iter().any(|e| {
        matches!(&e.item.location, LeftoverLocation::Path(p) if normalize_simple_path(p) == uninst_canon_lc)
    });
    if already_exact {
        return;
    }

    // 若其所属高置信目录已进入 high_program_residue 且允许删除，移动整个目录时已自动囊括 uninst.exe
    let covered_by_allowed_dir = evaluated.high_program_residue.iter().any(|e| {
        e.verdict.allowed
            && e.item.kind == LeftoverKind::Dir
            && matches!(&e.item.location, LeftoverLocation::Path(dir) if is_path_under_dir(&uninst_canon_lc, &normalize_simple_path(dir)))
    });
    if covered_by_allowed_dir {
        return;
    }

    let size_bytes = fs::metadata(uninst_path).map(|m| m.len()).unwrap_or(0);
    let exe_name = uninst_path
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("uninst.exe")
        .to_owned();

    let mut evidence = vec![Evidence::ExecutableNameMatch { exe_name }];
    if let Some(install_dir) = &safety_ctx.target_terms.normalized_install_location
        && is_path_under_dir(
            &uninst_canon_lc,
            &normalize_simple_path(install_dir.as_path()),
        )
    {
        evidence.insert(0, Evidence::PathUnderInstallLocation);
    }

    let item = LeftoverItem {
        id: format!(
            "nsis_uninst_{:016x}",
            fnv1a_hash(uninst_canon_lc.as_bytes())
        ),
        kind: LeftoverKind::File,
        location: LeftoverLocation::Path(uninst_path.to_path_buf()),
        size_bytes,
        evidence,
        confidence: Confidence::Unknown,
        data_nature: DataNature::Unknown,
    };

    let extra = evaluate_leftovers(vec![item], safety_ctx);
    for entry in extra.items {
        push_evaluated_item(evaluated, entry);
    }
}

fn push_evaluated_item(target: &mut EvaluatedLeftovers, entry: EvaluatedItem) {
    target.items.push(entry.clone());
    match entry.group {
        crate::safety::SafetyGroup::HighProgramResidue => target.high_program_residue.push(entry),
        crate::safety::SafetyGroup::PersonalData => target.personal_data.push(entry),
        crate::safety::SafetyGroup::MediumSuspected => target.medium_suspected.push(entry),
        crate::safety::SafetyGroup::LowConfidence => target.low_confidence.push(entry),
        crate::safety::SafetyGroup::Blocked => target.blocked.push(entry),
    }
}

fn normalize_simple_path(p: &Path) -> String {
    let raw = p.to_string_lossy().replace('/', "\\");
    let stripped = raw
        .strip_prefix(r"\\?\UNC\")
        .map(|s| format!(r"\\{s}"))
        .or_else(|| raw.strip_prefix(r"\\?\").map(str::to_owned))
        .unwrap_or(raw);
    stripped.trim_end_matches('\\').to_ascii_lowercase()
}

fn is_path_under_dir(child_lc: &str, dir_lc: &str) -> bool {
    if child_lc == dir_lc {
        return true;
    }
    child_lc
        .strip_prefix(dir_lc)
        .is_some_and(|rest| rest.starts_with('\\'))
}

fn fnv1a_hash(bytes: &[u8]) -> u64 {
    let mut hash: u64 = 0xcbf2_9ce4_8422_2325;
    for &b in bytes {
        hash ^= u64::from(b);
        hash = hash.wrapping_mul(0x0100_0000_01b3);
    }
    hash
}

fn execute_uwp_item<B: BatchBackend, F: FnMut(BatchQueueEvent)>(
    index: usize,
    total: usize,
    item: &BatchQueueItem,
    control: &BatchQueueControl,
    backend: &B,
    skip_seq_before: u64,
    on_event: &mut F,
) {
    if item.app.flags.contains(AppFlags::SYSTEM_COMPONENT) {
        let failed = control.update_item_at(index, |it| {
            it.status = BatchItemStatus::Failed;
            it.status_detail = "系统签名的受保护 UWP 组件不支持直接卸载".to_owned();
            it.error_message = Some(it.status_detail.clone());
        });
        emit_item_updated(on_event, index, total, failed);
        return;
    }

    let pkg = item.app.package_id.trim();
    if pkg.is_empty() {
        let failed = control.update_item_at(index, |it| {
            it.status = BatchItemStatus::Failed;
            it.status_detail = "缺少 UWP PackageFullName，无法执行卸载".to_owned();
            it.error_message = Some(it.status_detail.clone());
        });
        emit_item_updated(on_event, index, total, failed);
        return;
    }

    let running = control.update_item_at(index, |it| {
        it.status_detail = "正在通过 Windows PackageManager 静默移除…".to_owned();
    });
    emit_item_updated(on_event, index, total, running);

    if check_skip_or_cancel(control, skip_seq_before) != SkipOrCancel::None {
        let (detail, err) = skip_or_cancel_messages(control, skip_seq_before);
        let skipped = control.update_item_at(index, |it| {
            it.status = BatchItemStatus::Skipped;
            it.status_detail = detail;
            it.error_message = Some(err);
        });
        emit_item_updated(on_event, index, total, skipped);
        return;
    }

    let final_item = match backend.uninstall_uwp(pkg) {
        Ok(msg) => control.update_item_at(index, |it| {
            it.status = BatchItemStatus::Succeeded;
            it.status_detail = msg;
            it.exit_code = Some(0);
        }),
        Err(err) => control.update_item_at(index, |it| {
            it.status = BatchItemStatus::Failed;
            it.status_detail = format!("移除 UWP 应用失败：{err}");
            it.error_message = Some(err);
        }),
    };
    emit_item_updated(on_event, index, total, final_item);
}

fn build_spec_for_item(item: &BatchQueueItem) -> Result<CommandSpec, String> {
    match item.mode {
        BatchUninstallMode::Silent => {
            silent_command(&item.app, item.installer_kind).ok_or_else(|| {
                format!(
                    "「{}」无法构造静默卸载命令，请改用交互模式",
                    item.app.display_name()
                )
            })
        }
        BatchUninstallMode::Interactive => CommandSpec::from_installed_app(&item.app)
            .map_err(|e| format!("无法构造交互卸载命令：{e}")),
    }
}

fn collect_precheck_paths(app: &InstalledApp, spec: &CommandSpec) -> Vec<PathBuf> {
    let mut paths = Vec::new();
    let loc = app.install_location.trim().trim_matches('"');
    if !loc.is_empty() {
        let p = PathBuf::from(loc);
        if p.exists() {
            paths.push(p);
        }
    }
    let exe = Path::new(spec.file.trim());
    if exe.is_absolute() && exe.exists() {
        let exe_lc = exe.to_string_lossy().to_ascii_lowercase();
        let in_windows = std::env::var_os("SystemRoot")
            .map(|r| exe_lc.starts_with(&format!("{}\\", r.to_string_lossy().to_ascii_lowercase())))
            .unwrap_or(false);
        if !in_windows && !paths.iter().any(|p| p == exe) {
            paths.push(exe.to_path_buf());
        }
    }
    paths
}

fn default_locker_action(policy: BatchLockerPolicy, lockers: &[Locker]) -> BatchLockerAction {
    match policy {
        BatchLockerPolicy::IgnoreAndContinue => BatchLockerAction::ContinueWithoutClosing,
        BatchLockerPolicy::CloseNonCriticalGracefully => BatchLockerAction::ShutdownSelected {
            lockers: lockers.to_vec(),
            force: false,
        },
        BatchLockerPolicy::CloseNonCriticalForce => BatchLockerAction::ShutdownSelected {
            lockers: lockers.to_vec(),
            force: true,
        },
        BatchLockerPolicy::SkipIfLocked => BatchLockerAction::SkipApp,
    }
}

#[derive(Copy, Clone, PartialEq, Eq)]
enum SkipOrCancel {
    None,
    SkipCurrent,
    CancelRemaining,
}

fn check_skip_or_cancel(control: &BatchQueueControl, skip_seq_before: u64) -> SkipOrCancel {
    if control.current_skip_seq() != skip_seq_before {
        SkipOrCancel::SkipCurrent
    } else if control.is_cancel_remaining() {
        SkipOrCancel::CancelRemaining
    } else {
        SkipOrCancel::None
    }
}

fn skip_or_cancel_messages(control: &BatchQueueControl, skip_seq_before: u64) -> (String, String) {
    if control.current_skip_seq() != skip_seq_before {
        (
            "用户已跳过当前项目".to_owned(),
            "用户点击「跳过当前」".to_owned(),
        )
    } else {
        (
            "用户已取消剩余队列".to_owned(),
            "用户点击「取消剩余」".to_owned(),
        )
    }
}

enum MsiWaitResult {
    Ready,
    SkippedOrCancelled,
    TimedOut,
}

#[allow(clippy::too_many_arguments)]
fn wait_for_msi_mutex_release<B: BatchBackend, F: FnMut(BatchQueueEvent)>(
    index: usize,
    total: usize,
    item: &BatchQueueItem,
    control: &BatchQueueControl,
    config: &BatchQueueConfig,
    backend: &B,
    skip_seq_before: u64,
    item_cancel: &AtomicBool,
    on_event: &mut F,
) -> MsiWaitResult {
    let start = Instant::now();
    let mut notified = false;
    while backend.is_msi_busy() {
        if check_skip_or_cancel(control, skip_seq_before) != SkipOrCancel::None
            || item_cancel.load(Ordering::Relaxed)
        {
            return MsiWaitResult::SkippedOrCancelled;
        }
        if start.elapsed() >= config.msi_mutex_wait_timeout {
            return MsiWaitResult::TimedOut;
        }
        if !notified {
            notified = true;
            let msg =
                "检测到其他 Windows Installer 任务运行中，正在等待 Global\\_MSIExecute 互斥量释放…"
                    .to_owned();
            let updated = control.update_item_at(index, |it| {
                it.status_detail = msg.clone();
            });
            emit_item_updated(on_event, index, total, updated);
            on_event(BatchQueueEvent::MsiWaiting {
                index,
                total,
                item_id: item.item_id.clone(),
                app_name: item.app.display_name().to_owned(),
                message: msg,
            });
        }
        if sleep_interruptible(config.msi_mutex_poll_interval, Some(item_cancel)) {
            return MsiWaitResult::SkippedOrCancelled;
        }
    }
    MsiWaitResult::Ready
}

#[allow(clippy::too_many_arguments)]
fn execute_with_msi_1618_retry<B: BatchBackend, F: FnMut(BatchQueueEvent)>(
    index: usize,
    total: usize,
    item: &BatchQueueItem,
    spec: &CommandSpec,
    run_opts: &RunOptions,
    is_msi: bool,
    control: &BatchQueueControl,
    config: &BatchQueueConfig,
    client: Option<&ElevatedClient>,
    backend: &B,
    skip_seq_before: u64,
    item_cancel: &AtomicBool,
    on_event: &mut F,
) -> Result<RunOutcome, UninstallError> {
    let first = backend.run_command(item, spec, run_opts, client);
    if !is_msi {
        return first;
    }

    let need_retry = match &first {
        Err(UninstallError::MsiBusy) => true,
        Ok(outcome) if !outcome.cancelled && !outcome.timed_out => {
            outcome.root_exit_code == MSI_EXIT_ALREADY_RUNNING
        }
        _ => false,
    };
    if !need_retry {
        return first;
    }

    if check_skip_or_cancel(control, skip_seq_before) != SkipOrCancel::None
        || item_cancel.load(Ordering::Relaxed)
    {
        return first;
    }

    let retry_msg = "MSI 返回 1618（其他安装正在运行），等待退避后自动重试一次…".to_owned();
    let updated = control.update_item_at(index, |it| {
        it.status_detail = retry_msg.clone();
    });
    emit_item_updated(on_event, index, total, updated);
    on_event(BatchQueueEvent::MsiWaiting {
        index,
        total,
        item_id: item.item_id.clone(),
        app_name: item.app.display_name().to_owned(),
        message: retry_msg,
    });

    if sleep_interruptible(config.msi_1618_retry_backoff, Some(item_cancel)) {
        return first;
    }

    match wait_for_msi_mutex_release(
        index,
        total,
        item,
        control,
        config,
        backend,
        skip_seq_before,
        item_cancel,
        on_event,
    ) {
        MsiWaitResult::Ready => backend.run_command(item, spec, run_opts, client),
        MsiWaitResult::SkippedOrCancelled => first,
        MsiWaitResult::TimedOut => Err(UninstallError::MsiBusy),
    }
}

#[cfg(test)]
mod tests {
    use std::collections::VecDeque;
    use std::sync::atomic::AtomicUsize;
    use std::time::{SystemTime, UNIX_EPOCH};

    use super::*;
    use crate::quarantine::{RestoreOptions, list_transactions_in, restore_all_in};

    static QUEUE_TEST_SEQ: AtomicU64 = AtomicU64::new(0);

    struct TempDirGuard(PathBuf);

    impl TempDirGuard {
        fn new(tag: &str) -> Self {
            let unique = format!(
                "fu_p2_1_q_{tag}_{}_{}_{}",
                std::process::id(),
                SystemTime::now()
                    .duration_since(UNIX_EPOCH)
                    .map(|d| d.as_nanos())
                    .unwrap_or(0),
                QUEUE_TEST_SEQ.fetch_add(1, Ordering::Relaxed)
            );
            let dir = std::env::temp_dir().join(unique);
            fs::create_dir_all(&dir).expect("创建队列测试临时目录失败");
            Self(dir)
        }
    }

    impl Drop for TempDirGuard {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    struct MockBatchBackend {
        msi_busy_polls: AtomicUsize,
        steps: Mutex<VecDeque<Result<RunOutcome, UninstallError>>>,
        executed_log: Mutex<Vec<(String, String, String)>>, // (item_id, file, params)
        scan_ctx: ScanContext,
        leftovers_by_key: HashMap<String, Vec<LeftoverItem>>,
    }

    impl MockBatchBackend {
        fn new(scan_ctx: ScanContext) -> Self {
            Self {
                msi_busy_polls: AtomicUsize::new(0),
                steps: Mutex::new(VecDeque::new()),
                executed_log: Mutex::new(Vec::new()),
                scan_ctx,
                leftovers_by_key: HashMap::new(),
            }
        }
    }

    impl BatchBackend for MockBatchBackend {
        fn find_lockers(&self, _paths: &[PathBuf]) -> Vec<Locker> {
            Vec::new()
        }

        fn shutdown_lockers(
            &self,
            _paths: &[PathBuf],
            _lockers: &[Locker],
            _force: bool,
        ) -> Result<(), String> {
            Ok(())
        }

        fn is_msi_busy(&self) -> bool {
            let cur = self.msi_busy_polls.load(Ordering::SeqCst);
            if cur > 0 {
                self.msi_busy_polls.fetch_sub(1, Ordering::SeqCst);
                true
            } else {
                false
            }
        }

        fn run_command(
            &self,
            item: &BatchQueueItem,
            spec: &CommandSpec,
            _opts: &RunOptions,
            _client: Option<&ElevatedClient>,
        ) -> Result<RunOutcome, UninstallError> {
            self.executed_log.lock().unwrap().push((
                item.item_id.clone(),
                spec.file.clone(),
                spec.params.clone(),
            ));
            self.steps.lock().unwrap().pop_front().unwrap_or_else(|| {
                Ok(RunOutcome {
                    root_exit_code: 0,
                    peak_processes: 1,
                    total_processes_spawned: 1,
                    elapsed: Duration::from_millis(10),
                    timed_out: false,
                    cancelled: false,
                    used_elevation: false,
                    uninstall_key_gone: Some(true),
                    install_dir_quiet: Some(true),
                    completion_status: UninstallCompletionStatus::Completed,
                })
            })
        }

        fn uninstall_uwp(&self, _package_full_name: &str) -> Result<String, String> {
            Ok("ok".to_owned())
        }

        fn capture_scan_context(&self, _all_apps: &[InstalledApp]) -> ScanContext {
            self.scan_ctx.clone()
        }

        fn scan_app_leftovers(&self, app: &InstalledApp, ctx: &ScanContext) -> ScanReport {
            if let Some(items) = self.leftovers_by_key.get(&app.key_name) {
                return ScanReport {
                    items: items.clone(),
                    elapsed: Duration::from_millis(1),
                    file_scan_elapsed: Duration::from_millis(1),
                    skipped_reasons: Vec::new(),
                };
            }
            scan_leftovers(app, ctx)
        }
    }

    fn ok_outcome(exit_code: u32) -> RunOutcome {
        RunOutcome {
            root_exit_code: exit_code,
            peak_processes: 1,
            total_processes_spawned: 1,
            elapsed: Duration::from_millis(15),
            timed_out: false,
            cancelled: false,
            used_elevation: false,
            uninstall_key_gone: Some(true),
            install_dir_quiet: Some(true),
            completion_status: if exit_code == 0 {
                UninstallCompletionStatus::Completed
            } else {
                UninstallCompletionStatus::Unknown
            },
        }
    }

    #[test]
    fn msi_exit_codes_and_unknown_interactive_mode_enforcement() {
        // 1) Unknown 安装器无 QuietUninstallString 时强制仅允许交互模式
        let unknown_app = InstalledApp {
            key_name: "CustomUi".to_owned(),
            name: "国产自绘软件".to_owned(),
            uninstall_string: r#""C:\Temp\Custom\uninst.exe""#.to_owned(),
            ..Default::default()
        };
        let item =
            BatchQueueItem::from_app_with_kind("q_unknown", unknown_app, InstallerKind::Unknown);
        assert!(!item.can_silent);
        assert_eq!(item.mode, BatchUninstallMode::Interactive);

        let control = BatchQueueControl::new(vec![item]);
        assert!(
            control
                .set_item_mode("q_unknown", BatchUninstallMode::Silent)
                .is_err(),
            "Unknown 安装器必须禁止切换为静默模式"
        );
        assert_eq!(
            control.items_snapshot()[0].mode,
            BatchUninstallMode::Interactive
        );

        // 2) MSI 退出码 0 / 3010 / 1641 / 1618 / 1602 状态映射
        assert_eq!(
            map_uninstall_outcome(
                InstallerKind::Msi,
                BatchUninstallMode::Silent,
                &ok_outcome(0),
                false,
                false
            )
            .0,
            BatchItemStatus::Succeeded
        );
        let (st_3010, _) = map_uninstall_outcome(
            InstallerKind::Msi,
            BatchUninstallMode::Silent,
            &ok_outcome(3010),
            false,
            false,
        );
        assert_eq!(st_3010, BatchItemStatus::RebootRequired);
        assert!(st_3010.is_uninstall_success());

        let (st_1641, _) = map_uninstall_outcome(
            InstallerKind::Msi,
            BatchUninstallMode::Silent,
            &ok_outcome(1641),
            false,
            false,
        );
        assert_eq!(st_1641, BatchItemStatus::RebootRequired);
        assert!(st_1641.is_uninstall_success());

        let (st_1618, _) = map_uninstall_outcome(
            InstallerKind::Msi,
            BatchUninstallMode::Silent,
            &ok_outcome(1618),
            false,
            false,
        );
        assert_eq!(st_1618, BatchItemStatus::Failed);

        let (st_1602, _) = map_uninstall_outcome(
            InstallerKind::Msi,
            BatchUninstallMode::Interactive,
            &ok_outcome(1602),
            false,
            false,
        );
        assert_eq!(st_1602, BatchItemStatus::Failed);
    }

    #[test]
    fn serial_queue_waits_msi_mutex_retries_1618_emits_interactive_prompt_and_quarantines_per_app()
    {
        let temp = TempDirGuard::new("serial_full");
        let q_root = temp.0.join("Quarantine");
        let msi_dir = temp.0.join("AppMsi");
        let nsis_dir = temp.0.join("AppNsis");
        let custom_dir = temp.0.join("AppCustom");
        fs::create_dir_all(&msi_dir).unwrap();
        fs::create_dir_all(&nsis_dir).unwrap();
        fs::create_dir_all(&custom_dir).unwrap();

        fs::write(msi_dir.join("msi.dat"), b"msi-leftover").unwrap();
        let nsis_uninst = nsis_dir.join("uninst.exe");
        fs::write(&nsis_uninst, b"nsis-exe-left-behind").unwrap();
        fs::write(custom_dir.join("custom.log"), b"custom-leftover").unwrap();

        let app_msi = InstalledApp {
            key_name: "{11111111-2222-3333-4444-555555555555}".to_owned(),
            name: "MSI Tool".to_owned(),
            is_msi: true,
            flags: AppFlags::WINDOWS_INSTALLER,
            install_location: msi_dir.display().to_string(),
            uninstall_string: "MsiExec.exe /I{11111111-2222-3333-4444-555555555555}".to_owned(),
            ..Default::default()
        };
        let app_nsis = InstalledApp {
            key_name: "NsisTool".to_owned(),
            name: "NSIS Tool".to_owned(),
            install_location: nsis_dir.display().to_string(),
            uninstall_string: format!(r#""{}""#, nsis_uninst.display()),
            ..Default::default()
        };
        let app_custom = InstalledApp {
            key_name: "CustomTool".to_owned(),
            name: "Custom Tool".to_owned(),
            install_location: custom_dir.display().to_string(),
            uninstall_string: format!(r#""{}""#, custom_dir.join("uninst.exe").display()),
            ..Default::default()
        };

        let items = vec![
            BatchQueueItem::from_app_with_kind("item_msi", app_msi.clone(), InstallerKind::Msi),
            BatchQueueItem::from_app_with_kind("item_nsis", app_nsis.clone(), InstallerKind::Nsis),
            BatchQueueItem::from_app_with_kind(
                "item_custom",
                app_custom.clone(),
                InstallerKind::Unknown,
            ),
        ];
        assert_eq!(items[0].mode, BatchUninstallMode::Silent);
        assert_eq!(items[1].mode, BatchUninstallMode::Silent);
        assert_eq!(items[2].mode, BatchUninstallMode::Interactive);

        let control = BatchQueueControl::new(items);
        let mut scan_ctx = ScanContext::empty_for_test();
        scan_ctx.installed_apps = vec![app_msi.clone(), app_nsis.clone(), app_custom.clone()];

        let backend = MockBatchBackend::new(scan_ctx.clone());
        // MSI 在等待 Global\_MSIExecute 释放后首轮返回 1618，随后退避重试一次返回 3010（需要重启）
        backend.msi_busy_polls.store(2, Ordering::SeqCst);
        {
            let mut steps = backend.steps.lock().unwrap();
            steps.push_back(Ok(ok_outcome(MSI_EXIT_ALREADY_RUNNING))); // item_msi 第 1 次 -> 1618
            steps.push_back(Ok(ok_outcome(MSI_EXIT_REBOOT_REQUIRED))); // item_msi 重试 -> 3010
            steps.push_back(Ok(ok_outcome(0))); // item_nsis -> 0
            steps.push_back(Ok(ok_outcome(0))); // item_custom (交互模式) -> 0
        }

        // run_batch_queue_with_backend 使用 SafetyContext::from_scan_context，
        // 上面 scan_ctx 使用 empty_for_test 并将测试目录放到 temp_dir 内，避免触碰本机真实目录。
        let config = BatchQueueConfig {
            msi_mutex_wait_timeout: Duration::from_secs(2),
            msi_mutex_poll_interval: Duration::from_millis(5),
            msi_1618_retry_backoff: Duration::from_millis(5),
            scan_leftovers_after_queue: true,
            scan_context_override: Some(scan_ctx),
            ..Default::default()
        };

        let mut events = Vec::new();
        let report =
            run_batch_queue_with_backend(&control, &config, None, &backend, None, &mut |ev| {
                events.push(ev)
            });

        // 1) 验证严格串行执行顺序与 1618 重试次数（item_msi x2 -> item_nsis x1 -> item_custom x1）
        let exec_log = backend.executed_log.lock().unwrap();
        assert_eq!(exec_log.len(), 4);
        assert_eq!(exec_log[0].0, "item_msi");
        assert_eq!(exec_log[1].0, "item_msi");
        assert_eq!(exec_log[2].0, "item_nsis");
        assert!(exec_log[2].2.starts_with("/S _?="));
        assert!(!exec_log[2].2.contains('"'));
        assert_eq!(exec_log[3].0, "item_custom");

        // 2) 验证队列最终状态（3010 标记为 RebootRequired 且纳入残留扫描）
        assert_eq!(report.items[0].status, BatchItemStatus::RebootRequired);
        assert_eq!(report.items[1].status, BatchItemStatus::Succeeded);
        assert_eq!(report.items[2].status, BatchItemStatus::Succeeded);

        // 3) 验证交互式任务发出了清晰状态文案 `"请在弹出的卸载窗口中完成操作"`
        assert!(events.iter().any(|ev| matches!(
            ev,
            BatchQueueEvent::InteractivePrompt { item_id, message, .. }
            if item_id == "item_custom" && message == INTERACTIVE_UNINSTALL_PROMPT
        )));
        assert!(events.iter().any(|ev| matches!(
            ev,
            BatchQueueEvent::MsiWaiting { item_id, .. } if item_id == "item_msi"
        )));

        // 4) 验证全部 3 款软件（含 3010 需要重启的 MSI 与 NSIS uninst.exe）均产出了分软件残留结果
        assert_eq!(report.leftover_groups.len(), 3);
        let nsis_group = &report.leftover_groups[1];
        assert!(nsis_group.evaluated.high_program_residue.iter().any(
            |e| matches!(&e.item.location, LeftoverLocation::Path(p) if p.starts_with(&nsis_dir))
        ));

        // 5) 确认后每款软件单独开一个 quarantine 事务并可单独回滚
        let selections: Vec<BatchAppCleanupSelection> = report
            .leftover_groups
            .iter()
            .map(|g| BatchAppCleanupSelection {
                item_id: g.item_id.clone(),
                selected_item_ids: g
                    .evaluated
                    .high_program_residue
                    .iter()
                    .filter(|e| e.verdict.default_checked)
                    .map(|e| e.item.id.clone())
                    .collect(),
            })
            .collect();

        let tx_outcomes = execute_batch_leftover_cleanups(
            &report.leftover_groups,
            &selections,
            &CleanupOptions {
                quarantine_root: Some(q_root.clone()),
                ..Default::default()
            },
            None,
        );
        assert_eq!(tx_outcomes.len(), 3);
        for out in &tx_outcomes {
            assert!(out.result.is_ok(), "清理事务失败：{out:?}");
        }

        let txs = list_transactions_in(&q_root).unwrap();
        assert_eq!(txs.len(), 3, "必须为 3 款软件分别创建 3 笔独立隔离区事务");
        assert!(!msi_dir.exists());
        assert!(!nsis_uninst.exists());
        assert!(!custom_dir.exists());

        // 仅单独回滚 NSIS 事务，不影响其他软件
        let nsis_tx_id = tx_outcomes[1]
            .result
            .as_ref()
            .unwrap()
            .manifest
            .tx_id
            .clone();
        restore_all_in(
            &q_root,
            &nsis_tx_id,
            &RestoreOptions {
                quarantine_root: Some(q_root.clone()),
                ..Default::default()
            },
            None,
        )
        .unwrap();
        assert!(nsis_uninst.is_file());
        assert!(!msi_dir.exists());
        assert!(!custom_dir.exists());
    }

    #[test]
    fn skip_current_and_cancel_remaining_behave_cleanly_in_real_process_queue() {
        let temp = TempDirGuard::new("skip_cancel");
        let app1 = InstalledApp {
            key_name: "SkipApp1".to_owned(),
            name: "Skip App 1".to_owned(),
            uninstall_string: "cmd.exe /c ping -n 4 127.0.0.1 >nul".to_owned(),
            quiet_uninstall_string: "cmd.exe /c ping -n 4 127.0.0.1 >nul".to_owned(),
            ..Default::default()
        };
        let app2 = InstalledApp {
            key_name: "RunApp2".to_owned(),
            name: "Run App 2".to_owned(),
            uninstall_string: "cmd.exe /c exit 0".to_owned(),
            quiet_uninstall_string: "cmd.exe /c exit 0".to_owned(),
            ..Default::default()
        };
        let app3 = InstalledApp {
            key_name: "CancelApp3".to_owned(),
            name: "Cancel App 3".to_owned(),
            uninstall_string: "cmd.exe /c ping -n 4 127.0.0.1 >nul".to_owned(),
            quiet_uninstall_string: "cmd.exe /c ping -n 4 127.0.0.1 >nul".to_owned(),
            ..Default::default()
        };
        let app4 = InstalledApp {
            key_name: "NeverApp4".to_owned(),
            name: "Never App 4".to_owned(),
            uninstall_string: "cmd.exe /c exit 0".to_owned(),
            quiet_uninstall_string: "cmd.exe /c exit 0".to_owned(),
            ..Default::default()
        };

        let items = vec![
            BatchQueueItem::from_app_with_kind("q1", app1, InstallerKind::Unknown),
            BatchQueueItem::from_app_with_kind("q2", app2, InstallerKind::Unknown),
            BatchQueueItem::from_app_with_kind("q3", app3, InstallerKind::Unknown),
            BatchQueueItem::from_app_with_kind("q4", app4, InstallerKind::Unknown),
        ];
        let control = BatchQueueControl::new(items);
        let ctrl_thread = Arc::clone(&control);
        let mut scan_ctx = ScanContext::empty_for_test();
        scan_ctx.temp_dir = Some(temp.0.join("nonexistent"));

        let config = BatchQueueConfig {
            run_options: RunOptions {
                timeout: Some(Duration::from_secs(10)),
                verify_quiet_period: false,
                wait_msi_mutex: false,
                allow_elevation_via_worker: false,
                ..Default::default()
            },
            scan_leftovers_after_queue: true,
            scan_context_override: Some(scan_ctx),
            ..Default::default()
        };

        // 第 1 项启动后触发跳过当前；第 3 项启动后触发取消剩余
        let report = run_batch_queue(&control, &config, None, None, |ev| {
            if let BatchQueueEvent::ItemUpdated { item, .. } = ev {
                if item.item_id == "q1"
                    && item.status == BatchItemStatus::Running
                    && item.status_detail.contains("静默")
                {
                    let c = Arc::clone(&ctrl_thread);
                    std::thread::spawn(move || {
                        std::thread::sleep(Duration::from_millis(120));
                        c.skip_current();
                    });
                } else if item.item_id == "q3"
                    && item.status == BatchItemStatus::Running
                    && item.status_detail.contains("静默")
                {
                    let c = Arc::clone(&ctrl_thread);
                    std::thread::spawn(move || {
                        std::thread::sleep(Duration::from_millis(120));
                        c.cancel_remaining();
                    });
                }
            }
        });

        assert_eq!(report.items[0].status, BatchItemStatus::Skipped);
        assert_eq!(report.items[1].status, BatchItemStatus::Succeeded);
        assert_eq!(report.items[2].status, BatchItemStatus::Skipped);
        assert_eq!(report.items[3].status, BatchItemStatus::Skipped);
        assert!(report.cancelled_remaining);
        assert_eq!(report.leftover_groups.len(), 1);
        assert_eq!(report.leftover_groups[0].item_id, "q2");
    }

    #[test]
    fn nsis_residual_uninstaller_added_when_install_dir_missing_or_shared() {
        let temp = TempDirGuard::new("nsis_uninst");
        let shared_dir = temp.0.join("SharedTools");
        fs::create_dir_all(&shared_dir).unwrap();
        // 放一个无关子目录/exe 制造混装，使整目录被安全引擎拒绝，但 uninst.exe 本体必须作为 File 保留候选
        fs::write(shared_dir.join("other_a.exe"), b"a").unwrap();
        fs::write(shared_dir.join("other_b.exe"), b"b").unwrap();
        fs::write(shared_dir.join("other_c.exe"), b"c").unwrap();
        fs::write(shared_dir.join("other_d.exe"), b"d").unwrap();
        let uninst = shared_dir.join("my_nsis_uninst.exe");
        fs::write(&uninst, b"nsis-uninst").unwrap();

        let app = InstalledApp {
            key_name: "MyNsisApp".to_owned(),
            name: "My Nsis App".to_owned(),
            install_location: shared_dir.display().to_string(),
            uninstall_string: format!(r#""{}""#, uninst.display()),
            ..Default::default()
        };
        let mut scan_ctx = ScanContext::empty_for_test();
        scan_ctx.installed_apps = vec![app.clone()];

        let safety_ctx = SafetyContext::from_scan_context(&app, &scan_ctx);
        let report = scan_leftovers(&app, &scan_ctx);
        let mut evaluated = evaluate_leftovers(report.items, &safety_ctx);
        // 共享混装目录自身会被阻止
        assert!(!evaluated.blocked.is_empty());

        ensure_nsis_uninstaller_residual_included(&uninst, &safety_ctx, &mut evaluated);
        assert!(
            evaluated
                .high_program_residue
                .iter()
                .any(|e| matches!(&e.item.location, LeftoverLocation::Path(p) if p == &uninst)),
            "当安装目录被混装阻断时，NSIS uninst.exe 本体仍应进入高置信清理候选"
        );
    }
}
