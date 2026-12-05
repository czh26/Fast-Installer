//! 完整卸载主流程编排模块（供 GUI 与未来 CLI 共享复用）。
//!
//! 串联单应用卸载闭环：
//! 1. **卸载前评估（[`prepare_uninstall`]）**：区分 UWP / 标准 Win32 & MSI / `BROKEN_UNINSTALLER` 缺失卸载器引导；
//! 2. **进程树执行与未完成判定（[`assess_uninstaller_completion`]）**：结合 Job Object 退出结果、
//!    原 `Uninstall` 注册表键存在性及安装目录/卸载目标存在性，拦截用户中途取消或未完成场景；
//! 3. **残留扫描与安全裁决（[`scan_and_evaluate`] / [`scan_and_evaluate_current`]）**：
//!    串联 P1-3 只读扫描与 P1-4 零误删安全引擎，生成交互确认会话 [`LeftoverSession`]；
//! 4. **类型安全清理与事务隔离（[`LeftoverSession::execute_cleanup`]）**：
//!    通过 [`EvaluatedLeftovers::approve_by_ids`] 与 [`CleanupPlan::from_approved`] 强类型约束构造计划，
//!    调用 [`execute_cleanup`] 落盘事务并写入按日操作日志；
//! 5. **失败项重启后删除调度（[`schedule_reboot_deletes_for_tx`]）**：
//!    复用 P1-5 [`schedule_delete_on_reboot_with_options`]（支持提权 Worker），并同步回写 `manifest.json` 的 `pending_reboot` 标记。

use std::collections::HashSet;
use std::path::{Path, PathBuf};
use std::time::Duration;

use thiserror::Error;
use windows_registry::{CURRENT_USER, LOCAL_MACHINE};

use crate::broken_entry::check_broken_entry_eligible;
use crate::ipc::ElevatedClient;
use crate::leftovers::{LeftoverError, ScanContext, match_terms, scan_leftovers};
use crate::logger::{
    LogEntry, LogOutcome, LogStep, LoggerError, OperationLogger, current_log_file_path,
    global_logger,
};
use crate::model::{
    AppFlags, InstalledApp, LeftoverItem, LeftoverKind, LeftoverLocation, Scope, SourceKind,
};
use crate::quarantine::tx::{read_manifest, write_manifest_atomic};
use crate::quarantine::{
    CleanupOptions, CleanupPlan, DeleteMode, ItemExecStatus, QuarantineError, RebootDeleteOutcome,
    TxReport, default_quarantine_root, execute_cleanup, format_bytes_human,
    schedule_delete_on_reboot_with_options,
};
use crate::safety::path_guard::{
    KnownFoldersBlacklist, detect_mixed_install_dir, verify_path_against_guards,
};
use crate::safety::{
    CoreWhitelist, EvaluatedLeftovers, SafetyApproved, SafetyContext, SafetyError, SafetyGroup,
    evaluate_leftovers, ordinal_eq,
};
use crate::sources::SourceError;
use crate::sources::uwp::is_protected_uwp_package_name;
use crate::uninstall::runner::{
    RunOptions, RunOutcome, UninstallCompletionStatus, UninstallError, is_msi_command,
    run_and_wait_tree,
};
use crate::uninstall::{CommandSpec, expand_env, split_command};
use crate::unlock::UnlockError;

/// 卸载主流程编排错误类型。
#[derive(Debug, Error)]
pub enum WorkflowError {
    /// 卸载器启动或等待失败。
    #[error("{0}")]
    Uninstall(#[from] UninstallError),

    /// 进程占用探测或解除失败。
    #[error("{0}")]
    Unlock(#[from] UnlockError),

    /// 残留扫描失败。
    #[error("{0}")]
    Leftover(#[from] LeftoverError),

    /// 安全引擎拒绝操作或校验失败。
    #[error("{0}")]
    Safety(#[from] SafetyError),

    /// 事务隔离区清理或还原失败。
    #[error("{0}")]
    Quarantine(#[from] QuarantineError),

    /// 操作日志读写失败。
    #[error("{0}")]
    Logger(#[from] LoggerError),

    /// UWP / 数据源操作失败。
    #[error("{0}")]
    Source(#[from] SourceError),

    /// 用户未勾选任何可清理项目。
    #[error("请先勾选至少一条需要清理的残留项目")]
    NoItemsSelected,

    /// 流程状态不合法。
    #[error("卸载流程状态无效：{0}")]
    InvalidState(String),
}

/// 卸载前发现卸载器缺失或损坏（`BROKEN_UNINSTALLER`）时的风险引导信息。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BrokenUninstallerPrompt {
    /// 目标软件显示名称。
    pub app_name: String,
    /// 原卸载命令（若为空则显示“未提供”）。
    pub uninstall_command: String,
    /// 原安装目录。
    pub install_location: String,
    /// 注册表卸载键路径。
    pub registry_path: String,
    /// 缺失或失效原因说明。
    pub reason: String,
    /// 面向普通用户的风险告知与安全兜底说明。
    pub risk_warning: String,
    /// 该条目是否同时满足「仅删除失效注册表条目」条件。
    pub can_delete_broken_entry_directly: bool,
}

/// 卸载方式预检评估结果。
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum UninstallPreflight {
    /// 常规 Win32 / MSI 卸载器：可先执行进程占用预检再运行卸载器。
    Standard {
        /// 构造好的卸载命令规格。
        spec: CommandSpec,
        /// 供 Restart Manager 预检的文件/目录路径列表。
        precheck_paths: Vec<PathBuf>,
    },
    /// Windows 商店 / UWP / MSIX 应用：通过 `PackageManager` 异步卸载。
    Uwp {
        /// 包全名（`PackageFullName`）。
        package_full_name: String,
    },
    /// 卸载程序缺失或损坏（`BROKEN_UNINSTALLER`）：应弹出风险提示并提供「强制扫描残留」选项。
    BrokenUninstaller {
        /// 缺失引导信息与风险说明。
        prompt: BrokenUninstallerPrompt,
    },
    /// 受保护系统组件或缺少关键标识，无法卸载。
    Blocked {
        /// 中文阻断原因说明。
        reason: String,
    },
}

/// 卸载器退出后的完成度处置结论。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UninstallerStepDisposition {
    /// 卸载已完成（或原卸载键已移除），可直接进入残留扫描阶段。
    ReadyToScan,
    /// 卸载似乎未完成（例如等待被取消、非正常退出，或原 Uninstall 键与安装目标均仍在），
    /// 需询问用户「卸载似乎未完成，是否仍要扫描残留？」（默认不继续扫描）。
    NeedsIncompleteConfirmation,
}

/// 卸载器运行后的完成度判定详情。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UninstallerAssessment {
    /// 后续处置建议。
    pub disposition: UninstallerStepDisposition,
    /// 原 `Uninstall` 注册表键是否依然存在（非注册表条目为 `None`）。
    pub uninstall_key_still_present: Option<bool>,
    /// 原安装目录或主卸载程序目标是否依然存在。
    pub install_target_still_present: bool,
    /// 弹窗默认是否建议继续扫描（未完成场景强制为 `false`）。
    pub default_continue_scan: bool,
    /// 询问弹窗标题。
    pub prompt_title: String,
    /// 询问弹窗说明文本（包含「卸载似乎未完成，是否仍要扫描残留？」）。
    pub prompt_message: String,
    /// 一行状态栏摘要。
    pub summary_text: String,
}

/// 当前勾选状态下的实时清理统计。
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct SelectionStats {
    /// 当前共勾选的可清理项目数。
    pub selected_count: usize,
    /// 当前勾选项目的预计占用总字节数。
    pub selected_bytes: u64,
    /// 其中属于 `PersonalData` 个人数据分组的勾选数量（用于额外警告提示）。
    pub personal_selected_count: usize,
}

impl SelectionStats {
    /// 按所选删除模式生成用于确认窗底部实时展示的简体中文统计文案。
    pub fn format_footer_text(self, mode: DeleteMode) -> String {
        let size_str = format_bytes_human(self.selected_bytes);
        let base = match mode {
            DeleteMode::Quarantine => {
                format!(
                    "将移入隔离区：{} 项，共 {size_str}，可在撤销中心还原",
                    self.selected_count
                )
            }
            DeleteMode::RecycleBin => {
                format!(
                    "将移入系统回收站：{} 项，共 {size_str}（注册表项将备份至隔离区）",
                    self.selected_count
                )
            }
            DeleteMode::PermanentDelete => {
                format!(
                    "⚠ 将彻底永久删除：{} 项，共 {size_str}（不可在撤销中心还原）",
                    self.selected_count
                )
            }
            DeleteMode::Shred => {
                format!(
                    "⚠ 将粉碎覆写删除：{} 项，共 {size_str}（不可在撤销中心还原）",
                    self.selected_count
                )
            }
        };
        if self.personal_selected_count > 0 {
            format!(
                "{base}（⚠ 含 {} 项个人数据，请确认无误）",
                self.personal_selected_count
            )
        } else {
            base
        }
    }
}

/// 清理失败条目的详细描述（供结果弹窗与「安排重启后删除」使用）。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FailedCleanupItem {
    /// 残留项唯一 ID。
    pub item_id: String,
    /// 资源类型标签。
    pub kind: LeftoverKind,
    /// 用于界面展示的原始路径或注册表位置。
    pub location_display: String,
    /// 若为文件系统项则包含其磁盘路径。
    pub path: Option<PathBuf>,
    /// 中文失败原因说明。
    pub error_message: String,
    /// 是否为因占用/拒访失败且支持登记「重启后删除」的文件系统项。
    pub can_schedule_reboot_delete: bool,
    /// 是否已登记「重启后删除」。
    pub scheduled_reboot: bool,
}

/// 单次残留清理事务执行结果摘要。
#[derive(Debug, Clone)]
pub struct CleanupExecutionResult {
    /// 底层事务隔离区完整执行报告。
    pub report: TxReport,
    /// 本次写入的操作日志文件路径（若写入成功）。
    pub log_file: Option<PathBuf>,
    /// 执行失败的项目列表（含锁定/拒访原因及是否支持重启后删除）。
    pub failed_items: Vec<FailedCleanupItem>,
}

impl CleanupExecutionResult {
    /// 判断是否存在可安排「重启后删除」的失败文件系统条目。
    pub fn has_reboot_candidates(&self) -> bool {
        self.failed_items
            .iter()
            .any(|item| item.can_schedule_reboot_delete && !item.scheduled_reboot)
    }

    /// 收集全部待安排「重启后删除」的目标路径。
    pub fn reboot_candidate_paths(&self) -> Vec<PathBuf> {
        self.failed_items
            .iter()
            .filter(|item| item.can_schedule_reboot_delete && !item.scheduled_reboot)
            .filter_map(|item| item.path.clone())
            .collect()
    }
}

/// 批量调度「重启后删除」的结果汇总。
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct RebootScheduleSummary {
    /// 已成功加入重启后删除队列的路径。
    pub scheduled_paths: Vec<PathBuf>,
    /// 演练模式下预览的路径（`dry_run = true`）。
    pub dry_run_paths: Vec<PathBuf>,
    /// 调度失败的路径及中文原因。
    pub failed: Vec<(PathBuf, String)>,
}

/// 残留扫描 + 安全引擎裁决后的交互式确认与执行会话。
#[derive(Debug, Clone)]
pub struct LeftoverSession {
    /// 目标软件元数据。
    pub app: InstalledApp,
    /// 经 P1-4 安全引擎分 5 组裁决后的全部结果。
    pub evaluated: EvaluatedLeftovers,
    /// 本次残留扫描耗时。
    pub scan_elapsed: Duration,
    /// 扫描阶段跳过或受限提示。
    pub skipped_reasons: Vec<String>,
    /// 当前用户勾选准备清理的条目 ID 集合（仅允许 `verdict.allowed == true` 的条目入集）。
    checked_ids: HashSet<String>,
}

impl LeftoverSession {
    /// 从 [`EvaluatedLeftovers`] 构造交互会话，初始仅勾选 `verdict.default_checked == true` 的高置信程序残留项。
    pub fn new(
        app: InstalledApp,
        evaluated: EvaluatedLeftovers,
        scan_elapsed: Duration,
        skipped_reasons: Vec<String>,
    ) -> Self {
        let checked_ids: HashSet<String> = evaluated
            .items
            .iter()
            .filter(|entry| entry.verdict.allowed && entry.verdict.default_checked)
            .map(|entry| entry.item.id.clone())
            .collect();

        Self {
            app,
            evaluated,
            scan_elapsed,
            skipped_reasons,
            checked_ids,
        }
    }

    /// 查询指定条目当前是否被勾选。
    pub fn is_checked(&self, item_id: &str) -> bool {
        self.checked_ids.contains(item_id)
    }

    /// 切换单个条目的勾选状态；若条目不存在或被安全策略阻止（`allowed == false`），拒绝勾选并返回 `false`。
    pub fn set_checked(&mut self, item_id: &str, checked: bool) -> bool {
        let Some(entry) = self.evaluated.find_by_id(item_id) else {
            return false;
        };
        if !entry.verdict.allowed {
            self.checked_ids.remove(item_id);
            return false;
        }
        if checked {
            self.checked_ids.insert(item_id.to_owned());
        } else {
            self.checked_ids.remove(item_id);
        }
        true
    }

    /// 对指定安全分组批量执行「全选 / 全不选」；[`SafetyGroup::Blocked`] 分组始终保持只读不可选。
    pub fn set_group_checked(&mut self, group: SafetyGroup, checked: bool) {
        if group == SafetyGroup::Blocked {
            return;
        }
        let target_slice = match group {
            SafetyGroup::HighProgramResidue => &self.evaluated.high_program_residue,
            SafetyGroup::PersonalData => &self.evaluated.personal_data,
            SafetyGroup::MediumSuspected => &self.evaluated.medium_suspected,
            SafetyGroup::LowConfidence => &self.evaluated.low_confidence,
            SafetyGroup::Blocked => return,
        };
        for entry in target_slice {
            if checked && entry.verdict.allowed && !entry.verdict.danger_warning {
                self.checked_ids.insert(entry.item.id.clone());
            } else if !checked {
                self.checked_ids.remove(&entry.item.id);
            }
        }
    }

    /// 返回按扫描顺序排列的当前已勾选条目 ID 列表。
    pub fn selected_ids(&self) -> Vec<String> {
        self.evaluated
            .items
            .iter()
            .filter(|entry| entry.verdict.allowed && self.checked_ids.contains(&entry.item.id))
            .map(|entry| entry.item.id.clone())
            .collect()
    }

    /// 计算当前勾选列表的实时统计（数量、总体积及已勾选个人数据项数）。
    pub fn selection_stats(&self) -> SelectionStats {
        let mut stats = SelectionStats::default();
        for entry in &self.evaluated.items {
            if entry.verdict.allowed && self.checked_ids.contains(&entry.item.id) {
                stats.selected_count += 1;
                stats.selected_bytes = stats.selected_bytes.saturating_add(entry.item.size_bytes);
                if entry.group == SafetyGroup::PersonalData {
                    stats.personal_selected_count += 1;
                }
            }
        }
        stats
    }

    /// 通过安全引擎签发 [`SafetyApproved<LeftoverItem>`] 并构造类型安全的 [`CleanupPlan`]。
    pub fn build_cleanup_plan(&self) -> Result<CleanupPlan, WorkflowError> {
        let selected = self.selected_ids();
        if selected.is_empty() {
            return Err(WorkflowError::NoItemsSelected);
        }
        let approved: Vec<SafetyApproved<LeftoverItem>> =
            self.evaluated.approve_by_ids(&selected)?;
        Ok(CleanupPlan::from_approved(self.app.clone(), approved))
    }

    /// 执行当前勾选条目的清理事务（经安全引擎批准 -> [`execute_cleanup`] -> 写入操作日志）。
    pub fn execute_cleanup(
        &self,
        opts: &CleanupOptions,
        client: Option<&ElevatedClient>,
        logger: Option<&OperationLogger>,
    ) -> Result<CleanupExecutionResult, WorkflowError> {
        execute_checked_cleanup(
            &self.app,
            &self.evaluated,
            &self.selected_ids(),
            opts,
            client,
            logger,
        )
    }
}

/// 评估指定应用的卸载方式（UWP / 标准卸载器 / `BROKEN_UNINSTALLER` 引导 / 阻断）。
pub fn prepare_uninstall(
    app: &InstalledApp,
    logger: Option<&OperationLogger>,
) -> UninstallPreflight {
    let active_logger = logger.unwrap_or_else(|| global_logger());
    let app_name = app.display_name();

    if app.source_kind == SourceKind::Uwp {
        if app.flags.contains(AppFlags::SYSTEM_COMPONENT)
            || app.flags.contains(AppFlags::NO_REMOVE)
            || app.flags.contains(AppFlags::UPDATE_OR_HOTFIX)
            || is_protected_uwp_package_name(&app.package_id)
        {
            let reason = "受保护的 Windows 系统 UWP 组件不支持直接卸载".to_owned();
            active_logger.log_best_effort(&LogEntry {
                app_name,
                step: LogStep::Preflight,
                outcome: LogOutcome::Skipped,
                tx_id: None,
                detail: &reason,
            });
            return UninstallPreflight::Blocked { reason };
        }
        let pkg_id = app.package_id.trim();
        if pkg_id.is_empty() {
            let reason = "缺少 UWP PackageFullName，无法启动卸载".to_owned();
            active_logger.log_best_effort(&LogEntry {
                app_name,
                step: LogStep::Preflight,
                outcome: LogOutcome::Failed,
                tx_id: None,
                detail: &reason,
            });
            return UninstallPreflight::Blocked { reason };
        }
        active_logger.log_best_effort(&LogEntry {
            app_name,
            step: LogStep::Preflight,
            outcome: LogOutcome::Info,
            tx_id: None,
            detail: &format!("判定为 UWP/MSIX 应用包卸载：{pkg_id}"),
        });
        return UninstallPreflight::Uwp {
            package_full_name: pkg_id.to_owned(),
        };
    }

    // 拦截受保护系统组件、更新补丁、不可移除项及核心白名单应用（防止 Win32 / MSI 侧绕过保护）
    if app.flags.contains(AppFlags::SYSTEM_COMPONENT)
        || app.flags.contains(AppFlags::NO_REMOVE)
        || app.flags.contains(AppFlags::UPDATE_OR_HOTFIX)
    {
        let reason =
            "该条目属于系统组件、系统更新或标记为禁止移除的受保护项，已拒绝卸载".to_owned();
        active_logger.log_best_effort(&LogEntry {
            app_name,
            step: LogStep::Preflight,
            outcome: LogOutcome::Skipped,
            tx_id: None,
            detail: &reason,
        });
        return UninstallPreflight::Blocked { reason };
    }
    if let Some(hit) = CoreWhitelist::new_builtin().check_app_metadata(app) {
        let reason = format!("该软件命中核心保护白名单，禁止卸载：{}", hit.reason);
        active_logger.log_best_effort(&LogEntry {
            app_name,
            step: LogStep::Preflight,
            outcome: LogOutcome::Skipped,
            tx_id: None,
            detail: &reason,
        });
        return UninstallPreflight::Blocked { reason };
    }

    let raw_cmd = representative_uninstall_cmd(app).to_owned();
    let broken_flag = app.flags.contains(AppFlags::BROKEN_UNINSTALLER);
    let spec_res = CommandSpec::from_installed_app(app);

    let broken_reason = if broken_flag {
        Some("注册表中的主卸载程序在磁盘上已不存在（BROKEN_UNINSTALLER）".to_owned())
    } else {
        match &spec_res {
            Err(_) => Some("该条目未配置有效的卸载命令行".to_owned()),
            Ok(spec)
                if !app.is_msi && !is_msi_command(spec) && is_explicit_missing_exe(&spec.file) =>
            {
                Some(format!("卸载可执行文件不存在：{}", spec.file))
            }
            Ok(_) => None,
        }
    };

    if let Some(reason) = broken_reason {
        let prompt = BrokenUninstallerPrompt {
            app_name: app_name.to_owned(),
            uninstall_command: if raw_cmd.is_empty() {
                "（未提供）".to_owned()
            } else {
                raw_cmd
            },
            install_location: app.install_location.trim().to_owned(),
            registry_path: app.registry_path.trim().to_owned(),
            reason: reason.clone(),
            risk_warning: "跳过原厂卸载器直接「强制清理（扫描残留）」不会运行软件自带的注销、反注册服务或自定义清理脚本，若软件包含共享组件可能需人工复核（也称为「强制扫描残留」）。\n\n安全兜底：扫描结果仍会严格经过零误删安全引擎裁决（个人数据与共享目录受保护），并默认移入自管事务隔离区（可随时在撤销中心 100% 还原）。".to_owned(),
            can_delete_broken_entry_directly: check_broken_entry_eligible(app).is_ok(),
        };
        active_logger.log_best_effort(&LogEntry {
            app_name,
            step: LogStep::BrokenGuide,
            outcome: LogOutcome::Warning,
            tx_id: None,
            detail: &reason,
        });
        return UninstallPreflight::BrokenUninstaller { prompt };
    }

    let Ok(spec) = spec_res else {
        let reason = "无法解析卸载命令".to_owned();
        return UninstallPreflight::Blocked { reason };
    };

    let precheck_paths = collect_precheck_paths(app, &spec);
    active_logger.log_best_effort(&LogEntry {
        app_name,
        step: LogStep::Preflight,
        outcome: LogOutcome::Success,
        tx_id: None,
        detail: &format!(
            "准备运行卸载器：{} {}（预检路径 {} 个）",
            spec.file,
            spec.params,
            precheck_paths.len()
        ),
    });
    UninstallPreflight::Standard {
        spec,
        precheck_paths,
    }
}

/// 收集供 Restart Manager 卸载前占用预检的文件与安装目录路径（自动过滤系统核心目录、白名单与混装目录）。
pub fn collect_precheck_paths(app: &InstalledApp, spec: &CommandSpec) -> Vec<PathBuf> {
    let mut paths = Vec::new();
    let blacklist = KnownFoldersBlacklist::capture_current();
    let whitelist = CoreWhitelist::new_builtin();
    let terms = match_terms(app);

    if let Some(loc_path) = resolve_existing_path(&app.install_location)
        && let Ok(norm) = verify_path_against_guards(&loc_path, &blacklist, &whitelist)
        && detect_mixed_install_dir(norm.as_path(), &terms).is_none()
    {
        paths.push(loc_path);
    }

    let exe_clean = spec.file.trim().trim_matches('"').trim();
    if !exe_clean.is_empty() {
        let exe = Path::new(exe_clean);
        if exe.is_absolute()
            && exe.exists()
            && verify_path_against_guards(exe, &blacklist, &whitelist).is_ok()
            && !paths.iter().any(|p| p == exe)
        {
            paths.push(exe.to_path_buf());
        }
    }
    paths
}

/// 卸载器进程树退出后，结合原 `Uninstall` 键与安装目标存在性判定是否已真实完成。
///
/// 当原 `Uninstall` 注册表键**依然存在**且安装目录/卸载目标**依然存在**时（或等待被取消/超时），
/// 返回 [`UninstallerStepDisposition::NeedsIncompleteConfirmation`]（「卸载似乎未完成，是否仍要扫描残留？」），
/// 且 `default_continue_scan = false`（默认不继续扫描）。
pub fn assess_uninstaller_completion(
    app: &InstalledApp,
    spec: Option<&CommandSpec>,
    outcome: &RunOutcome,
    logger: Option<&OperationLogger>,
) -> UninstallerAssessment {
    let active_logger = logger.unwrap_or_else(|| global_logger());
    let app_name = app.display_name();

    let uninstall_key_still_present = outcome
        .uninstall_key_gone
        .map(|gone| !gone)
        .or_else(|| probe_app_registry_key_exists(app, spec));
    let install_target_still_present = is_uninstall_target_present(app, spec);

    let secs = outcome.elapsed.as_secs_f64();

    if outcome.cancelled {
        let summary = format!("已停止等待「{app_name}」的卸载程序（进程树可能仍在后台运行）");
        let assessment = UninstallerAssessment {
            disposition: UninstallerStepDisposition::NeedsIncompleteConfirmation,
            uninstall_key_still_present,
            install_target_still_present,
            default_continue_scan: false,
            prompt_title: format!("卸载似乎未完成 — {app_name}"),
            prompt_message: "您已取消等待卸载程序结束，或原卸载进程树仍在运行。\n\n卸载似乎未完成，是否仍要扫描残留？（默认不继续扫描）".to_owned(),
            summary_text: summary.clone(),
        };
        active_logger.log_best_effort(&LogEntry {
            app_name,
            step: LogStep::CompletionCheck,
            outcome: LogOutcome::Cancelled,
            tx_id: None,
            detail: &summary,
        });
        return assessment;
    }

    if uninstall_key_still_present == Some(true)
        || outcome.install_dir_quiet == Some(false)
        || outcome.completion_status
            == crate::uninstall::UninstallCompletionStatus::CancelledOrStillPresent
    {
        let reason_detail =
            if uninstall_key_still_present == Some(true) && install_target_still_present {
                "原 Uninstall 注册表键与安装目标仍在"
            } else if uninstall_key_still_present == Some(true) {
                "原 Uninstall 注册表键仍然存在"
            } else if outcome.install_dir_quiet == Some(false) {
                "安装目录仍在写入变化，疑似后台异步卸载尚未完成"
            } else {
                "卸载完成核验判定为未完成或用户取消"
            };
        let summary = format!(
            "「{app_name}」卸载似乎未完成（{reason_detail}，退出码 {}，用时 {secs:.1}s）",
            outcome.root_exit_code
        );
        let assessment = UninstallerAssessment {
            disposition: UninstallerStepDisposition::NeedsIncompleteConfirmation,
            uninstall_key_still_present,
            install_target_still_present,
            default_continue_scan: false,
            prompt_title: format!("卸载似乎未完成 — {app_name}"),
            prompt_message: format!(
                "检测到卸载程序退出后（退出码 {}），{reason_detail}；如果您在向导中点击了「取消」或异步卸载仍在进行，请勿继续清理。\n\n卸载似乎未完成，是否仍要扫描残留？",
                outcome.root_exit_code
            ),
            summary_text: summary.clone(),
        };
        active_logger.log_best_effort(&LogEntry {
            app_name,
            step: LogStep::CompletionCheck,
            outcome: LogOutcome::Warning,
            tx_id: None,
            detail: &summary,
        });
        return assessment;
    }

    if outcome.timed_out {
        let summary = format!("等待「{app_name}」卸载程序超时（用时 {secs:.1}s）");
        let assessment = UninstallerAssessment {
            disposition: UninstallerStepDisposition::NeedsIncompleteConfirmation,
            uninstall_key_still_present,
            install_target_still_present,
            default_continue_scan: false,
            prompt_title: format!("卸载似乎未完成 — {app_name}"),
            prompt_message: "等待卸载程序退出已超时，无法确认其是否已在后台执行完毕。\n\n卸载似乎未完成，是否仍要扫描残留？".to_owned(),
            summary_text: summary.clone(),
        };
        active_logger.log_best_effort(&LogEntry {
            app_name,
            step: LogStep::CompletionCheck,
            outcome: LogOutcome::Warning,
            tx_id: None,
            detail: &summary,
        });
        return assessment;
    }

    if outcome.root_exit_code != 0
        && (uninstall_key_still_present == Some(true)
            || (uninstall_key_still_present.is_none() && install_target_still_present))
    {
        let summary = format!(
            "「{app_name}」卸载程序返回非零退出码 {} 且目标仍存在（用时 {secs:.1}s）",
            outcome.root_exit_code
        );
        let assessment = UninstallerAssessment {
            disposition: UninstallerStepDisposition::NeedsIncompleteConfirmation,
            uninstall_key_still_present,
            install_target_still_present,
            default_continue_scan: false,
            prompt_title: format!("卸载似乎未完成 — {app_name}"),
            prompt_message: format!(
                "卸载命令退出码为 {}，且原 Uninstall 注册表键或安装目标依然存在。\n\n卸载似乎未完成，是否仍要扫描残留？",
                outcome.root_exit_code
            ),
            summary_text: summary.clone(),
        };
        active_logger.log_best_effort(&LogEntry {
            app_name,
            step: LogStep::CompletionCheck,
            outcome: LogOutcome::Warning,
            tx_id: None,
            detail: &summary,
        });
        return assessment;
    }

    let status_note = match outcome.completion_status {
        UninstallCompletionStatus::Completed => "已完成",
        UninstallCompletionStatus::CancelledOrStillPresent => "核心卸载项已变更",
        UninstallCompletionStatus::Unknown => "已退出",
    };
    let summary = format!(
        "「{app_name}」卸载程序{status_note}（进程数 {}，退出码 {}，用时 {secs:.1}s）",
        outcome.total_processes_spawned, outcome.root_exit_code
    );
    active_logger.log_best_effort(&LogEntry {
        app_name,
        step: LogStep::CompletionCheck,
        outcome: LogOutcome::Success,
        tx_id: None,
        detail: &summary,
    });

    UninstallerAssessment {
        disposition: UninstallerStepDisposition::ReadyToScan,
        uninstall_key_still_present,
        install_target_still_present,
        default_continue_scan: true,
        prompt_title: String::new(),
        prompt_message: String::new(),
        summary_text: summary,
    }
}

/// 运行原卸载器并等待整个进程树退出，随后执行完成度判定（同时记录操作日志）。
pub fn run_uninstaller_and_assess(
    app: &InstalledApp,
    spec: &CommandSpec,
    opts: &RunOptions,
    client: Option<&ElevatedClient>,
    logger: Option<&OperationLogger>,
) -> Result<(RunOutcome, UninstallerAssessment), WorkflowError> {
    let active_logger = logger.unwrap_or_else(|| global_logger());
    let app_name = app.display_name();

    let outcome = match run_and_wait_tree(spec, opts, client) {
        Ok(out) => out,
        Err(err) => {
            active_logger.log_best_effort(&LogEntry {
                app_name,
                step: LogStep::Uninstaller,
                outcome: LogOutcome::Failed,
                tx_id: None,
                detail: &format!("运行卸载器失败：{err}"),
            });
            return Err(WorkflowError::Uninstall(err));
        }
    };

    let run_outcome_level = if outcome.cancelled {
        LogOutcome::Cancelled
    } else if outcome.timed_out || outcome.root_exit_code != 0 {
        LogOutcome::Warning
    } else {
        LogOutcome::Success
    };
    active_logger.log_best_effort(&LogEntry {
        app_name,
        step: LogStep::Uninstaller,
        outcome: run_outcome_level,
        tx_id: None,
        detail: &format!(
            "退出码={}，进程总数={}，峰值={}，提权={}，耗时={:.2}s",
            outcome.root_exit_code,
            outcome.total_processes_spawned,
            outcome.peak_processes,
            outcome.used_elevation,
            outcome.elapsed.as_secs_f64()
        ),
    });

    let assessment = assess_uninstaller_completion(app, Some(spec), &outcome, Some(active_logger));
    Ok((outcome, assessment))
}

/// 在给定扫描与安全上下文中执行只读残留扫描 + 零误删安全裁决，返回 [`LeftoverSession`]。
pub fn scan_and_evaluate(
    app: &InstalledApp,
    scan_ctx: &ScanContext,
    safety_ctx: &SafetyContext,
    logger: Option<&OperationLogger>,
) -> LeftoverSession {
    let active_logger = logger.unwrap_or_else(|| global_logger());
    let app_name = app.display_name();

    let report = scan_leftovers(app, scan_ctx);
    let scan_ms = report.elapsed.as_secs_f64() * 1000.0;
    active_logger.log_best_effort(&LogEntry {
        app_name,
        step: LogStep::LeftoverScan,
        outcome: LogOutcome::Info,
        tx_id: None,
        detail: &format!(
            "扫描产出 {} 条候选残留（用时 {scan_ms:.1} ms，文件扫描 {:.1} ms，跳过提示 {} 条）",
            report.items.len(),
            report.file_scan_elapsed.as_secs_f64() * 1000.0,
            report.skipped_reasons.len()
        ),
    });

    let evaluated = evaluate_leftovers(report.items, safety_ctx);
    active_logger.log_best_effort(&LogEntry {
        app_name,
        step: LogStep::SafetyVerdict,
        outcome: LogOutcome::Success,
        tx_id: None,
        detail: &format!(
            "安全裁决完成：总计 {} 项（程序残留 {} · 个人数据 {} · 疑似 {} · 低置信 {} · 已阻止 {}）",
            evaluated.items.len(),
            evaluated.high_program_residue.len(),
            evaluated.personal_data.len(),
            evaluated.medium_suspected.len(),
            evaluated.low_confidence.len(),
            evaluated.blocked.len()
        ),
    });

    LeftoverSession::new(
        app.clone(),
        evaluated,
        report.elapsed,
        report.skipped_reasons,
    )
}

/// 自动采集当前系统环境 [`ScanContext`] 与 [`SafetyContext`] 后执行残留扫描与安全裁决。
pub fn scan_and_evaluate_current(
    app: &InstalledApp,
    installed_apps: Vec<InstalledApp>,
    logger: Option<&OperationLogger>,
) -> Result<LeftoverSession, WorkflowError> {
    let scan_ctx = ScanContext::capture_current(installed_apps)?;
    let safety_ctx = SafetyContext::from_scan_context(app, &scan_ctx);
    Ok(scan_and_evaluate(app, &scan_ctx, &safety_ctx, logger))
}

/// 将用户勾选的条目 ID 列表经安全引擎签发 [`SafetyApproved`]、构造 [`CleanupPlan`]、
/// 执行事务隔离清理并记录结构化操作日志。
pub fn execute_checked_cleanup(
    app: &InstalledApp,
    evaluated: &EvaluatedLeftovers,
    selected_ids: &[String],
    opts: &CleanupOptions,
    client: Option<&ElevatedClient>,
    logger: Option<&OperationLogger>,
) -> Result<CleanupExecutionResult, WorkflowError> {
    if selected_ids.is_empty() {
        return Err(WorkflowError::NoItemsSelected);
    }

    let active_logger = logger.unwrap_or_else(|| global_logger());
    let app_name = app.display_name();

    let approved = evaluated.approve_by_ids(selected_ids)?;
    let total_planned_bytes: u64 = approved.iter().map(|a| a.inner().size_bytes).sum();

    active_logger.log_best_effort(&LogEntry {
        app_name,
        step: LogStep::LeftoverConfirm,
        outcome: LogOutcome::Info,
        tx_id: None,
        detail: &format!(
            "用户确认清理 {} 项（约 {}），删除模式={}，演练={}",
            approved.len(),
            format_bytes_human(total_planned_bytes),
            opts.delete_mode.label(),
            opts.dry_run
        ),
    });

    let plan = CleanupPlan::from_approved(app.clone(), approved);
    let report = match execute_cleanup(plan, opts, client) {
        Ok(rep) => rep,
        Err(err) => {
            let outcome = if matches!(err, QuarantineError::ElevationCancelled) {
                LogOutcome::Cancelled
            } else {
                LogOutcome::Failed
            };
            active_logger.log_best_effort(&LogEntry {
                app_name,
                step: LogStep::QuarantineCleanup,
                outcome,
                tx_id: None,
                detail: &format!("清理事务执行失败：{err}"),
            });
            return Err(WorkflowError::Quarantine(err));
        }
    };

    let tx_id = report.manifest.tx_id.clone();
    let failed_items: Vec<FailedCleanupItem> = report
        .manifest
        .items
        .iter()
        .filter(|i| i.status == ItemExecStatus::Failed)
        .map(|item| {
            let err_msg = item
                .error_message
                .clone()
                .unwrap_or_else(|| "清理失败（未知原因）".to_owned());
            let fs_path = match &item.location {
                LeftoverLocation::Path(p) => Some(p.clone()),
                LeftoverLocation::Registry { .. }
                | LeftoverLocation::Service { .. }
                | LeftoverLocation::ScheduledTask { .. }
                | LeftoverLocation::FirewallRule { .. }
                | LeftoverLocation::EnvPathSegment { .. }
                | LeftoverLocation::SharedDllRef { .. } => None,
            };
            let can_reboot =
                fs_path.as_ref().is_some_and(|p| p.exists()) && is_lock_or_access_failure(&err_msg);
            FailedCleanupItem {
                item_id: item.id.clone(),
                kind: item.kind,
                location_display: item.location.display_path(),
                path: fs_path,
                error_message: err_msg,
                can_schedule_reboot_delete: can_reboot,
                scheduled_reboot: item.pending_reboot,
            }
        })
        .collect();

    let log_outcome = if report.failed_count == 0 {
        LogOutcome::Success
    } else if report.succeeded_count > 0 {
        LogOutcome::Warning
    } else {
        LogOutcome::Failed
    };

    let detail = format!(
        "模式={}，成功 {} 项，失败 {} 项，释放 {}，事务目录={}",
        opts.delete_mode.label(),
        report.succeeded_count,
        report.failed_count,
        format_bytes_human(report.manifest.total_bytes_freed),
        report.tx_dir.display()
    );
    let log_file = active_logger
        .log_entry(&LogEntry {
            app_name,
            step: LogStep::QuarantineCleanup,
            outcome: log_outcome,
            tx_id: Some(&tx_id),
            detail: &detail,
        })
        .ok();

    for failed in &failed_items {
        active_logger.log_best_effort(&LogEntry {
            app_name,
            step: LogStep::QuarantineCleanup,
            outcome: LogOutcome::Failed,
            tx_id: Some(&tx_id),
            detail: &format!(
                "失败项 [{}]：{}",
                failed.location_display, failed.error_message
            ),
        });
    }

    Ok(CleanupExecutionResult {
        report,
        log_file,
        failed_items,
    })
}

/// 为清理失败的锁定/拒访文件系统路径批量登记「重启后删除」（`MOVEFILE_DELAY_UNTIL_REBOOT`），
/// 并在非演练模式下同步更新对应事务 `manifest.json` 中的 `pending_reboot` 状态。
pub fn schedule_reboot_deletes_for_tx(
    app_name: &str,
    quarantine_root: Option<&Path>,
    tx_id: &str,
    paths: &[PathBuf],
    dry_run: bool,
    client: Option<&ElevatedClient>,
    logger: Option<&OperationLogger>,
) -> Result<RebootScheduleSummary, WorkflowError> {
    let active_logger = logger.unwrap_or_else(|| global_logger());
    let mut summary = RebootScheduleSummary::default();
    let mut seen = HashSet::new();

    for path in paths {
        let key = path.to_string_lossy().to_lowercase();
        if !seen.insert(key) {
            continue;
        }
        match schedule_delete_on_reboot_with_options(path, dry_run, client) {
            Ok(RebootDeleteOutcome::Scheduled { path: sched, .. }) => {
                summary.scheduled_paths.push(sched);
            }
            Ok(RebootDeleteOutcome::DryRun { path: dry_p, .. }) => {
                summary.dry_run_paths.push(dry_p);
            }
            Err(QuarantineError::ElevationCancelled) => {
                if !dry_run && !summary.scheduled_paths.is_empty() {
                    let _ = mark_manifest_pending_reboot(
                        quarantine_root,
                        tx_id,
                        &summary.scheduled_paths,
                    );
                }
                active_logger.log_best_effort(&LogEntry {
                    app_name,
                    step: LogStep::RebootDelete,
                    outcome: LogOutcome::Cancelled,
                    tx_id: Some(tx_id),
                    detail: "用户取消了管理员提权，未能登记重启后删除",
                });
                return Err(WorkflowError::Quarantine(
                    QuarantineError::ElevationCancelled,
                ));
            }
            Err(err) => {
                summary.failed.push((path.clone(), err.to_string()));
            }
        }
    }

    if !dry_run && !summary.scheduled_paths.is_empty() {
        mark_manifest_pending_reboot(quarantine_root, tx_id, &summary.scheduled_paths)?;
    }

    let outcome = if summary.failed.is_empty() {
        LogOutcome::Success
    } else if !summary.scheduled_paths.is_empty() || !summary.dry_run_paths.is_empty() {
        LogOutcome::Warning
    } else {
        LogOutcome::Failed
    };
    active_logger.log_best_effort(&LogEntry {
        app_name,
        step: LogStep::RebootDelete,
        outcome,
        tx_id: Some(tx_id),
        detail: &format!(
            "安排重启删除：成功 {} 项，演练 {} 项，失败 {} 项",
            summary.scheduled_paths.len(),
            summary.dry_run_paths.len(),
            summary.failed.len()
        ),
    });

    Ok(summary)
}

/// 判断失败原因文本是否指示文件占用（`ERROR_SHARING_VIOLATION`）或权限拒访（`ERROR_ACCESS_DENIED`）。
pub fn is_lock_or_access_failure(msg: &str) -> bool {
    let lower = msg.to_ascii_lowercase();
    msg.contains("占用")
        || msg.contains("权限不足")
        || msg.contains("访问被拒绝")
        || msg.contains("拒访")
        || lower.contains("sharing")
        || lower.contains("access denied")
        || lower.contains("0x5")
        || lower.contains("0x20")
}

/// 返回默认操作日志今日路径的快捷包装，便于界面展示日志提示。
pub fn current_operation_log_path(logger: Option<&OperationLogger>) -> PathBuf {
    logger
        .map(OperationLogger::current_file_path)
        .unwrap_or_else(current_log_file_path)
}

fn mark_manifest_pending_reboot(
    quarantine_root: Option<&Path>,
    tx_id: &str,
    scheduled_paths: &[PathBuf],
) -> Result<(), WorkflowError> {
    let trimmed = tx_id.trim();
    if trimmed.is_empty() {
        return Ok(());
    }
    let root = quarantine_root
        .map(Path::to_path_buf)
        .unwrap_or_else(default_quarantine_root);
    let tx_dir = root.join(trimmed);
    if !tx_dir.is_dir() {
        return Ok(());
    }
    let mut manifest = read_manifest(&tx_dir)?;
    let mut changed = false;
    for item in &mut manifest.items {
        if let LeftoverLocation::Path(orig) = &item.location {
            let orig_str = orig.to_string_lossy();
            if scheduled_paths
                .iter()
                .any(|p| ordinal_eq(&p.to_string_lossy(), &orig_str))
                && !item.pending_reboot
            {
                item.pending_reboot = true;
                changed = true;
            }
        }
    }
    if changed {
        write_manifest_atomic(&tx_dir, &manifest)?;
    }
    Ok(())
}

fn representative_uninstall_cmd(app: &InstalledApp) -> &str {
    if !app.uninstall_string.trim().is_empty() {
        app.uninstall_string.trim()
    } else {
        app.quiet_uninstall_string.trim()
    }
}

fn resolve_existing_path(raw: &str) -> Option<PathBuf> {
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
        if !expanded.trim().is_empty() {
            let ep = Path::new(expanded.trim());
            if ep.exists() {
                return Some(ep.to_path_buf());
            }
        }
    }
    None
}

fn is_explicit_missing_exe(raw_file: &str) -> bool {
    let clean = raw_file.trim().trim_matches('"').trim();
    if clean.is_empty() {
        return true;
    }
    let expanded = expand_env(clean);
    let target = expanded.trim().trim_matches('"').trim();
    let has_path =
        target.contains('\\') || target.contains('/') || target.as_bytes().get(1) == Some(&b':');
    if !has_path {
        return false;
    }
    let path = Path::new(target);
    if path.is_file() {
        return false;
    }
    if path.extension().is_none() {
        for ext in [".exe", ".cmd", ".bat"] {
            if PathBuf::from(format!("{target}{ext}")).is_file() {
                return false;
            }
        }
    }
    true
}

fn is_uninstall_target_present(app: &InstalledApp, spec: Option<&CommandSpec>) -> bool {
    if resolve_existing_path(&app.install_location).is_some() {
        return true;
    }
    if let Some(s) = spec {
        let file = s.file.trim().trim_matches('"').trim();
        if !file.is_empty() {
            let p = Path::new(file);
            if p.is_absolute() && p.is_file() && !is_system_host_path(p) {
                return true;
            }
        }
    }
    // 兼容未传入 spec 但自身有显式卸载程序路径的情况
    let raw_cmd = representative_uninstall_cmd(app);
    if !raw_cmd.is_empty() && !app.is_msi {
        let expanded = expand_env(raw_cmd);
        let (exe_raw, _) = split_command(&expanded);
        let exe_clean = exe_raw.trim().trim_matches('"').trim();
        if !exe_clean.is_empty() {
            let p = Path::new(exe_clean);
            if p.is_absolute() && p.is_file() && !is_system_host_path(p) {
                return true;
            }
        }
    }
    false
}

fn is_system_host_path(path: &Path) -> bool {
    let lower = path.to_string_lossy().to_ascii_lowercase();
    std::env::var_os("SystemRoot")
        .map(|r| lower.starts_with(&format!("{}\\", r.to_string_lossy().to_ascii_lowercase())))
        .unwrap_or(false)
}

fn probe_app_registry_key_exists(app: &InstalledApp, spec: Option<&CommandSpec>) -> Option<bool> {
    let raw_path = spec
        .and_then(|s| s.uninstall_registry_path.as_deref())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .or_else(|| {
            let rp = app.registry_path.trim();
            if !rp.is_empty() { Some(rp) } else { None }
        });

    let owned_fallback;
    let target_raw = match raw_path {
        Some(p) => p,
        None => {
            let key_name = app.key_name.trim();
            let scope = app.scope?;
            if key_name.is_empty() {
                return None;
            }
            owned_fallback = scope.registry_path(key_name);
            &owned_fallback
        }
    };

    let trimmed = target_raw.trim().trim_matches('\\');
    if trimmed.is_empty() {
        return None;
    }
    let lower = trimmed.to_ascii_lowercase();
    let (scope, subkey) = if let Some(rest) = lower
        .strip_prefix("hklm\\")
        .or_else(|| lower.strip_prefix("hkey_local_machine\\"))
    {
        let offset = trimmed.len() - rest.len();
        let orig_rest = &trimmed[offset..];
        if let Some(wow_rest) = rest.strip_prefix("software\\wow6432node\\") {
            let wow_offset = orig_rest.len() - wow_rest.len();
            (
                app.scope.unwrap_or(Scope::MachineX86),
                format!("SOFTWARE\\{}", &orig_rest[wow_offset..]),
            )
        } else {
            (app.scope.unwrap_or(Scope::MachineX64), orig_rest.to_owned())
        }
    } else if let Some(rest) = lower
        .strip_prefix("hkcu\\")
        .or_else(|| lower.strip_prefix("hkey_current_user\\"))
    {
        let offset = trimmed.len() - rest.len();
        (Scope::User, trimmed[offset..].to_owned())
    } else {
        (app.scope?, trimmed.to_owned())
    };

    let exists = match scope {
        Scope::MachineX64 => LOCAL_MACHINE
            .options()
            .read()
            .wow64_64()
            .open(&subkey)
            .is_ok(),
        Scope::MachineX86 => LOCAL_MACHINE
            .options()
            .read()
            .wow64_32()
            .open(&subkey)
            .is_ok(),
        Scope::User => CURRENT_USER.options().read().open(&subkey).is_ok(),
    };
    Some(exists)
}

#[cfg(test)]
mod tests {
    use std::fs;
    use std::sync::atomic::{AtomicU64, Ordering};
    use std::time::{SystemTime, UNIX_EPOCH};

    use super::*;

    static WF_SEQ: AtomicU64 = AtomicU64::new(0);

    struct TempDirGuard(PathBuf);

    impl TempDirGuard {
        fn new(tag: &str) -> Self {
            let seq = WF_SEQ.fetch_add(1, Ordering::Relaxed);
            let path = std::env::temp_dir().join(format!(
                "fu_wf_{tag}_{}_{}_{}",
                std::process::id(),
                SystemTime::now()
                    .duration_since(UNIX_EPOCH)
                    .map(|d| d.as_nanos())
                    .unwrap_or(0),
                seq
            ));
            fs::create_dir_all(&path).expect("创建临时目录失败");
            Self(path)
        }
    }

    impl Drop for TempDirGuard {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    fn prepare_uninstall_detects_broken_uwp_and_standard() {
        let temp = TempDirGuard::new("preflight");
        let log_dir = temp.0.join("logs");
        let logger = OperationLogger::new(&log_dir);

        // 1) BROKEN_UNINSTALLER 引导
        let broken = InstalledApp {
            key_name: "BrokenDemo".into(),
            scope: Some(Scope::User),
            registry_path: Scope::User.registry_path("BrokenDemo"),
            name: "Broken Demo".into(),
            uninstall_string: temp.0.join("missing_uninst.exe").display().to_string(),
            flags: AppFlags::BROKEN_UNINSTALLER,
            ..Default::default()
        };
        match prepare_uninstall(&broken, Some(&logger)) {
            UninstallPreflight::BrokenUninstaller { prompt } => {
                assert!(prompt.risk_warning.contains("隔离区"));
                assert!(prompt.can_delete_broken_entry_directly);
            }
            other => panic!("应当返回 BrokenUninstaller 引导，实际：{other:?}"),
        }

        // 2) UWP 系统组件阻断与普通 UWP 放行
        let uwp_sys = InstalledApp {
            name: "System Store Core".into(),
            source_kind: SourceKind::Uwp,
            package_id: "Sys.Core_1.0_x64__abc".into(),
            flags: AppFlags::SYSTEM_COMPONENT,
            ..Default::default()
        };
        assert!(matches!(
            prepare_uninstall(&uwp_sys, Some(&logger)),
            UninstallPreflight::Blocked { .. }
        ));

        let uwp_user = InstalledApp {
            name: "User Store App".into(),
            source_kind: SourceKind::Uwp,
            package_id: "User.App_1.0_x64__abc".into(),
            ..Default::default()
        };
        assert!(matches!(
            prepare_uninstall(&uwp_user, Some(&logger)),
            UninstallPreflight::Uwp { .. }
        ));

        // 3) 标准卸载器预检
        let install_dir = temp.0.join("StdApp");
        fs::create_dir_all(&install_dir).unwrap();
        let uninst = install_dir.join("uninst.exe");
        fs::write(&uninst, b"MZ").unwrap();
        let std_app = InstalledApp {
            key_name: "StdApp".into(),
            scope: Some(Scope::User),
            registry_path: Scope::User.registry_path("StdApp"),
            name: "Std App".into(),
            install_location: install_dir.display().to_string(),
            uninstall_string: format!("\"{}\"", uninst.display()),
            ..Default::default()
        };
        match prepare_uninstall(&std_app, Some(&logger)) {
            UninstallPreflight::Standard { precheck_paths, .. } => {
                assert!(precheck_paths.contains(&install_dir));
                assert!(precheck_paths.contains(&uninst));
            }
            other => panic!("应当返回 Standard，实际：{other:?}"),
        }
    }

    #[test]
    fn incomplete_detection_triggers_when_key_and_dir_both_remain() {
        let temp = TempDirGuard::new("incomplete");
        let install_dir = temp.0.join("StillHereApp");
        fs::create_dir_all(&install_dir).unwrap();

        let app = InstalledApp {
            key_name: "StillHereApp".into(),
            scope: Some(Scope::User),
            name: "Still Here App".into(),
            install_location: install_dir.display().to_string(),
            uninstall_string: "cmd.exe /c exit 0".into(),
            ..Default::default()
        };

        // 情况 A：键仍在 (uninstall_key_gone == Some(false)) 且安装目录仍在 -> 提示未完成，默认不扫描
        let outcome_still = RunOutcome {
            root_exit_code: 0,
            peak_processes: 1,
            total_processes_spawned: 1,
            elapsed: Duration::from_millis(20),
            timed_out: false,
            cancelled: false,
            used_elevation: false,
            uninstall_key_gone: Some(false),
            install_dir_quiet: Some(true),
            completion_status: UninstallCompletionStatus::CancelledOrStillPresent,
        };
        let logger = OperationLogger::new(temp.0.join("logs"));
        let assess_a = assess_uninstaller_completion(&app, None, &outcome_still, Some(&logger));
        assert_eq!(
            assess_a.disposition,
            UninstallerStepDisposition::NeedsIncompleteConfirmation
        );
        assert!(!assess_a.default_continue_scan);
        assert!(assess_a.prompt_message.contains("卸载似乎未完成"));

        // 情况 B：Uninstall 键已消失 (uninstall_key_gone == Some(true))，即使目录留有残留文件也视为完成并允许扫描
        let outcome_gone = RunOutcome {
            uninstall_key_gone: Some(true),
            completion_status: UninstallCompletionStatus::Completed,
            ..outcome_still.clone()
        };
        let assess_b = assess_uninstaller_completion(&app, None, &outcome_gone, Some(&logger));
        assert_eq!(
            assess_b.disposition,
            UninstallerStepDisposition::ReadyToScan
        );
        assert!(assess_b.default_continue_scan);

        // 情况 C：非零退出码且无 InstallLocation，但原 Uninstall 键仍存在 -> 亦应提示未完成
        let no_dir_app = InstalledApp {
            key_name: "NoDirApp".into(),
            scope: Some(Scope::User),
            name: "No Dir App".into(),
            uninstall_string: "msiexec.exe /x {00000000-0000-0000-0000-000000000000}".into(),
            ..Default::default()
        };
        let outcome_nonzero_key_present = RunOutcome {
            root_exit_code: 1602,
            uninstall_key_gone: Some(false),
            ..outcome_still
        };
        let assess_c = assess_uninstaller_completion(
            &no_dir_app,
            None,
            &outcome_nonzero_key_present,
            Some(&logger),
        );
        assert_eq!(
            assess_c.disposition,
            UninstallerStepDisposition::NeedsIncompleteConfirmation
        );
        assert!(!assess_c.default_continue_scan);
    }
}
