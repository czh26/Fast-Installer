//! 撤销中心（Undo Center）独立视图状态控制器与后台任务辅助模块。
//!
//! 本模块刻意不直接引用 `crate::UndoTxRowUi`（待波次合并由协调者挂入 `app.slint` / `main.rs`），
//! 所有字段与 [`undo_drawer.slint`](../ui/undo_drawer.slint) 中的 `UndoTxRowUi` / `UndoItemRowUi` 严格 1:1 对齐：
//! - 使用 [`UndoCenterController`] 在 UI/后台之间维护事务列表、启动崩溃（`Pending`）检测、
//!   单笔事务展开明细、逐条勾选、冲突覆盖开关、整单/部分还原、删除记录与按策略/全量清空隔离区；
//! - 所有可能阻塞磁盘 I/O 的操作应通过 [`spawn_undo_task`] 或自行在后台线程执行，
//!   完成后通过 `slint::Weak::upgrade_in_event_loop` 回填 [`UndoCenterSnapshot`] 到 `UndoDrawer`。

use std::collections::HashSet;
use std::path::PathBuf;
use std::sync::Arc;
use std::thread;

use uninstaller_core::ipc::ElevatedClient;
use uninstaller_core::quarantine::{
    CleanupOptions, ConflictPolicy, ItemExecStatus, PurgeReport, QuarantineError, QuarantinedItem,
    RestoreOptions, RestoreReport, RetentionPolicy, TxManifest, TxReport, TxStatus,
    default_quarantine_root, find_pending_transactions_in, format_bytes_human,
    list_transactions_in, purge_expired_in, purge_in, restore_all_in, restore_items_in,
    resume_pending_transaction_in, total_quarantine_size_in,
};

/// 对应 `undo_drawer.slint` 中 `UndoTxRowUi` 的纯 Rust 视图数据。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UndoTxView {
    /// 事务唯一 ID。
    pub tx_id: String,
    /// 软件名称。
    pub app_name: String,
    /// 本地可读创建时间。
    pub created_at: String,
    /// 人类可读的隔离/释放体积文本。
    pub size_text: String,
    /// 总条目数。
    pub item_count: i32,
    /// 已隔离成功条目数。
    pub done_count: i32,
    /// 失败条目数。
    pub failed_count: i32,
    /// 已还原条目数。
    pub restored_count: i32,
    /// 状态码：`0 = Pending`, `1 = Committed`, `2 = PartiallyFailed`, `3 = RolledBack`。
    pub status_code: i32,
    /// 状态中文标签。
    pub status_label: String,
    /// 删除模式标签。
    pub delete_mode_label: String,
    /// 是否包含可从隔离区/备份恢复的条目。
    pub can_restore: bool,
}

impl UndoTxView {
    /// 从核心层 [`TxManifest`] 构造 UI 行视图。
    pub fn from_manifest(manifest: &TxManifest) -> Self {
        let item_count = manifest.items.len() as i32;
        let done_count = manifest
            .items
            .iter()
            .filter(|i| i.status == ItemExecStatus::Done)
            .count() as i32;
        let failed_count = manifest
            .items
            .iter()
            .filter(|i| i.status == ItemExecStatus::Failed)
            .count() as i32;
        let restored_count = manifest
            .items
            .iter()
            .filter(|i| i.status == ItemExecStatus::Restored)
            .count() as i32;
        let can_restore = manifest.items.iter().any(QuarantinedItem::is_restorable);

        Self {
            tx_id: manifest.tx_id.clone(),
            app_name: manifest.app.display_name().to_owned(),
            created_at: manifest.created_at_local.clone(),
            size_text: format_bytes_human(manifest.total_bytes_freed),
            item_count,
            done_count,
            failed_count,
            restored_count,
            status_code: tx_status_code(manifest.status),
            status_label: manifest.status.label().to_owned(),
            delete_mode_label: manifest.delete_mode.label().to_owned(),
            can_restore,
        }
    }
}

/// 对应 `undo_drawer.slint` 中 `UndoItemRowUi` 的纯 Rust 视图数据。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UndoItemView {
    /// 条目 ID。
    pub item_id: String,
    /// 资源类型标签（文件 / 目录 / 注册表键 / 注册表值 / 快捷方式）。
    pub kind_label: String,
    /// 原始路径或注册表键位置。
    pub original_location: String,
    /// 隔离区备份文件路径或 `.reg` 导出路径。
    pub backup_location: String,
    /// 占用字节格式化文本。
    pub size_text: String,
    /// 状态码：`0 = Pending`, `1 = Done`, `2 = Failed`, `3 = Restored`。
    pub status_code: i32,
    /// 状态中文标签。
    pub status_label: String,
    /// 失败/错误提示（若有）。
    pub error_message: String,
    /// 是否已安排重启后删除。
    pub pending_reboot: bool,
    /// 明细列表中是否已勾选准备还原。
    pub checked: bool,
    /// 该条目是否支持勾选还原。
    pub can_restore: bool,
}

impl UndoItemView {
    /// 从核心层 [`QuarantinedItem`] 与当前勾选状态构造明细行视图。
    pub fn from_item(item: &QuarantinedItem, checked: bool) -> Self {
        let can_restore = item.is_restorable();
        let backup_location = if let Some(q) = &item.quarantine_path {
            q.display().to_string()
        } else if let Some(reg) = &item.reg_backup {
            reg.reg_file.display().to_string()
        } else {
            String::new()
        };

        Self {
            item_id: item.id.clone(),
            kind_label: item.kind.label().to_owned(),
            original_location: item.location.display_path(),
            backup_location,
            size_text: if item.size_bytes > 0 {
                format_bytes_human(item.size_bytes)
            } else {
                String::new()
            },
            status_code: item_status_code(item.status),
            status_label: item.status.label().to_owned(),
            error_message: item.error_message.clone().unwrap_or_default(),
            pending_reboot: item.pending_reboot,
            checked: can_restore && checked,
            can_restore,
        }
    }
}

/// 绑定到 `UndoDrawer` 的完整状态快照。
#[derive(Debug, Clone, Default)]
pub struct UndoCenterSnapshot {
    /// 隔离区总占用字节数。
    pub total_bytes: u64,
    /// 隔离区总占用格式化文本。
    pub total_size_text: String,
    /// 保留策略说明文本。
    pub policy_summary_text: String,
    /// 状态栏反馈信息。
    pub status_message: String,
    /// 启动崩溃检测：是否存在未完成 `Pending` 事务。
    pub has_pending_crash: bool,
    /// 待处理崩溃事务 ID。
    pub pending_crash_tx_id: String,
    /// 启动崩溃提示横幅摘要文案。
    pub pending_crash_summary: String,
    /// 事务列表（按时间倒序）。
    pub transactions: Vec<UndoTxView>,
    /// 当前选中展开的事务 ID。
    pub selected_tx_id: String,
    /// 当前展开事务标题。
    pub selected_tx_title: String,
    /// 当前展开事务元数据副标题。
    pub selected_tx_meta: String,
    /// 当前展开事务是否可整单还原。
    pub selected_tx_can_restore: bool,
    /// 当前展开事务的明细列表。
    pub selected_items: Vec<UndoItemView>,
    /// 当前明细列表中勾选准备还原的条数。
    pub selected_checked_count: i32,
    /// 遇到原位置重建冲突时是否直接覆盖。
    pub overwrite_conflicts: bool,
}

/// 单次撤销中心动作（还原 / 删除 / 淘汰 / 恢复）的执行反馈。
#[derive(Debug, Clone)]
pub struct UndoActionOutput {
    /// 动作完成后的最新 UI 视图快照。
    pub snapshot: UndoCenterSnapshot,
    /// 是否需要提示用户存在还原冲突（未开启覆盖且检测到目标已重建）。
    pub needs_conflict_confirmation: bool,
    /// 面向状态栏展示的中文操作摘要。
    pub message: String,
}

/// 撤销中心状态控制器（供 UI 或后台服务持有调用）。
#[derive(Debug, Clone)]
pub struct UndoCenterController {
    quarantine_root: Option<PathBuf>,
    retention_policy: RetentionPolicy,
    transactions: Vec<TxManifest>,
    pending_crash: Option<TxManifest>,
    selected_tx_id: String,
    checked_item_ids: HashSet<String>,
    overwrite_conflicts: bool,
    total_bytes: u64,
    status_message: String,
}

impl Default for UndoCenterController {
    fn default() -> Self {
        Self::new()
    }
}

impl UndoCenterController {
    /// 使用默认隔离区目录与默认保留策略（14 天 / 5 GiB）创建控制器。
    pub fn new() -> Self {
        Self::with_config(None, RetentionPolicy::default())
    }

    /// 使用指定隔离区目录与保留策略创建控制器（单元测试隔离用）。
    pub fn with_config(
        quarantine_root: Option<PathBuf>,
        retention_policy: RetentionPolicy,
    ) -> Self {
        Self {
            quarantine_root,
            retention_policy,
            transactions: Vec::new(),
            pending_crash: None,
            selected_tx_id: String::new(),
            checked_item_ids: HashSet::new(),
            overwrite_conflicts: false,
            total_bytes: 0,
            status_message: String::new(),
        }
    }

    fn effective_root(&self) -> PathBuf {
        self.quarantine_root
            .clone()
            .unwrap_or_else(default_quarantine_root)
    }

    /// 返回当前生效的隔离区保留策略。
    #[allow(dead_code)]
    pub fn retention_policy(&self) -> RetentionPolicy {
        self.retention_policy
    }

    /// 动态更新隔离区保留策略并返回最新视图快照（供设置页联动调用）。
    #[allow(dead_code)]
    pub fn set_retention_policy(&mut self, policy: RetentionPolicy) -> UndoCenterSnapshot {
        self.retention_policy = policy;
        self.snapshot()
    }

    /// 扫描磁盘刷新事务列表、总占用容量及 `Pending` 崩溃事务检测状态。
    pub fn refresh(&mut self) -> Result<UndoCenterSnapshot, QuarantineError> {
        let root = self.effective_root();
        let txs = list_transactions_in(&root)?;
        let pending = find_pending_transactions_in(&root)?;
        let total = total_quarantine_size_in(&root)?;

        self.transactions = txs;
        self.pending_crash = pending.into_iter().next();
        self.total_bytes = total;

        // 若原选中事务已不存在，自动选中最新一笔（若有）
        if !self.selected_tx_id.is_empty()
            && !self
                .transactions
                .iter()
                .any(|t| t.tx_id == self.selected_tx_id)
        {
            self.selected_tx_id.clear();
            self.checked_item_ids.clear();
        }
        if self.selected_tx_id.is_empty()
            && let Some(first) = self.transactions.first()
        {
            self.selected_tx_id = first.tx_id.clone();
            self.checked_item_ids.clear();
        }

        // 清理已不可还原的勾选 ID
        self.prune_invalid_checked_ids();

        Ok(self.snapshot())
    }

    /// 选中并展开单笔事务查看其明细列表。
    pub fn select_transaction(&mut self, tx_id: &str) -> UndoCenterSnapshot {
        if self.selected_tx_id != tx_id {
            self.selected_tx_id = tx_id.to_owned();
            self.checked_item_ids.clear();
        }
        self.snapshot()
    }

    /// 切换明细列表中单条项目的勾选状态。
    pub fn toggle_item(&mut self, item_id: &str, checked: bool) -> UndoCenterSnapshot {
        if checked {
            self.checked_item_ids.insert(item_id.to_owned());
        } else {
            self.checked_item_ids.remove(item_id);
        }
        self.prune_invalid_checked_ids();
        self.snapshot()
    }

    /// 全选或全不选当前展开事务中所有可还原的条目。
    pub fn select_all_items(&mut self, checked: bool) -> UndoCenterSnapshot {
        self.checked_item_ids.clear();
        if checked
            && let Some(tx) = self
                .transactions
                .iter()
                .find(|t| t.tx_id == self.selected_tx_id)
        {
            for item in &tx.items {
                if item.is_restorable() {
                    self.checked_item_ids.insert(item.id.clone());
                }
            }
        }
        self.snapshot()
    }

    /// 设置冲突覆盖开关状态（`true` = 覆盖；`false` = 遇到冲突先反馈提示）。
    pub fn set_overwrite_conflicts(&mut self, overwrite: bool) -> UndoCenterSnapshot {
        self.overwrite_conflicts = overwrite;
        self.snapshot()
    }

    /// 对指定事务执行「整单还原」。
    pub fn restore_all_tx(
        &mut self,
        tx_id: &str,
        overwrite: bool,
        client: Option<&ElevatedClient>,
    ) -> Result<UndoActionOutput, QuarantineError> {
        self.overwrite_conflicts = overwrite;
        let root = self.effective_root();
        let opts = RestoreOptions {
            quarantine_root: Some(root.clone()),
            conflict_policy: conflict_policy_from_flag(overwrite),
            dry_run: false,
            simulate_cross_volume: false,
        };
        let report = restore_all_in(&root, tx_id, &opts, client)?;
        self.finalize_restore_output(report)
    }

    /// 对当前展开事务中已勾选的条目执行「还原所选项」。
    pub fn restore_selected_items(
        &mut self,
        tx_id: &str,
        overwrite: bool,
        client: Option<&ElevatedClient>,
    ) -> Result<UndoActionOutput, QuarantineError> {
        self.overwrite_conflicts = overwrite;
        let selected_ids: Vec<String> = self.checked_item_ids.iter().cloned().collect();
        if selected_ids.is_empty() {
            let msg = "请先勾选至少一条需要还原的项目".to_owned();
            self.status_message = msg.clone();
            return Ok(UndoActionOutput {
                snapshot: self.snapshot(),
                needs_conflict_confirmation: false,
                message: msg,
            });
        }
        let root = self.effective_root();
        let opts = RestoreOptions {
            quarantine_root: Some(root.clone()),
            conflict_policy: conflict_policy_from_flag(overwrite),
            dry_run: false,
            simulate_cross_volume: false,
        };
        let report = restore_items_in(&root, tx_id, &selected_ids, &opts, client)?;
        self.finalize_restore_output(report)
    }

    /// 删除单笔事务隔离记录并释放空间。
    pub fn delete_tx(&mut self, tx_id: &str) -> Result<UndoActionOutput, QuarantineError> {
        let root = self.effective_root();
        let freed = purge_in(&root, tx_id)?;
        let msg = format!("已删除事务 {tx_id}，释放 {}", format_bytes_human(freed));
        self.status_message = msg.clone();
        if self.selected_tx_id == tx_id {
            self.selected_tx_id.clear();
            self.checked_item_ids.clear();
        }
        let snapshot = self.refresh()?;
        Ok(UndoActionOutput {
            snapshot,
            needs_conflict_confirmation: false,
            message: msg,
        })
    }

    /// 按保留策略（默认 14 天 / 5 GiB）清理过期与超配额事务。
    pub fn purge_expired(&mut self) -> Result<UndoActionOutput, QuarantineError> {
        let root = self.effective_root();
        let report: PurgeReport = purge_expired_in(&root, self.retention_policy)?;
        let msg = if report.purged_tx_ids.is_empty() {
            format!(
                "当前隔离区占用 {}，未触发过期或超配额清理",
                format_bytes_human(report.remaining_total_bytes)
            )
        } else {
            format!(
                "按策略清理了 {} 笔事务，释放 {}，剩余 {}",
                report.purged_tx_ids.len(),
                format_bytes_human(report.freed_bytes),
                format_bytes_human(report.remaining_total_bytes)
            )
        };
        self.status_message = msg.clone();
        let snapshot = self.refresh()?;
        Ok(UndoActionOutput {
            snapshot,
            needs_conflict_confirmation: false,
            message: msg,
        })
    }

    /// 清空全部非 `Pending` 事务记录（或清空全部事务）。
    pub fn clear_all_quarantine(&mut self) -> Result<UndoActionOutput, QuarantineError> {
        let root = self.effective_root();
        let txs = list_transactions_in(&root)?;
        let mut count = 0usize;
        let mut freed = 0u64;
        for tx in txs {
            if let Ok(bytes) = purge_in(&root, &tx.tx_id) {
                count += 1;
                freed = freed.saturating_add(bytes);
            }
        }
        self.selected_tx_id.clear();
        self.checked_item_ids.clear();
        let msg = format!(
            "已清空隔离区共 {count} 笔事务，释放 {}",
            format_bytes_human(freed)
        );
        self.status_message = msg.clone();
        let snapshot = self.refresh()?;
        Ok(UndoActionOutput {
            snapshot,
            needs_conflict_confirmation: false,
            message: msg,
        })
    }

    /// 崩溃恢复动作 1：继续完成处于 `Pending` 的未完成事务。
    pub fn resume_pending_tx(
        &mut self,
        tx_id: &str,
        client: Option<&ElevatedClient>,
    ) -> Result<UndoActionOutput, QuarantineError> {
        let root = self.effective_root();
        let opts = CleanupOptions {
            quarantine_root: Some(root.clone()),
            ..Default::default()
        };
        let report: TxReport = resume_pending_transaction_in(&root, tx_id, &opts, client)?;
        let msg = format!(
            "已继续处理未完成事务 {tx_id}：完成 {} 项，失败 {} 项（状态：{}）",
            report.succeeded_count,
            report.failed_count,
            report.manifest.status.label()
        );
        self.status_message = msg.clone();
        let snapshot = self.refresh()?;
        Ok(UndoActionOutput {
            snapshot,
            needs_conflict_confirmation: false,
            message: msg,
        })
    }

    /// 崩溃恢复动作 2：整单回滚处于 `Pending` 的未完成事务。
    pub fn rollback_pending_tx(
        &mut self,
        tx_id: &str,
        overwrite: bool,
        client: Option<&ElevatedClient>,
    ) -> Result<UndoActionOutput, QuarantineError> {
        self.restore_all_tx(tx_id, overwrite, client)
    }

    /// 生成当前内存状态对应的 [`UndoCenterSnapshot`]。
    pub fn snapshot(&self) -> UndoCenterSnapshot {
        let transactions: Vec<UndoTxView> = self
            .transactions
            .iter()
            .map(UndoTxView::from_manifest)
            .collect();

        let (has_pending_crash, pending_crash_tx_id, pending_crash_summary) = match &self
            .pending_crash
        {
            Some(p) => {
                let done = p
                    .items
                    .iter()
                    .filter(|i| i.status == ItemExecStatus::Done)
                    .count();
                let pending = p
                    .items
                    .iter()
                    .filter(|i| i.status == ItemExecStatus::Pending)
                    .count();
                (
                    true,
                    p.tx_id.clone(),
                    format!(
                        "软件「{}」于 {} 启动的清理事务尚未结束（已隔离 {done} 项，待处理 {pending} 项）",
                        p.app.display_name(),
                        p.created_at_local
                    ),
                )
            }
            None => (false, String::new(), String::new()),
        };

        let selected_manifest = self
            .transactions
            .iter()
            .find(|t| t.tx_id == self.selected_tx_id);

        let (selected_tx_title, selected_tx_meta, selected_tx_can_restore, selected_items) =
            match selected_manifest {
                Some(m) => {
                    let title = format!("{} — {}", m.app.display_name(), m.status.label());
                    let meta = format!(
                        "事务 ID: {} · 时间: {} · 模式: {}",
                        m.tx_id,
                        m.created_at_local,
                        m.delete_mode.label()
                    );
                    let can_restore = m.items.iter().any(QuarantinedItem::is_restorable);
                    let items: Vec<UndoItemView> = m
                        .items
                        .iter()
                        .map(|item| {
                            UndoItemView::from_item(item, self.checked_item_ids.contains(&item.id))
                        })
                        .collect();
                    (title, meta, can_restore, items)
                }
                None => (String::new(), String::new(), false, Vec::new()),
            };

        let selected_checked_count = selected_items.iter().filter(|i| i.checked).count() as i32;

        UndoCenterSnapshot {
            total_bytes: self.total_bytes,
            total_size_text: format_bytes_human(self.total_bytes),
            policy_summary_text: format!(
                "保留策略：最近 {} 天 · 容量上限 {}",
                self.retention_policy.max_age_days,
                format_bytes_human(self.retention_policy.max_total_bytes)
            ),
            status_message: self.status_message.clone(),
            has_pending_crash,
            pending_crash_tx_id,
            pending_crash_summary,
            transactions,
            selected_tx_id: self.selected_tx_id.clone(),
            selected_tx_title,
            selected_tx_meta,
            selected_tx_can_restore,
            selected_items,
            selected_checked_count,
            overwrite_conflicts: self.overwrite_conflicts,
        }
    }

    fn finalize_restore_output(
        &mut self,
        report: RestoreReport,
    ) -> Result<UndoActionOutput, QuarantineError> {
        if report.aborted_due_to_conflicts {
            let preview_targets: Vec<&str> = report
                .conflicts
                .iter()
                .take(3)
                .map(|c| c.target.as_str())
                .collect();
            let msg = format!(
                "检测到 {} 处还原目标已重新创建（如 {}），请勾选「直接覆盖」后重试",
                report.conflicts.len(),
                preview_targets.join("、")
            );
            self.status_message = msg.clone();
            return Ok(UndoActionOutput {
                snapshot: self.snapshot(),
                needs_conflict_confirmation: true,
                message: msg,
            });
        }

        let msg = format!(
            "还原完成：成功 {} 项，跳过 {} 项，失败 {} 项（事务状态：{}）",
            report.restored_count,
            report.skipped_count,
            report.failed_count,
            report.tx_status.label()
        );
        self.status_message = msg.clone();
        self.checked_item_ids.clear();
        let snapshot = self.refresh()?;
        Ok(UndoActionOutput {
            snapshot,
            needs_conflict_confirmation: false,
            message: msg,
        })
    }

    fn prune_invalid_checked_ids(&mut self) {
        let Some(tx) = self
            .transactions
            .iter()
            .find(|t| t.tx_id == self.selected_tx_id)
        else {
            self.checked_item_ids.clear();
            return;
        };
        let valid: HashSet<&str> = tx
            .items
            .iter()
            .filter(|i| i.is_restorable())
            .map(|i| i.id.as_str())
            .collect();
        self.checked_item_ids
            .retain(|id| valid.contains(id.as_str()));
    }
}

/// 在后台线程执行撤销中心耗时操作，完成后回调 `on_done`（供 UI 线程经 `upgrade_in_event_loop` 刷新）。
pub fn spawn_undo_task<T, F, C>(client: Option<Arc<ElevatedClient>>, task: F, on_done: C)
where
    T: Send + 'static,
    F: FnOnce(Option<&ElevatedClient>) -> Result<T, QuarantineError> + Send + 'static,
    C: FnOnce(Result<T, QuarantineError>) + Send + 'static,
{
    let _ = thread::Builder::new()
        .name("fu-undo-worker".to_owned())
        .spawn(move || {
            let res = task(client.as_deref());
            on_done(res);
        });
}

fn conflict_policy_from_flag(overwrite: bool) -> ConflictPolicy {
    if overwrite {
        ConflictPolicy::Overwrite
    } else {
        ConflictPolicy::Ask
    }
}

fn tx_status_code(status: TxStatus) -> i32 {
    match status {
        TxStatus::Pending => 0,
        TxStatus::Committed => 1,
        TxStatus::PartiallyFailed => 2,
        TxStatus::RolledBack => 3,
    }
}

fn item_status_code(status: ItemExecStatus) -> i32 {
    match status {
        ItemExecStatus::Pending => 0,
        ItemExecStatus::Done => 1,
        ItemExecStatus::Failed => 2,
        ItemExecStatus::Restored => 3,
    }
}
