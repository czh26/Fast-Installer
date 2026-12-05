//! 撤销中心（Undo Center）与统一安全清理事务入口（[`execute_cleanup`]）。
//!
//! # 类型安全防绕过边界
//! - [`CleanupPlan`] 内部字段私有且不实现 `Deserialize`，**仅能**通过
//!   [`CleanupPlan::from_approved`] 接收 `Vec<SafetyApproved<LeftoverItem>>` 构造；
//! - [`SafetyApproved<T>`](crate::safety::SafetyApproved) 同样仅由安全引擎在 `Verdict.allowed == true`
//!   时颁发，从编译期彻底杜绝未经安全裁决的裸 [`LeftoverItem`] 进入隔离区或真实删除路径。
//!
//! # 事务与恢复保证
//! - 每完成一条目即原子覆盖更新 `manifest.json`（`MoveFileExW(MOVEFILE_REPLACE_EXISTING)`）；
//! - 遇到 `ERROR_SHARING_VIOLATION` / `ERROR_ACCESS_DENIED` 等单条失败时记录状态并继续处理剩余项目，
//!   最终将事务置为 [`TxStatus::PartiallyFailed`]；
//! - 启动时可通过 [`find_pending_transactions`] 检出因崩溃残留的 [`TxStatus::Pending`] 事务，
//!   支持「继续完成」或「整单回滚」。

use std::collections::HashSet;
use std::fs;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};

use crate::cache::data_dir;
use crate::ipc::client::ElevatedClient;
use crate::ipc::protocol::UserContext;
use crate::model::{InstalledApp, LeftoverItem, LeftoverLocation};
use crate::safety::SafetyApproved;

use super::reg_hive::{
    RegRestoreOutcome, backup_and_decrement_shared_dll, backup_registry_key, backup_registry_value,
    check_shared_dll_restore_conflict, delete_registry_key_direct, delete_registry_value_direct,
    registry_target_exists, restore_registry_key, restore_registry_value, restore_shared_dll_ref,
};
use super::restore_point::create_restore_point_async;
use super::tx::{
    ConflictPolicy, CrossVolumePolicy, DeleteMode, FILES_BACKUP_DIR_NAME, FsRestoreOutcome,
    ItemExecStatus, MANIFEST_FILE_NAME, MANIFEST_SCHEMA_VERSION, QuarantinedItem,
    REG_BACKUP_DIR_NAME, SOURCE_VOLUME_HIDDEN_DIR, TxManifest, TxStatus, allocate_tx_identity,
    delete_path_recursive, execute_fs_item, measure_path_bytes, read_manifest, resolve_tx_dir,
    restore_fs_item, write_manifest_atomic,
};
use super::{
    QuarantineError, is_access_denied_code, is_sharing_violation_code, to_win32_long_path,
};

/// 隔离区默认保留天数（14 天）。
pub const DEFAULT_RETENTION_DAYS: u64 = 14;

/// 隔离区默认容量上限（5 GiB）。
pub const DEFAULT_RETENTION_MAX_BYTES: u64 = 5 * 1024 * 1024 * 1024;

/// 隔离区根目录名。
const QUARANTINE_DIR_NAME: &str = "Quarantine";

/// 经过零误删安全引擎审批的清理执行计划。
///
/// 内部字段私有且只能通过 [`CleanupPlan::from_approved`] 传入
/// `Vec<SafetyApproved<LeftoverItem>>` 构造，从而在类型系统层面强约束：
/// 绝不允许任何未通过安全引擎裁决（`Verdict.allowed == false`）的裸 [`LeftoverItem`] 进入清理执行流程。
///
/// ```compile_fail
/// use uninstaller_core::model::{InstalledApp, LeftoverItem, LeftoverKind, LeftoverLocation};
/// use uninstaller_core::quarantine::CleanupPlan;
///
/// let raw_item = LeftoverItem {
///     id: "raw".into(),
///     kind: LeftoverKind::File,
///     location: LeftoverLocation::Path(std::path::PathBuf::from(r"C:\Temp\demo.txt")),
///     size_bytes: 0,
///     evidence: vec![],
///     confidence: Default::default(),
///     data_nature: Default::default(),
/// };
/// // 编译失败：CleanupPlan::from_approved 仅接受 Vec<SafetyApproved<LeftoverItem>>
/// let _plan = CleanupPlan::from_approved(InstalledApp::default(), vec![raw_item]);
/// ```
#[derive(Debug, Clone)]
pub struct CleanupPlan {
    app: InstalledApp,
    items: Vec<SafetyApproved<LeftoverItem>>,
}

impl CleanupPlan {
    /// 仅接受经安全引擎颁发许可的 [`SafetyApproved<LeftoverItem>`] 列表构造执行计划。
    pub fn from_approved(app: InstalledApp, items: Vec<SafetyApproved<LeftoverItem>>) -> Self {
        Self { app, items }
    }

    /// 返回关联软件元数据只读引用。
    pub fn app(&self) -> &InstalledApp {
        &self.app
    }

    /// 返回全部已授权清理条目切片。
    pub fn items(&self) -> &[SafetyApproved<LeftoverItem>] {
        &self.items
    }
}

/// 隔离区保留与容量配额自动清理策略。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct RetentionPolicy {
    /// 事务最大保留天数（默认 14 天；非 `Pending` 的超期事务将被自动清理）。
    pub max_age_days: u64,
    /// 隔离区允许占用的总字节数上限（默认 5 GiB；超出时从最旧非 `Pending` 事务起淘汰）。
    pub max_total_bytes: u64,
}

impl Default for RetentionPolicy {
    fn default() -> Self {
        Self {
            max_age_days: DEFAULT_RETENTION_DAYS,
            max_total_bytes: DEFAULT_RETENTION_MAX_BYTES,
        }
    }
}

/// 执行清理事务时的行为选项。
#[derive(Debug, Clone)]
pub struct CleanupOptions {
    /// 隔离区根目录覆盖（`None` 时使用 [`default_quarantine_root`]，单测用于注入独立临时目录）。
    pub quarantine_root: Option<PathBuf>,
    /// 删除/隔离模式（默认 [`DeleteMode::Quarantine`]）。
    pub delete_mode: DeleteMode,
    /// 跨卷文件隔离策略（默认 [`CrossVolumePolicy::CopyVerifyAndDeleteSource`]）。
    pub cross_volume_policy: CrossVolumePolicy,
    /// 调用方传入的桌面用户上下文（`None` 时自动采集当前进程用户上下文）。
    pub user_ctx: Option<UserContext>,
    /// 是否为演练模式（`true` 时仅生成计划报告，不创建事务目录也不修改任何文件/注册表）。
    pub dry_run: bool,
    /// 是否在后台异步触发创建系统还原点（仅推荐批量/系统驱动级清理开启，绝不阻塞主流程）。
    pub create_restore_point: bool,
    /// 当本地文件/注册表操作遇 `ERROR_ACCESS_DENIED` 或针对 `HKLM` 时，是否尝试通过 `ElevatedClient` 执行。
    pub enable_elevated_fallback: bool,
    /// 提交后可选按该策略执行过期/超限淘汰。
    pub retention_policy: Option<RetentionPolicy>,
    /// 测试辅助开关：强制走跨卷复制校验路径（生产环境保持 `false`）。
    #[doc(hidden)]
    pub simulate_cross_volume: bool,
}

impl Default for CleanupOptions {
    fn default() -> Self {
        Self {
            quarantine_root: None,
            delete_mode: DeleteMode::Quarantine,
            cross_volume_policy: CrossVolumePolicy::CopyVerifyAndDeleteSource,
            user_ctx: None,
            dry_run: false,
            create_restore_point: false,
            enable_elevated_fallback: true,
            retention_policy: None,
            simulate_cross_volume: false,
        }
    }
}

/// 还原事务或部分条目时的行为选项。
#[derive(Debug, Clone)]
pub struct RestoreOptions {
    /// 隔离区根目录覆盖（`None` 时使用 [`default_quarantine_root`]）。
    pub quarantine_root: Option<PathBuf>,
    /// 目标已存在时的冲突处理策略（默认 [`ConflictPolicy::Ask`]）。
    pub conflict_policy: ConflictPolicy,
    /// 是否为演练模式（不修改磁盘和注册表）。
    pub dry_run: bool,
    /// 测试辅助开关：强制走跨卷复制还原路径（生产环境保持 `false`）。
    #[doc(hidden)]
    pub simulate_cross_volume: bool,
}

impl Default for RestoreOptions {
    fn default() -> Self {
        Self {
            quarantine_root: None,
            conflict_policy: ConflictPolicy::Ask,
            dry_run: false,
            simulate_cross_volume: false,
        }
    }
}

/// 清理事务执行汇总报告。
#[derive(Debug, Clone)]
pub struct TxReport {
    /// 本次清理生成的完整事务清单（演练模式下为内存模拟清单）。
    pub manifest: TxManifest,
    /// 本次事务目录路径（演练模式下未在磁盘实际创建）。
    pub tx_dir: PathBuf,
    /// 是否为演练模式。
    pub dry_run: bool,
    /// 成功完成的条目数。
    pub succeeded_count: usize,
    /// 执行失败的条目数。
    pub failed_count: usize,
    /// 可继续调用 `purge_expired` 的附带淘汰报告（若配置了自动淘汰）。
    pub purge_report: Option<PurgeReport>,
}

/// 还原阶段发现的单个冲突项描述。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RestoreConflict {
    /// 条目 ID。
    pub item_id: String,
    /// 冲突目标路径或注册表键/值描述。
    pub target: String,
    /// 冲突原因说明。
    pub detail: String,
}

/// 单条项目的还原执行明细。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ItemRestoreOutcome {
    /// 条目 ID。
    pub item_id: String,
    /// 原始目标位置显示文本。
    pub target: String,
    /// 是否成功还原。
    pub restored: bool,
    /// 是否按策略跳过。
    pub skipped: bool,
    /// 失败或跳过原因。
    pub message: String,
}

/// 整单或部分还原结果报告。
#[derive(Debug, Clone)]
pub struct RestoreReport {
    /// 事务 ID。
    pub tx_id: String,
    /// 还原结束后的事务最新状态。
    pub tx_status: TxStatus,
    /// 是否因检测到冲突且策略为 [`ConflictPolicy::Ask`] 而中止（未做任何写入）。
    pub aborted_due_to_conflicts: bool,
    /// 检测到的冲突项列表。
    pub conflicts: Vec<RestoreConflict>,
    /// 成功还原条数。
    pub restored_count: usize,
    /// 跳过条数。
    pub skipped_count: usize,
    /// 失败条数。
    pub failed_count: usize,
    /// 各条目详细结果。
    pub outcomes: Vec<ItemRestoreOutcome>,
}

/// 过期与配额淘汰清理报告。
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct PurgeReport {
    /// 被彻底清除的事务 ID 列表。
    pub purged_tx_ids: Vec<String>,
    /// 本次释放的磁盘字节数。
    pub freed_bytes: u64,
    /// 清理后隔离区当前剩余总字节数。
    pub remaining_total_bytes: u64,
}

/// 返回默认事务隔离区根目录（`<data_dir>\Quarantine`）。
pub fn default_quarantine_root() -> PathBuf {
    data_dir().join(QUARANTINE_DIR_NAME)
}

/// 统一清理执行入口：接收类型安全的 [`CleanupPlan`]，创建事务隔离区并在每步原子更新 `manifest.json`。
pub fn execute_cleanup(
    plan: CleanupPlan,
    opts: &CleanupOptions,
    client: Option<&ElevatedClient>,
) -> Result<TxReport, QuarantineError> {
    let root = opts
        .quarantine_root
        .clone()
        .unwrap_or_else(default_quarantine_root);
    let user_ctx = match &opts.user_ctx {
        Some(ctx) => ctx.clone(),
        None => UserContext::capture_current().unwrap_or_default(),
    };

    let (tx_id, local_iso, utc_iso, epoch_secs) = allocate_tx_identity(&plan.app, &root);
    let tx_dir = root.join(&tx_id);

    let initial_items: Vec<QuarantinedItem> = plan
        .items
        .into_iter()
        .map(|approved| {
            let item = approved.into_inner();
            QuarantinedItem {
                id: item.id,
                kind: item.kind,
                location: item.location,
                quarantine_path: None,
                external_quarantine: false,
                reg_backup: None,
                size_bytes: item.size_bytes,
                original_metadata: None,
                status: ItemExecStatus::Pending,
                error_message: None,
                pending_reboot: false,
                used_elevation: false,
                confidence: item.confidence,
                data_nature: item.data_nature,
                evidence: item.evidence,
            }
        })
        .collect();

    let mut manifest = TxManifest {
        schema_version: MANIFEST_SCHEMA_VERSION,
        tx_id: tx_id.clone(),
        app: plan.app,
        created_at_local: local_iso,
        created_at_utc: utc_iso,
        created_at_epoch_secs: epoch_secs,
        delete_mode: opts.delete_mode,
        status: TxStatus::Pending,
        user_ctx,
        total_bytes_freed: 0,
        restore_point: None,
        items: initial_items,
    };

    if opts.dry_run {
        let count = manifest.items.len();
        return Ok(TxReport {
            manifest,
            tx_dir,
            dry_run: true,
            succeeded_count: count,
            failed_count: 0,
            purge_report: None,
        });
    }

    // 初始化事务目录结构并原子写入初始 Pending 清单
    fs::create_dir_all(to_win32_long_path(&tx_dir.join(FILES_BACKUP_DIR_NAME)))?;
    fs::create_dir_all(to_win32_long_path(&tx_dir.join(REG_BACKUP_DIR_NAME)))?;
    write_manifest_atomic(&tx_dir, &manifest)?;

    // 若需要系统还原点，后台异步触发且绝不等待阻塞
    let rp_handle = if opts.create_restore_point {
        Some(create_restore_point_async(format!(
            "Fast Uninstaller 清理 {} 前还原点",
            manifest.app.display_name()
        )))
    } else {
        None
    };

    execute_pending_items_in_manifest(&tx_dir, &mut manifest, opts, client)?;

    if let Some(handle) = rp_handle
        && let Some(rp_outcome) = handle.try_get()
    {
        manifest.restore_point = Some(rp_outcome);
        write_manifest_atomic(&tx_dir, &manifest)?;
    }

    let succeeded_count = manifest
        .items
        .iter()
        .filter(|i| i.status == ItemExecStatus::Done)
        .count();
    let failed_count = manifest
        .items
        .iter()
        .filter(|i| i.status == ItemExecStatus::Failed)
        .count();

    let purge_report = match opts.retention_policy {
        Some(policy) => Some(purge_expired_in(&root, policy)?),
        None => None,
    };

    Ok(TxReport {
        manifest,
        tx_dir,
        dry_run: false,
        succeeded_count,
        failed_count,
        purge_report,
    })
}

fn execute_pending_items_in_manifest(
    tx_dir: &Path,
    manifest: &mut TxManifest,
    opts: &CleanupOptions,
    client: Option<&ElevatedClient>,
) -> Result<(), QuarantineError> {
    let files_dir = tx_dir.join(FILES_BACKUP_DIR_NAME);
    let reg_dir = tx_dir.join(REG_BACKUP_DIR_NAME);
    let tx_id = manifest.tx_id.clone();
    let user_ctx = manifest.user_ctx.clone();

    for idx in 0..manifest.items.len() {
        if manifest.items[idx].status != ItemExecStatus::Pending {
            continue;
        }

        let item_stem = format!("item_{:04}", idx + 1);
        let location = manifest.items[idx].location.clone();
        let should_backup = matches!(
            opts.delete_mode,
            DeleteMode::Quarantine | DeleteMode::RecycleBin
        );
        let worker_client = if opts.enable_elevated_fallback {
            client
        } else {
            None
        };

        let step_res = match location {
            LeftoverLocation::Path(path) => {
                let leaf = path
                    .file_name()
                    .map(|n| n.to_string_lossy().into_owned())
                    .filter(|n| !n.trim().is_empty())
                    .unwrap_or_else(|| "target".to_owned());
                let safe_leaf: String = leaf
                    .chars()
                    .map(|c| {
                        if matches!(c, '<' | '>' | ':' | '"' | '/' | '\\' | '|' | '?' | '*') {
                            '_'
                        } else {
                            c
                        }
                    })
                    .collect();
                let payload_name = format!("payload_{:04}_{safe_leaf}", idx + 1);

                match execute_fs_item(
                    &path,
                    &files_dir,
                    &tx_id,
                    &payload_name,
                    opts.delete_mode,
                    opts.cross_volume_policy,
                    opts.simulate_cross_volume,
                    opts.enable_elevated_fallback,
                    client,
                ) {
                    Ok(fs_out) => {
                        manifest.items[idx].quarantine_path = fs_out.quarantine_path;
                        manifest.items[idx].external_quarantine = fs_out.external_quarantine;
                        manifest.items[idx].original_metadata = fs_out.original_metadata;
                        manifest.items[idx].used_elevation = fs_out.used_elevation;
                        if fs_out.bytes_affected > 0 {
                            manifest.items[idx].size_bytes = fs_out.bytes_affected;
                        }
                        Ok(())
                    }
                    Err(err) => Err(err),
                }
            }
            LeftoverLocation::Registry {
                hive,
                view,
                key_path,
                value_name,
            } => match value_name {
                None => {
                    let backup_res = if should_backup {
                        match backup_registry_key(
                            &user_ctx,
                            hive,
                            view,
                            &key_path,
                            &reg_dir,
                            &item_stem,
                            worker_client,
                        ) {
                            Ok(art) => {
                                manifest.items[idx].reg_backup = Some(art);
                                Ok(())
                            }
                            Err(err) => Err(err),
                        }
                    } else {
                        Ok(())
                    };

                    match backup_res {
                        Ok(()) => delete_registry_key_direct(
                            &user_ctx,
                            hive,
                            view,
                            &key_path,
                            worker_client,
                        )
                        .map(|_| ()),
                        Err(err) => Err(err),
                    }
                }
                Some(vname) => {
                    let backup_res = if should_backup {
                        match backup_registry_value(
                            &user_ctx, hive, view, &key_path, &vname, &reg_dir, &item_stem,
                        ) {
                            Ok(art) => {
                                manifest.items[idx].reg_backup = Some(art);
                                Ok(())
                            }
                            Err(err) => Err(err),
                        }
                    } else {
                        Ok(())
                    };

                    match backup_res {
                        Ok(()) => delete_registry_value_direct(
                            &user_ctx,
                            hive,
                            view,
                            &key_path,
                            &vname,
                            worker_client,
                        )
                        .map(|_| ()),
                        Err(err) => Err(err),
                    }
                }
            },
            LeftoverLocation::Service {
                name,
                display_name,
                service_type,
                is_driver,
                binary_path,
            } => crate::leftovers::services::backup_and_delete_service(
                &user_ctx,
                &name,
                &display_name,
                service_type,
                is_driver,
                &binary_path,
                &reg_dir,
                &item_stem,
                should_backup,
                worker_client,
            )
            .map(|(snap_path, reg_art, marked_reboot)| {
                manifest.items[idx].quarantine_path = snap_path;
                manifest.items[idx].reg_backup = reg_art;
                manifest.items[idx].external_quarantine = false;
                manifest.items[idx].pending_reboot = marked_reboot;
            }),
            LeftoverLocation::ScheduledTask { task_path, .. } => {
                crate::leftovers::tasks::backup_and_delete_task(
                    &task_path,
                    &reg_dir,
                    &item_stem,
                    should_backup,
                    worker_client,
                )
                .map(|snap_path| {
                    manifest.items[idx].quarantine_path = snap_path;
                    manifest.items[idx].external_quarantine = false;
                })
            }
            LeftoverLocation::FirewallRule {
                name,
                direction,
                application_name,
                protocol,
                ..
            } => crate::leftovers::firewall::backup_and_delete_firewall_rule(
                &name,
                &application_name,
                &direction,
                protocol,
                &reg_dir,
                &item_stem,
                should_backup,
                worker_client,
            )
            .map(|snap_path| {
                manifest.items[idx].quarantine_path = snap_path;
                manifest.items[idx].external_quarantine = false;
            }),
            LeftoverLocation::EnvPathSegment {
                hive,
                key_path,
                value_name,
                segment,
            } => {
                let broadcast = !key_path
                    .to_ascii_lowercase()
                    .starts_with(r"software\fastuninstallertest\");
                crate::leftovers::env_path::backup_and_remove_env_path_segment(
                    &user_ctx,
                    hive,
                    &key_path,
                    &value_name,
                    &segment,
                    &reg_dir,
                    &item_stem,
                    should_backup,
                    broadcast,
                    worker_client,
                )
                .map(|snap_path| {
                    manifest.items[idx].quarantine_path = snap_path;
                    manifest.items[idx].external_quarantine = false;
                })
            }
            LeftoverLocation::SharedDllRef {
                hive,
                view,
                key_path,
                value_name,
                ..
            } => backup_and_decrement_shared_dll(
                &user_ctx,
                hive,
                view,
                &key_path,
                &value_name,
                &reg_dir,
                &item_stem,
                should_backup,
                worker_client,
            )
            .map(|opt_art| {
                manifest.items[idx].reg_backup = opt_art;
            }),
        };

        match step_res {
            Ok(()) => {
                manifest.items[idx].status = ItemExecStatus::Done;
                manifest.items[idx].error_message = None;
            }
            Err(err) => {
                manifest.items[idx].status = ItemExecStatus::Failed;
                manifest.items[idx].error_message = Some(format_item_failure_reason(&err));
            }
        }

        manifest.total_bytes_freed = manifest
            .items
            .iter()
            .filter(|i| i.status == ItemExecStatus::Done)
            .map(|i| i.size_bytes)
            .sum();

        // 每完成一步即原子落盘 manifest.json，确保中途崩溃后状态真实可恢复
        write_manifest_atomic(tx_dir, manifest)?;
    }

    let any_failed = manifest
        .items
        .iter()
        .any(|i| i.status == ItemExecStatus::Failed);
    manifest.status = if any_failed {
        TxStatus::PartiallyFailed
    } else {
        TxStatus::Committed
    };
    write_manifest_atomic(tx_dir, manifest)?;
    Ok(())
}

fn format_item_failure_reason(err: &QuarantineError) -> String {
    match err {
        QuarantineError::SharingViolation { message, .. } => {
            format!("文件正在被其他进程占用（可解除占用或安排重启后删除）：{message}")
        }
        QuarantineError::AccessDenied { message, .. } => {
            format!("权限不足（可尝试提权或安排重启后删除）：{message}")
        }
        QuarantineError::Win32 { code, message, .. } if is_sharing_violation_code(*code) => {
            format!("文件正被占用（错误码 {code:#x}）：{message}")
        }
        QuarantineError::Win32 { code, message, .. } if is_access_denied_code(*code) => {
            format!("访问被拒绝（错误码 {code:#x}）：{message}")
        }
        other => other.to_string(),
    }
}

/// 列出默认隔离区内的全部事务（按创建时间倒序，最新在前）。
pub fn list_transactions() -> Result<Vec<TxManifest>, QuarantineError> {
    list_transactions_in(&default_quarantine_root())
}

/// 列出指定隔离区根目录内的全部事务（按创建时间倒序，最新在前）。
pub fn list_transactions_in(root: &Path) -> Result<Vec<TxManifest>, QuarantineError> {
    let root_long = to_win32_long_path(root);
    if !Path::new(&root_long).is_dir() {
        return Ok(Vec::new());
    }

    let mut out = Vec::new();
    for entry in fs::read_dir(&root_long)? {
        let Ok(entry) = entry else {
            continue;
        };
        let path = entry.path();
        if !path.is_dir() {
            continue;
        }
        if !path.join(MANIFEST_FILE_NAME).is_file() {
            continue;
        }
        if let Ok(manifest) = read_manifest(&path) {
            out.push(manifest);
        }
    }

    out.sort_by(|a, b| {
        b.created_at_epoch_secs
            .cmp(&a.created_at_epoch_secs)
            .then_with(|| b.created_at_local.cmp(&a.created_at_local))
            .then_with(|| b.tx_id.cmp(&a.tx_id))
    });

    Ok(out)
}

/// 启动自检：在默认隔离区查找处于 [`TxStatus::Pending`] 的未完成崩溃事务。
pub fn find_pending_transactions() -> Result<Vec<TxManifest>, QuarantineError> {
    find_pending_transactions_in(&default_quarantine_root())
}

/// 在指定隔离区根目录查找处于 [`TxStatus::Pending`] 的未完成崩溃事务。
pub fn find_pending_transactions_in(root: &Path) -> Result<Vec<TxManifest>, QuarantineError> {
    let all = list_transactions_in(root)?;
    Ok(all
        .into_iter()
        .filter(|m| m.status == TxStatus::Pending)
        .collect())
}

/// 继续完成因上次崩溃而停留在 [`TxStatus::Pending`] 状态的事务（仅处理清单内仍为 `Pending` 的已审批项）。
pub fn resume_pending_transaction(
    tx_id: &str,
    opts: &CleanupOptions,
    client: Option<&ElevatedClient>,
) -> Result<TxReport, QuarantineError> {
    let root = opts
        .quarantine_root
        .clone()
        .unwrap_or_else(default_quarantine_root);
    resume_pending_transaction_in(&root, tx_id, opts, client)
}

/// 在指定隔离区根目录继续完成 `Pending` 事务。
pub fn resume_pending_transaction_in(
    root: &Path,
    tx_id: &str,
    opts: &CleanupOptions,
    client: Option<&ElevatedClient>,
) -> Result<TxReport, QuarantineError> {
    let tx_dir = resolve_tx_dir(root, tx_id)?;
    let mut manifest = read_manifest(&tx_dir)?;
    if manifest.status != TxStatus::Pending {
        return Err(QuarantineError::InvalidArgument(format!(
            "事务 {tx_id} 当前状态为 {:?}，无需继续执行",
            manifest.status
        )));
    }

    if opts.dry_run {
        let pending_count = manifest
            .items
            .iter()
            .filter(|i| i.status == ItemExecStatus::Pending)
            .count();
        return Ok(TxReport {
            manifest,
            tx_dir,
            dry_run: true,
            succeeded_count: pending_count,
            failed_count: 0,
            purge_report: None,
        });
    }

    fs::create_dir_all(to_win32_long_path(&tx_dir.join(FILES_BACKUP_DIR_NAME)))?;
    fs::create_dir_all(to_win32_long_path(&tx_dir.join(REG_BACKUP_DIR_NAME)))?;

    // 恢复执行崩溃遗留的 Pending 事务前，对每一项 Pending 条目重新运行硬黑名单/核心白名单/系统对象二次校验，
    // 防止磁盘 manifest.json 被外部篡改或过期后绕过 SafetyApproved 执行危险删除。
    revalidate_pending_manifest_items(&mut manifest);
    write_manifest_atomic(&tx_dir, &manifest)?;

    execute_pending_items_in_manifest(&tx_dir, &mut manifest, opts, client)?;

    let succeeded_count = manifest
        .items
        .iter()
        .filter(|i| i.status == ItemExecStatus::Done)
        .count();
    let failed_count = manifest
        .items
        .iter()
        .filter(|i| i.status == ItemExecStatus::Failed)
        .count();

    Ok(TxReport {
        manifest,
        tx_dir,
        dry_run: false,
        succeeded_count,
        failed_count,
        purge_report: None,
    })
}

/// 在默认隔离区整单还原指定事务中的全部已隔离条目。
pub fn restore_all(
    tx_id: &str,
    opts: &RestoreOptions,
    client: Option<&ElevatedClient>,
) -> Result<RestoreReport, QuarantineError> {
    let root = opts
        .quarantine_root
        .clone()
        .unwrap_or_else(default_quarantine_root);
    restore_all_in(&root, tx_id, opts, client)
}

/// 在指定隔离区根目录整单还原指定事务中的全部已隔离条目。
pub fn restore_all_in(
    root: &Path,
    tx_id: &str,
    opts: &RestoreOptions,
    client: Option<&ElevatedClient>,
) -> Result<RestoreReport, QuarantineError> {
    let tx_dir = resolve_tx_dir(root, tx_id)?;
    let manifest = read_manifest(&tx_dir)?;
    let ids: Vec<String> = manifest
        .items
        .iter()
        .filter(|i| i.status == ItemExecStatus::Done)
        .map(|i| i.id.clone())
        .collect();
    restore_selected_indices(&tx_dir, manifest, &ids, false, opts, client)
}

/// 在默认隔离区仅还原指定事务中被勾选的条目 ID 列表。
pub fn restore_items(
    tx_id: &str,
    item_ids: &[String],
    opts: &RestoreOptions,
    client: Option<&ElevatedClient>,
) -> Result<RestoreReport, QuarantineError> {
    let root = opts
        .quarantine_root
        .clone()
        .unwrap_or_else(default_quarantine_root);
    restore_items_in(&root, tx_id, item_ids, opts, client)
}

/// 在指定隔离区根目录仅还原指定事务中被勾选的条目 ID 列表。
pub fn restore_items_in(
    root: &Path,
    tx_id: &str,
    item_ids: &[String],
    opts: &RestoreOptions,
    client: Option<&ElevatedClient>,
) -> Result<RestoreReport, QuarantineError> {
    let tx_dir = resolve_tx_dir(root, tx_id)?;
    let manifest = read_manifest(&tx_dir)?;
    restore_selected_indices(&tx_dir, manifest, item_ids, true, opts, client)
}

fn restore_selected_indices(
    tx_dir: &Path,
    mut manifest: TxManifest,
    item_ids: &[String],
    strict_ids: bool,
    opts: &RestoreOptions,
    client: Option<&ElevatedClient>,
) -> Result<RestoreReport, QuarantineError> {
    if strict_ids {
        for req_id in item_ids {
            if !manifest.items.iter().any(|i| &i.id == req_id) {
                return Err(QuarantineError::ItemNotFound {
                    tx_id: manifest.tx_id.clone(),
                    item_id: req_id.clone(),
                });
            }
        }
    }

    let wanted: HashSet<&str> = item_ids.iter().map(String::as_str).collect();
    let target_indices: Vec<usize> = manifest
        .items
        .iter()
        .enumerate()
        .filter(|(_, item)| {
            wanted.contains(item.id.as_str()) && item.status == ItemExecStatus::Done
        })
        .map(|(idx, _)| idx)
        .collect();

    // 当策略为 Ask 时，在执行任何写入前先预检查目标是否已重建冲突
    if opts.conflict_policy == ConflictPolicy::Ask {
        let mut conflicts = Vec::new();
        for &idx in &target_indices {
            let item = &manifest.items[idx];
            if let Some(conflict) = check_item_restore_conflict(&manifest.user_ctx, item)? {
                conflicts.push(conflict);
            }
        }
        if !conflicts.is_empty() {
            return Ok(RestoreReport {
                tx_id: manifest.tx_id,
                tx_status: manifest.status,
                aborted_due_to_conflicts: true,
                conflicts,
                restored_count: 0,
                skipped_count: 0,
                failed_count: 0,
                outcomes: Vec::new(),
            });
        }
    }

    if opts.dry_run {
        let outcomes = target_indices
            .iter()
            .map(|&idx| {
                let item = &manifest.items[idx];
                ItemRestoreOutcome {
                    item_id: item.id.clone(),
                    target: item.location.display_path(),
                    restored: true,
                    skipped: false,
                    message: "[演练模式] 将从隔离区还原该条目".to_owned(),
                }
            })
            .collect();
        return Ok(RestoreReport {
            tx_id: manifest.tx_id,
            tx_status: manifest.status,
            aborted_due_to_conflicts: false,
            conflicts: Vec::new(),
            restored_count: target_indices.len(),
            skipped_count: 0,
            failed_count: 0,
            outcomes,
        });
    }

    let mut restored_count = 0usize;
    let mut skipped_count = 0usize;
    let mut failed_count = 0usize;
    let mut conflicts = Vec::new();
    let mut outcomes = Vec::new();

    for idx in target_indices {
        let item_snapshot = manifest.items[idx].clone();
        let target_label = item_snapshot.location.display_path();
        let item_id = item_snapshot.id.clone();

        let unified_res: Result<UnifiedRestoreOutcome, QuarantineError> = match &item_snapshot
            .location
        {
            LeftoverLocation::Path(_) => restore_fs_item(
                &item_snapshot,
                opts.conflict_policy,
                opts.simulate_cross_volume,
                client,
            )
            .map(|out| match out {
                FsRestoreOutcome::Restored {
                    used_cross_volume_copy,
                } => {
                    let mode_desc = if used_cross_volume_copy {
                        "跨卷复制并校验还原"
                    } else {
                        "同卷移动还原"
                    };
                    UnifiedRestoreOutcome::Restored(format!("已成功还原（{mode_desc}）"))
                }
                FsRestoreOutcome::Skipped { reason } => UnifiedRestoreOutcome::Skipped(reason),
                FsRestoreOutcome::Conflict { target, detail } => {
                    UnifiedRestoreOutcome::Conflict { target, detail }
                }
            }),
            LeftoverLocation::Registry { .. } => match &item_snapshot.reg_backup {
                None => Err(QuarantineError::RegistryRestore(
                    "缺少注册表备份索引，无法还原".to_owned(),
                )),
                Some(art) => {
                    let res = if art.is_single_value {
                        restore_registry_value(
                            &manifest.user_ctx,
                            art,
                            opts.conflict_policy,
                            client,
                        )
                    } else {
                        restore_registry_key(&manifest.user_ctx, art, opts.conflict_policy, client)
                    };
                    res.map(|r| reg_outcome_to_unified(r, "已还原注册表"))
                }
            },
            LeftoverLocation::Service { .. } => match &item_snapshot.quarantine_path {
                None => Err(QuarantineError::RegistryRestore(
                    "缺少服务快照文件 (.svc.json)，无法还原服务配置".to_owned(),
                )),
                Some(snap_path) => crate::leftovers::services::restore_service_from_snapshot(
                    &manifest.user_ctx,
                    snap_path,
                    opts.conflict_policy,
                    client,
                )
                .map(|r| reg_outcome_to_unified(r, "已还原服务注册表配置（需要重启系统后生效）")),
            },
            LeftoverLocation::ScheduledTask { .. } => match &item_snapshot.quarantine_path {
                None => Err(QuarantineError::InvalidArgument(
                    "缺少计划任务备份 XML 快照 (.task.json)，无法还原".to_owned(),
                )),
                Some(snap_path) => crate::leftovers::tasks::restore_task_from_snapshot(
                    snap_path,
                    opts.conflict_policy,
                    client,
                )
                .map(|out| match out {
                    crate::leftovers::tasks::TaskRestoreOutcome::Restored { method } => {
                        UnifiedRestoreOutcome::Restored(format!("已还原计划任务（{method}）"))
                    }
                    crate::leftovers::tasks::TaskRestoreOutcome::Skipped { reason } => {
                        UnifiedRestoreOutcome::Skipped(reason)
                    }
                    crate::leftovers::tasks::TaskRestoreOutcome::Conflict { target, detail } => {
                        UnifiedRestoreOutcome::Conflict { target, detail }
                    }
                }),
            },
            LeftoverLocation::FirewallRule { .. } => match &item_snapshot.quarantine_path {
                None => Err(QuarantineError::InvalidArgument(
                    "缺少防火墙规则备份快照 (.fw.json)，无法还原".to_owned(),
                )),
                Some(snap_path) => crate::leftovers::firewall::restore_firewall_rule_from_snapshot(
                    snap_path,
                    opts.conflict_policy,
                    client,
                )
                .map(|out| match out {
                    crate::leftovers::firewall::FirewallRestoreOutcome::Restored { method } => {
                        UnifiedRestoreOutcome::Restored(format!("已还原防火墙规则（{method}）"))
                    }
                    crate::leftovers::firewall::FirewallRestoreOutcome::Skipped { reason } => {
                        UnifiedRestoreOutcome::Skipped(reason)
                    }
                    crate::leftovers::firewall::FirewallRestoreOutcome::Conflict {
                        target,
                        detail,
                    } => UnifiedRestoreOutcome::Conflict { target, detail },
                }),
            },
            LeftoverLocation::EnvPathSegment { key_path, .. } => {
                match &item_snapshot.quarantine_path {
                    None => Err(QuarantineError::InvalidArgument(
                        "缺少 PATH 环境变量快照 (.envpath.json)，无法还原".to_owned(),
                    )),
                    Some(snap_path) => {
                        let broadcast = !key_path
                            .to_ascii_lowercase()
                            .starts_with(r"software\fastuninstallertest\");
                        crate::leftovers::env_path::restore_env_path_from_snapshot(
                            &manifest.user_ctx,
                            snap_path,
                            opts.conflict_policy,
                            broadcast,
                            client,
                        )
                        .map(|out| match out {
                            crate::leftovers::env_path::EnvPathRestoreOutcome::Restored {
                                method,
                            } => UnifiedRestoreOutcome::Restored(format!(
                                "已还原环境变量 PATH 分段（{method}）"
                            )),
                            crate::leftovers::env_path::EnvPathRestoreOutcome::Skipped {
                                reason,
                            } => UnifiedRestoreOutcome::Skipped(reason),
                            crate::leftovers::env_path::EnvPathRestoreOutcome::Conflict {
                                target,
                                detail,
                            } => UnifiedRestoreOutcome::Conflict { target, detail },
                        })
                    }
                }
            }
            LeftoverLocation::SharedDllRef { .. } => match &item_snapshot.reg_backup {
                None => Err(QuarantineError::RegistryRestore(
                    "缺少 SharedDLLs 引用计数备份快照，无法还原".to_owned(),
                )),
                Some(art) => {
                    restore_shared_dll_ref(&manifest.user_ctx, art, opts.conflict_policy, client)
                        .map(|r| reg_outcome_to_unified(r, "已还原 SharedDLLs 引用计数"))
                }
            },
        };

        match unified_res {
            Ok(UnifiedRestoreOutcome::Restored(message)) => {
                manifest.items[idx].status = ItemExecStatus::Restored;
                manifest.items[idx].error_message = None;
                restored_count += 1;
                outcomes.push(ItemRestoreOutcome {
                    item_id,
                    target: target_label,
                    restored: true,
                    skipped: false,
                    message,
                });
            }
            Ok(UnifiedRestoreOutcome::Skipped(reason)) => {
                skipped_count += 1;
                outcomes.push(ItemRestoreOutcome {
                    item_id,
                    target: target_label,
                    restored: false,
                    skipped: true,
                    message: reason,
                });
            }
            Ok(UnifiedRestoreOutcome::Conflict { target, detail }) => {
                conflicts.push(RestoreConflict {
                    item_id: item_id.clone(),
                    target,
                    detail: detail.clone(),
                });
                skipped_count += 1;
                outcomes.push(ItemRestoreOutcome {
                    item_id,
                    target: target_label,
                    restored: false,
                    skipped: true,
                    message: detail,
                });
            }
            Err(err) => {
                failed_count += 1;
                let msg = err.to_string();
                manifest.items[idx].error_message = Some(format!("还原失败：{msg}"));
                outcomes.push(ItemRestoreOutcome {
                    item_id,
                    target: target_label,
                    restored: false,
                    skipped: false,
                    message: msg,
                });
            }
        }

        write_manifest_atomic(tx_dir, &manifest)?;
    }

    // 若事务内所有已隔离条目均已恢复（或无剩余 Done 项），将事务标记为 RolledBack
    let remaining_done = manifest
        .items
        .iter()
        .any(|i| i.status == ItemExecStatus::Done);
    if !remaining_done && (restored_count > 0 || manifest.status == TxStatus::Pending) {
        manifest.status = TxStatus::RolledBack;
    }
    write_manifest_atomic(tx_dir, &manifest)?;

    Ok(RestoreReport {
        tx_id: manifest.tx_id,
        tx_status: manifest.status,
        aborted_due_to_conflicts: false,
        conflicts,
        restored_count,
        skipped_count,
        failed_count,
        outcomes,
    })
}

enum UnifiedRestoreOutcome {
    Restored(String),
    Skipped(String),
    Conflict { target: String, detail: String },
}

fn reg_outcome_to_unified(outcome: RegRestoreOutcome, prefix: &str) -> UnifiedRestoreOutcome {
    match outcome {
        RegRestoreOutcome::Restored { method } => {
            UnifiedRestoreOutcome::Restored(format!("{prefix}（{method}）"))
        }
        RegRestoreOutcome::Skipped { reason } => UnifiedRestoreOutcome::Skipped(reason),
        RegRestoreOutcome::Conflict { target, detail } => {
            UnifiedRestoreOutcome::Conflict { target, detail }
        }
    }
}

fn check_item_restore_conflict(
    user_ctx: &UserContext,
    item: &QuarantinedItem,
) -> Result<Option<RestoreConflict>, QuarantineError> {
    match &item.location {
        LeftoverLocation::Path(path) => {
            let long = to_win32_long_path(path);
            let exists = Path::new(&long).exists() || fs::symlink_metadata(&long).is_ok();
            if exists {
                return Ok(Some(RestoreConflict {
                    item_id: item.id.clone(),
                    target: path.display().to_string(),
                    detail: "原路径下已存在文件或目录".to_owned(),
                }));
            }
            Ok(None)
        }
        LeftoverLocation::Registry { .. } => {
            let Some(art) = &item.reg_backup else {
                return Ok(None);
            };
            if registry_target_exists(user_ctx, art)? {
                return Ok(Some(RestoreConflict {
                    item_id: item.id.clone(),
                    target: item.location.display_path(),
                    detail: "目标注册表键或值已被重新创建".to_owned(),
                }));
            }
            Ok(None)
        }
        LeftoverLocation::Service { name, .. } => {
            let scm_exists =
                crate::leftovers::services::check_service_exists(name).unwrap_or(false);
            let reg_exists = match &item.reg_backup {
                Some(art) => registry_target_exists(user_ctx, art)?,
                None => false,
            };
            if scm_exists || reg_exists {
                return Ok(Some(RestoreConflict {
                    item_id: item.id.clone(),
                    target: item.location.display_path(),
                    detail: "目标服务或其注册表配置键已存在（覆盖将需要重启生效）".to_owned(),
                }));
            }
            Ok(None)
        }
        LeftoverLocation::ScheduledTask { task_path, .. } => {
            if crate::leftovers::tasks::check_task_exists_local(task_path).unwrap_or(false) {
                return Ok(Some(RestoreConflict {
                    item_id: item.id.clone(),
                    target: item.location.display_path(),
                    detail: "目标计划任务已重新存在".to_owned(),
                }));
            }
            Ok(None)
        }
        LeftoverLocation::FirewallRule { name, .. } => {
            if crate::leftovers::firewall::check_firewall_rule_exists_local(name).unwrap_or(false) {
                return Ok(Some(RestoreConflict {
                    item_id: item.id.clone(),
                    target: item.location.display_path(),
                    detail: "同名防火墙规则已存在".to_owned(),
                }));
            }
            Ok(None)
        }
        LeftoverLocation::EnvPathSegment { .. } => {
            let Some(snap_path) = &item.quarantine_path else {
                return Ok(None);
            };
            if crate::leftovers::env_path::check_env_segment_exists(user_ctx, snap_path)? {
                return Ok(Some(RestoreConflict {
                    item_id: item.id.clone(),
                    target: item.location.display_path(),
                    detail: "目标 PATH 分段已存在于当前环境变量中".to_owned(),
                }));
            }
            Ok(None)
        }
        LeftoverLocation::SharedDllRef { .. } => {
            let Some(art) = &item.reg_backup else {
                return Ok(None);
            };
            if let Some(detail) = check_shared_dll_restore_conflict(user_ctx, art)? {
                return Ok(Some(RestoreConflict {
                    item_id: item.id.clone(),
                    target: item.location.display_path(),
                    detail,
                }));
            }
            Ok(None)
        }
    }
}

/// 彻底删除默认隔离区中的指定事务目录及其外部同卷负载。
pub fn purge(tx_id: &str) -> Result<u64, QuarantineError> {
    purge_in(&default_quarantine_root(), tx_id)
}

/// 彻底删除指定隔离区根目录中的单笔事务及其外部同卷负载，返回释放字节数。
pub fn purge_in(root: &Path, tx_id: &str) -> Result<u64, QuarantineError> {
    let tx_dir = resolve_tx_dir(root, tx_id)?;
    let tx_long = to_win32_long_path(&tx_dir);
    if !Path::new(&tx_long).exists() {
        return Err(QuarantineError::TransactionNotFound(tx_id.to_owned()));
    }

    let mut freed = measure_path_bytes(&tx_dir);
    if let Ok(manifest) = read_manifest(&tx_dir) {
        let mut ext_tx_dirs = HashSet::new();
        for item in &manifest.items {
            if item.external_quarantine
                && let Some(q_path) = &item.quarantine_path
            {
                // 严格校验外部隔离负载路径必须位于 `<Drive>:\.FastUninstallerQuarantine\<tx_id>\...` 内，
                // 彻底防止 manifest.json 被篡改后诱导 `purge` 删除系统或用户任意文件。
                if !is_valid_external_quarantine_payload(q_path, tx_id) {
                    continue;
                }
                freed = freed.saturating_add(measure_path_bytes(q_path));
                let _ = delete_path_recursive(q_path);
                if let Some(parent) = q_path.parent()
                    && parent.file_name().and_then(|n| n.to_str()) == Some(tx_id)
                {
                    ext_tx_dirs.insert(parent.to_path_buf());
                }
            }
        }
        for ext_dir in ext_tx_dirs {
            let _ = delete_path_recursive(&ext_dir);
            if let Some(hidden_root) = ext_dir.parent()
                && hidden_root.file_name().and_then(|n| n.to_str())
                    == Some(SOURCE_VOLUME_HIDDEN_DIR)
                && fs::read_dir(to_win32_long_path(hidden_root))
                    .map(|mut rd| rd.next().is_none())
                    .unwrap_or(false)
            {
                let _ = delete_path_recursive(hidden_root);
            }
        }
    }

    delete_path_recursive(&tx_dir)?;
    Ok(freed)
}

fn revalidate_pending_manifest_items(manifest: &mut TxManifest) {
    let blacklist = crate::safety::KnownFoldersBlacklist::from_user_context(&manifest.user_ctx);
    let whitelist = crate::safety::CoreWhitelist::new_builtin();

    for item in &mut manifest.items {
        if item.status != ItemExecStatus::Pending {
            continue;
        }
        let violation: Option<String> = match &item.location {
            LeftoverLocation::Path(p) => {
                crate::safety::verify_path_against_guards(p, &blacklist, &whitelist)
                    .err()
                    .map(|e| e.to_string())
            }
            LeftoverLocation::Registry {
                hive,
                key_path,
                value_name,
                ..
            } => {
                if value_name.is_none() {
                    whitelist
                        .check_registry(*hive, key_path)
                        .map(|hit| hit.reason)
                } else {
                    None
                }
            }
            LeftoverLocation::Service { name, .. } => {
                crate::ipc::validate_service_mutation_allowed(name, true)
                    .err()
                    .map(|e| e.to_string())
            }
            LeftoverLocation::ScheduledTask { task_path, .. } => {
                match crate::leftovers::tasks::split_task_path(task_path) {
                    Ok((folder, _)) => {
                        if crate::leftovers::tasks::is_protected_system_task_folder(&folder) {
                            Some(format!("受保护系统计划任务目录：{folder}"))
                        } else {
                            None
                        }
                    }
                    Err(e) => Some(e.to_string()),
                }
            }
            LeftoverLocation::FirewallRule {
                name,
                application_name,
                ..
            } => {
                if let Some(hit) = whitelist.check_name_keyword(name) {
                    Some(hit.reason)
                } else if !application_name.trim().is_empty() {
                    let expanded = crate::uninstall::expand_env(application_name.trim());
                    crate::safety::verify_path_against_guards(
                        Path::new(&expanded),
                        &blacklist,
                        &whitelist,
                    )
                    .err()
                    .map(|e| e.to_string())
                } else {
                    None
                }
            }
            LeftoverLocation::EnvPathSegment { segment, .. } => {
                let expanded = crate::uninstall::expand_env(segment.trim());
                crate::safety::verify_path_against_guards(
                    Path::new(&expanded),
                    &blacklist,
                    &whitelist,
                )
                .err()
                .map(|e| e.to_string())
            }
            LeftoverLocation::SharedDllRef { .. } => None,
        };

        if let Some(reason) = violation {
            item.status = ItemExecStatus::Failed;
            item.error_message = Some(format!("恢复 Pending 事务前二次安全校验已拦截：{reason}"));
        }
    }
}

/// 严格校验外部隔离区负载路径是否位于 `<Drive>:\.FastUninstallerQuarantine\<tx_id>\<entry>` 下且不含路径穿越。
fn is_valid_external_quarantine_payload(q_path: &Path, tx_id: &str) -> bool {
    let Ok(norm) = crate::safety::normalize_path(q_path) else {
        return false;
    };
    let comps = norm.components();
    // 期望分量结构: ["X:", ".FastUninstallerQuarantine", "<tx_id>", "<entry>", ...]
    if comps.len() < 4 {
        return false;
    }
    let drive_ok = comps[0].len() == 2
        && comps[0].as_bytes()[0].is_ascii_alphabetic()
        && comps[0].as_bytes()[1] == b':';
    if !drive_ok {
        return false;
    }
    if !comps[1].eq_ignore_ascii_case(SOURCE_VOLUME_HIDDEN_DIR) {
        return false;
    }
    if !comps[2].eq_ignore_ascii_case(tx_id) {
        return false;
    }
    // 确认 q_path 自身不是重解析点且 .FastUninstallerQuarantine 目录本身也不是重解析点
    let hidden_root = PathBuf::from(format!("{}\\{}", comps[0], comps[1]));
    !fs::symlink_metadata(&hidden_root).is_ok_and(|m| m.file_type().is_symlink())
}

/// 统计默认隔离区当前占用的总磁盘字节数。
pub fn total_quarantine_size() -> Result<u64, QuarantineError> {
    total_quarantine_size_in(&default_quarantine_root())
}

/// 统计指定隔离区当前占用的总磁盘字节数（包含外部同卷隐藏隔离负载）。
pub fn total_quarantine_size_in(root: &Path) -> Result<u64, QuarantineError> {
    let root_long = to_win32_long_path(root);
    if !Path::new(&root_long).is_dir() {
        return Ok(0);
    }

    let mut total = measure_path_bytes(root);
    if let Ok(manifests) = list_transactions_in(root) {
        for manifest in manifests {
            for item in &manifest.items {
                if item.external_quarantine
                    && let Some(q_path) = &item.quarantine_path
                {
                    total = total.saturating_add(measure_path_bytes(q_path));
                }
            }
        }
    }
    Ok(total)
}

/// 按给定 [`RetentionPolicy`] 清理默认隔离区中的超期及超配额事务（永不淘汰 `Pending` 事务）。
pub fn purge_expired(policy: RetentionPolicy) -> Result<PurgeReport, QuarantineError> {
    purge_expired_in(&default_quarantine_root(), policy)
}

/// 按给定 [`RetentionPolicy`] 清理指定隔离区根目录中的超期及超配额事务。
pub fn purge_expired_in(
    root: &Path,
    policy: RetentionPolicy,
) -> Result<PurgeReport, QuarantineError> {
    let now_epoch_secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    purge_expired_at(root, policy, now_epoch_secs)
}

/// 可指定基准时间 `now_epoch_secs` 的过期与配额淘汰实现（便于单元测试精确验证天数边界）。
///
/// 淘汰规则：
/// 1. 任何 [`TxStatus::Pending`] 事务绝不自动淘汰（保留供崩溃检测与人工决策）；
/// 2. 先清理创建时间早于 `now_epoch_secs - max_age_days * 86400` 的非 `Pending` 事务；
/// 3. 若总占用仍超过 `policy.max_total_bytes`，从最旧的非 `Pending` 事务开始依次清理直至满足配额或无非 `Pending` 可删。
pub fn purge_expired_at(
    root: &Path,
    policy: RetentionPolicy,
    now_epoch_secs: u64,
) -> Result<PurgeReport, QuarantineError> {
    let mut txs = list_transactions_in(root)?;
    if txs.is_empty() {
        return Ok(PurgeReport::default());
    }

    // 转为从最旧到最新排序
    txs.sort_by(|a, b| {
        a.created_at_epoch_secs
            .cmp(&b.created_at_epoch_secs)
            .then_with(|| a.created_at_local.cmp(&b.created_at_local))
            .then_with(|| a.tx_id.cmp(&b.tx_id))
    });

    let age_cutoff = now_epoch_secs.saturating_sub(policy.max_age_days.saturating_mul(86_400));
    let mut purged_tx_ids = Vec::new();
    let mut freed_bytes = 0u64;
    let mut purged_set = HashSet::new();

    // 阶段 1：超期淘汰（跳过 Pending）
    for tx in &txs {
        if tx.status == TxStatus::Pending {
            continue;
        }
        if tx.created_at_epoch_secs < age_cutoff
            && let Ok(bytes) = purge_in(root, &tx.tx_id)
        {
            purged_set.insert(tx.tx_id.clone());
            purged_tx_ids.push(tx.tx_id.clone());
            freed_bytes = freed_bytes.saturating_add(bytes);
        }
    }

    // 阶段 2：容量配额淘汰（从最旧非 Pending 开始）
    let mut current_total = total_quarantine_size_in(root)?;
    if current_total > policy.max_total_bytes {
        for tx in &txs {
            if current_total <= policy.max_total_bytes {
                break;
            }
            if tx.status == TxStatus::Pending || purged_set.contains(&tx.tx_id) {
                continue;
            }
            if let Ok(bytes) = purge_in(root, &tx.tx_id) {
                purged_set.insert(tx.tx_id.clone());
                purged_tx_ids.push(tx.tx_id.clone());
                freed_bytes = freed_bytes.saturating_add(bytes);
                current_total = current_total.saturating_sub(bytes);
            }
        }
        current_total = total_quarantine_size_in(root)?;
    }

    Ok(PurgeReport {
        purged_tx_ids,
        freed_bytes,
        remaining_total_bytes: current_total,
    })
}
