//! 事务隔离区核心模块：事务目录、原子 `manifest.json` 落盘、同卷/跨卷文件迁移与重启删除调度。
//!
//! # 同卷零拷贝与跨卷隔离策略选择
//! - **同卷路径（通过 Win32 `GetVolumePathNameW` 判定卷根一致）**：
//!   优先调用 `MoveFileExW` 执行 O(1) 零拷贝原子重命名迁移。此路径无需复制文件字节，
//!   天然保留目录树内部全部文件时间戳、NTFS 属性、替代数据流（ADS）及 ACL 安全描述符。
//! - **跨卷路径（如主隔离区在 `C:\Users\...\AppData\Local\FastUninstaller\Quarantine`，而被卸载软件位于 `D:\Games\...`）**：
//!   提供两种策略 [`CrossVolumePolicy`]，**默认选用 [`CrossVolumePolicy::CopyVerifyAndDeleteSource`]**：
//!   1. **默认安全策略（`CopyVerifyAndDeleteSource`）**：
//!      流式递归复制文件与子目录至事务目录 `files\`（全程使用 `\\?\` 长路径前缀，跳过符号链接/联接点遍历，
//!      保留每个文件与子目录的创建/访问/修改 `FILETIME` 与文件属性），逐文件校验复制后字节数与源文件一致，
//!      再自底向上安全删除源目录（若源目录内某子文件被占用导致删除失败，自动将已删文件从副本回滚回原位并清理副本，
//!      确保单个条目失败时源位置保持完整）。
//!      **选择原因**：便携模式下所有数据严格收敛在 `./data/`，不会在用户其它盘符根目录残留隐藏文件夹，
//!      且无需盘符根目录写权限，容量配额统计与清理完全可控。
//!   2. **可选同卷隐藏目录策略（`PreferSourceVolumeHiddenDir`）**：
//!      对于数十 GB 大型软件跨盘卸载，若配置允许且具备源卷根目录写权限，可在源卷根创建隐藏的
//!      `.FastUninstallerQuarantine\<tx_id>\` 并以 `MoveFileExW` 实现跨盘零拷贝移动（并在 `manifest.json`
//!      中标记 `external_quarantine = true`）；若无盘符根写权限则自动无感回退至 `CopyVerifyAndDeleteSource`。

use std::fs::{self, File, OpenOptions};
use std::io::{Read, Seek, SeekFrom, Write};
use std::os::windows::fs::OpenOptionsExt;
use std::os::windows::io::AsRawHandle;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use windows::Win32::Foundation::{FILETIME, HANDLE, MAX_PATH, RPC_E_CHANGED_MODE};
use windows::Win32::Security::Cryptography::{BCRYPT_USE_SYSTEM_PREFERRED_RNG, BCryptGenRandom};
use windows::Win32::Storage::FileSystem::{
    BY_HANDLE_FILE_INFORMATION, CreateFileW, DeleteFileW, FILE_ATTRIBUTE_ARCHIVE,
    FILE_ATTRIBUTE_DIRECTORY, FILE_ATTRIBUTE_HIDDEN, FILE_ATTRIBUTE_NORMAL,
    FILE_ATTRIBUTE_NOT_CONTENT_INDEXED, FILE_ATTRIBUTE_READONLY, FILE_ATTRIBUTE_REPARSE_POINT,
    FILE_ATTRIBUTE_SYSTEM, FILE_ATTRIBUTE_TEMPORARY, FILE_FLAG_BACKUP_SEMANTICS,
    FILE_FLAG_OPEN_REPARSE_POINT, FILE_FLAGS_AND_ATTRIBUTES, FILE_SHARE_DELETE, FILE_SHARE_READ,
    FILE_SHARE_WRITE, FILE_WRITE_ATTRIBUTES, GetFileAttributesExW, GetFileExInfoStandard,
    GetFileInformationByHandle, GetVolumePathNameW, MOVE_FILE_FLAGS, MOVEFILE_DELAY_UNTIL_REBOOT,
    MOVEFILE_REPLACE_EXISTING, MOVEFILE_WRITE_THROUGH, MoveFileExW, OPEN_EXISTING,
    RemoveDirectoryW, SetFileAttributesW, SetFileTime, WIN32_FILE_ATTRIBUTE_DATA,
};
use windows::Win32::System::Com::{
    CLSCTX_ALL, COINIT_APARTMENTTHREADED, CoCreateInstance, CoInitializeEx, CoUninitialize,
};
use windows::Win32::UI::Shell::{
    FILEOPERATION_FLAGS, FOF_ALLOWUNDO, FOF_NOCONFIRMATION, FOF_NOERRORUI, FOF_SILENT,
    FOFX_RECYCLEONDELETE, FileOperation, IFileOperation, IShellItem, SHCreateItemFromParsingName,
};
use windows::core::{HSTRING, PCWSTR};

use crate::ipc::OwnedHandle;
use crate::ipc::client::ElevatedClient;
use crate::ipc::protocol::{IpcFileOpMode, Request, Response, UserContext};
use crate::model::{
    Confidence, DataNature, Evidence, InstalledApp, LeftoverKind, LeftoverLocation,
};
use crate::safety::{CoreWhitelist, KnownFoldersBlacklist, ordinal_eq, verify_path_against_guards};

use super::reg_hive::{RegBackupArtifact, is_current_process_elevated};
use super::restore_point::RestorePointOutcome;
use super::{
    QuarantineError, capture_timestamps, extract_win32_code, io_code, is_access_denied_code,
    is_not_found_code, is_not_same_device_code, is_sharing_violation_code, map_ipc_err, next_seq,
    random_hex, sanitize_tx_name, strip_win32_long_prefix, to_win32_long_path,
};

/// 事务清单文件架构版本号。
pub const MANIFEST_SCHEMA_VERSION: u32 = 1;

/// 清单文件名。
pub const MANIFEST_FILE_NAME: &str = "manifest.json";

/// 事务内注册表备份子目录名。
pub const REG_BACKUP_DIR_NAME: &str = "reg_backup";

/// 事务内文件隔离负载子目录名。
pub const FILES_BACKUP_DIR_NAME: &str = "files";

/// 源卷同卷隐藏隔离目录名（仅在启用 [`CrossVolumePolicy::PreferSourceVolumeHiddenDir`] 时使用）。
pub const SOURCE_VOLUME_HIDDEN_DIR: &str = ".FastUninstallerQuarantine";

/// 跨卷流式复制缓冲区大小（128 KiB）。
const STREAM_COPY_BUF_SIZE: usize = 128 * 1024;

/// 还原/复制时允许通过 `SetFileAttributesW` 精确写回的用户可见属性掩码。
const SETTABLE_ATTRS_MASK: u32 = FILE_ATTRIBUTE_READONLY.0
    | FILE_ATTRIBUTE_HIDDEN.0
    | FILE_ATTRIBUTE_SYSTEM.0
    | FILE_ATTRIBUTE_ARCHIVE.0
    | FILE_ATTRIBUTE_NOT_CONTENT_INDEXED.0
    | FILE_ATTRIBUTE_TEMPORARY.0;

/// 隔离区清理事务整体状态。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum TxStatus {
    /// 事务已启动但尚未提交完成（若在启动自检时发现，表示上次运行中途崩溃）。
    Pending,
    /// 事务内全部条目均已成功完成。
    Committed,
    /// 事务中有部分条目执行失败（如文件被占用或权限不足），其余成功条目可正常回滚。
    PartiallyFailed,
    /// 事务已完成全量还原回滚。
    RolledBack,
}

impl TxStatus {
    /// 返回面向界面的简体中文状态标签。
    pub fn label(self) -> &'static str {
        match self {
            TxStatus::Pending => "进行中/未完成",
            TxStatus::Committed => "已隔离",
            TxStatus::PartiallyFailed => "部分失败",
            TxStatus::RolledBack => "已还原",
        }
    }
}

/// 事务内单条项目的执行状态。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum ItemExecStatus {
    /// 尚未开始或正在执行中。
    Pending,
    /// 已成功隔离或清理。
    Done,
    /// 执行失败（详见 `error_message`）。
    Failed,
    /// 已从隔离区/备份完整还原。
    Restored,
}

impl ItemExecStatus {
    /// 返回面向界面的简体中文条目状态标签。
    pub fn label(self) -> &'static str {
        match self {
            ItemExecStatus::Pending => "待处理",
            ItemExecStatus::Done => "已隔离",
            ItemExecStatus::Failed => "失败",
            ItemExecStatus::Restored => "已还原",
        }
    }
}

/// 清理删除模式。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub enum DeleteMode {
    /// 默认模式：移入自管事务隔离区（支持 100% 一键还原）。
    #[default]
    Quarantine,
    /// 移入 Windows 系统回收站（文件走 `SHFileOperationW(FOF_ALLOWUNDO)`；注册表先备份后删）。
    RecycleBin,
    /// 永久直接删除（不保留文件隔离副本）。
    PermanentDelete,
    /// 文件粉碎（随机字节与零字节覆写、刷新落盘、随机改名后再删除）。
    Shred,
}

impl DeleteMode {
    /// 返回面向界面的简体中文删除模式标签。
    pub fn label(self) -> &'static str {
        match self {
            DeleteMode::Quarantine => "事务隔离区",
            DeleteMode::RecycleBin => "系统回收站",
            DeleteMode::PermanentDelete => "永久删除",
            DeleteMode::Shred => "文件粉碎",
        }
    }
}

/// 跨卷文件隔离策略。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub enum CrossVolumePolicy {
    /// 默认安全策略：跨卷时流式递归复制（保留时间戳与属性）+ 校验字节数一致后删除源。
    #[default]
    CopyVerifyAndDeleteSource,
    /// 若允许且有权限，优先在源卷根目录建隐藏 `.FastUninstallerQuarantine` 执行同卷零拷贝移动，否则回退复制校验。
    PreferSourceVolumeHiddenDir,
}

/// 还原阶段遇到原位置已重建时的冲突处理策略。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub enum ConflictPolicy {
    /// 默认向调用方反馈冲突列表，待用户确认后再决定覆盖或跳过。
    #[default]
    Ask,
    /// 覆盖原位置已存在的文件、目录或注册表键/值。
    Overwrite,
    /// 跳过已存在的目标，保留现有内容不变。
    Skip,
}

/// 文件或目录原始 Windows 元数据快照（属性与三重 `FILETIME`）。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FileMetadataSnapshot {
    /// 原始 `dwFileAttributes` 属性位掩码。
    pub attributes: u32,
    /// 创建时间 `(dwLowDateTime, dwHighDateTime)`。
    pub creation_time: (u32, u32),
    /// 最后访问时间 `(dwLowDateTime, dwHighDateTime)`。
    pub last_access_time: (u32, u32),
    /// 最后写入时间 `(dwLowDateTime, dwHighDateTime)`。
    pub last_write_time: (u32, u32),
    /// 是否为重解析点（符号链接 / 目录联接）。
    pub is_reparse_point: bool,
}

/// 事务清单中的单条隔离记录。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct QuarantinedItem {
    /// 条目唯一标识（继承自 `LeftoverItem::id`）。
    pub id: String,
    /// 资源类型。
    pub kind: LeftoverKind,
    /// 原始位置（路径或注册表键/值）。
    pub location: LeftoverLocation,
    /// 文件/目录在隔离区中的备份路径（`None` 表示非隔离模式、尚未执行或注册表项）。
    pub quarantine_path: Option<PathBuf>,
    /// 若使用了源卷隐藏目录 `.FastUninstallerQuarantine` 则为 `true`。
    #[serde(default)]
    pub external_quarantine: bool,
    /// 注册表备份索引（含 `.hiv` / `.reg` / 结构化快照路径）。
    pub reg_backup: Option<RegBackupArtifact>,
    /// 条目占用字节数。
    pub size_bytes: u64,
    /// 原始文件/目录属性与时间戳快照。
    pub original_metadata: Option<FileMetadataSnapshot>,
    /// 当前执行状态。
    pub status: ItemExecStatus,
    /// 若失败或跳过，记录面向用户可读的简体中文原因。
    pub error_message: Option<String>,
    /// 是否已标记为 `MOVEFILE_DELAY_UNTIL_REBOOT` 重启后删除。
    pub pending_reboot: bool,
    /// 本条目操作是否通过提权 Worker 执行。
    #[serde(default)]
    pub used_elevation: bool,
    /// 原始安全评估置信度。
    #[serde(default)]
    pub confidence: Confidence,
    /// 原始数据性质分类。
    #[serde(default)]
    pub data_nature: DataNature,
    /// 原始扫描证据链。
    #[serde(default)]
    pub evidence: Vec<Evidence>,
}

impl QuarantinedItem {
    /// 判断该条目当前是否具备从隔离区/备份恢复的条件。
    pub fn is_restorable(&self) -> bool {
        if self.status != ItemExecStatus::Done {
            return false;
        }
        match &self.location {
            LeftoverLocation::Path(_)
            | LeftoverLocation::Service { .. }
            | LeftoverLocation::ScheduledTask { .. }
            | LeftoverLocation::FirewallRule { .. }
            | LeftoverLocation::EnvPathSegment { .. } => {
                self.quarantine_path.as_ref().is_some_and(|p| p.exists())
            }
            LeftoverLocation::Registry { .. } | LeftoverLocation::SharedDllRef { .. } => self
                .reg_backup
                .as_ref()
                .is_some_and(|r| r.snapshot_file.is_file()),
        }
    }
}

/// 隔离区单笔事务的完整持久化清单（`manifest.json`）。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TxManifest {
    /// 清单架构版本号。
    pub schema_version: u32,
    /// 事务唯一 ID（同时也是事务目录名：`<yyyyMMdd_HHmmss>_<安全化软件名>_<短随机id>`）。
    pub tx_id: String,
    /// 被清理软件的元数据快照。
    pub app: InstalledApp,
    /// 本地可读时间戳（`YYYY-MM-DD HH:MM:SS`）。
    pub created_at_local: String,
    /// UTC ISO-8601 时间戳。
    pub created_at_utc: String,
    /// 可排序 Unix 秒级时间戳。
    pub created_at_epoch_secs: u64,
    /// 本事务采用的删除模式。
    pub delete_mode: DeleteMode,
    /// 事务当前状态。
    pub status: TxStatus,
    /// 发起清理时的当前桌面用户上下文。
    pub user_ctx: UserContext,
    /// 本事务累计释放/隔离的有效字节数。
    pub total_bytes_freed: u64,
    /// 可选系统还原点创建状态记录。
    pub restore_point: Option<RestorePointOutcome>,
    /// 本事务涵盖的所有项目列表。
    pub items: Vec<QuarantinedItem>,
}

/// 调用 `schedule_delete_on_reboot` 的结果。
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RebootDeleteOutcome {
    /// 已成功登记 `MOVEFILE_DELAY_UNTIL_REBOOT`（重启系统后由 Session Manager 删除）。
    Scheduled {
        /// 目标路径。
        path: PathBuf,
        /// 是否经由提权 Worker 写入系统会话挂起队列。
        via_worker: bool,
    },
    /// 演练模式预览，未真正写入注册表挂起队列。
    DryRun {
        /// 目标路径。
        path: PathBuf,
        /// 当前进程未提权且需管理员权限。
        requires_elevation: bool,
    },
}

/// 单个文件/目录还原结果。
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum FsRestoreOutcome {
    Restored { used_cross_volume_copy: bool },
    Skipped { reason: String },
    Conflict { target: String, detail: String },
}

/// 单个文件/目录隔离或删除内部结果。
#[derive(Debug, Clone)]
pub(crate) struct FsExecOutcome {
    pub quarantine_path: Option<PathBuf>,
    pub external_quarantine: bool,
    pub bytes_affected: u64,
    pub original_metadata: Option<FileMetadataSnapshot>,
    pub used_elevation: bool,
}

/// 生成新的事务 ID 与完整创建时间信息：`(tx_id, local_iso, utc_iso, epoch_secs)`。
pub(crate) fn allocate_tx_identity(
    app: &InstalledApp,
    root: &Path,
) -> (String, String, String, u64) {
    let (dir_stamp, local_iso, utc_iso, epoch_secs) = capture_timestamps();
    let safe_name = sanitize_tx_name(app.display_name());
    for _ in 0..8 {
        let short_id = random_hex(3);
        let candidate = format!("{dir_stamp}_{safe_name}_{short_id}");
        if !root.join(&candidate).exists() {
            return (candidate, local_iso, utc_iso, epoch_secs);
        }
    }
    let fallback_id = format!("{}_{:x}", random_hex(3), next_seq());
    (
        format!("{dir_stamp}_{safe_name}_{fallback_id}"),
        local_iso,
        utc_iso,
        epoch_secs,
    )
}

/// 校验事务 ID 格式合法性（禁止路径分隔符与 `..`），返回对应事务目录路径。
pub(crate) fn resolve_tx_dir(root: &Path, tx_id: &str) -> Result<PathBuf, QuarantineError> {
    let trimmed = tx_id.trim();
    if trimmed.is_empty()
        || trimmed == "."
        || trimmed == ".."
        || trimmed.contains('/')
        || trimmed.contains('\\')
        || trimmed.contains(':')
        || trimmed.contains('\0')
    {
        return Err(QuarantineError::InvalidArgument(format!(
            "非法的事务 ID：{tx_id}"
        )));
    }
    Ok(root.join(trimmed))
}

/// 原子更新事务目录中的 `manifest.json`：先写同目录临时文件并刷新落盘，再调用
/// `MoveFileExW(MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH)` 原子替换。
pub fn write_manifest_atomic(tx_dir: &Path, manifest: &TxManifest) -> Result<(), QuarantineError> {
    fs::create_dir_all(to_win32_long_path(tx_dir))?;

    let payload = serde_json::to_vec_pretty(manifest)?;
    let seq = next_seq();
    let tmp_path = tx_dir.join(format!(
        "{MANIFEST_FILE_NAME}.tmp.{}.{seq}",
        std::process::id()
    ));
    let manifest_path = tx_dir.join(MANIFEST_FILE_NAME);

    let tmp_long = to_win32_long_path(&tmp_path);
    let manifest_long = to_win32_long_path(&manifest_path);

    let write_res = (|| -> Result<(), std::io::Error> {
        let mut f = File::create(&tmp_long)?;
        f.write_all(&payload)?;
        f.sync_all()?;
        Ok(())
    })();

    if let Err(err) = write_res {
        let _ = fs::remove_file(&tmp_long);
        return Err(QuarantineError::Io(err));
    }

    let src_h = HSTRING::from(tmp_long.as_str());
    let dst_h = HSTRING::from(manifest_long.as_str());
    // SAFETY: `src_h` 与 `dst_h` 均指向同目录下存活的以 `\0` 结尾 UTF-16 路径，`MOVEFILE_REPLACE_EXISTING` 原子替换目标文件。
    let move_res = unsafe {
        MoveFileExW(
            &src_h,
            &dst_h,
            MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH,
        )
    };
    if let Err(err) = move_res {
        let _ = fs::remove_file(&tmp_long);
        return Err(QuarantineError::from_win32_error(
            "MoveFileExW(manifest.json)",
            err,
        ));
    }

    Ok(())
}

/// 从事务目录严格读取并反序列化 `manifest.json`。
pub fn read_manifest(tx_dir: &Path) -> Result<TxManifest, QuarantineError> {
    let manifest_path = tx_dir.join(MANIFEST_FILE_NAME);
    let long_path = to_win32_long_path(&manifest_path);
    if !Path::new(&long_path).is_file() {
        return Err(QuarantineError::TransactionNotFound(
            tx_dir
                .file_name()
                .map(|n| n.to_string_lossy().into_owned())
                .unwrap_or_else(|| tx_dir.display().to_string()),
        ));
    }
    let bytes = fs::read(&long_path)?;
    serde_json::from_slice(&bytes).map_err(|err| QuarantineError::CorruptManifest {
        path: manifest_path,
        message: err.to_string(),
    })
}

/// 为因占用（`ERROR_SHARING_VIOLATION`）或系统限制无法立即删除的路径登记「重启后删除」
/// （`MoveFileExW(..., MOVEFILE_DELAY_UNTIL_REBOOT)`）。
///
/// 该 API 会写入 `HKLM\SYSTEM\CurrentControlSet\Control\Session Manager\PendingFileRenameOperations`，
/// 通常需要管理员权限；当本地调用返回 `ERROR_ACCESS_DENIED` 且传入 `Some(client)` 时自动经由提权 Worker 执行。
pub fn schedule_delete_on_reboot(
    path: &Path,
    client: Option<&ElevatedClient>,
) -> Result<RebootDeleteOutcome, QuarantineError> {
    schedule_delete_on_reboot_with_options(path, false, client)
}

/// 支持 `dry_run` 演练模式的「重启后删除」调度入口。
pub fn schedule_delete_on_reboot_with_options(
    path: &Path,
    dry_run: bool,
    client: Option<&ElevatedClient>,
) -> Result<RebootDeleteOutcome, QuarantineError> {
    let blacklist = KnownFoldersBlacklist::capture_current();
    let whitelist = CoreWhitelist::new_builtin();
    let norm = verify_path_against_guards(path, &blacklist, &whitelist)?;

    // 禁止对非空目录直接登记 `MoveFileExW(dir, NULL, MOVEFILE_DELAY_UNTIL_REBOOT)`：
    // Windows 启动阶段只能删除空目录或单文件，且直接登记目录极易引发高风险误删。
    let long = to_win32_long_path(norm.as_path());
    if let Ok(meta) = fs::symlink_metadata(&long)
        && meta.is_dir()
        && !meta.file_type().is_symlink()
        && fs::read_dir(&long)
            .map(|mut rd| rd.next().is_some())
            .unwrap_or(true)
    {
        return Err(QuarantineError::InvalidArgument(format!(
            "禁止对非空目录直接登记重启后删除（请逐个针对锁定文件操作或改用隔离区清理）：{}",
            norm.as_str()
        )));
    }

    if dry_run {
        return Ok(RebootDeleteOutcome::DryRun {
            path: norm.to_path_buf(),
            requires_elevation: !is_current_process_elevated(),
        });
    }

    match schedule_delete_on_reboot_local(norm.as_path()) {
        Ok(()) => Ok(RebootDeleteOutcome::Scheduled {
            path: norm.to_path_buf(),
            via_worker: false,
        }),
        Err(QuarantineError::AccessDenied { .. }) => {
            let Some(c) = client else {
                return Err(QuarantineError::ElevationRequired(format!(
                    "将 {} 加入重启删除队列需要管理员权限",
                    norm.as_str()
                )));
            };
            let resp = c
                .call(Request::ScheduleDeleteOnReboot {
                    path: norm.as_str().to_owned(),
                    dry_run: false,
                })
                .map_err(map_ipc_err)?;
            match resp {
                Response::ScheduleDeleteOnRebootResult {
                    scheduled: true, ..
                } => Ok(RebootDeleteOutcome::Scheduled {
                    path: norm.to_path_buf(),
                    via_worker: true,
                }),
                Response::ScheduleDeleteOnRebootResult { message, .. } => {
                    Err(QuarantineError::Win32 {
                        context: "Worker ScheduleDeleteOnReboot",
                        code: 5,
                        message,
                    })
                }
                other => Err(QuarantineError::Win32 {
                    context: "Worker ScheduleDeleteOnReboot",
                    code: 0,
                    message: format!("非预期 IPC 响应：{other:?}"),
                }),
            }
        }
        Err(err) => Err(err),
    }
}

pub(crate) fn schedule_delete_on_reboot_local(path: &Path) -> Result<(), QuarantineError> {
    let long = to_win32_long_path(path);
    let wide = HSTRING::from(long.as_str());
    // SAFETY: `wide` 为有效的以 `\0` 结尾 UTF-16 路径，`lpNewFileName = NULL` 配合 `MOVEFILE_DELAY_UNTIL_REBOOT` 登记启动删除。
    let res = unsafe { MoveFileExW(&wide, PCWSTR::null(), MOVEFILE_DELAY_UNTIL_REBOOT) };
    if let Err(err) = res {
        let code = err.code().0 as u32;
        if is_access_denied_code(code) {
            return Err(QuarantineError::AccessDenied {
                path: path.to_path_buf(),
                message: err.message(),
            });
        }
        return Err(QuarantineError::from_win32_error(
            "MoveFileExW(MOVEFILE_DELAY_UNTIL_REBOOT)",
            err,
        ));
    }
    Ok(())
}

/// 在句柄已通过 `FILE_FLAG_OPEN_REPARSE_POINT` 打开后二次核对真实句柄属性，
/// 消除 `capture_fs_metadata` 与 `CreateFileW`/`OpenOptions::open` 之间的极窄重解析点 TOCTOU 窗口。
fn ensure_handle_not_reparse_point(raw_handle: HANDLE, path: &Path) -> Result<(), QuarantineError> {
    let mut info = BY_HANDLE_FILE_INFORMATION::default();
    // SAFETY: `raw_handle` 为刚打开且仍存活的文件/目录句柄，`info` 为栈上可写结构体。
    unsafe { GetFileInformationByHandle(raw_handle, &mut info) }
        .map_err(|e| classify_win32_path_err("GetFileInformationByHandle", path, e))?;
    if (info.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT.0) != 0 {
        return Err(QuarantineError::Safety(
            crate::safety::SafetyError::RejectedByPolicy(format!(
                "检测到路径打开阶段出现重解析点（符号链接/联接点），已拒绝穿透访问：{}",
                path.display()
            )),
        ));
    }
    Ok(())
}

/// 采集文件或目录的 Windows 原始属性与三重 `FILETIME`。
pub fn capture_fs_metadata(path: &Path) -> Result<FileMetadataSnapshot, QuarantineError> {
    let long = to_win32_long_path(path);
    let wide = HSTRING::from(long.as_str());
    let mut info = WIN32_FILE_ATTRIBUTE_DATA::default();
    // SAFETY: `wide` 为以 `\0` 结尾有效宽字符串，`info` 为栈上可写结构体。
    unsafe {
        GetFileAttributesExW(
            &wide,
            GetFileExInfoStandard,
            (&mut info as *mut WIN32_FILE_ATTRIBUTE_DATA).cast(),
        )
    }
    .map_err(|e| classify_win32_path_err("GetFileAttributesExW", path, e))?;

    Ok(FileMetadataSnapshot {
        attributes: info.dwFileAttributes,
        creation_time: (
            info.ftCreationTime.dwLowDateTime,
            info.ftCreationTime.dwHighDateTime,
        ),
        last_access_time: (
            info.ftLastAccessTime.dwLowDateTime,
            info.ftLastAccessTime.dwHighDateTime,
        ),
        last_write_time: (
            info.ftLastWriteTime.dwLowDateTime,
            info.ftLastWriteTime.dwHighDateTime,
        ),
        is_reparse_point: (info.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT.0) != 0,
    })
}

/// 将快照中的三重 `FILETIME` 与文件属性精确写回到目标文件或目录。
///
/// 写入顺序关键：
/// 1. 若目标已带有只读属性则先暂时去除，避免 `CreateFileW(FILE_WRITE_ATTRIBUTES)` 失败；
/// 2. 对目录传入 `FILE_FLAG_BACKUP_SEMANTICS` 打开句柄并调用 `SetFileTime`；
/// 3. 关闭句柄后再调用 `SetFileAttributesW` 写回包括 `READONLY` / `HIDDEN` / `ARCHIVE` 在内的属性。
pub fn apply_fs_metadata(
    path: &Path,
    snap: &FileMetadataSnapshot,
    is_dir: bool,
) -> Result<(), QuarantineError> {
    let long = to_win32_long_path(path);
    let wide = HSTRING::from(long.as_str());

    // 先确保只读位不会阻挡写入时间戳
    let current_attrs = capture_fs_metadata(path).map(|m| m.attributes).unwrap_or(0);
    if (current_attrs & FILE_ATTRIBUTE_READONLY.0) != 0 {
        let writable = (current_attrs & SETTABLE_ATTRS_MASK) & !FILE_ATTRIBUTE_READONLY.0;
        let attr_val = if writable == 0 && !is_dir {
            FILE_ATTRIBUTE_NORMAL.0
        } else {
            writable
        };
        // SAFETY: `wide` 为有效以 `\0` 结尾宽字符串。
        let _ = unsafe { SetFileAttributesW(&wide, FILE_FLAGS_AND_ATTRIBUTES(attr_val)) };
    }

    if !snap.is_reparse_point {
        let flags = if is_dir {
            FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT
        } else {
            FILE_FLAG_OPEN_REPARSE_POINT
        };
        // SAFETY: `wide` 为有效以 `\0` 结尾路径，请求 `FILE_WRITE_ATTRIBUTES` 用于修改时间，返回句柄交由 `OwnedHandle` 释放。
        let raw_handle = unsafe {
            CreateFileW(
                &wide,
                FILE_WRITE_ATTRIBUTES.0,
                FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                None,
                OPEN_EXISTING,
                flags,
                None,
            )
        }
        .map_err(|e| classify_win32_path_err("CreateFileW(FILE_WRITE_ATTRIBUTES)", path, e))?;

        let handle = OwnedHandle::from_raw(raw_handle).ok_or_else(|| QuarantineError::Win32 {
            context: "CreateFileW(FILE_WRITE_ATTRIBUTES)",
            code: 0,
            message: "返回无效文件句柄".to_owned(),
        })?;
        ensure_handle_not_reparse_point(handle.raw(), path)?;

        let creation = FILETIME {
            dwLowDateTime: snap.creation_time.0,
            dwHighDateTime: snap.creation_time.1,
        };
        let access = FILETIME {
            dwLowDateTime: snap.last_access_time.0,
            dwHighDateTime: snap.last_access_time.1,
        };
        let write = FILETIME {
            dwLowDateTime: snap.last_write_time.0,
            dwHighDateTime: snap.last_write_time.1,
        };

        // SAFETY: `handle` 为具备 `FILE_WRITE_ATTRIBUTES` 的有效句柄，三个 `FILETIME` 均在栈上存活。
        unsafe { SetFileTime(handle.raw(), Some(&creation), Some(&access), Some(&write)) }
            .map_err(|e| classify_win32_path_err("SetFileTime", path, e))?;
        drop(handle);
    }

    let mut target_attrs = snap.attributes & SETTABLE_ATTRS_MASK;
    if target_attrs == 0 {
        target_attrs = FILE_ATTRIBUTE_NORMAL.0;
    }

    // SAFETY: `wide` 为有效以 `\0` 结尾宽字符串。
    unsafe { SetFileAttributesW(&wide, FILE_FLAGS_AND_ATTRIBUTES(target_attrs)) }
        .map_err(|e| classify_win32_path_err("SetFileAttributesW", path, e))?;

    Ok(())
}

/// 计算单个文件或目录树真实占用的字节数（遇到重解析点不跟随）。
pub fn measure_path_bytes(path: &Path) -> u64 {
    let long = to_win32_long_path(path);
    let long_path = Path::new(&long);
    let Ok(meta) = fs::symlink_metadata(long_path) else {
        return 0;
    };
    if meta.file_type().is_symlink() {
        return 0;
    }
    if meta.is_file() {
        return meta.len();
    }
    if !meta.is_dir() {
        return 0;
    }
    let Ok(snap) = capture_fs_metadata(path) else {
        return 0;
    };
    if snap.is_reparse_point {
        return 0;
    }
    measure_dir_recursive(long_path)
}

fn measure_dir_recursive(dir_long: &Path) -> u64 {
    let mut total = 0u64;
    let Ok(rd) = fs::read_dir(dir_long) else {
        return 0;
    };
    for entry in rd.flatten() {
        let p = entry.path();
        let Ok(meta) = fs::symlink_metadata(&p) else {
            continue;
        };
        if meta.file_type().is_symlink() {
            continue;
        }
        if meta.is_file() {
            total = total.saturating_add(meta.len());
        } else if meta.is_dir() {
            if let Ok(snap) = capture_fs_metadata(&p)
                && snap.is_reparse_point
            {
                continue;
            }
            total = total.saturating_add(measure_dir_recursive(&p));
        }
    }
    total
}

/// 判断两个路径是否位于同一个 Windows 卷上（优先使用 `GetVolumePathNameW`）。
pub fn is_same_volume(a: &Path, b: &Path) -> bool {
    if let (Some(va), Some(vb)) = (query_volume_root(a), query_volume_root(b)) {
        return ordinal_eq(&va, &vb);
    }
    fallback_volume_prefix(a)
        .zip(fallback_volume_prefix(b))
        .is_some_and(|(pa, pb)| ordinal_eq(&pa, &pb))
}

fn query_volume_root(path: &Path) -> Option<String> {
    let mut probe = strip_win32_long_prefix(path);
    while !probe.exists() {
        if let Some(parent) = probe.parent() {
            probe = parent.to_path_buf();
        } else {
            break;
        }
    }
    let probe_str = probe.to_string_lossy();
    let wide_in = HSTRING::from(probe_str.as_ref());
    let mut out_buf = vec![0u16; MAX_PATH as usize * 2];
    // SAFETY: `wide_in` 为有效以 `\0` 结尾宽字符串，`out_buf` 为可写 UTF-16 缓冲区。
    let ok = unsafe { GetVolumePathNameW(&wide_in, &mut out_buf) }.is_ok();
    if !ok {
        return None;
    }
    let end = out_buf
        .iter()
        .position(|&c| c == 0)
        .unwrap_or(out_buf.len());
    let text = String::from_utf16_lossy(&out_buf[..end]);
    if text.is_empty() { None } else { Some(text) }
}

fn fallback_volume_prefix(path: &Path) -> Option<String> {
    let clean = strip_win32_long_prefix(path);
    let s = clean.to_string_lossy();
    let bytes = s.as_bytes();
    if bytes.len() >= 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':' {
        return Some(format!("{}:\\", (bytes[0] as char).to_ascii_uppercase()));
    }
    if let Some(rest) = s.strip_prefix(r"\\") {
        let mut parts = rest.split('\\').filter(|p| !p.is_empty());
        if let (Some(srv), Some(share)) = (parts.next(), parts.next()) {
            return Some(format!(r"\\{srv}\{share}\"));
        }
    }
    None
}

/// 执行单条文件系统残留项目（文件 / 目录 / 快捷方式）的隔离或删除操作。
#[allow(clippy::too_many_arguments)]
pub(crate) fn execute_fs_item(
    src_path: &Path,
    tx_files_dir: &Path,
    tx_id: &str,
    payload_name: &str,
    delete_mode: DeleteMode,
    cross_volume_policy: CrossVolumePolicy,
    simulate_cross_volume: bool,
    enable_elevated_fallback: bool,
    client: Option<&ElevatedClient>,
) -> Result<FsExecOutcome, QuarantineError> {
    let src_long = to_win32_long_path(src_path);
    if !Path::new(&src_long).exists() && fs::symlink_metadata(&src_long).is_err() {
        return Ok(FsExecOutcome {
            quarantine_path: None,
            external_quarantine: false,
            bytes_affected: 0,
            original_metadata: None,
            used_elevation: false,
        });
    }

    let meta_snap = capture_fs_metadata(src_path)?;
    let bytes = measure_path_bytes(src_path);

    let res = match delete_mode {
        DeleteMode::Quarantine => execute_quarantine_move_or_copy(
            src_path,
            tx_files_dir,
            tx_id,
            payload_name,
            cross_volume_policy,
            simulate_cross_volume,
            &meta_snap,
            bytes,
        ),
        DeleteMode::RecycleBin => move_to_recycle_bin(src_path).map(|()| FsExecOutcome {
            quarantine_path: None,
            external_quarantine: false,
            bytes_affected: bytes,
            original_metadata: Some(meta_snap.clone()),
            used_elevation: false,
        }),
        DeleteMode::PermanentDelete => delete_path_recursive(src_path).map(|()| FsExecOutcome {
            quarantine_path: None,
            external_quarantine: false,
            bytes_affected: bytes,
            original_metadata: Some(meta_snap.clone()),
            used_elevation: false,
        }),
        DeleteMode::Shred => shred_path_recursive(src_path).map(|()| FsExecOutcome {
            quarantine_path: None,
            external_quarantine: false,
            bytes_affected: bytes,
            original_metadata: Some(meta_snap.clone()),
            used_elevation: false,
        }),
    };

    match res {
        Ok(outcome) => Ok(outcome),
        Err(QuarantineError::AccessDenied { .. })
            if enable_elevated_fallback && !is_current_process_elevated() =>
        {
            if let Some(c) = client
                && delete_mode != DeleteMode::RecycleBin
            {
                return execute_fs_item_via_worker(
                    c,
                    src_path,
                    tx_files_dir,
                    payload_name,
                    delete_mode,
                    &meta_snap,
                    bytes,
                );
            }
            Err(QuarantineError::AccessDenied {
                path: src_path.to_path_buf(),
                message: "访问被拒绝，请以管理员身份运行或通过提权助手重试".to_owned(),
            })
        }
        Err(err) => Err(err),
    }
}

#[allow(clippy::too_many_arguments)]
fn execute_quarantine_move_or_copy(
    src_path: &Path,
    tx_files_dir: &Path,
    tx_id: &str,
    payload_name: &str,
    cross_volume_policy: CrossVolumePolicy,
    simulate_cross_volume: bool,
    meta_snap: &FileMetadataSnapshot,
    bytes: u64,
) -> Result<FsExecOutcome, QuarantineError> {
    fs::create_dir_all(to_win32_long_path(tx_files_dir))?;
    let default_dst = tx_files_dir.join(payload_name);

    let same_vol = !simulate_cross_volume && is_same_volume(src_path, tx_files_dir);
    if same_vol {
        match move_same_volume(src_path, &default_dst) {
            Ok(()) => {
                return Ok(FsExecOutcome {
                    quarantine_path: Some(default_dst),
                    external_quarantine: false,
                    bytes_affected: bytes,
                    original_metadata: Some(meta_snap.clone()),
                    used_elevation: false,
                });
            }
            Err(err) if is_err_not_same_device(&err) => {
                // 挂载点/符号卷回退走跨卷路径
            }
            Err(err) => return Err(err),
        }
    }

    // 跨卷路径 1：若策略允许且成功创建源卷根隐藏目录，则在同一源卷上零拷贝 MoveFileExW
    if !simulate_cross_volume
        && cross_volume_policy == CrossVolumePolicy::PreferSourceVolumeHiddenDir
        && let Some(vol_root) =
            query_volume_root(src_path).or_else(|| fallback_volume_prefix(src_path))
    {
        let hidden_root = PathBuf::from(&vol_root).join(SOURCE_VOLUME_HIDDEN_DIR);
        let hidden_tx_dir = hidden_root.join(tx_id);
        if fs::create_dir_all(to_win32_long_path(&hidden_tx_dir)).is_ok() {
            set_hidden_attr_best_effort(&hidden_root);
            let ext_dst = hidden_tx_dir.join(payload_name);
            if move_same_volume(src_path, &ext_dst).is_ok() {
                return Ok(FsExecOutcome {
                    quarantine_path: Some(ext_dst),
                    external_quarantine: true,
                    bytes_affected: bytes,
                    original_metadata: Some(meta_snap.clone()),
                    used_elevation: false,
                });
            }
        }
    }

    // 跨卷默认路径：流式递归复制（保留时间戳与属性）+ 字节校验 + 安全删除源
    copy_verify_and_delete_source(src_path, &default_dst, meta_snap)?;

    Ok(FsExecOutcome {
        quarantine_path: Some(default_dst),
        external_quarantine: false,
        bytes_affected: bytes,
        original_metadata: Some(meta_snap.clone()),
        used_elevation: false,
    })
}

fn execute_fs_item_via_worker(
    client: &ElevatedClient,
    src_path: &Path,
    tx_files_dir: &Path,
    payload_name: &str,
    delete_mode: DeleteMode,
    meta_snap: &FileMetadataSnapshot,
    bytes: u64,
) -> Result<FsExecOutcome, QuarantineError> {
    let (mode, dest_path) = match delete_mode {
        DeleteMode::Quarantine => (
            IpcFileOpMode::MoveToQuarantine,
            Some(tx_files_dir.join(payload_name)),
        ),
        DeleteMode::PermanentDelete => (IpcFileOpMode::PermanentDelete, None),
        DeleteMode::Shred => (IpcFileOpMode::Shred, None),
        DeleteMode::RecycleBin => {
            return Err(QuarantineError::InvalidArgument(
                "回收站操作不支持经由 Worker 执行".to_owned(),
            ));
        }
    };

    let resp = client
        .call(Request::QuarantineMoveOrDelete {
            source_path: src_path.display().to_string(),
            dest_path: dest_path.as_ref().map(|p| p.display().to_string()),
            mode,
            dry_run: false,
        })
        .map_err(map_ipc_err)?;

    match resp {
        Response::QuarantineMoveOrDeleteResult {
            succeeded: true,
            bytes_affected,
            ..
        } => Ok(FsExecOutcome {
            quarantine_path: dest_path,
            external_quarantine: false,
            bytes_affected: if bytes_affected > 0 {
                bytes_affected
            } else {
                bytes
            },
            original_metadata: Some(meta_snap.clone()),
            used_elevation: true,
        }),
        Response::QuarantineMoveOrDeleteResult {
            sharing_violation: true,
            message,
            ..
        } => Err(QuarantineError::SharingViolation {
            path: src_path.to_path_buf(),
            message,
        }),
        Response::QuarantineMoveOrDeleteResult {
            access_denied: true,
            message,
            ..
        } => Err(QuarantineError::AccessDenied {
            path: src_path.to_path_buf(),
            message,
        }),
        Response::QuarantineMoveOrDeleteResult { message, .. } => Err(QuarantineError::Win32 {
            context: "Worker QuarantineMoveOrDelete",
            code: 0,
            message,
        }),
        other => Err(QuarantineError::Win32 {
            context: "Worker QuarantineMoveOrDelete",
            code: 0,
            message: format!("非预期 IPC 响应：{other:?}"),
        }),
    }
}

/// 供 Worker 及本地同卷移动共用的 `MoveFileExW` 迁移辅助函数。
pub(crate) fn move_same_volume(src: &Path, dst: &Path) -> Result<(), QuarantineError> {
    if let Some(parent) = dst.parent() {
        fs::create_dir_all(to_win32_long_path(parent))?;
    }
    let src_long = to_win32_long_path(src);
    let dst_long = to_win32_long_path(dst);
    let src_h = HSTRING::from(src_long.as_str());
    let dst_h = HSTRING::from(dst_long.as_str());

    // SAFETY: `src_h` 与 `dst_h` 均指向存活的以 `\0` 结尾 UTF-16 路径。
    unsafe { MoveFileExW(&src_h, &dst_h, MOVE_FILE_FLAGS(0)) }
        .map_err(|e| classify_win32_path_err("MoveFileExW", src, e))
}

/// 跨卷迁移核心逻辑：流式复制（保留文件与目录时间戳/属性）→ 逐文件字节校验 → 删除源（失败可回滚源）。
pub(crate) fn copy_verify_and_delete_source(
    src: &Path,
    dst: &Path,
    root_meta: &FileMetadataSnapshot,
) -> Result<(), QuarantineError> {
    let is_dir = (root_meta.attributes & FILE_ATTRIBUTE_DIRECTORY.0) != 0;
    if root_meta.is_reparse_point {
        // 对符号链接/目录联接：安全删除链接本身而不递归跟随外部目标
        if is_dir {
            remove_empty_dir_win32(src)?;
        } else {
            delete_single_file_clearing_readonly(src)?;
        }
        return Ok(());
    }

    if !is_dir {
        copy_single_file_verified(src, dst, root_meta)?;
        if let Err(err) = delete_single_file_clearing_readonly(src) {
            let _ = delete_single_file_clearing_readonly(dst);
            return Err(err);
        }
        return Ok(());
    }

    copy_dir_tree_preserving_metadata(src, dst)?;

    if let Err((err, rollback_complete)) = delete_dir_tree_with_backup_rollback(src, dst) {
        if rollback_complete {
            let _ = delete_path_recursive_unchecked(dst);
            return Err(err);
        }
        // 回滚未能完整恢复所有已删源文件：严禁删除隔离区备份 `dst`，确保用户数据不丢失！
        return Err(QuarantineError::Io(std::io::Error::other(format!(
            "{err}；且部分已删源文件回滚失败，为防止数据丢失已完整保留备份目录：{}",
            dst.display()
        ))));
    }
    Ok(())
}

/// 从隔离区还原单个文件或目录到原始位置。
pub(crate) fn restore_fs_item(
    item: &QuarantinedItem,
    conflict_policy: ConflictPolicy,
    simulate_cross_volume: bool,
    client: Option<&ElevatedClient>,
) -> Result<FsRestoreOutcome, QuarantineError> {
    let LeftoverLocation::Path(orig_path) = &item.location else {
        return Err(QuarantineError::InvalidArgument(
            "非文件系统条目不能调用文件还原".to_owned(),
        ));
    };
    let blacklist = KnownFoldersBlacklist::capture_current();
    let whitelist = CoreWhitelist::new_builtin();
    let _ = verify_path_against_guards(orig_path, &blacklist, &whitelist)?;

    let Some(q_path) = &item.quarantine_path else {
        return Err(QuarantineError::InvalidArgument(format!(
            "条目 {} 没有可用的隔离区备份路径",
            item.id
        )));
    };
    let q_long = to_win32_long_path(q_path);
    if !Path::new(&q_long).exists() && fs::symlink_metadata(&q_long).is_err() {
        return Err(QuarantineError::TransactionNotFound(format!(
            "隔离区备份文件已丢失：{}",
            q_path.display()
        )));
    }

    let orig_long = to_win32_long_path(orig_path);
    let orig_exists = Path::new(&orig_long).exists() || fs::symlink_metadata(&orig_long).is_ok();
    let mut staged_backup: Option<PathBuf> = None;
    let mut needs_worker_overwrite = false;

    if orig_exists {
        match conflict_policy {
            ConflictPolicy::Ask => {
                return Ok(FsRestoreOutcome::Conflict {
                    target: orig_path.display().to_string(),
                    detail: "原路径下已存在文件或目录，需要确认是否覆盖".to_owned(),
                });
            }
            ConflictPolicy::Skip => {
                return Ok(FsRestoreOutcome::Skipped {
                    reason: format!("目标路径已存在，按跳过策略保留：{}", orig_path.display()),
                });
            }
            ConflictPolicy::Overwrite => {
                // 原子安全覆盖：先将现有冲突目标移至同目录临时备份位，待隔离区真正还原成功后再清理，
                // 若中途失败则将原冲突目标挪回原位，杜绝“先删后失败导致双向丢失”。
                if let Some(parent) = orig_path.parent() {
                    let bak_path = parent.join(format!(".fu_restore_bak_{}", random_hex(8)));
                    match move_same_volume(orig_path, &bak_path) {
                        Ok(()) => staged_backup = Some(bak_path),
                        Err(QuarantineError::AccessDenied { .. })
                            if !is_current_process_elevated() && client.is_some() =>
                        {
                            needs_worker_overwrite = true;
                        }
                        Err(err) => return Err(err),
                    }
                } else {
                    return Err(QuarantineError::InvalidArgument(format!(
                        "目标路径缺少父目录，拒绝覆盖还原：{}",
                        orig_path.display()
                    )));
                }
            }
        }
    }

    let q_meta = capture_fs_metadata(q_path)?;
    let is_dir = (q_meta.attributes & FILE_ATTRIBUTE_DIRECTORY.0) != 0;

    let local_res = if needs_worker_overwrite {
        Err(QuarantineError::AccessDenied {
            path: orig_path.to_path_buf(),
            message: "覆盖还原目标需要管理员权限".to_owned(),
        })
    } else {
        let parent_res = if let Some(parent) = orig_path.parent() {
            fs::create_dir_all(to_win32_long_path(parent)).map_err(|e| classify_io_err(&e, parent))
        } else {
            Ok(())
        };
        match parent_res {
            Err(err) => Err(err),
            Ok(()) => {
                let same_vol = !simulate_cross_volume && is_same_volume(q_path, orig_path);
                if same_vol {
                    move_same_volume(q_path, orig_path).map(|()| false)
                } else {
                    match copy_item_preserving_metadata(q_path, orig_path, &q_meta, is_dir) {
                        Ok(()) => {
                            let _ = delete_path_recursive_unchecked(q_path);
                            Ok(true)
                        }
                        Err(err) => {
                            let _ = delete_path_recursive_unchecked(orig_path);
                            Err(err)
                        }
                    }
                }
            }
        }
    };

    match local_res {
        Ok(used_cross) => {
            if let Some(bak) = staged_backup {
                let _ = delete_path_recursive_unchecked(&bak);
            }
            if let Some(orig_meta) = &item.original_metadata {
                let _ = apply_fs_metadata(orig_path, orig_meta, is_dir);
            }
            Ok(FsRestoreOutcome::Restored {
                used_cross_volume_copy: used_cross,
            })
        }
        Err(QuarantineError::AccessDenied { .. }) if !is_current_process_elevated() => {
            if let Some(bak) = staged_backup.take() {
                let _ = move_same_volume(&bak, orig_path);
            }
            if let Some(c) = client {
                let resp = c
                    .call(Request::QuarantineMoveOrDelete {
                        source_path: q_path.display().to_string(),
                        dest_path: Some(orig_path.display().to_string()),
                        mode: IpcFileOpMode::RestoreFromQuarantine {
                            overwrite: conflict_policy == ConflictPolicy::Overwrite,
                        },
                        dry_run: false,
                    })
                    .map_err(map_ipc_err)?;
                match resp {
                    Response::QuarantineMoveOrDeleteResult {
                        succeeded: true,
                        used_cross_volume_copy,
                        ..
                    } => {
                        if let Some(orig_meta) = &item.original_metadata {
                            let _ = apply_fs_metadata(orig_path, orig_meta, is_dir);
                        }
                        Ok(FsRestoreOutcome::Restored {
                            used_cross_volume_copy,
                        })
                    }
                    Response::QuarantineMoveOrDeleteResult { message, .. } => {
                        Err(QuarantineError::AccessDenied {
                            path: orig_path.clone(),
                            message,
                        })
                    }
                    other => Err(QuarantineError::Win32 {
                        context: "Worker RestoreFromQuarantine",
                        code: 0,
                        message: format!("非预期 IPC 响应：{other:?}"),
                    }),
                }
            } else {
                Err(QuarantineError::ElevationRequired(format!(
                    "还原到 {} 需要管理员权限",
                    orig_path.display()
                )))
            }
        }
        Err(err) => {
            if let Some(bak) = staged_backup {
                let _ = move_same_volume(&bak, orig_path);
            }
            Err(err)
        }
    }
}

fn copy_item_preserving_metadata(
    src: &Path,
    dst: &Path,
    root_meta: &FileMetadataSnapshot,
    is_dir: bool,
) -> Result<(), QuarantineError> {
    if is_dir {
        copy_dir_tree_preserving_metadata(src, dst)
    } else {
        copy_single_file_verified(src, dst, root_meta)
    }
}

fn copy_single_file_verified(
    src: &Path,
    dst: &Path,
    src_meta: &FileMetadataSnapshot,
) -> Result<(), QuarantineError> {
    if let Some(parent) = dst.parent() {
        fs::create_dir_all(to_win32_long_path(parent))?;
    }
    let src_long = to_win32_long_path(src);
    let dst_long = to_win32_long_path(dst);

    let mut reader = OpenOptions::new()
        .read(true)
        .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT.0)
        .open(&src_long)
        .map_err(|e| classify_io_err(&e, src))?;
    ensure_handle_not_reparse_point(HANDLE(reader.as_raw_handle()), src)?;
    let expected_len = reader.metadata()?.len();

    // 若目标已有只读旧文件残留，先移除以免写入失败
    if Path::new(&dst_long).exists() {
        let _ = delete_single_file_clearing_readonly(dst);
    }

    let mut writer = File::create(&dst_long).map_err(|e| classify_io_err(&e, dst))?;
    let mut buf = vec![0u8; STREAM_COPY_BUF_SIZE];
    let mut copied: u64 = 0;

    let copy_res: Result<(), QuarantineError> = (|| {
        loop {
            let n = reader
                .read(&mut buf)
                .map_err(|e| classify_io_err(&e, src))?;
            if n == 0 {
                break;
            }
            writer
                .write_all(&buf[..n])
                .map_err(|e| classify_io_err(&e, dst))?;
            copied += n as u64;
        }
        writer.flush().map_err(|e| classify_io_err(&e, dst))?;
        Ok(())
    })();

    drop(writer);
    drop(reader);

    if let Err(err) = copy_res {
        let _ = fs::remove_file(&dst_long);
        return Err(err);
    }

    let actual_len = fs::metadata(&dst_long)?.len();
    if copied != expected_len || actual_len != expected_len {
        let _ = fs::remove_file(&dst_long);
        return Err(QuarantineError::CopySizeMismatch {
            path: dst.to_path_buf(),
            expected: expected_len,
            actual: actual_len,
        });
    }

    apply_fs_metadata(dst, src_meta, false)?;
    Ok(())
}

fn copy_dir_tree_preserving_metadata(src: &Path, dst: &Path) -> Result<(), QuarantineError> {
    let root_meta = capture_fs_metadata(src)?;
    let dst_long = to_win32_long_path(dst);
    fs::create_dir_all(&dst_long)?;

    let mut dir_post_restore: Vec<(PathBuf, FileMetadataSnapshot)> = Vec::new();
    copy_dir_children_recursive(src, dst, &mut dir_post_restore)?;

    // 所有子文件写完后，再按子到父顺序写回每个目录的时间戳与属性（含只读位），避免后续写文件改写父目录修改时间
    for (dir_path, snap) in dir_post_restore.into_iter().rev() {
        apply_fs_metadata(&dir_path, &snap, true)?;
    }
    apply_fs_metadata(dst, &root_meta, true)?;
    Ok(())
}

fn copy_dir_children_recursive(
    src_dir: &Path,
    dst_dir: &Path,
    dir_post_restore: &mut Vec<(PathBuf, FileMetadataSnapshot)>,
) -> Result<(), QuarantineError> {
    let src_long = to_win32_long_path(src_dir);
    let rd = fs::read_dir(&src_long).map_err(|e| classify_io_err(&e, src_dir))?;

    for entry_res in rd {
        let entry = entry_res.map_err(|e| classify_io_err(&e, src_dir))?;
        let name = entry.file_name();
        let src_child = src_dir.join(&name);
        let dst_child = dst_dir.join(&name);
        let child_meta = capture_fs_metadata(&src_child)?;

        if child_meta.is_reparse_point {
            // 不跟随外部符号链接/目录联接
            continue;
        }
        let is_dir = (child_meta.attributes & FILE_ATTRIBUTE_DIRECTORY.0) != 0;
        if is_dir {
            fs::create_dir_all(to_win32_long_path(&dst_child))?;
            dir_post_restore.push((dst_child.clone(), child_meta));
            copy_dir_children_recursive(&src_child, &dst_child, dir_post_restore)?;
        } else {
            copy_single_file_verified(&src_child, &dst_child, &child_meta)?;
        }
    }
    Ok(())
}

/// 递归删除源目录；若遇到某个子文件被占用导致失败，自动将本函数已删文件从 `backup_copy` 恢复到原位。
///
/// 返回 `Err((err, rollback_complete))`：仅当 `rollback_complete == true` 时才允许调用方删除备份目录 `backup_dir`。
fn delete_dir_tree_with_backup_rollback(
    src_dir: &Path,
    backup_dir: &Path,
) -> Result<(), (QuarantineError, bool)> {
    let mut deleted_files: Vec<(PathBuf, PathBuf, FileMetadataSnapshot)> = Vec::new();
    let mut deleted_dirs: Vec<(PathBuf, FileMetadataSnapshot)> = Vec::new();

    let rollback_all = |dirs: &[(PathBuf, FileMetadataSnapshot)],
                        files: Vec<(PathBuf, PathBuf, FileMetadataSnapshot)>|
     -> bool {
        let mut ok = true;
        for (d, snap) in dirs.iter().rev() {
            if fs::create_dir_all(to_win32_long_path(d)).is_err() {
                ok = false;
            }
            let _ = apply_fs_metadata(d, snap, true);
        }
        for (orig_f, bak_f, snap) in files {
            if let Some(parent) = orig_f.parent()
                && fs::create_dir_all(to_win32_long_path(parent)).is_err()
            {
                ok = false;
                continue;
            }
            if !bak_f.exists() || copy_single_file_verified(&bak_f, &orig_f, &snap).is_err() {
                ok = false;
            }
        }
        ok
    };

    if let Err(err) =
        delete_dir_children_tracked(src_dir, backup_dir, &mut deleted_files, &mut deleted_dirs)
    {
        let rollback_ok = rollback_all(&deleted_dirs, deleted_files);
        return Err((err, rollback_ok));
    }

    // 删除最外层根目录
    if let Err(err) = remove_empty_dir_win32(src_dir) {
        let rollback_ok = rollback_all(&deleted_dirs, deleted_files);
        return Err((err, rollback_ok));
    }

    Ok(())
}

fn delete_dir_children_tracked(
    src_dir: &Path,
    bak_dir: &Path,
    deleted_files: &mut Vec<(PathBuf, PathBuf, FileMetadataSnapshot)>,
    deleted_dirs: &mut Vec<(PathBuf, FileMetadataSnapshot)>,
) -> Result<(), QuarantineError> {
    let src_long = to_win32_long_path(src_dir);
    let rd = fs::read_dir(&src_long).map_err(|e| classify_io_err(&e, src_dir))?;

    for entry_res in rd {
        let entry = entry_res.map_err(|e| classify_io_err(&e, src_dir))?;
        let name = entry.file_name();
        let src_child = src_dir.join(&name);
        let bak_child = bak_dir.join(&name);
        let snap = capture_fs_metadata(&src_child)?;
        let is_dir = (snap.attributes & FILE_ATTRIBUTE_DIRECTORY.0) != 0;

        if snap.is_reparse_point {
            if is_dir {
                remove_empty_dir_win32(&src_child)?;
            } else {
                delete_single_file_clearing_readonly(&src_child)?;
            }
            continue;
        }

        if is_dir {
            delete_dir_children_tracked(&src_child, &bak_child, deleted_files, deleted_dirs)?;
            remove_empty_dir_win32(&src_child)?;
            deleted_dirs.push((src_child, snap));
        } else {
            delete_single_file_clearing_readonly(&src_child)?;
            deleted_files.push((src_child, bak_child, snap));
        }
    }
    Ok(())
}

/// 递归删除文件或目录树（入口强制过黑/白名单守卫，自动清除只读位，遇到重解析点不跟随内部目标）。
pub fn delete_path_recursive(path: &Path) -> Result<(), QuarantineError> {
    let blacklist = KnownFoldersBlacklist::capture_current();
    let whitelist = CoreWhitelist::new_builtin();
    let _ = verify_path_against_guards(path, &blacklist, &whitelist)?;
    delete_path_recursive_unchecked(path)
}

fn delete_path_recursive_unchecked(path: &Path) -> Result<(), QuarantineError> {
    let long = to_win32_long_path(path);
    if fs::symlink_metadata(&long).is_err() {
        return Ok(());
    }
    let meta = capture_fs_metadata(path)?;
    let is_dir = (meta.attributes & FILE_ATTRIBUTE_DIRECTORY.0) != 0;

    if meta.is_reparse_point {
        return if is_dir {
            remove_empty_dir_win32(path)
        } else {
            delete_single_file_clearing_readonly(path)
        };
    }

    if !is_dir {
        return delete_single_file_clearing_readonly(path);
    }

    let rd = fs::read_dir(&long).map_err(|e| classify_io_err(&e, path))?;
    for entry_res in rd {
        let entry = entry_res.map_err(|e| classify_io_err(&e, path))?;
        delete_path_recursive_unchecked(&path.join(entry.file_name()))?;
    }
    remove_empty_dir_win32(path)
}

fn delete_single_file_clearing_readonly(path: &Path) -> Result<(), QuarantineError> {
    let long = to_win32_long_path(path);
    let wide = HSTRING::from(long.as_str());

    let orig_attrs = capture_fs_metadata(path).map(|m| m.attributes).ok();
    let cleared_ro = if let Some(attrs) = orig_attrs
        && (attrs & FILE_ATTRIBUTE_READONLY.0) != 0
    {
        let writable = (attrs & SETTABLE_ATTRS_MASK) & !FILE_ATTRIBUTE_READONLY.0;
        let val = if writable == 0 {
            FILE_ATTRIBUTE_NORMAL.0
        } else {
            writable
        };
        // SAFETY: `wide` 为有效以 `\0` 结尾宽字符串。
        let _ = unsafe { SetFileAttributesW(&wide, FILE_FLAGS_AND_ATTRIBUTES(val)) };
        true
    } else {
        false
    };

    // SAFETY: `wide` 为有效以 `\0` 结尾宽字符串。
    match unsafe { DeleteFileW(&wide) } {
        Ok(()) => Ok(()),
        Err(err) => {
            if is_not_found_code(err.code().0 as u32) {
                return Ok(());
            }
            if cleared_ro && let Some(attrs) = orig_attrs {
                let restore_val = attrs & SETTABLE_ATTRS_MASK;
                let final_val = if restore_val == 0 {
                    FILE_ATTRIBUTE_NORMAL.0
                } else {
                    restore_val
                };
                // SAFETY: 删除失败（例如被占用）时恢复原有只读属性，不污染源状态。
                let _ = unsafe { SetFileAttributesW(&wide, FILE_FLAGS_AND_ATTRIBUTES(final_val)) };
            }
            Err(classify_win32_path_err("DeleteFileW", path, err))
        }
    }
}

fn remove_empty_dir_win32(path: &Path) -> Result<(), QuarantineError> {
    let long = to_win32_long_path(path);
    let wide = HSTRING::from(long.as_str());

    let orig_attrs = capture_fs_metadata(path).map(|m| m.attributes).ok();
    let cleared_ro = if let Some(attrs) = orig_attrs
        && (attrs & FILE_ATTRIBUTE_READONLY.0) != 0
    {
        let writable = (attrs & SETTABLE_ATTRS_MASK) & !FILE_ATTRIBUTE_READONLY.0;
        let val = if writable == 0 {
            FILE_ATTRIBUTE_NORMAL.0
        } else {
            writable
        };
        // SAFETY: `wide` 为有效以 `\0` 结尾宽字符串。
        let _ = unsafe { SetFileAttributesW(&wide, FILE_FLAGS_AND_ATTRIBUTES(val)) };
        true
    } else {
        false
    };

    // SAFETY: `wide` 为有效以 `\0` 结尾宽字符串。
    match unsafe { RemoveDirectoryW(&wide) } {
        Ok(()) => Ok(()),
        Err(err) => {
            if is_not_found_code(err.code().0 as u32) {
                return Ok(());
            }
            if cleared_ro && let Some(attrs) = orig_attrs {
                let restore_val = attrs & SETTABLE_ATTRS_MASK;
                let final_val = if restore_val == 0 {
                    FILE_ATTRIBUTE_NORMAL.0
                } else {
                    restore_val
                };
                // SAFETY: 删除目录失败时恢复原有属性。
                let _ = unsafe { SetFileAttributesW(&wide, FILE_FLAGS_AND_ATTRIBUTES(final_val)) };
            }
            Err(classify_win32_path_err("RemoveDirectoryW", path, err))
        }
    }
}

/// 通过 COM `IFileOperation` + `FOFX_RECYCLEONDELETE` 将文件或目录安全移入系统回收站。
///
/// 相比旧版 `SHFileOperationW(FOF_ALLOWUNDO | FOF_NOCONFIRMATION)`，加入 `FOFX_RECYCLEONDELETE` 后，
/// 当回收站被禁用、目标体积超出配额或所在卷不支持回收站时，系统会返回明确错误而非静默永久删除。
fn move_to_recycle_bin(path: &Path) -> Result<(), QuarantineError> {
    let clean = strip_win32_long_prefix(path);
    // SAFETY: 尝试在当前线程以 STA 模式初始化 COM；若当前线程已初始化为 MTA (`RPC_E_CHANGED_MODE`)，
    // 则在专用短生命周期 STA 线程中调用 `IFileOperation`。
    let hr = unsafe { CoInitializeEx(None, COINIT_APARTMENTTHREADED) };
    if hr == RPC_E_CHANGED_MODE {
        let path_owned = clean.clone();
        let orig_owned = path.to_path_buf();
        return std::thread::spawn(move || {
            // SAFETY: 新建线程尚未初始化 COM，可安全以 STA 模式初始化并在退出时配对释放。
            let init = unsafe { CoInitializeEx(None, COINIT_APARTMENTTHREADED) };
            if init.is_err() {
                return Err(QuarantineError::from_win32_error(
                    "CoInitializeEx(STA)",
                    windows::core::Error::from_hresult(init),
                ));
            }
            let res = move_to_recycle_bin_sta(&path_owned, &orig_owned);
            // SAFETY: 与本线程上的 `CoInitializeEx` 严格配对。
            unsafe { CoUninitialize() };
            res
        })
        .join()
        .map_err(|_| QuarantineError::Win32 {
            context: "IFileOperation(STA thread)",
            code: 0,
            message: "回收站 COM STA 工作线程异常中止".to_owned(),
        })?;
    }
    if hr.is_err() {
        return Err(QuarantineError::from_win32_error(
            "CoInitializeEx(STA)",
            windows::core::Error::from_hresult(hr),
        ));
    }
    let res = move_to_recycle_bin_sta(&clean, path);
    // SAFETY: 与本函数上方成功的 `CoInitializeEx` 严格配对。
    unsafe { CoUninitialize() };
    res
}

fn move_to_recycle_bin_sta(clean_path: &Path, orig_path: &Path) -> Result<(), QuarantineError> {
    let path_h = HSTRING::from(clean_path.as_os_str());
    // SAFETY: 当前线程已初始化为 COM STA；`FileOperation`、`SHCreateItemFromParsingName` 与 `IFileOperation` 均为标准 Windows Shell COM 接口。
    unsafe {
        let op: IFileOperation =
            CoCreateInstance(&FileOperation, None, CLSCTX_ALL).map_err(|e| {
                classify_win32_path_err("CoCreateInstance(IFileOperation)", orig_path, e)
            })?;
        let flags = FILEOPERATION_FLAGS(
            FOF_ALLOWUNDO.0
                | FOF_NOCONFIRMATION.0
                | FOF_NOERRORUI.0
                | FOF_SILENT.0
                | FOFX_RECYCLEONDELETE.0,
        );
        op.SetOperationFlags(flags).map_err(|e| {
            classify_win32_path_err("IFileOperation::SetOperationFlags", orig_path, e)
        })?;
        let item: IShellItem = SHCreateItemFromParsingName(&path_h, None)
            .map_err(|e| classify_win32_path_err("SHCreateItemFromParsingName", orig_path, e))?;
        op.DeleteItem(&item, None)
            .map_err(|e| classify_win32_path_err("IFileOperation::DeleteItem", orig_path, e))?;
        op.PerformOperations().map_err(|e| {
            classify_win32_path_err("IFileOperation::PerformOperations", orig_path, e)
        })?;
        if op
            .GetAnyOperationsAborted()
            .is_ok_and(|aborted| aborted.as_bool())
        {
            return Err(QuarantineError::Win32 {
                context: "IFileOperation(FOFX_RECYCLEONDELETE)",
                code: 0,
                message: format!(
                    "移入系统回收站已中止（可能超出回收站配额或回收站已禁用，未执行永久删除）：{}",
                    orig_path.display()
                ),
            });
        }
    }
    Ok(())
}

/// 文件粉碎（仅内部使用）：入口强制过黑/白名单守卫，对文件执行随机字节 + 零字节覆写并落盘，随后重命名再删除。
pub(crate) fn shred_path_recursive(path: &Path) -> Result<(), QuarantineError> {
    let blacklist = KnownFoldersBlacklist::capture_current();
    let whitelist = CoreWhitelist::new_builtin();
    let _ = verify_path_against_guards(path, &blacklist, &whitelist)?;
    shred_path_recursive_unchecked(path)
}

fn shred_path_recursive_unchecked(path: &Path) -> Result<(), QuarantineError> {
    let long = to_win32_long_path(path);
    if fs::symlink_metadata(&long).is_err() {
        return Ok(());
    }
    let meta = capture_fs_metadata(path)?;
    let is_dir = (meta.attributes & FILE_ATTRIBUTE_DIRECTORY.0) != 0;

    if meta.is_reparse_point {
        return if is_dir {
            remove_empty_dir_win32(path)
        } else {
            delete_single_file_clearing_readonly(path)
        };
    }

    if is_dir {
        let rd = fs::read_dir(&long).map_err(|e| classify_io_err(&e, path))?;
        for entry_res in rd {
            let entry = entry_res.map_err(|e| classify_io_err(&e, path))?;
            shred_path_recursive_unchecked(&path.join(entry.file_name()))?;
        }
        return remove_empty_dir_win32(path);
    }

    shred_single_file(path, &meta)
}

fn shred_single_file(path: &Path, meta: &FileMetadataSnapshot) -> Result<(), QuarantineError> {
    let long = to_win32_long_path(path);
    let wide = HSTRING::from(long.as_str());

    if (meta.attributes & FILE_ATTRIBUTE_READONLY.0) != 0 {
        let writable = (meta.attributes & SETTABLE_ATTRS_MASK) & !FILE_ATTRIBUTE_READONLY.0;
        let val = if writable == 0 {
            FILE_ATTRIBUTE_NORMAL.0
        } else {
            writable
        };
        // SAFETY: `wide` 为有效以 `\0` 结尾宽字符串。
        let _ = unsafe { SetFileAttributesW(&wide, FILE_FLAGS_AND_ATTRIBUTES(val)) };
    }

    let overwrite_res = (|| -> Result<(), QuarantineError> {
        let mut f = OpenOptions::new()
            .write(true)
            .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT.0)
            .open(&long)
            .map_err(|e| classify_io_err(&e, path))?;
        ensure_handle_not_reparse_point(HANDLE(f.as_raw_handle()), path)?;
        let len = f.metadata()?.len();
        if len > 0 {
            let mut buf = vec![0u8; STREAM_COPY_BUF_SIZE];

            // Pass 1：系统 CSPRNG 随机数据覆写
            f.seek(SeekFrom::Start(0))?;
            let mut rem = len;
            while rem > 0 {
                let chunk = (rem as usize).min(buf.len());
                fill_random_bytes(&mut buf[..chunk]);
                f.write_all(&buf[..chunk])?;
                rem -= chunk as u64;
            }
            f.sync_all()?;

            // Pass 2：全零覆写
            buf.fill(0);
            f.seek(SeekFrom::Start(0))?;
            rem = len;
            while rem > 0 {
                let chunk = (rem as usize).min(buf.len());
                f.write_all(&buf[..chunk])?;
                rem -= chunk as u64;
            }
            f.sync_all()?;
        }
        f.set_len(0)?;
        f.sync_all()?;
        Ok(())
    })();

    if let Err(err) = overwrite_res {
        if (meta.attributes & FILE_ATTRIBUTE_READONLY.0) != 0 {
            let restore_val = meta.attributes & SETTABLE_ATTRS_MASK;
            // SAFETY: 覆写失败时恢复只读位。
            let _ = unsafe { SetFileAttributesW(&wide, FILE_FLAGS_AND_ATTRIBUTES(restore_val)) };
        }
        return Err(err);
    }

    // 抹除原始文件名记录后再删除
    if let Some(parent) = path.parent() {
        let rand_path = parent.join(format!(".fu_shred_{}", random_hex(8)));
        let rand_long = to_win32_long_path(&rand_path);
        let rand_h = HSTRING::from(rand_long.as_str());
        // SAFETY: `wide` 与 `rand_h` 为有效以 `\0` 结尾路径。
        if unsafe { MoveFileExW(&wide, &rand_h, MOVE_FILE_FLAGS(0)) }.is_ok() {
            return delete_single_file_clearing_readonly(&rand_path);
        }
    }

    delete_single_file_clearing_readonly(path)
}

fn fill_random_bytes(slice: &mut [u8]) {
    // SAFETY: `slice` 为有效可写字节切片。
    let status = unsafe { BCryptGenRandom(None, slice, BCRYPT_USE_SYSTEM_PREFERRED_RNG) };
    if status.0 < 0 {
        for (i, b) in slice.iter_mut().enumerate() {
            *b = (i as u8).wrapping_mul(131).wrapping_add(0x5A);
        }
    }
}

fn set_hidden_attr_best_effort(path: &Path) {
    let long = to_win32_long_path(path);
    let wide = HSTRING::from(long.as_str());
    // SAFETY: `wide` 为有效以 `\0` 结尾宽字符串。
    let _ = unsafe { SetFileAttributesW(&wide, FILE_ATTRIBUTE_HIDDEN) };
}

fn is_err_not_same_device(err: &QuarantineError) -> bool {
    matches!(err, QuarantineError::Win32 { code, .. } if is_not_same_device_code(*code))
}

fn classify_win32_path_err(
    context: &'static str,
    path: &Path,
    err: windows::core::Error,
) -> QuarantineError {
    let code = err.code().0 as u32;
    let win32 = extract_win32_code(code);
    if is_sharing_violation_code(win32) {
        return QuarantineError::SharingViolation {
            path: path.to_path_buf(),
            message: format!("文件或目录正被占用（错误码 {win32}）：{}", err.message()),
        };
    }
    if is_access_denied_code(win32) {
        return QuarantineError::AccessDenied {
            path: path.to_path_buf(),
            message: format!("访问被拒绝（错误码 {win32}）：{}", err.message()),
        };
    }
    QuarantineError::from_win32_error(context, err)
}

fn classify_io_err(err: &std::io::Error, path: &Path) -> QuarantineError {
    if let Some(code) = io_code(err) {
        if is_sharing_violation_code(code) {
            return QuarantineError::SharingViolation {
                path: path.to_path_buf(),
                message: err.to_string(),
            };
        }
        if is_access_denied_code(code) {
            return QuarantineError::AccessDenied {
                path: path.to_path_buf(),
                message: err.to_string(),
            };
        }
    }
    QuarantineError::Io(std::io::Error::new(
        err.kind(),
        format!("{} ({})", err, path.display()),
    ))
}
