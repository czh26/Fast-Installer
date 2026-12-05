//! 注册表二进制 Hive 与 UTF-16 LE BOM `.reg` 文本双备份及冲突感知还原模块。
//!
//! # 双备份与权限回退机制说明
//! 1. **二进制 Hive 备份（`RegSaveKeyExW(..., REG_LATEST_FORMAT)`）**：
//!    - 需要令牌持有并启用 `SeBackupPrivilege`；还原时（`RegRestoreKeyW(..., REG_FORCE_RESTORE)`）
//!      需要启用 `SeRestorePrivilege`。
//!    - 若目标为 `HKLM` 且传入了 [`ElevatedClient`]，优先通过提权 Worker 在高权限上下文执行
//!      （Worker 启动时会主动启用 `SeBackupPrivilege` 与 `SeRestorePrivilege`）。
//!    - **关键降级设计**：在普通（Medium Integrity）进程或单元测试进程中，令牌通常不持有
//!      `SeBackupPrivilege` / `SeRestorePrivilege`（`AdjustTokenPrivileges` 返回
//!      `ERROR_NOT_ALL_ASSIGNED`，`RegSaveKeyExW` 返回 `ERROR_PRIVILEGE_NOT_HELD` = 1314）。
//!      此时本模块**记录失败原因但不阻断备份流程**，始终同步生成：
//!      1. 标准 UTF-16 LE 带 BOM（`0xFF 0xFE`）的 `Windows Registry Editor Version 5.00` `.reg` 文件
//!         （可直接被用户查阅或通过 `reg.exe import` / `regedit.exe` 导入）；
//!      2. 100% 无损结构化键值快照（`RegTreeSnapshot` / `RegValueSnapshot` JSON），完整保留所有
//!         `REG_*` 类型码与原始字节，支持在无 `SeRestorePrivilege` 时通过 `RegCreateKeyExW` +
//!         `RegSetValueExW` 逐键逐值精确无损写回还原。

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use windows::Win32::Foundation::{
    ERROR_FILE_NOT_FOUND, ERROR_NO_MORE_ITEMS, ERROR_SUCCESS, WIN32_ERROR,
};
use windows::Win32::Security::{
    GetTokenInformation, SE_BACKUP_NAME, SE_RESTORE_NAME, TOKEN_ELEVATION, TOKEN_QUERY,
    TokenElevation,
};
use windows::Win32::Storage::FileSystem::DELETE;
use windows::Win32::System::Registry::{
    HKEY, REG_BINARY, REG_DWORD, REG_FORCE_RESTORE, REG_LATEST_FORMAT, REG_SZ, REG_VALUE_TYPE,
    RegRestoreKeyW, RegSaveKeyExW, RegSetValueExW,
};
use windows::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};
use windows::core::HSTRING;
use windows_registry::{CURRENT_USER, Key, LOCAL_MACHINE, OpenOptions, USERS};

use crate::ipc::client::ElevatedClient;
use crate::ipc::protocol::{
    IpcRegKeyEntry, IpcRegValue, RegistryHive, RegistryView, Request, Response, UserContext,
};
use crate::ipc::{
    OwnedHandle, ScopedThreadPrivilege, validate_and_normalize_reg_path,
    validate_and_normalize_reg_value_parent, validate_and_normalize_service_name,
    validate_quarantine_managed_path,
};

use super::tx::ConflictPolicy;
use super::{
    QuarantineError, is_access_denied_code, is_not_found_code, map_ipc_err, to_win32_long_path,
};

/// 注册表树递归备份最大深度，防止异常注册表符号链接形成环路。
const MAX_REG_TREE_DEPTH: usize = 64;

/// 单个注册表值的无损快照记录。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RegValueSnapshot {
    /// 值名称（空字符串 `""` 表示 `(Default)` 默认值）。
    pub name: String,
    /// 原始 Win32 `REG_*` 类型码（保留所有标准与扩展类型）。
    pub reg_type: u32,
    /// 注册表值的原始字节序列。
    pub raw_bytes: Vec<u8>,
}

/// 单个注册表键节点及其下属值与子键树快照。
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct RegKeySnapshot {
    /// 当前键直接包含的全部值列表。
    pub values: Vec<RegValueSnapshot>,
    /// 直接子键名称到子键快照的有序映射。
    pub subkeys: BTreeMap<String, RegKeySnapshot>,
}

/// 一棵注册表键树的完整无损快照。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RegTreeSnapshot {
    /// 根键（`HKLM` 或 `HKCU`）。
    pub hive: RegistryHive,
    /// 注册表视图（64 位原生、32 位 WOW64 或默认视图）。
    pub view: RegistryView,
    /// 相对根键的规范化子键路径（不含 `HKLM\`/`HKCU\` 前缀）。
    pub key_path: String,
    /// 根键节点快照内容。
    pub root: RegKeySnapshot,
}

/// 单个注册表值位置的完整备份快照（用于恢复 `Run` / `RunOnce` 等单个值）。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RegSingleValueBackup {
    /// 根键。
    pub hive: RegistryHive,
    /// 注册表视图。
    pub view: RegistryView,
    /// 所属父键相对根键的路径。
    pub key_path: String,
    /// 被备份的值快照。
    pub value: RegValueSnapshot,
}

/// 持久化在事务 `reg_backup/` 目录下的注册表备份产物索引。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RegBackupArtifact {
    /// `true` 表示仅备份单个注册表值；`false` 表示备份整棵注册表键树。
    pub is_single_value: bool,
    /// 根键。
    pub hive: RegistryHive,
    /// 注册表视图。
    pub view: RegistryView,
    /// 规范化子键路径。
    pub key_path: String,
    /// 若为单值备份则包含值名称（空字符串代表默认 `(Default)` 值）。
    pub value_name: Option<String>,
    /// `RegSaveKeyExW` 导出的无损二进制 `.hiv` 文件路径（无 `SeBackupPrivilege` 时为 `None`）。
    pub hive_file: Option<PathBuf>,
    /// 若未能导出二进制 `.hiv`，记录具体原因（不阻断文本与快照备份）。
    pub hive_error: Option<String>,
    /// 同步导出的 UTF-16 LE BOM `Windows Registry Editor Version 5.00` `.reg` 文件路径。
    pub reg_file: PathBuf,
    /// 结构化无损 JSON 快照文件路径（用于无特权或逐值精确还原）。
    pub snapshot_file: PathBuf,
}

/// 注册表还原操作结果。
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RegRestoreOutcome {
    /// 成功还原（附带还原路径方式说明，如 `"RegRestoreKeyW"` 或 `"结构化逐值写回"`）。
    Restored {
        /// 实际采用的还原方式。
        method: String,
    },
    /// 按冲突策略跳过还原。
    Skipped {
        /// 跳过的简体中文原因说明。
        reason: String,
    },
    /// 检测到目标已存在且策略为 [`ConflictPolicy::Ask`]。
    Conflict {
        /// 发生冲突的注册表目标描述。
        target: String,
        /// 冲突说明。
        detail: String,
    },
}

/// 在备份前收集整棵注册表键树、导出二进制 `.hiv`（若具备 `SeBackupPrivilege` 或 Worker）、
/// 生成 UTF-16 LE BOM `.reg` 文本并保存结构化无损快照。
#[allow(clippy::too_many_arguments)]
pub fn backup_registry_key(
    user_ctx: &UserContext,
    hive: RegistryHive,
    view: RegistryView,
    raw_key_path: &str,
    backup_dir: &Path,
    stem: &str,
    client: Option<&ElevatedClient>,
) -> Result<RegBackupArtifact, QuarantineError> {
    let norm_path = validate_and_normalize_reg_path(hive, raw_key_path)
        .map_err(|e| QuarantineError::RegistryBackup(e.to_string()))?;

    fs::create_dir_all(backup_dir)?;

    let key =
        open_reg_key_with_ctx(user_ctx, hive, view, &norm_path, false, false).map_err(|err| {
            if is_access_denied_code(err.code().0 as u32) {
                QuarantineError::AccessDenied {
                    path: PathBuf::from(format!("{hive:?}\\{norm_path}")),
                    message: format!("无权读取注册表键 {}：{}", norm_path, err.message()),
                }
            } else {
                QuarantineError::RegistryBackup(format!(
                    "打开注册表键 {norm_path} 失败（{:#010x}）：{}",
                    err.code().0,
                    err.message()
                ))
            }
        })?;

    let root_snapshot = capture_key_recursive(&key, 0)?;
    drop(key);

    let tree = RegTreeSnapshot {
        hive,
        view,
        key_path: norm_path.clone(),
        root: root_snapshot,
    };

    // 1) 始终写入结构化 JSON 快照（100% 无损保留全部 REG_* 类型与字节）
    let snapshot_file = backup_dir.join(format!("{stem}.snapshot.json"));
    let json_bytes = serde_json::to_vec_pretty(&tree)
        .map_err(|e| crate::ipc::IpcError::Serialize(e.to_string()))?;
    fs::write(to_win32_long_path(&snapshot_file), json_bytes)?;

    // 2) 始终生成 UTF-16 LE 带 BOM 的标准 Windows Registry Editor Version 5.00 `.reg` 文件
    let reg_file = backup_dir.join(format!("{stem}.reg"));
    let reg_text = format_reg_v5_text(&tree);
    write_utf16le_bom_file(&reg_file, &reg_text)?;

    // 3) 尝试导出无损二进制 .hiv 文件（需要 SeBackupPrivilege；HKLM 可走 Worker）
    let hive_candidate = backup_dir.join(format!("{stem}.hiv"));
    let (hive_file, hive_error) =
        try_save_binary_hive(user_ctx, hive, view, &norm_path, &hive_candidate, client);

    Ok(RegBackupArtifact {
        is_single_value: false,
        hive,
        view,
        key_path: norm_path,
        value_name: None,
        hive_file,
        hive_error,
        reg_file,
        snapshot_file,
    })
}

/// 备份单个注册表值（仅保存该值名称、原始 `REG_*` 类型与原始字节，同步生成可读 `.reg` 与 JSON 快照）。
pub fn backup_registry_value(
    user_ctx: &UserContext,
    hive: RegistryHive,
    view: RegistryView,
    raw_key_path: &str,
    value_name: &str,
    backup_dir: &Path,
    stem: &str,
) -> Result<RegBackupArtifact, QuarantineError> {
    let norm_path = validate_and_normalize_reg_value_parent(hive, raw_key_path)
        .map_err(|e| QuarantineError::RegistryBackup(e.to_string()))?;

    fs::create_dir_all(backup_dir)?;

    let key =
        open_reg_key_with_ctx(user_ctx, hive, view, &norm_path, false, false).map_err(|err| {
            if is_access_denied_code(err.code().0 as u32) {
                QuarantineError::AccessDenied {
                    path: PathBuf::from(format!("{hive:?}\\{norm_path}")),
                    message: format!("无权读取注册表键 {}：{}", norm_path, err.message()),
                }
            } else {
                QuarantineError::RegistryBackup(format!(
                    "打开注册表键 {norm_path} 失败（{:#010x}）：{}",
                    err.code().0,
                    err.message()
                ))
            }
        })?;

    let val = key.get_value(value_name).map_err(|err| {
        QuarantineError::RegistryBackup(format!(
            "读取注册表值 \"{}\" 失败（{:#010x}）：{}",
            display_value_name(value_name),
            err.code().0,
            err.message()
        ))
    })?;

    let snapshot_val = RegValueSnapshot {
        name: value_name.to_owned(),
        reg_type: u32::from(val.ty()),
        raw_bytes: val.to_vec(),
    };

    let single_backup = RegSingleValueBackup {
        hive,
        view,
        key_path: norm_path.clone(),
        value: snapshot_val.clone(),
    };
    let snapshot_file = backup_dir.join(format!("{stem}.value.json"));
    fs::write(
        to_win32_long_path(&snapshot_file),
        serde_json::to_vec_pretty(&single_backup)?,
    )?;

    // 为单值备份也生成标准 UTF-16 LE BOM `.reg` 文本片段，方便人工查阅或手动导入
    let synthetic_tree = RegTreeSnapshot {
        hive,
        view,
        key_path: norm_path.clone(),
        root: RegKeySnapshot {
            values: vec![snapshot_val],
            subkeys: BTreeMap::new(),
        },
    };
    let reg_file = backup_dir.join(format!("{stem}.reg"));
    let reg_text = format_reg_v5_text(&synthetic_tree);
    write_utf16le_bom_file(&reg_file, &reg_text)?;

    Ok(RegBackupArtifact {
        is_single_value: true,
        hive,
        view,
        key_path: norm_path,
        value_name: Some(value_name.to_owned()),
        hive_file: None,
        hive_error: Some("单值备份不需要导出整键二进制 Hive，已完整保留类型与原始字节".to_owned()),
        reg_file,
        snapshot_file,
    })
}

/// 删除指定注册表键树（`HKCU` 本地直接删除；`HKLM` 或无权限时按需委托提权 Worker）。
pub fn delete_registry_key_direct(
    user_ctx: &UserContext,
    hive: RegistryHive,
    view: RegistryView,
    raw_key_path: &str,
    client: Option<&ElevatedClient>,
) -> Result<bool, QuarantineError> {
    let norm_path = validate_and_normalize_reg_path(hive, raw_key_path)
        .map_err(|e| QuarantineError::RegistryBackup(e.to_string()))?;

    let (parent_path, leaf_name) = norm_path.rsplit_once('\\').ok_or_else(|| {
        QuarantineError::RegistryBackup(format!("禁止删除根或一级注册表键：{norm_path}"))
    })?;

    if hive == RegistryHive::Hklm && !is_current_process_elevated() {
        let Some(c) = client else {
            return Err(QuarantineError::ElevationRequired(format!(
                "删除 HKLM\\{norm_path} 需要管理员权限"
            )));
        };
        return delete_reg_key_via_worker(c, hive, view, &norm_path);
    }

    let parent = match open_reg_parent_for_delete(user_ctx, hive, view, parent_path) {
        Ok(k) => k,
        Err(err) if is_not_found_code(err.code().0 as u32) => return Ok(false),
        Err(err) if is_access_denied_code(err.code().0 as u32) => {
            if let Some(c) = client {
                return delete_reg_key_via_worker(c, hive, view, &norm_path);
            }
            return Err(QuarantineError::AccessDenied {
                path: PathBuf::from(norm_path),
                message: err.message(),
            });
        }
        Err(err) => {
            return Err(QuarantineError::Win32 {
                context: "RegOpenKeyExW(parent for delete)",
                code: err.code().0 as u32,
                message: err.message(),
            });
        }
    };

    match parent.remove_tree(leaf_name) {
        Ok(()) => Ok(true),
        Err(err) if is_not_found_code(err.code().0 as u32) => Ok(false),
        Err(err) if is_access_denied_code(err.code().0 as u32) => {
            if let Some(c) = client {
                return delete_reg_key_via_worker(c, hive, view, &norm_path);
            }
            Err(QuarantineError::AccessDenied {
                path: PathBuf::from(norm_path),
                message: err.message(),
            })
        }
        Err(err) => Err(QuarantineError::Win32 {
            context: "RegDeleteTreeW",
            code: err.code().0 as u32,
            message: err.message(),
        }),
    }
}

/// 删除单个注册表值（绝不删除所属键；无权限且提供 `client` 时自动委托 Worker）。
pub fn delete_registry_value_direct(
    user_ctx: &UserContext,
    hive: RegistryHive,
    view: RegistryView,
    raw_key_path: &str,
    value_name: &str,
    client: Option<&ElevatedClient>,
) -> Result<bool, QuarantineError> {
    let norm_path = validate_and_normalize_reg_value_parent(hive, raw_key_path)
        .map_err(|e| QuarantineError::RegistryBackup(e.to_string()))?;

    if hive == RegistryHive::Hklm && !is_current_process_elevated() {
        let Some(c) = client else {
            return Err(QuarantineError::ElevationRequired(format!(
                "删除 HKLM\\{norm_path} -> {} 需要管理员权限",
                display_value_name(value_name)
            )));
        };
        return delete_reg_value_via_worker(c, hive, view, &norm_path, value_name);
    }

    let key = match open_reg_key_with_ctx(user_ctx, hive, view, &norm_path, true, false) {
        Ok(k) => k,
        Err(err) if is_not_found_code(err.code().0 as u32) => return Ok(false),
        Err(err) if is_access_denied_code(err.code().0 as u32) => {
            if let Some(c) = client {
                return delete_reg_value_via_worker(c, hive, view, &norm_path, value_name);
            }
            return Err(QuarantineError::AccessDenied {
                path: PathBuf::from(norm_path),
                message: err.message(),
            });
        }
        Err(err) => {
            return Err(QuarantineError::Win32 {
                context: "RegOpenKeyExW(value parent)",
                code: err.code().0 as u32,
                message: err.message(),
            });
        }
    };

    match key.remove_value(value_name) {
        Ok(()) => Ok(true),
        Err(err) if is_not_found_code(err.code().0 as u32) => Ok(false),
        Err(err) if is_access_denied_code(err.code().0 as u32) => {
            if let Some(c) = client {
                return delete_reg_value_via_worker(c, hive, view, &norm_path, value_name);
            }
            Err(QuarantineError::AccessDenied {
                path: PathBuf::from(norm_path),
                message: err.message(),
            })
        }
        Err(err) => Err(QuarantineError::Win32 {
            context: "RegDeleteValueW",
            code: err.code().0 as u32,
            message: err.message(),
        }),
    }
}

/// 根据备份产物还原整棵注册表键树（优先支持二进制 Hive `RegRestoreKeyW`，无特权时无缝回退结构化写回）。
pub fn restore_registry_key(
    user_ctx: &UserContext,
    artifact: &RegBackupArtifact,
    conflict_policy: ConflictPolicy,
    client: Option<&ElevatedClient>,
) -> Result<RegRestoreOutcome, QuarantineError> {
    if artifact.is_single_value {
        return restore_registry_value(user_ctx, artifact, conflict_policy, client);
    }

    let norm_path = validate_and_normalize_reg_path(artifact.hive, &artifact.key_path)
        .map_err(|e| QuarantineError::RegistryRestore(e.to_string()))?;

    let target_display = format_display_key(artifact.hive, artifact.view, &norm_path);

    // 还原前冲突检查：若目标键当前已被重新创建
    // 对 HKLM 键在非提权下若探测遇 AccessDenied 且提供了 Worker，跳过本地预判交由提权路径处理。
    let already_exists =
        match check_reg_key_exists(user_ctx, artifact.hive, artifact.view, &norm_path) {
            Ok(v) => v,
            Err(QuarantineError::Win32 { code, .. })
                if artifact.hive == RegistryHive::Hklm
                    && !is_current_process_elevated()
                    && client.is_some()
                    && is_access_denied_code(code) =>
            {
                false
            }
            Err(err) => return Err(err),
        };
    if already_exists {
        match conflict_policy {
            ConflictPolicy::Skip => {
                return Ok(RegRestoreOutcome::Skipped {
                    reason: format!("注册表键 {target_display} 已存在，按跳过策略保留现有键"),
                });
            }
            ConflictPolicy::Ask => {
                return Ok(RegRestoreOutcome::Conflict {
                    target: target_display,
                    detail: "目标注册表键在清理后已被重新创建，需要确认是否覆盖".to_owned(),
                });
            }
            ConflictPolicy::Overwrite => {}
        }
    }

    // 1) 仅当目标键尚不存在时，才使用二进制 `.hiv` 还原（`RegRestoreKeyW`）；
    //    若目标键已重新存在（`already_exists == true`），绝不调用 `REG_FORCE_RESTORE` 整树覆盖，
    //    而是走下方的非破坏性结构化合并写回，保留清理后新写入的兄弟值与子键。
    if !already_exists
        && let Some(hive_path) = &artifact.hive_file
        && hive_path.is_file()
        && let Ok(method) = try_restore_binary_hive(
            user_ctx,
            artifact.hive,
            artifact.view,
            &norm_path,
            hive_path,
            false,
            client,
        )
    {
        return Ok(RegRestoreOutcome::Restored { method });
    }

    // 2) 回退/覆盖合并路径：读取无损结构化快照，逐键逐值非破坏性合并写回（100% 保留原始 REG_* 类型与字节，
    //    且绝不清空目标键下在卸载后由系统或其他软件新建的无关兄弟值/子键）。
    let snapshot_bytes = fs::read(to_win32_long_path(&artifact.snapshot_file))?;
    let tree: RegTreeSnapshot = serde_json::from_slice(&snapshot_bytes)?;

    if tree.hive == RegistryHive::Hklm && !is_current_process_elevated() {
        let Some(c) = client else {
            return Err(QuarantineError::ElevationRequired(format!(
                "还原 {target_display} 需要管理员权限"
            )));
        };
        let entries = flatten_tree_to_ipc_entries(&tree.root);
        let resp = c
            .call(Request::PrivilegedRegWrite {
                hive: tree.hive,
                view: tree.view,
                key_path: norm_path,
                entries,
                clear_existing_tree: false,
                dry_run: false,
            })
            .map_err(map_ipc_err)?;
        return match resp {
            Response::PrivilegedRegWriteResult { message, .. } => Ok(RegRestoreOutcome::Restored {
                method: format!("Worker 结构化合并写回（{message}）"),
            }),
            other => Err(QuarantineError::RegistryRestore(format!(
                "Worker 返回非预期响应：{other:?}"
            ))),
        };
    }

    write_tree_snapshot_local(user_ctx, tree.hive, tree.view, &norm_path, &tree.root)?;

    Ok(RegRestoreOutcome::Restored {
        method: if already_exists {
            "结构化快照非破坏性合并写回".to_owned()
        } else {
            "结构化快照逐键逐值写回".to_owned()
        },
    })
}

/// 根据单值备份产物精确写回单个注册表值（保留原始 `REG_*` 类型与字节）。
pub fn restore_registry_value(
    user_ctx: &UserContext,
    artifact: &RegBackupArtifact,
    conflict_policy: ConflictPolicy,
    client: Option<&ElevatedClient>,
) -> Result<RegRestoreOutcome, QuarantineError> {
    let snapshot_bytes = fs::read(to_win32_long_path(&artifact.snapshot_file))?;
    let single: RegSingleValueBackup = serde_json::from_slice(&snapshot_bytes)?;
    let norm_path = validate_and_normalize_reg_value_parent(single.hive, &single.key_path)
        .map_err(|e| QuarantineError::RegistryRestore(e.to_string()))?;

    let target_display = format!(
        "{} -> {}",
        format_display_key(single.hive, single.view, &norm_path),
        display_value_name(&single.value.name)
    );

    let exists = check_reg_value_exists(
        user_ctx,
        single.hive,
        single.view,
        &norm_path,
        &single.value.name,
    )?;
    if exists {
        match conflict_policy {
            ConflictPolicy::Skip => {
                return Ok(RegRestoreOutcome::Skipped {
                    reason: format!("注册表值 {target_display} 已存在，按跳过策略保留现有值"),
                });
            }
            ConflictPolicy::Ask => {
                return Ok(RegRestoreOutcome::Conflict {
                    target: target_display,
                    detail: "目标注册表值已被重新创建，需要确认是否覆盖".to_owned(),
                });
            }
            ConflictPolicy::Overwrite => {}
        }
    }

    if single.hive == RegistryHive::Hklm && !is_current_process_elevated() {
        let Some(c) = client else {
            return Err(QuarantineError::ElevationRequired(format!(
                "还原 {target_display} 需要管理员权限"
            )));
        };
        let resp = c
            .call(Request::PrivilegedRegWrite {
                hive: single.hive,
                view: single.view,
                key_path: norm_path,
                entries: vec![IpcRegKeyEntry {
                    subkey_rel: String::new(),
                    values: vec![IpcRegValue {
                        name: single.value.name.clone(),
                        reg_type: single.value.reg_type,
                        raw_bytes: single.value.raw_bytes.clone(),
                    }],
                }],
                clear_existing_tree: false,
                dry_run: false,
            })
            .map_err(map_ipc_err)?;
        return match resp {
            Response::PrivilegedRegWriteResult { message, .. } => Ok(RegRestoreOutcome::Restored {
                method: format!("Worker 单值写回（{message}）"),
            }),
            other => Err(QuarantineError::RegistryRestore(format!(
                "Worker 返回非预期响应：{other:?}"
            ))),
        };
    }

    let key = open_reg_key_with_ctx(user_ctx, single.hive, single.view, &norm_path, true, true)
        .map_err(|err| {
            QuarantineError::RegistryRestore(format!(
                "创建或打开父键 {norm_path} 失败（{:#010x}）：{}",
                err.code().0,
                err.message()
            ))
        })?;
    set_raw_reg_value(&key, &single.value)?;

    Ok(RegRestoreOutcome::Restored {
        method: "单值原始类型及字节精确写回".to_owned(),
    })
}

/// 检测给定注册表键或值目前是否已在注册表中存在（供还原前冲突预检使用）。
pub fn registry_target_exists(
    user_ctx: &UserContext,
    artifact: &RegBackupArtifact,
) -> Result<bool, QuarantineError> {
    if artifact.is_single_value {
        let val_name = artifact.value_name.as_deref().unwrap_or("");
        check_reg_value_exists(
            user_ctx,
            artifact.hive,
            artifact.view,
            &artifact.key_path,
            val_name,
        )
    } else {
        check_reg_key_exists(user_ctx, artifact.hive, artifact.view, &artifact.key_path)
    }
}

/// 将 [`RegTreeSnapshot`] 序列化为标准 `Windows Registry Editor Version 5.00` 文本（`\r\n` 换行）。
pub fn format_reg_v5_text(tree: &RegTreeSnapshot) -> String {
    let mut out = String::from("Windows Registry Editor Version 5.00\r\n\r\n");
    let root_name = match tree.hive {
        RegistryHive::Hkcu => "HKEY_CURRENT_USER",
        RegistryHive::Hklm => "HKEY_LOCAL_MACHINE",
    };
    let clean_key = match (tree.hive, tree.view) {
        (RegistryHive::Hklm, RegistryView::Wow6432) => ensure_wow6432_subkey(&tree.key_path),
        _ => tree.key_path.trim_matches('\\').to_owned(),
    };
    let full_root = format!("{root_name}\\{clean_key}");
    append_reg_key_section(&mut out, &full_root, &tree.root);
    out
}

fn append_reg_key_section(out: &mut String, full_key_path: &str, key: &RegKeySnapshot) {
    out.push('[');
    out.push_str(full_key_path);
    out.push_str("]\r\n");

    // 优先输出默认值（""），其余按原始顺序或字母序稳定输出
    let mut sorted_values: Vec<&RegValueSnapshot> = key.values.iter().collect();
    sorted_values.sort_by(|a, b| match (a.name.is_empty(), b.name.is_empty()) {
        (true, false) => std::cmp::Ordering::Less,
        (false, true) => std::cmp::Ordering::Greater,
        _ => a
            .name
            .to_ascii_lowercase()
            .cmp(&b.name.to_ascii_lowercase())
            .then_with(|| a.name.cmp(&b.name)),
    });

    for val in sorted_values {
        let lhs = if val.name.is_empty() {
            "@".to_owned()
        } else {
            format!("\"{}\"", escape_reg_text(&val.name))
        };
        let rhs = format_reg_value_rhs(val, lhs.len() + 1);
        out.push_str(&lhs);
        out.push('=');
        out.push_str(&rhs);
        out.push_str("\r\n");
    }
    out.push_str("\r\n");

    for (sub_name, sub_node) in &key.subkeys {
        let child_path = format!("{full_key_path}\\{sub_name}");
        append_reg_key_section(out, &child_path, sub_node);
    }
}

fn escape_reg_text(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for ch in s.chars() {
        match ch {
            '\\' => out.push_str(r"\\"),
            '"' => out.push_str(r#"\""#),
            other => out.push(other),
        }
    }
    out
}

fn format_reg_value_rhs(val: &RegValueSnapshot, prefix_len: usize) -> String {
    let ty = val.reg_type;
    let bytes = &val.raw_bytes;

    if ty == REG_SZ.0
        && let Some(text) = try_decode_clean_reg_sz(bytes)
    {
        return format!("\"{}\"", escape_reg_text(&text));
    }

    if ty == REG_DWORD.0 && bytes.len() == 4 {
        let num = u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]);
        return format!("dword:{num:08x}");
    }

    let hex_tag = if ty == REG_BINARY.0 {
        "hex:".to_owned()
    } else {
        format!("hex({ty:x}):")
    };

    format_hex_bytes_wrapped(&hex_tag, bytes, prefix_len)
}

/// 当 `REG_SZ` 为合法 UTF-16 LE、无 `\r`/`\n`/内嵌 `\0` 且格式规整时解码为明文字符串；
/// 否则返回 `None`，由调用方回退 `hex(1):...` 保证 `reg.exe import` 100% 无损。
fn try_decode_clean_reg_sz(bytes: &[u8]) -> Option<String> {
    if bytes.is_empty() {
        return Some(String::new());
    }
    if !bytes.len().is_multiple_of(2) {
        return None;
    }
    let mut u16_units: Vec<u16> = bytes
        .as_chunks::<2>()
        .0
        .iter()
        .map(|&c| u16::from_le_bytes(c))
        .collect();
    if u16_units.last() == Some(&0) {
        u16_units.pop();
    } else {
        // 没有标准 `\0` 结尾时改用 hex(1): 保留精确字节长度
        return None;
    }
    if u16_units.contains(&0) {
        return None;
    }
    let text = String::from_utf16(&u16_units).ok()?;
    if text.contains('\r') || text.contains('\n') {
        return None;
    }
    Some(text)
}

fn format_hex_bytes_wrapped(hex_tag: &str, bytes: &[u8], prefix_len: usize) -> String {
    if bytes.is_empty() {
        return hex_tag.to_owned();
    }

    let mut out = String::with_capacity(hex_tag.len() + bytes.len() * 3 + 16);
    out.push_str(hex_tag);
    let mut col = prefix_len + hex_tag.len();

    for (idx, b) in bytes.iter().enumerate() {
        let is_last = idx + 1 == bytes.len();
        let entry_len = if is_last { 2 } else { 3 }; // "xx" or "xx,"
        if idx > 0 && col + entry_len > 77 {
            out.push_str("\\\r\n  ");
            col = 2;
        }
        out.push_str(&format!("{b:02x}"));
        if !is_last {
            out.push(',');
        }
        col += entry_len;
    }
    out
}

/// 将字符串以 UTF-16 LE + BOM (`0xFF 0xFE`) 编码写入磁盘，供 `reg.exe import` 与 Regedit 原生识别。
pub(crate) fn write_utf16le_bom_file(path: &Path, text: &str) -> Result<(), QuarantineError> {
    let utf16_count = text.encode_utf16().count();
    let mut bytes = Vec::with_capacity(2 + utf16_count * 2);
    bytes.push(0xFF);
    bytes.push(0xFE);
    for unit in text.encode_utf16() {
        bytes.extend_from_slice(&unit.to_le_bytes());
    }
    fs::write(to_win32_long_path(path), bytes)?;
    Ok(())
}

pub(crate) fn capture_key_recursive(
    key: &Key,
    depth: usize,
) -> Result<RegKeySnapshot, QuarantineError> {
    if depth >= MAX_REG_TREE_DEPTH {
        return Err(QuarantineError::RegistryBackup(format!(
            "注册表嵌套深度超过上限（{MAX_REG_TREE_DEPTH} 层），已中止防止环路"
        )));
    }

    let mut snap = RegKeySnapshot::default();
    let val_iter = key.values().map_err(|e| {
        QuarantineError::RegistryBackup(format!(
            "枚举注册表值失败（{}）：{}",
            e.code().0,
            e.message()
        ))
    })?;
    for (name, val) in val_iter {
        snap.values.push(RegValueSnapshot {
            name,
            reg_type: u32::from(val.ty()),
            raw_bytes: val.to_vec(),
        });
    }

    let key_iter = key.keys().map_err(|e| {
        QuarantineError::RegistryBackup(format!(
            "枚举注册表子键失败（{}）：{}",
            e.code().0,
            e.message()
        ))
    })?;
    for sub_name in key_iter {
        let sub_key = key.open(&sub_name).map_err(|e| {
            QuarantineError::RegistryBackup(format!(
                "打开子键 \"{sub_name}\" 失败（{}）：{}",
                e.code().0,
                e.message()
            ))
        })?;
        let child_snap = capture_key_recursive(&sub_key, depth + 1)?;
        snap.subkeys.insert(sub_name, child_snap);
    }

    Ok(snap)
}

fn try_save_binary_hive(
    user_ctx: &UserContext,
    hive: RegistryHive,
    view: RegistryView,
    norm_path: &str,
    hive_file: &Path,
    client: Option<&ElevatedClient>,
) -> (Option<PathBuf>, Option<String>) {
    // HKLM 优先通过提权 Worker 导出二进制 Hive
    if hive == RegistryHive::Hklm && !is_current_process_elevated() {
        if let Some(c) = client {
            match c.call(Request::QuarantineBackupRegHive {
                hive,
                view,
                path: norm_path.to_owned(),
                output_hive_path: hive_file.display().to_string(),
                dry_run: false,
            }) {
                Ok(Response::QuarantineBackupRegHiveResult { saved: true, .. })
                    if hive_file.is_file() =>
                {
                    return (Some(hive_file.to_path_buf()), None);
                }
                Ok(Response::QuarantineBackupRegHiveResult { message, .. }) => {
                    return (None, Some(message));
                }
                Ok(other) => {
                    return (None, Some(format!("Worker 返回非预期响应：{other:?}")));
                }
                Err(err) => {
                    return (
                        None,
                        Some(format!("通过 Worker 导出二进制 Hive 失败：{err}")),
                    );
                }
            }
        }
        return (
            None,
            Some(
                "未连接提权 Worker，跳过 HKLM 二进制 Hive 导出（已生成 .reg 与结构化快照）"
                    .to_owned(),
            ),
        );
    }

    match save_binary_hive_local(user_ctx, hive, view, norm_path, hive_file) {
        Ok(()) => (Some(hive_file.to_path_buf()), None),
        Err(reason) => (None, Some(reason)),
    }
}

/// 本地尝试在当前线程瞬时启用 `SeBackupPrivilege` 并调用 `RegSaveKeyExW(..., REG_LATEST_FORMAT)`。
pub(crate) fn save_binary_hive_local(
    user_ctx: &UserContext,
    hive: RegistryHive,
    view: RegistryView,
    norm_path: &str,
    hive_file: &Path,
) -> Result<(), String> {
    let _priv_guard =
        ScopedThreadPrivilege::enable("SeBackupPrivilege", SE_BACKUP_NAME).map_err(|err| {
            format!("当前进程未持有 SeBackupPrivilege（{err}），已使用 .reg 文本与结构化快照备份")
        })?;

    if hive_file.exists() {
        let _ = fs::remove_file(to_win32_long_path(hive_file));
    }

    let key =
        open_reg_key_with_ctx(user_ctx, hive, view, norm_path, false, false).map_err(|e| {
            format!(
                "打开键 {norm_path} 失败（{:#010x}）：{}",
                e.code().0,
                e.message()
            )
        })?;

    let wide_path = HSTRING::from(to_win32_long_path(hive_file));
    // SAFETY: `key.as_raw()` 为有效 `HKEY`，`wide_path` 为存活的 UTF-16 文件路径且目标文件尚未存在。
    let err: WIN32_ERROR =
        unsafe { RegSaveKeyExW(HKEY(key.as_raw()), &wide_path, None, REG_LATEST_FORMAT) };
    if err == ERROR_SUCCESS {
        Ok(())
    } else {
        let win_err = windows::core::Error::from_hresult(err.to_hresult());
        Err(format!(
            "RegSaveKeyExW 返回错误码 {}（{}），已回退 .reg 文本与结构化快照备份",
            err.0,
            win_err.message()
        ))
    }
}

fn try_restore_binary_hive(
    user_ctx: &UserContext,
    hive: RegistryHive,
    view: RegistryView,
    norm_path: &str,
    hive_file: &Path,
    already_exists: bool,
    client: Option<&ElevatedClient>,
) -> Result<String, String> {
    if hive == RegistryHive::Hklm && !is_current_process_elevated() {
        let Some(c) = client else {
            return Err("未提供提权客户端".to_owned());
        };
        let resp = c
            .call(Request::QuarantineRestoreRegHive {
                hive,
                view,
                path: norm_path.to_owned(),
                input_hive_path: hive_file.display().to_string(),
                force_overwrite: already_exists,
                dry_run: false,
            })
            .map_err(|e| e.to_string())?;
        return match resp {
            Response::QuarantineRestoreRegHiveResult {
                restored: true,
                message,
                ..
            } => Ok(format!("Worker RegRestoreKeyW（{message}）")),
            Response::QuarantineRestoreRegHiveResult { message, .. } => Err(message),
            other => Err(format!("非预期响应：{other:?}")),
        };
    }

    restore_binary_hive_local(user_ctx, hive, view, norm_path, hive_file, already_exists)?;
    Ok("RegRestoreKeyW 二进制 Hive 还原".to_owned())
}

/// 本地尝试在当前线程瞬时启用 `SeRestorePrivilege` 并调用 `RegRestoreKeyW`。
pub(crate) fn restore_binary_hive_local(
    user_ctx: &UserContext,
    hive: RegistryHive,
    view: RegistryView,
    norm_path: &str,
    hive_file: &Path,
    force_overwrite: bool,
) -> Result<(), String> {
    let _priv_guard = ScopedThreadPrivilege::enable("SeRestorePrivilege", SE_RESTORE_NAME)
        .map_err(|e| format!("未持有 SeRestorePrivilege：{e}"))?;

    let key = open_reg_key_with_ctx(user_ctx, hive, view, norm_path, true, true).map_err(|e| {
        format!(
            "打开或创建目标键 {norm_path} 失败（{:#010x}）：{}",
            e.code().0,
            e.message()
        )
    })?;

    let flags = if force_overwrite {
        REG_FORCE_RESTORE
    } else {
        windows::Win32::System::Registry::REG_RESTORE_KEY_FLAGS(0)
    };
    let wide_path = HSTRING::from(to_win32_long_path(hive_file));
    // SAFETY: `key.as_raw()` 为具备写权限的有效 `HKEY`，`wide_path` 指向有效 `.hiv` 文件。
    let err: WIN32_ERROR = unsafe { RegRestoreKeyW(HKEY(key.as_raw()), &wide_path, flags) };
    if err == ERROR_SUCCESS {
        Ok(())
    } else {
        let win_err = windows::core::Error::from_hresult(err.to_hresult());
        Err(format!(
            "RegRestoreKeyW 返回错误码 {}：{}",
            err.0,
            win_err.message()
        ))
    }
}

pub(crate) fn write_tree_snapshot_local(
    user_ctx: &UserContext,
    hive: RegistryHive,
    view: RegistryView,
    norm_root_path: &str,
    node: &RegKeySnapshot,
) -> Result<(u64, u64), QuarantineError> {
    let key =
        open_reg_key_with_ctx(user_ctx, hive, view, norm_root_path, true, true).map_err(|err| {
            QuarantineError::RegistryRestore(format!(
                "创建注册表键 {norm_root_path} 失败（{:#010x}）：{}",
                err.code().0,
                err.message()
            ))
        })?;

    let mut keys_written = 1u64;
    let mut values_written = 0u64;

    for val in &node.values {
        set_raw_reg_value(&key, val)?;
        values_written += 1;
    }

    for (sub_name, sub_node) in &node.subkeys {
        let child_path = format!("{norm_root_path}\\{sub_name}");
        let (ck, cv) = write_tree_snapshot_local(user_ctx, hive, view, &child_path, sub_node)?;
        keys_written += ck;
        values_written += cv;
    }

    Ok((keys_written, values_written))
}

pub(crate) fn write_ipc_entries_local(
    user_ctx: &UserContext,
    hive: RegistryHive,
    view: RegistryView,
    norm_root_path: &str,
    entries: &[IpcRegKeyEntry],
) -> Result<(u64, u64), QuarantineError> {
    let mut keys_written = 0u64;
    let mut values_written = 0u64;

    for entry in entries {
        let clean_rel = entry.subkey_rel.trim_matches('\\');
        if clean_rel
            .split('\\')
            .filter(|s| !s.is_empty())
            .any(|s| s == "." || s == "..")
        {
            return Err(QuarantineError::InvalidArgument(format!(
                "注册表还原相对子键非法：{}",
                entry.subkey_rel
            )));
        }
        let target_path = if clean_rel.is_empty() {
            norm_root_path.to_owned()
        } else {
            format!("{norm_root_path}\\{clean_rel}")
        };

        let key = open_reg_key_with_ctx(user_ctx, hive, view, &target_path, true, true).map_err(
            |err| {
                QuarantineError::RegistryRestore(format!(
                    "创建注册表键 {target_path} 失败（{:#010x}）：{}",
                    err.code().0,
                    err.message()
                ))
            },
        )?;
        keys_written += 1;

        for val in &entry.values {
            let snap = RegValueSnapshot {
                name: val.name.clone(),
                reg_type: val.reg_type,
                raw_bytes: val.raw_bytes.clone(),
            };
            set_raw_reg_value(&key, &snap)?;
            values_written += 1;
        }
    }

    Ok((keys_written, values_written))
}

pub(crate) fn flatten_tree_to_ipc_entries(node: &RegKeySnapshot) -> Vec<IpcRegKeyEntry> {
    let mut out = Vec::new();
    collect_ipc_entries(node, "", &mut out);
    out
}

fn collect_ipc_entries(node: &RegKeySnapshot, rel: &str, out: &mut Vec<IpcRegKeyEntry>) {
    out.push(IpcRegKeyEntry {
        subkey_rel: rel.to_owned(),
        values: node
            .values
            .iter()
            .map(|v| IpcRegValue {
                name: v.name.clone(),
                reg_type: v.reg_type,
                raw_bytes: v.raw_bytes.clone(),
            })
            .collect(),
    });
    for (sub_name, child) in &node.subkeys {
        let child_rel = if rel.is_empty() {
            sub_name.clone()
        } else {
            format!("{rel}\\{sub_name}")
        };
        collect_ipc_entries(child, &child_rel, out);
    }
}

pub(crate) fn set_raw_reg_value(key: &Key, val: &RegValueSnapshot) -> Result<(), QuarantineError> {
    let name_h = HSTRING::from(val.name.as_str());
    let data = if val.raw_bytes.is_empty() {
        Some(&[][..])
    } else {
        Some(val.raw_bytes.as_slice())
    };
    // SAFETY: `key.as_raw()` 为有效可写 `HKEY`，`name_h` 为存活的 UTF-16 值名，`data` 切片在调用期间有效。
    let err: WIN32_ERROR = unsafe {
        RegSetValueExW(
            HKEY(key.as_raw()),
            &name_h,
            None,
            REG_VALUE_TYPE(val.reg_type),
            data,
        )
    };
    if err == ERROR_SUCCESS {
        Ok(())
    } else {
        Err(QuarantineError::from_win32_code("RegSetValueExW", err))
    }
}

pub(crate) fn check_reg_key_exists(
    user_ctx: &UserContext,
    hive: RegistryHive,
    view: RegistryView,
    sub_path: &str,
) -> Result<bool, QuarantineError> {
    match open_reg_key_with_ctx(user_ctx, hive, view, sub_path, false, false) {
        Ok(_) => Ok(true),
        Err(err) if is_not_found_code(err.code().0 as u32) => Ok(false),
        Err(err) => Err(QuarantineError::Win32 {
            context: "RegOpenKeyExW(probe)",
            code: err.code().0 as u32,
            message: err.message(),
        }),
    }
}

pub(crate) fn check_reg_value_exists(
    user_ctx: &UserContext,
    hive: RegistryHive,
    view: RegistryView,
    sub_path: &str,
    value_name: &str,
) -> Result<bool, QuarantineError> {
    let key = match open_reg_key_with_ctx(user_ctx, hive, view, sub_path, false, false) {
        Ok(k) => k,
        Err(err) if is_not_found_code(err.code().0 as u32) => return Ok(false),
        Err(err) => {
            return Err(QuarantineError::Win32 {
                context: "RegOpenKeyExW(probe value)",
                code: err.code().0 as u32,
                message: err.message(),
            });
        }
    };
    match key.get_type(value_name) {
        Ok(_) => Ok(true),
        Err(err) if err.code() == ERROR_FILE_NOT_FOUND.to_hresult() => Ok(false),
        Err(err) if err.code() == ERROR_NO_MORE_ITEMS.to_hresult() => Ok(false),
        Err(err) => Err(QuarantineError::Win32 {
            context: "RegQueryValueExW(probe)",
            code: err.code().0 as u32,
            message: err.message(),
        }),
    }
}

/// 读取指定注册表值的字符串数据（仅用于只读判定，不存在或非字符串类型时返回 `None`）。
pub(crate) fn read_reg_value_string_lossy(
    user_ctx: &UserContext,
    hive: RegistryHive,
    view: RegistryView,
    sub_path: &str,
    value_name: &str,
) -> Option<String> {
    let key = open_reg_key_with_ctx(user_ctx, hive, view, sub_path, false, false).ok()?;
    key.get_string(value_name).ok()
}

pub(crate) fn open_reg_key_with_ctx(
    user_ctx: &UserContext,
    hive: RegistryHive,
    view: RegistryView,
    sub_path: &str,
    write: bool,
    create: bool,
) -> windows_registry::Result<Key> {
    let clean = sub_path.trim_matches('\\');
    let (root, resolved) = resolve_hive_root(user_ctx, hive, clean);
    let mut opts = root.options();
    opts.read();
    if write {
        opts.write();
    }
    if create {
        opts.create();
    }
    apply_registry_view(&mut opts, view);
    opts.open(resolved)
}

fn open_reg_parent_for_delete(
    user_ctx: &UserContext,
    hive: RegistryHive,
    view: RegistryView,
    parent_path: &str,
) -> windows_registry::Result<Key> {
    let clean = parent_path.trim_matches('\\');
    let (root, resolved) = resolve_hive_root(user_ctx, hive, clean);
    let mut opts = root.options();
    opts.read().write().access(DELETE.0);
    apply_registry_view(&mut opts, view);
    opts.open(resolved)
}

fn resolve_hive_root<'a>(
    user_ctx: &UserContext,
    hive: RegistryHive,
    sub_path: &str,
) -> (&'a Key, String) {
    match hive {
        RegistryHive::Hklm => (LOCAL_MACHINE, sub_path.to_owned()),
        RegistryHive::Hkcu => {
            if is_current_process_elevated() && !user_ctx.user_sid.trim().is_empty() {
                (USERS, format!("{}\\{sub_path}", user_ctx.user_sid.trim()))
            } else {
                (CURRENT_USER, sub_path.to_owned())
            }
        }
    }
}

fn apply_registry_view(opts: &mut OpenOptions<'_>, view: RegistryView) {
    match view {
        RegistryView::Native64 => {
            opts.wow64_64();
        }
        RegistryView::Wow6432 => {
            opts.wow64_32();
        }
        RegistryView::Default => {}
    }
}

fn delete_reg_key_via_worker(
    client: &ElevatedClient,
    hive: RegistryHive,
    view: RegistryView,
    norm_path: &str,
) -> Result<bool, QuarantineError> {
    let resp = client
        .call(Request::DeleteRegistryKey {
            hive,
            view,
            path: norm_path.to_owned(),
            dry_run: false,
        })
        .map_err(map_ipc_err)?;
    match resp {
        Response::DeleteRegistryKeyResult { deleted, .. } => Ok(deleted),
        other => Err(QuarantineError::RegistryBackup(format!(
            "Worker 返回非预期删除键响应：{other:?}"
        ))),
    }
}

fn delete_reg_value_via_worker(
    client: &ElevatedClient,
    hive: RegistryHive,
    view: RegistryView,
    norm_path: &str,
    value_name: &str,
) -> Result<bool, QuarantineError> {
    let resp = client
        .call(Request::PrivilegedRegDeleteValue {
            hive,
            view,
            key_path: norm_path.to_owned(),
            value_name: value_name.to_owned(),
            dry_run: false,
        })
        .map_err(map_ipc_err)?;
    match resp {
        Response::PrivilegedRegDeleteValueResult { deleted, .. } => Ok(deleted),
        other => Err(QuarantineError::RegistryBackup(format!(
            "Worker 返回非预期删除值响应：{other:?}"
        ))),
    }
}

pub(crate) fn is_current_process_elevated() -> bool {
    let mut raw_token = windows::Win32::Foundation::HANDLE::default();
    // SAFETY: `GetCurrentProcess` 返回伪句柄，`raw_token` 立即交由 `OwnedHandle` 管理。
    let ok = unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut raw_token) }.is_ok();
    if !ok {
        return false;
    }
    let Some(token) = OwnedHandle::from_raw(raw_token) else {
        return false;
    };
    let mut elev = TOKEN_ELEVATION::default();
    let mut ret_len = 0u32;
    // SAFETY: `elev` 与 `ret_len` 为有效可写栈缓冲区。
    let queried = unsafe {
        GetTokenInformation(
            token.raw(),
            TokenElevation,
            Some((&mut elev as *mut TOKEN_ELEVATION).cast()),
            std::mem::size_of::<TOKEN_ELEVATION>() as u32,
            &mut ret_len,
        )
    }
    .is_ok();
    queried && elev.TokenIsElevated != 0
}

fn ensure_wow6432_subkey(subkey: &str) -> String {
    let clean = subkey.trim_matches('\\');
    if clean.eq_ignore_ascii_case("SOFTWARE") {
        return r"SOFTWARE\WOW6432Node".to_owned();
    }
    if clean.len() > 9 && clean[..9].eq_ignore_ascii_case("SOFTWARE\\") {
        let rest = &clean[9..];
        let rest_lower = rest.to_ascii_lowercase();
        if rest_lower == "wow6432node" || rest_lower.starts_with("wow6432node\\") {
            return clean.to_owned();
        }
        return format!(r"SOFTWARE\WOW6432Node\{rest}");
    }
    clean.to_owned()
}

fn format_display_key(hive: RegistryHive, view: RegistryView, subkey: &str) -> String {
    match (hive, view) {
        (RegistryHive::Hklm, RegistryView::Wow6432) => {
            format!("HKLM\\{}", ensure_wow6432_subkey(subkey))
        }
        (RegistryHive::Hklm, _) => format!("HKLM\\{subkey}"),
        (RegistryHive::Hkcu, _) => format!("HKCU\\{subkey}"),
    }
}

fn display_value_name(name: &str) -> &str {
    if name.is_empty() { "(默认)" } else { name }
}

/// 供提权 Worker 处理 [`Request::BackupServiceRegistry`]。
pub fn worker_exec_backup_service_registry(
    user_ctx: &UserContext,
    service_name: &str,
    output_hive_path: &str,
    reg_text_path: &str,
    tree_snapshot_path: &str,
    dry_run: bool,
) -> Result<Response, crate::ipc::IpcError> {
    let (_clean, norm_path) = validate_and_normalize_service_name(service_name)?;
    let snap_norm = validate_quarantine_managed_path(user_ctx, tree_snapshot_path)?;
    let reg_norm = validate_quarantine_managed_path(user_ctx, reg_text_path)?;
    let hive_norm = validate_quarantine_managed_path(user_ctx, output_hive_path)?;
    if dry_run {
        let exists = crate::ipc::check_registry_key_exists(
            user_ctx,
            RegistryHive::Hklm,
            RegistryView::Native64,
            &norm_path,
        )?;
        return Ok(Response::BackupServiceRegistryResult {
            saved_hive: false,
            saved_reg_text: false,
            dry_run: true,
            message: format!("[演练模式] 将备份服务键 HKLM\\{norm_path}（存在={exists}）"),
        });
    }

    let snap_path = snap_norm.as_path();
    let reg_path = reg_norm.as_path();
    let hive_path = hive_norm.as_path();
    if let Some(p) = snap_path.parent() {
        fs::create_dir_all(to_win32_long_path(p))?;
    }
    if let Some(p) = reg_path.parent() {
        fs::create_dir_all(to_win32_long_path(p))?;
    }
    if let Some(p) = hive_path.parent() {
        fs::create_dir_all(to_win32_long_path(p))?;
    }

    let key = open_reg_key_with_ctx(
        user_ctx,
        RegistryHive::Hklm,
        RegistryView::Native64,
        &norm_path,
        false,
        false,
    )
    .map_err(|err| crate::ipc::IpcError::Win32 {
        context: "RegOpenKeyExW(service)",
        code: err.code().0 as u32,
        message: err.message(),
    })?;
    let root = capture_key_recursive(&key, 0).map_err(|e| crate::ipc::IpcError::Win32 {
        context: "capture_service_registry",
        code: 0,
        message: e.to_string(),
    })?;
    drop(key);

    let tree = RegTreeSnapshot {
        hive: RegistryHive::Hklm,
        view: RegistryView::Native64,
        key_path: norm_path.clone(),
        root,
    };
    let json_bytes = serde_json::to_vec_pretty(&tree)
        .map_err(|e| crate::ipc::IpcError::Serialize(e.to_string()))?;
    fs::write(to_win32_long_path(snap_path), json_bytes)?;

    let reg_text = format_reg_v5_text(&tree);
    write_utf16le_bom_file(reg_path, &reg_text).map_err(|e| crate::ipc::IpcError::Win32 {
        context: "write_service_reg_text",
        code: 0,
        message: e.to_string(),
    })?;

    let hive_res = save_binary_hive_local(
        user_ctx,
        RegistryHive::Hklm,
        RegistryView::Native64,
        &norm_path,
        hive_path,
    );
    let (saved_hive, msg) = match hive_res {
        Ok(()) => (true, format!("已完整导出服务键 Hive 与文本：{norm_path}")),
        Err(reason) => (
            false,
            format!("已导出服务键 JSON 与 .reg（.hiv 跳过：{reason}）"),
        ),
    };

    Ok(Response::BackupServiceRegistryResult {
        saved_hive,
        saved_reg_text: true,
        dry_run: false,
        message: msg,
    })
}

/// 供提权 Worker 处理 [`Request::RestoreServiceRegistry`]。
pub fn worker_exec_restore_service_registry(
    user_ctx: &UserContext,
    service_name: &str,
    hive_path: Option<&str>,
    entries: &[IpcRegKeyEntry],
    overwrite: bool,
    dry_run: bool,
) -> Result<Response, crate::ipc::IpcError> {
    let (clean_name, norm_path) =
        crate::ipc::validate_service_mutation_allowed(service_name, true)?;
    let validated_hive = match hive_path {
        Some(hp) => Some(validate_quarantine_managed_path(user_ctx, hp)?),
        None => None,
    };
    validate_restored_service_entries_safe(entries)?;
    let exists = crate::ipc::check_registry_key_exists(
        user_ctx,
        RegistryHive::Hklm,
        RegistryView::Native64,
        &norm_path,
    )?;

    if dry_run {
        return Ok(Response::ServiceOpResult {
            succeeded: true,
            marked_for_reboot: false,
            message: format!(
                "[演练模式] 将还原服务注册表键 HKLM\\{norm_path}（当前存在={exists}）"
            ),
        });
    }

    if exists && !overwrite {
        return Ok(Response::ServiceOpResult {
            succeeded: false,
            marked_for_reboot: false,
            message: format!("服务注册表键已存在且未授权覆盖：HKLM\\{norm_path}"),
        });
    }

    if let Some(hp) = validated_hive.as_ref()
        && hp.as_path().is_file()
        && restore_binary_hive_local(
            user_ctx,
            RegistryHive::Hklm,
            RegistryView::Native64,
            &norm_path,
            hp.as_path(),
            overwrite,
        )
        .is_ok()
    {
        return Ok(Response::ServiceOpResult {
            succeeded: true,
            marked_for_reboot: true,
            message: format!("RegRestoreKeyW 已还原服务注册表 {norm_path}（需重启生效）"),
        });
    }

    if exists
        && overwrite
        && let Ok(parent) = open_reg_key_with_ctx(
            user_ctx,
            RegistryHive::Hklm,
            RegistryView::Native64,
            r"SYSTEM\CurrentControlSet\Services",
            true,
            false,
        )
    {
        let _ = parent.remove_tree(&clean_name);
    }

    match write_ipc_entries_local(
        user_ctx,
        RegistryHive::Hklm,
        RegistryView::Native64,
        &norm_path,
        entries,
    ) {
        Ok((keys, vals)) => Ok(Response::ServiceOpResult {
            succeeded: true,
            marked_for_reboot: true,
            message: format!("写入 {keys} 个服务子键与 {vals} 个值（需重启系统生效）"),
        }),
        Err(err) => Ok(Response::ServiceOpResult {
            succeeded: false,
            marked_for_reboot: false,
            message: err.to_string(),
        }),
    }
}

fn validate_restored_service_entries_safe(
    entries: &[IpcRegKeyEntry],
) -> Result<(), crate::ipc::IpcError> {
    let sys_root = crate::leftovers::services::default_system_root();
    let blacklist = crate::safety::KnownFoldersBlacklist::capture_current();
    let whitelist = crate::safety::CoreWhitelist::new_builtin();
    for entry in entries {
        if !entry.subkey_rel.trim().is_empty() {
            continue;
        }
        for val in &entry.values {
            if val.name.eq_ignore_ascii_case("ImagePath") {
                let raw_img = crate::leftovers::env_path::decode_utf16_reg_bytes(&val.raw_bytes);
                if let Some(parsed) =
                    crate::leftovers::services::parse_service_image_path(&raw_img, &sys_root)
                    && !parsed.is_svchost
                    && let Err(err) = crate::safety::verify_path_against_guards(
                        &parsed.executable_path,
                        &blacklist,
                        &whitelist,
                    )
                {
                    return Err(crate::ipc::IpcError::ProtectedTarget(format!(
                        "拒绝还原指向受保护系统目录的服务 ImagePath（{err}）"
                    )));
                }
            }
        }
    }
    Ok(())
}

/// 专用于系统服务场景：备份 `HKLM\SYSTEM\CurrentControlSet\Services\<service_name>` 完整键树
/// （包含 JSON 结构化快照、`.reg` 文本与可选二进制 `.hiv`；非提权进程有 Worker 时通过 `BackupServiceRegistry` 完成）。
pub(crate) fn backup_service_registry_key(
    user_ctx: &UserContext,
    service_name: &str,
    backup_dir: &Path,
    stem: &str,
    client: Option<&ElevatedClient>,
) -> Result<RegBackupArtifact, QuarantineError> {
    let (clean_name, norm_path) = validate_and_normalize_service_name(service_name)
        .map_err(|e| QuarantineError::RegistryBackup(e.to_string()))?;

    fs::create_dir_all(backup_dir)?;

    let snapshot_file = backup_dir.join(format!("{stem}.snapshot.json"));
    let reg_file = backup_dir.join(format!("{stem}.reg"));
    let hive_candidate = backup_dir.join(format!("{stem}.hiv"));

    if !is_current_process_elevated()
        && let Some(c) = client
    {
        let resp = c
            .call(Request::BackupServiceRegistry {
                service_name: clean_name,
                output_hive_path: hive_candidate.display().to_string(),
                reg_text_path: reg_file.display().to_string(),
                tree_snapshot_path: snapshot_file.display().to_string(),
                dry_run: false,
            })
            .map_err(map_ipc_err)?;
        return match resp {
            Response::BackupServiceRegistryResult {
                saved_hive,
                saved_reg_text,
                message,
                ..
            } => {
                if !saved_reg_text && !snapshot_file.is_file() {
                    return Err(QuarantineError::RegistryBackup(format!(
                        "Worker 备份服务注册表失败：{message}"
                    )));
                }
                Ok(RegBackupArtifact {
                    is_single_value: false,
                    hive: RegistryHive::Hklm,
                    view: RegistryView::Native64,
                    key_path: norm_path,
                    value_name: None,
                    hive_file: if saved_hive && hive_candidate.is_file() {
                        Some(hive_candidate)
                    } else {
                        None
                    },
                    hive_error: if saved_hive { None } else { Some(message) },
                    reg_file,
                    snapshot_file,
                })
            }
            other => Err(QuarantineError::RegistryBackup(format!(
                "Worker 备份服务注册表返回非预期响应：{other:?}"
            ))),
        };
    }

    let key = open_reg_key_with_ctx(
        user_ctx,
        RegistryHive::Hklm,
        RegistryView::Native64,
        &norm_path,
        false,
        false,
    )
    .map_err(|err| {
        if is_access_denied_code(err.code().0 as u32) {
            QuarantineError::AccessDenied {
                path: PathBuf::from(format!("HKLM\\{norm_path}")),
                message: format!("无权读取服务注册表键 {norm_path}：{}", err.message()),
            }
        } else {
            QuarantineError::RegistryBackup(format!(
                "打开服务注册表键 {norm_path} 失败（{:#010x}）：{}",
                err.code().0,
                err.message()
            ))
        }
    })?;

    let root_snapshot = capture_key_recursive(&key, 0)?;
    drop(key);

    let tree = RegTreeSnapshot {
        hive: RegistryHive::Hklm,
        view: RegistryView::Native64,
        key_path: norm_path.clone(),
        root: root_snapshot,
    };

    let json_bytes = serde_json::to_vec_pretty(&tree)
        .map_err(|e| crate::ipc::IpcError::Serialize(e.to_string()))?;
    fs::write(to_win32_long_path(&snapshot_file), json_bytes)?;

    let reg_text = format_reg_v5_text(&tree);
    write_utf16le_bom_file(&reg_file, &reg_text)?;

    let (hive_file, hive_error) = match save_binary_hive_local(
        user_ctx,
        RegistryHive::Hklm,
        RegistryView::Native64,
        &norm_path,
        &hive_candidate,
    ) {
        Ok(()) => (Some(hive_candidate), None),
        Err(reason) => (None, Some(reason)),
    };

    Ok(RegBackupArtifact {
        is_single_value: false,
        hive: RegistryHive::Hklm,
        view: RegistryView::Native64,
        key_path: norm_path,
        value_name: None,
        hive_file,
        hive_error,
        reg_file,
        snapshot_file,
    })
}

/// 专用于系统服务场景：从备份产物还原 `HKLM\SYSTEM\CurrentControlSet\Services\<service_name>`（提示需要重启生效）。
pub(crate) fn restore_service_registry_key(
    user_ctx: &UserContext,
    service_name: &str,
    artifact: &RegBackupArtifact,
    conflict_policy: ConflictPolicy,
    client: Option<&ElevatedClient>,
) -> Result<RegRestoreOutcome, QuarantineError> {
    let (clean_name, norm_path) = validate_and_normalize_service_name(service_name)
        .map_err(|e| QuarantineError::RegistryRestore(e.to_string()))?;

    let target_display = format_display_key(RegistryHive::Hklm, RegistryView::Native64, &norm_path);
    let exists = check_reg_key_exists(
        user_ctx,
        RegistryHive::Hklm,
        RegistryView::Native64,
        &norm_path,
    )? || crate::leftovers::services::check_service_exists(&clean_name)
        .unwrap_or(false);

    if exists {
        match conflict_policy {
            ConflictPolicy::Skip => {
                return Ok(RegRestoreOutcome::Skipped {
                    reason: format!("服务注册表键 {target_display} 已存在，按跳过策略保留"),
                });
            }
            ConflictPolicy::Ask => {
                return Ok(RegRestoreOutcome::Conflict {
                    target: target_display,
                    detail: "目标服务或其注册表键已存在，需要确认是否覆盖".to_owned(),
                });
            }
            ConflictPolicy::Overwrite => {}
        }
    }

    let snapshot_bytes = fs::read(to_win32_long_path(&artifact.snapshot_file))?;
    let tree: RegTreeSnapshot = serde_json::from_slice(&snapshot_bytes)?;

    if !is_current_process_elevated() {
        let Some(c) = client else {
            return Err(QuarantineError::ElevationRequired(format!(
                "还原系统服务注册表 {target_display} 需要管理员权限"
            )));
        };
        let entries = flatten_tree_to_ipc_entries(&tree.root);
        let resp = c
            .call(Request::RestoreServiceRegistry {
                service_name: clean_name,
                hive_path: artifact
                    .hive_file
                    .as_ref()
                    .filter(|p| p.is_file())
                    .map(|p| p.display().to_string()),
                entries,
                overwrite: conflict_policy == ConflictPolicy::Overwrite,
                dry_run: false,
            })
            .map_err(map_ipc_err)?;
        return match resp {
            Response::ServiceOpResult {
                succeeded: true,
                message,
                ..
            } => Ok(RegRestoreOutcome::Restored {
                method: format!("{message}（需要重启系统后生效）"),
            }),
            Response::ServiceOpResult { message, .. } => Err(QuarantineError::RegistryRestore(
                format!("Worker 还原服务注册表失败：{message}"),
            )),
            other => Err(QuarantineError::RegistryRestore(format!(
                "Worker 还原服务注册表返回非预期响应：{other:?}"
            ))),
        };
    }

    restore_service_registry_local(
        user_ctx,
        &clean_name,
        &norm_path,
        artifact.hive_file.as_deref(),
        &flatten_tree_to_ipc_entries(&tree.root),
        exists && conflict_policy == ConflictPolicy::Overwrite,
    )
}

pub(crate) fn restore_service_registry_local(
    user_ctx: &UserContext,
    _clean_service_name: &str,
    norm_path: &str,
    hive_path: Option<&Path>,
    entries: &[IpcRegKeyEntry],
    overwrite_existing: bool,
) -> Result<RegRestoreOutcome, QuarantineError> {
    if !overwrite_existing
        && let Some(hp) = hive_path
        && hp.is_file()
        && restore_binary_hive_local(
            user_ctx,
            RegistryHive::Hklm,
            RegistryView::Native64,
            norm_path,
            hp,
            false,
        )
        .is_ok()
    {
        return Ok(RegRestoreOutcome::Restored {
            method: "RegRestoreKeyW 服务二进制 Hive 还原（需要重启系统后生效）".to_owned(),
        });
    }

    write_ipc_entries_local(
        user_ctx,
        RegistryHive::Hklm,
        RegistryView::Native64,
        norm_path,
        entries,
    )?;

    Ok(RegRestoreOutcome::Restored {
        method: "服务注册表键树非破坏性合并写回（需要重启系统后生效）".to_owned(),
    })
}

fn decode_dword_value_bytes(bytes: &[u8]) -> Option<u32> {
    if bytes.len() >= 4 {
        Some(u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]))
    } else {
        None
    }
}

/// 清理 `SharedDLLs` 条目：先备份原 `REG_DWORD` 值；若当前计数 > 1 则安全减一，若 `<= 1` 则删除该单值。
#[allow(clippy::too_many_arguments)]
pub(crate) fn backup_and_decrement_shared_dll(
    user_ctx: &UserContext,
    hive: RegistryHive,
    view: RegistryView,
    raw_key_path: &str,
    value_name: &str,
    backup_dir: &Path,
    stem: &str,
    should_backup: bool,
    client: Option<&ElevatedClient>,
) -> Result<Option<RegBackupArtifact>, QuarantineError> {
    let norm_path = validate_and_normalize_reg_value_parent(hive, raw_key_path)
        .map_err(|e| QuarantineError::RegistryBackup(e.to_string()))?;

    let live_key = match open_reg_key_with_ctx(user_ctx, hive, view, &norm_path, false, false) {
        Ok(k) => k,
        Err(err) if is_not_found_code(err.code().0 as u32) => return Ok(None),
        Err(err) => {
            return Err(QuarantineError::RegistryBackup(format!(
                "读取 SharedDLLs 键 {norm_path} 失败：{}",
                err.message()
            )));
        }
    };

    let live_val = match live_key.get_value(value_name) {
        Ok(v) => v,
        Err(err) if is_not_found_code(err.code().0 as u32) => return Ok(None),
        Err(err) => {
            return Err(QuarantineError::RegistryBackup(format!(
                "读取 SharedDLLs 值 \"{value_name}\" 失败：{}",
                err.message()
            )));
        }
    };
    let live_count = decode_dword_value_bytes(&live_val).unwrap_or(1);
    drop(live_key);

    let artifact = if should_backup {
        Some(backup_registry_value(
            user_ctx, hive, view, &norm_path, value_name, backup_dir, stem,
        )?)
    } else {
        None
    };

    if live_count <= 1 {
        delete_registry_value_direct(user_ctx, hive, view, &norm_path, value_name, client)?;
        return Ok(artifact);
    }

    let new_count = live_count - 1;
    let new_bytes = new_count.to_le_bytes().to_vec();
    let reg_type = REG_DWORD.0;

    if hive == RegistryHive::Hklm && !is_current_process_elevated() {
        let Some(c) = client else {
            return Err(QuarantineError::ElevationRequired(format!(
                "修改 HKLM SharedDLLs 引用计数 \"{value_name}\" 需要管理员权限"
            )));
        };
        let resp = c
            .call(Request::PrivilegedRegWrite {
                hive,
                view,
                key_path: norm_path,
                entries: vec![IpcRegKeyEntry {
                    subkey_rel: String::new(),
                    values: vec![IpcRegValue {
                        name: value_name.to_owned(),
                        reg_type,
                        raw_bytes: new_bytes,
                    }],
                }],
                clear_existing_tree: false,
                dry_run: false,
            })
            .map_err(map_ipc_err)?;
        match resp {
            Response::PrivilegedRegWriteResult { .. } => {}
            other => {
                return Err(QuarantineError::Win32 {
                    context: "Worker PrivilegedRegWrite(SharedDLLs)",
                    code: 0,
                    message: format!("非预期响应：{other:?}"),
                });
            }
        }
    } else {
        let write_key = open_reg_key_with_ctx(user_ctx, hive, view, &norm_path, true, false)
            .map_err(|err| {
                if is_access_denied_code(err.code().0 as u32) {
                    QuarantineError::AccessDenied {
                        path: PathBuf::from(format!("{hive:?}\\{norm_path}")),
                        message: format!("无权写入 SharedDLLs 键 {norm_path}：{}", err.message()),
                    }
                } else {
                    QuarantineError::Win32 {
                        context: "open SharedDLLs write",
                        code: err.code().0 as u32,
                        message: err.message(),
                    }
                }
            })?;
        set_raw_reg_value(
            &write_key,
            &RegValueSnapshot {
                name: value_name.to_owned(),
                reg_type,
                raw_bytes: new_bytes,
            },
        )?;
    }

    Ok(artifact)
}

/// 还原 `SharedDLLs` 减一备份：将原引用计数 DWORD 写回（若当前计数与预期减一后值不一致则按冲突策略处理）。
pub(crate) fn restore_shared_dll_ref(
    user_ctx: &UserContext,
    artifact: &RegBackupArtifact,
    conflict_policy: ConflictPolicy,
    client: Option<&ElevatedClient>,
) -> Result<RegRestoreOutcome, QuarantineError> {
    let snapshot_bytes = fs::read(to_win32_long_path(&artifact.snapshot_file))?;
    let single: RegSingleValueBackup = serde_json::from_slice(&snapshot_bytes)?;
    let orig_count = decode_dword_value_bytes(&single.value.raw_bytes).unwrap_or(1);
    let expected_decremented = orig_count.saturating_sub(1);

    if let Some(curr_count) = read_live_shared_dll_dword(
        user_ctx,
        single.hive,
        single.view,
        &single.key_path,
        &single.value.name,
    )? {
        if curr_count == orig_count {
            return Ok(RegRestoreOutcome::Restored {
                method: format!("SharedDLLs 引用计数已恢复为原值 ({orig_count})"),
            });
        }
        if curr_count != expected_decremented {
            let target = format!(
                "{} -> {}",
                format_display_key(single.hive, single.view, &single.key_path),
                single.value.name
            );
            match conflict_policy {
                ConflictPolicy::Skip => {
                    return Ok(RegRestoreOutcome::Skipped {
                        reason: format!(
                            "SharedDLLs 当前计数为 {curr_count}（预期 {expected_decremented}），按跳过策略保留"
                        ),
                    });
                }
                ConflictPolicy::Ask => {
                    return Ok(RegRestoreOutcome::Conflict {
                        target,
                        detail: format!(
                            "SharedDLLs 当前计数为 {curr_count}（清理后应为 {expected_decremented}，备份原值为 {orig_count}），需要确认是否覆盖"
                        ),
                    });
                }
                ConflictPolicy::Overwrite => {}
            }
        }
    }

    restore_registry_value(user_ctx, artifact, ConflictPolicy::Overwrite, client)
}

pub(crate) fn check_shared_dll_restore_conflict(
    user_ctx: &UserContext,
    artifact: &RegBackupArtifact,
) -> Result<Option<String>, QuarantineError> {
    let snapshot_bytes = fs::read(to_win32_long_path(&artifact.snapshot_file))?;
    let single: RegSingleValueBackup = serde_json::from_slice(&snapshot_bytes)?;
    let orig_count = decode_dword_value_bytes(&single.value.raw_bytes).unwrap_or(1);
    let expected_decremented = orig_count.saturating_sub(1);

    if let Some(curr) = read_live_shared_dll_dword(
        user_ctx,
        single.hive,
        single.view,
        &single.key_path,
        &single.value.name,
    )? && curr != expected_decremented
        && curr != orig_count
    {
        return Ok(Some(format!(
            "当前 SharedDLLs 引用计数为 {curr}（预期为 {expected_decremented}，备份原值为 {orig_count}）"
        )));
    }
    Ok(None)
}

fn read_live_shared_dll_dword(
    user_ctx: &UserContext,
    hive: RegistryHive,
    view: RegistryView,
    key_path: &str,
    value_name: &str,
) -> Result<Option<u32>, QuarantineError> {
    let key = match open_reg_key_with_ctx(user_ctx, hive, view, key_path, false, false) {
        Ok(k) => k,
        Err(err) if is_not_found_code(err.code().0 as u32) => return Ok(None),
        Err(err) => {
            return Err(QuarantineError::Win32 {
                context: "read SharedDLLs",
                code: err.code().0 as u32,
                message: err.message(),
            });
        }
    };
    match key.get_value(value_name) {
        Ok(v) => Ok(decode_dword_value_bytes(&v)),
        Err(err) if is_not_found_code(err.code().0 as u32) => Ok(None),
        Err(err) => Err(QuarantineError::Win32 {
            context: "read SharedDLLs value",
            code: err.code().0 as u32,
            message: err.message(),
        }),
    }
}
