//! 失效卸载条目检测、备份导出、注册表定位与安全清理模块。
//!
//! 安全边界（红线）：
//! - 仅允许清理带有 [`AppFlags::BROKEN_UNINSTALLER`] 标记，且 `InstallLocation` 为空或磁盘上已不存在的条目；
//! - 实际删除前必须先通过 `reg.exe export` 导出 `.reg` 文本备份并校验备份文件非空存在；
//! - 删除操作仅针对该软件自身的 `Uninstall` 子键本身，绝不向上级联删除父键或受保护容器键；
//! - `HKCU` 条目由核心库直接删除；`HKLM`（64/32 位视图）必须通过提权 Worker（[`ElevatedClient`]）执行。

use std::fs;
use std::os::windows::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::Command;

use thiserror::Error;
use windows::Win32::Foundation::ERROR_FILE_NOT_FOUND;
use windows::Win32::Storage::FileSystem::DELETE;
use windows::Win32::System::SystemInformation::GetLocalTime;
use windows::Win32::UI::Shell::ShellExecuteW;
use windows::Win32::UI::WindowsAndMessaging::SW_SHOWNORMAL;
use windows::core::{HSTRING, PCWSTR, w};
use windows_registry::CURRENT_USER;

use crate::ipc::IpcError;
use crate::ipc::client::ElevatedClient;
use crate::ipc::protocol::{RegistryHive, RegistryView, Request, Response};
use crate::model::{AppFlags, InstalledApp, Scope};
use crate::safety::CoreWhitelist;
use crate::uninstall::expand_env;

/// 创建子进程时隐藏控制台窗口（`CREATE_NO_WINDOW`）。
const CREATE_NO_WINDOW: u32 = 0x0800_0000;

/// 失效条目处理过程中的错误类型。
#[derive(Debug, Error)]
pub enum BrokenEntryError {
    /// 目标条目不符合失效条目安全清理条件。
    #[error("{0}")]
    Ineligible(String),

    /// 注册表路径非法或命中受保护键。
    #[error("无效或受保护的注册表路径：{0}")]
    InvalidRegistryPath(String),

    /// 无法确定本地数据或备份目录。
    #[error("无法解析备份目录：{0}")]
    BackupDirUnavailable(String),

    /// 导出 `.reg` 备份失败或备份文件无效。
    #[error("导出注册表备份失败：{0}")]
    BackupFailed(String),

    /// 删除 `HKLM` 系统级条目时未提供提权客户端。
    #[error("删除系统级（HKLM）注册表条目需要管理员权限，请通过提权助手执行")]
    ElevationRequired,

    /// 用户在 UAC 弹窗中取消了提权。
    #[error("已取消提权")]
    ElevationCancelled,

    /// 提权 IPC 调用失败。
    #[error("提权操作失败：{0}")]
    Ipc(String),

    /// 注册表读写或删除系统调用失败。
    #[error("注册表操作失败（{context}，错误码 {code:#010x}）：{message}")]
    RegistryWin32 {
        context: &'static str,
        code: u32,
        message: String,
    },

    /// 启动 `regedit.exe` 失败。
    #[error("打开注册表编辑器失败：{0}")]
    LaunchRegedit(String),

    /// 文件系统 I/O 错误。
    #[error("文件 I/O 错误：{0}")]
    Io(#[from] std::io::Error),
}

/// 失效条目清理（或 `dry_run` 演练）的执行报告。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BrokenEntryRemovalReport {
    /// 规范化后的注册表目标路径（如 `HKLM\SOFTWARE\...` 或 `HKCU\SOFTWARE\...`）。
    pub registry_path: String,
    /// `regedit.exe` 定位所需的 `LastKey` 格式路径。
    pub regedit_last_key: String,
    /// `.reg` 备份文件目标路径（`dry_run = true` 时为预计生成路径）。
    pub backup_file: PathBuf,
    /// 本次是否为演练模式（`true` 时未写文件、未改注册表）。
    pub dry_run: bool,
    /// 是否实际删除了目标注册表键。
    pub deleted: bool,
    /// 面向界面展示的简体中文结果说明。
    pub message: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct RegistryTarget {
    hive: RegistryHive,
    view: RegistryView,
    /// 供 `reg.exe export` 使用的完整键路径（例如 `HKLM\SOFTWARE\WOW6432Node\...`）。
    export_key: String,
    /// 供 IPC `DeleteRegistryKey` 或 `windows-registry` 使用的相对根键子路径。
    subkey: String,
    /// 传给 `reg.exe export` 的视图参数（`/reg:64` 或 `/reg:32`；`HKCU` 为 `None`）。
    reg_view_flag: Option<&'static str>,
}

/// 校验指定条目是否满足「失效条目直接清理」的最高安全条件。
///
/// 仅当以下条件**同时满足**时返回 `Ok(())`：
/// 1. `app.flags` 包含 [`AppFlags::BROKEN_UNINSTALLER`]；
/// 2. `app.install_location` 去除首尾空白后为空，或在磁盘上不存在（包含去引号及展开环境变量后的路径检查）。
pub fn check_broken_entry_eligible(app: &InstalledApp) -> Result<(), BrokenEntryError> {
    if app.flags.contains(AppFlags::SYSTEM_COMPONENT)
        || app.flags.contains(AppFlags::UPDATE_OR_HOTFIX)
        || app.flags.contains(AppFlags::NO_REMOVE)
    {
        return Err(BrokenEntryError::Ineligible(
            "该条目属于系统组件、系统更新或标记为禁止移除的条目，严禁作为失效条目删除".to_owned(),
        ));
    }

    if let Some(hit) = CoreWhitelist::new_builtin().check_app_metadata(app) {
        return Err(BrokenEntryError::Ineligible(format!(
            "该条目命中核心保护白名单，禁止直接删除注册表项：{}",
            hit.reason
        )));
    }

    if !app.flags.contains(AppFlags::BROKEN_UNINSTALLER) {
        let reason = if app.is_msi || app.flags.contains(AppFlags::WINDOWS_INSTALLER) {
            "该条目属于 Windows Installer (MSI) 安装包，不适用失效条目直接清理"
        } else if !app.has_uninstall_command() {
            "该条目未配置卸载命令，不属于卸载器丢失的失效条目"
        } else {
            "该条目的卸载程序仍然存在，请使用正常卸载而非直接删除注册表记录"
        };
        return Err(BrokenEntryError::Ineligible(reason.to_owned()));
    }

    let raw_loc = app.install_location.trim();
    if !raw_loc.is_empty() {
        let unquoted = raw_loc.trim_matches('"').trim();
        let expanded = expand_env(unquoted);
        if is_unmounted_drive_path(&expanded) {
            return Err(BrokenEntryError::Ineligible(format!(
                "安装目录 \"{raw_loc}\" 所在磁盘卷当前未挂载或未解锁（可能是外接盘/BitLocker），禁止按失效条目删除"
            )));
        }
        let exists = Path::new(raw_loc).exists()
            || (!unquoted.is_empty() && Path::new(unquoted).exists())
            || (!expanded.is_empty() && Path::new(&expanded).exists());
        if exists {
            return Err(BrokenEntryError::Ineligible(format!(
                "安装目录 \"{raw_loc}\" 仍然存在于磁盘上，为防止残留孤立文件，禁止直接删除注册表项"
            )));
        }
    }

    // 若 DisplayIcon 仍指向磁盘上存在的非系统目录可执行/图标文件，说明软件本体大概率仍在
    let raw_icon = app.display_icon.trim();
    if !raw_icon.is_empty() {
        let icon_file = strip_icon_index_and_quotes(raw_icon);
        let expanded_icon = expand_env(&icon_file);
        if !expanded_icon.is_empty() {
            if is_unmounted_drive_path(&expanded_icon) {
                return Err(BrokenEntryError::Ineligible(format!(
                    "图标路径 \"{raw_icon}\" 所在磁盘卷当前未挂载或未解锁，禁止按失效条目删除"
                )));
            }
            let icon_path = Path::new(&expanded_icon);
            if icon_path.is_file() && !is_under_system_root(icon_path) {
                return Err(BrokenEntryError::Ineligible(format!(
                    "主程序/图标文件 \"{expanded_icon}\" 仍存在于磁盘上，禁止直接删除注册表项"
                )));
            }
        }
    }

    Ok(())
}

fn is_unmounted_drive_path(raw: &str) -> bool {
    let clean = raw.trim().trim_matches('"').replace('/', "\\");
    let stripped = clean.strip_prefix(r"\\?\").unwrap_or(&clean);
    let b = stripped.as_bytes();
    if b.len() >= 2 && b[0].is_ascii_alphabetic() && b[1] == b':' {
        let root = format!("{}:\\", b[0] as char);
        return !Path::new(&root).exists();
    }
    false
}

fn strip_icon_index_and_quotes(raw: &str) -> String {
    let trimmed = raw.trim();
    if let Some(rest) = trimmed.strip_prefix('"')
        && let Some(end) = rest.find('"')
    {
        return rest[..end].trim().to_owned();
    }
    if let Some((head, tail)) = trimmed.rsplit_once(',') {
        let t = tail.trim();
        if !t.is_empty()
            && t.strip_prefix('-')
                .unwrap_or(t)
                .chars()
                .all(|c| c.is_ascii_digit())
        {
            return head.trim().trim_matches('"').to_owned();
        }
    }
    trimmed.trim_matches('"').to_owned()
}

fn is_under_system_root(path: &Path) -> bool {
    let sys_root = std::env::var_os("SystemRoot")
        .or_else(|| std::env::var_os("WINDIR"))
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(r"C:\Windows"));
    let p_lc = path
        .to_string_lossy()
        .replace('/', "\\")
        .to_ascii_lowercase();
    let s_lc = sys_root
        .to_string_lossy()
        .replace('/', "\\")
        .trim_end_matches('\\')
        .to_ascii_lowercase();
    p_lc == s_lc || p_lc.starts_with(&format!(r"{s_lc}\"))
}

/// 将 `InstalledApp` 的注册表位置格式化为 `regedit.exe` 的 `LastKey` 格式。
///
/// 支持 `HKCU`、`HKLM` 64 位以及 `HKLM` 32 位（自动补全或保留 `WOW6432Node`）。
/// 示例输出：
/// - `计算机\HKEY_LOCAL_MACHINE\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\App`
/// - `计算机\HKEY_LOCAL_MACHINE\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall\App`
/// - `计算机\HKEY_CURRENT_USER\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\App`
pub fn format_regedit_last_key(app: &InstalledApp) -> Option<String> {
    let candidate = resolve_raw_registry_path(app)?;
    let stripped = strip_computer_prefix(&candidate).trim_matches('\\');
    if stripped.is_empty() {
        return None;
    }

    let (raw_head, raw_tail) = match stripped.split_once('\\') {
        Some((h, t)) => (h.trim(), t.trim_matches('\\')),
        None => (stripped.trim(), ""),
    };

    let (hive_full, is_hklm, inferred_subkey) = match raw_head.to_ascii_uppercase().as_str() {
        "HKLM" | "HKEY_LOCAL_MACHINE" => ("HKEY_LOCAL_MACHINE", true, raw_tail),
        "HKCU" | "HKEY_CURRENT_USER" => ("HKEY_CURRENT_USER", false, raw_tail),
        "HKCR" | "HKEY_CLASSES_ROOT" => ("HKEY_CLASSES_ROOT", false, raw_tail),
        "HKU" | "HKEY_USERS" => ("HKEY_USERS", false, raw_tail),
        "HKCC" | "HKEY_CURRENT_CONFIG" => ("HKEY_CURRENT_CONFIG", false, raw_tail),
        _ => match app.scope {
            Some(Scope::MachineX64 | Scope::MachineX86) => ("HKEY_LOCAL_MACHINE", true, stripped),
            Some(Scope::User) => ("HKEY_CURRENT_USER", false, stripped),
            None => return None,
        },
    };

    let final_subkey = if is_hklm && app.scope == Some(Scope::MachineX86) {
        ensure_wow6432_subkey(inferred_subkey)
    } else {
        inferred_subkey.to_owned()
    };

    if final_subkey.is_empty() {
        Some(format!(r"计算机\{hive_full}"))
    } else {
        Some(format!(r"计算机\{hive_full}\{final_subkey}"))
    }
}

/// 将注册表 `LastKey` 写入当前用户 `Regedit` 配置并启动 `regedit.exe -m` 定位到该条目。
pub fn open_in_regedit(app: &InstalledApp) -> Result<String, BrokenEntryError> {
    let last_key = format_regedit_last_key(app).ok_or_else(|| {
        BrokenEntryError::InvalidRegistryPath("该条目缺少有效的注册表路径".to_owned())
    })?;

    let regedit_key = CURRENT_USER
        .create(r"Software\Microsoft\Windows\CurrentVersion\Applets\Regedit")
        .map_err(|e| BrokenEntryError::RegistryWin32 {
            context: "RegCreateKeyExW(Regedit)",
            code: e.code().0 as u32,
            message: e.message(),
        })?;
    regedit_key
        .set_string("LastKey", &last_key)
        .map_err(|e| BrokenEntryError::RegistryWin32 {
            context: "RegSetValueExW(LastKey)",
            code: e.code().0 as u32,
            message: e.message(),
        })?;

    let file_h = HSTRING::from("regedit.exe");
    let params_h = HSTRING::from("-m");
    // SAFETY: `file_h` 与 `params_h` 为栈上存活的有效 `HSTRING`，`ShellExecuteW` 同步触发打开 `regedit.exe`。
    let ret = unsafe {
        ShellExecuteW(
            None,
            w!("open"),
            &file_h,
            PCWSTR(params_h.as_ptr()),
            PCWSTR::null(),
            SW_SHOWNORMAL,
        )
    };
    let code = ret.0 as isize;
    if code <= 32 {
        return Err(BrokenEntryError::LaunchRegedit(format!(
            "ShellExecuteW 返回错误码 {code}（可能已取消管理员权限授权）"
        )));
    }

    Ok(last_key)
}

/// 解析默认数据根目录（委托给 [`crate::cache::data_dir`] 统一解析便携模式与 `%LocalAppData%\FastUninstaller`）。
pub fn default_data_dir() -> Result<PathBuf, BrokenEntryError> {
    Ok(crate::cache::data_dir())
}

/// 返回失效注册表条目 `.reg` 备份默认目录（`<data_dir>\backup\entries`）。
pub fn default_backup_dir() -> Result<PathBuf, BrokenEntryError> {
    Ok(default_data_dir()?.join("backup").join("entries"))
}

/// 预先生成指定条目的 `.reg` 备份文件路径（`<yyyyMMdd_HHmmss>_<安全化名称>.reg`）。
pub fn plan_backup_file_path(
    app: &InstalledApp,
    backup_dir: Option<&Path>,
) -> Result<PathBuf, BrokenEntryError> {
    let dir = match backup_dir {
        Some(p) => p.to_path_buf(),
        None => default_backup_dir()?,
    };
    let stamp = current_local_timestamp();
    let safe_name = sanitize_filename_part(app.display_name());
    let base = format!("{stamp}_{safe_name}");
    let mut candidate = dir.join(format!("{base}.reg"));
    let mut seq = 1u32;
    while candidate.exists() {
        candidate = dir.join(format!("{base}_{seq}.reg"));
        seq += 1;
    }
    Ok(candidate)
}

/// 安全移除失效的注册表卸载条目（支持 `dry_run` 演练与真实备份后删除）。
///
/// 执行流程：
/// 1. 调用 [`check_broken_entry_eligible`] 确认满足 `BROKEN_UNINSTALLER` 且 `InstallLocation` 为空或不存在；
/// 2. 解析并校验注册表目标路径（拒绝根键、一级键及系统受保护容器键）；
/// 3. 若 `dry_run == true`：不修改文件系统与注册表；对于 `HKLM` 条目，若传入 `Some(client)` 则透传 `dry_run: true` 到提权 Worker，若 `client` 为 `None` 则返回本地演练预览报告；
/// 4. 若 `dry_run == false`：
///    - 对于 `HKLM` 条目若未提供 `client` 则提前返回 [`BrokenEntryError::ElevationRequired`]；
///    - 先调用 `reg.exe export <key> <backup.reg> /y`（HKLM 64/32 分别附带 `/reg:64` 与 `/reg:32`）导出完整 `.reg` 备份并确认文件非空存在；
///    - `HKCU` 条目直接删除该子键本身；`HKLM` 条目通过 `ElevatedClient::call(Request::DeleteRegistryKey { ... })` 走提权 Worker 删除。
pub fn remove_broken_entry(
    app: &InstalledApp,
    backup_dir: Option<&Path>,
    dry_run: bool,
    client: Option<&ElevatedClient>,
) -> Result<BrokenEntryRemovalReport, BrokenEntryError> {
    check_broken_entry_eligible(app)?;
    let target = parse_registry_target(app)?;
    let last_key = format_regedit_last_key(app).unwrap_or_else(|| target.export_key.clone());
    let backup_file = plan_backup_file_path(app, backup_dir)?;

    if dry_run {
        if target.hive == RegistryHive::Hklm
            && let Some(c) = client
        {
            let resp = c
                .call(Request::DeleteRegistryKey {
                    hive: target.hive,
                    view: target.view,
                    path: target.subkey.clone(),
                    dry_run: true,
                })
                .map_err(map_ipc_error)?;
            let message = match resp {
                Response::DeleteRegistryKeyResult { message, .. } => {
                    format!("{message}；预计备份至：{}", backup_file.display())
                }
                other => format!("非预期 IPC 响应：{other:?}"),
            };
            return Ok(BrokenEntryRemovalReport {
                registry_path: target.export_key,
                regedit_last_key: last_key,
                backup_file,
                dry_run: true,
                deleted: false,
                message,
            });
        }

        return Ok(BrokenEntryRemovalReport {
            registry_path: target.export_key.clone(),
            regedit_last_key: last_key,
            backup_file: backup_file.clone(),
            dry_run: true,
            deleted: false,
            message: format!(
                "[演练模式] 将先导出备份 {}，再删除失效注册表键：{}",
                backup_file.display(),
                target.export_key
            ),
        });
    }

    if target.hive == RegistryHive::Hklm && client.is_none() {
        return Err(BrokenEntryError::ElevationRequired);
    }

    // 1) 删除前必须先导出 .reg 备份并验证非空存在
    export_registry_key(&target, &backup_file)?;

    // 2) 执行删除（只删除目标子键自身）
    let (deleted, delete_msg) = match target.hive {
        RegistryHive::Hkcu => delete_hkcu_subkey(&target.subkey)?,
        RegistryHive::Hklm => {
            let c = client.ok_or(BrokenEntryError::ElevationRequired)?;
            let resp = c
                .call(Request::DeleteRegistryKey {
                    hive: RegistryHive::Hklm,
                    view: target.view,
                    path: target.subkey.clone(),
                    dry_run: false,
                })
                .map_err(map_ipc_error)?;
            match resp {
                Response::DeleteRegistryKeyResult {
                    deleted, message, ..
                } => (deleted, message),
                other => {
                    return Err(BrokenEntryError::Ipc(format!(
                        "提权 Worker 返回非预期响应：{other:?}"
                    )));
                }
            }
        }
    };

    Ok(BrokenEntryRemovalReport {
        registry_path: target.export_key,
        regedit_last_key: last_key,
        backup_file: backup_file.clone(),
        dry_run: false,
        deleted,
        message: format!("{delete_msg}；已备份至：{}", backup_file.display()),
    })
}

fn export_registry_key(
    target: &RegistryTarget,
    backup_file: &Path,
) -> Result<(), BrokenEntryError> {
    if let Some(parent) = backup_file.parent() {
        fs::create_dir_all(parent)?;
    }

    let reg_exe = std::env::var_os("SystemRoot")
        .or_else(|| std::env::var_os("WINDIR"))
        .map(|root| PathBuf::from(root).join("System32").join("reg.exe"))
        .filter(|p| p.is_file())
        .unwrap_or_else(|| PathBuf::from("reg.exe"));

    let mut cmd = Command::new(reg_exe);
    cmd.arg("export")
        .arg(&target.export_key)
        .arg(backup_file)
        .arg("/y");
    if let Some(view_flag) = target.reg_view_flag {
        cmd.arg(view_flag);
    }
    cmd.creation_flags(CREATE_NO_WINDOW);

    let output = cmd
        .output()
        .map_err(|e| BrokenEntryError::BackupFailed(format!("无法启动 reg.exe：{e}")))?;

    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr).trim().to_owned();
        let stdout = String::from_utf8_lossy(&output.stdout).trim().to_owned();
        let detail = if !stderr.is_empty() {
            stderr
        } else if !stdout.is_empty() {
            stdout
        } else {
            format!("退出码 {:?}", output.status.code())
        };
        return Err(BrokenEntryError::BackupFailed(format!(
            "reg.exe export 失败（{}）：{detail}",
            target.export_key
        )));
    }

    let meta = fs::metadata(backup_file).map_err(|e| {
        BrokenEntryError::BackupFailed(format!("未能确认备份文件 {}：{e}", backup_file.display()))
    })?;
    if !meta.is_file() || meta.len() == 0 {
        return Err(BrokenEntryError::BackupFailed(format!(
            "导出的备份文件为空或无效：{}",
            backup_file.display()
        )));
    }

    Ok(())
}

fn delete_hkcu_subkey(subkey: &str) -> Result<(bool, String), BrokenEntryError> {
    let (parent_path, leaf_name) = subkey.rsplit_once('\\').ok_or_else(|| {
        BrokenEntryError::InvalidRegistryPath(format!("禁止删除根/一级注册表键：HKCU\\{subkey}"))
    })?;

    let parent = match CURRENT_USER
        .options()
        .read()
        .write()
        .access(DELETE.0)
        .open(parent_path)
    {
        Ok(k) => k,
        Err(err) if err.code() == ERROR_FILE_NOT_FOUND.to_hresult() => {
            return Ok((false, format!("注册表父键不存在：HKCU\\{subkey}")));
        }
        Err(err) => {
            return Err(BrokenEntryError::RegistryWin32 {
                context: "RegOpenKeyExW(HKCU parent)",
                code: err.code().0 as u32,
                message: err.message(),
            });
        }
    };

    match parent.remove_tree(leaf_name) {
        Ok(()) => Ok((true, format!("已删除注册表键：HKCU\\{subkey}"))),
        Err(err) if err.code() == ERROR_FILE_NOT_FOUND.to_hresult() => {
            Ok((false, format!("注册表键已不存在：HKCU\\{subkey}")))
        }
        Err(err) => Err(BrokenEntryError::RegistryWin32 {
            context: "RegDeleteTreeW(HKCU)",
            code: err.code().0 as u32,
            message: err.message(),
        }),
    }
}

fn map_ipc_error(err: IpcError) -> BrokenEntryError {
    match err {
        IpcError::ElevationCancelled => BrokenEntryError::ElevationCancelled,
        other => BrokenEntryError::Ipc(other.to_string()),
    }
}

fn resolve_raw_registry_path(app: &InstalledApp) -> Option<String> {
    let raw = app.registry_path.trim();
    if !raw.is_empty() {
        return Some(raw.to_owned());
    }
    let scope = app.scope?;
    let key_name = app.key_name.trim();
    if key_name.is_empty() {
        return None;
    }
    Some(scope.registry_path(key_name))
}

fn strip_computer_prefix(s: &str) -> &str {
    let trimmed = s.trim();
    for prefix in [r"计算机\", r"Computer\"] {
        if let Some(rest) = strip_prefix_ascii_ci(trimmed, prefix) {
            return rest;
        }
    }
    trimmed
}

fn ensure_wow6432_subkey(subkey: &str) -> String {
    let clean = subkey.trim_matches('\\');
    if clean.eq_ignore_ascii_case("SOFTWARE") {
        return r"SOFTWARE\WOW6432Node".to_owned();
    }
    if let Some(rest) = strip_prefix_ascii_ci(clean, "SOFTWARE\\") {
        let rest_lower = rest.to_ascii_lowercase();
        if rest_lower == "wow6432node" || rest_lower.starts_with("wow6432node\\") {
            return clean.to_owned();
        }
        return format!(r"SOFTWARE\WOW6432Node\{rest}");
    }
    clean.to_owned()
}

fn parse_registry_target(app: &InstalledApp) -> Result<RegistryTarget, BrokenEntryError> {
    let raw = resolve_raw_registry_path(app).ok_or_else(|| {
        BrokenEntryError::InvalidRegistryPath("条目的 registry_path 为空".to_owned())
    })?;

    if raw.contains('/') || raw.contains('\0') {
        return Err(BrokenEntryError::InvalidRegistryPath(raw));
    }

    let stripped = strip_computer_prefix(&raw).trim_matches('\\');
    if stripped.is_empty() {
        return Err(BrokenEntryError::InvalidRegistryPath(raw));
    }

    let (head, tail) = stripped
        .split_once('\\')
        .ok_or_else(|| BrokenEntryError::InvalidRegistryPath(raw.clone()))?;

    let (hive, hive_short) = match head.to_ascii_uppercase().as_str() {
        "HKCU" | "HKEY_CURRENT_USER" => (RegistryHive::Hkcu, "HKCU"),
        "HKLM" | "HKEY_LOCAL_MACHINE" => (RegistryHive::Hklm, "HKLM"),
        _ => return Err(BrokenEntryError::InvalidRegistryPath(raw)),
    };

    let clean_tail = tail.trim_matches('\\');
    let segments: Vec<&str> = clean_tail.split('\\').collect();
    if segments.len() < 2
        || segments
            .iter()
            .any(|s| s.is_empty() || *s == "." || *s == "..")
    {
        return Err(BrokenEntryError::InvalidRegistryPath(raw));
    }

    let norm_subkey = segments.join("\\");
    let lower = norm_subkey.to_ascii_lowercase();
    if is_protected_subkey(hive, &lower) {
        return Err(BrokenEntryError::InvalidRegistryPath(format!(
            "{hive_short}\\{norm_subkey}"
        )));
    }

    let (view, final_subkey, reg_view_flag) = match hive {
        RegistryHive::Hkcu => (RegistryView::Default, norm_subkey, None),
        RegistryHive::Hklm => {
            let is_x86 = app.scope == Some(Scope::MachineX86)
                || lower == "software\\wow6432node"
                || lower.starts_with("software\\wow6432node\\");
            if is_x86 {
                (
                    RegistryView::Wow6432,
                    ensure_wow6432_subkey(&norm_subkey),
                    Some("/reg:32"),
                )
            } else {
                (RegistryView::Native64, norm_subkey, Some("/reg:64"))
            }
        }
    };

    let export_key = format!("{hive_short}\\{final_subkey}");
    Ok(RegistryTarget {
        hive,
        view,
        export_key,
        subkey: final_subkey,
        reg_view_flag,
    })
}

fn is_protected_subkey(hive: RegistryHive, lower: &str) -> bool {
    const EXACT_PROTECTED: &[&str] = &[
        "software\\classes",
        "software\\classes\\*",
        "software\\classes\\directory",
        "software\\classes\\folder",
        "software\\classes\\exefile",
        "software\\classes\\clsid",
        "software\\microsoft",
        "software\\microsoft\\windows",
        "software\\microsoft\\windows nt",
        "software\\microsoft\\windows\\currentversion",
        "software\\microsoft\\windows\\currentversion\\uninstall",
        "software\\microsoft\\windows\\currentversion\\run",
        "software\\microsoft\\windows\\currentversion\\runonce",
        "software\\microsoft\\windows\\currentversion\\app paths",
        "software\\policies",
        "software\\wow6432node",
        "software\\wow6432node\\microsoft",
        "software\\wow6432node\\microsoft\\windows",
        "software\\wow6432node\\microsoft\\windows\\currentversion",
        "software\\wow6432node\\microsoft\\windows\\currentversion\\uninstall",
        "software\\clients",
        "software\\registeredapplications",
    ];
    if EXACT_PROTECTED.contains(&lower) {
        return true;
    }

    const COMMON_PROTECTED_PREFIXES: &[&str] = &[
        "software\\microsoft\\windows nt",
        "software\\microsoft\\windows defender",
        "software\\microsoft\\.netframework",
    ];
    if COMMON_PROTECTED_PREFIXES
        .iter()
        .any(|p| lower == *p || lower.starts_with(&format!("{p}\\")))
    {
        return true;
    }

    if hive == RegistryHive::Hklm {
        const HKLM_PROTECTED_PREFIXES: &[&str] = &[
            "system",
            "sam",
            "security",
            "hardware",
            "bcd00000000",
            "components",
        ];
        if HKLM_PROTECTED_PREFIXES
            .iter()
            .any(|p| lower == *p || lower.starts_with(&format!("{p}\\")))
        {
            return true;
        }
    }

    false
}

fn current_local_timestamp() -> String {
    // SAFETY: `GetLocalTime` 为无前置条件、线程安全的 Win32 本地时间查询。
    let st = unsafe { GetLocalTime() };
    format!(
        "{:04}{:02}{:02}_{:02}{:02}{:02}",
        st.wYear, st.wMonth, st.wDay, st.wHour, st.wMinute, st.wSecond
    )
}

fn sanitize_filename_part(raw: &str) -> String {
    let mut out = String::new();
    let mut prev_underscore = false;
    for ch in raw.trim().chars() {
        let bad = ch.is_control()
            || matches!(ch, '<' | '>' | ':' | '"' | '/' | '\\' | '|' | '?' | '*')
            || ch.is_whitespace();
        if bad {
            if !prev_underscore && !out.is_empty() {
                out.push('_');
                prev_underscore = true;
            }
        } else {
            out.push(ch);
            prev_underscore = ch == '_';
        }
        if out.chars().count() >= 48 {
            break;
        }
    }
    let trimmed = out.trim_matches(|c| c == '_' || c == '.');
    let candidate = if trimmed.is_empty() {
        "entry".to_owned()
    } else {
        trimmed.to_owned()
    };

    let upper = candidate.to_ascii_uppercase();
    if matches!(
        upper.as_str(),
        "CON"
            | "PRN"
            | "AUX"
            | "NUL"
            | "COM1"
            | "COM2"
            | "COM3"
            | "COM4"
            | "COM5"
            | "COM6"
            | "COM7"
            | "COM8"
            | "COM9"
            | "LPT1"
            | "LPT2"
            | "LPT3"
            | "LPT4"
            | "LPT5"
            | "LPT6"
            | "LPT7"
            | "LPT8"
            | "LPT9"
    ) {
        format!("app_{candidate}")
    } else {
        candidate
    }
}

fn strip_prefix_ascii_ci<'a>(s: &'a str, prefix: &str) -> Option<&'a str> {
    if s.len() < prefix.len() {
        return None;
    }
    let head = s.get(..prefix.len())?;
    if head.eq_ignore_ascii_case(prefix) {
        Some(&s[prefix.len()..])
    } else {
        None
    }
}

#[cfg(test)]
mod tests {
    use std::time::{SystemTime, UNIX_EPOCH};

    use super::*;

    const TEST_REG_ROOT: &str = r"Software\FastUninstallerTest";

    struct TempDirGuard {
        path: PathBuf,
    }

    impl TempDirGuard {
        fn new(tag: &str) -> Self {
            let unique = format!(
                "fast_uninstaller_broken_{tag}_{}_{}",
                std::process::id(),
                SystemTime::now()
                    .duration_since(UNIX_EPOCH)
                    .map(|d| d.as_nanos())
                    .unwrap_or(0)
            );
            let path = std::env::temp_dir().join(unique);
            fs::create_dir_all(&path).expect("创建临时目录失败");
            Self { path }
        }
    }

    impl Drop for TempDirGuard {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.path);
        }
    }

    struct TestRegGuard {
        case_name: String,
    }

    impl TestRegGuard {
        fn create(case_name: &str) -> (Self, windows_registry::Key) {
            let root = CURRENT_USER
                .create(TEST_REG_ROOT)
                .expect("创建 HKCU 测试根键失败");
            let key = root.create(case_name).expect("创建 HKCU 测试子键失败");
            (
                Self {
                    case_name: case_name.to_owned(),
                },
                key,
            )
        }

        fn rel_path(&self) -> String {
            format!(r"{TEST_REG_ROOT}\{}", self.case_name)
        }

        fn full_hkcu_path(&self) -> String {
            format!(r"HKCU\{}", self.rel_path())
        }
    }

    impl Drop for TestRegGuard {
        fn drop(&mut self) {
            if let Ok(root) = CURRENT_USER.options().read().write().open(TEST_REG_ROOT) {
                let _ = root.remove_tree(&self.case_name);
                if root.keys().map(|mut k| k.next().is_none()).unwrap_or(false) {
                    let _ = CURRENT_USER.remove_tree(TEST_REG_ROOT);
                }
            }
        }
    }

    #[test]
    fn format_regedit_last_key_covers_hkcu_and_hklm_views() {
        let hkcu = InstalledApp {
            key_name: "DemoUserApp".into(),
            scope: Some(Scope::User),
            registry_path: Scope::User.registry_path("DemoUserApp"),
            ..Default::default()
        };
        assert_eq!(
            format_regedit_last_key(&hkcu).as_deref(),
            Some(
                r"计算机\HKEY_CURRENT_USER\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\DemoUserApp"
            )
        );

        let hklm64 = InstalledApp {
            key_name: "DemoX64".into(),
            scope: Some(Scope::MachineX64),
            registry_path: Scope::MachineX64.registry_path("DemoX64"),
            ..Default::default()
        };
        assert_eq!(
            format_regedit_last_key(&hklm64).as_deref(),
            Some(
                r"计算机\HKEY_LOCAL_MACHINE\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\DemoX64"
            )
        );

        let hklm32 = InstalledApp {
            key_name: "DemoX86".into(),
            scope: Some(Scope::MachineX86),
            registry_path: Scope::MachineX86.registry_path("DemoX86"),
            ..Default::default()
        };
        assert_eq!(
            format_regedit_last_key(&hklm32).as_deref(),
            Some(
                r"计算机\HKEY_LOCAL_MACHINE\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall\DemoX86"
            )
        );

        // 若调用方传入的 MachineX86 registry_path 尚未包含 WOW6432Node，应自动补全
        let hklm32_missing_wow = InstalledApp {
            key_name: "DemoX86Raw".into(),
            scope: Some(Scope::MachineX86),
            registry_path: r"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\DemoX86Raw"
                .into(),
            ..Default::default()
        };
        assert_eq!(
            format_regedit_last_key(&hklm32_missing_wow).as_deref(),
            Some(
                r"计算机\HKEY_LOCAL_MACHINE\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall\DemoX86Raw"
            )
        );

        let empty = InstalledApp::default();
        assert_eq!(format_regedit_last_key(&empty), None);
    }

    #[test]
    fn check_broken_entry_eligible_enforces_safety_rules() {
        let temp_dir = TempDirGuard::new("eligible");

        // 1. 非 BROKEN_UNINSTALLER 拒绝
        let normal = InstalledApp {
            name: "ValidApp".into(),
            uninstall_string: r"C:\Windows\notepad.exe".into(),
            flags: AppFlags::empty(),
            ..Default::default()
        };
        assert!(check_broken_entry_eligible(&normal).is_err());

        // 2. MSI 条目拒绝
        let msi = InstalledApp {
            name: "MsiApp".into(),
            is_msi: true,
            flags: AppFlags::WINDOWS_INSTALLER,
            ..Default::default()
        };
        assert!(check_broken_entry_eligible(&msi).is_err());

        // 3. 虽带 BROKEN_UNINSTALLER，但安装目录仍存在时必须拒绝
        let broken_with_dir = InstalledApp {
            name: "DirStillExists".into(),
            install_location: temp_dir.path.display().to_string(),
            uninstall_string: r"C:\Missing\uninst.exe".into(),
            flags: AppFlags::BROKEN_UNINSTALLER,
            ..Default::default()
        };
        assert!(check_broken_entry_eligible(&broken_with_dir).is_err());

        // 4. 带引号且存在时同样拒绝
        let broken_quoted_dir = InstalledApp {
            name: "QuotedDirExists".into(),
            install_location: format!("\"{}\"", temp_dir.path.display()),
            uninstall_string: r"C:\Missing\uninst.exe".into(),
            flags: AppFlags::BROKEN_UNINSTALLER,
            ..Default::default()
        };
        assert!(check_broken_entry_eligible(&broken_quoted_dir).is_err());

        // 5. BROKEN_UNINSTALLER 且 InstallLocation 为空 -> 允许
        let eligible_empty = InstalledApp {
            name: "BrokenEmptyLoc".into(),
            install_location: "   ".into(),
            uninstall_string: r"C:\Missing\uninst.exe".into(),
            flags: AppFlags::BROKEN_UNINSTALLER,
            ..Default::default()
        };
        assert!(check_broken_entry_eligible(&eligible_empty).is_ok());

        // 6. BROKEN_UNINSTALLER 且 InstallLocation 在磁盘上不存在 -> 允许
        let missing_dir = temp_dir.path.join("does_not_exist");
        let eligible_missing = InstalledApp {
            name: "BrokenMissingLoc".into(),
            install_location: missing_dir.display().to_string(),
            uninstall_string: r"C:\Missing\uninst.exe".into(),
            flags: AppFlags::BROKEN_UNINSTALLER,
            ..Default::default()
        };
        assert!(check_broken_entry_eligible(&eligible_missing).is_ok());
    }

    #[test]
    fn remove_broken_entry_hkcu_backup_delete_and_reg_import_roundtrip() {
        let unique = format!(
            "case_{}_{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0)
        );
        let (guard, key) = TestRegGuard::create(&unique);
        key.set_string("DisplayName", "FastUninstaller 模拟失效软件")
            .expect("写入 DisplayName 失败");
        key.set_string("Publisher", "FastUninstaller Test Lab")
            .expect("写入 Publisher 失败");
        key.set_string("DisplayVersion", "1.2.3")
            .expect("写入 DisplayVersion 失败");
        key.set_string(
            "UninstallString",
            r#""C:\NonExistent_FastUninstaller_Dir\uninstall.exe" /S"#,
        )
        .expect("写入 UninstallString 失败");
        key.set_u32("EstimatedSize", 2048)
            .expect("写入 EstimatedSize 失败");
        let nested = key.create("SubMeta").expect("创建嵌套测试子键失败");
        nested
            .set_string("Tag", "keep-in-backup")
            .expect("写入嵌套值失败");
        drop(nested);
        drop(key);

        let backup_dir = TempDirGuard::new("hkcu_backup");
        let app = InstalledApp {
            key_name: unique.clone(),
            scope: Some(Scope::User),
            registry_path: guard.full_hkcu_path(),
            name: "FastUninstaller 模拟失效软件".into(),
            publisher: "FastUninstaller Test Lab".into(),
            version: "1.2.3".into(),
            install_location: backup_dir
                .path
                .join("missing_install_dir")
                .display()
                .to_string(),
            uninstall_string: r#""C:\NonExistent_FastUninstaller_Dir\uninstall.exe" /S"#.into(),
            size_kb: 2048,
            flags: AppFlags::BROKEN_UNINSTALLER,
            ..Default::default()
        };

        // 1. dry_run 只演练，不生成备份文件也不删除注册表键
        let dry_report = remove_broken_entry(&app, Some(&backup_dir.path), true, None)
            .expect("dry_run 应当成功");
        assert!(dry_report.dry_run);
        assert!(!dry_report.deleted);
        assert!(!dry_report.backup_file.exists(), "dry_run 不应写出备份文件");
        assert!(
            CURRENT_USER.open(guard.rel_path()).is_ok(),
            "dry_run 不应删除测试键"
        );

        // 2. 正式执行：导出 .reg 备份 -> 删除测试键
        let report = remove_broken_entry(&app, Some(&backup_dir.path), false, None)
            .expect("正式清理 HKCU 测试失效键应当成功");
        assert!(!report.dry_run);
        assert!(report.deleted);
        assert!(report.backup_file.is_file(), "备份 .reg 文件应当存在");
        let meta = fs::metadata(&report.backup_file).expect("读取备份文件元信息失败");
        assert!(meta.len() > 0, "备份 .reg 文件不应为空");
        assert_eq!(
            report.backup_file.extension().and_then(|e| e.to_str()),
            Some("reg")
        );

        // 确认测试子键已消失，但父键未被级联删除
        assert!(
            CURRENT_USER.open(guard.rel_path()).is_err(),
            "删除后测试子键应当已消失"
        );
        assert!(
            CURRENT_USER.open(TEST_REG_ROOT).is_ok(),
            "绝不能向上级联删除测试父键"
        );

        // 3. 使用 reg.exe import <backup.reg> 还原并验证所有值完整恢复
        let import_out = Command::new("reg.exe")
            .arg("import")
            .arg(&report.backup_file)
            .creation_flags(CREATE_NO_WINDOW)
            .output()
            .expect("执行 reg.exe import 失败");
        assert!(
            import_out.status.success(),
            "reg.exe import 还原失败：stdout={}, stderr={}",
            String::from_utf8_lossy(&import_out.stdout),
            String::from_utf8_lossy(&import_out.stderr)
        );

        let restored = CURRENT_USER
            .open(guard.rel_path())
            .expect("reg.exe import 后测试键应当完全恢复");
        assert_eq!(
            restored.get_string("DisplayName").as_deref(),
            Ok("FastUninstaller 模拟失效软件")
        );
        assert_eq!(
            restored.get_string("Publisher").as_deref(),
            Ok("FastUninstaller Test Lab")
        );
        assert_eq!(
            restored.get_string("DisplayVersion").as_deref(),
            Ok("1.2.3")
        );
        assert_eq!(
            restored.get_string("UninstallString").as_deref(),
            Ok(r#""C:\NonExistent_FastUninstaller_Dir\uninstall.exe" /S"#)
        );
        assert_eq!(restored.get_u32("EstimatedSize"), Ok(2048));
        let restored_nested = restored
            .open("SubMeta")
            .expect("嵌套子键也应当随 .reg 恢复");
        assert_eq!(
            restored_nested.get_string("Tag").as_deref(),
            Ok("keep-in-backup")
        );
    }

    #[test]
    fn remove_broken_entry_hklm_without_client_requires_elevation() {
        let hklm_app = InstalledApp {
            key_name: "DemoMissingHklm".into(),
            scope: Some(Scope::MachineX64),
            registry_path: Scope::MachineX64.registry_path("DemoMissingHklm"),
            name: "Demo Missing HKLM".into(),
            uninstall_string: r"C:\NonExistent_Dir\uninst.exe".into(),
            flags: AppFlags::BROKEN_UNINSTALLER,
            ..Default::default()
        };

        let temp_dir = TempDirGuard::new("hklm_no_client");
        // dry_run=true 且 client=None 允许本地演练预览
        let dry = remove_broken_entry(&hklm_app, Some(&temp_dir.path), true, None)
            .expect("dry_run 预览 HKLM 应当成功");
        assert!(dry.dry_run);
        assert!(!dry.deleted);

        // dry_run=false 且 client=None 必须明确返回 ElevationRequired
        let err = remove_broken_entry(&hklm_app, Some(&temp_dir.path), false, None)
            .expect_err("无提权客户端执行真实删除 HKLM 应当拒绝");
        assert!(matches!(err, BrokenEntryError::ElevationRequired));
    }

    #[test]
    fn remove_broken_entry_hklm_wow6432_uses_elevated_ipc_and_maps_cancel() {
        use std::time::Duration;

        use crate::ipc::client::server_verify_handshake;
        use crate::ipc::pipe::{NamedPipeServer, PipeStream, random_hex_128};
        use crate::ipc::protocol::{
            PROTOCOL_VERSION, RequestEnvelope, ResponseEnvelope, UserContext, read_frame,
            write_frame,
        };

        let ctx = UserContext::capture_current().expect("采集用户上下文失败");
        let rand = random_hex_128().expect("生成随机后缀失败");
        let pipe_name = format!(
            r"\\.\pipe\FastUninstallerTest_broken_{}_{}",
            std::process::id(),
            rand
        );
        let token = random_hex_128().expect("生成令牌失败");

        let mut server = NamedPipeServer::create(&pipe_name, &ctx.user_sid).expect("创建管道失败");
        let server_token = token.clone();
        let server_thread = std::thread::spawn(move || {
            let mut pipe = server
                .accept(Some(std::process::id()), Duration::from_secs(5))
                .expect("服务端接收连接失败");
            server_verify_handshake(&mut pipe, &server_token, Duration::from_secs(5))
                .expect("握手失败");

            let req: RequestEnvelope = read_frame(&mut pipe).expect("读取请求失败");
            assert_eq!(
                req.payload,
                Request::DeleteRegistryKey {
                    hive: RegistryHive::Hklm,
                    view: RegistryView::Wow6432,
                    path:
                        r"SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall\DemoX86"
                            .to_owned(),
                    dry_run: true,
                }
            );
            write_frame(
                &mut pipe,
                &ResponseEnvelope {
                    version: PROTOCOL_VERSION,
                    id: req.id,
                    payload: Response::DeleteRegistryKeyResult {
                        deleted: false,
                        dry_run: true,
                        message: "[演练模式] 将删除 32 位视图注册表键".to_owned(),
                    },
                },
            )
            .expect("发送响应失败");

            let shutdown_req: RequestEnvelope = read_frame(&mut pipe).expect("读取关闭请求失败");
            write_frame(
                &mut pipe,
                &ResponseEnvelope {
                    version: PROTOCOL_VERSION,
                    id: shutdown_req.id,
                    payload: Response::Ack,
                },
            )
            .expect("发送关闭确认失败");
        });

        let mut pipe =
            PipeStream::connect(&pipe_name, Duration::from_secs(5)).expect("连接管道失败");
        write_frame(
            &mut pipe,
            &RequestEnvelope {
                version: PROTOCOL_VERSION,
                id: 1,
                user_ctx: ctx,
                payload: Request::Handshake { token },
            },
        )
        .expect("发送握手失败");
        let _ack: ResponseEnvelope = read_frame(&mut pipe).expect("读取握手 Ack 失败");

        let client = ElevatedClient::new();
        client.install_test_session(pipe);

        let app = InstalledApp {
            key_name: "DemoX86".into(),
            scope: Some(Scope::MachineX86),
            registry_path: Scope::MachineX86.registry_path("DemoX86"),
            name: "Demo X86".into(),
            uninstall_string: r"C:\NonExistent\uninst.exe".into(),
            flags: AppFlags::BROKEN_UNINSTALLER,
            ..Default::default()
        };
        let temp_dir = TempDirGuard::new("hklm_ipc");
        let report = remove_broken_entry(&app, Some(&temp_dir.path), true, Some(&client))
            .expect("HKLM 32 位演练应当成功");
        assert!(report.dry_run);
        assert!(!report.deleted);
        assert!(report.message.contains("32 位视图"));
        assert!(matches!(
            map_ipc_error(IpcError::ElevationCancelled),
            BrokenEntryError::ElevationCancelled
        ));
        assert_eq!(
            BrokenEntryError::ElevationCancelled.to_string(),
            "已取消提权"
        );

        client.shutdown().expect("关闭测试会话失败");
        server_thread.join().expect("服务端线程异常");
    }

    #[test]
    fn remove_broken_entry_rejects_protected_container_key() {
        let protected = InstalledApp {
            key_name: "Uninstall".into(),
            scope: Some(Scope::User),
            registry_path: r"HKCU\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall".into(),
            name: "Protected Container".into(),
            uninstall_string: r"C:\NonExistent\uninst.exe".into(),
            flags: AppFlags::BROKEN_UNINSTALLER,
            ..Default::default()
        };
        let temp_dir = TempDirGuard::new("protected");
        let err = remove_broken_entry(&protected, Some(&temp_dir.path), true, None)
            .expect_err("受保护容器键应当被拒绝");
        assert!(matches!(err, BrokenEntryError::InvalidRegistryPath(_)));
    }
}
