//! Windows 任务计划程序（Task Scheduler 2.0 COM）残留扫描、XML 备份、删除与精确还原模块。
//!
//! - 通过 `ITaskService` 递归枚举全部 `ITaskFolder`（含 `TASK_ENUM_HIDDEN` 隐藏任务）；
//! - 检查 `IExecAction` 的 `Path`、`Arguments` 与 `WorkingDirectory` 是否指向被卸载软件独占目录；
//! - 删除前导出任务完整 XML（`IRegisteredTask::Xml`），还原时通过 `ITaskFolder::RegisterTask`
//!   按原 XML 与登录类型精确重建。

use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use windows::Win32::Foundation::{E_ACCESSDENIED, ERROR_ALREADY_EXISTS, ERROR_FILE_NOT_FOUND};
use windows::Win32::System::Com::{CLSCTX_INPROC_SERVER, CoCreateInstance};
use windows::Win32::System::TaskScheduler::{
    IExecAction, IRegisteredTask, ITaskFolder, ITaskService, TASK_ACTION_EXEC, TASK_CREATE,
    TASK_CREATE_OR_UPDATE, TASK_ENUM_HIDDEN, TASK_LOGON_GROUP, TASK_LOGON_INTERACTIVE_TOKEN,
    TASK_LOGON_INTERACTIVE_TOKEN_OR_PASSWORD, TASK_LOGON_NONE, TASK_LOGON_PASSWORD, TASK_LOGON_S4U,
    TASK_LOGON_SERVICE_ACCOUNT, TASK_LOGON_TYPE, TaskScheduler,
};
use windows::Win32::System::Variant::VARIANT;
use windows::core::{BSTR, Interface};

use crate::ipc::client::ElevatedClient;
use crate::ipc::protocol::{Request, Response};
use crate::model::{Evidence, InstalledApp, LeftoverItem, LeftoverKind, LeftoverLocation};
use crate::quarantine::QuarantineError;
use crate::quarantine::tx::ConflictPolicy;
use crate::uninstall::expand_env;

use super::com_util::{ComApartmentGuard, bstr_to_string, variant_i32};
use super::{
    MatchTerms, ScanContext, is_path_equal_or_under, is_unsafe_substring_anchor,
    make_leftover_item, normalize_path, text_references_dir,
};

/// 最大递归任务目录数与任务数保护上限。
const MAX_TASK_FOLDERS: usize = 2_000;
const MAX_TASKS_SCANNED: usize = 10_000;

/// 单次计划任务扫描结果。
#[derive(Debug, Default)]
pub(crate) struct TaskScanOutput {
    pub items: Vec<LeftoverItem>,
    pub skipped_reasons: Vec<String>,
}

/// 隔离区中保存的计划任务备份快照（`.task.json`）。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TaskBackupSnapshot {
    /// 任务完整路径（例如 `\Vendor\MyTask`）。
    pub task_path: String,
    /// 所属目录路径（例如 `\Vendor` 或 `\`）。
    pub folder_path: String,
    /// 任务名称（不含目录路径）。
    pub task_name: String,
    /// `IRegisteredTask::Xml` 导出的完整 UTF-8 XML 文本。
    pub xml: String,
}

/// 计划任务还原结果。
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum TaskRestoreOutcome {
    Restored { method: String },
    Skipped { reason: String },
    Conflict { target: String, detail: String },
}

/// 拆分并规范化计划任务完整路径为 `(folder_path, task_name)`。
///
/// 严格拒绝空路径、`\0` 以及包含 `.` / `..` 路径穿越段或多余空段的输入。
pub fn split_task_path(task_path: &str) -> Result<(String, String), QuarantineError> {
    let trimmed = task_path.trim().replace('/', "\\");
    if trimmed.is_empty() || trimmed == "\\" || trimmed.contains('\0') {
        return Err(QuarantineError::InvalidArgument(format!(
            "非法的计划任务路径：{task_path}"
        )));
    }
    let stripped = trimmed.trim_start_matches('\\');
    if stripped.is_empty() || stripped.ends_with('\\') {
        return Err(QuarantineError::InvalidArgument(format!(
            "非法的计划任务路径：{task_path}"
        )));
    }
    let segments: Vec<&str> = stripped.split('\\').collect();
    if segments
        .iter()
        .any(|s| s.trim().is_empty() || *s == "." || *s == "..")
    {
        return Err(QuarantineError::InvalidArgument(format!(
            "计划任务路径包含非法或穿越片段：{task_path}"
        )));
    }
    let name = segments.last().copied().unwrap_or_default().to_owned();
    let folder = if segments.len() == 1 {
        "\\".to_owned()
    } else {
        format!("\\{}", segments[..segments.len() - 1].join("\\"))
    };
    Ok((folder, name))
}

/// 判断规范化后的计划任务目录是否属于 Windows 受保护系统任务命名空间（`\Microsoft\Windows`、`\Microsoft\Windows Defender`、`\Microsoft\WindowsUpdate` 等及其所有子目录）。
pub fn is_protected_system_task_folder(norm_folder: &str) -> bool {
    let lower = norm_folder.trim().to_ascii_lowercase();
    const PROTECTED_PREFIXES: &[&str] = &[
        r"\microsoft\windows",
        r"\microsoft\windows defender",
        r"\microsoft\windowsupdate",
        r"\microsoft\windows media sharing",
    ];
    PROTECTED_PREFIXES
        .iter()
        .any(|p| lower == *p || lower.starts_with(&format!(r"{p}\")))
}

/// 判断单条 `Exec` 动作（`Path`、`Arguments`、`WorkingDirectory`）是否指向目标安装目录。
pub fn match_exec_action_against_install_dir(
    exec_path: &str,
    arguments: &str,
    working_dir: &str,
    install_dir: &Path,
) -> Option<String> {
    if is_unsafe_substring_anchor(install_dir) {
        return None;
    }

    let exec_trimmed = exec_path.trim();
    if !exec_trimmed.is_empty() {
        if let Some(norm_exec) = normalize_path(exec_trimmed)
            && is_path_equal_or_under(&norm_exec, install_dir)
        {
            return Some(norm_exec.display().to_string());
        }
        if text_references_dir(exec_trimmed, install_dir) {
            return Some(expand_env(exec_trimmed));
        }
    }

    let wd_trimmed = working_dir.trim();
    if !wd_trimmed.is_empty()
        && let Some(norm_wd) = normalize_path(wd_trimmed)
        && is_path_equal_or_under(&norm_wd, install_dir)
    {
        return Some(norm_wd.display().to_string());
    }

    let args_trimmed = arguments.trim();
    if !args_trimmed.is_empty() && text_references_dir(args_trimmed, install_dir) {
        let label = if exec_trimmed.is_empty() {
            expand_env(args_trimmed)
        } else {
            format!("{} {}", expand_env(exec_trimmed), expand_env(args_trimmed))
        };
        return Some(label);
    }

    None
}

/// 从任务 XML 中解析 `<Exec>` 动作 `(Command, Arguments, WorkingDirectory)` 三元组列表（纯函数）。
pub fn parse_exec_actions_from_task_xml(xml: &str) -> Vec<(String, String, String)> {
    let Ok(doc) = roxmltree::Document::parse(xml) else {
        return Vec::new();
    };
    let mut actions = Vec::new();
    for node in doc.descendants() {
        if node.tag_name().name().eq_ignore_ascii_case("Exec") {
            let mut cmd = String::new();
            let mut args = String::new();
            let mut wd = String::new();
            for child in node.children().filter(|c| c.is_element()) {
                let tag = child.tag_name().name();
                let txt = child.text().unwrap_or_default().trim().to_owned();
                if tag.eq_ignore_ascii_case("Command") {
                    cmd = txt;
                } else if tag.eq_ignore_ascii_case("Arguments") {
                    args = txt;
                } else if tag.eq_ignore_ascii_case("WorkingDirectory") {
                    wd = txt;
                }
            }
            actions.push((cmd, args, wd));
        }
    }
    actions
}

/// 从任务 XML 中解析 `<LogonType>`，用于精确重新注册任务。
pub(crate) fn extract_logon_type_from_xml(xml: &str) -> TASK_LOGON_TYPE {
    let Ok(doc) = roxmltree::Document::parse(xml) else {
        return TASK_LOGON_NONE;
    };
    let mut has_user_id = false;
    for node in doc.descendants() {
        let name = node.tag_name().name();
        if name.eq_ignore_ascii_case("LogonType") {
            let val = node.text().unwrap_or_default().trim();
            return match val {
                "Password" => TASK_LOGON_PASSWORD,
                "S4U" => TASK_LOGON_S4U,
                "InteractiveToken" => TASK_LOGON_INTERACTIVE_TOKEN,
                "Group" => TASK_LOGON_GROUP,
                "ServiceAccount" => TASK_LOGON_SERVICE_ACCOUNT,
                "InteractiveTokenOrPassword" => TASK_LOGON_INTERACTIVE_TOKEN_OR_PASSWORD,
                _ => TASK_LOGON_NONE,
            };
        }
        if name.eq_ignore_ascii_case("UserId") && !node.text().unwrap_or_default().trim().is_empty()
        {
            has_user_id = true;
        }
    }
    if has_user_id {
        TASK_LOGON_INTERACTIVE_TOKEN
    } else {
        TASK_LOGON_NONE
    }
}

/// 只读扫描 Task Scheduler 2.0 中所有指向目标软件安装目录的计划任务。
pub(crate) fn scan_tasks(
    _app: &InstalledApp,
    terms: &MatchTerms,
    ctx: &ScanContext,
) -> TaskScanOutput {
    let mut output = TaskScanOutput::default();
    if !ctx.scan_system_objects {
        return output;
    }

    let Some(ref install_dir) = terms.normalized_install_location else {
        return output;
    };
    if is_unsafe_substring_anchor(install_dir) {
        return output;
    }

    match scan_tasks_com(install_dir) {
        Ok(items) => output.items = items,
        Err(msg) => output.skipped_reasons.push(msg),
    }
    output
}

pub(crate) fn connect_task_service() -> Result<(ComApartmentGuard, ITaskService), String> {
    let guard = ComApartmentGuard::init_sta()?;
    // SAFETY: 当前线程已初始化 COM 套间，`TaskScheduler` CLSID 为系统内置组件，返回接口自动 `Release`。
    let service: ITaskService =
        unsafe { CoCreateInstance(&TaskScheduler, None, CLSCTX_INPROC_SERVER) }
            .map_err(|e| format!("创建 TaskScheduler COM 对象失败：{e}"))?;

    let empty = VARIANT::default();
    // SAFETY: 传入 4 个空 `VT_EMPTY` 参数连接本地 Task Scheduler 服务。
    unsafe { service.Connect(&empty, &empty, &empty, &empty) }
        .map_err(|e| format!("连接本地任务计划程序服务失败：{e}"))?;

    Ok((guard, service))
}

fn scan_tasks_com(install_dir: &Path) -> Result<Vec<LeftoverItem>, String> {
    let (_com, service) = connect_task_service()?;
    let root_bstr = BSTR::from("\\");
    // SAFETY: `service` 已连接成功，`root_bstr` 为有效 `BSTR`。
    let root: ITaskFolder = unsafe { service.GetFolder(&root_bstr) }
        .map_err(|e| format!("获取计划任务根目录失败：{e}"))?;

    let mut stack = vec![root];
    let mut folders_visited = 0usize;
    let mut tasks_visited = 0usize;
    let mut items = Vec::new();

    while let Some(folder) = stack.pop() {
        folders_visited += 1;
        if folders_visited > MAX_TASK_FOLDERS || tasks_visited >= MAX_TASKS_SCANNED {
            break;
        }

        // 1) 枚举当前目录下的任务（含隐藏任务）
        // SAFETY: `TASK_ENUM_HIDDEN` 为合法枚举标志。
        if let Ok(tasks) = unsafe { folder.GetTasks(TASK_ENUM_HIDDEN.0) }
            && let Ok(count) = unsafe { tasks.Count() }
        {
            for idx in 1..=count {
                if tasks_visited >= MAX_TASKS_SCANNED {
                    break;
                }
                tasks_visited += 1;
                let var_idx = variant_i32(idx);
                // SAFETY: 1-based 索引 `idx` 在 `1..=count` 范围内有效。
                let Ok(task) = (unsafe { tasks.get_Item(&var_idx) }) else {
                    continue;
                };
                if let Some(item) = inspect_registered_task(&task, install_dir) {
                    items.push(item);
                }
            }
        }

        // 2) 枚举子目录并压栈递归
        // SAFETY: 获取当前任务文件夹的子文件夹集合。
        if let Ok(subfolders) = unsafe { folder.GetFolders(0) }
            && let Ok(fcount) = unsafe { subfolders.Count() }
        {
            for idx in 1..=fcount {
                let var_idx = variant_i32(idx);
                // SAFETY: 1-based 索引 `idx` 在 `1..=fcount` 范围内有效。
                if let Ok(sub) = unsafe { subfolders.get_Item(&var_idx) } {
                    stack.push(sub);
                }
            }
        }
    }

    Ok(items)
}

fn inspect_registered_task(task: &IRegisteredTask, install_dir: &Path) -> Option<LeftoverItem> {
    // SAFETY: 读取只读 COM 属性 `Path`。
    let task_path = bstr_to_string(&unsafe { task.Path() }.ok()?);
    if task_path.trim().is_empty() {
        return None;
    }

    let mut matched_summary: Option<String> = None;

    // 优先通过结构化 COM 接口读取 IExecAction
    // SAFETY: 读取只读 COM 属性 `Definition` -> `Actions`。
    let mut action_count = 0i32;
    if let Ok(def) = unsafe { task.Definition() }
        && let Ok(actions) = unsafe { def.Actions() }
        && unsafe { actions.Count(&mut action_count) }.is_ok()
    {
        for idx in 1..=action_count {
            // SAFETY: `IActionCollection::get_Item` 使用 1-based 索引。
            let Ok(action) = (unsafe { actions.get_Item(idx) }) else {
                continue;
            };
            let mut action_type = TASK_ACTION_EXEC;
            // SAFETY: `action_type` 为栈上可写变量。
            if unsafe { action.Type(&mut action_type) }.is_err() || action_type != TASK_ACTION_EXEC
            {
                continue;
            }
            let Ok(exec) = action.cast::<IExecAction>() else {
                continue;
            };
            let mut path_bstr = BSTR::default();
            let mut args_bstr = BSTR::default();
            let mut wd_bstr = BSTR::default();
            // SAFETY: 传入有效栈上 `BSTR` 接收缓冲区。
            let _ = unsafe { exec.Path(&mut path_bstr) };
            // SAFETY: 同上。
            let _ = unsafe { exec.Arguments(&mut args_bstr) };
            // SAFETY: 同上。
            let _ = unsafe { exec.WorkingDirectory(&mut wd_bstr) };

            if let Some(hit) = match_exec_action_against_install_dir(
                &bstr_to_string(&path_bstr),
                &bstr_to_string(&args_bstr),
                &bstr_to_string(&wd_bstr),
                install_dir,
            ) {
                matched_summary = Some(hit);
                break;
            }
        }
    }

    // 兜底：若部分受保护任务读取 Definition 受限但 Xml 可读，解析 Xml 中的 <Exec>
    // SAFETY: 读取已枚举出的只读计划任务 `IRegisteredTask::Xml` 属性，成功返回的 `BSTR` 交由 `bstr_to_string` 转换并自动释放。
    if matched_summary.is_none()
        && let Ok(xml_bstr) = unsafe { task.Xml() }
    {
        let xml = bstr_to_string(&xml_bstr);
        for (cmd, args, wd) in parse_exec_actions_from_task_xml(&xml) {
            if let Some(hit) = match_exec_action_against_install_dir(&cmd, &args, &wd, install_dir)
            {
                matched_summary = Some(hit);
                break;
            }
        }
    }

    let exec_hit = matched_summary?;
    Some(make_leftover_item(
        LeftoverKind::ScheduledTask,
        LeftoverLocation::ScheduledTask {
            task_path: task_path.clone(),
            action_summary: exec_hit.clone(),
        },
        0,
        vec![Evidence::ScheduledTaskExecInInstallDir {
            task_path,
            exec_path: exec_hit,
        }],
    ))
}

/// 备份任务完整 XML 并从 Task Scheduler 删除任务（无权限时按需经 Worker 执行）。
pub(crate) fn backup_and_delete_task(
    task_path: &str,
    backup_dir: &Path,
    stem: &str,
    should_backup: bool,
    client: Option<&ElevatedClient>,
) -> Result<Option<PathBuf>, QuarantineError> {
    let (folder_path, task_name) = split_task_path(task_path)?;

    match backup_and_delete_task_local(task_path, should_backup) {
        Ok(opt_xml) => write_task_snapshot_opt(
            backup_dir,
            stem,
            task_path,
            &folder_path,
            &task_name,
            opt_xml,
        ),
        Err(QuarantineError::AccessDenied { .. }) => {
            let Some(c) = client else {
                return Err(QuarantineError::ElevationRequired(format!(
                    "删除计划任务 \"{task_path}\" 需要管理员权限"
                )));
            };
            let resp = c
                .call(Request::BackupAndDeleteTask {
                    task_path: task_path.to_owned(),
                    dry_run: false,
                })
                .map_err(crate::quarantine::map_ipc_err)?;
            match resp {
                Response::TaskOpResult {
                    succeeded: true,
                    task_xml,
                    ..
                } => write_task_snapshot_opt(
                    backup_dir,
                    stem,
                    task_path,
                    &folder_path,
                    &task_name,
                    if should_backup { task_xml } else { None },
                ),
                Response::TaskOpResult { message, .. } => Err(QuarantineError::Win32 {
                    context: "Worker BackupAndDeleteTask",
                    code: 5,
                    message,
                }),
                other => Err(QuarantineError::Win32 {
                    context: "Worker BackupAndDeleteTask",
                    code: 0,
                    message: format!("非预期计划任务 IPC 响应：{other:?}"),
                }),
            }
        }
        Err(err) => Err(err),
    }
}

fn write_task_snapshot_opt(
    backup_dir: &Path,
    stem: &str,
    task_path: &str,
    folder_path: &str,
    task_name: &str,
    opt_xml: Option<String>,
) -> Result<Option<PathBuf>, QuarantineError> {
    let Some(xml) = opt_xml else {
        return Ok(None);
    };
    std::fs::create_dir_all(crate::quarantine::to_win32_long_path(backup_dir))?;
    let snap = TaskBackupSnapshot {
        task_path: task_path.to_owned(),
        folder_path: folder_path.to_owned(),
        task_name: task_name.to_owned(),
        xml,
    };
    let snap_path = backup_dir.join(format!("{stem}.task.json"));
    std::fs::write(
        crate::quarantine::to_win32_long_path(&snap_path),
        serde_json::to_vec_pretty(&snap)?,
    )?;
    Ok(Some(snap_path))
}

/// 本地导出指定任务 XML 并删除该计划任务；若任务已不存在返回 `Ok(None)`。
pub fn backup_and_delete_task_local(
    task_path: &str,
    export_xml: bool,
) -> Result<Option<String>, QuarantineError> {
    let (folder_path, task_name) = split_task_path(task_path)?;
    let (_com, service) = connect_task_service().map_err(|e| QuarantineError::Win32 {
        context: "ITaskService::Connect",
        code: 0,
        message: e,
    })?;

    let folder_bstr = BSTR::from(folder_path.as_str());
    // SAFETY: `service` 已连接，打开目标计划任务文件夹。
    let folder = match unsafe { service.GetFolder(&folder_bstr) } {
        Ok(f) => f,
        Err(err) if is_task_not_found_hr(err.code().0 as u32) => return Ok(None),
        Err(err) if is_access_denied_hr(err.code().0 as u32) => {
            return Err(QuarantineError::AccessDenied {
                path: task_path.into(),
                message: err.message(),
            });
        }
        Err(err) => {
            return Err(QuarantineError::from_win32_error(
                "ITaskService::GetFolder",
                err,
            ));
        }
    };

    let name_bstr = BSTR::from(task_name.as_str());
    let xml = if export_xml {
        // SAFETY: 读取目标任务对象以导出完整 XML。
        match unsafe { folder.GetTask(&name_bstr) } {
            Ok(task) => {
                // SAFETY: 读取 `IRegisteredTask::Xml`。
                let xml_bstr = unsafe { task.Xml() }
                    .map_err(|e| QuarantineError::from_win32_error("IRegisteredTask::Xml", e))?;
                Some(bstr_to_string(&xml_bstr))
            }
            Err(err) if is_task_not_found_hr(err.code().0 as u32) => return Ok(None),
            Err(err) if is_access_denied_hr(err.code().0 as u32) => {
                return Err(QuarantineError::AccessDenied {
                    path: task_path.into(),
                    message: err.message(),
                });
            }
            Err(err) => {
                return Err(QuarantineError::from_win32_error(
                    "ITaskFolder::GetTask",
                    err,
                ));
            }
        }
    } else {
        None
    };

    // SAFETY: 删除目标计划任务。
    match unsafe { folder.DeleteTask(&name_bstr, 0) } {
        Ok(()) => Ok(xml),
        Err(err) if is_task_not_found_hr(err.code().0 as u32) => Ok(None),
        Err(err) if is_access_denied_hr(err.code().0 as u32) => {
            Err(QuarantineError::AccessDenied {
                path: task_path.into(),
                message: err.message(),
            })
        }
        Err(err) => Err(QuarantineError::from_win32_error(
            "ITaskFolder::DeleteTask",
            err,
        )),
    }
}

/// 检查计划任务当前是否已存在（用于还原前冲突检测）。
pub fn check_task_exists_local(task_path: &str) -> Result<bool, QuarantineError> {
    let (folder_path, task_name) = split_task_path(task_path)?;
    let (_com, service) = connect_task_service().map_err(|e| QuarantineError::Win32 {
        context: "ITaskService::Connect",
        code: 0,
        message: e,
    })?;
    let folder_bstr = BSTR::from(folder_path.as_str());
    // SAFETY: 只读打开任务目录。
    let folder = match unsafe { service.GetFolder(&folder_bstr) } {
        Ok(f) => f,
        Err(err) if is_task_not_found_hr(err.code().0 as u32) => return Ok(false),
        Err(err) => {
            return Err(QuarantineError::from_win32_error(
                "ITaskService::GetFolder",
                err,
            ));
        }
    };
    let name_bstr = BSTR::from(task_name.as_str());
    // SAFETY: 只读探测任务是否存在。
    match unsafe { folder.GetTask(&name_bstr) } {
        Ok(_) => Ok(true),
        Err(err) if is_task_not_found_hr(err.code().0 as u32) => Ok(false),
        Err(err) => Err(QuarantineError::from_win32_error(
            "ITaskFolder::GetTask",
            err,
        )),
    }
}

/// 从隔离区 `.task.json` 快照还原计划任务（通过 `RegisterTask` 原 XML 重新注册）。
pub(crate) fn restore_task_from_snapshot(
    snapshot_path: &Path,
    conflict_policy: ConflictPolicy,
    client: Option<&ElevatedClient>,
) -> Result<TaskRestoreOutcome, QuarantineError> {
    let bytes = std::fs::read(crate::quarantine::to_win32_long_path(snapshot_path))?;
    let snap: TaskBackupSnapshot = serde_json::from_slice(&bytes)?;

    let exists = check_task_exists_local(&snap.task_path).unwrap_or(false);
    if exists {
        match conflict_policy {
            ConflictPolicy::Skip => {
                return Ok(TaskRestoreOutcome::Skipped {
                    reason: format!("计划任务 {} 已存在，按跳过策略保留现有任务", snap.task_path),
                });
            }
            ConflictPolicy::Ask => {
                return Ok(TaskRestoreOutcome::Conflict {
                    target: snap.task_path,
                    detail: "目标计划任务已被重新创建，需要确认是否覆盖".to_owned(),
                });
            }
            ConflictPolicy::Overwrite => {}
        }
    }

    match restore_task_local(
        &snap.task_path,
        &snap.xml,
        conflict_policy == ConflictPolicy::Overwrite,
    ) {
        Ok(()) => Ok(TaskRestoreOutcome::Restored {
            method: "ITaskFolder::RegisterTask(原 XML 精确还原)".to_owned(),
        }),
        Err(QuarantineError::AccessDenied { .. }) => {
            let Some(c) = client else {
                return Err(QuarantineError::ElevationRequired(format!(
                    "重新注册计划任务 \"{}\" 需要管理员权限",
                    snap.task_path
                )));
            };
            let resp = c
                .call(Request::RestoreTask {
                    task_path: snap.task_path.clone(),
                    xml: snap.xml,
                    overwrite: conflict_policy == ConflictPolicy::Overwrite,
                    dry_run: false,
                })
                .map_err(crate::quarantine::map_ipc_err)?;
            match resp {
                Response::TaskOpResult {
                    succeeded: true,
                    message,
                    ..
                } => Ok(TaskRestoreOutcome::Restored {
                    method: format!("Worker RegisterTask（{message}）"),
                }),
                Response::TaskOpResult { message, .. } => Err(QuarantineError::Win32 {
                    context: "Worker RestoreTask",
                    code: 5,
                    message,
                }),
                other => Err(QuarantineError::Win32 {
                    context: "Worker RestoreTask",
                    code: 0,
                    message: format!("非预期计划任务还原 IPC 响应：{other:?}"),
                }),
            }
        }
        Err(err) => Err(err),
    }
}

/// 在本地进程内使用原 XML 通过 `RegisterTask` 恢复计划任务。
pub fn restore_task_local(
    task_path: &str,
    xml: &str,
    overwrite: bool,
) -> Result<(), QuarantineError> {
    let (folder_path, task_name) = split_task_path(task_path)?;
    let (_com, service) = connect_task_service().map_err(|e| QuarantineError::Win32 {
        context: "ITaskService::Connect",
        code: 0,
        message: e,
    })?;

    let folder = ensure_task_folder(&service, &folder_path)?;
    let name_bstr = BSTR::from(task_name.as_str());
    let xml_bstr = BSTR::from(xml);
    let empty = VARIANT::default();
    let logon_type = extract_logon_type_from_xml(xml);
    let flags = if overwrite {
        TASK_CREATE_OR_UPDATE.0
    } else {
        TASK_CREATE.0
    };

    // SAFETY: `folder` 为有效 `ITaskFolder`，传入原 XML 与解析出的登录类型重新注册任务。
    unsafe {
        folder.RegisterTask(
            &name_bstr, &xml_bstr, flags, &empty, &empty, logon_type, &empty,
        )
    }
    .map_err(|e| {
        if is_access_denied_hr(e.code().0 as u32) {
            QuarantineError::AccessDenied {
                path: task_path.into(),
                message: e.message(),
            }
        } else {
            QuarantineError::from_win32_error("ITaskFolder::RegisterTask", e)
        }
    })?;

    Ok(())
}

fn ensure_task_folder(
    service: &ITaskService,
    folder_path: &str,
) -> Result<ITaskFolder, QuarantineError> {
    let fb = BSTR::from(folder_path);
    // SAFETY: 尝试直接打开目标任务文件夹。
    if let Ok(existing) = unsafe { service.GetFolder(&fb) } {
        return Ok(existing);
    }

    let root_bstr = BSTR::from("\\");
    // SAFETY: 打开根文件夹，逐级创建缺失子文件夹。
    let mut cur = unsafe { service.GetFolder(&root_bstr) }
        .map_err(|e| QuarantineError::from_win32_error("ITaskService::GetFolder(\\)", e))?;

    for seg in folder_path
        .trim_matches('\\')
        .split('\\')
        .filter(|s| !s.is_empty())
    {
        let seg_b = BSTR::from(seg);
        // SAFETY: 若子文件夹存在则直接获取，否则创建。
        if let Ok(next) = unsafe { cur.GetFolder(&seg_b) } {
            cur = next;
            continue;
        }
        let empty = VARIANT::default();
        // SAFETY: 创建子目录，`empty` 为默认继承安全描述符。
        match unsafe { cur.CreateFolder(&seg_b, &empty) } {
            Ok(created) => cur = created,
            Err(err) if (err.code().0 as u32 & 0xFFFF) == ERROR_ALREADY_EXISTS.0 => {
                // SAFETY: 并发已存在时再次打开。
                cur = unsafe { cur.GetFolder(&seg_b) }
                    .map_err(|e| QuarantineError::from_win32_error("ITaskFolder::GetFolder", e))?;
            }
            Err(err) if is_access_denied_hr(err.code().0 as u32) => {
                return Err(QuarantineError::AccessDenied {
                    path: folder_path.into(),
                    message: err.message(),
                });
            }
            Err(err) => {
                return Err(QuarantineError::from_win32_error(
                    "ITaskFolder::CreateFolder",
                    err,
                ));
            }
        }
    }
    Ok(cur)
}

pub(crate) fn is_task_not_found_hr(hr: u32) -> bool {
    let low = hr & 0xFFFF;
    low == ERROR_FILE_NOT_FOUND.0 || low == windows::Win32::Foundation::ERROR_PATH_NOT_FOUND.0
}

pub(crate) fn is_access_denied_hr(hr: u32) -> bool {
    hr == E_ACCESSDENIED.0 as u32 || (hr & 0xFFFF) == 5
}

#[cfg(test)]
mod tests {
    use std::path::PathBuf;
    use std::time::Instant;

    use super::*;

    #[test]
    fn parses_task_xml_and_matches_exec_actions() {
        let sample_xml = r#"<?xml version="1.0" encoding="UTF-16"?>
<Task version="1.2" xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task">
  <Principals>
    <Principal id="Author">
      <UserId>S-1-5-18</UserId>
      <LogonType>ServiceAccount</LogonType>
    </Principal>
  </Principals>
  <Actions Context="Author">
    <Exec>
      <Command>"C:\Program Files\AcmeApp\updater.exe"</Command>
      <Arguments>--silent --dir="C:\Program Files\AcmeApp"</Arguments>
      <WorkingDirectory>C:\Program Files\AcmeApp\bin</WorkingDirectory>
    </Exec>
  </Actions>
</Task>"#;

        let actions = parse_exec_actions_from_task_xml(sample_xml);
        assert_eq!(actions.len(), 1);
        assert_eq!(actions[0].0, r#""C:\Program Files\AcmeApp\updater.exe""#);
        assert_eq!(
            extract_logon_type_from_xml(sample_xml),
            TASK_LOGON_SERVICE_ACCOUNT
        );

        let hit = match_exec_action_against_install_dir(
            &actions[0].0,
            &actions[0].1,
            &actions[0].2,
            &PathBuf::from(r"C:\Program Files\AcmeApp"),
        );
        assert!(hit.is_some());

        // 通过 Arguments 或 WorkingDirectory 也能命中
        assert!(
            match_exec_action_against_install_dir(
                r"C:\Windows\System32\cmd.exe",
                r#"/c "D:\Apps\DemoSuite\helper.bat""#,
                "",
                &PathBuf::from(r"D:\Apps\DemoSuite"),
            )
            .is_some()
        );
        assert!(
            match_exec_action_against_install_dir(
                r"C:\Windows\System32\conhost.exe",
                "",
                r"D:\Apps\DemoSuite\data",
                &PathBuf::from(r"D:\Apps\DemoSuite"),
            )
            .is_some()
        );
        assert!(
            match_exec_action_against_install_dir(
                r"C:\Program Files\OtherApp\app.exe",
                "",
                "",
                &PathBuf::from(r"D:\Apps\DemoSuite"),
            )
            .is_none()
        );
    }

    #[test]
    fn splits_task_path_correctly() {
        assert_eq!(
            split_task_path(r"\MyTask").unwrap(),
            ("\\".to_owned(), "MyTask".to_owned())
        );
        assert_eq!(
            split_task_path(r"\Vendor\Sub\Updater").unwrap(),
            (r"\Vendor\Sub".to_owned(), "Updater".to_owned())
        );
        assert!(split_task_path("").is_err());
        assert!(split_task_path("\\").is_err());
        assert!(split_task_path(r"\Vendor\..").is_err());
    }

    #[test]
    fn readonly_task_scheduler_scan_benchmark_never_modifies_host() {
        let app = InstalledApp {
            key_name: "NonExistentBenchTaskApp".into(),
            name: "NonExistentBenchTaskApp".into(),
            install_location: r"C:\__FastUninstaller_NonExistent_Bench_Task__".into(),
            ..Default::default()
        };
        let terms = crate::leftovers::match_terms(&app);
        let mut ctx = ScanContext::empty_for_test();
        ctx.scan_system_objects = true;

        let t0 = Instant::now();
        let out = scan_tasks(&app, &terms, &ctx);
        let elapsed = t0.elapsed();
        assert!(out.items.is_empty());
        println!(
            "[P2-2 基准] Task Scheduler 2.0 COM 递归扫描耗时：{:.2} ms（跳过原因：{:?}）",
            elapsed.as_secs_f64() * 1000.0,
            out.skipped_reasons
        );
    }
}
