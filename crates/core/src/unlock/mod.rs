//! 文件/目录占用探测与安全解除模块（P1-2 + P3-2）。
//!
//! - [`rm`]：通道 A —— 基于 Windows Restart Manager（`RmStartSession` / `RmRegisterResources` / `RmGetList` / `RmShutdown`），
//!   普通权限下即可毫秒级探测大部分占用进程与服务；
//! - [`handles`]：通道 B —— 基于 `NtQuerySystemInformation(SystemExtendedHandleInformation)` 与严格三级前置过滤的
//!   全局内核句柄探测（防阻塞同步命名管道死锁、150ms 超时与重启保护）；
//! - [`mmap`]：通道 C —— 基于 `EnumProcessModulesEx` 与 `VirtualQueryEx` + `GetMappedFileNameW`（经 `QueryDosDeviceW`
//!   映射表）检测已加载 DLL 与隐形内存映射文件占用；
//! - [`actions`]：硬编码系统关键进程/PPL 保护、远程关闭句柄、分级结束进程、重启后删除/重命名、重启资源管理器与 `unlock_then`；
//! - [`context_menu`]：Explorer 经典静态右键菜单（`HKCU\Software\Classes`）注册与移除；
//! - [`multi_select`]：Explorer 多选 250ms 命名互斥量 + 命名管道合并。

pub mod actions;
pub mod context_menu;
pub mod handles;
pub mod mmap;
pub mod multi_select;
pub mod rm;

use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::time::Instant;

use serde::{Deserialize, Serialize};

use crate::ipc::client::ElevatedClient;
use crate::ipc::protocol::{Request, Response, UserContext};
use crate::ipc::{IpcError, ScopedThreadPrivilege};
use crate::quarantine::reg_hive::is_current_process_elevated;
use crate::safety::{
    CoreWhitelist, KnownFoldersBlacklist, normalize_path, verify_path_against_guards,
};
use windows::Win32::Security::SE_DEBUG_NAME;

pub use actions::{
    CloseHandleOutcome, END_PROCESS_GRACEFUL_TIMEOUT, EndProcessOutcome, HandleCloseTarget,
    PostUnlockAction, ProcessEndTarget, ProcessSafetyInfo, RebootRenameOutcome,
    RestartExplorerOutcome, UnlockThenOutcome, UnlockThenRequest, close_handle, close_handle_local,
    close_handle_local_verified, close_handle_verified, close_handle_with_hint, delete_on_reboot,
    end_process, ensure_process_action_allowed, rename_on_reboot, restart_explorer, unlock_then,
    unlock_then_with_blacklist,
};
pub use context_menu::{
    CONTEXT_MENU_LABEL, CONTEXT_MENU_VERB, ContextMenuStatus, DEFAULT_CLASSES_ROOT,
    format_unlock_shell_command, format_unlock_shell_icon, query_explorer_context_menu_status,
    query_explorer_context_menu_status_at, register_explorer_context_menu,
    register_explorer_context_menu_at, remove_hkcu_test_subtree, unregister_explorer_context_menu,
    unregister_explorer_context_menu_at,
};
pub use handles::{
    HANDLE_QUERY_TIMEOUT, HandleMatch, HandleScanOptions, HandleScanResult, HandleScanStats,
    InaccessibleProcess, MAX_PROBE_WORKER_REBUILDS, TimedOutHandleRecord,
    detect_file_object_type_index, find_file_handle_lockers, find_file_handle_lockers_with_options,
    probe_file_object_type_index_uncached,
};
pub use mmap::{
    DevicePathMapper, MmapLockKind, MmapMatch, MmapScanResult, MmapScanStats, find_mmap_lockers,
};
pub use multi_select::{
    MULTI_SELECT_MERGE_WINDOW, MultiSelectPipeListener, MultiSelectWireMessage,
    PrimaryInstanceGuard, SingleInstanceRole, acquire_single_instance_role, coordinate_or_forward,
    decode_paths_wire_message, default_multi_select_names, encode_paths_wire_message,
    forward_paths_to_primary, merge_target_paths, normalize_target_path_buf,
};
pub use rm::{
    Locker, LockerAppType, MAX_RM_DIR_DEPTH, MAX_RM_FILES, ShutdownFailure, ShutdownReport,
    UnlockError, find_lockers, is_critical_system_process, is_system_explorer_process,
    shutdown_lockers,
};

/// 关键系统进程在界面上展示的统一不可操作提示原因。
pub const CRITICAL_PROCESS_UI_REASON: &str =
    "系统关键进程（禁止关闭句柄或结束进程），仅支持「重启后删除」";

/// 聚合视图中的占用类型分类。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum LockSourceKind {
    /// 通道 A：Restart Manager 检测到正在使用资源
    RestartManager,
    /// 通道 B：进程打开了目标文件/目录的磁盘内核句柄
    FileHandle {
        /// 原始句柄数值
        handle_value: u64,
        /// 句柄访问掩码
        granted_access: u32,
    },
    /// 通道 C1：目标作为 DLL/OCX/IME/EXE 模块被进程加载
    LoadedModule,
    /// 通道 C2：目标通过内存映射（Section）视图挂载进进程虚拟内存
    MemoryMapped,
}

impl LockSourceKind {
    /// 返回面向界面的简体中文类型名称。
    pub fn label(self) -> &'static str {
        match self {
            Self::RestartManager => "RM 检测",
            Self::FileHandle { .. } => "文件句柄",
            Self::LoadedModule => "已加载模块",
            Self::MemoryMapped => "内存映射",
        }
    }

    /// 返回是否为可单独关闭的内核文件句柄。
    pub fn is_file_handle(self) -> bool {
        matches!(self, Self::FileHandle { .. })
    }
}

/// 通道 B + C（句柄 + 模块 + 内存映射）深度探测聚合负载（供 IPC 传输）。
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeepProbeResult {
    /// 通道 B：全局句柄扫描结果
    pub handles: HandleScanResult,
    /// 通道 C：已加载模块与内存映射扫描结果
    pub mmap: MmapScanResult,
}

/// 供独立小窗口及主流程销毁结果页统一展示的单条占用记录。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UnifiedLockEntry {
    /// 界面行唯一稳定 ID
    pub entry_id: String,
    /// 进程 PID
    pub pid: u32,
    /// 进程创建时间（防止 PID 复用误操作）
    pub creation_time: u64,
    /// 进程名称
    pub process_name: String,
    /// 进程完整可执行路径（权限受限时可能为 `None`）
    pub exe_path: Option<String>,
    /// Restart Manager 识别的应用分类（未走 RM 或未知时为 `Unknown`）
    pub app_type: LockerAppType,
    /// 若为 Windows 服务则为服务短名
    pub service_short_name: Option<String>,
    /// 占用具体类型（RM / 文件句柄 / 已加载模块 / 内存映射）
    pub kind: LockSourceKind,
    /// 若为文件句柄，包含句柄数值
    pub handle_value: Option<u64>,
    /// 命中的用户选择目标路径
    pub matched_target: String,
    /// 实际被占用的具体文件或目录路径
    pub locked_file: String,
    /// 是否为受保护系统关键进程（`true` 时禁止关闭句柄与结束进程）
    pub is_critical_system: bool,
    /// 不可操作时的原因说明
    pub critical_reason: Option<String>,
}

/// 通道 A（普通权限 RM）与通道 B+C（提权深度探测）合并后的统一探测报告。
#[derive(Debug, Clone, Default)]
pub struct UnifiedProbeReport {
    /// 聚合去重后的占用记录列表
    pub entries: Vec<UnifiedLockEntry>,
    /// 无法完整检查的受保护进程（PPL/权限不足）
    pub inaccessible_processes: Vec<InaccessibleProcess>,
    /// 第 3 级超时跳过的磁盘句柄
    pub timed_out_handles: Vec<TimedOutHandleRecord>,
    /// 是否因超时重建达到上限而提前中止深度句柄扫描
    pub aborted_due_to_timeouts: bool,
    /// 句柄扫描统计
    pub handle_stats: Option<HandleScanStats>,
    /// 内存映射扫描统计
    pub mmap_stats: Option<MmapScanStats>,
    /// 是否已包含深度探测结果
    pub deep_scan_included: bool,
    /// 面向界面顶部横幅展示的诊断与降级提示
    pub warnings: Vec<String>,
    /// 总探测耗时（毫秒）
    pub elapsed_ms: u64,
}

/// 普通权限极速首屏探测：仅执行通道 A（Restart Manager）。
pub fn probe_fast_rm_lockers(paths: &[PathBuf]) -> Result<UnifiedProbeReport, UnlockError> {
    let start = Instant::now();
    let lockers = find_lockers(paths)?;
    let target_summary = format_target_summary(paths);

    let mut entries: Vec<UnifiedLockEntry> = lockers
        .into_iter()
        .map(|l| UnifiedLockEntry {
            entry_id: format!("rm:{}", l.pid),
            pid: l.pid,
            creation_time: l.creation_time,
            process_name: l.name,
            exe_path: l.exe_path,
            app_type: l.app_type,
            service_short_name: l.service_short_name,
            kind: LockSourceKind::RestartManager,
            handle_value: None,
            matched_target: target_summary.clone(),
            locked_file: target_summary.clone(),
            is_critical_system: l.is_critical_system,
            critical_reason: l
                .is_critical_system
                .then(|| CRITICAL_PROCESS_UI_REASON.to_owned()),
        })
        .collect();

    sort_unified_entries(&mut entries);

    Ok(UnifiedProbeReport {
        entries,
        deep_scan_included: false,
        elapsed_ms: u64::try_from(start.elapsed().as_millis()).unwrap_or(u64::MAX),
        ..Default::default()
    })
}

/// 本地直接执行深度探测（通道 B 全局句柄 + 通道 C 模块/内存映射）。
///
/// 一般在提权 Worker 内（已开启 `SeDebugPrivilege`）调用，或由已经提权的进程及测试直接调用。
pub fn probe_deep_local(
    paths: &[PathBuf],
    skip_pids: &[u32],
) -> Result<DeepProbeResult, UnlockError> {
    let handles = find_file_handle_lockers(paths, skip_pids)?;
    let mmap = find_mmap_lockers(paths, skip_pids)?;
    Ok(DeepProbeResult { handles, mmap })
}

/// 执行深度探测：若当前进程已提权则在本地运行；否则通过 [`ElevatedClient`] 委托提权 Worker 执行。
pub fn probe_deep_via_worker_or_local(
    paths: &[PathBuf],
    client: Option<&ElevatedClient>,
) -> Result<DeepProbeResult, UnlockError> {
    let self_pid = std::process::id();
    if is_current_process_elevated() {
        return probe_deep_local(paths, &[self_pid]);
    }
    let Some(c) = client else {
        return Err(UnlockError::ElevationRequired(
            "深度扫描系统全部文件句柄与内存映射需要管理员权限".to_owned(),
        ));
    };

    let path_strings: Vec<String> = paths.iter().map(|p| p.display().to_string()).collect();
    let resp = c
        .call(Request::UnlockDeepProbe {
            paths: path_strings,
            skip_pids: vec![self_pid],
        })
        .map_err(|e| match e {
            IpcError::ElevationCancelled => UnlockError::ElevationCancelled,
            other => UnlockError::Ipc(other),
        })?;

    match resp {
        Response::UnlockDeepProbeResult { result } => Ok(*result),
        other => Err(UnlockError::Win32 {
            context: "Worker UnlockDeepProbe",
            code: 0,
            message: format!("Worker 返回非预期深度扫描响应：{other:?}"),
        }),
    }
}

/// 将普通权限 Restart Manager 报告与深度探测（句柄 + 模块/内存映射）结果聚合去重为统一视图。
pub fn merge_probe_reports(
    rm_entries: &[UnifiedLockEntry],
    deep: Option<&DeepProbeResult>,
    elapsed_ms: u64,
) -> UnifiedProbeReport {
    let mut rm_by_pid: HashMap<u32, &UnifiedLockEntry> = HashMap::new();
    for entry in rm_entries {
        rm_by_pid.entry(entry.pid).or_insert(entry);
    }

    let Some(deep_res) = deep else {
        let mut entries = rm_entries.to_vec();
        sort_unified_entries(&mut entries);
        return UnifiedProbeReport {
            entries,
            deep_scan_included: false,
            elapsed_ms,
            ..Default::default()
        };
    };

    let mut entries = Vec::new();
    let mut pids_covered_by_deep: HashSet<u32> = HashSet::new();

    // 1) 通道 B：文件句柄
    for h in &deep_res.handles.matches {
        pids_covered_by_deep.insert(h.pid);
        let rm_meta = rm_by_pid.get(&h.pid).copied();
        let app_type = rm_meta.map_or(LockerAppType::Unknown, |r| r.app_type);
        let service_short_name = rm_meta.and_then(|r| r.service_short_name.clone());
        let critical = h.is_critical_system || rm_meta.is_some_and(|r| r.is_critical_system);
        entries.push(UnifiedLockEntry {
            entry_id: format!("handle:{}:0x{:x}", h.pid, h.handle_value),
            pid: h.pid,
            creation_time: if h.creation_time != 0 {
                h.creation_time
            } else {
                rm_meta.map_or(0, |r| r.creation_time)
            },
            process_name: h.process_name.clone(),
            exe_path: h
                .exe_path
                .clone()
                .or_else(|| rm_meta.and_then(|r| r.exe_path.clone())),
            app_type,
            service_short_name,
            kind: LockSourceKind::FileHandle {
                handle_value: h.handle_value,
                granted_access: h.granted_access,
            },
            handle_value: Some(h.handle_value),
            matched_target: h.matched_target.clone(),
            locked_file: h.opened_path.clone(),
            is_critical_system: critical,
            critical_reason: critical.then(|| CRITICAL_PROCESS_UI_REASON.to_owned()),
        });
    }

    // 2) 通道 C：已加载模块与内存映射
    for m in &deep_res.mmap.matches {
        pids_covered_by_deep.insert(m.pid);
        let rm_meta = rm_by_pid.get(&m.pid).copied();
        let app_type = rm_meta.map_or(LockerAppType::Unknown, |r| r.app_type);
        let service_short_name = rm_meta.and_then(|r| r.service_short_name.clone());
        let critical = m.is_critical_system || rm_meta.is_some_and(|r| r.is_critical_system);
        let (kind, prefix) = match m.kind {
            MmapLockKind::LoadedModule => (LockSourceKind::LoadedModule, "mod"),
            MmapLockKind::MemoryMapped => (LockSourceKind::MemoryMapped, "mmap"),
        };
        entries.push(UnifiedLockEntry {
            entry_id: format!("{prefix}:{}:{}", m.pid, m.mapped_path.to_ascii_lowercase()),
            pid: m.pid,
            creation_time: if m.creation_time != 0 {
                m.creation_time
            } else {
                rm_meta.map_or(0, |r| r.creation_time)
            },
            process_name: m.process_name.clone(),
            exe_path: m
                .exe_path
                .clone()
                .or_else(|| rm_meta.and_then(|r| r.exe_path.clone())),
            app_type,
            service_short_name,
            kind,
            handle_value: None,
            matched_target: m.matched_target.clone(),
            locked_file: m.mapped_path.clone(),
            is_critical_system: critical,
            critical_reason: critical.then(|| CRITICAL_PROCESS_UI_REASON.to_owned()),
        });
    }

    // 3) 若 Restart Manager 检测到但深度探测未能覆盖的进程（例如受保护 PPL 进程或瞬时服务），仍予以保留。
    for rm in rm_entries {
        if !pids_covered_by_deep.contains(&rm.pid) {
            entries.push(rm.clone());
        }
    }

    sort_unified_entries(&mut entries);

    // 合并不可访问进程诊断列表（按 PID 去重）
    let mut inaccessible = Vec::new();
    let mut seen_inacc = HashSet::new();
    for item in deep_res
        .handles
        .inaccessible_processes
        .iter()
        .chain(deep_res.mmap.inaccessible_processes.iter())
    {
        if seen_inacc.insert(item.pid) {
            inaccessible.push(item.clone());
        }
    }

    let mut warnings = Vec::new();
    if let Some(msg) = &deep_res.handles.warning_message {
        warnings.push(msg.clone());
    }
    if !inaccessible.is_empty() {
        warnings.push(format!(
            "有 {} 个受系统保护（PPL）或高权限进程无法完整读取内部句柄/内存映射（已安全跳过）",
            inaccessible.len()
        ));
    }

    UnifiedProbeReport {
        entries,
        inaccessible_processes: inaccessible,
        timed_out_handles: deep_res.handles.timed_out_handles.clone(),
        aborted_due_to_timeouts: deep_res.handles.aborted_due_to_timeouts,
        handle_stats: Some(deep_res.handles.stats.clone()),
        mmap_stats: Some(deep_res.mmap.stats.clone()),
        deep_scan_included: true,
        warnings,
        elapsed_ms,
    }
}

fn sort_unified_entries(entries: &mut [UnifiedLockEntry]) {
    entries.sort_by(|a, b| {
        a.is_critical_system
            .cmp(&b.is_critical_system)
            .then_with(|| {
                a.process_name
                    .to_ascii_lowercase()
                    .cmp(&b.process_name.to_ascii_lowercase())
            })
            .then_with(|| a.pid.cmp(&b.pid))
            .then_with(|| a.entry_id.cmp(&b.entry_id))
    });
}

fn format_target_summary(paths: &[PathBuf]) -> String {
    match paths {
        [] => String::new(),
        [single] => single.display().to_string(),
        [first, ..] => format!("{} 等 {} 个项目", first.display(), paths.len()),
    }
}

/// 供提权 Worker 处理 [`Request::UnlockDeepProbe`]。
pub fn worker_exec_unlock_deep_probe(
    paths: &[String],
    skip_pids: &[u32],
) -> Result<Response, IpcError> {
    let _debug_priv = ScopedThreadPrivilege::enable("SeDebugPrivilege", SE_DEBUG_NAME).ok();
    let path_bufs: Vec<PathBuf> = paths.iter().map(PathBuf::from).collect();
    let res = probe_deep_local(&path_bufs, skip_pids).map_err(unlock_err_to_ipc)?;
    Ok(Response::UnlockDeepProbeResult {
        result: Box::new(res),
    })
}

/// 供提权 Worker 处理 [`Request::UnlockCloseHandle`]。
pub fn worker_exec_unlock_close_handle(
    pid: u32,
    creation_time: u64,
    handle_value: u64,
    expected_path: Option<&str>,
    dry_run: bool,
) -> Result<Response, IpcError> {
    let _debug_priv = ScopedThreadPrivilege::enable("SeDebugPrivilege", SE_DEBUG_NAME).ok();
    let target = HandleCloseTarget {
        pid,
        creation_time,
        handle_value,
        process_name: None,
        exe_path: None,
        expected_path: expected_path.map(str::to_owned),
    };
    let outcome = close_handle_verified(&target, dry_run, None).map_err(unlock_err_to_ipc)?;
    Ok(Response::UnlockActionResult {
        succeeded: outcome.closed,
        dry_run: outcome.dry_run,
        message: outcome.message,
    })
}

/// 供提权 Worker 处理 [`Request::UnlockEndProcess`]。
pub fn worker_exec_unlock_end_process(
    pid: u32,
    creation_time: u64,
    app_type: LockerAppType,
    service_short_name: Option<&str>,
    force_kill: bool,
    dry_run: bool,
) -> Result<Response, IpcError> {
    let _debug_priv = ScopedThreadPrivilege::enable("SeDebugPrivilege", SE_DEBUG_NAME).ok();
    let target = ProcessEndTarget {
        pid,
        creation_time,
        process_name: format!("PID {pid}"),
        exe_path: None,
        app_type,
        service_short_name: service_short_name.map(str::to_owned),
    };
    let outcome = end_process(&target, force_kill, dry_run, None).map_err(unlock_err_to_ipc)?;
    Ok(Response::UnlockEndProcessResult {
        exited: outcome.exited,
        closed_gracefully: outcome.closed_gracefully,
        terminated_forcefully: outcome.terminated_forcefully,
        needs_force_confirmation: outcome.needs_force_confirmation,
        dry_run: outcome.dry_run,
        message: outcome.message,
    })
}

/// 供提权 Worker 处理 [`Request::UnlockRenameOnReboot`]。
pub fn worker_exec_unlock_rename_on_reboot(
    user_ctx: &UserContext,
    from_path: &str,
    to_path: &str,
    replace_existing: bool,
    dry_run: bool,
) -> Result<Response, IpcError> {
    let from_norm = normalize_path(Path::new(from_path))
        .map_err(|e| IpcError::InvalidArgument(e.to_string()))?;
    let to_norm =
        normalize_path(Path::new(to_path)).map_err(|e| IpcError::InvalidArgument(e.to_string()))?;
    let blacklist = KnownFoldersBlacklist::from_user_context(user_ctx);
    let whitelist = CoreWhitelist::new_builtin();
    verify_path_against_guards(from_norm.as_path(), &blacklist, &whitelist)
        .map_err(|e| IpcError::ProtectedTarget(e.to_string()))?;
    verify_path_against_guards(to_norm.as_path(), &blacklist, &whitelist)
        .map_err(|e| IpcError::ProtectedTarget(e.to_string()))?;
    if dry_run {
        return Ok(Response::UnlockActionResult {
            succeeded: false,
            dry_run: true,
            message: format!(
                "[演练模式] 将登记重启后移动：{} -> {}",
                from_norm.as_str(),
                to_norm.as_str()
            ),
        });
    }
    actions::rename_on_reboot_local(from_norm.as_path(), to_norm.as_path(), replace_existing)
        .map_err(unlock_err_to_ipc)?;
    Ok(Response::UnlockActionResult {
        succeeded: true,
        dry_run: false,
        message: format!(
            "已登记重启后移动/重命名：{} -> {}",
            from_norm.as_str(),
            to_norm.as_str()
        ),
    })
}

/// 供提权 Worker 处理 [`Request::UnlockMoveOrRename`]。
pub fn worker_exec_unlock_move_or_rename(
    user_ctx: &UserContext,
    from_path: &str,
    to_path: &str,
    replace_existing: bool,
    dry_run: bool,
) -> Result<Response, IpcError> {
    let from_norm = normalize_path(Path::new(from_path))
        .map_err(|e| IpcError::InvalidArgument(e.to_string()))?;
    let to_norm =
        normalize_path(Path::new(to_path)).map_err(|e| IpcError::InvalidArgument(e.to_string()))?;
    let blacklist = KnownFoldersBlacklist::from_user_context(user_ctx);
    let whitelist = CoreWhitelist::new_builtin();
    verify_path_against_guards(from_norm.as_path(), &blacklist, &whitelist)
        .map_err(|e| IpcError::ProtectedTarget(e.to_string()))?;
    verify_path_against_guards(to_norm.as_path(), &blacklist, &whitelist)
        .map_err(|e| IpcError::ProtectedTarget(e.to_string()))?;
    if dry_run {
        return Ok(Response::UnlockMoveResult {
            succeeded: false,
            sharing_violation: false,
            access_denied: false,
            dry_run: true,
            message: format!(
                "[演练模式] 将提权移动：{} -> {}",
                from_norm.as_str(),
                to_norm.as_str()
            ),
        });
    }
    match actions::move_or_rename_local(from_norm.as_path(), to_norm.as_path(), replace_existing) {
        Ok(()) => Ok(Response::UnlockMoveResult {
            succeeded: true,
            sharing_violation: false,
            access_denied: false,
            dry_run: false,
            message: format!(
                "提权移动/重命名成功：{} -> {}",
                from_norm.as_str(),
                to_norm.as_str()
            ),
        }),
        Err(actions::MoveLocalError::SharingViolation(msg)) => Ok(Response::UnlockMoveResult {
            succeeded: false,
            sharing_violation: true,
            access_denied: false,
            dry_run: false,
            message: msg,
        }),
        Err(actions::MoveLocalError::AccessDenied(msg)) => Ok(Response::UnlockMoveResult {
            succeeded: false,
            sharing_violation: false,
            access_denied: true,
            dry_run: false,
            message: msg,
        }),
        Err(actions::MoveLocalError::Other(err)) => Err(unlock_err_to_ipc(err)),
    }
}

/// 供提权 Worker 处理 [`Request::UnlockRestartExplorer`]。
///
/// 提权 Worker 禁止真实重启 `explorer.exe`（避免以管理员令牌拉起桌面外壳造成系统级权限提升）；
/// 仅保留 `dry_run = true` 的只读探针能力，真实重启必须在普通用户权限主进程中执行。
pub fn worker_exec_unlock_restart_explorer(dry_run: bool) -> Result<Response, IpcError> {
    if !dry_run {
        return Err(IpcError::ProtectedTarget(
            "禁止在提权 Worker 中重启资源管理器，以免拉起高权限 explorer.exe；请在普通用户权限桌面进程中执行"
                .to_owned(),
        ));
    }
    let out = restart_explorer(true).map_err(unlock_err_to_ipc)?;
    Ok(Response::UnlockActionResult {
        succeeded: out.restarted,
        dry_run: out.dry_run,
        message: out.message,
    })
}

fn unlock_err_to_ipc(err: UnlockError) -> IpcError {
    match err {
        UnlockError::CriticalSystemProcessProtected { .. }
        | UnlockError::ProtectedProcess { .. } => IpcError::ProtectedTarget(err.to_string()),
        UnlockError::InvalidArgument(msg) => IpcError::InvalidArgument(msg),
        UnlockError::Ipc(e) => e,
        UnlockError::Safety(e) => IpcError::ProtectedTarget(e.to_string()),
        UnlockError::Win32 {
            context,
            code,
            message,
        } => IpcError::Win32 {
            context,
            code,
            message,
        },
        other => IpcError::Win32 {
            context: "UnlockWorker",
            code: 5,
            message: other.to_string(),
        },
    }
}
