//! 可选后台自启动守护与托盘监控引擎（`--tray-monitor` 共享核心与单元差分引擎）。
//!
//! 架构设计要点：
//! - **默认关闭**：仅当用户在设置中开启“开机时监控新增启动项”时，才向
//!   `HKCU\Software\Microsoft\Windows\CurrentVersion\Run` 写入 `FastUninstallerTrayMonitor`
//!   （命令行 `"<exe_path>" --tray-monitor`），完全兼容 `StartupApproved\Run` 禁用标志；
//! - **极低常驻内存**：`uninstaller.exe --tray-monitor` 在加载任何 Slint UI 或扫描已安装软件列表前即刻分流，
//!   仅由本模块提供轻量 Win32 事件通知线程（`RegNotifyChangeKeyValue` + `ReadDirectoryChangesW` + 60s 计划任务差分）；
//! - **变更即报与一键禁用**：捕捉新增的启动项后生成 [`StartupDetection`] 并推送通知回调，用户可在托盘气球/菜单选择
//!   「保留」或「立即禁用」（直接落盘 `StartupApproved` 12 字节禁用标志或停用计划任务）。

use std::collections::{BTreeMap, HashSet};
use std::ffi::c_void;
use std::mem::size_of;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::{self, JoinHandle};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};
use windows::Win32::Foundation::{ERROR_IO_PENDING, HANDLE, WAIT_OBJECT_0, WAIT_TIMEOUT};
use windows::Win32::Storage::FileSystem::{
    CreateFileW, FILE_ACTION_ADDED, FILE_ACTION_RENAMED_NEW_NAME, FILE_FLAG_BACKUP_SEMANTICS,
    FILE_FLAG_OVERLAPPED, FILE_LIST_DIRECTORY, FILE_NOTIFY_CHANGE_FILE_NAME,
    FILE_NOTIFY_INFORMATION, FILE_SHARE_DELETE, FILE_SHARE_READ, FILE_SHARE_WRITE, OPEN_EXISTING,
    ReadDirectoryChangesW,
};
use windows::Win32::System::IO::{CancelIoEx, GetOverlappedResult, OVERLAPPED};
use windows::Win32::System::ProcessStatus::{GetProcessMemoryInfo, PROCESS_MEMORY_COUNTERS};
use windows::Win32::System::Registry::{
    HKEY, REG_NOTIFY_CHANGE_LAST_SET, REG_NOTIFY_CHANGE_NAME, REG_SZ, RegNotifyChangeKeyValue,
    RegSetValueExW,
};
use windows::Win32::System::Threading::{
    CreateEventW, GetCurrentProcess, OpenProcess, PROCESS_QUERY_LIMITED_INFORMATION,
    PROCESS_VM_READ, SetEvent, WaitForMultipleObjects, WaitForSingleObject,
};
use windows::Win32::UI::Shell::{FOLDERID_CommonStartup, FOLDERID_Startup};
use windows::core::HSTRING;

use crate::ipc::OwnedHandle;
use crate::ipc::protocol::{RegistryHive, RegistryView, UserContext};
use crate::leftovers::files::enumerate_dir;
use crate::leftovers::resolve_lnk_info;
use crate::quarantine::reg_hive::open_reg_key_with_ctx;
use crate::uninstall::expand_env;

use super::StartupError;
use super::items::{
    StartupApprovedKey, StartupItem, StartupScanOptions, StartupSourceKind,
    query_startup_approved_at, resolve_command_target_path, resolve_known_folder,
    scan_startup_items,
};

/// `HKCU\...\Run` 下托盘监控自启动的值名。
pub const TRAY_MONITOR_RUN_VALUE_NAME: &str = "FastUninstallerTrayMonitor";

/// 默认当前用户 `Run` 键路径。
pub const HKCU_RUN_KEY_PATH: &str = r"Software\Microsoft\Windows\CurrentVersion\Run";

/// 默认当前用户 `StartupApproved\Run` 键路径。
pub const HKCU_STARTUP_APPROVED_RUN_PATH: &str =
    r"Software\Microsoft\Windows\CurrentVersion\Explorer\StartupApproved\Run";

/// 托盘监控单实例命名互斥量（确保不会重复拉起多个常驻托盘进程）。
pub const DEFAULT_TRAY_MONITOR_MUTEX_NAME: &str =
    r"Local\FastUninstaller_TrayMonitor_SingleInstance";

/// 托盘监控进程外部优雅退出命名事件。
pub const DEFAULT_TRAY_MONITOR_EVENT_NAME: &str = r"Local\FastUninstaller_TrayMonitor_StopEvent";

/// 监控发现的新增启动项处置状态。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum DetectionActionState {
    /// 等待用户决定（刚弹出气球提醒）。
    Pending,
    /// 用户选择保留（确认信任）。
    Kept,
    /// 用户已点击立即禁用（写入 `StartupApproved` 或禁用任务）。
    Disabled,
}

/// 实时监控捕获到的一条新增启动项记录。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StartupDetection {
    /// 检测编号。
    pub detection_id: String,
    /// 启动项展示名称。
    pub name: String,
    /// 启动命令行或文件路径。
    pub command: String,
    /// 来源标签。
    pub source_label: String,
    /// 对应启动项实体（可用于直接调用 `set_startup_item_enabled(..., false)` 立即禁用）。
    pub item: StartupItem,
    /// 捕获时间戳（Unix 秒）。
    pub detected_at_epoch: u64,
    /// 当前处置状态。
    pub state: DetectionActionState,
}

/// 注册表 `Run` / `RunOnce` 快照（键路径标识 -> 值名到命令的映射）。
pub type RegistryRunSnapshot = BTreeMap<String, BTreeMap<String, String>>;

/// 启动文件夹快照（目录路径字符串 -> 文件名集合）。
pub type FolderStartupSnapshot = BTreeMap<String, HashSet<String>>;

/// 计划任务（Logon/Boot）快照（任务路径 -> 执行命令摘要）。
pub type TaskStartupSnapshot = BTreeMap<String, String>;

/// 自启动监控基线快照。
#[derive(Debug, Clone, Default)]
pub struct StartupSnapshot {
    /// 各监控 `Run`/`RunOnce` 键的当前值映射。
    pub registry_runs: RegistryRunSnapshot,
    /// 各监控启动文件夹下当前文件集合。
    pub folders: FolderStartupSnapshot,
    /// 当前 Logon/Boot 计划任务映射。
    pub tasks: TaskStartupSnapshot,
}

/// 两次快照比对得到的新增启动项差分集合。
#[derive(Debug, Clone, Default)]
pub struct StartupSnapshotDiff {
    /// 注册表新增项 `(watch_key_id, value_name, command)`。
    pub added_registry: Vec<(String, String, String)>,
    /// 启动文件夹新增文件 `(dir_path, file_name)`。
    pub added_files: Vec<(PathBuf, String)>,
    /// 计划任务新增项 `(task_path, action_summary)`。
    pub added_tasks: Vec<(String, String)>,
}

impl StartupSnapshotDiff {
    /// 是否有任意新增项。
    pub fn is_empty(&self) -> bool {
        self.added_registry.is_empty() && self.added_files.is_empty() && self.added_tasks.is_empty()
    }
}

/// 目标进程工作集与私有字节内存报告（`GetProcessMemoryInfo` 实测）。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProcessMemoryReport {
    /// 进程 PID。
    pub pid: u32,
    /// 当前常驻工作集字节数（`WorkingSetSize`）。
    pub working_set_bytes: u64,
    /// 峰值工作集字节数（`PeakWorkingSetSize`）。
    pub peak_working_set_bytes: u64,
    /// 提交私有字节数（`PagefileUsage`）。
    pub private_commit_bytes: u64,
}

/// 通过 Win32 `GetProcessMemoryInfo` 读取当前进程或指定 PID 进程的常驻内存指标。
pub fn query_process_memory_info(pid: Option<u32>) -> Result<ProcessMemoryReport, StartupError> {
    let target_pid = pid.unwrap_or_else(std::process::id);
    let owned_handle: Option<OwnedHandle>;
    let raw_handle: HANDLE = if pid.is_none() || target_pid == std::process::id() {
        owned_handle = None;
        // SAFETY: `GetCurrentProcess` 返回伪句柄，无需关闭。
        unsafe { GetCurrentProcess() }
    } else {
        // SAFETY: 打开目标进程仅查询只读内存计数器。
        let h = unsafe {
            OpenProcess(
                PROCESS_QUERY_LIMITED_INFORMATION | PROCESS_VM_READ,
                false,
                target_pid,
            )
        }
        .map_err(|e| StartupError::from_win_error("OpenProcess(GetProcessMemoryInfo)", e))?;
        let guard = OwnedHandle::from_raw(h)
            .ok_or_else(|| StartupError::InvalidArgument("OpenProcess 返回空句柄".to_owned()))?;
        let raw = guard.raw();
        owned_handle = Some(guard);
        raw
    };

    let mut counters = PROCESS_MEMORY_COUNTERS {
        cb: size_of::<PROCESS_MEMORY_COUNTERS>() as u32,
        ..Default::default()
    };
    // SAFETY: `raw_handle` 在本函数作用域内持续有效，`counters` 已按 `cb` 正确初始化。
    unsafe {
        GetProcessMemoryInfo(
            raw_handle,
            &mut counters,
            size_of::<PROCESS_MEMORY_COUNTERS>() as u32,
        )
    }
    .map_err(|e| StartupError::from_win_error("GetProcessMemoryInfo", e))?;
    drop(owned_handle);

    Ok(ProcessMemoryReport {
        pid: target_pid,
        working_set_bytes: counters.WorkingSetSize as u64,
        peak_working_set_bytes: counters.PeakWorkingSetSize as u64,
        private_commit_bytes: counters.PagefileUsage as u64,
    })
}

/// 配置托盘自启动监控的开机自启（在 `HKCU\...\Run` 写入 `FastUninstallerTrayMonitor`）。
pub fn set_tray_monitor_autostart(exe_path: &Path, enabled: bool) -> Result<(), StartupError> {
    set_tray_monitor_autostart_at(
        HKCU_RUN_KEY_PATH,
        HKCU_STARTUP_APPROVED_RUN_PATH,
        exe_path,
        enabled,
    )
}

/// 查询托盘自启动监控开机自启当前是否生效（同时检查 `Run` 键存在与 `StartupApproved\Run` 未禁用）。
pub fn is_tray_monitor_autostart_enabled() -> bool {
    is_tray_monitor_autostart_enabled_at(HKCU_RUN_KEY_PATH, HKCU_STARTUP_APPROVED_RUN_PATH)
}

/// 隔离/可指定注册表路径的托盘监控自启动开关辅助函数（单元测试应传 `Software\FastUninstallerTest\...`）。
pub fn set_tray_monitor_autostart_at(
    hkcu_run_key: &str,
    hkcu_approved_key: &str,
    exe_path: &Path,
    enabled: bool,
) -> Result<(), StartupError> {
    let user_ctx = UserContext::capture_current().unwrap_or_default();
    if enabled {
        let exe_str = exe_path.to_string_lossy();
        if exe_str.trim().is_empty() {
            return Err(StartupError::InvalidArgument(
                "可执行文件路径不能为空".to_owned(),
            ));
        }
        let key = open_reg_key_with_ctx(
            &user_ctx,
            RegistryHive::Hkcu,
            RegistryView::Native64,
            hkcu_run_key,
            true,
            true,
        )
        .map_err(|e| StartupError::from_win_error("RegCreateKeyExW(TrayMonitorRun)", e))?;
        let val_name_h = HSTRING::from(TRAY_MONITOR_RUN_VALUE_NAME);
        let cmd = format!("\"{}\" --tray-monitor\0", exe_path.display());
        let bytes: Vec<u8> = cmd.encode_utf16().flat_map(|u| u.to_le_bytes()).collect();
        // SAFETY: `key.as_raw()` 为有效可写 `HKEY`，`bytes` 为 UTF-16 NUL 终结命令行字节切片。
        let err =
            unsafe { RegSetValueExW(HKEY(key.as_raw()), &val_name_h, None, REG_SZ, Some(&bytes)) };
        if err.0 != 0 {
            return Err(StartupError::from_win32_code(
                "RegSetValueExW(TrayMonitorRun)",
                err,
            ));
        }

        if query_startup_approved_at(
            &user_ctx,
            RegistryHive::Hkcu,
            RegistryView::Native64,
            hkcu_approved_key,
            TRAY_MONITOR_RUN_VALUE_NAME,
        )
        .is_some_and(|st| !st.enabled)
        {
            super::items::set_startup_approved_at(
                &user_ctx,
                RegistryHive::Hkcu,
                RegistryView::Native64,
                hkcu_approved_key,
                TRAY_MONITOR_RUN_VALUE_NAME,
                true,
                false,
                None,
            )?;
        }
        Ok(())
    } else {
        if let Ok(key) = open_reg_key_with_ctx(
            &user_ctx,
            RegistryHive::Hkcu,
            RegistryView::Native64,
            hkcu_run_key,
            true,
            false,
        ) {
            let _ = key.remove_value(TRAY_MONITOR_RUN_VALUE_NAME);
        }
        if let Ok(app_key) = open_reg_key_with_ctx(
            &user_ctx,
            RegistryHive::Hkcu,
            RegistryView::Native64,
            hkcu_approved_key,
            true,
            false,
        ) {
            let _ = app_key.remove_value(TRAY_MONITOR_RUN_VALUE_NAME);
        }
        Ok(())
    }
}

/// 在指定 `HKCU` 注册表路径查询托盘自启动监控是否已注册且未被 `StartupApproved` 禁用。
pub fn is_tray_monitor_autostart_enabled_at(hkcu_run_key: &str, hkcu_approved_key: &str) -> bool {
    let user_ctx = UserContext::capture_current().unwrap_or_default();
    let Ok(key) = open_reg_key_with_ctx(
        &user_ctx,
        RegistryHive::Hkcu,
        RegistryView::Native64,
        hkcu_run_key,
        false,
        false,
    ) else {
        return false;
    };
    let Ok(val) = key.get_string(TRAY_MONITOR_RUN_VALUE_NAME) else {
        return false;
    };
    if val.trim().is_empty() {
        return false;
    }
    query_startup_approved_at(
        &user_ctx,
        RegistryHive::Hkcu,
        RegistryView::Native64,
        hkcu_approved_key,
        TRAY_MONITOR_RUN_VALUE_NAME,
    )
    .map(|st| st.enabled)
    .unwrap_or(true)
}

#[derive(Debug, Clone)]
pub(crate) struct WatchedRegSpec {
    pub(crate) id: String,
    pub(crate) hive: RegistryHive,
    pub(crate) view: RegistryView,
    pub(crate) key_path: String,
    pub(crate) source_label: String,
    pub(crate) approved_key: Option<StartupApprovedKey>,
    pub(crate) needs_elevation: bool,
}

#[derive(Debug, Clone)]
pub(crate) struct WatchedFolderSpec {
    pub(crate) dir: PathBuf,
    pub(crate) source_label: String,
    pub(crate) approved_key: Option<StartupApprovedKey>,
    pub(crate) needs_elevation: bool,
}

/// 采集单条注册表 `Run`/`RunOnce` 键的当前值映射。
pub fn capture_registry_run_snapshot(
    user_ctx: &UserContext,
    hive: RegistryHive,
    view: RegistryView,
    key_path: &str,
) -> BTreeMap<String, String> {
    let mut map = BTreeMap::new();
    let Ok(key) = open_reg_key_with_ctx(user_ctx, hive, view, key_path, false, false) else {
        return map;
    };
    let Ok(values) = key.values() else {
        return map;
    };
    for (name, val) in values {
        if name.is_empty() {
            continue;
        }
        if let Ok(cmd) = String::try_from(val)
            && !cmd.trim().is_empty()
        {
            map.insert(name, cmd);
        }
    }
    map
}

/// 采集单个启动文件夹下当前启动文件名称集合（忽略 `desktop.ini`）。
pub fn capture_folder_snapshot(dir: &Path) -> HashSet<String> {
    let mut set = HashSet::new();
    let Ok(entries) = enumerate_dir(dir) else {
        return set;
    };
    for e in entries {
        if !e.is_dir && !e.name.eq_ignore_ascii_case("desktop.ini") {
            set.insert(e.name);
        }
    }
    set
}

/// 对比同一注册表 `Run`/`RunOnce` 键的前后快照，返回新增的 `(值名, 命令行)` 列表。
pub fn diff_registry_run_snapshots(
    before: &BTreeMap<String, String>,
    after: &BTreeMap<String, String>,
) -> Vec<(String, String)> {
    let mut added = Vec::new();
    for (name, cmd) in after {
        let lower_name = name.to_ascii_lowercase();
        let existed = before
            .iter()
            .any(|(k, v)| k.to_ascii_lowercase() == lower_name && v == cmd);
        if !existed {
            added.push((name.clone(), cmd.clone()));
        }
    }
    added
}

/// 对比同一启动文件夹的前后快照，返回新增的文件名列表。
pub fn diff_folder_snapshots(before: &HashSet<String>, after: &HashSet<String>) -> Vec<String> {
    let mut added = Vec::new();
    for name in after {
        let lower = name.to_ascii_lowercase();
        if !before.iter().any(|b| b.to_ascii_lowercase() == lower) {
            added.push(name.clone());
        }
    }
    added
}

/// 对比前后 Logon/Boot 计划任务快照，返回新增的任务 `(task_path, action_summary)` 列表。
pub fn diff_task_snapshots(
    before: &TaskStartupSnapshot,
    after: &TaskStartupSnapshot,
) -> Vec<(String, String)> {
    let mut added = Vec::new();
    for (path, summary) in after {
        let lower = path.to_ascii_lowercase();
        if !before.keys().any(|k| k.to_ascii_lowercase() == lower) {
            added.push((path.clone(), summary.clone()));
        }
    }
    added
}

/// 采集当前系统的完整启动监控基线快照（含注册表、启动文件夹及可选的计划任务）。
pub fn capture_startup_baseline(include_tasks: bool) -> StartupSnapshot {
    let user_ctx = UserContext::capture_current().unwrap_or_default();
    let mut snap = StartupSnapshot::default();
    for spec in default_watched_reg_specs() {
        let vals = capture_registry_run_snapshot(&user_ctx, spec.hive, spec.view, &spec.key_path);
        snap.registry_runs.insert(spec.id, vals);
    }
    for fspec in default_watched_folder_specs() {
        let key = fspec.dir.to_string_lossy().to_string();
        snap.folders
            .insert(key, capture_folder_snapshot(&fspec.dir));
    }
    if include_tasks {
        let task_opts = StartupScanOptions {
            include_registry_run: false,
            include_startup_folders: false,
            include_scheduled_tasks: true,
            include_auto_services: false,
            ..Default::default()
        };
        for item in scan_startup_items(&task_opts) {
            if let crate::model::LeftoverLocation::ScheduledTask {
                task_path,
                action_summary,
            } = item.location
            {
                snap.tasks.insert(task_path, action_summary);
            }
        }
    }
    snap
}

fn default_watched_reg_specs() -> Vec<WatchedRegSpec> {
    vec![
        WatchedRegSpec {
            id: "hkcu:run".to_owned(),
            hive: RegistryHive::Hkcu,
            view: RegistryView::Native64,
            key_path: HKCU_RUN_KEY_PATH.to_owned(),
            source_label: "当前用户注册表 Run".to_owned(),
            approved_key: Some(StartupApprovedKey {
                hive: RegistryHive::Hkcu,
                view: RegistryView::Native64,
                key_path: HKCU_STARTUP_APPROVED_RUN_PATH.to_owned(),
            }),
            needs_elevation: false,
        },
        WatchedRegSpec {
            id: "hkcu:runonce".to_owned(),
            hive: RegistryHive::Hkcu,
            view: RegistryView::Native64,
            key_path: r"Software\Microsoft\Windows\CurrentVersion\RunOnce".to_owned(),
            source_label: "当前用户注册表 RunOnce".to_owned(),
            approved_key: None,
            needs_elevation: false,
        },
        WatchedRegSpec {
            id: "hklm64:run".to_owned(),
            hive: RegistryHive::Hklm,
            view: RegistryView::Native64,
            key_path: r"SOFTWARE\Microsoft\Windows\CurrentVersion\Run".to_owned(),
            source_label: "系统级注册表 Run (64 位)".to_owned(),
            approved_key: Some(StartupApprovedKey {
                hive: RegistryHive::Hklm,
                view: RegistryView::Native64,
                key_path: r"SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\StartupApproved\Run"
                    .to_owned(),
            }),
            needs_elevation: true,
        },
        WatchedRegSpec {
            id: "hklm32:run".to_owned(),
            hive: RegistryHive::Hklm,
            view: RegistryView::Wow6432,
            key_path: r"SOFTWARE\Microsoft\Windows\CurrentVersion\Run".to_owned(),
            source_label: "系统级注册表 Run (32 位)".to_owned(),
            approved_key: Some(StartupApprovedKey {
                hive: RegistryHive::Hklm,
                view: RegistryView::Native64,
                key_path:
                    r"SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\StartupApproved\Run32"
                        .to_owned(),
            }),
            needs_elevation: true,
        },
        WatchedRegSpec {
            id: "hklm64:runonce".to_owned(),
            hive: RegistryHive::Hklm,
            view: RegistryView::Native64,
            key_path: r"SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce".to_owned(),
            source_label: "系统级注册表 RunOnce (64 位)".to_owned(),
            approved_key: None,
            needs_elevation: true,
        },
    ]
}

fn default_watched_folder_specs() -> Vec<WatchedFolderSpec> {
    let mut specs = Vec::new();
    if let Some(dir) = resolve_known_folder(&FOLDERID_Startup) {
        specs.push(WatchedFolderSpec {
            dir,
            source_label: "当前用户启动文件夹".to_owned(),
            approved_key: Some(StartupApprovedKey {
                hive: RegistryHive::Hkcu,
                view: RegistryView::Native64,
                key_path:
                    r"Software\Microsoft\Windows\CurrentVersion\Explorer\StartupApproved\StartupFolder"
                        .to_owned(),
            }),
            needs_elevation: false,
        });
    }
    if let Some(dir) = resolve_known_folder(&FOLDERID_CommonStartup) {
        specs.push(WatchedFolderSpec {
            dir,
            source_label: "公共用户启动文件夹".to_owned(),
            approved_key: Some(StartupApprovedKey {
                hive: RegistryHive::Hklm,
                view: RegistryView::Native64,
                key_path:
                    r"SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\StartupApproved\StartupFolder"
                        .to_owned(),
            }),
            needs_elevation: true,
        });
    }
    specs
}

/// 实时后台自启动监控配置（支持测试自定义注册表根与启动文件夹）。
#[derive(Debug, Clone)]
pub struct StartupMonitorConfig {
    /// 计划任务定期差分扫描间隔（默认 60 秒）。
    pub task_poll_interval: Duration,
    /// 是否启用计划任务定期差分线程（测试注册表/文件夹监控时可设为 `false` 减少开销）。
    pub watch_tasks: bool,
    /// 测试覆盖：仅监控指定 HKCU 注册表键路径集合 `(key_path, label, approved_key_path)`。
    pub test_registry_keys: Option<Vec<(String, String, Option<String>)>>,
    /// 测试覆盖：仅监控指定启动文件夹列表 `(dir_path, label, approved_key_path)`。
    pub test_folders: Option<Vec<(PathBuf, String, Option<String>)>>,
}

impl Default for StartupMonitorConfig {
    fn default() -> Self {
        Self {
            task_poll_interval: Duration::from_secs(60),
            watch_tasks: true,
            test_registry_keys: None,
            test_folders: None,
        }
    }
}

/// 运行中的后台自启动监控服务句柄（析构或显式调用 [`stop`](Self::stop) 时优雅唤醒并等待所有线程退出）。
pub struct StartupMonitorHandle {
    stop_flag: Arc<AtomicBool>,
    stop_events: Vec<Arc<OwnedHandle>>,
    dir_handles: Vec<Arc<OwnedHandle>>,
    threads: Vec<JoinHandle<()>>,
    recent_detections: Arc<Mutex<Vec<StartupDetection>>>,
}

impl StartupMonitorHandle {
    /// 获取近期捕获的全部新增启动项通知列表快照。
    pub fn recent_detections(&self) -> Vec<StartupDetection> {
        self.recent_detections
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
    }

    /// 停止全部后台监控线程并释放所有内核事件与目录句柄。
    pub fn stop(mut self) {
        self.signal_and_join();
    }

    fn signal_and_join(&mut self) {
        self.stop_flag.store(true, Ordering::SeqCst);
        for ev in &self.stop_events {
            // SAFETY: `ev.raw()` 为有效的 Win32 手动重置事件句柄。
            let _ = unsafe { SetEvent(ev.raw()) };
        }
        for dh in &self.dir_handles {
            // SAFETY: 取消可能阻塞在 `ReadDirectoryChangesW` 上的 I/O。
            let _ = unsafe { CancelIoEx(dh.raw(), None) };
        }
        for th in self.threads.drain(..) {
            let _ = th.join();
        }
    }
}

impl Drop for StartupMonitorHandle {
    fn drop(&mut self) {
        self.signal_and_join();
    }
}

/// 启动后台实时自启动监控线程组：
/// 1. `RegNotifyChangeKeyValue` 实时监听 `HKCU`/`HKLM` `Run` 与 `RunOnce`；
/// 2. `ReadDirectoryChangesW` 异步 `OVERLAPPED` 监听用户与公共启动文件夹；
/// 3. 定时（默认 60 秒）对比 Logon/Boot 计划任务快照。
pub fn start_startup_monitor<F>(
    config: StartupMonitorConfig,
    on_detect: F,
) -> Result<StartupMonitorHandle, StartupError>
where
    F: Fn(StartupDetection) + Send + Sync + 'static,
{
    let callback: Arc<dyn Fn(StartupDetection) + Send + Sync> = Arc::new(on_detect);
    let stop_flag = Arc::new(AtomicBool::new(false));
    let recent_detections = Arc::new(Mutex::new(Vec::new()));
    let mut stop_events: Vec<Arc<OwnedHandle>> = Vec::new();
    let mut dir_handles: Vec<Arc<OwnedHandle>> = Vec::new();
    let mut threads: Vec<JoinHandle<()>> = Vec::new();

    let reg_specs = if let Some(test_keys) = config.test_registry_keys {
        test_keys
            .into_iter()
            .enumerate()
            .map(|(idx, (key_path, label, approved_path))| WatchedRegSpec {
                id: format!("test_reg:{idx}"),
                hive: RegistryHive::Hkcu,
                view: RegistryView::Native64,
                key_path,
                source_label: label,
                approved_key: approved_path.map(|ak| StartupApprovedKey {
                    hive: RegistryHive::Hkcu,
                    view: RegistryView::Native64,
                    key_path: ak,
                }),
                needs_elevation: false,
            })
            .collect()
    } else {
        default_watched_reg_specs()
    };

    let folder_specs = if let Some(test_dirs) = config.test_folders {
        test_dirs
            .into_iter()
            .map(|(dir, label, approved_path)| WatchedFolderSpec {
                dir,
                source_label: label,
                approved_key: approved_path.map(|ak| StartupApprovedKey {
                    hive: RegistryHive::Hkcu,
                    view: RegistryView::Native64,
                    key_path: ak,
                }),
                needs_elevation: false,
            })
            .collect()
    } else {
        default_watched_folder_specs()
    };

    // 1) 注册表监控线程
    for spec in reg_specs {
        let stop_ev = create_manual_reset_event()?;
        stop_events.push(Arc::clone(&stop_ev));
        let flag = Arc::clone(&stop_flag);
        let cb = Arc::clone(&callback);
        let recents = Arc::clone(&recent_detections);

        let th = thread::Builder::new()
            .name(format!("fu-reg-watch-{}", spec.id))
            .spawn(move || {
                run_registry_watch_loop(spec, flag, stop_ev, recents, cb);
            })?;
        threads.push(th);
    }

    // 2) 启动文件夹监控线程（`ReadDirectoryChangesW` 重叠 I/O）
    for fspec in folder_specs {
        if !fspec.dir.is_dir() {
            continue;
        }
        let dir_handle = match open_dir_for_watch(&fspec.dir) {
            Ok(h) => Arc::new(h),
            Err(_) => continue,
        };
        let stop_ev = create_manual_reset_event()?;
        dir_handles.push(Arc::clone(&dir_handle));
        stop_events.push(Arc::clone(&stop_ev));

        let flag = Arc::clone(&stop_flag);
        let cb = Arc::clone(&callback);
        let recents = Arc::clone(&recent_detections);

        let th = thread::Builder::new()
            .name("fu-folder-watch".to_owned())
            .spawn(move || {
                run_folder_watch_loop(fspec, dir_handle, flag, stop_ev, recents, cb);
            })?;
        threads.push(th);
    }

    // 3) 计划任务 60s 周期差分线程
    if config.watch_tasks {
        let stop_ev = create_manual_reset_event()?;
        stop_events.push(Arc::clone(&stop_ev));
        let flag = Arc::clone(&stop_flag);
        let cb = Arc::clone(&callback);
        let recents = Arc::clone(&recent_detections);
        let poll_interval = config.task_poll_interval;

        let th = thread::Builder::new()
            .name("fu-task-watch".to_owned())
            .spawn(move || {
                run_task_poll_loop(poll_interval, flag, stop_ev, recents, cb);
            })?;
        threads.push(th);
    }

    Ok(StartupMonitorHandle {
        stop_flag,
        stop_events,
        dir_handles,
        threads,
        recent_detections,
    })
}

fn create_manual_reset_event() -> Result<Arc<OwnedHandle>, StartupError> {
    // SAFETY: 创建未命名手动重置、初始无信号的 Win32 事件对象，所有权交由 `OwnedHandle`。
    let raw = unsafe { CreateEventW(None, true, false, None) }
        .map_err(|e| StartupError::from_win_error("CreateEventW", e))?;
    OwnedHandle::from_raw(raw)
        .map(Arc::new)
        .ok_or_else(|| StartupError::InvalidArgument("CreateEventW 返回空句柄".to_owned()))
}

fn create_auto_reset_event() -> Result<OwnedHandle, StartupError> {
    // SAFETY: 创建未命名自动重置、初始无信号的 Win32 事件对象，所有权交由 `OwnedHandle`。
    let raw = unsafe { CreateEventW(None, false, false, None) }
        .map_err(|e| StartupError::from_win_error("CreateEventW(auto)", e))?;
    OwnedHandle::from_raw(raw)
        .ok_or_else(|| StartupError::InvalidArgument("CreateEventW 返回空句柄".to_owned()))
}

fn open_dir_for_watch(dir: &Path) -> Result<OwnedHandle, StartupError> {
    let wide = HSTRING::from(dir.as_os_str());
    // SAFETY: 以 `FILE_LIST_DIRECTORY` + `FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OVERLAPPED` 打开目录，交由 `OwnedHandle` 管理。
    let raw = unsafe {
        CreateFileW(
            &wide,
            FILE_LIST_DIRECTORY.0,
            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
            None,
            OPEN_EXISTING,
            FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OVERLAPPED,
            None,
        )
    }
    .map_err(|e| StartupError::from_win_error("CreateFileW(watch dir)", e))?;
    OwnedHandle::from_raw(raw)
        .ok_or_else(|| StartupError::InvalidArgument("CreateFileW 返回无效句柄".to_owned()))
}

fn run_registry_watch_loop(
    spec: WatchedRegSpec,
    stop_flag: Arc<AtomicBool>,
    stop_ev: Arc<OwnedHandle>,
    recents: Arc<Mutex<Vec<StartupDetection>>>,
    on_detect: Arc<dyn Fn(StartupDetection) + Send + Sync>,
) {
    let user_ctx = UserContext::capture_current().unwrap_or_default();
    let Ok(key) = open_reg_key_with_ctx(
        &user_ctx,
        spec.hive,
        spec.view,
        &spec.key_path,
        false,
        false,
    ) else {
        return;
    };

    let Ok(reg_ev) = create_auto_reset_event() else {
        return;
    };
    let mut baseline =
        capture_registry_run_snapshot(&user_ctx, spec.hive, spec.view, &spec.key_path);

    while !stop_flag.load(Ordering::Relaxed) {
        // SAFETY: `key.as_raw()` 为有效存活 HKEY，`reg_ev.raw()` 为有效自动重置事件。
        let notify_err = unsafe {
            RegNotifyChangeKeyValue(
                HKEY(key.as_raw()),
                false,
                REG_NOTIFY_CHANGE_NAME | REG_NOTIFY_CHANGE_LAST_SET,
                Some(reg_ev.raw()),
                true,
            )
        };
        if notify_err.0 != 0 {
            break;
        }

        let handles = [stop_ev.raw(), reg_ev.raw()];
        // SAFETY: `handles` 包含两个有效事件句柄，阻塞直到变更或收到退出信号。
        let wait_res = unsafe { WaitForMultipleObjects(&handles, false, u32::MAX) };
        if wait_res == WAIT_OBJECT_0 || stop_flag.load(Ordering::Relaxed) {
            break;
        }
        if wait_res.0 != WAIT_OBJECT_0.0 + 1 {
            break;
        }

        let current =
            capture_registry_run_snapshot(&user_ctx, spec.hive, spec.view, &spec.key_path);
        let added = diff_registry_run_snapshots(&baseline, &current);
        for (val_name, cmd) in added {
            if val_name.eq_ignore_ascii_case(TRAY_MONITOR_RUN_VALUE_NAME) {
                continue;
            }
            let detection = build_registry_detection(&spec, &val_name, &cmd);
            push_and_notify(&recents, &on_detect, detection);
        }
        baseline = current;
    }
}

fn run_folder_watch_loop(
    spec: WatchedFolderSpec,
    dir_handle: Arc<OwnedHandle>,
    stop_flag: Arc<AtomicBool>,
    stop_ev: Arc<OwnedHandle>,
    recents: Arc<Mutex<Vec<StartupDetection>>>,
    on_detect: Arc<dyn Fn(StartupDetection) + Send + Sync>,
) {
    let Ok(io_ev) = create_auto_reset_event() else {
        return;
    };
    let mut baseline = capture_folder_snapshot(&spec.dir);
    let mut buffer = vec![0u8; 8192];

    while !stop_flag.load(Ordering::Relaxed) {
        let mut overlapped = OVERLAPPED {
            hEvent: io_ev.raw(),
            ..Default::default()
        };
        let mut bytes_returned = 0u32;

        // SAFETY: `dir_handle` 已以异步标志打开，`buffer` 与 `overlapped` 在等待结果完成前一直存活。
        let ok = unsafe {
            ReadDirectoryChangesW(
                dir_handle.raw(),
                buffer.as_mut_ptr().cast::<c_void>(),
                buffer.len() as u32,
                false,
                FILE_NOTIFY_CHANGE_FILE_NAME,
                Some(&mut bytes_returned),
                Some(&mut overlapped),
                None,
            )
        };
        if let Err(e) = ok {
            let code = e.code().0 as u32;
            if code != ERROR_IO_PENDING.to_hresult().0 as u32
                && (code & 0xFFFF) != ERROR_IO_PENDING.0
            {
                break;
            }
        }

        let handles = [stop_ev.raw(), io_ev.raw()];
        // SAFETY: `handles` 包含有效退出事件与 I/O 完成事件。
        let wait_res = unsafe { WaitForMultipleObjects(&handles, false, u32::MAX) };
        if wait_res == WAIT_OBJECT_0 || stop_flag.load(Ordering::Relaxed) {
            // SAFETY: 取消挂起 I/O 并等待退出前确认栈上 `overlapped` 与 `buffer` 不再被内核写入。
            unsafe {
                let _ = CancelIoEx(dir_handle.raw(), Some(&overlapped));
                let mut tmp = 0u32;
                let _ = GetOverlappedResult(dir_handle.raw(), &overlapped, &mut tmp, true);
            }
            break;
        }
        if wait_res.0 != WAIT_OBJECT_0.0 + 1 {
            break;
        }

        let mut transferred = 0u32;
        // SAFETY: `overlapped` 与 `dir_handle` 有效，`io_ev` 已触发。
        if unsafe { GetOverlappedResult(dir_handle.raw(), &overlapped, &mut transferred, false) }
            .is_err()
        {
            break;
        }

        let mut notified_names =
            parse_added_filenames(&buffer[..(transferred as usize).min(buffer.len())]);
        let current = capture_folder_snapshot(&spec.dir);
        for diff_name in diff_folder_snapshots(&baseline, &current) {
            if !notified_names
                .iter()
                .any(|n| n.eq_ignore_ascii_case(&diff_name))
            {
                notified_names.push(diff_name);
            }
        }
        for file_name in notified_names {
            if file_name.eq_ignore_ascii_case("desktop.ini") {
                continue;
            }
            let full_path = spec.dir.join(&file_name);
            if !full_path.is_file() {
                continue;
            }
            let detection = build_folder_detection(&spec, &full_path, &file_name);
            push_and_notify(&recents, &on_detect, detection);
        }
        baseline = current;
    }
}

fn parse_added_filenames(buf: &[u8]) -> Vec<String> {
    let mut out = Vec::new();
    let mut offset = 0usize;
    while offset + size_of::<FILE_NOTIFY_INFORMATION>() <= buf.len() {
        // SAFETY: 使用 `read_unaligned` 安全读取头部结构体字段，再做切片边界校验。
        let info: FILE_NOTIFY_INFORMATION =
            unsafe { std::ptr::read_unaligned(buf.as_ptr().add(offset).cast()) };
        if info.Action == FILE_ACTION_ADDED || info.Action == FILE_ACTION_RENAMED_NEW_NAME {
            let name_start = offset + 12;
            let name_bytes = info.FileNameLength as usize;
            if let Some(end) = name_start.checked_add(name_bytes)
                && end <= buf.len()
            {
                let (chunks, _) = buf[name_start..end].as_chunks::<2>();
                let utf16: Vec<u16> = chunks.iter().map(|c| u16::from_le_bytes(*c)).collect();
                let name = String::from_utf16_lossy(&utf16);
                if !name.trim().is_empty() {
                    out.push(name);
                }
            }
        }
        if info.NextEntryOffset == 0 {
            break;
        }
        let Some(next) = offset.checked_add(info.NextEntryOffset as usize) else {
            break;
        };
        offset = next;
    }
    out
}

fn run_task_poll_loop(
    interval: Duration,
    stop_flag: Arc<AtomicBool>,
    stop_ev: Arc<OwnedHandle>,
    recents: Arc<Mutex<Vec<StartupDetection>>>,
    on_detect: Arc<dyn Fn(StartupDetection) + Send + Sync>,
) {
    let scan_opts = StartupScanOptions {
        include_registry_run: false,
        include_startup_folders: false,
        include_scheduled_tasks: true,
        include_auto_services: false,
        ..Default::default()
    };

    let mut baseline: TaskStartupSnapshot = scan_startup_items(&scan_opts)
        .into_iter()
        .filter_map(|i| match i.location {
            crate::model::LeftoverLocation::ScheduledTask {
                task_path,
                action_summary,
            } => Some((task_path, action_summary)),
            _ => None,
        })
        .collect();

    let wait_ms = interval.as_millis().clamp(100, u32::MAX as u128) as u32;
    while !stop_flag.load(Ordering::Relaxed) {
        // SAFETY: `stop_ev.raw()` 为有效退出事件，超时时间用于定期扫描计划任务。
        let res = unsafe { WaitForSingleObject(stop_ev.raw(), wait_ms) };
        if res == WAIT_OBJECT_0 || stop_flag.load(Ordering::Relaxed) {
            break;
        }
        if res != WAIT_TIMEOUT {
            break;
        }

        let current_items = scan_startup_items(&scan_opts);
        let current_map: TaskStartupSnapshot = current_items
            .iter()
            .filter_map(|i| match &i.location {
                crate::model::LeftoverLocation::ScheduledTask {
                    task_path,
                    action_summary,
                } => Some((task_path.clone(), action_summary.clone())),
                _ => None,
            })
            .collect();

        let added = diff_task_snapshots(&baseline, &current_map);
        for (task_path, _) in added {
            if let Some(item) = current_items.iter().find(|i| {
                matches!(
                    &i.location,
                    crate::model::LeftoverLocation::ScheduledTask { task_path: p, .. }
                        if p.eq_ignore_ascii_case(&task_path)
                )
            }) {
                let det = StartupDetection {
                    detection_id: format!("det-task-{}-{}", now_epoch_secs(), item.name),
                    name: item.name.clone(),
                    command: item.command.clone(),
                    source_label: item.source_label.clone(),
                    item: item.clone(),
                    detected_at_epoch: now_epoch_secs(),
                    state: DetectionActionState::Pending,
                };
                push_and_notify(&recents, &on_detect, det);
            }
        }
        baseline = current_map;
    }
}

fn build_registry_detection(
    spec: &WatchedRegSpec,
    val_name: &str,
    command: &str,
) -> StartupDetection {
    let target_path = resolve_command_target_path(command);
    let target_exists = target_path.as_ref().is_some_and(|p| p.exists());
    let now = now_epoch_secs();
    let item = StartupItem {
        id: format!(
            "reg:{}:{}",
            spec.key_path.to_ascii_lowercase(),
            val_name.to_ascii_lowercase()
        ),
        name: val_name.to_owned(),
        command: command.to_owned(),
        target_path,
        target_exists,
        publisher: None,
        signature_status: crate::model::SignatureStatus::Unknown,
        associated_app_name: None,
        enabled: true,
        source_label: spec.source_label.clone(),
        source_kind: StartupSourceKind::RegistryRun,
        location: crate::model::LeftoverLocation::Registry {
            hive: spec.hive,
            view: spec.view,
            key_path: spec.key_path.clone(),
            value_name: Some(val_name.to_owned()),
        },
        needs_elevation: spec.needs_elevation,
        approved_key: spec.approved_key.clone(),
        approved_value_name: spec.approved_key.as_ref().map(|_| val_name.to_owned()),
        delayed_auto_start: false,
    };

    StartupDetection {
        detection_id: format!("det-reg-{now}-{val_name}"),
        name: val_name.to_owned(),
        command: command.to_owned(),
        source_label: spec.source_label.clone(),
        item,
        detected_at_epoch: now,
        state: DetectionActionState::Pending,
    }
}

fn build_folder_detection(
    spec: &WatchedFolderSpec,
    full_path: &Path,
    file_name: &str,
) -> StartupDetection {
    let is_lnk = file_name
        .rsplit('.')
        .next()
        .is_some_and(|e| e.eq_ignore_ascii_case("lnk"));

    let (command, target_path, target_exists) = if is_lnk {
        match resolve_lnk_info(full_path) {
            Ok(Some(info)) => {
                let target = info
                    .target
                    .as_ref()
                    .map(|p| expand_env(&p.to_string_lossy()))
                    .unwrap_or_default();
                let tp = if target.trim().is_empty() {
                    None
                } else {
                    Some(PathBuf::from(target.trim()))
                };
                let exists = tp.as_ref().is_some_and(|p| p.exists());
                (
                    format!("\"{}\" {}", target.trim(), info.arguments.trim())
                        .trim()
                        .to_owned(),
                    tp,
                    exists,
                )
            }
            _ => (full_path.display().to_string(), None, false),
        }
    } else {
        (
            full_path.display().to_string(),
            Some(full_path.to_path_buf()),
            full_path.exists(),
        )
    };

    let display_name = Path::new(file_name)
        .file_stem()
        .map(|s| s.to_string_lossy().to_string())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| file_name.to_owned());

    let now = now_epoch_secs();
    let item = StartupItem {
        id: format!(
            "folder:{}",
            full_path.to_string_lossy().to_ascii_lowercase()
        ),
        name: display_name.clone(),
        command: command.clone(),
        target_path,
        target_exists,
        publisher: None,
        signature_status: crate::model::SignatureStatus::Unknown,
        associated_app_name: None,
        enabled: true,
        source_label: spec.source_label.clone(),
        source_kind: StartupSourceKind::StartupFolder,
        location: crate::model::LeftoverLocation::Path(full_path.to_path_buf()),
        needs_elevation: spec.needs_elevation,
        approved_key: spec.approved_key.clone(),
        approved_value_name: spec.approved_key.as_ref().map(|_| file_name.to_owned()),
        delayed_auto_start: false,
    };

    StartupDetection {
        detection_id: format!("det-dir-{now}-{file_name}"),
        name: display_name,
        command,
        source_label: spec.source_label.clone(),
        item,
        detected_at_epoch: now,
        state: DetectionActionState::Pending,
    }
}

fn push_and_notify(
    recents: &Arc<Mutex<Vec<StartupDetection>>>,
    on_detect: &Arc<dyn Fn(StartupDetection) + Send + Sync>,
    detection: StartupDetection,
) {
    {
        let mut guard = recents.lock().unwrap_or_else(|e| e.into_inner());
        guard.insert(0, detection.clone());
        if guard.len() > 20 {
            guard.truncate(20);
        }
    }
    on_detect(detection);
}

fn now_epoch_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use std::sync::mpsc;
    use windows_registry::CURRENT_USER;

    static MON_SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(1);

    struct IsolatedMonitorEnv {
        reg_root: String,
        temp_dir: PathBuf,
    }

    impl IsolatedMonitorEnv {
        fn new(prefix: &str) -> Self {
            let id = MON_SEQ.fetch_add(1, Ordering::Relaxed);
            let pid = std::process::id();
            let reg_root = format!(r"Software\FastUninstallerTest\Mon_{prefix}_{pid}_{id}");
            let temp_dir = std::env::temp_dir().join(format!("fu_mon_{prefix}_{pid}_{id}"));
            let _ = fs::remove_dir_all(&temp_dir);
            fs::create_dir_all(&temp_dir).unwrap();
            Self { reg_root, temp_dir }
        }
    }

    impl Drop for IsolatedMonitorEnv {
        fn drop(&mut self) {
            if let Ok(parent) = CURRENT_USER.open(r"Software\FastUninstallerTest")
                && let Some(leaf) = self.reg_root.rsplit('\\').next()
            {
                let _ = parent.remove_tree(leaf);
            }
            let _ = fs::remove_dir_all(&self.temp_dir);
        }
    }

    #[test]
    fn tray_monitor_autostart_writes_hkcu_run_and_respects_startup_approved() {
        let env = IsolatedMonitorEnv::new("autostart");
        let run_key = format!(r"{}\Run", env.reg_root);
        let approved_key = format!(r"{}\StartupApproved\Run", env.reg_root);
        let exe_path = env.temp_dir.join("uninstaller.exe");
        fs::write(&exe_path, b"MZ-app").unwrap();

        assert!(!is_tray_monitor_autostart_enabled_at(
            &run_key,
            &approved_key
        ));
        set_tray_monitor_autostart_at(&run_key, &approved_key, &exe_path, true).unwrap();
        assert!(is_tray_monitor_autostart_enabled_at(
            &run_key,
            &approved_key
        ));

        let reg = CURRENT_USER.open(&run_key).unwrap();
        let written = reg.get_string(TRAY_MONITOR_RUN_VALUE_NAME).unwrap();
        assert!(written.contains("--tray-monitor"));

        let user_ctx = UserContext::capture_current().unwrap_or_default();
        super::super::items::set_startup_approved_at(
            &user_ctx,
            RegistryHive::Hkcu,
            RegistryView::Native64,
            &approved_key,
            TRAY_MONITOR_RUN_VALUE_NAME,
            false,
            false,
            None,
        )
        .unwrap();
        assert!(!is_tray_monitor_autostart_enabled_at(
            &run_key,
            &approved_key
        ));

        set_tray_monitor_autostart_at(&run_key, &approved_key, &exe_path, true).unwrap();
        assert!(is_tray_monitor_autostart_enabled_at(
            &run_key,
            &approved_key
        ));

        set_tray_monitor_autostart_at(&run_key, &approved_key, &exe_path, false).unwrap();
        assert!(!is_tray_monitor_autostart_enabled_at(
            &run_key,
            &approved_key
        ));
    }

    #[test]
    fn snapshot_diff_detects_new_registry_folder_and_task_entries() {
        let before_reg = BTreeMap::from([("AppA".to_owned(), "C:\\AppA.exe".to_owned())]);
        let after_reg = BTreeMap::from([
            ("AppA".to_owned(), "C:\\AppA.exe".to_owned()),
            ("NewMalware".to_owned(), "C:\\Temp\\bad.exe".to_owned()),
        ]);
        let reg_diff = diff_registry_run_snapshots(&before_reg, &after_reg);
        assert_eq!(
            reg_diff,
            vec![("NewMalware".to_owned(), "C:\\Temp\\bad.exe".to_owned())]
        );

        let before_dir = HashSet::from(["Exist.lnk".to_owned()]);
        let after_dir = HashSet::from(["Exist.lnk".to_owned(), "NewDrop.lnk".to_owned()]);
        let dir_diff = diff_folder_snapshots(&before_dir, &after_dir);
        assert_eq!(dir_diff, vec!["NewDrop.lnk".to_owned()]);

        let before_tasks =
            TaskStartupSnapshot::from([("\\Vendor\\Ok".to_owned(), "ok.exe".to_owned())]);
        let after_tasks = TaskStartupSnapshot::from([
            ("\\Vendor\\Ok".to_owned(), "ok.exe".to_owned()),
            ("\\Vendor\\NewBoot".to_owned(), "new.exe".to_owned()),
        ]);
        let task_diff = diff_task_snapshots(&before_tasks, &after_tasks);
        assert_eq!(
            task_diff,
            vec![("\\Vendor\\NewBoot".to_owned(), "new.exe".to_owned())]
        );
    }

    #[test]
    fn live_registry_and_folder_monitor_detects_added_entries_under_isolated_env() {
        let env = IsolatedMonitorEnv::new("live");
        let run_key_path = format!(r"{}\Run", env.reg_root);
        let approved_key_path = format!(r"{}\StartupApproved\Run", env.reg_root);
        let run_key = CURRENT_USER.create(&run_key_path).unwrap();

        let watch_dir = env.temp_dir.join("StartupWatch");
        fs::create_dir_all(&watch_dir).unwrap();

        let (tx, rx) = mpsc::channel::<StartupDetection>();
        let monitor = start_startup_monitor(
            StartupMonitorConfig {
                watch_tasks: false,
                test_registry_keys: Some(vec![(
                    run_key_path.clone(),
                    "测试 Run 监控".to_owned(),
                    Some(approved_key_path.clone()),
                )]),
                test_folders: Some(vec![(
                    watch_dir.clone(),
                    "测试启动目录监控".to_owned(),
                    Some(format!(r"{}\StartupApproved\StartupFolder", env.reg_root)),
                )]),
                ..Default::default()
            },
            move |det| {
                let _ = tx.send(det);
            },
        )
        .expect("start isolated monitor");

        thread::sleep(Duration::from_millis(120));

        run_key
            .set_string("NewAutoAgent", r"C:\Temp\agent.exe --auto")
            .unwrap();
        let dropped_bat = watch_dir.join("new_startup.bat");
        fs::write(&dropped_bat, b"@echo off\r\n").unwrap();

        let mut seen_reg = false;
        let mut seen_file = false;
        let deadline = std::time::Instant::now() + Duration::from_secs(5);
        while std::time::Instant::now() < deadline && !(seen_reg && seen_file) {
            if let Ok(det) = rx.recv_timeout(Duration::from_millis(500)) {
                if det.name == "NewAutoAgent" {
                    seen_reg = true;
                    super::super::items::set_startup_item_enabled(&det.item, false, false, None)
                        .expect("disable newly detected startup item");
                    let user_ctx = UserContext::capture_current().unwrap_or_default();
                    let st = query_startup_approved_at(
                        &user_ctx,
                        RegistryHive::Hkcu,
                        RegistryView::Native64,
                        &approved_key_path,
                        "NewAutoAgent",
                    )
                    .expect("StartupApproved written for detected item");
                    assert!(!st.enabled);
                } else if det.name == "new_startup" {
                    seen_file = true;
                }
            }
        }

        assert!(seen_reg, "RegNotifyChangeKeyValue 未捕获到新增 Run 项");
        assert!(seen_file, "ReadDirectoryChangesW 未捕获到新增启动文件");

        monitor.stop();
    }

    #[test]
    fn query_process_memory_info_returns_nonzero_working_set() {
        let mem = query_process_memory_info(None).expect("query self memory");
        assert!(mem.working_set_bytes > 0);
        assert!(mem.peak_working_set_bytes >= mem.working_set_bytes);
    }
}
