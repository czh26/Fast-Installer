//! 右键「解除文件占用」独立极速小窗口控制器、CLI 快速入口与 HKCU 右键菜单辅助（P3-2）。
//!
//! # 架构与性能设计
//! - **冷启动 `< 30 ms`**：`uninstaller.exe unlock <path...>` 由 `main.rs` 最顶层通过 [`try_handle_unlock_args`]
//!   拦截处理，**绝不加载主软件列表、不扫描注册表、不初始化图标缓存**，直接实例化轻量 [`slint_ui::UnlockWindow`]
//!   先渲染骨架，再在后台线程完成 250ms 多选命名管道合并与 Restart Manager 探测，通过 `upgrade_in_event_loop` 回填。
//! - **安全红线**：系统关键进程（`System`、`Registry`、`smss`、`csrss`、`wininit`、`services`、`lsass`、
//!   `winlogon`、`fontdrvhost`、`dwm` 及 PPL 进程）在 UI 层红字护栏高亮禁用「解锁」与「结束进程」，
//!   并在控制器执行层再次校验拒绝；`DUPLICATE_CLOSE_SOURCE` 与 `TerminateProcess` 均有明确风险提示与确认。
//! - **HKCU 静态右键菜单**：仅读写 `HKCU\Software\Classes\*\shell\FastUnlock` 与
//!   `HKCU\Software\Classes\Directory\shell\FastUnlock`，不触碰 `HKLM`，无需管理员权限。

#![allow(dead_code)]

use std::collections::HashSet;
use std::ffi::OsStr;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

use slint::{ComponentHandle, ModelRc, SharedString, VecModel};
use uninstaller_core::ipc::{ElevatedClient, UserContext};
use uninstaller_core::quarantine::{DeleteMode, RebootDeleteOutcome};
use uninstaller_core::{
    CRITICAL_PROCESS_UI_REASON, ContextMenuStatus, DeepProbeResult, HandleCloseTarget,
    LockSourceKind, LockerAppType, MULTI_SELECT_MERGE_WINDOW, MultiSelectPipeListener,
    PostUnlockAction, PrimaryInstanceGuard, ProcessEndTarget, SingleInstanceRole, UnifiedLockEntry,
    UnifiedProbeReport, UnlockError, UnlockThenRequest, acquire_single_instance_role,
    close_handle_verified, default_multi_select_names, delete_on_reboot, end_process,
    forward_paths_to_primary, is_system_explorer_process, merge_probe_reports, merge_target_paths,
    normalize_target_path_buf, probe_deep_via_worker_or_local, probe_fast_rm_lockers,
    query_explorer_context_menu_status, query_explorer_context_menu_status_at,
    register_explorer_context_menu, register_explorer_context_menu_at, restart_explorer,
    unlock_then, unregister_explorer_context_menu, unregister_explorer_context_menu_at,
};

/// 由 `crates/app/ui/unlock_window.slint` 编译生成的独立轻量 Slint 窗口模块。
#[allow(clippy::all)]
pub mod slint_ui {
    slint::slint! {
        #[edition = "1.19"]
        import { UnlockWindow, UnlockRowUi } from "ui/unlock_window.slint";
        export { UnlockWindow, UnlockRowUi }
    }
}

/// 占用类型编码常量（与 `unlock_window.slint` 严格对齐）。
pub const LOCK_KIND_FILE_HANDLE: i32 = 0;
pub const LOCK_KIND_LOADED_MODULE: i32 = 1;
pub const LOCK_KIND_MEMORY_MAPPED: i32 = 2;
pub const LOCK_KIND_RESTART_MANAGER: i32 = 3;

/// `UnlockRowUi` 对应的纯 Rust 视图数据（字段 1:1 对齐，方便无窗口单测）。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UnlockRowView {
    pub entry_id: String,
    pub pid: i32,
    pub process_name: String,
    pub exe_path: String,
    pub lock_kind_label: String,
    pub lock_kind_code: i32,
    pub handle_hex: String,
    pub locked_file: String,
    pub can_close_handle: bool,
    pub can_end_process: bool,
    pub is_critical: bool,
    pub critical_reason: String,
    pub is_explorer: bool,
}

const EXPLORER_UI_PROTECTED_REASON: &str =
    "Windows 资源管理器禁止直接结束或强关句柄，请点击下方「重启资源管理器」";

fn is_explorer_lock_entry(entry: &UnifiedLockEntry) -> bool {
    entry.app_type == LockerAppType::Explorer
        || is_system_explorer_process(entry.pid, &entry.process_name, entry.exe_path.as_deref())
}

impl UnlockRowView {
    /// 从核心层 [`UnifiedLockEntry`] 构造 UI 行视图。
    pub fn from_entry(entry: &UnifiedLockEntry) -> Self {
        let (lock_kind_code, handle_hex) = match entry.kind {
            LockSourceKind::FileHandle { handle_value, .. } => {
                (LOCK_KIND_FILE_HANDLE, format!("0x{handle_value:X}"))
            }
            LockSourceKind::LoadedModule => (LOCK_KIND_LOADED_MODULE, String::new()),
            LockSourceKind::MemoryMapped => (LOCK_KIND_MEMORY_MAPPED, String::new()),
            LockSourceKind::RestartManager => (LOCK_KIND_RESTART_MANAGER, String::new()),
        };

        let is_explorer = is_explorer_lock_entry(entry);

        Self {
            entry_id: entry.entry_id.clone(),
            pid: i32::try_from(entry.pid).unwrap_or(i32::MAX),
            process_name: entry.process_name.clone(),
            exe_path: entry.exe_path.clone().unwrap_or_default(),
            lock_kind_label: entry.kind.label().to_owned(),
            lock_kind_code,
            handle_hex,
            locked_file: entry.locked_file.clone(),
            can_close_handle: entry.kind.is_file_handle()
                && !entry.is_critical_system
                && !is_explorer,
            can_end_process: !entry.is_critical_system && !is_explorer,
            is_critical: entry.is_critical_system,
            critical_reason: if entry.is_critical_system {
                entry
                    .critical_reason
                    .clone()
                    .unwrap_or_else(|| CRITICAL_PROCESS_UI_REASON.to_owned())
            } else if is_explorer {
                EXPLORER_UI_PROTECTED_REASON.to_owned()
            } else {
                String::new()
            },
            is_explorer,
        }
    }

    /// 转换为 Slint 生成的 [`slint_ui::UnlockRowUi`]。
    pub fn to_slint_row(&self) -> slint_ui::UnlockRowUi {
        slint_ui::UnlockRowUi {
            entry_id: SharedString::from(self.entry_id.as_str()),
            pid: self.pid,
            process_name: SharedString::from(self.process_name.as_str()),
            exe_path: SharedString::from(self.exe_path.as_str()),
            lock_kind_label: SharedString::from(self.lock_kind_label.as_str()),
            lock_kind_code: self.lock_kind_code,
            handle_hex: SharedString::from(self.handle_hex.as_str()),
            locked_file: SharedString::from(self.locked_file.as_str()),
            can_close_handle: self.can_close_handle,
            can_end_process: self.can_end_process,
            is_critical: self.is_critical,
            critical_reason: SharedString::from(self.critical_reason.as_str()),
            is_explorer: self.is_explorer,
        }
    }
}

/// 需要二次风险确认的操作描述。
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PendingConfirmAction {
    /// 远程强制关闭内核句柄（`DUPLICATE_CLOSE_SOURCE` 风险警告）。
    CloseHandle {
        entry_id: String,
        pid: u32,
        creation_time: u64,
        handle_value: u64,
        process_name: String,
        exe_path: Option<String>,
        locked_file: String,
    },
    /// 结束单个进程（`force_kill=false` 先平滑等待 3s；`force_kill=true` 强杀警告）。
    EndProcess {
        target: ProcessEndTarget,
        force_kill: bool,
    },
    /// 关闭全部非关键占用（可能包含句柄关闭与进程结束）。
    CloseAll {
        handles: Vec<HandleCloseTarget>,
        processes: Vec<ProcessEndTarget>,
        force_kill: bool,
    },
    /// 解锁并移入 P1-5 事务隔离区删除。
    UnlockAndDelete {
        handles: Vec<HandleCloseTarget>,
        processes: Vec<ProcessEndTarget>,
        force_kill: bool,
    },
    /// 解锁并立即重命名/移动。
    UnlockAndRename {
        destinations: Vec<PathBuf>,
        handles: Vec<HandleCloseTarget>,
        processes: Vec<ProcessEndTarget>,
        force_kill: bool,
    },
    /// 登记系统重启后永久删除（写入 `PendingFileRenameOperations`，不可撤销，需显式二次确认）。
    DeleteOnReboot { paths: Vec<PathBuf> },
    /// 重启资源管理器 `explorer.exe`。
    RestartExplorer,
}

/// 确认弹层的展示配置。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConfirmDialogSpec {
    pub title: String,
    pub message: String,
    pub button_label: String,
    pub danger: bool,
}

impl PendingConfirmAction {
    /// 返回面向界面的风险告知文案与按钮标题。
    pub fn dialog_spec(&self) -> ConfirmDialogSpec {
        match self {
            Self::CloseHandle {
                pid,
                handle_value,
                process_name,
                locked_file,
                ..
            } => ConfirmDialogSpec {
                title: "⚠ 强制关闭远程句柄风险警告（DUPLICATE_CLOSE_SOURCE）".to_owned(),
                message: format!(
                    "即将强制断开进程 {process_name} (PID={pid}) 持有的句柄 0x{handle_value:X}（{locked_file}）。\n\n\
                     注意：远程强关句柄会导致目标程序在后续读写时发生 I/O 错误、状态错乱、未保存数据丢失甚至直接崩溃；建议优先尝试正常关闭或「结束进程」。确定继续吗？"
                ),
                button_label: "确认强关句柄".to_owned(),
                danger: true,
            },
            Self::EndProcess {
                target,
                force_kill: true,
            } => ConfirmDialogSpec {
                title: "⚠ 强制终止进程警告（TerminateProcess）".to_owned(),
                message: format!(
                    "进程 {} (PID={}) 未在 3 秒内响应平滑关闭。\n\n\
                     若继续强制终止（TerminateProcess），进程将立即被内核杀死，所有未保存的数据都会永久丢失！确定强杀吗？",
                    target.process_name, target.pid
                ),
                button_label: "确认强杀进程".to_owned(),
                danger: true,
            },
            Self::EndProcess {
                target,
                force_kill: false,
            } => ConfirmDialogSpec {
                title: "结束占用进程".to_owned(),
                message: format!(
                    "将优先向 {} (PID={}) 发送平滑退出请求并等待最多 3 秒。",
                    target.process_name, target.pid
                ),
                button_label: "结束进程".to_owned(),
                danger: false,
            },
            Self::CloseAll {
                handles,
                processes,
                force_kill,
            } => {
                let mode_note = if *force_kill {
                    "包含未响应进程的强制终止（TerminateProcess），可能导致未保存数据丢失！"
                } else {
                    "将通过 DUPLICATE_CLOSE_SOURCE 断开文件句柄，并优先平滑退出其余非关键占用进程。"
                };
                ConfirmDialogSpec {
                    title: "⚠ 批量解除全部非关键占用".to_owned(),
                    message: format!(
                        "即将处理 {} 个文件句柄与 {} 个非关键占用进程（系统关键进程将被自动跳过）。\n\n\
                         提示：{mode_note}\n确定全部关闭吗？",
                        handles.len(),
                        processes.len()
                    ),
                    button_label: if *force_kill {
                        "确认强杀全部".to_owned()
                    } else {
                        "确认全部关闭".to_owned()
                    },
                    danger: true,
                }
            }
            Self::UnlockAndDelete {
                handles,
                processes,
                force_kill,
            } => {
                let unlock_prefix = if handles.is_empty() && processes.is_empty() {
                    String::new()
                } else {
                    format!(
                        "（将先关闭 {} 个句柄并{} {} 个非关键进程）",
                        handles.len(),
                        if *force_kill {
                            "强制终止"
                        } else {
                            "尝试退出"
                        },
                        processes.len()
                    )
                };
                ConfirmDialogSpec {
                    title: "解锁并移入事务隔离区".to_owned(),
                    message: format!(
                        "将在解除所有非关键进程占用后{unlock_prefix}，立刻把目标文件/目录移入 Fast Uninstaller 事务隔离区（可在「撤销中心」一键还原）。确定继续吗？"
                    ),
                    button_label: "解锁并删除".to_owned(),
                    danger: true,
                }
            }
            Self::UnlockAndRename {
                destinations,
                handles,
                processes,
                force_kill,
            } => {
                let preview = destinations
                    .first()
                    .map(|p| p.display().to_string())
                    .unwrap_or_default();
                let unlock_prefix = if handles.is_empty() && processes.is_empty() {
                    String::new()
                } else {
                    format!(
                        "（先关闭 {} 个句柄并{} {} 个非关键进程）",
                        handles.len(),
                        if *force_kill {
                            "强制终止"
                        } else {
                            "尝试退出"
                        },
                        processes.len()
                    )
                };
                ConfirmDialogSpec {
                    title: "解锁并重命名 / 移动".to_owned(),
                    message: format!(
                        "将在解除占用后{unlock_prefix}立刻将目标移动/重命名为：\n{preview}\n\n确定继续吗？"
                    ),
                    button_label: "解锁并移动".to_owned(),
                    danger: false,
                }
            }
            Self::DeleteOnReboot { paths } => {
                let preview = paths
                    .iter()
                    .take(3)
                    .map(|p| format!("• {}", p.display()))
                    .collect::<Vec<_>>()
                    .join("\n");
                let more = if paths.len() > 3 {
                    format!("\n… 以及另外 {} 个目标", paths.len() - 3)
                } else {
                    String::new()
                };
                ConfirmDialogSpec {
                    title: "⚠ 不可逆高风险确认：安排重启后永久删除".to_owned(),
                    message: format!(
                        "即将向 Windows 启动会话管理器登记重启后删除（共 {} 个目标）：\n{preview}{more}\n\n\
                         警告：该操作将在下次开机进入桌面之前直接永久删除文件，**不会**经过事务隔离区或回收站，删除后无法撤销！\n\
                         请务必确认上述路径不是系统核心文件、驱动程序或个人重要数据（且非空目录不支持直接登记）。确定继续吗？",
                        paths.len()
                    ),
                    button_label: "确认登记重启删除".to_owned(),
                    danger: true,
                }
            }
            Self::RestartExplorer => ConfirmDialogSpec {
                title: "重启 Windows 资源管理器".to_owned(),
                message: "将通过 Restart Manager 平滑重启 explorer.exe（系统会自动尝试恢复已打开的文件夹窗口，桌面任务栏会短暂闪烁）。确定继续吗？".to_owned(),
                button_label: "重启 Explorer".to_owned(),
                danger: false,
            },
        }
    }
}

/// 独立窗口状态快照（与 `UnlockWindow` 属性 1:1 对齐）。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UnlockWindowSnapshot {
    pub target_summary: String,
    pub target_paths: Vec<String>,
    pub target_count: i32,
    pub multi_select_merging: bool,
    pub scanning: bool,
    pub deep_scanning: bool,
    pub action_busy: bool,
    pub deep_scan_included: bool,
    pub has_explorer_locker: bool,
    pub has_critical_locker: bool,
    pub closeable_count: i32,
    pub status_message: String,
    pub warning_banner: String,
    pub probe_stats_text: String,
    pub rows: Vec<UnlockRowView>,
    pub rename_dest_text: String,
    pub confirm_visible: bool,
    pub confirm_title: String,
    pub confirm_message: String,
    pub confirm_button_label: String,
    pub confirm_danger: bool,
}

/// 单个解锁动作在后台执行完成后的结果。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UnlockActionExecution {
    pub succeeded: bool,
    pub needs_force_confirmation: Option<PendingConfirmAction>,
    pub should_rescan: bool,
    pub message: String,
}

/// 解除文件占用纯 Rust 状态控制器。
pub struct UnlockController {
    target_paths: Vec<PathBuf>,
    rm_entries: Vec<UnifiedLockEntry>,
    report: UnifiedProbeReport,
    multi_select_merging: bool,
    scanning: bool,
    deep_scanning: bool,
    action_busy: bool,
    status_message: String,
    error_banner: Option<String>,
    rename_dest: String,
    pending_confirm: Option<PendingConfirmAction>,
    quarantine_root_override: Option<PathBuf>,
}

impl UnlockController {
    /// 使用初始目标路径列表构造控制器。
    pub fn new(initial_paths: Vec<PathBuf>) -> Self {
        let mut normalized = Vec::new();
        merge_target_paths(&mut normalized, initial_paths);
        let status_message = if normalized.is_empty() {
            "请传入需要解除占用的文件或目录路径".to_owned()
        } else {
            "正在快速扫描占用进程…".to_owned()
        };
        Self {
            target_paths: normalized,
            rm_entries: Vec::new(),
            report: UnifiedProbeReport::default(),
            multi_select_merging: false,
            scanning: false,
            deep_scanning: false,
            action_busy: false,
            status_message,
            error_banner: None,
            rename_dest: String::new(),
            pending_confirm: None,
            quarantine_root_override: None,
        }
    }

    /// 覆盖事务隔离区根目录（供测试隔离到临时目录）。
    pub fn with_quarantine_root(mut self, root: PathBuf) -> Self {
        self.quarantine_root_override = Some(root);
        self
    }

    /// 返回当前已合并去重后的全部目标路径。
    pub fn target_paths(&self) -> &[PathBuf] {
        &self.target_paths
    }

    /// 合并多选管道收到的新一批路径，返回新增条目数。
    pub fn merge_paths(&mut self, incoming: impl IntoIterator<Item = PathBuf>) -> usize {
        let added = merge_target_paths(&mut self.target_paths, incoming);
        if added > 0 {
            self.status_message =
                format!("已合并多选目标，当前共 {} 个路径", self.target_paths.len());
        }
        added
    }

    /// 标记多选 250ms 窗口合并状态。
    pub fn set_multi_select_merging(&mut self, merging: bool) {
        self.multi_select_merging = merging;
    }

    /// 标记普通权限快速扫描开始。
    pub fn mark_fast_scan_started(&mut self) {
        self.scanning = true;
        self.error_banner = None;
        self.status_message = "正在执行 Restart Manager 快速占用探测…".to_owned();
    }

    /// 应用 Restart Manager 快速探测结果。
    pub fn apply_fast_rm_report(&mut self, report: UnifiedProbeReport) {
        self.scanning = false;
        self.rm_entries = report.entries.clone();
        self.report = report;
        let total = self.report.entries.len();
        self.status_message = if total == 0 {
            format!(
                "快速探测完成（耗时 {} ms）：未发现 Restart Manager 占用进程",
                self.report.elapsed_ms
            )
        } else {
            format!(
                "快速探测完成（耗时 {} ms）：发现 {} 条占用记录",
                self.report.elapsed_ms, total
            )
        };
    }

    /// 标记提权深度探测（通道 B 句柄 + 通道 C 模块/内存映射）开始。
    pub fn mark_deep_scan_started(&mut self) {
        self.deep_scanning = true;
        self.error_banner = None;
        self.status_message =
            "正在通过提权守护进程执行全系统句柄与 DLL/内存映射深度探测…".to_owned();
    }

    /// 合并深度探测（通道 B + 通道 C）结果。
    pub fn apply_deep_probe_result(&mut self, deep: DeepProbeResult, elapsed_ms: u64) {
        self.deep_scanning = false;
        self.scanning = false;
        self.report = merge_probe_reports(&self.rm_entries, Some(&deep), elapsed_ms);
        let total = self.report.entries.len();
        self.status_message = if total == 0 {
            format!("深度探测完成（耗时 {elapsed_ms} ms）：未发现任何句柄、DLL 或内存映射占用")
        } else {
            format!("深度探测完成（耗时 {elapsed_ms} ms）：共检出 {total} 条占用记录")
        };
    }

    /// 记录扫描失败提示并解除忙碌状态。
    pub fn apply_scan_error(&mut self, msg: String) {
        self.scanning = false;
        self.deep_scanning = false;
        self.action_busy = false;
        self.error_banner = Some(msg.clone());
        self.status_message = msg;
    }

    /// 设置重命名/移动输入框文本。
    pub fn set_rename_dest(&mut self, dest: String) {
        self.rename_dest = dest;
    }

    /// 标记执行动作忙碌态。
    pub fn set_action_busy(&mut self, busy: bool, status: Option<String>) {
        self.action_busy = busy;
        if let Some(s) = status {
            self.status_message = s;
        }
    }

    /// 清除待确认弹层。
    pub fn cancel_confirm(&mut self) {
        self.pending_confirm = None;
    }

    /// 取出当前待确认动作用于执行。
    pub fn take_pending_confirm(&mut self) -> Option<PendingConfirmAction> {
        self.pending_confirm.take()
    }

    /// 根据 `entry_id` 查找占用记录。
    pub fn find_entry(&self, entry_id: &str) -> Option<&UnifiedLockEntry> {
        self.report.entries.iter().find(|e| e.entry_id == entry_id)
    }

    /// 准备单行「解锁 / 关闭句柄」确认动作（遇到系统关键进程、资源管理器或非句柄类型直接拒绝）。
    pub fn request_close_handle(&mut self, entry_id: &str) -> Result<PendingConfirmAction, String> {
        let entry = self
            .find_entry(entry_id)
            .ok_or_else(|| "未找到指定的占用记录（请刷新后重试）".to_owned())?;
        if entry.is_critical_system {
            return Err(entry
                .critical_reason
                .clone()
                .unwrap_or_else(|| CRITICAL_PROCESS_UI_REASON.to_owned()));
        }
        if is_explorer_lock_entry(entry) {
            return Err(EXPLORER_UI_PROTECTED_REASON.to_owned());
        }
        let LockSourceKind::FileHandle { handle_value, .. } = entry.kind else {
            return Err(format!(
                "该记录属于「{}」，不能通过关闭句柄解除，请使用「结束进程」或先深度扫描文件句柄",
                entry.kind.label()
            ));
        };
        let action = PendingConfirmAction::CloseHandle {
            entry_id: entry.entry_id.clone(),
            pid: entry.pid,
            creation_time: entry.creation_time,
            handle_value,
            process_name: entry.process_name.clone(),
            exe_path: entry.exe_path.clone(),
            locked_file: entry.locked_file.clone(),
        };
        self.pending_confirm = Some(action.clone());
        Ok(action)
    }

    /// 准备单行「结束进程」动作（系统关键进程与资源管理器直接拒绝，普通进程先尝试平滑退出）。
    pub fn request_end_process(&mut self, entry_id: &str) -> Result<PendingConfirmAction, String> {
        let entry = self
            .find_entry(entry_id)
            .ok_or_else(|| "未找到指定的占用记录（请刷新后重试）".to_owned())?;
        if entry.is_critical_system {
            return Err(entry
                .critical_reason
                .clone()
                .unwrap_or_else(|| CRITICAL_PROCESS_UI_REASON.to_owned()));
        }
        if is_explorer_lock_entry(entry) {
            return Err(EXPLORER_UI_PROTECTED_REASON.to_owned());
        }
        let target = entry_to_process_end_target(entry);
        Ok(PendingConfirmAction::EndProcess {
            target,
            force_kill: false,
        })
    }

    /// 收集当前所有可安全解除的非关键句柄与进程（自动跳过受保护系统关键进程与 `explorer.exe`）。
    pub fn build_close_all_targets(&self) -> (Vec<HandleCloseTarget>, Vec<ProcessEndTarget>) {
        let mut handles = Vec::new();
        let mut processes = Vec::new();
        let mut seen_pids = HashSet::new();

        for entry in &self.report.entries {
            if entry.is_critical_system || is_explorer_lock_entry(entry) {
                continue;
            }
            if let LockSourceKind::FileHandle { handle_value, .. } = entry.kind {
                handles.push(HandleCloseTarget {
                    pid: entry.pid,
                    creation_time: entry.creation_time,
                    handle_value,
                    process_name: Some(entry.process_name.clone()),
                    exe_path: entry.exe_path.clone(),
                    expected_path: Some(entry.locked_file.clone()),
                });
            } else if seen_pids.insert(entry.pid) {
                processes.push(entry_to_process_end_target(entry));
            }
        }
        (handles, processes)
    }

    /// 准备「全部关闭」确认弹层。
    pub fn request_close_all(&mut self) -> Result<PendingConfirmAction, String> {
        let (handles, processes) = self.build_close_all_targets();
        if handles.is_empty() && processes.is_empty() {
            let msg = if self.report.entries.iter().any(is_explorer_lock_entry)
                && !self.report.entries.iter().any(|e| e.is_critical_system)
            {
                "当前仅检测到 Windows 资源管理器（explorer.exe）占用，请使用「重启资源管理器」安全释放"
                    .to_owned()
            } else if self.report.entries.iter().any(|e| e.is_critical_system) {
                "当前仅检测到受保护的系统关键进程占用，禁止关闭句柄或结束进程；若确认为非系统残留文件，可谨慎使用「安排重启后删除」"
                    .to_owned()
            } else {
                "当前没有可关闭的非关键句柄或占用进程".to_owned()
            };
            return Err(msg);
        }
        let action = PendingConfirmAction::CloseAll {
            handles,
            processes,
            force_kill: false,
        };
        self.pending_confirm = Some(action.clone());
        Ok(action)
    }

    /// 准备「解锁并删除（移入隔离区）」确认弹层。
    pub fn request_unlock_and_delete(&mut self) -> Result<PendingConfirmAction, String> {
        if self.target_paths.is_empty() {
            return Err("没有可删除的目标路径".to_owned());
        }
        let (handles, processes) = self.build_close_all_targets();
        let action = PendingConfirmAction::UnlockAndDelete {
            handles,
            processes,
            force_kill: false,
        };
        self.pending_confirm = Some(action.clone());
        Ok(action)
    }

    /// 准备「解锁并重命名/移动」确认弹层。
    pub fn request_unlock_and_rename(
        &mut self,
        dest_input: &str,
    ) -> Result<PendingConfirmAction, String> {
        if self.target_paths.len() != 1 {
            return Err("当前仅支持对单个目标路径执行重命名/移动".to_owned());
        }
        let resolved = resolve_rename_destination(&self.target_paths[0], dest_input)?;
        let (handles, processes) = self.build_close_all_targets();
        let action = PendingConfirmAction::UnlockAndRename {
            destinations: vec![resolved],
            handles,
            processes,
            force_kill: false,
        };
        self.pending_confirm = Some(action.clone());
        Ok(action)
    }

    /// 准备「安排重启后删除」高危不可逆确认弹层。
    pub fn request_delete_on_reboot(&mut self) -> Result<PendingConfirmAction, String> {
        if self.target_paths.is_empty() {
            return Err("没有可安排重启后删除的目标路径".to_owned());
        }
        let action = PendingConfirmAction::DeleteOnReboot {
            paths: self.target_paths.clone(),
        };
        self.pending_confirm = Some(action.clone());
        Ok(action)
    }

    /// 准备「重启 Explorer」确认弹层。
    pub fn request_restart_explorer(&mut self) -> PendingConfirmAction {
        let action = PendingConfirmAction::RestartExplorer;
        self.pending_confirm = Some(action.clone());
        action
    }

    /// 应用后台执行结果并清除忙碌状态。
    pub fn apply_action_result(&mut self, res: &UnlockActionExecution) {
        self.action_busy = false;
        self.status_message = res.message.clone();
        if let Some(next_confirm) = &res.needs_force_confirmation {
            self.pending_confirm = Some(next_confirm.clone());
        }
    }

    /// 构造发往核心层 [`unlock_then`] 的复合请求。
    pub fn build_unlock_then_requests(
        &self,
        action: PostUnlockAction,
        force_kill: bool,
        dry_run: bool,
    ) -> Result<Vec<UnlockThenRequest>, String> {
        if self.target_paths.is_empty() {
            return Err("目标路径为空".to_owned());
        }
        let (handles, processes) = self.build_close_all_targets();
        let mut reqs = Vec::with_capacity(self.target_paths.len());
        for (idx, path) in self.target_paths.iter().enumerate() {
            let (h, p) = if idx == 0 {
                (handles.clone(), processes.clone())
            } else {
                (Vec::new(), Vec::new())
            };
            let effective_action = match &action {
                PostUnlockAction::Delete { mode, .. } => PostUnlockAction::Delete {
                    mode: *mode,
                    quarantine_root: self.quarantine_root_override.clone(),
                },
                PostUnlockAction::RenameOrMove {
                    destination,
                    replace_existing,
                } => PostUnlockAction::RenameOrMove {
                    destination: destination.clone(),
                    replace_existing: *replace_existing,
                },
            };
            reqs.push(UnlockThenRequest {
                target_path: path.clone(),
                handles_to_close: h,
                processes_to_end: p,
                force_kill,
                action: effective_action,
                dry_run,
            });
        }
        Ok(reqs)
    }

    /// 生成供 Slint `UnlockWindow` 消费的视图快照。
    pub fn snapshot(&self) -> UnlockWindowSnapshot {
        let rows: Vec<UnlockRowView> = self
            .report
            .entries
            .iter()
            .map(UnlockRowView::from_entry)
            .collect();
        let has_critical_locker = rows.iter().any(|r| r.is_critical);
        let has_explorer_locker = rows.iter().any(|r| r.is_explorer);
        let (closeable_handles, closeable_procs) = self.build_close_all_targets();
        let closeable_count =
            i32::try_from(closeable_handles.len() + closeable_procs.len()).unwrap_or(i32::MAX);

        let target_paths: Vec<String> = self
            .target_paths
            .iter()
            .map(|p| p.display().to_string())
            .collect();
        let target_summary = match target_paths.as_slice() {
            [] => String::new(),
            [single] => single.clone(),
            [first, ..] => format!("{first} 等 {} 个项目", target_paths.len()),
        };

        let mut warnings = self.report.warnings.clone();
        if let Some(err) = &self.error_banner
            && !warnings.contains(err)
        {
            warnings.insert(0, err.clone());
        }
        if !self.report.timed_out_handles.is_empty() {
            warnings.push(format!(
                "有 {} 个磁盘句柄路径解析超过 150ms 超时（已安全跳过并标记为「无法查询」）",
                self.report.timed_out_handles.len()
            ));
        }

        let probe_stats_text = if self.report.deep_scan_included {
            let h_info = self
                .report
                .handle_stats
                .as_ref()
                .map(|s| {
                    format!(
                        "句柄扫描：全系统 {} 条 → 磁盘 {} 条（跳过管道 {}）",
                        s.total_system_handles, s.disk_handles_queried, s.skipped_pipes
                    )
                })
                .unwrap_or_default();
            let m_info = self
                .report
                .mmap_stats
                .as_ref()
                .map(|s| format!("模块/映射检查 {} 个进程", s.processes_inspected))
                .unwrap_or_default();
            format!("{h_info} · {m_info} · 总耗时 {} ms", self.report.elapsed_ms)
        } else if !self.scanning && self.report.elapsed_ms > 0 {
            format!(
                "Restart Manager 快速扫描耗时 {} ms（普通权限，不含隐藏句柄或内存映射）",
                self.report.elapsed_ms
            )
        } else {
            String::new()
        };

        let (confirm_visible, confirm_title, confirm_message, confirm_button_label, confirm_danger) =
            match &self.pending_confirm {
                Some(action) => {
                    let spec = action.dialog_spec();
                    (
                        true,
                        spec.title,
                        spec.message,
                        spec.button_label,
                        spec.danger,
                    )
                }
                None => (false, String::new(), String::new(), String::new(), true),
            };

        UnlockWindowSnapshot {
            target_summary,
            target_count: i32::try_from(target_paths.len()).unwrap_or(i32::MAX),
            target_paths,
            multi_select_merging: self.multi_select_merging,
            scanning: self.scanning,
            deep_scanning: self.deep_scanning,
            action_busy: self.action_busy,
            deep_scan_included: self.report.deep_scan_included,
            has_explorer_locker,
            has_critical_locker,
            closeable_count,
            status_message: self.status_message.clone(),
            warning_banner: warnings.join(" ｜ "),
            probe_stats_text,
            rows,
            rename_dest_text: self.rename_dest.clone(),
            confirm_visible,
            confirm_title,
            confirm_message,
            confirm_button_label,
            confirm_danger,
        }
    }
}

fn entry_to_process_end_target(entry: &UnifiedLockEntry) -> ProcessEndTarget {
    ProcessEndTarget {
        pid: entry.pid,
        creation_time: entry.creation_time,
        process_name: entry.process_name.clone(),
        exe_path: entry.exe_path.clone(),
        app_type: entry.app_type,
        service_short_name: entry.service_short_name.clone(),
    }
}

/// 解析「解锁并重命名/移动」用户输入的目标路径。
///
/// 若用户输入纯文件名（不含 `\` 或 `/`），自动相对于 `source` 的父目录拼接；
/// 若输入完整路径则直接规范化。
pub fn resolve_rename_destination(source: &Path, input: &str) -> Result<PathBuf, String> {
    let trimmed = input.trim().trim_matches('"');
    if trimmed.is_empty() {
        return Err("请输入重命名后的文件名或移动目标路径".to_owned());
    }
    let candidate = Path::new(trimmed);
    let resolved = if candidate.is_absolute() || trimmed.contains('\\') || trimmed.contains('/') {
        candidate.to_path_buf()
    } else if let Some(parent) = source.parent() {
        parent.join(candidate)
    } else {
        candidate.to_path_buf()
    };
    normalize_target_path_buf(&resolved).ok_or_else(|| format!("非法目标路径：{trimmed}"))
}

/// 在后台执行具体的解锁/连带清理操作（可传入 `dry_run=true` 或 `ElevatedClient`）。
pub fn execute_unlock_action(
    target_paths: &[PathBuf],
    quarantine_root_override: Option<&Path>,
    action: PendingConfirmAction,
    dry_run: bool,
    client: Option<&ElevatedClient>,
) -> UnlockActionExecution {
    match action {
        PendingConfirmAction::CloseHandle {
            pid,
            creation_time,
            handle_value,
            process_name,
            exe_path,
            locked_file,
            ..
        } => {
            let target = HandleCloseTarget {
                pid,
                creation_time,
                handle_value,
                process_name: Some(process_name),
                exe_path,
                expected_path: (!locked_file.trim().is_empty()).then_some(locked_file),
            };
            match close_handle_verified(&target, dry_run, client) {
                Ok(out) => UnlockActionExecution {
                    succeeded: out.closed || out.dry_run,
                    needs_force_confirmation: None,
                    should_rescan: out.closed,
                    message: out.message,
                },
                Err(err) => UnlockActionExecution {
                    succeeded: false,
                    needs_force_confirmation: None,
                    should_rescan: false,
                    message: err.to_string(),
                },
            }
        }
        PendingConfirmAction::EndProcess { target, force_kill } => {
            match end_process(&target, force_kill, dry_run, client) {
                Ok(out) => {
                    let next = if out.needs_force_confirmation {
                        Some(PendingConfirmAction::EndProcess {
                            target,
                            force_kill: true,
                        })
                    } else {
                        None
                    };
                    UnlockActionExecution {
                        succeeded: out.exited || out.dry_run,
                        needs_force_confirmation: next,
                        should_rescan: out.exited,
                        message: out.message,
                    }
                }
                Err(err) => UnlockActionExecution {
                    succeeded: false,
                    needs_force_confirmation: None,
                    should_rescan: false,
                    message: err.to_string(),
                },
            }
        }
        PendingConfirmAction::CloseAll {
            handles,
            processes,
            force_kill,
        } => {
            let mut closed_handles = 0usize;
            let mut ended_procs = 0usize;
            let mut need_force_procs = Vec::new();
            let mut errors = Vec::new();

            for h in &handles {
                match close_handle_verified(h, dry_run, client) {
                    Ok(out) if out.closed || out.dry_run => closed_handles += 1,
                    Ok(out) => errors.push(out.message),
                    Err(err) => errors.push(err.to_string()),
                }
            }
            for p in &processes {
                match end_process(p, force_kill, dry_run, client) {
                    Ok(out) if out.exited || out.dry_run => ended_procs += 1,
                    Ok(out) if out.needs_force_confirmation => need_force_procs.push(p.clone()),
                    Ok(out) => errors.push(out.message),
                    Err(err) => errors.push(err.to_string()),
                }
            }

            if !need_force_procs.is_empty() && !force_kill && !dry_run {
                let count = need_force_procs.len();
                return UnlockActionExecution {
                    succeeded: false,
                    needs_force_confirmation: Some(PendingConfirmAction::CloseAll {
                        handles: Vec::new(),
                        processes: need_force_procs,
                        force_kill: true,
                    }),
                    should_rescan: closed_handles > 0 || ended_procs > 0,
                    message: format!(
                        "已关闭 {closed_handles} 个句柄、退出 {ended_procs} 个进程；另有 {count} 个进程未在 3 秒内响应平滑退出，请确认是否强杀"
                    ),
                };
            }

            let summary = if errors.is_empty() {
                format!("全部解除完成：已关闭 {closed_handles} 个句柄，退出 {ended_procs} 个进程")
            } else {
                format!(
                    "已关闭 {closed_handles} 个句柄，退出 {ended_procs} 个进程；部分失败：{}",
                    errors.join("；")
                )
            };
            UnlockActionExecution {
                succeeded: errors.is_empty(),
                needs_force_confirmation: None,
                should_rescan: true,
                message: summary,
            }
        }
        PendingConfirmAction::UnlockAndDelete {
            handles,
            processes,
            force_kill,
        } => execute_unlock_then_batch(
            target_paths,
            quarantine_root_override,
            PostUnlockAction::Delete {
                mode: DeleteMode::Quarantine,
                quarantine_root: quarantine_root_override.map(Path::to_path_buf),
            },
            handles,
            processes,
            force_kill,
            dry_run,
            client,
        ),
        PendingConfirmAction::UnlockAndRename {
            destinations,
            handles,
            processes,
            force_kill,
        } => {
            if target_paths.is_empty() || destinations.is_empty() {
                return UnlockActionExecution {
                    succeeded: false,
                    needs_force_confirmation: None,
                    should_rescan: false,
                    message: "缺少重命名/移动目标路径".to_owned(),
                };
            }
            execute_unlock_then_batch(
                &target_paths[..1],
                quarantine_root_override,
                PostUnlockAction::RenameOrMove {
                    destination: destinations[0].clone(),
                    replace_existing: false,
                },
                handles,
                processes,
                force_kill,
                dry_run,
                client,
            )
        }
        PendingConfirmAction::DeleteOnReboot { paths } => {
            execute_delete_on_reboot_batch(&paths, dry_run, client)
        }
        PendingConfirmAction::RestartExplorer => match restart_explorer(dry_run) {
            Ok(out) => UnlockActionExecution {
                succeeded: out.restarted || out.dry_run,
                needs_force_confirmation: None,
                should_rescan: out.restarted,
                message: out.message,
            },
            Err(err) => UnlockActionExecution {
                succeeded: false,
                needs_force_confirmation: None,
                should_rescan: false,
                message: err.to_string(),
            },
        },
    }
}

#[allow(clippy::too_many_arguments)]
fn execute_unlock_then_batch(
    target_paths: &[PathBuf],
    quarantine_root_override: Option<&Path>,
    action: PostUnlockAction,
    handles_to_close: Vec<HandleCloseTarget>,
    processes_to_end: Vec<ProcessEndTarget>,
    force_kill: bool,
    dry_run: bool,
    client: Option<&ElevatedClient>,
) -> UnlockActionExecution {
    let mut succeeded_count = 0usize;
    let mut messages = Vec::new();
    let mut any_reboot_suggested = false;

    for (idx, target) in target_paths.iter().enumerate() {
        let effective_action = match &action {
            PostUnlockAction::Delete { mode, .. } => PostUnlockAction::Delete {
                mode: *mode,
                quarantine_root: quarantine_root_override.map(Path::to_path_buf),
            },
            PostUnlockAction::RenameOrMove {
                destination,
                replace_existing,
            } => PostUnlockAction::RenameOrMove {
                destination: destination.clone(),
                replace_existing: *replace_existing,
            },
        };
        let (h, p) = if idx == 0 {
            (handles_to_close.clone(), processes_to_end.clone())
        } else {
            (Vec::new(), Vec::new())
        };
        let req = UnlockThenRequest {
            target_path: target.clone(),
            handles_to_close: h,
            processes_to_end: p,
            force_kill,
            action: effective_action,
            dry_run,
        };
        match unlock_then(&req, client) {
            Ok(out) => {
                if out.succeeded || out.dry_run {
                    succeeded_count += 1;
                }
                if out.suggest_reboot {
                    any_reboot_suggested = true;
                }
                messages.push(out.message);
            }
            Err(err) => messages.push(err.to_string()),
        }
    }

    UnlockActionExecution {
        succeeded: succeeded_count == target_paths.len() && !any_reboot_suggested,
        needs_force_confirmation: None,
        should_rescan: true,
        message: messages.join(" ｜ "),
    }
}

/// 对全部目标路径登记「重启后删除」（`MoveFileExW(..., MOVEFILE_DELAY_UNTIL_REBOOT)`）。
pub fn execute_delete_on_reboot_batch(
    target_paths: &[PathBuf],
    dry_run: bool,
    client: Option<&ElevatedClient>,
) -> UnlockActionExecution {
    if target_paths.is_empty() {
        return UnlockActionExecution {
            succeeded: false,
            needs_force_confirmation: None,
            should_rescan: false,
            message: "没有可安排重启后删除的目标路径".to_owned(),
        };
    }

    let mut ok_count = 0usize;
    let mut notes = Vec::new();
    for path in target_paths {
        match delete_on_reboot(path, dry_run, client) {
            Ok(RebootDeleteOutcome::Scheduled { path, via_worker }) => {
                ok_count += 1;
                notes.push(format!(
                    "已登记重启后删除（{}）：{}",
                    if via_worker {
                        "提权 Worker"
                    } else {
                        "本地"
                    },
                    path.display()
                ));
            }
            Ok(RebootDeleteOutcome::DryRun {
                path,
                requires_elevation,
            }) => {
                ok_count += 1;
                notes.push(format!(
                    "[演练模式] 将登记重启后删除{}：{}",
                    if requires_elevation {
                        "（需提权）"
                    } else {
                        ""
                    },
                    path.display()
                ));
            }
            Err(err) => notes.push(format!("{}：{}", path.display(), err)),
        }
    }

    UnlockActionExecution {
        succeeded: ok_count == target_paths.len(),
        needs_force_confirmation: None,
        should_rescan: false,
        message: if ok_count == target_paths.len() {
            format!(
                "已为 {} 个目标登记重启后删除（系统下次重启前生效）",
                ok_count
            )
        } else {
            notes.join(" ｜ ")
        },
    }
}

/// 将 [`UnlockWindowSnapshot`] 同步到 Slint [`slint_ui::UnlockWindow`]。
pub fn apply_snapshot_to_window(window: &slint_ui::UnlockWindow, snap: &UnlockWindowSnapshot) {
    let target_models: Vec<SharedString> = snap
        .target_paths
        .iter()
        .map(|s| SharedString::from(s.as_str()))
        .collect();
    window.set_target_summary(SharedString::from(snap.target_summary.as_str()));
    window.set_target_paths(ModelRc::new(VecModel::from(target_models)));
    window.set_target_count(snap.target_count);
    window.set_multi_select_merging(snap.multi_select_merging);
    window.set_scanning(snap.scanning);
    window.set_deep_scanning(snap.deep_scanning);
    window.set_action_busy(snap.action_busy);
    window.set_deep_scan_included(snap.deep_scan_included);
    window.set_has_explorer_locker(snap.has_explorer_locker);
    window.set_has_critical_locker(snap.has_critical_locker);
    window.set_closeable_count(snap.closeable_count);
    window.set_status_message(SharedString::from(snap.status_message.as_str()));
    window.set_warning_banner(SharedString::from(snap.warning_banner.as_str()));
    window.set_probe_stats_text(SharedString::from(snap.probe_stats_text.as_str()));

    let row_models: Vec<slint_ui::UnlockRowUi> =
        snap.rows.iter().map(UnlockRowView::to_slint_row).collect();
    window.set_rows(ModelRc::new(VecModel::from(row_models)));

    if window.get_rename_dest_text().as_str() != snap.rename_dest_text {
        window.set_rename_dest_text(SharedString::from(snap.rename_dest_text.as_str()));
    }
    window.set_confirm_visible(snap.confirm_visible);
    window.set_confirm_title(SharedString::from(snap.confirm_title.as_str()));
    window.set_confirm_message(SharedString::from(snap.confirm_message.as_str()));
    window.set_confirm_button_label(SharedString::from(snap.confirm_button_label.as_str()));
    window.set_confirm_danger(snap.confirm_danger);
}

// ---------------------------------------------------------------------------
// 命令行 `unlock` 快速入口与 250ms 多选聚合
// ---------------------------------------------------------------------------

/// 解析命令行参数是否以 `unlock` 子命令启动。
///
/// - 首个参数不是 `"unlock"`（不区分大小写）时返回 `None`，主程序可继续正常启动；
/// - 首个参数是 `"unlock"` 但未提供路径时返回 `Some(Err(...))`；
/// - 正常解析返回 `Some(Ok(paths))`。
pub fn parse_unlock_args<I, S>(args: I) -> Option<Result<Vec<PathBuf>, String>>
where
    I: IntoIterator<Item = S>,
    S: AsRef<OsStr>,
{
    let mut iter = args.into_iter();
    let first = iter.next()?;
    let first_str = first.as_ref().to_string_lossy();
    if !first_str.trim().eq_ignore_ascii_case("unlock") {
        return None;
    }

    let mut paths = Vec::new();
    for arg in iter {
        let raw = arg.as_ref().to_string_lossy();
        let trimmed = raw.trim().trim_matches('"');
        if trimmed.is_empty() {
            continue;
        }
        if let Some(norm) = normalize_target_path_buf(Path::new(trimmed)) {
            merge_target_paths(&mut paths, std::iter::once(norm));
        }
    }

    if paths.is_empty() {
        return Some(Err(
            "用法：uninstaller.exe unlock <路径1> [路径2 ...]".to_owned()
        ));
    }
    Some(Ok(paths))
}

/// 协调者快速入口：放在 `crates/app/src/main.rs` 的 `fn main()` 最顶层（紧跟在 `worker::maybe_run_from_args` 之后）。
///
/// 命中 `uninstaller.exe unlock <path1> [path2 ...]` 时：
/// 1. 绝不加载主程序列表、注册表或图标缓存；
/// 2. 自动通过命名互斥量 + 250ms 命名管道合并 Explorer 多选并发启动的实例：
///    - 后续实例把路径帧发往首实例后立刻退出（`< 5 ms`）；
///    - 首实例立即构造并弹出轻量 [`slint_ui::UnlockWindow`]（`< 30 ms` 显示骨架），后台线程增量扫描与聚合。
pub fn try_handle_unlock_args<I, S>(args: I) -> Option<Result<(), String>>
where
    I: IntoIterator<Item = S>,
    S: AsRef<OsStr>,
{
    let t_start = Instant::now();
    let initial_paths = match parse_unlock_args(args)? {
        Ok(paths) => paths,
        Err(err) => return Some(Err(err)),
    };

    let (mutex_name, pipe_name) = match default_multi_select_names() {
        Ok(pair) => pair,
        Err(err) => return Some(Err(err.to_string())),
    };

    Some(run_unlock_with_coordination(
        &mutex_name,
        &pipe_name,
        initial_paths,
        MULTI_SELECT_MERGE_WINDOW,
        t_start,
    ))
}

/// 使用自定义互斥量与管道名称协调多选并（若为首实例）弹出轻量独立解锁窗口。
pub fn run_unlock_with_coordination(
    mutex_name: &str,
    pipe_name: &str,
    initial_paths: Vec<PathBuf>,
    merge_window: Duration,
    t_start: Instant,
) -> Result<(), String> {
    let user_ctx = UserContext::capture_current().map_err(|e| e.to_string())?;
    match acquire_single_instance_role(mutex_name, pipe_name, &user_ctx.user_sid)
        .map_err(|e| e.to_string())?
    {
        SingleInstanceRole::Secondary => {
            forward_paths_to_primary(pipe_name, &initial_paths, Duration::from_millis(1200))
                .map_err(|e| e.to_string())?;
            Ok(())
        }
        SingleInstanceRole::Primary(guard) => {
            let listener = MultiSelectPipeListener::bind(pipe_name, &user_ctx.user_sid)
                .map_err(|e| e.to_string())?;
            let mut normalized = Vec::new();
            merge_target_paths(&mut normalized, initial_paths);
            run_standalone_unlock_window(guard, listener, normalized, merge_window, t_start)
        }
    }
}

/// 以独立模态/独立窗口方式打开「解除文件占用」界面（供主程序 P1-5 遇到占用报错时复用）。
pub fn open_unlock_window_for_paths(
    paths: Vec<PathBuf>,
    elevated_client: Option<Arc<ElevatedClient>>,
) -> Result<slint_ui::UnlockWindow, String> {
    let window = slint_ui::UnlockWindow::new().map_err(|e| format!("创建解除占用窗口失败：{e}"))?;
    let controller = Arc::new(Mutex::new(UnlockController::new(paths)));
    {
        let mut ctrl = controller.lock().unwrap_or_else(|e| e.into_inner());
        ctrl.mark_fast_scan_started();
        apply_snapshot_to_window(&window, &ctrl.snapshot());
    }

    let client = elevated_client.unwrap_or_else(|| Arc::new(ElevatedClient::new()));
    let stop_flag = Arc::new(AtomicBool::new(false));
    wire_unlock_window_callbacks(&window, &controller, &client, &stop_flag, false);

    window
        .show()
        .map_err(|e| format!("显示解除占用窗口失败：{e}"))?;

    let initial_targets = controller
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .target_paths()
        .to_vec();
    spawn_fast_rm_probe(&window, &controller, initial_targets);
    Ok(window)
}

fn run_standalone_unlock_window(
    primary_guard: PrimaryInstanceGuard,
    listener: MultiSelectPipeListener,
    initial_paths: Vec<PathBuf>,
    merge_window: Duration,
    t_start: Instant,
) -> Result<(), String> {
    let window =
        slint_ui::UnlockWindow::new().map_err(|e| format!("创建独立解除占用窗口失败：{e}"))?;

    let controller = Arc::new(Mutex::new(UnlockController::new(initial_paths.clone())));
    {
        let mut ctrl = controller.lock().unwrap_or_else(|e| e.into_inner());
        ctrl.set_multi_select_merging(true);
        ctrl.mark_fast_scan_started();
        apply_snapshot_to_window(&window, &ctrl.snapshot());
    }

    let client = Arc::new(ElevatedClient::new());
    let stop_flag = Arc::new(AtomicBool::new(false));
    wire_unlock_window_callbacks(&window, &controller, &client, &stop_flag, true);

    window
        .show()
        .map_err(|e| format!("显示独立解除占用窗口失败：{e}"))?;
    let show_ms = t_start.elapsed().as_secs_f64() * 1000.0;
    eprintln!("[P3-2 unlock] 独立窗口骨架显示耗时：{show_ms:.2} ms");

    slint::Timer::single_shot(Duration::ZERO, move || {
        let first_tick_ms = t_start.elapsed().as_secs_f64() * 1000.0;
        eprintln!("[P3-2 unlock] 事件循环首帧到达耗时：{first_tick_ms:.2} ms");
    });

    // 后台双线程真正并行执行：① 首次快速 RM 探测；② 250ms 多选命名管道监听（避免被 RM 阻塞导致后续实例超时）。
    let weak = window.as_weak();
    let ctrl_bg = Arc::clone(&controller);
    let stop_bg = Arc::clone(&stop_flag);
    let scan_gen = Arc::new(AtomicU64::new(1));

    {
        let weak_rm = weak.clone();
        let ctrl_rm = Arc::clone(&ctrl_bg);
        let gen_rm = Arc::clone(&scan_gen);
        let paths_rm = initial_paths.clone();
        thread::spawn(move || {
            let rm_first = probe_fast_rm_lockers(&paths_rm);
            let _ = slint::invoke_from_event_loop(move || {
                if let Some(ui) = weak_rm.upgrade()
                    && gen_rm.load(Ordering::SeqCst) == 1
                {
                    let mut ctrl = ctrl_rm.lock().unwrap_or_else(|e| e.into_inner());
                    if !ctrl.report.deep_scan_included {
                        match rm_first {
                            Ok(report) => ctrl.apply_fast_rm_report(report),
                            Err(err) => ctrl.apply_scan_error(err.to_string()),
                        }
                        apply_snapshot_to_window(&ui, &ctrl.snapshot());
                    }
                }
            });
        });
    }

    {
        let weak_pipe = weak;
        let ctrl_pipe = ctrl_bg;
        let gen_pipe = scan_gen;
        let mut final_paths = initial_paths;
        thread::spawn(move || {
            let weak_batch = weak_pipe.clone();
            let ctrl_batch = Arc::clone(&ctrl_pipe);
            let extra = listener.collect_within_window(merge_window, stop_bg, move |batch| {
                let weak_inner = weak_batch.clone();
                let ctrl_inner = Arc::clone(&ctrl_batch);
                let _ = slint::invoke_from_event_loop(move || {
                    if let Some(ui) = weak_inner.upgrade() {
                        let mut ctrl = ctrl_inner.lock().unwrap_or_else(|e| e.into_inner());
                        ctrl.merge_paths(batch);
                        apply_snapshot_to_window(&ui, &ctrl.snapshot());
                    }
                });
            });

            let newly_added = merge_target_paths(&mut final_paths, extra);
            if newly_added > 0 {
                let my_gen = gen_pipe.fetch_add(1, Ordering::SeqCst) + 1;
                let weak_mark = weak_pipe.clone();
                let ctrl_mark = Arc::clone(&ctrl_pipe);
                let _ = slint::invoke_from_event_loop(move || {
                    if let Some(ui) = weak_mark.upgrade() {
                        let mut ctrl = ctrl_mark.lock().unwrap_or_else(|e| e.into_inner());
                        ctrl.set_multi_select_merging(false);
                        if !ctrl.report.deep_scan_included {
                            ctrl.mark_fast_scan_started();
                        }
                        apply_snapshot_to_window(&ui, &ctrl.snapshot());
                    }
                });

                let rerun_rm = probe_fast_rm_lockers(&final_paths);
                let _ = slint::invoke_from_event_loop(move || {
                    if let Some(ui) = weak_pipe.upgrade()
                        && gen_pipe.load(Ordering::SeqCst) == my_gen
                    {
                        let mut ctrl = ctrl_pipe.lock().unwrap_or_else(|e| e.into_inner());
                        if !ctrl.report.deep_scan_included {
                            match rerun_rm {
                                Ok(report) => ctrl.apply_fast_rm_report(report),
                                Err(err) => ctrl.apply_scan_error(err.to_string()),
                            }
                            apply_snapshot_to_window(&ui, &ctrl.snapshot());
                        }
                    }
                });
            } else {
                let _ = slint::invoke_from_event_loop(move || {
                    if let Some(ui) = weak_pipe.upgrade() {
                        let mut ctrl = ctrl_pipe.lock().unwrap_or_else(|e| e.into_inner());
                        ctrl.set_multi_select_merging(false);
                        apply_snapshot_to_window(&ui, &ctrl.snapshot());
                    }
                });
            }
        });
    }

    let run_res = slint::run_event_loop().map_err(|e| format!("解锁窗口事件循环异常：{e}"));
    stop_flag.store(true, Ordering::Relaxed);
    drop(primary_guard);
    let _ = window.hide();
    run_res
}

fn wire_unlock_window_callbacks(
    window: &slint_ui::UnlockWindow,
    controller: &Arc<Mutex<UnlockController>>,
    client: &Arc<ElevatedClient>,
    stop_flag: &Arc<AtomicBool>,
    quit_loop_on_close: bool,
) {
    // 窗口 X 关闭按钮
    {
        let stop = Arc::clone(stop_flag);
        window.window().on_close_requested(move || {
            stop.store(true, Ordering::Relaxed);
            if quit_loop_on_close {
                let _ = slint::quit_event_loop();
            }
            slint::CloseRequestResponse::HideWindow
        });
    }

    // 「关闭」按钮
    {
        let weak = window.as_weak();
        let stop = Arc::clone(stop_flag);
        window.on_close_requested(move || {
            stop.store(true, Ordering::Relaxed);
            if quit_loop_on_close {
                let _ = slint::quit_event_loop();
            } else if let Some(ui) = weak.upgrade() {
                let _ = ui.hide();
            }
        });
    }

    // 复制路径
    {
        let weak = window.as_weak();
        let ctrl = Arc::clone(controller);
        window.on_copy_path_requested(move |text| {
            let s = text.to_string();
            let msg = match arboard::Clipboard::new().and_then(|mut cb| cb.set_text(s.clone())) {
                Ok(()) => format!("已复制到剪贴板：{s}"),
                Err(err) => format!("复制失败：{err}"),
            };
            if let Some(ui) = weak.upgrade() {
                let mut c = ctrl.lock().unwrap_or_else(|e| e.into_inner());
                c.set_action_busy(false, Some(msg));
                apply_snapshot_to_window(&ui, &c.snapshot());
            }
        });
    }

    // 刷新
    {
        let weak = window.as_weak();
        let ctrl = Arc::clone(controller);
        let cli = Arc::clone(client);
        window.on_refresh_requested(move || {
            let Some(ui) = weak.upgrade() else {
                return;
            };
            let (paths, include_deep) = {
                let mut c = ctrl.lock().unwrap_or_else(|e| e.into_inner());
                let inc = c.report.deep_scan_included;
                if inc {
                    c.mark_deep_scan_started();
                } else {
                    c.mark_fast_scan_started();
                }
                apply_snapshot_to_window(&ui, &c.snapshot());
                (c.target_paths().to_vec(), inc)
            };
            if include_deep {
                spawn_deep_probe(&ui, &ctrl, paths, Arc::clone(&cli));
            } else {
                spawn_fast_rm_probe(&ui, &ctrl, paths);
            }
        });
    }

    // 深度扫描（需要管理员）
    {
        let weak = window.as_weak();
        let ctrl = Arc::clone(controller);
        let cli = Arc::clone(client);
        window.on_deep_scan_requested(move || {
            let Some(ui) = weak.upgrade() else {
                return;
            };
            let paths = {
                let mut c = ctrl.lock().unwrap_or_else(|e| e.into_inner());
                c.mark_deep_scan_started();
                apply_snapshot_to_window(&ui, &c.snapshot());
                c.target_paths().to_vec()
            };
            spawn_deep_probe(&ui, &ctrl, paths, Arc::clone(&cli));
        });
    }

    // 单行「解锁」（关闭句柄，带 DUPLICATE_CLOSE_SOURCE 二次确认）
    {
        let weak = window.as_weak();
        let ctrl = Arc::clone(controller);
        window.on_close_handle_row_requested(move |entry_id| {
            let Some(ui) = weak.upgrade() else {
                return;
            };
            let mut c = ctrl.lock().unwrap_or_else(|e| e.into_inner());
            if let Err(err) = c.request_close_handle(entry_id.as_str()) {
                c.apply_scan_error(err);
            }
            apply_snapshot_to_window(&ui, &c.snapshot());
        });
    }

    // 单行「结束进程」（先平滑等待 3s，若仍存活弹出 TerminateProcess 强杀警告）
    {
        let weak = window.as_weak();
        let ctrl = Arc::clone(controller);
        let cli = Arc::clone(client);
        window.on_end_process_row_requested(move |entry_id| {
            let Some(ui) = weak.upgrade() else {
                return;
            };
            let action = {
                let mut c = ctrl.lock().unwrap_or_else(|e| e.into_inner());
                match c.request_end_process(entry_id.as_str()) {
                    Ok(a) => {
                        c.set_action_busy(
                            true,
                            Some("正在尝试平滑关闭进程（最多等待 3 秒）…".to_owned()),
                        );
                        apply_snapshot_to_window(&ui, &c.snapshot());
                        a
                    }
                    Err(err) => {
                        c.apply_scan_error(err);
                        apply_snapshot_to_window(&ui, &c.snapshot());
                        return;
                    }
                }
            };
            spawn_execute_action(&ui, &ctrl, Arc::clone(&cli), action);
        });
    }

    // 「全部关闭」
    {
        let weak = window.as_weak();
        let ctrl = Arc::clone(controller);
        window.on_close_all_requested(move || {
            let Some(ui) = weak.upgrade() else {
                return;
            };
            let mut c = ctrl.lock().unwrap_or_else(|e| e.into_inner());
            if let Err(err) = c.request_close_all() {
                c.apply_scan_error(err);
            }
            apply_snapshot_to_window(&ui, &c.snapshot());
        });
    }

    // 「解锁并删除（隔离区）」
    {
        let weak = window.as_weak();
        let ctrl = Arc::clone(controller);
        window.on_unlock_and_delete_requested(move || {
            let Some(ui) = weak.upgrade() else {
                return;
            };
            let mut c = ctrl.lock().unwrap_or_else(|e| e.into_inner());
            if let Err(err) = c.request_unlock_and_delete() {
                c.apply_scan_error(err);
            }
            apply_snapshot_to_window(&ui, &c.snapshot());
        });
    }

    // 「解锁并重命名/移动」
    {
        let weak = window.as_weak();
        let ctrl = Arc::clone(controller);
        window.on_unlock_and_rename_requested(move |dest| {
            let Some(ui) = weak.upgrade() else {
                return;
            };
            let mut c = ctrl.lock().unwrap_or_else(|e| e.into_inner());
            c.set_rename_dest(dest.to_string());
            if let Err(err) = c.request_unlock_and_rename(dest.as_str()) {
                c.apply_scan_error(err);
            }
            apply_snapshot_to_window(&ui, &c.snapshot());
        });
    }

    // 「安排重启后删除」（弹出不可逆高风险二次确认，绝不点击即写入 PendingFileRenameOperations）
    {
        let weak = window.as_weak();
        let ctrl = Arc::clone(controller);
        window.on_delete_on_reboot_requested(move || {
            let Some(ui) = weak.upgrade() else {
                return;
            };
            let mut c = ctrl.lock().unwrap_or_else(|e| e.into_inner());
            if let Err(err) = c.request_delete_on_reboot() {
                c.apply_scan_error(err);
            }
            apply_snapshot_to_window(&ui, &c.snapshot());
        });
    }

    // 「重启 Explorer」
    {
        let weak = window.as_weak();
        let ctrl = Arc::clone(controller);
        window.on_restart_explorer_requested(move || {
            let Some(ui) = weak.upgrade() else {
                return;
            };
            let mut c = ctrl.lock().unwrap_or_else(|e| e.into_inner());
            let _ = c.request_restart_explorer();
            apply_snapshot_to_window(&ui, &c.snapshot());
        });
    }

    // 二次确认：取消
    {
        let weak = window.as_weak();
        let ctrl = Arc::clone(controller);
        window.on_confirm_cancelled(move || {
            let Some(ui) = weak.upgrade() else {
                return;
            };
            let mut c = ctrl.lock().unwrap_or_else(|e| e.into_inner());
            c.cancel_confirm();
            apply_snapshot_to_window(&ui, &c.snapshot());
        });
    }

    // 二次确认：确认执行
    {
        let weak = window.as_weak();
        let ctrl = Arc::clone(controller);
        let cli = Arc::clone(client);
        window.on_confirm_accepted(move || {
            let Some(ui) = weak.upgrade() else {
                return;
            };
            let action_opt = {
                let mut c = ctrl.lock().unwrap_or_else(|e| e.into_inner());
                let act = c.take_pending_confirm();
                if act.is_some() {
                    c.set_action_busy(true, Some("正在执行解除占用操作…".to_owned()));
                }
                apply_snapshot_to_window(&ui, &c.snapshot());
                act
            };
            if let Some(action) = action_opt {
                spawn_execute_action(&ui, &ctrl, Arc::clone(&cli), action);
            }
        });
    }
}

fn spawn_fast_rm_probe(
    window: &slint_ui::UnlockWindow,
    controller: &Arc<Mutex<UnlockController>>,
    paths: Vec<PathBuf>,
) {
    let weak = window.as_weak();
    let ctrl = Arc::clone(controller);
    thread::spawn(move || {
        let res = probe_fast_rm_lockers(&paths);
        let _ = slint::invoke_from_event_loop(move || {
            if let Some(ui) = weak.upgrade() {
                let mut c = ctrl.lock().unwrap_or_else(|e| e.into_inner());
                match res {
                    Ok(report) => c.apply_fast_rm_report(report),
                    Err(err) => c.apply_scan_error(err.to_string()),
                }
                apply_snapshot_to_window(&ui, &c.snapshot());
            }
        });
    });
}

fn spawn_deep_probe(
    window: &slint_ui::UnlockWindow,
    controller: &Arc<Mutex<UnlockController>>,
    paths: Vec<PathBuf>,
    client: Arc<ElevatedClient>,
) {
    let weak = window.as_weak();
    let ctrl = Arc::clone(controller);
    thread::spawn(move || {
        let t0 = Instant::now();
        let rm_res = probe_fast_rm_lockers(&paths);
        let deep_res = probe_deep_via_worker_or_local(&paths, Some(client.as_ref()));
        let elapsed_ms = u64::try_from(t0.elapsed().as_millis()).unwrap_or(u64::MAX);
        let _ = slint::invoke_from_event_loop(move || {
            if let Some(ui) = weak.upgrade() {
                let mut c = ctrl.lock().unwrap_or_else(|e| e.into_inner());
                if let Ok(rm_rep) = rm_res {
                    c.rm_entries = rm_rep.entries;
                }
                match deep_res {
                    Ok(deep) => c.apply_deep_probe_result(deep, elapsed_ms),
                    Err(err) => c.apply_scan_error(err.to_string()),
                }
                apply_snapshot_to_window(&ui, &c.snapshot());
            }
        });
    });
}

fn spawn_execute_action(
    window: &slint_ui::UnlockWindow,
    controller: &Arc<Mutex<UnlockController>>,
    client: Arc<ElevatedClient>,
    action: PendingConfirmAction,
) {
    let weak = window.as_weak();
    let ctrl = Arc::clone(controller);
    let (paths, q_root, include_deep) = {
        let c = controller.lock().unwrap_or_else(|e| e.into_inner());
        (
            c.target_paths().to_vec(),
            c.quarantine_root_override.clone(),
            c.report.deep_scan_included,
        )
    };
    thread::spawn(move || {
        let res = execute_unlock_action(
            &paths,
            q_root.as_deref(),
            action,
            false,
            Some(client.as_ref()),
        );
        let should_rescan = res.should_rescan;
        let _ = slint::invoke_from_event_loop(move || {
            if let Some(ui) = weak.upgrade() {
                let mut c = ctrl.lock().unwrap_or_else(|e| e.into_inner());
                c.apply_action_result(&res);
                if should_rescan {
                    if include_deep {
                        c.mark_deep_scan_started();
                    } else {
                        c.mark_fast_scan_started();
                    }
                }
                apply_snapshot_to_window(&ui, &c.snapshot());
                if should_rescan {
                    let latest_paths = c.target_paths().to_vec();
                    drop(c);
                    if include_deep {
                        spawn_deep_probe(&ui, &ctrl, latest_paths, client);
                    } else {
                        spawn_fast_rm_probe(&ui, &ctrl, latest_paths);
                    }
                }
            }
        });
    });
}

// ---------------------------------------------------------------------------
// HKCU 资源管理器静态右键菜单开关辅助（供设置抽屉调用，绝不触碰 HKLM）
// ---------------------------------------------------------------------------

/// 查询当前用户 `HKCU\Software\Classes` 下「解除占用」右键菜单是否已完整启用。
pub fn is_explorer_context_menu_enabled() -> bool {
    query_explorer_context_menu_status().is_fully_registered()
}

/// 返回当前用户 `HKCU\Software\Classes` 下右键菜单的详细注册状态。
pub fn explorer_context_menu_status() -> ContextMenuStatus {
    query_explorer_context_menu_status()
}

/// 在当前用户 `HKCU\Software\Classes` 注册或卸载「解除占用」右键菜单（默认使用当前 exe 路径）。
///
/// 本函数仅操作 `HKCU\Software\Classes\*\shell\FastUnlock` 与 `Directory\shell\FastUnlock`，
/// 绝不修改 `HKLM`，在普通用户权限下即可无 UAC 瞬时完成。
pub fn set_explorer_context_menu_enabled(enabled: bool) -> Result<ContextMenuStatus, UnlockError> {
    if enabled {
        let exe_path = std::env::current_exe()?;
        register_explorer_context_menu(&exe_path)
    } else {
        unregister_explorer_context_menu()?;
        Ok(query_explorer_context_menu_status())
    }
}

/// 指定自定义 `HKCU` 子根（例如 `Software\FastUninstallerTest\<id>\Classes`）注册或卸载右键菜单（供集成测试使用）。
pub fn set_explorer_context_menu_enabled_at(
    hkcu_classes_root: &str,
    enabled: bool,
    exe_path: &Path,
    notify_shell: bool,
) -> Result<ContextMenuStatus, UnlockError> {
    if enabled {
        register_explorer_context_menu_at(hkcu_classes_root, exe_path, notify_shell)
    } else {
        unregister_explorer_context_menu_at(hkcu_classes_root, notify_shell)?;
        Ok(query_explorer_context_menu_status_at(hkcu_classes_root))
    }
}

/// 查询指定 `HKCU` 子根下右键菜单是否已启用（供集成测试使用）。
pub fn query_explorer_context_menu_enabled_at(hkcu_classes_root: &str) -> bool {
    query_explorer_context_menu_status_at(hkcu_classes_root).is_fully_registered()
}
