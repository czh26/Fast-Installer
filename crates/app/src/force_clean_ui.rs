//! 按文件夹 / `.exe` 强制清理弹窗（`force_clean_dialog.slint`）独立 UI 状态控制器与 Win32 辅助模块（P2-3）。
//!
//! 本模块刻意不直接引用 `crate::ForceCleanPreviewUi` 等由 `app.slint` 生成的类型
//! （待 Wave 6 合并由协调者在 `app.slint` / `main.rs` 挂载），所有字段与
//! [`force_clean_dialog.slint`](../ui/force_clean_dialog.slint) 严格 1:1 对齐：
//! - 工具栏「强制清理…」按钮及拖放/`--locate` 未命中入口：[`ForceCleanController::open_empty`]、
//!   [`ForceCleanController::open_from_drop_prompt`]；
//! - 路径输入、预检（仅 PE `VersionInfo` + 安全前置拦截）与全链路扫描裁决：
//!   [`ForceCleanController::mark_analyzing`]、[`ForceCleanController::apply_inspect_result`]、
//!   [`spawn_force_clean_inspect_task`]；
//! - 五分组勾选切换、删除模式切换（隔离区 / 系统回收站）、安全执行清理与撤销中心衔接：
//!   [`ForceCleanController::toggle_item`]、[`ForceCleanController::select_group`]、
//!   [`ForceCleanController::set_use_recycle_bin`]、[`ForceCleanController::build_cleanup_payload`]、
//!   [`spawn_force_clean_cleanup_task`]；
//! - Win32 原生文件夹与 `.exe`/`.lnk` 文件选择对话框：[`pick_folder_dialog`]、[`pick_exe_or_shortcut_dialog`]。
//!
//! # Wave 6 主窗口（`app.slint` / `main.rs`）挂接接口对照
//!
//! 1. **主窗口启动与拖放接入（`drag_drop.rs`）**
//!    - 启动读取 `drag_drop::parse_locate_arg_from_env()`，并在 `start_scan` 首轮扫描完成后对目标路径执行
//!      `drag_drop::dispatch_locate_path(&path, &st.apps)`；
//!    - 主窗口创建并显示后，调用 `drag_drop::install_drop_files_on_current_thread(...)`（持有返回的
//!      `DropTargetRegistration` 至主窗口退出），回调经 `weak.upgrade_in_event_loop` 收集 `st.apps`
//!      并调用 `drag_drop::dispatch_dropped_paths(&paths, &st.apps)`；
//!    - 收到 [`DropLocateAction::LocateExistingApp`]`(instr)` 时：
//!      1) 切至 `instr.category_index`（常规软件即 `0`「全部应用」，商店/便携/系统组件为对应可见标签）；
//!      2) 若 `instr.clear_search` 则清空搜索文本、若 `instr.clear_quick_filters` 则重置筛选胶囊并 `st.recompute()`；
//!      3) 通过 `instr.app_id`（即 `instr.app_index`）选中对应行并调用 `AppTable::select-row(visible_row)` 滚动至可视区；
//!      4) 若 `instr.open_details_drawer` 则打开右侧 `DetailsDrawer` 并更新 `status_text` 为 `instr.status_message`。
//!    - 收到 [`DropLocateAction::PromptForceClean`]`(prompt)` 时：
//!      调用 `ForceCleanController::open_from_drop_prompt(&prompt)` 弹出 `ForceCleanDialog`（展示黄色引导横幅
//!      `"未在已安装列表中找到，是否按此路径强制清理？"` 与预填路径），并可立即触发一次轻量预检。
//!
//! 2. **工具栏「强制清理…」与 `ForceCleanDialog` 回调对接**
//!    - 工具栏新增「强制清理…」按钮，点击后调用 `ForceCleanController::open_empty()` 并展示弹窗；
//!    - `target-path-changed(path)` → `set_target_path_input`；
//!    - `browse-folder-requested()` / `browse-exe-requested()` → 后台/COM 对话框调用
//!      `pick_folder_dialog` / `pick_exe_or_shortcut_dialog` 回填路径并自动触发预检；
//!    - `preview-only-requested(path)` / `start-scan-requested(path)` → `mark_analyzing` +
//!      `spawn_force_clean_inspect_task(..., preview_only, None, ...)`；
//!    - `locate-existing-app-requested()` → 取出 `located_locate_instruction()` 并复用上述主列表定位逻辑关闭弹窗；
//!    - `toggle-item-requested(id)` / `select-group-requested(group_idx, checked)` /
//!      `delete-mode-changed(use_recycle_bin)` → 更新 `ForceCleanController` 并同步快照；
//!    - `confirm-cleanup-requested()` → `build_cleanup_payload()` + `mark_cleaning()` + `spawn_force_clean_cleanup_task`，
//!      完成后 `apply_cleanup_result` 并刷新撤销中心与主软件列表；
//!    - `open-undo-center-requested()` → 关闭弹窗并打开 `UndoDrawer`（定位到 `tx_id`）；
//!    - `close-requested()` → `close()` 并隐藏 `ForceCleanDialog`。

use std::ffi::c_void;
use std::path::PathBuf;
use std::sync::Arc;
use std::thread;

use uninstaller_core::force_clean::{
    ForceCleanInspectResult, LocateMatch, inspect_force_clean_preview, prepare_force_clean,
};
use uninstaller_core::ipc::ElevatedClient;
use uninstaller_core::leftovers::{ScanContext, match_terms};
use uninstaller_core::model::{InstalledApp, LeftoverKind};
use uninstaller_core::quarantine::{CleanupOptions, DeleteMode, format_bytes_human};
use uninstaller_core::safety::{EvaluatedItem, EvaluatedLeftovers, SafetyGroup};
use uninstaller_core::workflow::{
    CleanupExecutionResult, LeftoverSession, WorkflowError, execute_checked_cleanup,
};
use windows::Win32::Foundation::{HWND, RPC_E_CHANGED_MODE, S_FALSE, S_OK};
use windows::Win32::System::Com::{
    CLSCTX_INPROC_SERVER, COINIT_APARTMENTTHREADED, COINIT_DISABLE_OLE1DDE, CoCreateInstance,
    CoInitializeEx, CoTaskMemFree, CoUninitialize,
};
use windows::Win32::UI::Shell::{
    FOS_FILEMUSTEXIST, FOS_FORCEFILESYSTEM, FOS_NOCHANGEDIR, FOS_NODEREFERENCELINKS,
    FOS_PATHMUSTEXIST, FOS_PICKFOLDERS, FileOpenDialog, IFileOpenDialog, SIGDN_FILESYSPATH,
};
use windows::core::{HSTRING, PWSTR, w};

/// `HRESULT_FROM_WIN32(ERROR_CANCELLED = 1223)`（用户取消文件/文件夹选择框时的标准返回码）。
const HRESULT_ERROR_CANCELLED: i32 = 0x8007_04C7_u32 as i32;

use crate::drag_drop::{
    FORCE_CLEAN_NOT_FOUND_PROMPT, ForceCleanPrefillPrompt, UiLocateInstruction,
    locate_match_to_instruction,
};

/// 对应 `force_clean_dialog.slint` 中 `ForceCleanPreviewUi` 的纯 Rust 视图数据。
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ForceCleanPreviewView {
    /// 是否包含可用目标预览信息。
    pub has_preview: bool,
    /// 目标软件名称（优先 PE `ProductName`，其次 `FileDescription` / 目录推断）。
    pub app_name: String,
    /// 发布者 / 公司名（PE `CompanyName`）。
    pub publisher: String,
    /// 版本号（PE `FileVersion` / `ProductVersion`）。
    pub version: String,
    /// 文件描述（PE `FileDescription`）。
    pub file_description: String,
    /// 选中或遴选的主 `.exe` 路径。
    pub main_exe: String,
    /// 锚点安装目录路径。
    pub target_dir: String,
    /// 经 `.lnk` 解析与规范化后的目标路径。
    pub resolved_target: String,
    /// 若输入来自 `.lnk` 快捷方式，记录原始 `.lnk` 路径。
    pub shortcut_path: String,
    /// 经 P1-3 `match_terms` 构造出的匹配词摘要。
    pub inferred_terms: String,
    /// 说明信息来源（PE `VersionInfo` 或文件夹名推断）。
    pub pe_source_note: String,
}

/// 对应 `leftover_dialog.slint` 中 `LeftoverRowUi` 的纯 Rust 视图数据。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ForceCleanLeftoverRowView {
    /// 条目唯一 ID。
    pub id: String,
    /// 资源类别中文标签。
    pub kind_label: String,
    /// 磁盘路径、注册表键/值或系统级对象定位文本。
    pub location: String,
    /// 人类可读体积文本。
    pub size_text: String,
    /// 证据首条摘要。
    pub evidence_summary: String,
    /// 完整证据描述拼接。
    pub evidence_full: String,
    /// 安全分组编号（`0..=4`）。
    pub group: i32,
    /// 当前是否勾选。
    pub checked: bool,
    /// 是否被安全引擎阻断。
    pub blocked: bool,
    /// 阻断原因或高风险提示（如驱动 BSOD 警告）。
    pub reason: String,
}

impl ForceCleanLeftoverRowView {
    /// 从 [`EvaluatedItem`] 构造强制清理残留列表行视图。
    pub fn from_evaluated(entry: &EvaluatedItem, group_idx: i32, checked: bool) -> Self {
        let evidence_list: Vec<String> = entry
            .item
            .evidence
            .iter()
            .map(|e| e.description())
            .collect();
        let evidence_summary = evidence_list
            .first()
            .cloned()
            .unwrap_or_else(|| "候选残留".to_owned());
        let mut evidence_full = if evidence_list.is_empty() {
            "无附加证据".to_owned()
        } else {
            evidence_list.join("；")
        };
        let blocked = !entry.verdict.allowed;
        let show_alert_reason = blocked || entry.verdict.danger_warning;
        let reason = if show_alert_reason {
            entry.verdict.reasons.join("；")
        } else {
            if !entry.verdict.reasons.is_empty() {
                let notes = entry.verdict.reasons.join("；");
                if evidence_list.is_empty() {
                    evidence_full = notes;
                } else {
                    evidence_full = format!("{evidence_full}\n裁决说明：{notes}");
                }
            }
            String::new()
        };

        let size_text = if entry.item.size_bytes == 0
            && !matches!(
                entry.item.kind,
                LeftoverKind::File | LeftoverKind::Dir | LeftoverKind::Shortcut
            ) {
            String::new()
        } else {
            format_bytes_human(entry.item.size_bytes)
        };

        Self {
            id: entry.item.id.clone(),
            kind_label: entry.item.kind.label().to_owned(),
            location: entry.item.location.display_path(),
            size_text,
            evidence_summary,
            evidence_full,
            group: group_idx,
            checked: !blocked && checked,
            blocked,
            reason,
        }
    }
}

/// 绑定到 `ForceCleanDialog`（`force_clean_dialog.slint`）的完整不可变状态快照。
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ForceCleanDialogSnapshot {
    pub dialog_open: bool,
    pub target_path_input: String,
    pub from_drop_not_found: bool,
    pub drop_guidance_text: String,
    pub is_analyzing: bool,
    pub is_cleaning: bool,
    pub status_text: String,
    pub precheck_blocked: bool,
    pub blocked_kind_label: String,
    pub blocked_reason: String,
    pub conflicting_apps_text: String,
    pub has_located_match: bool,
    pub located_app_name: String,
    pub located_app_detail: String,
    pub located_app_index: Option<usize>,
    pub preview: ForceCleanPreviewView,
    pub has_scan_result: bool,
    pub leftover_rows: Vec<ForceCleanLeftoverRowView>,
    pub high_count: i32,
    pub personal_count: i32,
    pub medium_count: i32,
    pub low_count: i32,
    pub blocked_count: i32,
    pub selected_count: i32,
    pub selected_size_text: String,
    pub use_recycle_bin: bool,
    pub show_low_confidence: bool,
    pub has_cleanup_result: bool,
    pub cleanup_summary_text: String,
    pub tx_id: String,
}

/// 强制清理弹窗状态控制器（管理路径输入、前置安全校验、五分组会话与事务清理状态）。
#[derive(Debug, Clone)]
pub struct ForceCleanController {
    dialog_open: bool,
    target_path_input: String,
    from_drop_not_found: bool,
    drop_guidance_text: String,
    is_analyzing: bool,
    is_cleaning: bool,
    status_text: String,
    precheck_blocked: bool,
    blocked_kind_label: String,
    blocked_reason: String,
    conflicting_apps_text: String,
    located_match: Option<LocateMatch>,
    preview: ForceCleanPreviewView,
    session: Option<LeftoverSession>,
    use_recycle_bin: bool,
    show_low_confidence: bool,
    cleanup_result: Option<CleanupExecutionResult>,
    cleanup_summary_text: String,
    tx_id: String,
}

impl Default for ForceCleanController {
    fn default() -> Self {
        Self::new()
    }
}

impl ForceCleanController {
    /// 创建处于关闭初始态的强制清理控制器。
    pub fn new() -> Self {
        Self {
            dialog_open: false,
            target_path_input: String::new(),
            from_drop_not_found: false,
            drop_guidance_text: FORCE_CLEAN_NOT_FOUND_PROMPT.to_owned(),
            is_analyzing: false,
            is_cleaning: false,
            status_text: "请选择或输入待清理的文件夹或 .exe 路径。".to_owned(),
            precheck_blocked: false,
            blocked_kind_label: String::new(),
            blocked_reason: String::new(),
            conflicting_apps_text: String::new(),
            located_match: None,
            preview: ForceCleanPreviewView::default(),
            session: None,
            use_recycle_bin: false,
            show_low_confidence: false,
            cleanup_result: None,
            cleanup_summary_text: String::new(),
            tx_id: String::new(),
        }
    }

    /// 从工具栏「强制清理…」入口打开空白强制清理弹窗。
    pub fn open_empty(&mut self) -> ForceCleanDialogSnapshot {
        self.reset_results();
        self.dialog_open = true;
        self.target_path_input.clear();
        self.from_drop_not_found = false;
        self.drop_guidance_text = FORCE_CLEAN_NOT_FOUND_PROMPT.to_owned();
        self.use_recycle_bin = false;
        self.show_low_confidence = false;
        self.status_text = "请选择或输入待清理的文件夹、.exe 或 .lnk 路径。".to_owned();
        self.snapshot()
    }

    /// 从拖放或 `--locate` 未命中已安装列表的引导提示打开弹窗并预填目标路径。
    pub fn open_from_drop_prompt(
        &mut self,
        prompt: &ForceCleanPrefillPrompt,
    ) -> ForceCleanDialogSnapshot {
        self.reset_results();
        self.dialog_open = true;
        self.target_path_input = prompt.prefill_path.display().to_string();
        self.from_drop_not_found = true;
        self.drop_guidance_text = prompt.prompt_message.clone();
        self.use_recycle_bin = false;
        self.show_low_confidence = false;
        self.status_text = match &prompt.shortcut_path {
            Some(lnk) => format!(
                "{}（已从快捷方式 {} 解析目标路径）",
                prompt.prompt_message,
                lnk.display()
            ),
            None => format!("{} 请确认后点击「扫描关联残留」。", prompt.prompt_message),
        };
        self.snapshot()
    }

    /// 关闭强制清理弹窗（保留或重置瞬态正在进行状态交由主窗口决定）。
    pub fn close(&mut self) -> ForceCleanDialogSnapshot {
        self.dialog_open = false;
        self.is_analyzing = false;
        self.is_cleaning = false;
        self.snapshot()
    }

    /// 更新路径输入框内容，并清除之前路径遗留的预检/扫描/拦截/完成结果。
    pub fn set_target_path_input(&mut self, path: &str) -> ForceCleanDialogSnapshot {
        if self.target_path_input != path {
            self.target_path_input = path.to_owned();
            self.reset_results();
            self.status_text = if path.trim().is_empty() {
                "请选择或输入待清理的文件夹或 .exe 路径。".to_owned()
            } else {
                "路径已更新，可点击「预检路径」或「扫描关联残留」。".to_owned()
            };
        }
        self.snapshot()
    }

    /// 标记已开始后台路径预检或全链路残留扫描。
    pub fn mark_analyzing(&mut self, path: &str, preview_only: bool) -> ForceCleanDialogSnapshot {
        self.target_path_input = path.to_owned();
        self.reset_results();
        self.is_analyzing = true;
        self.status_text = if preview_only {
            format!("正在对「{path}」执行安全校验与 PE VersionInfo 预检…")
        } else {
            format!("正在对「{path}」执行安全校验、PE 解析与全链路残留扫描…")
        };
        self.snapshot()
    }

    /// 应用核心层 [`inspect_force_clean_preview`] 或 [`prepare_force_clean`] 的结果到当前会话。
    pub fn apply_inspect_result(
        &mut self,
        result: ForceCleanInspectResult,
        preview_only: bool,
    ) -> ForceCleanDialogSnapshot {
        self.is_analyzing = false;
        self.is_cleaning = false;
        self.cleanup_result = None;
        self.cleanup_summary_text.clear();
        self.tx_id.clear();
        self.located_match = result.located_match.clone();
        self.preview = build_preview_view(&result);

        match result.precheck {
            Err(blocked) => {
                self.precheck_blocked = true;
                self.blocked_kind_label = blocked.kind.label().to_owned();
                self.blocked_reason = blocked.message.clone();
                self.conflicting_apps_text = blocked.conflicting_apps.join("、");
                self.session = None;
                self.status_text = format!(
                    "已拦截危险目标（{}）：{}",
                    self.blocked_kind_label, self.blocked_reason
                );
            }
            Ok(valid_dir) => {
                self.precheck_blocked = false;
                self.blocked_kind_label.clear();
                self.blocked_reason.clear();
                self.conflicting_apps_text.clear();

                if preview_only {
                    self.session = None;
                    let app_label = if self.preview.has_preview {
                        self.preview.app_name.as_str()
                    } else {
                        "目标目录"
                    };
                    self.status_text = format!(
                        "预检通过：「{app_label}」（{}），可点击「扫描关联残留」开始扫描。",
                        valid_dir.display()
                    );
                } else if let Some(session) = result.session {
                    let ms = session.scan_elapsed.as_secs_f64() * 1000.0;
                    let total = session.evaluated.items.len();
                    let high = session.evaluated.high_program_residue.len();
                    let personal = session.evaluated.personal_data.len();
                    let stats = session.selection_stats();
                    self.status_text = format!(
                        "扫描完成（用时 {ms:.1} ms）：共 {total} 项（程序残留 {high} · 个人数据 {personal}），默认勾选 {} 项（约 {}）",
                        stats.selected_count,
                        format_bytes_human(stats.selected_bytes)
                    );
                    self.session = Some(session);
                } else {
                    self.session = None;
                    self.status_text = "安全校验通过，但未产出扫描会话。".to_owned();
                }
            }
        }

        self.snapshot()
    }

    /// 当存在最长前缀命中的已安装软件时，生成供主界面跳转的 [`UiLocateInstruction`]。
    pub fn located_locate_instruction(&self) -> Option<UiLocateInstruction> {
        self.located_match.clone().map(locate_match_to_instruction)
    }

    /// 切换当前扫描会话中指定残留项的勾选状态（`Blocked` 组条目禁止勾选）。
    pub fn toggle_item(&mut self, item_id: &str) -> ForceCleanDialogSnapshot {
        if let Some(session) = self.session.as_mut() {
            let next = !session.is_checked(item_id);
            if !session.set_checked(item_id, next) && next {
                self.status_text = "该条目已被安全策略锁定阻止，禁止勾选清理。".to_owned();
            }
        }
        self.snapshot()
    }

    /// 批量设置指定安全分组的全选/取消状态（`0=高置信, 1=个人数据, 2=疑似, 3=低置信`）。
    pub fn select_group(&mut self, group_idx: i32, checked: bool) -> ForceCleanDialogSnapshot {
        if let Some(group) = safety_group_from_index(group_idx)
            && let Some(session) = self.session.as_mut()
        {
            session.set_group_checked(group, checked);
        }
        self.snapshot()
    }

    /// 切换删除方式：`false` = 自管事务隔离区（默认可 100% 撤销），`true` = 系统回收站。
    pub fn set_use_recycle_bin(&mut self, use_recycle_bin: bool) -> ForceCleanDialogSnapshot {
        self.use_recycle_bin = use_recycle_bin;
        self.snapshot()
    }

    /// 切换是否展开显示低置信度弱匹配残留条目。
    pub fn set_show_low_confidence(&mut self, show: bool) -> ForceCleanDialogSnapshot {
        self.show_low_confidence = show;
        self.snapshot()
    }

    /// 返回当前所选删除模式。
    pub fn delete_mode(&self) -> DeleteMode {
        if self.use_recycle_bin {
            DeleteMode::RecycleBin
        } else {
            DeleteMode::Quarantine
        }
    }

    /// 构造提交给 [`spawn_force_clean_cleanup_task`] / [`execute_checked_cleanup`] 的执行载荷。
    pub fn build_cleanup_payload(
        &self,
    ) -> Option<(InstalledApp, EvaluatedLeftovers, Vec<String>, DeleteMode)> {
        if self.precheck_blocked || self.is_analyzing || self.is_cleaning {
            return None;
        }
        let session = self.session.as_ref()?;
        let selected_ids = session.selected_ids();
        if selected_ids.is_empty() {
            return None;
        }
        Some((
            session.app.clone(),
            session.evaluated.clone(),
            selected_ids,
            self.delete_mode(),
        ))
    }

    /// 标记开始执行隔离区/回收站清理事务。
    pub fn mark_cleaning(&mut self) -> ForceCleanDialogSnapshot {
        self.is_cleaning = true;
        self.status_text = format!("正在执行强制清理（模式：{}）…", self.delete_mode().label());
        self.snapshot()
    }

    /// 应用 [`execute_checked_cleanup`] 的执行结果并切换为结果卡或错误提示状态。
    pub fn apply_cleanup_result(
        &mut self,
        result: Result<CleanupExecutionResult, WorkflowError>,
    ) -> ForceCleanDialogSnapshot {
        self.is_cleaning = false;
        match result {
            Ok(exec) => {
                let tx_id = exec.report.manifest.tx_id.clone();
                let freed = format_bytes_human(exec.report.manifest.total_bytes_freed);
                let ok_cnt = exec.report.succeeded_count;
                let fail_cnt = exec.report.failed_count;
                let mode_note = if self.use_recycle_bin {
                    "文件系统已送入回收站，注册表/系统对象变更已备份至事务清单。"
                } else {
                    "所有文件与注册表/系统对象已安全隔离，可在「撤销中心」随时一键还原。"
                };
                let summary = if fail_cnt == 0 {
                    format!("成功清理 {ok_cnt} 项（共释放 {freed}）。{mode_note}")
                } else {
                    format!(
                        "成功清理 {ok_cnt} 项（释放 {freed}），另有 {fail_cnt} 项失败（可能正被占用，请查看操作日志或重启后重试）。"
                    )
                };
                self.session = None;
                self.tx_id = tx_id;
                self.cleanup_summary_text = summary.clone();
                self.cleanup_result = Some(exec);
                self.status_text = summary;
            }
            Err(WorkflowError::Quarantine(err)) => {
                self.status_text = format!("强制清理已中止或失败：{err}");
            }
            Err(err) => {
                self.status_text = format!("执行强制清理失败：{err}");
            }
        }
        self.snapshot()
    }

    /// 返回当前已提交事务的事务 ID（若有）。
    pub fn active_tx_id(&self) -> &str {
        &self.tx_id
    }

    /// 生成当前控制器状态的完整不可变 UI 快照。
    pub fn snapshot(&self) -> ForceCleanDialogSnapshot {
        let (has_located_match, located_app_name, located_app_detail, located_app_index) =
            match &self.located_match {
                Some(m) => (
                    true,
                    m.app.display_name().to_owned(),
                    format!(
                        "命中来源：{} · 匹配目录：{}",
                        m.matched_source.label(),
                        m.matched_dir.display()
                    ),
                    Some(m.app_index),
                ),
                None => (false, String::new(), String::new(), None),
            };

        let (
            has_scan_result,
            leftover_rows,
            high_count,
            personal_count,
            medium_count,
            low_count,
            blocked_count,
            selected_count,
            selected_size_text,
        ) = match &self.session {
            Some(session) => {
                let eval = &session.evaluated;
                let mut rows = Vec::with_capacity(eval.items.len());
                append_group_rows(&eval.high_program_residue, 0, session, &mut rows);
                append_group_rows(&eval.personal_data, 1, session, &mut rows);
                append_group_rows(&eval.medium_suspected, 2, session, &mut rows);
                append_group_rows(&eval.low_confidence, 3, session, &mut rows);
                append_group_rows(&eval.blocked, 4, session, &mut rows);

                let stats = session.selection_stats();
                (
                    true,
                    rows,
                    eval.high_program_residue.len() as i32,
                    eval.personal_data.len() as i32,
                    eval.medium_suspected.len() as i32,
                    eval.low_confidence.len() as i32,
                    eval.blocked.len() as i32,
                    stats.selected_count as i32,
                    format_bytes_human(stats.selected_bytes),
                )
            }
            None => (false, Vec::new(), 0, 0, 0, 0, 0, 0, "0 B".to_owned()),
        };

        ForceCleanDialogSnapshot {
            dialog_open: self.dialog_open,
            target_path_input: self.target_path_input.clone(),
            from_drop_not_found: self.from_drop_not_found,
            drop_guidance_text: self.drop_guidance_text.clone(),
            is_analyzing: self.is_analyzing,
            is_cleaning: self.is_cleaning,
            status_text: self.status_text.clone(),
            precheck_blocked: self.precheck_blocked,
            blocked_kind_label: self.blocked_kind_label.clone(),
            blocked_reason: self.blocked_reason.clone(),
            conflicting_apps_text: self.conflicting_apps_text.clone(),
            has_located_match,
            located_app_name,
            located_app_detail,
            located_app_index,
            preview: self.preview.clone(),
            has_scan_result,
            leftover_rows,
            high_count,
            personal_count,
            medium_count,
            low_count,
            blocked_count,
            selected_count,
            selected_size_text,
            use_recycle_bin: self.use_recycle_bin,
            show_low_confidence: self.show_low_confidence,
            has_cleanup_result: self.cleanup_result.is_some(),
            cleanup_summary_text: self.cleanup_summary_text.clone(),
            tx_id: self.tx_id.clone(),
        }
    }

    fn reset_results(&mut self) {
        self.is_analyzing = false;
        self.is_cleaning = false;
        self.precheck_blocked = false;
        self.blocked_kind_label.clear();
        self.blocked_reason.clear();
        self.conflicting_apps_text.clear();
        self.located_match = None;
        self.preview = ForceCleanPreviewView::default();
        self.session = None;
        self.cleanup_result = None;
        self.cleanup_summary_text.clear();
        self.tx_id.clear();
    }
}

/// 在后台线程执行强制清理安全预检或全链路扫描，完成后回调 `on_done`（供 UI 经 `upgrade_in_event_loop` 回填）。
pub fn spawn_force_clean_inspect_task<C>(
    raw_target: PathBuf,
    all_apps: Vec<InstalledApp>,
    preview_only: bool,
    scan_ctx_override: Option<ScanContext>,
    on_done: C,
) where
    C: FnOnce(Result<ForceCleanInspectResult, String>) + Send + 'static,
{
    let _ = thread::Builder::new()
        .name("fu-force-clean-scan".to_owned())
        .spawn(move || {
            let ctx_res = match scan_ctx_override {
                Some(ctx) => Ok(ctx),
                None => ScanContext::capture_current(all_apps.clone()).map_err(|e| e.to_string()),
            };
            let res = ctx_res.map(|scan_ctx| {
                if preview_only {
                    inspect_force_clean_preview(&raw_target, &all_apps, &scan_ctx)
                } else {
                    prepare_force_clean(&raw_target, &all_apps, &scan_ctx)
                }
            });
            on_done(res);
        });
}

/// 在后台线程执行强制清理选定条目的隔离区/回收站事务，完成后回调 `on_done`。
pub fn spawn_force_clean_cleanup_task<C>(
    app: InstalledApp,
    evaluated: EvaluatedLeftovers,
    selected_ids: Vec<String>,
    cleanup_opts: CleanupOptions,
    client: Option<Arc<ElevatedClient>>,
    on_done: C,
) where
    C: FnOnce(Result<CleanupExecutionResult, WorkflowError>) + Send + 'static,
{
    let _ = thread::Builder::new()
        .name("fu-force-clean-exec".to_owned())
        .spawn(move || {
            let res = execute_checked_cleanup(
                &app,
                &evaluated,
                &selected_ids,
                &cleanup_opts,
                client.as_deref(),
                None,
            );
            on_done(res);
        });
}

/// 弹出 Windows 原生「选择文件夹」对话框（供 UI 点击「选择文件夹」调用）。
pub fn pick_folder_dialog(owner_hwnd_raw: Option<isize>) -> Result<Option<PathBuf>, String> {
    run_file_open_dialog(owner_hwnd_raw, true, "选择要强制清理的软件文件夹")
}

/// 弹出 Windows 原生「选择 .exe / .lnk」对话框（供 UI 点击「选择 .exe」调用）。
pub fn pick_exe_or_shortcut_dialog(
    owner_hwnd_raw: Option<isize>,
) -> Result<Option<PathBuf>, String> {
    run_file_open_dialog(
        owner_hwnd_raw,
        false,
        "选择软件主程序 (.exe) 或快捷方式 (.lnk)",
    )
}

/// 弹出 Windows 原生「选择安装包 (.exe / .msi)」对话框（供 Install & Trace 向导浏览选择安装包）。
#[allow(dead_code)]
pub fn pick_installer_dialog(owner_hwnd_raw: Option<isize>) -> Result<Option<PathBuf>, String> {
    run_file_open_dialog(
        owner_hwnd_raw,
        false,
        "选择要追踪安装的安装包 (.exe / .msi)",
    )
}

/// 弹出 Windows 原生「选择被占用文件」对话框（供侧栏「解除文件占用」使用）。
#[allow(dead_code)]
pub fn pick_unlock_file_dialog(owner_hwnd_raw: Option<isize>) -> Result<Option<PathBuf>, String> {
    run_file_open_dialog(owner_hwnd_raw, false, "选择要解除占用的文件")
}

/// 弹出 Windows 原生「选择被占用文件夹」对话框（供侧栏「解除文件占用」使用）。
#[allow(dead_code)]
pub fn pick_unlock_folder_dialog(owner_hwnd_raw: Option<isize>) -> Result<Option<PathBuf>, String> {
    run_file_open_dialog(owner_hwnd_raw, true, "选择要解除占用的文件夹")
}

struct ComStaGuard(bool);

impl ComStaGuard {
    fn init() -> Result<Self, String> {
        // SAFETY: 在当前线程初始化 STA COM（用于 `IFileOpenDialog`），通过 `Drop` 配对释放。
        let hr = unsafe { CoInitializeEx(None, COINIT_APARTMENTTHREADED | COINIT_DISABLE_OLE1DDE) };
        if hr == S_OK || hr == S_FALSE {
            Ok(Self(true))
        } else if hr == RPC_E_CHANGED_MODE {
            Ok(Self(false))
        } else {
            Err(format!("初始化 COM STA 失败：{hr:?}"))
        }
    }
}

impl Drop for ComStaGuard {
    fn drop(&mut self) {
        if self.0 {
            // SAFETY: 与成功返回 `S_OK` / `S_FALSE` 的 `CoInitializeEx` 配对释放。
            unsafe {
                CoUninitialize();
            }
        }
    }
}

struct CoTaskPwstrGuard(PWSTR);

impl Drop for CoTaskPwstrGuard {
    fn drop(&mut self) {
        if !self.0.is_null() {
            // SAFETY: `self.0` 由 `IShellItem::GetDisplayName` 分配，必须调用 `CoTaskMemFree` 释放。
            unsafe {
                CoTaskMemFree(Some(self.0.0.cast()));
            }
        }
    }
}

fn run_file_open_dialog(
    owner_hwnd_raw: Option<isize>,
    pick_folders: bool,
    title: &str,
) -> Result<Option<PathBuf>, String> {
    let _com = ComStaGuard::init()?;
    // SAFETY: 当前线程已初始化 STA COM，`FileOpenDialog` 为系统内置 CLSID，智能指针离开作用域自动 `Release`。
    let dialog: IFileOpenDialog =
        unsafe { CoCreateInstance(&FileOpenDialog, None, CLSCTX_INPROC_SERVER) }
            .map_err(|e| format!("创建文件选择对话框失败：{e}"))?;

    let mut flags = FOS_FORCEFILESYSTEM | FOS_PATHMUSTEXIST | FOS_NOCHANGEDIR;
    if pick_folders {
        flags |= FOS_PICKFOLDERS;
    } else {
        flags |= FOS_FILEMUSTEXIST | FOS_NODEREFERENCELINKS;
    }

    // SAFETY: `dialog` 为有效 COM 对象；传入合法选项标志位与标题文本（不依赖额外 `Shell_Common` 过滤器特性）。
    unsafe {
        dialog
            .SetOptions(flags)
            .map_err(|e| format!("设置文件对话框选项失败：{e}"))?;
        let title_h = HSTRING::from(title);
        dialog
            .SetTitle(&title_h)
            .map_err(|e| format!("设置文件对话框标题失败：{e}"))?;
        if !pick_folders {
            let _ = dialog.SetDefaultExtension(w!("exe"));
        }
    }

    let owner = owner_hwnd_raw
        .filter(|&raw| raw != 0)
        .map(|raw| HWND(raw as *mut c_void));

    // SAFETY: `owner` 为 `None` 或有效主窗口句柄；模态显示并等待用户选择或取消。
    if let Err(err) = unsafe { dialog.Show(owner) } {
        if err.code().0 == HRESULT_ERROR_CANCELLED {
            return Ok(None);
        }
        return Err(format!("显示文件选择对话框失败：{err}"));
    }

    // SAFETY: `Show` 成功返回后 `GetResult` 返回有效的 `IShellItem`。
    let item = unsafe { dialog.GetResult() }.map_err(|e| format!("读取选中项失败：{e}"))?;
    // SAFETY: 请求文件系统绝对路径，返回 `PWSTR` 立即交给 `CoTaskPwstrGuard` 托管释放。
    let raw_pwstr = unsafe { item.GetDisplayName(SIGDN_FILESYSPATH) }
        .map_err(|e| format!("解析选中路径失败：{e}"))?;
    let guard = CoTaskPwstrGuard(raw_pwstr);
    // SAFETY: `GetDisplayName` 返回以 `\0` 结尾的合法 UTF-16 字符串。
    let path_str = unsafe { guard.0.to_string() }.map_err(|e| format!("解码选中路径失败：{e}"))?;
    let trimmed = path_str.trim();
    if trimmed.is_empty() {
        Ok(None)
    } else {
        Ok(Some(PathBuf::from(trimmed)))
    }
}

fn build_preview_view(result: &ForceCleanInspectResult) -> ForceCleanPreviewView {
    let Some(v_app) = result.virtual_app.as_ref() else {
        return ForceCleanPreviewView::default();
    };

    let terms = match_terms(v_app);
    let mut term_parts = Vec::new();
    if !terms.app_terms.is_empty() {
        term_parts.push(format!("名称[{}]", terms.app_terms.join(", ")));
    }
    if !terms.publisher_terms.is_empty() {
        term_parts.push(format!("厂商[{}]", terms.publisher_terms.join(", ")));
    }
    if !terms.exe_names.is_empty() {
        term_parts.push(format!("可执行[{}]", terms.exe_names.join(", ")));
    }
    if !terms.install_dir_names.is_empty() {
        term_parts.push(format!("目录[{}]", terms.install_dir_names.join(", ")));
    }

    let file_description = result
        .pe_version_info
        .as_ref()
        .and_then(|vi| vi.file_description.clone())
        .unwrap_or_default();

    let pe_source_note = match (&result.main_exe, &result.pe_version_info) {
        (Some(exe), Some(vi)) if !vi.is_empty() => format!(
            "已从主程序 {} 读取 PE VersionInfo 构造虚拟锚点",
            exe.file_name().and_then(|n| n.to_str()).unwrap_or("主程序")
        ),
        (Some(exe), _) => format!(
            "主程序 {} 未包含完整 PE VersionInfo，已结合目录名推断",
            exe.file_name().and_then(|n| n.to_str()).unwrap_or("主程序")
        ),
        (None, _) => "未在目标目录发现可执行文件，已按文件夹名称构造虚拟锚点".to_owned(),
    };

    ForceCleanPreviewView {
        has_preview: true,
        app_name: v_app.display_name().to_owned(),
        publisher: v_app.publisher.clone(),
        version: v_app.version.clone(),
        file_description,
        main_exe: result
            .main_exe
            .as_ref()
            .map(|p| p.display().to_string())
            .unwrap_or_default(),
        target_dir: result
            .target_dir
            .as_ref()
            .map(|p| p.display().to_string())
            .unwrap_or_else(|| v_app.install_location.clone()),
        resolved_target: result
            .resolved_target
            .as_ref()
            .map(|p| p.display().to_string())
            .unwrap_or_default(),
        shortcut_path: result
            .shortcut_path
            .as_ref()
            .map(|p| p.display().to_string())
            .unwrap_or_default(),
        inferred_terms: term_parts.join(" · "),
        pe_source_note,
    }
}

fn append_group_rows(
    entries: &[EvaluatedItem],
    group_idx: i32,
    session: &LeftoverSession,
    out: &mut Vec<ForceCleanLeftoverRowView>,
) {
    for entry in entries {
        let checked = session.is_checked(&entry.item.id);
        out.push(ForceCleanLeftoverRowView::from_evaluated(
            entry, group_idx, checked,
        ));
    }
}

fn safety_group_from_index(idx: i32) -> Option<SafetyGroup> {
    match idx {
        0 => Some(SafetyGroup::HighProgramResidue),
        1 => Some(SafetyGroup::PersonalData),
        2 => Some(SafetyGroup::MediumSuspected),
        3 => Some(SafetyGroup::LowConfidence),
        4 => Some(SafetyGroup::Blocked),
        _ => None,
    }
}
