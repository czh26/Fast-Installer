#[path = "../src/batch_ui.rs"]
mod batch_ui;

use std::fs;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::mpsc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use batch_ui::{
    BatchLeftoverGroupView, BatchLeftoverRowView, BatchQueueController, BatchQueueItemView,
    batch_button_enabled, batch_button_label, batch_status_code, detect_app_installer_info,
    spawn_batch_cleanup_task, spawn_batch_queue_task,
};
use uninstaller_core::model::{
    AppFlags, Confidence, DataNature, Evidence, InstalledApp, LeftoverItem, LeftoverKind,
    LeftoverLocation, Scope, SourceKind,
};
use uninstaller_core::quarantine::{CleanupOptions, list_transactions_in};
use uninstaller_core::safety::{KnownFoldersBlacklist, SafetyContext, evaluate_leftovers};
use uninstaller_core::uninstall::{
    BatchAppLeftovers, BatchItemStatus, BatchQueueConfig, BatchQueueControl, BatchQueueEvent,
    BatchQueueItem, BatchQueueReport, INTERACTIVE_UNINSTALL_PROMPT, InstallerKind, RunOptions,
    execute_batch_leftover_cleanups,
};

static BATCH_UI_SEQ: AtomicU64 = AtomicU64::new(0);

struct TempDirGuard {
    path: PathBuf,
}

impl TempDirGuard {
    fn new(tag: &str) -> Self {
        let unique = format!(
            "fu_p2_1_ui_{tag}_{}_{}_{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0),
            BATCH_UI_SEQ.fetch_add(1, Ordering::Relaxed)
        );
        let path = std::env::temp_dir().join(unique);
        fs::create_dir_all(&path).expect("创建批量 UI 测试临时目录失败");
        Self { path }
    }
}

impl Drop for TempDirGuard {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

#[test]
fn toolbar_and_details_installer_helpers_work() {
    assert_eq!(batch_button_label(0), "批量卸载");
    assert_eq!(batch_button_label(3), "批量卸载 (3)");
    assert!(!batch_button_enabled(false, 0));
    assert!(!batch_button_enabled(true, 3));
    assert!(batch_button_enabled(false, 3));

    // MSI
    let msi_app = InstalledApp {
        key_name: "{11111111-2222-3333-4444-555555555555}".to_owned(),
        name: "MSI Demo".to_owned(),
        is_msi: true,
        flags: AppFlags::WINDOWS_INSTALLER,
        uninstall_string: "MsiExec.exe /I{11111111-2222-3333-4444-555555555555}".to_owned(),
        ..Default::default()
    };
    let msi_info = detect_app_installer_info(&msi_app);
    assert_eq!(msi_info.kind, InstallerKind::Msi);
    assert_eq!(msi_info.short_label, "MSI");
    assert!(msi_info.supports_silent);
    assert!(msi_info.silent_command_preview.contains("/qn /norestart"));

    // NSIS (_?=)
    let nsis_app = InstalledApp {
        key_name: "NsisDemo".to_owned(),
        name: "NSIS Demo".to_owned(),
        install_location: r"C:\Program Files\Nsis Demo".to_owned(),
        uninstall_string:
            r#""C:\Program Files\Nsis Demo\uninst.exe" /S _?=C:\Program Files\Nsis Demo"#.to_owned(),
        ..Default::default()
    };
    let nsis_info = detect_app_installer_info(&nsis_app);
    assert_eq!(nsis_info.kind, InstallerKind::Nsis);
    assert!(nsis_info.supports_silent);
    assert!(nsis_info.note.contains("_?="));

    // Unknown without QuietUninstallString
    let unknown_app = InstalledApp {
        key_name: "CustomDemo".to_owned(),
        name: "Custom Demo".to_owned(),
        uninstall_string: r#""C:\Tools\Custom\uninst.exe""#.to_owned(),
        ..Default::default()
    };
    let unknown_info = detect_app_installer_info(&unknown_app);
    assert_eq!(unknown_info.kind, InstallerKind::Unknown);
    assert!(!unknown_info.supports_silent);
    assert!(unknown_info.silent_command_preview.is_empty());

    // UWP normal & system component
    let uwp_ok = InstalledApp {
        key_name: "Demo.Uwp_1.0_x64__abc".to_owned(),
        package_id: "Demo.Uwp_1.0_x64__abc".to_owned(),
        source_kind: SourceKind::Uwp,
        ..Default::default()
    };
    let uwp_ok_info = detect_app_installer_info(&uwp_ok);
    assert!(uwp_ok_info.supports_silent);
    assert_eq!(uwp_ok_info.short_label, "UWP");

    let uwp_sys = InstalledApp {
        flags: AppFlags::SYSTEM_COMPONENT,
        ..uwp_ok
    };
    assert!(!detect_app_installer_info(&uwp_sys).supports_silent);
}

#[test]
fn batch_queue_controller_lifecycle_interactive_lock_and_per_app_transactions() {
    let temp = TempDirGuard::new("lifecycle");
    let q_root = temp.path.join("Quarantine");
    let dir_a = temp.path.join("AppAlpha");
    let dir_b = temp.path.join("AppBeta");
    fs::create_dir_all(&dir_a).unwrap();
    fs::create_dir_all(&dir_b).unwrap();

    let a_file = dir_a.join("alpha.bin");
    let a_save = dir_a.join("save.sav");
    let b_file = dir_b.join("beta.bin");
    fs::write(&a_file, b"alpha-residue-bytes").unwrap();
    fs::write(&a_save, b"personal-save-data").unwrap();
    fs::write(&b_file, b"beta-residue-bytes").unwrap();

    let app_msi = InstalledApp {
        key_name: "{AAAAAAAA-BBBB-CCCC-DDDD-111111111111}".to_owned(),
        name: "Alpha MSI".to_owned(),
        version: "1.0.0".to_owned(),
        scope: Some(Scope::User),
        is_msi: true,
        flags: AppFlags::WINDOWS_INSTALLER,
        install_location: dir_a.display().to_string(),
        uninstall_string: "MsiExec.exe /I{AAAAAAAA-BBBB-CCCC-DDDD-111111111111}".to_owned(),
        ..Default::default()
    };
    let app_inno = InstalledApp {
        key_name: "BetaInno_is1".to_owned(),
        name: "Beta Inno".to_owned(),
        version: "2.3.4".to_owned(),
        scope: Some(Scope::User),
        install_location: dir_b.display().to_string(),
        uninstall_string: r#""C:\Temp\Fake\unins000.exe""#.to_owned(),
        ..Default::default()
    };
    let app_unknown = InstalledApp {
        key_name: "GammaCustom".to_owned(),
        name: "Gamma 国产自绘".to_owned(),
        uninstall_string: r#""C:\Temp\Fake\gamma_uninst.exe""#.to_owned(),
        ..Default::default()
    };

    let q_items = vec![
        BatchQueueItem::from_app_with_kind("q_msi", app_msi.clone(), InstallerKind::Msi),
        BatchQueueItem::from_app_with_kind("q_inno", app_inno.clone(), InstallerKind::Inno),
        BatchQueueItem::from_app_with_kind(
            "q_unknown",
            app_unknown.clone(),
            InstallerKind::Unknown,
        ),
    ];
    let control = BatchQueueControl::new(q_items);
    let all_apps = vec![app_msi.clone(), app_inno.clone(), app_unknown.clone()];
    let mut controller = BatchQueueController::from_control(control, all_apps);
    assert_eq!(controller.all_installed_apps().len(), 3);

    // 1) 初始态校验：MSI & Inno 默认静默且可切换；Unknown 强制仅交互锁定
    let snap0 = controller.snapshot();
    assert!(!snap0.queue_started);
    assert!(!snap0.cleanup_running);
    assert_eq!(snap0.queue_items.len(), 3);
    assert_eq!(snap0.queue_items[0].installer_kind_label, "MSI");
    assert!(snap0.queue_items[0].can_toggle_mode);
    assert_eq!(snap0.queue_items[2].installer_kind_label, "未知");
    assert!(!snap0.queue_items[2].can_silent);
    assert!(!snap0.queue_items[2].is_silent);
    assert!(!snap0.queue_items[2].can_toggle_mode);
    assert_eq!(snap0.queue_items[2].mode_label, "仅交互 (锁定)");
    assert!(
        controller.set_item_silent_mode("q_unknown", true).is_err(),
        "Unknown 安装器必须拒绝切换为静默模式"
    );

    // 将 Inno 切为交互模式，再切回静默
    let snap_toggle = controller.set_item_silent_mode("q_inno", false).unwrap();
    assert!(!snap_toggle.queue_items[1].is_silent);
    assert_eq!(snap_toggle.queue_items[1].mode_label, "交互");
    let _ = controller.set_item_silent_mode("q_inno", true).unwrap();

    // 2) 模拟队列运行事件：Started -> ItemUpdated -> MsiWaiting -> InteractivePrompt -> ScanningLeftovers -> Completed
    let s_marked = controller.mark_queue_started();
    assert!(s_marked.queue_started);
    let s1 = controller.apply_queue_event(BatchQueueEvent::QueueStarted { total: 3 });
    assert!(s1.queue_running);
    assert!(s1.can_skip_current);

    let mut running_item0 = controller.control().items_snapshot()[0].clone();
    running_item0.status = BatchItemStatus::Running;
    running_item0.status_detail = "正在静默执行…".to_owned();
    let s_upd = controller.apply_queue_event(BatchQueueEvent::ItemUpdated {
        index: 0,
        total: 3,
        item: Box::new(running_item0),
    });
    assert!(s_upd.status_message.contains("Alpha MSI"));

    let s_msi = controller.apply_queue_event(BatchQueueEvent::MsiWaiting {
        index: 0,
        total: 3,
        item_id: "q_msi".to_owned(),
        app_name: "Alpha MSI".to_owned(),
        message: "正在等待 Global\\_MSIExecute".to_owned(),
    });
    assert!(s_msi.msi_wait_message.contains("Global\\_MSIExecute"));

    let s_inter = controller.apply_queue_event(BatchQueueEvent::InteractivePrompt {
        index: 2,
        total: 3,
        item_id: "q_unknown".to_owned(),
        app_name: "Gamma 国产自绘".to_owned(),
        message: INTERACTIVE_UNINSTALL_PROMPT.to_owned(),
    });
    assert!(
        s_inter
            .interactive_prompt
            .contains("请在弹出的卸载窗口中完成操作")
    );

    // 状态码映射校验
    assert_eq!(batch_status_code(BatchItemStatus::Pending), 0);
    assert_eq!(batch_status_code(BatchItemStatus::Running), 1);
    assert_eq!(batch_status_code(BatchItemStatus::Succeeded), 2);
    assert_eq!(batch_status_code(BatchItemStatus::RebootRequired), 3);
    assert_eq!(batch_status_code(BatchItemStatus::Failed), 4);
    assert_eq!(batch_status_code(BatchItemStatus::Skipped), 5);

    // 3) 构造两款成功卸载软件的分软件残留评估分组并投入 QueueCompleted
    let mut bl = KnownFoldersBlacklist::default();
    bl.add_protected_exact_dir(&temp.path, "测试临时根目录");
    let ctx_a = SafetyContext::for_test(app_msi.clone(), Vec::new(), bl.clone());
    let eval_a = evaluate_leftovers(
        vec![
            LeftoverItem {
                id: "a_file".into(),
                kind: LeftoverKind::File,
                location: LeftoverLocation::Path(a_file.clone()),
                size_bytes: 19,
                evidence: vec![Evidence::PathUnderInstallLocation],
                confidence: Confidence::High,
                data_nature: DataNature::ProgramResidue,
            },
            LeftoverItem {
                id: "a_save".into(),
                kind: LeftoverKind::File,
                location: LeftoverLocation::Path(a_save.clone()),
                size_bytes: 18,
                evidence: vec![Evidence::PathUnderInstallLocation],
                confidence: Confidence::High,
                data_nature: DataNature::PersonalData,
            },
            LeftoverItem {
                id: "a_blocked".into(),
                kind: LeftoverKind::Dir,
                location: LeftoverLocation::Path(temp.path.clone()),
                size_bytes: 0,
                evidence: vec![Evidence::NameMatchesAppName {
                    matched_term: "temp".into(),
                }],
                confidence: Confidence::Medium,
                data_nature: DataNature::ProgramResidue,
            },
        ],
        &ctx_a,
    );

    let ctx_b = SafetyContext::for_test(app_inno.clone(), Vec::new(), bl);
    let eval_b = evaluate_leftovers(
        vec![LeftoverItem {
            id: "b_file".into(),
            kind: LeftoverKind::File,
            location: LeftoverLocation::Path(b_file.clone()),
            size_bytes: 18,
            evidence: vec![Evidence::PathUnderInstallLocation],
            confidence: Confidence::High,
            data_nature: DataNature::ProgramResidue,
        }],
        &ctx_b,
    );

    let mut done_items = controller.control().items_snapshot();
    done_items[0].status = BatchItemStatus::RebootRequired;
    done_items[1].status = BatchItemStatus::Succeeded;
    done_items[2].status = BatchItemStatus::Skipped;

    let report = BatchQueueReport {
        items: done_items,
        leftover_groups: vec![
            BatchAppLeftovers {
                item_id: "q_msi".to_owned(),
                app: app_msi,
                uninstall_status: BatchItemStatus::RebootRequired,
                installer_kind: InstallerKind::Msi,
                scan_elapsed: Duration::from_millis(4),
                skipped_reasons: Vec::new(),
                evaluated: eval_a,
            },
            BatchAppLeftovers {
                item_id: "q_inno".to_owned(),
                app: app_inno,
                uninstall_status: BatchItemStatus::Succeeded,
                installer_kind: InstallerKind::Inno,
                scan_elapsed: Duration::from_millis(3),
                skipped_reasons: Vec::new(),
                evaluated: eval_b,
            },
        ],
        cancelled_remaining: false,
        elapsed: Duration::from_millis(25),
    };

    let s_scan = controller.apply_queue_event(BatchQueueEvent::ScanningLeftovers {
        index: 0,
        total: 2,
        item_id: "q_msi".to_owned(),
        app_name: "Alpha MSI".to_owned(),
    });
    assert!(s_scan.scanning_leftovers);

    let s_done = controller.apply_queue_event(BatchQueueEvent::QueueCompleted { report });
    assert!(s_done.queue_finished);
    assert_eq!(s_done.active_phase, 1);
    assert_eq!(s_done.leftover_groups.len(), 2);
    assert_eq!(s_done.selected_apps_for_cleanup, 2);
    assert!(s_done.queue_summary_text.contains("共 3 项"));
    assert!(s_done.leftover_summary_text.contains("已合并扫描 2 款"));
    assert!(s_done.transaction_notice_text.contains("TxManifest"));
    assert!(s_done.active_leftover_group_title.contains("Alpha MSI"));
    assert!(!s_done.total_selected_size_text.is_empty());
    assert!(s_done.active_medium_rows.is_empty());
    assert!(s_done.active_low_rows.is_empty());
    // 仅 a_file + b_file 默认勾选，个人数据 a_save 默认绝不勾选，阻断项 a_blocked 不可勾选
    assert_eq!(s_done.total_selected_leftovers, 2);
    assert_eq!(s_done.active_high_rows.len(), 1);
    assert_eq!(s_done.active_personal_rows.len(), 1);
    assert!(!s_done.active_personal_rows[0].checked);
    assert_eq!(s_done.active_blocked_rows.len(), 1);
    assert!(s_done.active_blocked_rows[0].blocked);

    // 尝试勾选被阻断项应无效
    let s_try_block = controller.toggle_leftover_item("q_msi", "a_blocked", true);
    assert_eq!(s_try_block.total_selected_leftovers, 2);

    // 切换左侧选中分组到 q_inno 再切回 q_msi，验证视图页切换
    let s_sel_b = controller.select_leftover_group("q_inno");
    assert_eq!(s_sel_b.active_leftover_group_id, "q_inno");
    assert_eq!(s_sel_b.active_high_rows.len(), 1);
    let s_phase0 = controller.set_active_phase(0);
    assert_eq!(s_phase0.active_phase, 0);
    let _ = controller.set_active_phase(1);
    let _ = controller.select_leftover_group("q_msi");

    // 切换个人数据分组全选 -> 取消，确认能动态调整选中总数
    let s_pers_on = controller.toggle_leftover_group("q_msi", 1, true);
    assert_eq!(s_pers_on.total_selected_leftovers, 3);
    let s_pers_off = controller.toggle_leftover_group("q_msi", 1, false);
    assert_eq!(s_pers_off.total_selected_leftovers, 2);

    // 4) 一次性确认清理 -> 验证为 2 款软件各自创建独立隔离区事务
    let selections = controller.build_cleanup_selections();
    assert_eq!(selections.len(), 2);
    let s_cleanup_start = controller.mark_cleanup_started();
    assert!(s_cleanup_start.cleanup_running);
    let tx_outcomes = execute_batch_leftover_cleanups(
        controller.leftover_groups(),
        &selections,
        &CleanupOptions {
            quarantine_root: Some(q_root.clone()),
            ..Default::default()
        },
        None,
    );
    let s_cleaned = controller.apply_cleanup_outcomes(tx_outcomes);
    assert!(s_cleaned.cleanup_finished);
    assert!(
        s_cleaned.leftover_groups[0]
            .tx_status_text
            .contains("已创建独立事务")
    );
    assert!(
        s_cleaned.leftover_groups[1]
            .tx_status_text
            .contains("已创建独立事务")
    );
    assert!(!a_file.exists());
    assert!(a_save.exists(), "未勾选的个人数据存档必须保留在原位");
    assert!(!b_file.exists());

    let txs = list_transactions_in(&q_root).unwrap();
    assert_eq!(txs.len(), 2, "必须为 2 款软件分别创建 2 笔独立事务");
}

#[test]
fn batch_ui_background_helpers_and_skip_cancel_work() {
    let temp = TempDirGuard::new("bg_helpers");
    let app1 = InstalledApp {
        key_name: "Bg1".to_owned(),
        name: "Bg App 1".to_owned(),
        uninstall_string: "cmd.exe /c exit 0".to_owned(),
        quiet_uninstall_string: "cmd.exe /c exit 0".to_owned(),
        ..Default::default()
    };
    let mut controller = BatchQueueController::from_apps(vec![app1.clone()], vec![app1]);

    // 覆盖 skip_current / cancel_remaining 方法
    let s_skip = controller.skip_current();
    assert!(s_skip.status_message.contains("跳过"));
    let s_cancel = controller.cancel_remaining();
    assert!(s_cancel.cancel_requested);

    // 构造可独立运行的队列后台任务（已触发 cancel_remaining 时会快速将条目置为 Skipped 完成）
    let cfg = BatchQueueConfig {
        run_options: RunOptions {
            verify_quiet_period: false,
            wait_msi_mutex: false,
            allow_elevation_via_worker: false,
            ..Default::default()
        },
        scan_leftovers_after_queue: false,
        ..Default::default()
    };

    let (ev_tx, ev_rx) = mpsc::channel();
    let (done_tx, done_rx) = mpsc::channel();
    spawn_batch_queue_task(
        controller.control(),
        cfg,
        None,
        move |ev| {
            let _ = ev_tx.send(ev);
        },
        move |rep| {
            let _ = done_tx.send(rep);
        },
    );

    let report = done_rx.recv_timeout(Duration::from_secs(5)).unwrap();
    assert_eq!(report.items.len(), 1);
    assert_eq!(report.items[0].status, BatchItemStatus::Skipped);
    assert!(ev_rx.try_iter().count() >= 2);

    let (c_tx, c_rx) = mpsc::channel();
    spawn_batch_cleanup_task(
        Vec::new(),
        Vec::new(),
        CleanupOptions {
            quarantine_root: Some(temp.path.join("Q")),
            ..Default::default()
        },
        None,
        move |out| {
            let _ = c_tx.send(out);
        },
    );
    assert!(
        c_rx.recv_timeout(Duration::from_secs(5))
            .unwrap()
            .is_empty()
    );
}

#[test]
fn batch_queue_dialog_slint_ui_compiles_and_aligns_with_rust_views() {
    slint::slint! {
        #[edition = "1.19"]
        import {
            BatchQueueDialog,
            BatchQueueItemUi,
            BatchLeftoverGroupUi,
        } from "ui/batch_queue_dialog.slint";
        import { LeftoverRowUi } from "ui/leftover_dialog.slint";

        export { BatchQueueItemUi, BatchLeftoverGroupUi, LeftoverRowUi }

        export component BatchQueueDialogHarness inherits Window {
            width: 1120px;
            height: 760px;
            BatchQueueDialog {
                visible-modal: true;
            }
        }
    }

    // 编译期校验 Slint 结构体与 Rust 视图模型 1:1 字段对齐
    let item_view = BatchQueueItemView {
        item_id: "batch_0".into(),
        app_name: "Demo".into(),
        version: "1.0".into(),
        installer_kind_label: "NSIS".into(),
        installer_kind_full: "NSIS (Nullsoft)".into(),
        can_silent: true,
        is_silent: true,
        mode_label: "静默".into(),
        mode_locked_reason: String::new(),
        status_code: 0,
        status_label: "等待".into(),
        status_detail: "准备就绪".into(),
        exit_code_text: String::new(),
        can_toggle_mode: true,
    };
    let _ui_item = BatchQueueItemUi {
        item_id: item_view.item_id.into(),
        app_name: item_view.app_name.into(),
        version: item_view.version.into(),
        installer_kind_label: item_view.installer_kind_label.into(),
        installer_kind_full: item_view.installer_kind_full.into(),
        can_silent: item_view.can_silent,
        is_silent: item_view.is_silent,
        mode_label: item_view.mode_label.into(),
        mode_locked_reason: item_view.mode_locked_reason.into(),
        status_code: item_view.status_code,
        status_label: item_view.status_label.into(),
        status_detail: item_view.status_detail.into(),
        exit_code_text: item_view.exit_code_text.into(),
        can_toggle_mode: item_view.can_toggle_mode,
    };

    let grp_view = BatchLeftoverGroupView {
        item_id: "batch_0".into(),
        app_name: "Demo".into(),
        installer_kind_label: "NSIS".into(),
        uninstall_status_label: "成功".into(),
        high_count: 1,
        personal_count: 0,
        medium_count: 0,
        low_count: 0,
        blocked_count: 0,
        total_count: 1,
        selected_count: 1,
        selected_size_text: "10 KB".into(),
        skipped_note: String::new(),
        tx_status_text: "将创建独立事务".into(),
    };
    let _ui_grp = BatchLeftoverGroupUi {
        item_id: grp_view.item_id.into(),
        app_name: grp_view.app_name.into(),
        installer_kind_label: grp_view.installer_kind_label.into(),
        uninstall_status_label: grp_view.uninstall_status_label.into(),
        high_count: grp_view.high_count,
        personal_count: grp_view.personal_count,
        medium_count: grp_view.medium_count,
        low_count: grp_view.low_count,
        blocked_count: grp_view.blocked_count,
        total_count: grp_view.total_count,
        selected_count: grp_view.selected_count,
        selected_size_text: grp_view.selected_size_text.into(),
        skipped_note: grp_view.skipped_note.into(),
        tx_status_text: grp_view.tx_status_text.into(),
    };

    let row_view = BatchLeftoverRowView {
        id: "r1".into(),
        kind_label: "文件".into(),
        location: r"C:\Demo\a.txt".into(),
        size_text: "10 KB".into(),
        evidence_summary: "位于安装目录下".into(),
        evidence_full: "位于安装目录下".into(),
        group: 0,
        checked: true,
        blocked: false,
        reason: String::new(),
    };
    let _ui_row = LeftoverRowUi {
        id: row_view.id.into(),
        kind_label: row_view.kind_label.into(),
        location: row_view.location.into(),
        size_text: row_view.size_text.into(),
        evidence_summary: row_view.evidence_summary.into(),
        evidence_full: row_view.evidence_full.into(),
        group: row_view.group,
        checked: row_view.checked,
        blocked: row_view.blocked,
        reason: row_view.reason.into(),
    };

    let _ = std::any::type_name::<BatchQueueDialogHarness>();
}
