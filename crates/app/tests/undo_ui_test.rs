#[path = "../src/undo_ui.rs"]
mod undo_ui;

use std::fs;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::mpsc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use undo_ui::{UndoCenterController, spawn_undo_task};
use uninstaller_core::model::{
    Confidence, DataNature, Evidence, InstalledApp, LeftoverItem, LeftoverKind, LeftoverLocation,
};
use uninstaller_core::quarantine::tx::write_manifest_atomic;
use uninstaller_core::quarantine::{
    CleanupOptions, CleanupPlan, RetentionPolicy, TxStatus, execute_cleanup,
};
use uninstaller_core::safety::{KnownFoldersBlacklist, SafetyContext, evaluate_leftovers};

static UI_TEST_SEQ: AtomicU64 = AtomicU64::new(0);

struct TempDirGuard {
    path: PathBuf,
}

impl TempDirGuard {
    fn new(tag: &str) -> Self {
        let unique = format!(
            "fu_p1_5_ui_{tag}_{}_{}_{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0),
            UI_TEST_SEQ.fetch_add(1, Ordering::Relaxed)
        );
        let path = std::env::temp_dir().join(unique);
        fs::create_dir_all(&path).expect("创建 UI 测试临时目录失败");
        Self { path }
    }
}

impl Drop for TempDirGuard {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

#[test]
fn undo_center_controller_full_lifecycle_and_crash_banner() {
    let temp = TempDirGuard::new("controller");
    let q_root = temp.path.join("Quarantine");
    let app_dir = temp.path.join("AppOne");
    fs::create_dir_all(&app_dir).unwrap();

    let f1 = app_dir.join("one.txt");
    let f2 = app_dir.join("two.txt");
    fs::write(&f1, b"file-one-contents").unwrap();
    fs::write(&f2, b"file-two-contents").unwrap();

    let app = InstalledApp {
        key_name: "AppOne".to_owned(),
        name: "App One".to_owned(),
        install_location: app_dir.display().to_string(),
        ..Default::default()
    };

    let mut bl = KnownFoldersBlacklist::default();
    bl.add_protected_exact_dir(&temp.path, "测试根目录");
    let ctx = SafetyContext::for_test(app.clone(), Vec::new(), bl);

    let items = vec![
        LeftoverItem {
            id: "i1".into(),
            kind: LeftoverKind::File,
            location: LeftoverLocation::Path(f1.clone()),
            size_bytes: 17,
            evidence: vec![Evidence::PathUnderInstallLocation],
            confidence: Confidence::High,
            data_nature: DataNature::ProgramResidue,
        },
        LeftoverItem {
            id: "i2".into(),
            kind: LeftoverKind::File,
            location: LeftoverLocation::Path(f2.clone()),
            size_bytes: 17,
            evidence: vec![Evidence::PathUnderInstallLocation],
            confidence: Confidence::High,
            data_nature: DataNature::ProgramResidue,
        },
    ];
    let eval = evaluate_leftovers(items, &ctx);
    let approved = eval.approve_all_allowed();
    let rep = execute_cleanup(
        CleanupPlan::from_approved(app, approved),
        &CleanupOptions {
            quarantine_root: Some(q_root.clone()),
            ..Default::default()
        },
        None,
    )
    .unwrap();

    let mut controller =
        UndoCenterController::with_config(Some(q_root.clone()), RetentionPolicy::default());
    let snap1 = controller.refresh().unwrap();
    assert_eq!(snap1.transactions.len(), 1);
    assert!(!snap1.has_pending_crash);
    assert!(snap1.total_bytes > 0);
    assert!(!snap1.total_size_text.is_empty());
    assert!(snap1.policy_summary_text.contains("14 天"));
    assert_eq!(snap1.selected_tx_id, rep.manifest.tx_id);
    assert!(snap1.selected_tx_title.contains("App One"));
    assert!(snap1.selected_tx_meta.contains(&rep.manifest.tx_id));
    assert_eq!(snap1.selected_items.len(), 2);
    assert!(snap1.selected_tx_can_restore);
    assert!(!snap1.overwrite_conflicts);

    let snap_sel = controller.select_transaction(&rep.manifest.tx_id);
    assert_eq!(snap_sel.selected_tx_id, rep.manifest.tx_id);
    let snap_ow = controller.set_overwrite_conflicts(true);
    assert!(snap_ow.overwrite_conflicts);
    let _ = controller.set_overwrite_conflicts(false);

    // 勾选第 1 项并部分还原
    let snap2 = controller.toggle_item("i1", true);
    assert_eq!(snap2.selected_checked_count, 1);

    // 制造一个冲突：先重建 f1
    fs::write(&f1, b"conflict-file").unwrap();
    let conflict_out = controller
        .restore_selected_items(&rep.manifest.tx_id, false, None)
        .unwrap();
    assert!(conflict_out.needs_conflict_confirmation);
    assert!(conflict_out.message.contains("已重新创建"));
    assert!(conflict_out.message.contains("覆盖"));
    assert_eq!(conflict_out.snapshot.status_message, conflict_out.message);

    // 开启冲突覆盖开关后还原所选项
    let ok_out = controller
        .restore_selected_items(&rep.manifest.tx_id, true, None)
        .unwrap();
    assert!(!ok_out.needs_conflict_confirmation);
    assert_eq!(fs::read(&f1).unwrap(), b"file-one-contents");
    assert!(!f2.exists());

    // 全选剩余可还原项并还原
    let snap3 = controller.select_all_items(true);
    assert_eq!(snap3.selected_checked_count, 1);
    let _ = controller
        .restore_selected_items(&rep.manifest.tx_id, true, None)
        .unwrap();
    assert_eq!(fs::read(&f2).unwrap(), b"file-two-contents");

    // 模拟崩溃 Pending 状态并验证横幅触发 + 回滚 + 继续完成 + 整单还原 + 策略清理 + 清空
    // 先新建第二笔测试清理事务（仅隔离 f1，保留 f2 在磁盘，之后把 f2 作为 Pending 项注入）
    let eval2 = evaluate_leftovers(
        vec![LeftoverItem {
            id: "i1".into(),
            kind: LeftoverKind::File,
            location: LeftoverLocation::Path(f1.clone()),
            size_bytes: 17,
            evidence: vec![Evidence::PathUnderInstallLocation],
            confidence: Confidence::High,
            data_nature: DataNature::ProgramResidue,
        }],
        &ctx,
    );
    let rep2 = execute_cleanup(
        CleanupPlan::from_approved(
            InstalledApp {
                key_name: "AppTwo".to_owned(),
                name: "App Two".to_owned(),
                install_location: app_dir.display().to_string(),
                ..Default::default()
            },
            eval2.approve_all_allowed(),
        ),
        &CleanupOptions {
            quarantine_root: Some(q_root.clone()),
            ..Default::default()
        },
        None,
    )
    .unwrap();

    let mut crashed = rep2.manifest.clone();
    crashed.status = TxStatus::Pending;
    crashed
        .items
        .push(uninstaller_core::quarantine::QuarantinedItem {
            id: "i2_pending".into(),
            kind: LeftoverKind::File,
            location: LeftoverLocation::Path(f2.clone()),
            quarantine_path: None,
            external_quarantine: false,
            reg_backup: None,
            size_bytes: 17,
            original_metadata: None,
            status: uninstaller_core::quarantine::ItemExecStatus::Pending,
            error_message: None,
            pending_reboot: false,
            used_elevation: false,
            confidence: Confidence::High,
            data_nature: DataNature::ProgramResidue,
            evidence: vec![Evidence::PathUnderInstallLocation],
        });
    write_manifest_atomic(&rep2.tx_dir, &crashed).unwrap();

    let snap_crash = controller.refresh().unwrap();
    assert!(snap_crash.has_pending_crash);
    assert_eq!(snap_crash.pending_crash_tx_id, crashed.tx_id);
    assert!(snap_crash.pending_crash_summary.contains("App Two"));

    // 恢复执行 Pending 项（把 f2 移入隔离区）
    let resume_out = controller.resume_pending_tx(&crashed.tx_id, None).unwrap();
    assert!(!resume_out.snapshot.has_pending_crash);
    assert!(!f1.exists());
    assert!(!f2.exists());

    // 整单还原 rep2
    let restore_all_out = controller
        .restore_all_tx(&crashed.tx_id, true, None)
        .unwrap();
    assert_eq!(restore_all_out.snapshot.transactions[0].status_code, 3);
    assert_eq!(fs::read(&f1).unwrap(), b"file-one-contents");
    assert_eq!(fs::read(&f2).unwrap(), b"file-two-contents");

    // 再次隔离 f1 并模拟 Pending，验证 rollback_pending_tx
    let eval3 = evaluate_leftovers(
        vec![LeftoverItem {
            id: "i1_rb".into(),
            kind: LeftoverKind::File,
            location: LeftoverLocation::Path(f1.clone()),
            size_bytes: 17,
            evidence: vec![Evidence::PathUnderInstallLocation],
            confidence: Confidence::High,
            data_nature: DataNature::ProgramResidue,
        }],
        &ctx,
    );
    let rep3 = execute_cleanup(
        CleanupPlan::from_approved(
            InstalledApp {
                key_name: "AppThree".to_owned(),
                name: "App Three".to_owned(),
                install_location: app_dir.display().to_string(),
                ..Default::default()
            },
            eval3.approve_all_allowed(),
        ),
        &CleanupOptions {
            quarantine_root: Some(q_root.clone()),
            ..Default::default()
        },
        None,
    )
    .unwrap();
    let mut crashed3 = rep3.manifest.clone();
    crashed3.status = TxStatus::Pending;
    write_manifest_atomic(&rep3.tx_dir, &crashed3).unwrap();
    let _ = controller.refresh().unwrap();
    let rb_out = controller
        .rollback_pending_tx(&crashed3.tx_id, true, None)
        .unwrap();
    assert!(!rb_out.snapshot.has_pending_crash);
    assert_eq!(fs::read(&f1).unwrap(), b"file-one-contents");

    // 策略清理（不删除当前未过期记录）与后台任务 helper
    let snap_policy = controller.set_retention_policy(RetentionPolicy {
        max_age_days: 30,
        max_total_bytes: 10 * 1024 * 1024 * 1024,
    });
    assert!(snap_policy.policy_summary_text.contains("30 天"));
    let _ = controller.set_retention_policy(RetentionPolicy::default());
    let purge_out = controller.purge_expired().unwrap();
    assert!(purge_out.message.contains("隔离区"));

    let (tx, rx) = mpsc::channel();
    spawn_undo_task(
        None,
        move |_client| Ok(42usize),
        move |res| {
            let _ = tx.send(res.unwrap());
        },
    );
    assert_eq!(rx.recv_timeout(Duration::from_secs(5)).unwrap(), 42);

    // 删除单笔记录 + 清空隔离区
    let del_out = controller.delete_tx(&crashed3.tx_id).unwrap();
    assert_eq!(del_out.snapshot.transactions.len(), 2);

    let clear_out = controller.clear_all_quarantine().unwrap();
    assert!(clear_out.snapshot.transactions.is_empty());
    assert!(!clear_out.snapshot.has_pending_crash);
}

#[test]
fn undo_drawer_slint_ui_compiles_cleanly() {
    slint::slint! {
        #[edition = "1.19"]
        import { UndoDrawer } from "ui/undo_drawer.slint";
        export component UndoDrawerHarness inherits Window {
            width: 1024px;
            height: 760px;
            UndoDrawer {
                visible-drawer: true;
            }
        }
    }
    // 确认 Slint 1.19.1 能够完整编译 UndoDrawer 及其所有结构体与回调
    let _ = std::any::type_name::<UndoDrawerHarness>();
}
