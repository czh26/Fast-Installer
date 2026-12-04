#[path = "../src/trace_ui.rs"]
mod trace_ui;

use std::fs;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::mpsc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use trace_ui::{
    ROW_STATUS_TRACED, TraceDialogController, TraceDialogPhase, annotate_apps_from_traces_in,
    detect_trace_engine_mode, format_traced_badge, matches_traced_app, matches_traced_filter,
    spawn_install_and_trace_task,
};
use uninstaller_core::ipc::protocol::{RegistryHive, RegistryView};
use uninstaller_core::model::InstalledApp;
use uninstaller_core::trace::tracker::{TRACE_LOG_SCHEMA_VERSION, TraceChangeSource};
use uninstaller_core::trace::{
    DirSnapshotConfig, NoiseFilterConfig, RegistryChangeAction, RegistrySnapshotConfig,
    TraceFileAction, TraceFileChange, TraceIntegrity, TraceLog, TraceOptions, TraceRegChange,
    sanitize_app_id, save_trace_log_in,
};

static TRACE_UI_SEQ: AtomicU64 = AtomicU64::new(1);

struct UiTempDirGuard(PathBuf);

impl UiTempDirGuard {
    fn new(tag: &str) -> Self {
        let p = std::env::temp_dir().join(format!(
            "fu_p3_1_ui_{tag}_{}_{}_{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0),
            TRACE_UI_SEQ.fetch_add(1, Ordering::Relaxed)
        ));
        fs::create_dir_all(&p).expect("create temp dir");
        Self(p)
    }
}

impl Drop for UiTempDirGuard {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn sample_trace_log() -> TraceLog {
    let app_id = r"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\TracedDemoApp";
    TraceLog {
        schema_version: TRACE_LOG_SCHEMA_VERSION,
        trace_id: "tr_demo_1".to_owned(),
        app_id: app_id.to_owned(),
        safe_app_id: sanitize_app_id(app_id),
        app_name: "Traced Demo App".to_owned(),
        publisher: "DemoVendor".to_owned(),
        version: "2.1.0".to_owned(),
        install_location: r"C:\Program Files\DemoVendor\TracedDemoApp".to_owned(),
        uninstall_key_name: "TracedDemoApp".to_owned(),
        started_at_unix: 1_700_000_000,
        finished_at_unix: 1_700_000_015,
        started_at_iso: "2023-11-14T22:13:20Z".to_owned(),
        finished_at_iso: "2023-11-14T22:13:35Z".to_owned(),
        installer_path: PathBuf::from(r"C:\Downloads\DemoSetup.exe"),
        installer_args: "/SILENT".to_owned(),
        installer_size_bytes: 1024 * 1024,
        installer_sha256: Some(
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855".to_owned(),
        ),
        installer_exit_code: Some(0),
        peak_processes: 3,
        elapsed_ms: 15_200,
        integrity: TraceIntegrity::Complete,
        integrity_notes: Vec::new(),
        volume_statuses: Vec::new(),
        file_changes: vec![
            TraceFileChange {
                path: PathBuf::from(r"C:\Program Files\DemoVendor\TracedDemoApp\demo.exe"),
                file_name: "demo.exe".to_owned(),
                is_dir: false,
                action: TraceFileAction::Created,
                is_temp: false,
                exists_after_trace: true,
                size_bytes: 2 * 1024 * 1024,
                source: TraceChangeSource::UsnJournal,
            },
            TraceFileChange {
                path: PathBuf::from(r"C:\Users\Alice\AppData\Local\Temp\demo_step.log"),
                file_name: "demo_step.log".to_owned(),
                is_dir: false,
                action: TraceFileAction::Created,
                is_temp: true,
                exists_after_trace: true,
                size_bytes: 512,
                source: TraceChangeSource::DirectorySnapshot,
            },
        ],
        filtered_noise_count: 14,
        unresolved_deleted_count: 0,
        reg_changes: vec![TraceRegChange {
            hive: RegistryHive::Hklm,
            view: RegistryView::Native64,
            key_path: r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\TracedDemoApp".into(),
            value_name: None,
            action: RegistryChangeAction::AddedKey,
            is_hotspot: true,
            full_path: app_id.to_owned(),
        }],
    }
}

#[test]
fn trace_dialog_controller_lifecycle_and_snapshot_mapping() {
    let mut ctrl = TraceDialogController::new();
    let initial = ctrl.snapshot();
    assert!(!initial.visible);
    assert_eq!(initial.phase_code, TraceDialogPhase::Idle.as_code());

    // 空路径提交应拒收并进入 Failed 状态
    assert!(ctrl.begin_trace("   ", "", false).is_err());
    assert_eq!(
        ctrl.snapshot().phase_code,
        TraceDialogPhase::Failed.as_code()
    );

    // 正常提交后进入 Running，期间禁止误关窗口，允许请求停止等待
    let (opts, cancel) = ctrl
        .begin_trace(r#""C:\Downloads\DemoSetup.exe""#, "/SILENT", true)
        .expect("begin_trace");
    assert_eq!(
        opts.installer_path,
        PathBuf::from(r"C:\Downloads\DemoSetup.exe")
    );
    assert_eq!(opts.installer_args, "/SILENT");
    assert!(!opts.noise_filter.filter_temp_by_default);
    assert_eq!(
        ctrl.snapshot().phase_code,
        TraceDialogPhase::Running.as_code()
    );
    assert!(!ctrl.close(), "追踪运行期间不允许关闭对话框");

    assert!(ctrl.request_cancel_wait());
    assert!(cancel.load(std::sync::atomic::Ordering::Relaxed));

    // 追踪成功应用 TraceLog 并校验摘要/明细映射
    ctrl.apply_completed(sample_trace_log());
    let done = ctrl.snapshot();
    assert_eq!(done.phase_code, TraceDialogPhase::Completed.as_code());
    assert_eq!(done.associated_app_name, "Traced Demo App");
    assert_eq!(done.created_files_count, 2);
    assert_eq!(done.reg_changes_count, 1);
    assert_eq!(done.filtered_noise_count, 14);
    assert_eq!(done.integrity_code, 0);
    assert_eq!(done.integrity_label, "完整追踪");
    assert_eq!(done.file_rows.len(), 2);
    assert!(done.file_rows.iter().any(|r| r.is_temp));
    assert_eq!(done.reg_rows.len(), 1);
    assert!(done.reg_rows[0].is_hotspot);

    assert!(ctrl.close());
    assert!(!ctrl.snapshot().visible);

    ctrl.reset();
    assert_eq!(ctrl.snapshot().phase_code, TraceDialogPhase::Idle.as_code());
}

#[test]
fn traced_badge_and_app_matching_helpers_work() {
    assert_eq!(ROW_STATUS_TRACED, 4);
    let mut log = sample_trace_log();

    let app = InstalledApp {
        key_name: "TracedDemoApp".to_owned(),
        registry_path: r"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\TracedDemoApp"
            .to_owned(),
        name: "Traced Demo App".to_owned(),
        install_location: r"C:\Program Files\DemoVendor\TracedDemoApp".to_owned(),
        ..Default::default()
    };
    let unrelated = InstalledApp {
        key_name: "OtherApp".to_owned(),
        registry_path: r"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\OtherApp".into(),
        name: "Other App".to_owned(),
        install_location: r"C:\Program Files\OtherApp".to_owned(),
        ..Default::default()
    };

    let logs = vec![log.clone()];
    assert!(matches_traced_app(&app, &logs));
    assert!(!matches_traced_app(&unrelated, &logs));
    assert_eq!(format_traced_badge(Some(&log)), "已追踪");
    assert_eq!(format_traced_badge(None), "");

    log.integrity = TraceIntegrity::Degraded;
    assert_eq!(format_traced_badge(Some(&log)), "已追踪(降级)");
}

#[test]
fn spawn_install_and_trace_task_reports_missing_installer_cleanly() {
    let opts = TraceOptions {
        installer_path: std::env::temp_dir().join("non_existent_p3_1_installer_12345.exe"),
        enable_usn: false,
        wait_msi_idle_ms: 0,
        enrich_from_system_apps: false,
        ..Default::default()
    };

    let (tx, rx) = mpsc::channel();
    spawn_install_and_trace_task(opts, None, move |res| {
        let _ = tx.send(res);
    });

    let err = rx
        .recv_timeout(Duration::from_secs(5))
        .expect("后台追踪线程应在超时前返回")
        .expect_err("不存在的安装包应返回明确错误");
    assert!(err.contains("不存在"), "{err}");
}

#[test]
fn trace_dialog_slint_ui_compiles_and_binds_models() {
    slint::slint! {
        #[edition = "1.19"]
        import {
            TraceArchiveRowUi,
            TraceDialog,
            TraceFileRowUi,
            TraceRegRowUi,
        } from "ui/trace_dialog.slint";
        export component TraceDialogHarness inherits Window {
            width: 1000px;
            height: 740px;

            in property <bool> dialog-visible: true;
            in property <[TraceFileRowUi]> files: [];
            in property <[TraceRegRowUi]> regs: [];
            in property <[TraceArchiveRowUi]> archives: [];

            TraceDialog {
                visible-dialog: root.dialog-visible;
                installer-path: "C:\\Downloads\\DemoSetup.exe";
                extra-args: "/S";
                phase-code: 2;
                engine-usn-elevated: true;
                engine-mode-label: "NTFS USN 提权实时追踪";
                engine-mode-detail: "已连接提权 Worker";
                associated-app-name: "Demo App";
                associated-app-id: "HKLM\\...\\DemoApp";
                integrity-label: "完整追踪";
                integrity-code: 0;
                created-files-count: 1;
                reg-changes-count: 1;
                filtered-noise-count: 10;
                file-rows: root.files;
                reg-rows: root.regs;
                archive-rows: root.archives;
            }
        }
    }

    let mut ctrl = TraceDialogController::new();
    ctrl.open_with_engine_status(true, false);
    ctrl.apply_completed(sample_trace_log());
    let snap = ctrl.snapshot();
    assert!(snap.engine_usn_elevated);
    assert_eq!(snap.engine_mode_label, "NTFS USN 提权实时追踪");

    let f_row = &snap.file_rows[0];
    let _ui_file = TraceFileRowUi {
        action_label: f_row.action_label.clone().into(),
        action_code: f_row.action_code,
        path: f_row.path.clone().into(),
        file_name: f_row.file_name.clone().into(),
        kind_label: f_row.kind_label.clone().into(),
        size_text: f_row.size_text.clone().into(),
        is_temp: f_row.is_temp,
        source_label: f_row.source_label.clone().into(),
    };
    let r_row = &snap.reg_rows[0];
    let _ui_reg = TraceRegRowUi {
        action_label: r_row.action_label.clone().into(),
        action_code: r_row.action_code,
        full_path: r_row.full_path.clone().into(),
        value_name: r_row.value_name.clone().into(),
        is_hotspot: r_row.is_hotspot,
    };
    let a_row = &snap.archive_rows[0];
    let _ui_archive = TraceArchiveRowUi {
        trace_id: a_row.trace_id.clone().into(),
        app_name: a_row.app_name.clone().into(),
        app_id: a_row.app_id.clone().into(),
        version: a_row.version.clone().into(),
        integrity_label: a_row.integrity_label.clone().into(),
        integrity_code: a_row.integrity_code,
        finished_at: a_row.finished_at.clone().into(),
        changes_summary: a_row.changes_summary.clone().into(),
        installer_name: a_row.installer_name.clone().into(),
    };

    let _ = std::any::type_name::<TraceDialogHarness>();
}

#[test]
fn engine_mode_archives_selection_and_traced_filter_work() {
    let dir = UiTempDirGuard::new("archives");
    let mut ctrl = TraceDialogController::new();

    // 默认未提权无 Worker：显示用户态 ReadDirectoryChangesW 降级模式
    ctrl.open_with_engine_status(false, false);
    let fallback_snap = ctrl.snapshot();
    assert!(!fallback_snap.engine_usn_elevated);
    assert!(fallback_snap.engine_mode_label.contains("降级"));

    let elevated_mode = detect_trace_engine_mode(true, false);
    assert!(elevated_mode.usn_elevated);

    // 写入带 DirectoryWatcher 来源的追踪档案并从目录刷新展示
    let mut log = sample_trace_log();
    log.file_changes.push(TraceFileChange {
        path: PathBuf::from(r"C:\Program Files\DemoVendor\TracedDemoApp\nested\plugin.dll"),
        file_name: "plugin.dll".to_owned(),
        is_dir: false,
        action: TraceFileAction::Created,
        is_temp: false,
        exists_after_trace: true,
        size_bytes: 4096,
        source: TraceChangeSource::DirectoryWatcher,
    });
    save_trace_log_in(&dir.0, &log).expect("save trace");

    ctrl.refresh_archives_in(&dir.0);
    let idle_snap = ctrl.snapshot();
    assert_eq!(idle_snap.archive_rows.len(), 1);
    assert_eq!(idle_snap.archive_rows[0].trace_id, log.trace_id);

    assert!(ctrl.select_archive(&log.trace_id));
    let selected_snap = ctrl.snapshot();
    assert_eq!(
        selected_snap.phase_code,
        TraceDialogPhase::Completed.as_code()
    );
    assert!(
        selected_snap
            .file_rows
            .iter()
            .any(|r| r.file_name == "plugin.dll" && r.source_label == "实时目录监控")
    );

    // 测试「已追踪」标注与 FilterPill 过滤函数
    let mut apps = vec![
        InstalledApp {
            key_name: "TracedDemoApp".to_owned(),
            registry_path: log.app_id.clone(),
            name: "Traced Demo App".to_owned(),
            install_location: log.install_location.clone(),
            ..Default::default()
        },
        InstalledApp {
            key_name: "OtherApp".to_owned(),
            registry_path: r"HKLM\SOFTWARE\...\OtherApp".to_owned(),
            name: "Other App".to_owned(),
            ..Default::default()
        },
    ];
    let annotated = annotate_apps_from_traces_in(&dir.0, &mut apps);
    assert_eq!(annotated, 1);
    assert!(apps[0].is_traced());
    assert!(!apps[1].is_traced());
    assert!(matches_traced_filter(true, &apps[0]));
    assert!(!matches_traced_filter(true, &apps[1]));
    assert!(matches_traced_filter(false, &apps[1]));
}

#[test]
fn spawn_install_and_trace_task_executes_real_setup_script_and_populates_ui() {
    let dir = UiTempDirGuard::new("real_exec");
    let sim_pf = dir.0.join("ProgramFiles");
    let traces_dir = dir.0.join("traces");
    fs::create_dir_all(&sim_pf).expect("mkdir pf");

    let target_exe = sim_pf.join("ScriptApp").join("app.exe");
    let script = dir.0.join("sim_setup.cmd");
    let script_body = format!(
        "@echo off\r\nmkdir \"{}\"\r\necho hello-app>\"{}\"\r\n",
        sim_pf.join("ScriptApp").display(),
        target_exe.display()
    );
    fs::write(&script, script_body).expect("write cmd script");

    let cmd_exe = std::env::var_os("ComSpec")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(r"C:\Windows\System32\cmd.exe"));

    let opts = TraceOptions {
        installer_path: cmd_exe,
        installer_args: format!("/c \"{}\"", script.display()),
        working_dir: Some(dir.0.clone()),
        app_name_hint: Some("ScriptApp".to_owned()),
        enable_usn: false,
        enable_dir_watcher: true,
        wait_msi_idle_ms: 0,
        registry_config: RegistrySnapshotConfig::isolated_test(format!(
            r"Software\FastUninstallerTest\p3_1_ui_script_{}",
            std::process::id()
        )),
        dir_fallback_config: DirSnapshotConfig {
            roots: Some(vec![sim_pf.clone()]),
            max_entries_per_root: 1000,
        },
        noise_filter: NoiseFilterConfig {
            exempt_prefixes: vec![sim_pf],
            ..Default::default()
        },
        traces_dir_override: Some(traces_dir),
        enrich_from_system_apps: false,
        ..Default::default()
    };

    let (tx, rx) = mpsc::channel();
    spawn_install_and_trace_task(opts, None, move |res| {
        let _ = tx.send(res);
    });

    let log = rx
        .recv_timeout(Duration::from_secs(15))
        .expect("后台脚本安装追踪应按期返回")
        .expect("run_install_and_trace 应成功完成");

    assert_eq!(log.installer_exit_code, Some(0));
    assert!(
        log.file_changes.iter().any(|f| f.path == target_exe),
        "TraceLog 应捕获脚本创建的目标程序文件"
    );

    let mut ctrl = TraceDialogController::new();
    ctrl.apply_completed(log);
    let snap = ctrl.snapshot();
    assert_eq!(snap.phase_code, TraceDialogPhase::Completed.as_code());
    assert!(snap.created_files_count >= 1);
    assert!(
        snap.file_rows
            .iter()
            .any(|r| r.path == target_exe.display().to_string())
    );
}
