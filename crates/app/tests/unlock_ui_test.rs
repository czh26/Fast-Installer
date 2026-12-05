#[path = "../src/unlock_ui.rs"]
mod unlock_ui;

use std::fs;
use std::io::{BufRead, BufReader, Write};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use uninstaller_core::ipc::client::server_verify_handshake;
use uninstaller_core::ipc::pipe::{NamedPipeServer, random_hex_128};
use uninstaller_core::ipc::protocol::{
    PROTOCOL_VERSION, Request, RequestEnvelope, Response, ResponseEnvelope, UserContext,
    read_frame, write_frame,
};
use uninstaller_core::quarantine::DeleteMode;
use uninstaller_core::{
    CRITICAL_PROCESS_UI_REASON, DeepProbeResult, HandleMatch, HandleScanResult, LockSourceKind,
    LockerAppType, MULTI_SELECT_MERGE_WINDOW, MultiSelectPipeListener, PostUnlockAction,
    SingleInstanceRole, UnifiedLockEntry, acquire_single_instance_role, find_file_handle_lockers,
    forward_paths_to_primary, probe_fast_rm_lockers,
};
use unlock_ui::{
    LOCK_KIND_FILE_HANDLE, LOCK_KIND_LOADED_MODULE, LOCK_KIND_MEMORY_MAPPED,
    LOCK_KIND_RESTART_MANAGER, PendingConfirmAction, UnlockController, UnlockRowView,
    apply_snapshot_to_window, execute_delete_on_reboot_batch, execute_unlock_action,
    explorer_context_menu_status, is_explorer_context_menu_enabled, open_unlock_window_for_paths,
    parse_unlock_args, query_explorer_context_menu_enabled_at, resolve_rename_destination,
    run_unlock_with_coordination, set_explorer_context_menu_enabled,
    set_explorer_context_menu_enabled_at, slint_ui, try_handle_unlock_args,
};

static TEST_SEQ: AtomicU64 = AtomicU64::new(0);

struct TempDirGuard {
    path: PathBuf,
}

impl TempDirGuard {
    fn new(tag: &str) -> Self {
        let unique = format!(
            "fu_p3_2_ui_{tag}_{}_{}_{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0),
            TEST_SEQ.fetch_add(1, Ordering::Relaxed)
        );
        let path = std::env::temp_dir().join(unique);
        fs::create_dir_all(&path).expect("创建 unlock_ui_test 临时目录失败");
        Self { path }
    }
}

impl Drop for TempDirGuard {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

struct ChildGuard(Option<Child>);

impl Drop for ChildGuard {
    fn drop(&mut self) {
        if let Some(mut child) = self.0.take() {
            if let Ok(None) = child.try_wait() {
                let _ = child.kill();
            }
            let _ = child.wait();
        }
    }
}

struct TestHkcuRootGuard {
    leaf: String,
    root_rel: String,
}

impl TestHkcuRootGuard {
    fn new(tag: &str) -> Self {
        let unique = format!(
            "p3_2_ui_{tag}_{}_{}_{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0),
            TEST_SEQ.fetch_add(1, Ordering::Relaxed)
        );
        let root_rel = format!(r"Software\FastUninstallerTest\{unique}");
        Self {
            leaf: unique,
            root_rel,
        }
    }

    fn classes_root(&self) -> String {
        format!(r"{}\Classes", self.root_rel)
    }
}

impl Drop for TestHkcuRootGuard {
    fn drop(&mut self) {
        let _ = uninstaller_core::remove_hkcu_test_subtree(&self.leaf);
    }
}

fn spawn_file_locking_powershell(file_path: &Path) -> Child {
    use std::os::windows::process::CommandExt;

    const CREATE_NO_WINDOW: u32 = 0x0800_0000;
    let escaped = file_path.to_string_lossy().replace('\'', "''");
    let script = format!(
        "$fs = [System.IO.File]::Open('{escaped}', 'Open', 'ReadWrite', 'None'); \
         [Console]::Out.WriteLine('READY'); \
         [Console]::Out.Flush(); \
         [Console]::In.ReadLine() | Out-Null; \
         $fs.Dispose()"
    );
    let mut child = Command::new("powershell.exe")
        .args(["-NoProfile", "-Command", &script])
        .creation_flags(CREATE_NO_WINDOW)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .expect("启动测试持锁 PowerShell 子进程失败");

    let stdout = child.stdout.take().expect("获取子进程 stdout 失败");
    let mut reader = BufReader::new(stdout);
    let mut line = String::new();
    reader.read_line(&mut line).expect("等待 READY 信号失败");
    assert_eq!(line.trim(), "READY", "未收到 READY：{line:?}");
    child
}

#[test]
fn unlock_window_slint_compiles_without_warnings_and_aligns_with_rust_views() {
    // 1) 通过 slint::slint! 编译 UnlockPanel 与 UnlockRowUi 验证组件树无警告。
    slint::slint! {
        #[edition = "1.19"]
        import { UnlockPanel, UnlockRowUi } from "ui/unlock_panel.slint";
        export { UnlockRowUi }
        export component UnlockPanelHarness inherits Window {
            width: 900px;
            height: 600px;
            UnlockPanel {
                target-summary: "C:\\Temp\\demo.dat";
                target-count: 1;
                scanning: true;
            }
        }
    }
    let _ = std::any::type_name::<UnlockPanelHarness>();

    // 2) 编译期校验 slint_ui::UnlockWindow 与 UnlockRowView 1:1 对齐，
    //    并保证公开入口符号被引用（零 dead_code 警告）。
    let _ = slint_ui::UnlockWindow::new;
    let _ = apply_snapshot_to_window;
    let _ = open_unlock_window_for_paths;
    let _ = run_unlock_with_coordination;
    let _ = is_explorer_context_menu_enabled;
    let _ = explorer_context_menu_status;
    let _ = set_explorer_context_menu_enabled;

    let entry = UnifiedLockEntry {
        entry_id: "handle:1234:0x44".to_owned(),
        pid: 1234,
        creation_time: 999,
        process_name: "demo.exe".to_owned(),
        exe_path: Some(r"C:\Temp\demo.exe".to_owned()),
        app_type: LockerAppType::MainWindow,
        service_short_name: None,
        kind: LockSourceKind::FileHandle {
            handle_value: 0x44,
            granted_access: 0x12019f,
        },
        handle_value: Some(0x44),
        matched_target: r"C:\Temp\locked.dat".to_owned(),
        locked_file: r"C:\Temp\locked.dat".to_owned(),
        is_critical_system: false,
        critical_reason: None,
    };
    let view = UnlockRowView::from_entry(&entry);
    assert_eq!(view.lock_kind_code, LOCK_KIND_FILE_HANDLE);
    assert_eq!(view.lock_kind_label, "文件句柄");
    assert_eq!(view.handle_hex, "0x44");
    assert!(view.can_close_handle);
    assert!(view.can_end_process);

    let slint_row: slint_ui::UnlockRowUi = view.to_slint_row();
    assert_eq!(slint_row.pid, 1234);
    assert_eq!(slint_row.lock_kind_code, LOCK_KIND_FILE_HANDLE);
    assert_eq!(slint_row.handle_hex.as_str(), "0x44");

    let _harness_row = UnlockRowUi {
        entry_id: slint_row.entry_id.clone(),
        pid: slint_row.pid,
        process_name: slint_row.process_name.clone(),
        exe_path: slint_row.exe_path.clone(),
        lock_kind_label: slint_row.lock_kind_label.clone(),
        lock_kind_code: slint_row.lock_kind_code,
        handle_hex: slint_row.handle_hex.clone(),
        locked_file: slint_row.locked_file.clone(),
        can_close_handle: slint_row.can_close_handle,
        can_end_process: slint_row.can_end_process,
        is_critical: slint_row.is_critical,
        critical_reason: slint_row.critical_reason.clone(),
        is_explorer: slint_row.is_explorer,
    };

    // 真实实例化 slint_ui::UnlockWindow 并测量首屏创建耗时（冷/热）
    let mut ctrl = UnlockController::new(vec![PathBuf::from(r"C:\Temp\demo.dat")]);
    ctrl.apply_fast_rm_report(uninstaller_core::UnifiedProbeReport::default());
    let snap_for_win = ctrl.snapshot();
    let t_cold = Instant::now();
    let win = slint_ui::UnlockWindow::new().expect("创建独立 UnlockWindow 失败");
    apply_snapshot_to_window(&win, &snap_for_win);
    let cold_ms = t_cold.elapsed().as_secs_f64() * 1000.0;

    let t_warm = Instant::now();
    let win2 = slint_ui::UnlockWindow::new().expect("创建第二个独立 UnlockWindow 失败");
    apply_snapshot_to_window(&win2, &snap_for_win);
    let warm_ms = t_warm.elapsed().as_secs_f64() * 1000.0;
    drop(win2);
    drop(win);
    println!("[P3-2 UI] UnlockWindow 创建实测：cold={cold_ms:.2}ms, warm={warm_ms:.2}ms");

    // 校验 4 种 LockSourceKind 编码映射
    assert_eq!(
        UnlockRowView::from_entry(&UnifiedLockEntry {
            kind: LockSourceKind::LoadedModule,
            ..entry.clone()
        })
        .lock_kind_code,
        LOCK_KIND_LOADED_MODULE
    );
    assert_eq!(
        UnlockRowView::from_entry(&UnifiedLockEntry {
            kind: LockSourceKind::MemoryMapped,
            ..entry.clone()
        })
        .lock_kind_code,
        LOCK_KIND_MEMORY_MAPPED
    );
    assert_eq!(
        UnlockRowView::from_entry(&UnifiedLockEntry {
            kind: LockSourceKind::RestartManager,
            ..entry
        })
        .lock_kind_code,
        LOCK_KIND_RESTART_MANAGER
    );
}

#[test]
fn unlock_quick_cli_arg_parsing_and_dispatch_behave_cleanly() {
    assert!(parse_unlock_args::<_, &str>([]).is_none());
    assert!(parse_unlock_args(["--elevated-worker", "--pipe=\\\\.\\pipe\\x"]).is_none());
    assert!(try_handle_unlock_args(["--unrelated-flag"]).is_none());

    let missing = parse_unlock_args(["unlock"]).expect("应识别 unlock 子命令");
    assert!(missing.is_err());
    assert!(
        try_handle_unlock_args(["unlock"])
            .expect("应识别 unlock")
            .is_err()
    );

    let parsed = parse_unlock_args([
        "UNLOCK",
        r#""C:\Temp\demo_one.txt""#,
        r"C:\Temp\DEMO_ONE.txt",
        r"C:\Temp\demo_two.txt",
    ])
    .expect("应识别 UNLOCK 子命令")
    .expect("应成功解析路径列表");
    assert_eq!(parsed.len(), 2, "大小写重复路径应自动归并去重：{parsed:?}");

    let dest1 = resolve_rename_destination(Path::new(r"C:\Temp\a.txt"), "b.txt").unwrap();
    assert_eq!(dest1, PathBuf::from(r"C:\Temp\b.txt"));
    assert!(resolve_rename_destination(Path::new(r"C:\Temp\a.txt"), "   ").is_err());
}

#[test]
fn multi_select_250ms_pipe_aggregation_merges_into_unlock_controller() {
    let ctx = UserContext::capture_current().expect("采集用户上下文失败");
    let rand = random_hex_128().expect("生成随机后缀失败");
    let mutex_name = format!(
        r"Local\FastUninstallerTest_UI_MS_{}_{rand}",
        std::process::id()
    );
    let pipe_name = format!(
        r"\\.\pipe\FastUninstallerTest_UI_MS_{}_{rand}",
        std::process::id()
    );

    let SingleInstanceRole::Primary(primary_guard) =
        acquire_single_instance_role(&mutex_name, &pipe_name, &ctx.user_sid)
            .expect("竞争首实例互斥量失败")
    else {
        panic!("首个实例必须取得 Primary 角色");
    };
    let listener =
        MultiSelectPipeListener::bind(&pipe_name, &ctx.user_sid).expect("绑定测试多选命名管道失败");

    assert!(matches!(
        acquire_single_instance_role(&mutex_name, &pipe_name, &ctx.user_sid).unwrap(),
        SingleInstanceRole::Secondary
    ));

    let stop_flag = Arc::new(AtomicBool::new(false));
    let stop_clone = Arc::clone(&stop_flag);
    let p1 = pipe_name.clone();
    let p2 = pipe_name.clone();

    let collector_thread = std::thread::spawn(move || {
        let mut ctrl = UnlockController::new(vec![PathBuf::from(r"C:\Temp\multi_a.txt")]);
        ctrl.set_multi_select_merging(true);
        assert!(ctrl.snapshot().multi_select_merging);
        let extra =
            listener.collect_within_window(MULTI_SELECT_MERGE_WINDOW, stop_clone, |_batch| {});
        ctrl.merge_paths(extra);
        ctrl.set_multi_select_merging(false);
        ctrl
    });

    let c1 = std::thread::spawn(move || {
        forward_paths_to_primary(
            &p1,
            &[PathBuf::from(r"C:\Temp\multi_b.txt")],
            Duration::from_secs(2),
        )
        .unwrap();
    });
    let c2 = std::thread::spawn(move || {
        std::thread::sleep(Duration::from_millis(25));
        forward_paths_to_primary(
            &p2,
            &[
                PathBuf::from(r"C:\Temp\MULTI_B.txt"),
                PathBuf::from(r"C:\Temp\multi_c.txt"),
            ],
            Duration::from_secs(2),
        )
        .unwrap();
    });

    c1.join().unwrap();
    c2.join().unwrap();
    let ctrl = collector_thread.join().unwrap();
    drop(primary_guard);

    let snap = ctrl.snapshot();
    assert!(!snap.multi_select_merging);
    assert_eq!(snap.target_count, 3);
    assert!(snap.target_summary.contains("等 3 个项目"));
}

#[test]
fn unlock_controller_guards_critical_processes_and_exposes_warnings() {
    let mut ctrl = UnlockController::new(vec![PathBuf::from(r"C:\Temp\locked.dat")]);
    ctrl.mark_fast_scan_started();
    assert!(ctrl.snapshot().scanning);

    let sys_csrss = format!(
        r"{}\Windows\System32\csrss.exe",
        std::env::var("SystemDrive").unwrap_or_else(|_| "C:".to_owned())
    );
    let deep = DeepProbeResult {
        handles: HandleScanResult {
            matches: vec![HandleMatch {
                pid: 600,
                creation_time: 10,
                process_name: "csrss.exe".to_owned(),
                exe_path: Some(sys_csrss),
                handle_value: 0x88,
                granted_access: 0x12019f,
                matched_target: r"C:\Temp\locked.dat".to_owned(),
                opened_path: r"C:\Temp\locked.dat".to_owned(),
                is_critical_system: true,
            }],
            ..Default::default()
        },
        ..Default::default()
    };

    ctrl.apply_deep_probe_result(deep, 12);
    let snap = ctrl.snapshot();
    assert!(!snap.scanning);
    assert!(snap.deep_scan_included);
    assert!(snap.has_critical_locker);
    assert_eq!(snap.closeable_count, 0);
    assert_eq!(snap.rows.len(), 1);
    assert!(snap.rows[0].is_critical);
    assert!(!snap.rows[0].can_close_handle);
    assert!(!snap.rows[0].can_end_process);
    assert_eq!(snap.rows[0].critical_reason, CRITICAL_PROCESS_UI_REASON);

    // 控制器层再次拦截关键进程，且「全部关闭」不能生成针对关键进程的动作
    assert!(ctrl.request_close_handle(&snap.rows[0].entry_id).is_err());
    assert!(ctrl.request_end_process(&snap.rows[0].entry_id).is_err());
    assert!(ctrl.request_close_all().is_err());

    // 校验 DUPLICATE_CLOSE_SOURCE 与 TerminateProcess 警告文案
    let close_spec = PendingConfirmAction::CloseHandle {
        entry_id: "handle:999:0x10".to_owned(),
        pid: 999,
        creation_time: 0,
        handle_value: 0x10,
        process_name: "notepad.exe".to_owned(),
        exe_path: None,
        locked_file: r"C:\Temp\a.txt".to_owned(),
    }
    .dialog_spec();
    assert!(close_spec.danger);
    assert!(
        close_spec.message.contains("DUPLICATE_CLOSE_SOURCE")
            || close_spec.title.contains("DUPLICATE_CLOSE_SOURCE")
    );

    let kill_spec = PendingConfirmAction::EndProcess {
        target: uninstaller_core::ProcessEndTarget {
            pid: 999,
            creation_time: 1,
            process_name: "notepad.exe".to_owned(),
            exe_path: None,
            app_type: LockerAppType::MainWindow,
            service_short_name: None,
        },
        force_kill: true,
    }
    .dialog_spec();
    assert!(kill_spec.danger);
    assert!(kill_spec.message.contains("TerminateProcess"));
}

#[test]
fn real_locked_temp_file_detected_unlocked_and_verified_gone() {
    let dir = TempDirGuard::new("real_lock");
    let q_root = dir.path.join("Quarantine");
    let target_file = dir.path.join("real_locked_target.dat");
    fs::write(&target_file, b"p3-2-real-lock-payload").unwrap();

    let mut child_guard = ChildGuard(Some(spawn_file_locking_powershell(&target_file)));
    let child_pid = child_guard.0.as_ref().unwrap().id();

    let mut ctrl =
        UnlockController::new(vec![target_file.clone()]).with_quarantine_root(q_root.clone());
    ctrl.mark_fast_scan_started();

    let rm_report = probe_fast_rm_lockers(ctrl.target_paths()).expect("RM 快速扫描失败");
    ctrl.apply_fast_rm_report(rm_report);
    assert!(
        ctrl.snapshot()
            .rows
            .iter()
            .any(|r| r.pid == child_pid as i32 && !r.is_critical),
        "Restart Manager 应当识别出测试持锁子进程：{:?}",
        ctrl.snapshot().rows
    );

    ctrl.mark_deep_scan_started();
    let t0 = Instant::now();
    let handles = find_file_handle_lockers(ctrl.target_paths(), &[]).expect("句柄深度探测失败");
    let deep = DeepProbeResult {
        handles,
        ..Default::default()
    };
    ctrl.apply_deep_probe_result(deep, t0.elapsed().as_millis() as u64);

    let snap_before = ctrl.snapshot();
    let handle_row = snap_before
        .rows
        .iter()
        .find(|r| r.pid == child_pid as i32 && r.lock_kind_code == LOCK_KIND_FILE_HANDLE)
        .expect("句柄探测应当检出测试子进程的 FileHandle 行")
        .clone();
    assert!(handle_row.can_close_handle);
    assert!(handle_row.can_end_process);

    // 确认并通过 DUPLICATE_CLOSE_SOURCE 仅关闭测试子进程的文件句柄
    let confirm_act = ctrl
        .request_close_handle(&handle_row.entry_id)
        .expect("普通测试进程句柄应允许请求关闭");
    assert!(ctrl.snapshot().confirm_visible);
    let _ = ctrl.take_pending_confirm();

    let exec_res =
        execute_unlock_action(ctrl.target_paths(), Some(&q_root), confirm_act, false, None);
    assert!(exec_res.succeeded, "关闭测试文件句柄应当成功：{exec_res:?}");

    // 再次检查：测试文件的占用记录应当已完全消失，且可立即删除或移入隔离区
    let rm_after = probe_fast_rm_lockers(ctrl.target_paths()).expect("二次 RM 扫描失败");
    let handles_after =
        find_file_handle_lockers(ctrl.target_paths(), &[]).expect("二次句柄扫描失败");
    ctrl.apply_fast_rm_report(rm_after);
    ctrl.apply_deep_probe_result(
        DeepProbeResult {
            handles: handles_after,
            ..Default::default()
        },
        0,
    );
    assert!(
        !ctrl
            .snapshot()
            .rows
            .iter()
            .any(|r| r.pid == child_pid as i32),
        "关闭句柄后占用列表中不应再出现测试子进程：{:?}",
        ctrl.snapshot().rows
    );

    // 验证 unlock_then dry_run & real quarantine delete + reboot dry_run
    let dry_reqs = ctrl
        .build_unlock_then_requests(
            PostUnlockAction::Delete {
                mode: DeleteMode::Quarantine,
                quarantine_root: None,
            },
            false,
            true,
        )
        .unwrap();
    assert_eq!(dry_reqs.len(), 1);
    assert!(dry_reqs[0].dry_run);

    let del_act = ctrl
        .request_unlock_and_delete()
        .expect("应允许请求解锁并删除");
    let _ = ctrl.take_pending_confirm();
    let del_res = execute_unlock_action(ctrl.target_paths(), Some(&q_root), del_act, false, None);
    assert!(del_res.succeeded, "解锁后移入隔离区应成功：{del_res:?}");
    assert!(!target_file.exists());

    let reboot_dry = execute_delete_on_reboot_batch(ctrl.target_paths(), true, None);
    assert!(reboot_dry.succeeded);

    if let Some(c) = child_guard.0.as_mut()
        && let Some(mut stdin) = c.stdin.take()
    {
        let _ = writeln!(stdin);
    }
    if let Some(mut c) = child_guard.0.take() {
        let _ = c.wait();
    }
}

#[test]
fn hkcu_context_menu_toggle_isolated_in_test_key() {
    let reg_guard = TestHkcuRootGuard::new("toggle");
    let classes_root = reg_guard.classes_root();
    let fake_exe = PathBuf::from(r"C:\Tools\FastUninstaller\uninstaller.exe");

    assert!(!query_explorer_context_menu_enabled_at(&classes_root));
    let on_status = set_explorer_context_menu_enabled_at(&classes_root, true, &fake_exe, false)
        .expect("在隔离 HKCU 键注册右键菜单失败");
    assert!(on_status.is_fully_registered());
    assert!(query_explorer_context_menu_enabled_at(&classes_root));

    let off_status = set_explorer_context_menu_enabled_at(&classes_root, false, &fake_exe, false)
        .expect("在隔离 HKCU 键卸载右键菜单失败");
    assert!(!off_status.is_fully_registered());
    assert!(!query_explorer_context_menu_enabled_at(&classes_root));
}

#[test]
fn elevated_worker_binary_dispatches_unlock_ipc_commands_safely() {
    let user_ctx = UserContext::capture_current().expect("采集用户上下文失败");
    let rand = random_hex_128().expect("生成随机后缀失败");
    let pipe_name = format!(
        r"\\.\pipe\FastUninstallerTest_UnlockWorker_{}_{}",
        std::process::id(),
        rand
    );
    let token = random_hex_128().expect("生成握手令牌失败");

    let mut server = NamedPipeServer::create(&pipe_name, &user_ctx.user_sid).expect("创建管道失败");
    let exe = env!("CARGO_BIN_EXE_uninstaller");
    let mut child = Command::new(exe)
        .arg("--elevated-worker")
        .arg(format!("--pipe={pipe_name}"))
        .arg(format!("--parent-pid={}", std::process::id()))
        .arg(format!("--token={token}"))
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .expect("启动 Worker 二进制失败");

    let child_pid = child.id();
    let mut pipe = server
        .accept(Some(child_pid), Duration::from_secs(10))
        .expect("接收 Worker 连接失败");
    server_verify_handshake(&mut pipe, &token, Duration::from_secs(5)).expect("Worker 握手失败");

    let temp = TempDirGuard::new("worker_unlock_ipc");
    let fake_a = temp.path.join("a.dll");
    let fake_b = temp.path.join("b.dll");
    fs::write(&fake_a, b"x").unwrap();

    // 1. UnlockCloseHandle(dry_run=true)
    write_frame(
        &mut pipe,
        &RequestEnvelope {
            version: PROTOCOL_VERSION,
            id: 1,
            user_ctx: user_ctx.clone(),
            payload: Request::UnlockCloseHandle {
                pid: std::process::id() + 99999,
                creation_time: 0,
                handle_value: 0x44,
                expected_path: None,
                dry_run: true,
            },
        },
    )
    .unwrap();
    let r1: ResponseEnvelope = read_frame(&mut pipe).unwrap();
    assert!(matches!(
        r1.payload,
        Response::UnlockActionResult {
            succeeded: false,
            dry_run: true,
            ..
        }
    ));

    // 2. UnlockEndProcess(dry_run=true)
    write_frame(
        &mut pipe,
        &RequestEnvelope {
            version: PROTOCOL_VERSION,
            id: 2,
            user_ctx: user_ctx.clone(),
            payload: Request::UnlockEndProcess {
                pid: std::process::id() + 99999,
                creation_time: 0,
                app_type: LockerAppType::Unknown,
                service_short_name: None,
                force_kill: false,
                dry_run: true,
            },
        },
    )
    .unwrap();
    let r2: ResponseEnvelope = read_frame(&mut pipe).unwrap();
    assert!(matches!(
        r2.payload,
        Response::UnlockEndProcessResult { dry_run: true, .. }
    ));

    // 3. UnlockRenameOnReboot(dry_run=true)
    write_frame(
        &mut pipe,
        &RequestEnvelope {
            version: PROTOCOL_VERSION,
            id: 3,
            user_ctx: user_ctx.clone(),
            payload: Request::UnlockRenameOnReboot {
                from_path: fake_a.display().to_string(),
                to_path: fake_b.display().to_string(),
                replace_existing: true,
                dry_run: true,
            },
        },
    )
    .unwrap();
    let r3: ResponseEnvelope = read_frame(&mut pipe).unwrap();
    assert!(matches!(
        r3.payload,
        Response::UnlockActionResult { dry_run: true, .. }
    ));

    // 4. UnlockMoveOrRename(dry_run=true)
    write_frame(
        &mut pipe,
        &RequestEnvelope {
            version: PROTOCOL_VERSION,
            id: 4,
            user_ctx: user_ctx.clone(),
            payload: Request::UnlockMoveOrRename {
                from_path: fake_a.display().to_string(),
                to_path: fake_b.display().to_string(),
                replace_existing: false,
                dry_run: true,
            },
        },
    )
    .unwrap();
    let r4: ResponseEnvelope = read_frame(&mut pipe).unwrap();
    assert!(matches!(
        r4.payload,
        Response::UnlockMoveResult { dry_run: true, .. }
    ));

    // 5. UnlockRestartExplorer(dry_run=true)
    write_frame(
        &mut pipe,
        &RequestEnvelope {
            version: PROTOCOL_VERSION,
            id: 5,
            user_ctx: user_ctx.clone(),
            payload: Request::UnlockRestartExplorer { dry_run: true },
        },
    )
    .unwrap();
    let r5: ResponseEnvelope = read_frame(&mut pipe).unwrap();
    assert!(matches!(
        r5.payload,
        Response::UnlockActionResult { dry_run: true, .. }
    ));

    // 6. UnlockDeepProbe(paths=[]) 快速通路校验
    write_frame(
        &mut pipe,
        &RequestEnvelope {
            version: PROTOCOL_VERSION,
            id: 6,
            user_ctx: user_ctx.clone(),
            payload: Request::UnlockDeepProbe {
                paths: Vec::new(),
                skip_pids: vec![std::process::id()],
            },
        },
    )
    .unwrap();
    let r6: ResponseEnvelope = read_frame(&mut pipe).unwrap();
    assert!(matches!(r6.payload, Response::UnlockDeepProbeResult { .. }));

    // 7. Shutdown
    write_frame(
        &mut pipe,
        &RequestEnvelope {
            version: PROTOCOL_VERSION,
            id: 7,
            user_ctx,
            payload: Request::Shutdown,
        },
    )
    .unwrap();
    let r7: ResponseEnvelope = read_frame(&mut pipe).unwrap();
    assert_eq!(r7.payload, Response::Ack);

    let status = child.wait().expect("等待 Worker 退出失败");
    assert!(status.success(), "Worker 退出码异常：{status:?}");
}
