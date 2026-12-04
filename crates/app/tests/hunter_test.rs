#[allow(dead_code)]
#[path = "../src/drag_drop.rs"]
mod drag_drop;
#[path = "../src/hunter.rs"]
mod hunter;

use std::ffi::c_void;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::mpsc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use drag_drop::FORCE_CLEAN_NOT_FOUND_PROMPT;
use hunter::{
    CRITICAL_PROCESS_BLOCKED_MSG, EXPLORER_BLOCKED_MSG, HUNTER_CANCELLED_MSG, HUNTER_KIND_BLOCKED,
    HUNTER_KIND_INFO, HUNTER_KIND_MATCHED_APP, HUNTER_KIND_NONE, HUNTER_KIND_TASKBAR_HINT,
    HUNTER_KIND_UNMATCHED_FORCE_CLEAN, HunterController, HunterDialogSnapshot, HunterPickOutcome,
    HunterPickStatus, HunterPickerOptions, SELF_PROCESS_BLOCKED_MSG, TASKBAR_TRAY_HINT_MSG,
    WindowInspectInfo, classify_hunter_target, classify_window_inspection,
    end_hunter_target_process, end_hunter_target_process_with_options, inspect_window_at_point,
    inspect_window_at_point_excluding, inspect_window_hwnd, is_taskbar_or_tray_class,
    minimize_owner_window, restore_owner_window, run_hunter_picker_with_hook, spawn_hunter_picker,
};
use slint::SharedString;
use uninstaller_core::model::{AppCategory, AppFlags, InstalledApp, Scope};
use uninstaller_core::{EndProcessOutcome, UnlockError};
use windows::Win32::Foundation::{HWND, LPARAM, POINT, WPARAM};
use windows::Win32::UI::WindowsAndMessaging::{
    CreateWindowExW, DestroyWindow, GWL_EXSTYLE, GetWindowLongPtrW, HMENU, IsWindow, PostMessageW,
    WINDOW_EX_STYLE, WM_CANCELMODE, WM_KEYDOWN, WM_RBUTTONUP, WS_CHILD, WS_EX_LAYERED,
    WS_EX_TOOLWINDOW, WS_EX_TOPMOST, WS_OVERLAPPED,
};
use windows::core::w;

slint::slint! {
    #[edition = "1.19"]
    import { HunterDialog } from "ui/hunter_dialog.slint";

    export component TestHunterHost inherits Window {
        width: 800px;
        height: 600px;

        in-out property <bool> dialog-open: false;
        in-out property <bool> is-picking: false;
        in-out property <bool> is-ending-process: false;
        in-out property <int> result-kind: 0;
        in-out property <string> badge-text: "";
        in-out property <string> title-text: "";
        in-out property <string> status-message: "";
        in-out property <int> pid: 0;
        in-out property <string> exe-path: "";
        in-out property <string> target-dir: "";
        in-out property <string> window-title: "";
        in-out property <string> matched-source-label: "";
        in-out property <string> matched-app-name: "";
        in-out property <int> matched-app-index: -1;
        in-out property <bool> can-locate-and-uninstall: false;
        in-out property <bool> can-force-clean: false;
        in-out property <bool> can-open-dir: false;
        in-out property <bool> can-end-process: false;
        in-out property <bool> needs-force-kill-confirm: false;
        in-out property <string> action-feedback: "";

        HunterDialog {
            width: 100%;
            height: 100%;
            dialog-open <=> root.dialog-open;
            is-picking: root.is-picking;
            is-ending-process: root.is-ending-process;
            result-kind: root.result-kind;
            badge-text: root.badge-text;
            title-text: root.title-text;
            status-message: root.status-message;
            pid: root.pid;
            exe-path: root.exe-path;
            target-dir: root.target-dir;
            window-title: root.window-title;
            matched-source-label: root.matched-source-label;
            matched-app-name: root.matched-app-name;
            matched-app-index: root.matched-app-index;
            can-locate-and-uninstall: root.can-locate-and-uninstall;
            can-force-clean: root.can-force-clean;
            can-open-dir: root.can-open-dir;
            can-end-process: root.can-end-process;
            needs-force-kill-confirm: root.needs-force-kill-confirm;
            action-feedback: root.action-feedback;
        }
    }
}

fn sync_hunter_snapshot_to_host(host: &TestHunterHost, snap: &HunterDialogSnapshot) {
    host.set_dialog_open(snap.dialog_open);
    host.set_is_picking(snap.is_picking);
    host.set_is_ending_process(snap.is_ending_process);
    host.set_result_kind(snap.result_kind);
    host.set_badge_text(SharedString::from(&snap.badge_text));
    host.set_title_text(SharedString::from(&snap.title_text));
    host.set_status_message(SharedString::from(&snap.status_message));
    host.set_pid(snap.pid);
    host.set_exe_path(SharedString::from(&snap.exe_path));
    host.set_target_dir(SharedString::from(&snap.target_dir));
    host.set_window_title(SharedString::from(&snap.window_title));
    host.set_matched_source_label(SharedString::from(&snap.matched_source_label));
    host.set_matched_app_name(SharedString::from(&snap.matched_app_name));
    host.set_matched_app_index(snap.matched_app_index);
    host.set_can_locate_and_uninstall(snap.can_locate_and_uninstall);
    host.set_can_force_clean(snap.can_force_clean);
    host.set_can_open_dir(snap.can_open_dir);
    host.set_can_end_process(snap.can_end_process);
    host.set_needs_force_kill_confirm(snap.needs_force_kill_confirm);
    host.set_action_feedback(SharedString::from(&snap.action_feedback));
}

static TEST_SEQ: AtomicU64 = AtomicU64::new(1);

struct TempSandbox {
    path: PathBuf,
}

impl TempSandbox {
    fn new(tag: &str) -> Self {
        let seq = TEST_SEQ.fetch_add(1, Ordering::Relaxed);
        let ts = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_nanos();
        let path = std::env::temp_dir().join(format!(
            "fu_p3_4b_hunter_{tag}_{}_{}_{}",
            std::process::id(),
            ts,
            seq
        ));
        fs::create_dir_all(&path).expect("创建 hunter_test 临时目录失败");
        Self { path }
    }
}

impl Drop for TempSandbox {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

fn sample_installed_app(install_dir: &Path) -> InstalledApp {
    InstalledApp {
        key_name: "DemoNoteApp".to_owned(),
        scope: Some(Scope::MachineX64),
        registry_path: Scope::MachineX64.registry_path("DemoNoteApp"),
        name: "Demo Note App".to_owned(),
        install_location: install_dir.display().to_string(),
        uninstall_string: format!(r#""{}""#, install_dir.join("uninst.exe").display()),
        flags: AppFlags::empty(),
        ..Default::default()
    }
}

#[test]
fn classify_hunter_target_blocks_self_explorer_and_critical_system_processes() {
    let sb = TempSandbox::new("safety");
    let app_dir = sb.path.join("DemoNote");
    fs::create_dir_all(&app_dir).unwrap();
    let app_exe = app_dir.join("demonote.exe");
    fs::write(&app_exe, b"MZ-demo").unwrap();

    let apps = vec![sample_installed_app(&app_dir)];
    let current_pid = std::process::id();

    // 1. 当前进程自身窗口 -> SelfProcessBlocked
    match classify_hunter_target(current_pid, &app_exe, current_pid, &apps) {
        HunterPickStatus::SelfProcessBlocked { pid, message, .. } => {
            assert_eq!(pid, current_pid);
            assert_eq!(message, SELF_PROCESS_BLOCKED_MSG);
        }
        other => panic!("预期 SelfProcessBlocked，实际：{other:?}"),
    }

    // 2. Windows 资源管理器（explorer.exe）-> ExplorerBlocked
    let explorer_pid = current_pid.saturating_add(100);
    match classify_hunter_target(
        explorer_pid,
        Path::new(r"C:\Windows\explorer.exe"),
        current_pid,
        &apps,
    ) {
        HunterPickStatus::ExplorerBlocked { pid, message, .. } => {
            assert_eq!(pid, explorer_pid);
            assert_eq!(message, EXPLORER_BLOCKED_MSG);
        }
        other => panic!("预期 ExplorerBlocked，实际：{other:?}"),
    }

    // 3. 系统关键进程（C:\Windows\System32\csrss.exe）-> CriticalProcessBlocked
    let csrss_pid = current_pid.saturating_add(200);
    match classify_hunter_target(
        csrss_pid,
        Path::new(r"C:\Windows\System32\csrss.exe"),
        current_pid,
        &apps,
    ) {
        HunterPickStatus::CriticalProcessBlocked {
            pid,
            process_name,
            message,
            ..
        } => {
            assert_eq!(pid, csrss_pid);
            assert_eq!(process_name, "csrss.exe");
            assert_eq!(message, CRITICAL_PROCESS_BLOCKED_MSG);
        }
        other => panic!("预期 CriticalProcessBlocked，实际：{other:?}"),
    }

    // 4. PID 4 (System) -> CriticalProcessBlocked
    match classify_hunter_target(4, Path::new("System"), current_pid, &apps) {
        HunterPickStatus::CriticalProcessBlocked { pid, message, .. } => {
            assert_eq!(pid, 4);
            assert_eq!(message, CRITICAL_PROCESS_BLOCKED_MSG);
        }
        other => panic!("预期 PID 4 为 CriticalProcessBlocked，实际：{other:?}"),
    }
}

#[test]
fn classify_hunter_target_matches_installed_app_or_prompts_force_clean() {
    let sb = TempSandbox::new("locate");
    let app_dir = sb.path.join("DemoNote");
    let unknown_dir = sb.path.join("PortableTool");
    fs::create_dir_all(&app_dir).unwrap();
    fs::create_dir_all(&unknown_dir).unwrap();

    let matched_exe = app_dir.join("bin").join("demonote.exe");
    fs::create_dir_all(matched_exe.parent().unwrap()).unwrap();
    let unknown_exe = unknown_dir.join("portable.exe");
    fs::write(&matched_exe, b"MZ-matched").unwrap();
    fs::write(&unknown_exe, b"MZ-unknown").unwrap();

    let apps = vec![sample_installed_app(&app_dir)];
    let current_pid = std::process::id();
    let target_pid = current_pid.saturating_add(300);

    // 1. 命中已安装列表 -> MatchedApp
    match classify_hunter_target(target_pid, &matched_exe, current_pid, &apps) {
        HunterPickStatus::MatchedApp {
            pid,
            exe_path,
            instruction,
            ..
        } => {
            assert_eq!(pid, target_pid);
            assert_eq!(exe_path, matched_exe);
            assert_eq!(instruction.app_index, 0);
            assert_eq!(instruction.key_name, "DemoNoteApp");
            assert_eq!(instruction.actual_category, AppCategory::Apps);
            assert!(instruction.switch_to_all_apps);
            assert!(instruction.scroll_to_item);
            assert!(instruction.open_details_drawer);
        }
        other => panic!("预期 MatchedApp，实际：{other:?}"),
    }

    // 2. 未命中已安装列表 -> UnmatchedForceClean
    match classify_hunter_target(target_pid + 1, &unknown_exe, current_pid, &apps) {
        HunterPickStatus::UnmatchedForceClean {
            pid,
            exe_path,
            prefill,
            ..
        } => {
            assert_eq!(pid, target_pid + 1);
            assert_eq!(exe_path, unknown_exe);
            assert_eq!(prefill.prefill_path, unknown_exe);
            assert_eq!(prefill.prompt_message, FORCE_CLEAN_NOT_FOUND_PROMPT);
        }
        other => panic!("预期 UnmatchedForceClean，实际：{other:?}"),
    }
}

#[test]
fn taskbar_and_tray_class_detection_and_inspection_classification() {
    for tray_cls in [
        "Shell_TrayWnd",
        "shell_traywnd",
        "TrayNotifyWnd",
        "NotifyIconOverflowWindow",
        "Shell_SecondaryTrayWnd",
        "TopLevelOverflowWindow",
        "TopLevelWindowForOverflowXamlIsland",
        "TaskListThumbnailWnd",
        "MSTaskListWClass",
        "MSTaskSwWClass",
        "TrayClockWClass",
        "TrayShowDesktopButtonWClass",
        "SysPager",
    ] {
        assert!(
            is_taskbar_or_tray_class(tray_cls),
            "应当识别任务栏/托盘类名：{tray_cls}"
        );
    }

    for normal_cls in [
        "",
        "   ",
        "Notepad",
        "CabinetWClass",
        "Chrome_WidgetWin_1",
        "Progman",
        "ApplicationFrameWindow",
        "ToolbarWindow32",
    ] {
        assert!(
            !is_taskbar_or_tray_class(normal_cls),
            "不应误判普通窗口类名为任务栏/托盘：{normal_cls}"
        );
    }

    let info = WindowInspectInfo {
        hit_hwnd_raw: 1001,
        root_hwnd_raw: 1000,
        hit_class_name: "TrayNotifyWnd".to_owned(),
        root_class_name: "Shell_TrayWnd".to_owned(),
        window_title: String::new(),
        window_rect: (0, 1040, 1920, 1080),
        is_taskbar_or_tray: true,
        pid: 4242,
        exe_path: Some(PathBuf::from(r"C:\Windows\explorer.exe")),
        access_denied: false,
        fallback_process_name: None,
    };
    match classify_window_inspection(Some(info), std::process::id(), &[]) {
        HunterPickStatus::TaskbarTrayHint {
            class_name,
            message,
        } => {
            assert_eq!(class_name, "TrayNotifyWnd");
            assert_eq!(message, TASKBAR_TRAY_HINT_MSG);
        }
        other => panic!("任务栏/托盘命中应优先返回 TaskbarTrayHint，实际：{other:?}"),
    }

    // 权限受限但通过 ToolHelp 识别为关键系统进程
    let critical_fallback = WindowInspectInfo {
        hit_hwnd_raw: 2001,
        root_hwnd_raw: 2001,
        hit_class_name: "ConsoleWindowClass".to_owned(),
        root_class_name: "ConsoleWindowClass".to_owned(),
        window_title: String::new(),
        window_rect: (0, 0, 100, 100),
        is_taskbar_or_tray: false,
        pid: 8888,
        exe_path: None,
        access_denied: true,
        fallback_process_name: Some("csrss.exe".to_owned()),
    };
    assert!(matches!(
        classify_window_inspection(Some(critical_fallback), std::process::id(), &[]),
        HunterPickStatus::CriticalProcessBlocked { .. }
    ));

    // 无效点无窗口
    assert!(matches!(
        classify_window_inspection(None, std::process::id(), &[]),
        HunterPickStatus::NoWindowFound { .. }
    ));
}

#[test]
fn inspect_window_at_point_handles_invalid_and_desktop_points_without_panicking() {
    let invalid = inspect_window_at_point(POINT {
        x: -999_999,
        y: -999_999,
    });
    assert!(
        invalid.is_none(),
        "屏幕外极端坐标应安全返回 None：{invalid:?}"
    );

    let far_positive = inspect_window_at_point_excluding(
        POINT {
            x: 999_999,
            y: 999_999,
        },
        &[0, -1],
    );
    assert!(far_positive.is_none());

    // 桌面/屏幕原点 (0, 0) 不得 panic，且能安全参与分类
    let corner = inspect_window_at_point(POINT { x: 0, y: 0 });
    let status = classify_window_inspection(corner, std::process::id(), &[]);
    assert!(!matches!(status, HunterPickStatus::Cancelled));

    // 无效 HWND 最小化/恢复辅助函数不得 panic
    assert!(!minimize_owner_window(0));
    assert!(!restore_owner_window(0));
}

#[test]
fn end_hunter_target_process_enforces_safety_and_supports_dry_run() {
    let current_pid = std::process::id();

    let self_err = end_hunter_target_process(current_pid, Path::new(r"C:\Temp\uninstaller.exe"))
        .expect_err("必须拒绝结束当前卸载器自身进程");
    assert!(matches!(self_err, UnlockError::InvalidArgument(_)));

    let exp_err = end_hunter_target_process(
        current_pid.saturating_add(500),
        Path::new(r"C:\Windows\explorer.exe"),
    )
    .expect_err("必须拒绝结束 explorer.exe");
    assert!(matches!(exp_err, UnlockError::ProtectedProcess { .. }));

    let crit_err = end_hunter_target_process(
        current_pid.saturating_add(501),
        Path::new(r"C:\Windows\System32\csrss.exe"),
    )
    .expect_err("必须拒绝结束 System32\\csrss.exe");
    assert!(matches!(
        crit_err,
        UnlockError::CriticalSystemProcessProtected { .. }
    ));

    let pid4_err =
        end_hunter_target_process(4, Path::new("System")).expect_err("必须拒绝结束 System (PID=4)");
    assert!(matches!(
        pid4_err,
        UnlockError::CriticalSystemProcessProtected { pid: 4, .. }
    ));

    let pid0_err = end_hunter_target_process(0, Path::new("System Idle Process"))
        .expect_err("必须拒绝结束 System Idle Process (PID=0)");
    assert!(matches!(
        pid0_err,
        UnlockError::CriticalSystemProcessProtected { pid: 0, .. }
    ));

    // 对不存在的普通测试 PID 使用 dry_run=true 安全演练，不得实际触碰任何进程
    let dry_outcome = end_hunter_target_process_with_options(
        999_991,
        Path::new(r"C:\Temp\harmless_demo.exe"),
        false,
        true,
        None,
    )
    .expect("dry_run 演练应当通过安全校验并返回演练结果");
    assert!(dry_outcome.dry_run);
    assert!(!dry_outcome.exited);
}

#[test]
fn hunter_controller_and_slint_dialog_align_1_to_1_across_all_states() {
    let _sync_fn: fn(&TestHunterHost, &HunterDialogSnapshot) = sync_hunter_snapshot_to_host;
    let _opts = HunterPickerOptions::for_owner(Some(1234));
    assert!(_opts.minimize_owner && _opts.restore_owner_on_finish);

    let sb = TempSandbox::new("ui_ctrl");
    let app_dir = sb.path.join("MyApp");
    fs::create_dir_all(&app_dir).unwrap();
    let app_exe = app_dir.join("myapp.exe");
    let unknown_exe = sb.path.join("UnknownApp").join("solo.exe");
    fs::write(&app_exe, b"MZ").unwrap();
    fs::create_dir_all(unknown_exe.parent().unwrap()).unwrap();
    fs::write(&unknown_exe, b"MZ").unwrap();

    let apps = vec![sample_installed_app(&app_dir)];
    let current_pid = std::process::id();

    let mut ctrl = HunterController::new();
    let picking = ctrl.open_picking();
    assert!(picking.is_picking);
    assert!(!picking.dialog_open);

    // 1. 取消拾取
    let cancelled = ctrl.apply_outcome(HunterPickOutcome {
        point: None,
        inspection: None,
        status: HunterPickStatus::Cancelled,
    });
    assert!(!cancelled.dialog_open);
    assert_eq!(cancelled.result_kind, HUNTER_KIND_NONE);
    assert_eq!(cancelled.status_message, HUNTER_CANCELLED_MSG);

    // 2. 命中已安装软件
    let matched_status = classify_hunter_target(current_pid + 10, &app_exe, current_pid, &apps);
    let matched = ctrl.apply_outcome(HunterPickOutcome {
        point: Some((300, 200)),
        inspection: None,
        status: matched_status,
    });
    assert!(matched.dialog_open);
    assert_eq!(matched.result_kind, HUNTER_KIND_MATCHED_APP);
    assert!(matched.can_locate_and_uninstall);
    assert!(!matched.can_force_clean);
    assert!(matched.can_open_dir);
    assert!(matched.can_end_process);
    assert!(ctrl.matched_instruction().is_some());
    assert!(ctrl.target_process_for_end().is_some());
    assert_eq!(ctrl.target_dir_to_open(), Some(app_dir.as_path()));

    // 结束进程平滑等待提示二次强杀 -> 确认后退出
    let ending = ctrl.mark_ending_process(false);
    assert!(ending.is_ending_process);
    let need_confirm = ctrl.apply_end_process_result(Ok(EndProcessOutcome {
        exited: false,
        closed_gracefully: false,
        terminated_forcefully: false,
        needs_force_confirmation: true,
        dry_run: false,
        via_worker: false,
        message: "需要确认强杀".to_owned(),
    }));
    assert!(need_confirm.needs_force_kill_confirm);
    assert!(need_confirm.can_end_process);

    let killed = ctrl.apply_end_process_result(Ok(EndProcessOutcome {
        exited: true,
        closed_gracefully: false,
        terminated_forcefully: true,
        needs_force_confirmation: false,
        dry_run: false,
        via_worker: false,
        message: "已强制结束进程".to_owned(),
    }));
    assert!(!killed.needs_force_kill_confirm);
    assert!(!killed.can_end_process);

    // 3. 未命中软件 -> 强制清理引导
    let unmatched_status =
        classify_hunter_target(current_pid + 11, &unknown_exe, current_pid, &apps);
    let unmatched = ctrl.apply_outcome(HunterPickOutcome {
        point: Some((350, 250)),
        inspection: None,
        status: unmatched_status,
    });
    assert_eq!(unmatched.result_kind, HUNTER_KIND_UNMATCHED_FORCE_CLEAN);
    assert!(!unmatched.can_locate_and_uninstall);
    assert!(unmatched.can_force_clean);
    assert!(ctrl.force_clean_prefill().is_some());

    // 4. 任务栏提示
    let tray = ctrl.apply_outcome(HunterPickOutcome {
        point: Some((100, 1050)),
        inspection: None,
        status: HunterPickStatus::TaskbarTrayHint {
            class_name: "Shell_TrayWnd".to_owned(),
            message: TASKBAR_TRAY_HINT_MSG.to_owned(),
        },
    });
    assert_eq!(tray.result_kind, HUNTER_KIND_TASKBAR_HINT);
    assert!(!tray.can_locate_and_uninstall);
    assert!(!tray.can_force_clean);
    assert!(!tray.can_end_process);
    assert!(ctrl.target_process_for_end().is_none());

    // 5. 系统关键进程 / explorer / 自身阻断：禁止所有清理与杀进程操作
    for blocked_status in [
        classify_hunter_target(current_pid, &app_exe, current_pid, &apps),
        classify_hunter_target(
            current_pid + 20,
            Path::new(r"C:\Windows\explorer.exe"),
            current_pid,
            &apps,
        ),
        classify_hunter_target(
            current_pid + 21,
            Path::new(r"C:\Windows\System32\csrss.exe"),
            current_pid,
            &apps,
        ),
    ] {
        let snap = ctrl.apply_outcome(HunterPickOutcome {
            point: Some((50, 50)),
            inspection: None,
            status: blocked_status,
        });
        assert_eq!(snap.result_kind, HUNTER_KIND_BLOCKED);
        assert!(!snap.can_locate_and_uninstall);
        assert!(!snap.can_force_clean);
        assert!(!snap.can_end_process);
        assert!(ctrl.target_process_for_end().is_none());
    }

    // 6. 异常错误展示与关闭
    let err_snap = ctrl.apply_error("测试错误");
    assert_eq!(err_snap.result_kind, HUNTER_KIND_INFO);
    let closed = ctrl.close();
    assert!(!closed.dialog_open);
}

struct TestHwndGuard(HWND);

impl Drop for TestHwndGuard {
    fn drop(&mut self) {
        if !self.0.0.is_null() {
            // SAFETY: 销毁当前测试独占创建的 Win32 窗口。
            unsafe {
                if IsWindow(Some(self.0)).as_bool() {
                    let _ = DestroyWindow(self.0);
                }
            }
        }
    }
}

#[test]
fn inspect_window_hwnd_resolves_real_parent_child_win32_window_and_blocks_self() {
    // SAFETY: 创建隐藏的父窗口与子窗口验证 `GetAncestor(GA_ROOT)`、`GetWindowThreadProcessId`、
    // `OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION)`、`QueryFullProcessImageNameW` 与自身窗口保护。
    let parent_hwnd = unsafe {
        CreateWindowExW(
            WINDOW_EX_STYLE(0),
            w!("STATIC"),
            w!("FastUninstallerHunterSelfWindowTest"),
            WS_OVERLAPPED,
            0,
            0,
            140,
            90,
            None,
            Some(HMENU::default()),
            None,
            None,
        )
        .expect("创建测试父窗口失败")
    };
    let _parent_guard = TestHwndGuard(parent_hwnd);

    // SAFETY: 创建子窗口验证从子控件向顶层根窗口回溯。
    let child_hwnd = unsafe {
        CreateWindowExW(
            WINDOW_EX_STYLE(0),
            w!("STATIC"),
            w!("HunterChild"),
            WS_CHILD,
            10,
            10,
            60,
            20,
            Some(parent_hwnd),
            Some(HMENU::default()),
            None,
            None,
        )
        .expect("创建测试子窗口失败")
    };
    let _child_guard = TestHwndGuard(child_hwnd);

    let info = inspect_window_hwnd(child_hwnd).expect("真实子窗口应成功解析 WindowInspectInfo");
    let current_exe = std::env::current_exe().expect("获取当前测试进程可执行路径失败");

    assert_eq!(info.hit_hwnd_raw, child_hwnd.0 as isize);
    assert_eq!(info.root_hwnd_raw, parent_hwnd.0 as isize);
    assert_eq!(info.hit_class_name, "Static");
    assert_eq!(info.root_class_name, "Static");
    assert_eq!(info.window_title, "FastUninstallerHunterSelfWindowTest");
    assert_eq!(info.pid, std::process::id());
    assert_eq!(info.exe_path.as_deref(), Some(current_exe.as_path()));
    assert!(!info.is_taskbar_or_tray);

    match classify_window_inspection(Some(info), std::process::id(), &[]) {
        HunterPickStatus::SelfProcessBlocked {
            pid,
            exe_path,
            window_title,
            message,
        } => {
            assert_eq!(pid, std::process::id());
            assert_eq!(exe_path, current_exe);
            assert_eq!(window_title, "FastUninstallerHunterSelfWindowTest");
            assert_eq!(message, SELF_PROCESS_BLOCKED_MSG);
        }
        other => panic!("自身测试窗口必须命中 SelfProcessBlocked，实际：{other:?}"),
    }

    assert!(inspect_window_hwnd(HWND::default()).is_none());
}

#[test]
fn overlay_picker_session_creates_layered_topmost_windows_and_cancels_cleanly() {
    let opts = HunterPickerOptions {
        owner_hwnd_raw: None,
        minimize_owner: false,
        restore_owner_on_finish: false,
        start_in_drag_mode: false,
        timeout_ms: Some(2500),
    };

    // 1) 验证 Esc 取消与覆层窗口扩展样式、销毁后 RAII 彻底清理。
    let mut capture_hwnd_raw = 0isize;
    let esc_outcome = run_hunter_picker_with_hook(&[], opts, |raw| {
        capture_hwnd_raw = raw;
        let hwnd = HWND(raw as *mut c_void);
        // SAFETY: 核验同线程刚刚创建的捕获覆层窗口样式并投递 Esc 取消消息。
        unsafe {
            assert!(IsWindow(Some(hwnd)).as_bool());
            let ex = WINDOW_EX_STYLE(GetWindowLongPtrW(hwnd, GWL_EXSTYLE) as u32);
            assert!(ex.contains(WS_EX_LAYERED));
            assert!(ex.contains(WS_EX_TOPMOST));
            assert!(ex.contains(WS_EX_TOOLWINDOW));
            let _ = PostMessageW(Some(hwnd), WM_KEYDOWN, WPARAM(0x1B), LPARAM(0));
        }
    })
    .expect("Esc 取消覆层会话不应返回错误");
    assert!(matches!(esc_outcome.status, HunterPickStatus::Cancelled));
    // SAFETY: 退出覆层会话后窗口必须已经被 RAII 守卫销毁。
    assert!(!unsafe { IsWindow(Some(HWND(capture_hwnd_raw as *mut c_void))).as_bool() });

    // 2) 验证右键释放 (WM_RBUTTONUP) 干净取消。
    let rbtn_outcome = run_hunter_picker_with_hook(&[], opts, |raw| {
        let hwnd = HWND(raw as *mut c_void);
        // SAFETY: 投递右键抬起触发取消。
        unsafe {
            let _ = PostMessageW(Some(hwnd), WM_RBUTTONUP, WPARAM(0), LPARAM(0));
        }
    })
    .expect("右键取消覆层会话不应返回错误");
    assert!(matches!(rbtn_outcome.status, HunterPickStatus::Cancelled));

    // 2.5) 验证焦点/捕获中断 (WM_CANCELMODE) 干净取消。
    let cancel_mode_outcome = run_hunter_picker_with_hook(&[], opts, |raw| {
        let hwnd = HWND(raw as *mut c_void);
        // SAFETY: 模拟系统焦点中断投递 `WM_CANCELMODE`。
        unsafe {
            let _ = PostMessageW(Some(hwnd), WM_CANCELMODE, WPARAM(0), LPARAM(0));
        }
    })
    .expect("WM_CANCELMODE 取消覆层会话不应返回错误");
    assert!(matches!(
        cancel_mode_outcome.status,
        HunterPickStatus::Cancelled
    ));

    // 3) 验证独立后台线程 spawn_hunter_picker 在超时后安全回调并退出。
    let (tx, rx) = mpsc::channel();
    spawn_hunter_picker(
        Vec::new(),
        HunterPickerOptions {
            timeout_ms: Some(120),
            ..Default::default()
        },
        move |res| {
            let _ = tx.send(res);
        },
    );
    let async_res = rx
        .recv_timeout(Duration::from_secs(3))
        .expect("应在超时内收到后台拾取结果")
        .expect("后台拾取超时取消不应报错");
    assert!(matches!(async_res.status, HunterPickStatus::Cancelled));
}
