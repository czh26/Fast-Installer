//! P3-2 右键「解除文件占用」与三级内核句柄探测端到端集成测试。
//!
//! 安全红线：
//! - 全部临时文件、DLL 与持锁子进程均隔离在 `std::env::temp_dir()` 下并在 `Drop` 自动终止与清理；
//! - 注册表右键菜单仅在 `HKCU\Software\FastUninstallerTest\<unique>` 下读写并自动清理，绝不写宿主机真实右键菜单；
//! - `csrss.exe` 防护测试通过纯/静态路径与关键进程校验在入口层拦截，绝不对真实系统进程执行 `DuplicateHandle` 或 `TerminateProcess`。

use std::fs;
use std::io::{BufRead, BufReader, Write};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use uninstaller_core::quarantine::DeleteMode;
use uninstaller_core::{
    CONTEXT_MENU_LABEL, CONTEXT_MENU_VERB, CRITICAL_PROCESS_UI_REASON, DeepProbeResult,
    DevicePathMapper, HandleCloseTarget, LockSourceKind, MmapLockKind, PostUnlockAction,
    ProcessEndTarget, UnlockError, UnlockThenRequest, close_handle_with_hint,
    detect_file_object_type_index, end_process, ensure_process_action_allowed,
    find_file_handle_lockers, find_mmap_lockers, is_critical_system_process, merge_probe_reports,
    probe_fast_rm_lockers, query_explorer_context_menu_status_at,
    register_explorer_context_menu_at, unlock_then, unregister_explorer_context_menu_at,
};
use windows::Win32::System::SystemInformation::GetSystemDirectoryW;
use windows_registry::CURRENT_USER;

static TEST_SEQ: AtomicU64 = AtomicU64::new(0);
const TEST_REG_ROOT: &str = r"Software\FastUninstallerTest";

struct TempSandbox {
    dir: PathBuf,
    reg_leaf: Option<String>,
}

impl TempSandbox {
    fn new(tag: &str, with_reg: bool) -> Self {
        let unique = format!(
            "p3_2_it_{tag}_{}_{}_{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map_or(0, |d| d.as_nanos()),
            TEST_SEQ.fetch_add(1, Ordering::Relaxed)
        );
        let dir = std::env::temp_dir().join(&unique);
        fs::create_dir_all(&dir).expect("创建 P3-2 集成测试临时目录失败");

        let reg_leaf = if with_reg {
            let root = CURRENT_USER
                .create(TEST_REG_ROOT)
                .expect("创建 HKCU 测试根键失败");
            let _ = root.create(&unique).expect("创建 HKCU 沙箱子键失败");
            Some(unique)
        } else {
            None
        };

        Self { dir, reg_leaf }
    }

    fn classes_root(&self) -> String {
        let leaf = self.reg_leaf.as_deref().unwrap_or("missing");
        format!(r"{TEST_REG_ROOT}\{leaf}\Classes")
    }
}

impl Drop for TempSandbox {
    fn drop(&mut self) {
        if let Some(leaf) = &self.reg_leaf
            && let Ok(root) = CURRENT_USER.options().read().write().open(TEST_REG_ROOT)
        {
            let _ = root.remove_tree(leaf);
        }
        let _ = fs::remove_dir_all(&self.dir);
    }
}

struct ChildGuard(Option<Child>);

impl ChildGuard {
    fn finish_gracefully(&mut self) {
        if let Some(child) = self.0.as_mut()
            && let Some(mut stdin) = child.stdin.take()
        {
            let _ = writeln!(stdin);
        }
        if let Some(mut child) = self.0.take() {
            let _ = child.wait();
        }
    }
}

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

fn system32_dir() -> String {
    let mut buf = vec![0u16; 512];
    // SAFETY: `buf` 为有效可写 UTF-16 缓冲区。
    let len = unsafe { GetSystemDirectoryW(Some(&mut buf)) } as usize;
    if len > 0 && len <= buf.len() {
        String::from_utf16_lossy(&buf[..len])
            .trim_end_matches('\\')
            .to_owned()
    } else {
        r"C:\Windows\System32".to_owned()
    }
}

fn spawn_file_locking_child(file_path: &Path) -> Child {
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
        .expect("启动临时持锁子进程失败");

    let stdout = child.stdout.take().expect("获取 stdout 失败");
    let mut reader = BufReader::new(stdout);
    let mut line = String::new();
    reader.read_line(&mut line).expect("等待 READY 失败");
    assert_eq!(line.trim(), "READY");
    child
}

fn spawn_blocking_pipe_child(pipe_short_name: &str) -> Child {
    use std::os::windows::process::CommandExt;

    const CREATE_NO_WINDOW: u32 = 0x0800_0000;
    let escaped = pipe_short_name.replace('\'', "''");
    let script = format!(
        "$srv = [System.IO.Pipes.NamedPipeServerStream]::new('{escaped}', [System.IO.Pipes.PipeDirection]::InOut, 1, [System.IO.Pipes.PipeTransmissionMode]::Byte, [System.IO.Pipes.PipeOptions]::None); \
         $t1 = [System.Threading.Tasks.Task]::Run([Action]{{ $srv.WaitForConnection(); try {{ $srv.ReadByte() | Out-Null }} catch {{}} }}); \
         $cli = [System.IO.Pipes.NamedPipeClientStream]::new('.', '{escaped}', [System.IO.Pipes.PipeDirection]::InOut, [System.IO.Pipes.PipeOptions]::None); \
         $cli.Connect(5000); \
         $t2 = [System.Threading.Tasks.Task]::Run([Action]{{ try {{ $cli.ReadByte() | Out-Null }} catch {{}} }}); \
         [Console]::Out.WriteLine('PIPE_BLOCKED'); \
         [Console]::Out.Flush(); \
         [Console]::In.ReadLine() | Out-Null; \
         $cli.Dispose(); $srv.Dispose()"
    );

    let mut child = Command::new("powershell.exe")
        .args(["-NoProfile", "-Command", &script])
        .creation_flags(CREATE_NO_WINDOW)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .expect("启动阻塞命名管道子进程失败");

    let stdout = child.stdout.take().expect("获取 stdout 失败");
    let mut reader = BufReader::new(stdout);
    let mut line = String::new();
    reader.read_line(&mut line).expect("等待 PIPE_BLOCKED 失败");
    assert_eq!(line.trim(), "PIPE_BLOCKED");
    child
}

#[cfg(target_arch = "x86_64")]
fn minimal_x64_dll_bytes() -> Vec<u8> {
    let mut img = vec![0u8; 0x400];
    img[0..2].copy_from_slice(b"MZ");
    img[0x3C..0x40].copy_from_slice(&0x80u32.to_le_bytes());
    img[0x80..0x84].copy_from_slice(b"PE\0\0");
    img[0x84..0x86].copy_from_slice(&0x8664u16.to_le_bytes());
    img[0x86..0x88].copy_from_slice(&1u16.to_le_bytes());
    img[0x94..0x96].copy_from_slice(&0x00F0u16.to_le_bytes());
    img[0x96..0x98].copy_from_slice(&0x2022u16.to_le_bytes());

    let opt = 0x98usize;
    img[opt..opt + 2].copy_from_slice(&0x020Bu16.to_le_bytes());
    img[opt + 2] = 14;
    img[opt + 4..opt + 8].copy_from_slice(&0x200u32.to_le_bytes());
    img[opt + 16..opt + 20].copy_from_slice(&0x1000u32.to_le_bytes());
    img[opt + 20..opt + 24].copy_from_slice(&0x1000u32.to_le_bytes());
    img[opt + 24..opt + 32].copy_from_slice(&0x0001_8000_0000_u64.to_le_bytes());
    img[opt + 32..opt + 36].copy_from_slice(&0x1000u32.to_le_bytes());
    img[opt + 36..opt + 40].copy_from_slice(&0x200u32.to_le_bytes());
    img[opt + 40..opt + 42].copy_from_slice(&6u16.to_le_bytes());
    img[opt + 48..opt + 50].copy_from_slice(&6u16.to_le_bytes());
    img[opt + 56..opt + 60].copy_from_slice(&0x2000u32.to_le_bytes());
    img[opt + 60..opt + 64].copy_from_slice(&0x200u32.to_le_bytes());
    img[opt + 68..opt + 70].copy_from_slice(&3u16.to_le_bytes());
    img[opt + 70..opt + 72].copy_from_slice(&0x0100u16.to_le_bytes());
    img[opt + 72..opt + 80].copy_from_slice(&0x10_0000u64.to_le_bytes());
    img[opt + 80..opt + 88].copy_from_slice(&0x1000u64.to_le_bytes());
    img[opt + 88..opt + 96].copy_from_slice(&0x10_0000u64.to_le_bytes());
    img[opt + 96..opt + 104].copy_from_slice(&0x1000u64.to_le_bytes());
    img[opt + 108..opt + 112].copy_from_slice(&16u32.to_le_bytes());

    let sec = 0x188usize;
    img[sec..sec + 5].copy_from_slice(b".text");
    img[sec + 8..sec + 12].copy_from_slice(&0x100u32.to_le_bytes());
    img[sec + 12..sec + 16].copy_from_slice(&0x1000u32.to_le_bytes());
    img[sec + 16..sec + 20].copy_from_slice(&0x200u32.to_le_bytes());
    img[sec + 20..sec + 24].copy_from_slice(&0x200u32.to_le_bytes());
    img[sec + 36..sec + 40].copy_from_slice(&0x6000_0020u32.to_le_bytes());

    img[0x200..0x206].copy_from_slice(&[0xB8, 0x01, 0x00, 0x00, 0x00, 0xC3]);
    img
}

#[cfg(target_arch = "x86_64")]
fn spawn_dll_loader_child(dll_path: &Path) -> Child {
    use std::os::windows::process::CommandExt;

    const CREATE_NO_WINDOW: u32 = 0x0800_0000;
    let escaped = dll_path.to_string_lossy().replace('\'', "''");
    let script = format!(
        "Add-Type -TypeDefinition 'using System; using System.Runtime.InteropServices; \
         public static class FuItDll {{ \
           [DllImport(\"kernel32.dll\", CharSet=CharSet.Unicode, SetLastError=true)] \
           public static extern IntPtr LoadLibraryW(string lpLibFileName); \
           [DllImport(\"kernel32.dll\", SetLastError=true)] \
           public static extern bool FreeLibrary(IntPtr hModule); \
         }}'; \
         $h = [FuItDll]::LoadLibraryW('{escaped}'); \
         if ($h -eq [IntPtr]::Zero) {{ throw ('LoadLibraryW failed: ' + [System.Runtime.InteropServices.Marshal]::GetLastWin32Error()) }}; \
         [Console]::Out.WriteLine('DLL_LOADED'); \
         [Console]::Out.Flush(); \
         [Console]::In.ReadLine() | Out-Null; \
         [FuItDll]::FreeLibrary($h) | Out-Null"
    );
    let mut child = Command::new("powershell.exe")
        .args(["-NoProfile", "-Command", &script])
        .creation_flags(CREATE_NO_WINDOW)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("启动加载 DLL 子进程失败");

    let stdout = child.stdout.take().expect("获取 stdout 失败");
    let mut reader = BufReader::new(stdout);
    let mut line = String::new();
    reader.read_line(&mut line).expect("等待 DLL_LOADED 失败");
    assert_eq!(line.trim(), "DLL_LOADED");
    child
}

#[test]
fn device_path_mapping_and_critical_process_spoof_detection() {
    let mapper = DevicePathMapper::from_pairs(vec![
        (r"\Device\HarddiskVolume1".to_owned(), "C:".to_owned()),
        (r"\Device\HarddiskVolume12".to_owned(), "D:".to_owned()),
    ]);
    assert_eq!(
        mapper
            .to_dos_path(r"\Device\HarddiskVolume1\Temp\app.dll")
            .as_deref(),
        Some(r"C:\Temp\app.dll")
    );
    assert_eq!(
        mapper
            .to_dos_path(r"\Device\HarddiskVolume12\Games\x.dll")
            .as_deref(),
        Some(r"D:\Games\x.dll")
    );
    assert_eq!(
        mapper
            .to_dos_path(r"\Device\Mup\nas\share\data.bin")
            .as_deref(),
        Some(r"\\nas\share\data.bin")
    );
    assert_eq!(
        mapper.to_dos_path(r"\??\E:\Work\test.txt").as_deref(),
        Some(r"E:\Work\test.txt")
    );

    let sys32 = system32_dir();
    assert!(is_critical_system_process(4, "System", None));
    assert!(is_critical_system_process(120, "Registry", None));
    assert!(is_critical_system_process(
        520,
        "csrss.exe",
        Some(&format!(r"{sys32}\csrss.exe"))
    ));
    assert!(!is_critical_system_process(
        18_888,
        "csrss.exe",
        Some(r"C:\Temp\csrss.exe")
    ));
    assert!(!is_critical_system_process(
        18_889,
        "lsass.exe",
        Some(&format!(r"{sys32}\Sub\lsass.exe"))
    ));

    let type_idx = detect_file_object_type_index().expect("应能动态测定 File ObjectTypeIndex");
    assert!(type_idx > 0);
}

#[test]
fn stability_1_child_file_handle_detect_close_and_unlock_then_delete() {
    let sandbox = TempSandbox::new("s1", false);
    let target_file = sandbox.dir.join("child_locked.dat");
    let quarantine_root = sandbox.dir.join("Quarantine");
    fs::write(&target_file, b"p3-2-stability-1").expect("写入测试文件失败");

    let mut child = ChildGuard(Some(spawn_file_locking_child(&target_file)));
    let child_pid = child.0.as_ref().expect("子进程句柄无效").id();

    let rm_report = probe_fast_rm_lockers(std::slice::from_ref(&target_file)).expect("RM 探测失败");
    assert!(
        rm_report.entries.iter().any(|e| e.pid == child_pid),
        "RM 首屏探测应命中持锁子进程 PID={child_pid}"
    );

    let handle_scan =
        find_file_handle_lockers(std::slice::from_ref(&target_file), &[]).expect("句柄探测失败");
    let child_handles: Vec<_> = handle_scan
        .matches
        .iter()
        .filter(|m| m.pid == child_pid)
        .cloned()
        .collect();
    assert!(
        !child_handles.is_empty(),
        "通道 B 句柄探测必须命中子进程 PID={child_pid}"
    );

    let merged = merge_probe_reports(
        &rm_report.entries,
        Some(&DeepProbeResult {
            handles: handle_scan.clone(),
            mmap: Default::default(),
        }),
        handle_scan.stats.elapsed_ms,
    );
    assert!(merged.deep_scan_included);
    assert!(
        merged
            .entries
            .iter()
            .any(|e| { e.pid == child_pid && matches!(e.kind, LockSourceKind::FileHandle { .. }) })
    );

    // 使用 unlock_then(Delete -> Quarantine) 在断锁后毫秒级移入隔离区，避免人工先关句柄再删除
    let targets: Vec<HandleCloseTarget> = child_handles
        .iter()
        .map(|h| HandleCloseTarget {
            pid: h.pid,
            creation_time: h.creation_time,
            handle_value: h.handle_value,
            process_name: Some(h.process_name.clone()),
            exe_path: h.exe_path.clone(),
            expected_path: Some(h.opened_path.clone()),
        })
        .collect();

    let outcome = unlock_then(
        &UnlockThenRequest {
            target_path: target_file.clone(),
            handles_to_close: targets,
            processes_to_end: Vec::new(),
            force_kill: false,
            action: PostUnlockAction::Delete {
                mode: DeleteMode::Quarantine,
                quarantine_root: Some(quarantine_root),
            },
            dry_run: false,
        },
        None,
    )
    .expect("unlock_then 应当成功关闭句柄并移入隔离区");

    println!(
        "[P3-2 IT 稳定性1] child_pid={child_pid}, handles_found={}, handles_closed={}, elapsed_ms={}, outcome={}",
        child_handles.len(),
        outcome.handles_closed,
        handle_scan.stats.elapsed_ms,
        outcome.message
    );
    assert!(outcome.succeeded);
    assert!(outcome.handles_closed >= 1);
    assert!(!target_file.exists());

    child.finish_gracefully();
}

#[test]
fn stability_2_blocking_named_pipe_is_skipped_by_get_file_type_without_hang() {
    let sandbox = TempSandbox::new("s2", false);
    let target = sandbox.dir.join("pipe_guard_target.txt");
    fs::write(&target, b"ok").expect("写入测试文件失败");

    let pipe_name = format!("FastUninstallerTest_ItPipe_{}", std::process::id());
    let mut child = ChildGuard(Some(spawn_blocking_pipe_child(&pipe_name)));

    let t0 = Instant::now();
    let scan = find_file_handle_lockers(std::slice::from_ref(&target), &[])
        .expect("阻塞同步命名管道存在时句柄扫描不应失败");
    let elapsed = t0.elapsed();

    println!(
        "[P3-2 IT 稳定性2] elapsed_ms={}, wall_ms={}, total_handles={}, file_handles={}, skipped_non_file={}, skipped_non_disk={}, skipped_pipes={}, disk_queried={}, timeout_count={}, worker_rebuilds={}",
        scan.stats.elapsed_ms,
        elapsed.as_millis(),
        scan.stats.total_system_handles,
        scan.stats.file_type_handles,
        scan.stats.skipped_non_file,
        scan.stats.skipped_non_disk,
        scan.stats.skipped_pipes,
        scan.stats.disk_handles_queried,
        scan.stats.timeout_count,
        scan.stats.worker_rebuilds
    );

    assert!(scan.stats.skipped_pipes > 0);
    assert!(elapsed < Duration::from_secs(60));

    if let Some(mut c) = child.0.take() {
        let _ = c.kill();
        let _ = c.wait();
    }
}

#[cfg(target_arch = "x86_64")]
#[test]
fn stability_3_child_loadlibrary_temp_dll_detected_by_mmap() {
    let sandbox = TempSandbox::new("s3", false);
    let dll_path = sandbox.dir.join("fu_it_probe.dll");
    fs::write(&dll_path, minimal_x64_dll_bytes()).expect("写入最小 PE DLL 失败");

    let mut child = ChildGuard(Some(spawn_dll_loader_child(&dll_path)));
    let child_pid = child.0.as_ref().expect("子进程句柄无效").id();

    let scan =
        find_mmap_lockers(std::slice::from_ref(&dll_path), &[]).expect("通道 C 模块扫描失败");
    let found = scan
        .matches
        .iter()
        .find(|m| m.pid == child_pid && m.kind == MmapLockKind::LoadedModule)
        .expect("必须检测出子进程加载临时目录 DLL 的模块占用");

    println!(
        "[P3-2 IT 稳定性3] pid={child_pid}, process={}, kind={:?}, mapped_path={}, elapsed_ms={}",
        found.process_name, found.kind, found.mapped_path, scan.stats.elapsed_ms
    );
    assert!(!found.is_critical_system);

    child.finish_gracefully();
}

#[test]
fn stability_4_csrss_protection_blocks_before_duplicate_handle_or_terminate() {
    let sys_csrss = format!(r"{}\csrss.exe", system32_dir());

    // 1) 通过静态 System32\csrss.exe 路径直接拦截，绝不触碰任何真实系统进程句柄
    let err_static = ensure_process_action_allowed(999_901, Some("csrss.exe"), Some(&sys_csrss))
        .expect_err("静态 System32\\csrss.exe 必须被拦截");
    assert!(matches!(
        err_static,
        UnlockError::CriticalSystemProcessProtected { .. }
    ));

    let err_close = close_handle_with_hint(
        999_901,
        0x44,
        Some("csrss.exe"),
        Some(&sys_csrss),
        false,
        None,
    )
    .expect_err("close_handle_with_hint 必须拒绝关闭 csrss.exe 句柄");
    assert!(matches!(
        err_close,
        UnlockError::CriticalSystemProcessProtected { .. }
    ));

    let err_end = end_process(
        &ProcessEndTarget {
            pid: 999_901,
            creation_time: 0,
            process_name: "csrss.exe".to_owned(),
            exe_path: Some(sys_csrss.clone()),
            app_type: uninstaller_core::LockerAppType::Critical,
            service_short_name: None,
        },
        true,
        false,
        None,
    )
    .expect_err("end_process(force_kill=true) 必须拒绝结束 csrss.exe");
    assert!(matches!(
        err_end,
        UnlockError::CriticalSystemProcessProtected { .. }
    ));

    // 2) 非 System32 路径的同名伪造进程不被系统关键进程规则误拦
    let allowed = ensure_process_action_allowed(
        999_902,
        Some("csrss.exe"),
        Some(r"C:\Temp\FakeApp\csrss.exe"),
    );
    assert!(allowed.is_ok());

    println!(
        "[P3-2 IT 稳定性4] close_err={}, end_err={}, ui_reason={}",
        err_close, err_end, CRITICAL_PROCESS_UI_REASON
    );
}

#[test]
fn context_menu_registration_isolated_in_hkcu_test_root() {
    let sandbox = TempSandbox::new("ctx_menu", true);
    let classes = sandbox.classes_root();
    let fake_exe = PathBuf::from(r"C:\Program Files\Fast Uninstaller\uninstaller.exe");

    let before = query_explorer_context_menu_status_at(&classes);
    assert!(!before.is_fully_registered());

    let reg = register_explorer_context_menu_at(&classes, &fake_exe, false)
        .expect("测试沙箱下注册右键菜单应当成功");
    assert!(reg.is_fully_registered());
    assert_eq!(
        reg.registered_command.as_deref(),
        Some(r#""C:\Program Files\Fast Uninstaller\uninstaller.exe" unlock "%1""#)
    );

    let key = CURRENT_USER
        .open(format!(r"{classes}\*\shell\{CONTEXT_MENU_VERB}"))
        .expect("应存在测试右键菜单子键");
    assert_eq!(key.get_string("MUIVerb").unwrap(), CONTEXT_MENU_LABEL);

    unregister_explorer_context_menu_at(&classes, false).expect("移除测试右键菜单应当成功");
    let after = query_explorer_context_menu_status_at(&classes);
    assert!(!after.is_fully_registered());
}
