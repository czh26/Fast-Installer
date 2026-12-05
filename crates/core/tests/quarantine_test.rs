use std::collections::BTreeMap;
use std::fs::{self, File, OpenOptions};
use std::io::{BufRead, BufReader};
use std::os::windows::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use uninstaller_core::ipc::protocol::{RegistryHive, RegistryView, UserContext};
use uninstaller_core::model::{
    Confidence, DataNature, Evidence, InstalledApp, LeftoverItem, LeftoverKind, LeftoverLocation,
};
use uninstaller_core::quarantine::reg_hive::{
    RegKeySnapshot, RegTreeSnapshot, RegValueSnapshot, backup_registry_key, format_reg_v5_text,
};
use uninstaller_core::quarantine::tx::{
    apply_fs_metadata, capture_fs_metadata, read_manifest, write_manifest_atomic,
};
use uninstaller_core::quarantine::{
    CleanupOptions, CleanupPlan, ConflictPolicy, DeleteMode, FileMetadataSnapshot, ItemExecStatus,
    QuarantineError, RebootDeleteOutcome, RestoreOptions, RetentionPolicy, TxStatus,
    create_restore_point_async, execute_cleanup, find_pending_transactions_in,
    list_transactions_in, purge_expired_at, purge_in, restore_all_in, restore_items_in,
    resume_pending_transaction_in, schedule_delete_on_reboot_with_options,
    total_quarantine_size_in, worker_exec_backup_reg_hive, worker_exec_quarantine_file_op,
    worker_exec_reg_delete_value, worker_exec_reg_write, worker_exec_schedule_delete_on_reboot,
};
use uninstaller_core::safety::{
    KnownFoldersBlacklist, SafetyApproved, SafetyContext, SafetyError, evaluate_item,
    evaluate_leftovers,
};
use windows::Win32::Foundation::ERROR_SUCCESS;
use windows::Win32::Storage::FileSystem::{
    FILE_ATTRIBUTE_ARCHIVE, FILE_ATTRIBUTE_HIDDEN, FILE_ATTRIBUTE_READONLY,
};
use windows::Win32::System::Registry::{
    HKEY, REG_BINARY, REG_DWORD, REG_EXPAND_SZ, REG_MULTI_SZ, REG_QWORD, REG_SZ, REG_VALUE_TYPE,
    RegSetValueExW,
};
use windows::core::HSTRING;
use windows_registry::CURRENT_USER;

const CREATE_NO_WINDOW: u32 = 0x0800_0000;
const TEST_REG_ROOT: &str = r"Software\FastUninstallerTest";

static TEST_SEQ: AtomicU64 = AtomicU64::new(0);

struct TempDirGuard {
    path: PathBuf,
}

impl TempDirGuard {
    fn new(tag: &str) -> Self {
        let seq = TEST_SEQ.fetch_add(1, Ordering::Relaxed);
        let unique = format!(
            "fu_p1_5_{tag}_{}_{}_{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0),
            seq
        );
        let path = std::env::temp_dir().join(unique);
        fs::create_dir_all(&path).expect("创建隔离测试临时目录失败");
        Self { path }
    }
}

impl Drop for TempDirGuard {
    fn drop(&mut self) {
        let _ = uninstaller_core::quarantine::tx::delete_path_recursive(&self.path);
    }
}

struct TestRegGuard {
    case_name: String,
}

impl TestRegGuard {
    fn new(tag: &str) -> Self {
        let seq = TEST_SEQ.fetch_add(1, Ordering::Relaxed);
        let case_name = format!(
            "p1_5_{tag}_{}_{}_{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0),
            seq
        );
        let root = CURRENT_USER
            .create(TEST_REG_ROOT)
            .expect("创建 HKCU 测试根键失败");
        let _ = root.create(&case_name).expect("创建 HKCU 测试用例键失败");
        Self { case_name }
    }

    fn rel_path(&self) -> String {
        format!(r"{TEST_REG_ROOT}\{}", self.case_name)
    }
}

impl Drop for TestRegGuard {
    fn drop(&mut self) {
        if let Ok(root) = CURRENT_USER.options().read().write().open(TEST_REG_ROOT) {
            let _ = root.remove_tree(&self.case_name);
            if root.keys().map(|mut k| k.next().is_none()).unwrap_or(false) {
                let _ = CURRENT_USER.remove_tree(TEST_REG_ROOT);
            }
        }
    }
}

struct ChildProcessGuard(Option<Child>);

impl Drop for ChildProcessGuard {
    fn drop(&mut self) {
        if let Some(mut child) = self.0.take() {
            let _ = child.kill();
            let _ = child.wait();
        }
    }
}

fn make_test_app(install_dir: &Path) -> InstalledApp {
    InstalledApp {
        key_name: "DemoQuarantineApp".to_owned(),
        name: "Demo Quarantine App 1.0".to_owned(),
        publisher: "DemoVendor".to_owned(),
        version: "1.0.0".to_owned(),
        install_location: install_dir.display().to_string(),
        uninstall_string: format!("\"{}\"", install_dir.join("uninst.exe").display()),
        ..Default::default()
    }
}

fn make_leftover_path(
    id: &str,
    kind: LeftoverKind,
    path: PathBuf,
    size_bytes: u64,
) -> LeftoverItem {
    LeftoverItem {
        id: id.to_owned(),
        kind,
        location: LeftoverLocation::Path(path),
        size_bytes,
        evidence: vec![Evidence::PathUnderInstallLocation],
        confidence: Confidence::High,
        data_nature: DataNature::ProgramResidue,
    }
}

fn make_leftover_reg(
    id: &str,
    kind: LeftoverKind,
    key_path: String,
    value_name: Option<String>,
) -> LeftoverItem {
    LeftoverItem {
        id: id.to_owned(),
        kind,
        location: LeftoverLocation::Registry {
            hive: RegistryHive::Hkcu,
            view: RegistryView::Default,
            key_path,
            value_name,
        },
        size_bytes: 0,
        evidence: vec![Evidence::NameMatchesAppName {
            matched_term: "Demo Quarantine App".to_owned(),
        }],
        confidence: Confidence::High,
        data_nature: DataNature::ProgramResidue,
    }
}

fn approve_items(
    app: &InstalledApp,
    items: Vec<LeftoverItem>,
    test_root: &Path,
) -> Vec<SafetyApproved<LeftoverItem>> {
    let mut blacklist = KnownFoldersBlacklist::default();
    blacklist.add_protected_exact_dir(test_root, "测试临时根目录");
    let ctx = SafetyContext::for_test(app.clone(), Vec::new(), blacklist);
    let evaluated = evaluate_leftovers(items, &ctx);
    assert!(
        evaluated.blocked.is_empty(),
        "测试构造项不应被安全引擎误拦：{:?}",
        evaluated
            .blocked
            .iter()
            .map(|b| (&b.item.location, &b.verdict.reasons))
            .collect::<Vec<_>>()
    );
    evaluated.approve_all_allowed()
}

fn custom_meta(attrs: u32, low_base: u32, high_base: u32) -> FileMetadataSnapshot {
    FileMetadataSnapshot {
        attributes: attrs,
        creation_time: (low_base, high_base),
        last_access_time: (low_base.wrapping_add(1_000_000), high_base),
        last_write_time: (low_base.wrapping_add(2_000_000), high_base),
        is_reparse_point: false,
    }
}

fn verify_quarantine_and_restore_files_scenario(simulate_cross_volume: bool) {
    let root = TempDirGuard::new(if simulate_cross_volume {
        "files_cross"
    } else {
        "files_same"
    });
    let q_root = root.path.join("QuarantineRoot");
    let install_dir = root.path.join("DemoAppInstall");
    let nested_dir = install_dir.join("config").join("sub");
    let empty_dir = install_dir.join("empty_cache");
    fs::create_dir_all(&nested_dir).unwrap();
    fs::create_dir_all(&empty_dir).unwrap();

    let exe_file = install_dir.join("demo.exe");
    let nested_file = nested_dir.join("settings.json");
    let standalone_file = root.path.join("standalone_log.txt");

    let exe_bytes: Vec<u8> = (0..4096u32).map(|i| (i % 251) as u8).collect();
    let nested_bytes = r#"{"theme":"dark","volume":85,"notes":"中文配置内容"}"#
        .as_bytes()
        .to_vec();
    let standalone_bytes = b"log line 1\r\nlog line 2\r\n".to_vec();

    fs::write(&exe_file, &exe_bytes).unwrap();
    fs::write(&nested_file, &nested_bytes).unwrap();
    fs::write(&standalone_file, &standalone_bytes).unwrap();

    let exe_meta_expected = custom_meta(
        FILE_ATTRIBUTE_READONLY.0 | FILE_ATTRIBUTE_ARCHIVE.0,
        0x1122_3344,
        0x01D9_8000,
    );
    let nested_meta_expected = custom_meta(
        FILE_ATTRIBUTE_READONLY.0 | FILE_ATTRIBUTE_HIDDEN.0 | FILE_ATTRIBUTE_ARCHIVE.0,
        0x2233_4455,
        0x01D9_8001,
    );
    let standalone_meta_expected = custom_meta(FILE_ATTRIBUTE_READONLY.0, 0x3344_5566, 0x01D9_8002);
    let nested_dir_meta_expected = custom_meta(
        FILE_ATTRIBUTE_READONLY.0 | FILE_ATTRIBUTE_ARCHIVE.0,
        0x4455_6677,
        0x01D9_8003,
    );

    apply_fs_metadata(&exe_file, &exe_meta_expected, false).unwrap();
    apply_fs_metadata(&nested_file, &nested_meta_expected, false).unwrap();
    apply_fs_metadata(&standalone_file, &standalone_meta_expected, false).unwrap();
    apply_fs_metadata(&nested_dir, &nested_dir_meta_expected, true).unwrap();

    // 采集应用后真实快照作为黄金比对基线
    let snap_exe_before = capture_fs_metadata(&exe_file).unwrap();
    let snap_nested_before = capture_fs_metadata(&nested_file).unwrap();
    let snap_standalone_before = capture_fs_metadata(&standalone_file).unwrap();
    let snap_nested_dir_before = capture_fs_metadata(&nested_dir).unwrap();

    let app = make_test_app(&install_dir);
    let items = vec![
        make_leftover_path("item_dir", LeftoverKind::Dir, install_dir.clone(), 0),
        make_leftover_path(
            "item_file",
            LeftoverKind::File,
            standalone_file.clone(),
            standalone_bytes.len() as u64,
        ),
    ];
    let approved = approve_items(&app, items, &root.path);
    let plan = CleanupPlan::from_approved(app, approved);

    let opts = CleanupOptions {
        quarantine_root: Some(q_root.clone()),
        delete_mode: DeleteMode::Quarantine,
        simulate_cross_volume,
        ..Default::default()
    };
    let tx_report = execute_cleanup(plan, &opts, None).expect("执行隔离事务应当成功");
    assert_eq!(tx_report.manifest.status, TxStatus::Committed);
    assert_eq!(tx_report.succeeded_count, 2);
    assert_eq!(tx_report.failed_count, 0);
    assert!(!install_dir.exists(), "隔离后安装目录应已从原位移除");
    assert!(!standalone_file.exists(), "隔离后独立文件应已从原位移除");
    assert!(tx_report.tx_dir.join("manifest.json").is_file());

    // 还原整单事务
    let restore_opts = RestoreOptions {
        quarantine_root: Some(q_root.clone()),
        conflict_policy: ConflictPolicy::Ask,
        dry_run: false,
        simulate_cross_volume,
    };
    let restore_report = restore_all_in(&q_root, &tx_report.manifest.tx_id, &restore_opts, None)
        .expect("整单还原应当成功");
    assert_eq!(restore_report.tx_status, TxStatus::RolledBack);
    assert_eq!(restore_report.restored_count, 2);
    assert_eq!(restore_report.failed_count, 0);

    // 1) 先校验文件/目录属性与时间戳（在读取文件内容之前采集，避免读取影响 LastAccessTime）
    let snap_exe_after = capture_fs_metadata(&exe_file).unwrap();
    let snap_nested_after = capture_fs_metadata(&nested_file).unwrap();
    let snap_standalone_after = capture_fs_metadata(&standalone_file).unwrap();
    let snap_nested_dir_after = capture_fs_metadata(&nested_dir).unwrap();

    assert_eq!(snap_exe_after.attributes, snap_exe_before.attributes);
    assert_eq!(snap_exe_after.creation_time, snap_exe_before.creation_time);
    assert_eq!(
        snap_exe_after.last_write_time,
        snap_exe_before.last_write_time
    );
    assert_eq!(
        snap_exe_after.last_access_time,
        snap_exe_before.last_access_time
    );

    assert_eq!(snap_nested_after.attributes, snap_nested_before.attributes);
    assert_eq!(
        snap_nested_after.creation_time,
        snap_nested_before.creation_time
    );
    assert_eq!(
        snap_nested_after.last_write_time,
        snap_nested_before.last_write_time
    );
    assert_eq!(
        snap_nested_after.last_access_time,
        snap_nested_before.last_access_time
    );

    assert_eq!(
        snap_standalone_after.attributes,
        snap_standalone_before.attributes
    );
    assert_eq!(
        snap_standalone_after.creation_time,
        snap_standalone_before.creation_time
    );
    assert_eq!(
        snap_standalone_after.last_write_time,
        snap_standalone_before.last_write_time
    );

    assert_eq!(
        snap_nested_dir_after.attributes,
        snap_nested_dir_before.attributes
    );
    assert_eq!(
        snap_nested_dir_after.last_write_time,
        snap_nested_dir_before.last_write_time
    );

    // 2) 再逐字节校验还原后的文件内容与空目录
    assert!(empty_dir.is_dir(), "嵌套空目录应当被完整还原");
    assert_eq!(fs::read(&exe_file).unwrap(), exe_bytes);
    assert_eq!(fs::read(&nested_file).unwrap(), nested_bytes);
    assert_eq!(fs::read(&standalone_file).unwrap(), standalone_bytes);
}

#[test]
fn test_1_quarantine_and_restore_files_same_and_cross_volume() {
    verify_quarantine_and_restore_files_scenario(false);
    verify_quarantine_and_restore_files_scenario(true);
}

fn write_raw_reg_val(key: &windows_registry::Key, name: &str, ty: u32, bytes: &[u8]) {
    let name_h = HSTRING::from(name);
    // SAFETY: `key.as_raw()` 为有效可写注册表键句柄，`name_h` 与 `bytes` 在调用期存活。
    let err = unsafe {
        RegSetValueExW(
            HKEY(key.as_raw()),
            &name_h,
            None,
            REG_VALUE_TYPE(ty),
            Some(bytes),
        )
    };
    assert_eq!(err, ERROR_SUCCESS, "写入测试注册表值 \"{name}\" 失败");
}

fn encode_utf16_sz(s: &str) -> Vec<u8> {
    let mut out = Vec::new();
    for u in s.encode_utf16() {
        out.extend_from_slice(&u.to_le_bytes());
    }
    out.extend_from_slice(&0u16.to_le_bytes());
    out
}

fn encode_utf16_multi_sz(lines: &[&str]) -> Vec<u8> {
    let mut out = Vec::new();
    for line in lines {
        for u in line.encode_utf16() {
            out.extend_from_slice(&u.to_le_bytes());
        }
        out.extend_from_slice(&0u16.to_le_bytes());
    }
    out.extend_from_slice(&0u16.to_le_bytes());
    out
}

fn snapshot_hkcu_values(subkey: &str) -> BTreeMap<String, (u32, Vec<u8>)> {
    let key = CURRENT_USER.open(subkey).expect("打开 HKCU 测试键失败");
    let mut map = BTreeMap::new();
    for (name, val) in key.values().expect("枚举值失败") {
        map.insert(name, (u32::from(val.ty()), val.to_vec()));
    }
    map
}

#[test]
fn test_2_registry_backup_restore_and_reg_exe_import_all_types() {
    let temp = TempDirGuard::new("reg_backup");
    let q_root = temp.path.join("QuarantineRoot");
    let guard = TestRegGuard::new("all_types");
    let rel = guard.rel_path();

    let key = CURRENT_USER
        .options()
        .read()
        .write()
        .create()
        .open(&rel)
        .unwrap();

    // 写入全类型 + 默认值 + 含引号与反斜杠的名称和值
    let default_bytes = encode_utf16_sz(r#"Default "quoted" \path"#);
    let sz_special_name = r#"Name"With\Special"#;
    let sz_special_val = encode_utf16_sz(r#"Hello "World" C:\Demo\Bin\"#);
    let expand_bytes = encode_utf16_sz(r"%LOCALAPPDATA%\DemoApp\cache");
    let multi_bytes = encode_utf16_multi_sz(&["First Line", r#"Second "Line"\Path"#, "第三行中文"]);
    let dword_bytes = 0xDEAD_BEEFu32.to_le_bytes().to_vec();
    let qword_bytes = 0x0123_4567_89AB_CDEFu64.to_le_bytes().to_vec();
    let binary_bytes: Vec<u8> = (0u8..48u8).collect();

    write_raw_reg_val(&key, "", REG_SZ.0, &default_bytes);
    write_raw_reg_val(&key, sz_special_name, REG_SZ.0, &sz_special_val);
    write_raw_reg_val(&key, "ExpandPath", REG_EXPAND_SZ.0, &expand_bytes);
    write_raw_reg_val(&key, "MultiItems", REG_MULTI_SZ.0, &multi_bytes);
    write_raw_reg_val(&key, "DwordVal", REG_DWORD.0, &dword_bytes);
    write_raw_reg_val(&key, "QwordVal", REG_QWORD.0, &qword_bytes);
    write_raw_reg_val(&key, "BinaryBlob", REG_BINARY.0, &binary_bytes);

    let child_rel = format!(r"{rel}\SubKey\Deep");
    let child = CURRENT_USER
        .options()
        .read()
        .write()
        .create()
        .open(&child_rel)
        .unwrap();
    write_raw_reg_val(&child, "NestedDw", REG_DWORD.0, &42u32.to_le_bytes());
    drop(child);
    drop(key);

    // 另外构造一个单值备份测试键（模拟 Run 键内的单个值）
    let single_val_key_rel = format!("{rel}_singleval");
    let single_val_key = CURRENT_USER.create(&single_val_key_rel).unwrap();
    write_raw_reg_val(
        &single_val_key,
        "KeepSibling",
        REG_DWORD.0,
        &7u32.to_le_bytes(),
    );
    write_raw_reg_val(
        &single_val_key,
        "RemoveMe",
        REG_EXPAND_SZ.0,
        &encode_utf16_sz(r"%ProgramFiles%\Demo\demo.exe"),
    );
    drop(single_val_key);

    let expected_root_vals = snapshot_hkcu_values(&rel);
    let expected_child_vals = snapshot_hkcu_values(&child_rel);

    let app = make_test_app(&temp.path.join("FakeApp"));
    let items = vec![
        make_leftover_reg("reg_tree", LeftoverKind::RegKey, rel.clone(), None),
        make_leftover_reg(
            "reg_single_val",
            LeftoverKind::RegValue,
            single_val_key_rel.clone(),
            Some("RemoveMe".to_owned()),
        ),
    ];
    let approved = approve_items(&app, items, &temp.path);
    let plan = CleanupPlan::from_approved(app, approved);

    let opts = CleanupOptions {
        quarantine_root: Some(q_root.clone()),
        ..Default::default()
    };
    let report = execute_cleanup(plan, &opts, None).expect("执行注册表隔离应当成功");
    assert_eq!(report.manifest.status, TxStatus::Committed);
    assert!(CURRENT_USER.open(&rel).is_err(), "整键隔离后应已被删除");
    assert!(
        CURRENT_USER
            .open(&single_val_key_rel)
            .unwrap()
            .get_u32("KeepSibling")
            .is_ok(),
        "单值清理绝不能误删父键及同级兄弟值"
    );
    assert!(
        CURRENT_USER
            .open(&single_val_key_rel)
            .unwrap()
            .get_value("RemoveMe")
            .is_err(),
        "目标单值应已被删除"
    );

    // 验证 .reg 文件确实为 UTF-16 LE BOM 且以 Windows Registry Editor Version 5.00 开头
    let reg_art = report.manifest.items[0]
        .reg_backup
        .as_ref()
        .expect("应生成注册表备份索引");
    let raw_reg_bytes = fs::read(&reg_art.reg_file).unwrap();
    assert!(
        raw_reg_bytes.starts_with(&[0xFF, 0xFE]),
        "必须带有 UTF-16 LE BOM"
    );
    let u16_units: Vec<u16> = raw_reg_bytes[2..]
        .as_chunks::<2>()
        .0
        .iter()
        .map(|&c| u16::from_le_bytes(c))
        .collect();
    let decoded_reg = String::from_utf16(&u16_units).unwrap();
    assert!(decoded_reg.starts_with("Windows Registry Editor Version 5.00\r\n"));
    assert!(decoded_reg.contains(r#"HKEY_CURRENT_USER\"#));

    // 测试冲突处理（先在原位置重建一个冲突键，验证 Ask -> Skip -> Overwrite）
    {
        let conflict_key = CURRENT_USER.create(&rel).unwrap();
        conflict_key
            .set_string("ConflictMarker", "existing")
            .unwrap();
    }
    let ask_res = restore_all_in(
        &q_root,
        &report.manifest.tx_id,
        &RestoreOptions {
            quarantine_root: Some(q_root.clone()),
            conflict_policy: ConflictPolicy::Ask,
            ..Default::default()
        },
        None,
    )
    .unwrap();
    assert!(ask_res.aborted_due_to_conflicts);
    assert_eq!(ask_res.conflicts.len(), 1);
    assert!(
        CURRENT_USER
            .open(&rel)
            .unwrap()
            .get_string("ConflictMarker")
            .is_ok(),
        "Ask 检测到冲突后不得覆盖现有内容"
    );

    let skip_res = restore_all_in(
        &q_root,
        &report.manifest.tx_id,
        &RestoreOptions {
            quarantine_root: Some(q_root.clone()),
            conflict_policy: ConflictPolicy::Skip,
            ..Default::default()
        },
        None,
    )
    .unwrap();
    assert_eq!(skip_res.skipped_count, 1);
    assert_eq!(skip_res.restored_count, 1); // 单值不冲突已还原

    // 使用 Overwrite 非破坏性合并还原整棵键：保留后新建的兄弟值 ConflictMarker，并精确还原所有备份键值
    let ow_res = restore_all_in(
        &q_root,
        &report.manifest.tx_id,
        &RestoreOptions {
            quarantine_root: Some(q_root.clone()),
            conflict_policy: ConflictPolicy::Overwrite,
            ..Default::default()
        },
        None,
    )
    .unwrap();
    assert_eq!(ow_res.tx_status, TxStatus::RolledBack);
    let restored_root_vals = snapshot_hkcu_values(&rel);
    for (k, v) in &expected_root_vals {
        assert_eq!(
            restored_root_vals.get(k),
            Some(v),
            "合并还原应精确恢复备份注册表值：{k}"
        );
    }
    assert!(
        restored_root_vals.contains_key("ConflictMarker"),
        "Overwrite 合并还原不得抹除卸载后新写入的无关兄弟注册表值"
    );
    assert_eq!(snapshot_hkcu_values(&child_rel), expected_child_vals);

    // 关键验证：清空原测试键后，通过 Windows 原生 reg.exe import 导入 .reg 文件并逐类型逐字节核对！
    let parent_key = CURRENT_USER
        .options()
        .read()
        .write()
        .open(TEST_REG_ROOT)
        .unwrap();
    parent_key.remove_tree(&guard.case_name).unwrap();
    assert!(CURRENT_USER.open(&rel).is_err());

    let reg_import = Command::new("reg.exe")
        .arg("import")
        .arg(&reg_art.reg_file)
        .creation_flags(CREATE_NO_WINDOW)
        .output()
        .expect("启动 reg.exe import 失败");
    assert!(
        reg_import.status.success(),
        "reg.exe import 应当成功：stdout={} stderr={}",
        String::from_utf8_lossy(&reg_import.stdout),
        String::from_utf8_lossy(&reg_import.stderr)
    );

    assert_eq!(
        snapshot_hkcu_values(&rel),
        expected_root_vals,
        "reg.exe import 后主键值与类型必须 100% 一致"
    );
    assert_eq!(
        snapshot_hkcu_values(&child_rel),
        expected_child_vals,
        "reg.exe import 后嵌套子键值与类型必须 100% 一致"
    );

    // 清理额外创建的 single_val 测试键
    let _ = parent_key.remove_tree(format!("{}_singleval", guard.case_name));
}

#[test]
fn test_3_partial_failure_locked_file_and_rollback_remaining_items() {
    let root = TempDirGuard::new("partial_fail");
    let q_root = root.path.join("QuarantineRoot");
    let app_dir = root.path.join("DemoApp");
    fs::create_dir_all(&app_dir).unwrap();

    let ok_file = root.path.join("ok_item.dat");
    let ok_dir = app_dir.join("modules");
    fs::create_dir_all(&ok_dir).unwrap();
    let ok_nested = ok_dir.join("mod.dll");
    let locked_file = root.path.join("locked_by_child.bin");

    fs::write(&ok_file, b"ok file bytes").unwrap();
    fs::write(&ok_nested, b"ok nested dll bytes").unwrap();
    fs::write(&locked_file, b"locked file content").unwrap();

    let reg_guard = TestRegGuard::new("partial_fail_reg");
    let reg_rel = reg_guard.rel_path();
    CURRENT_USER
        .create(&reg_rel)
        .unwrap()
        .set_string("KeyVal", "preserved")
        .unwrap();

    // 启动子进程独占打开 locked_file（FileShare.None），触发 ERROR_SHARING_VIOLATION
    let ps_script = format!(
        "$fs = [System.IO.File]::Open('{}', 'Open', 'ReadWrite', 'None'); [Console]::Out.WriteLine('LOCKED'); [Console]::Out.Flush(); Start-Sleep -Seconds 30",
        locked_file.display().to_string().replace('\'', "''")
    );
    let mut child = Command::new("powershell.exe")
        .args(["-NoProfile", "-Command", &ps_script])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .creation_flags(CREATE_NO_WINDOW)
        .spawn()
        .expect("启动独占锁测试子进程失败");

    let stdout = child.stdout.take().unwrap();
    let mut reader = BufReader::new(stdout);
    let mut line = String::new();
    reader.read_line(&mut line).expect("等待子进程锁定信号失败");
    assert!(line.contains("LOCKED"), "子进程未按预期锁定文件：{line}");
    let _child_guard = ChildProcessGuard(Some(child));

    let app = make_test_app(&app_dir);
    let items = vec![
        make_leftover_path("ok_1", LeftoverKind::File, ok_file.clone(), 13),
        make_leftover_path("locked_2", LeftoverKind::File, locked_file.clone(), 19),
        make_leftover_path("ok_3", LeftoverKind::Dir, ok_dir.clone(), 19),
        make_leftover_reg("ok_4_reg", LeftoverKind::RegKey, reg_rel.clone(), None),
    ];
    let approved = approve_items(&app, items, &root.path);
    let plan = CleanupPlan::from_approved(app, approved);

    let report = execute_cleanup(
        plan,
        &CleanupOptions {
            quarantine_root: Some(q_root.clone()),
            ..Default::default()
        },
        None,
    )
    .expect("部分失败时事务应正常返回报告而不中断");

    assert_eq!(report.manifest.status, TxStatus::PartiallyFailed);
    assert_eq!(report.succeeded_count, 3);
    assert_eq!(report.failed_count, 1);

    let locked_entry = report
        .manifest
        .items
        .iter()
        .find(|i| i.id == "locked_2")
        .unwrap();
    assert_eq!(locked_entry.status, ItemExecStatus::Failed);
    assert!(
        locked_entry
            .error_message
            .as_deref()
            .is_some_and(|m| m.contains("占用")),
        "失败原因应明确指出文件被占用：{:?}",
        locked_entry.error_message
    );

    // 验证其余成功项已被移除
    assert!(!ok_file.exists());
    assert!(!ok_dir.exists());
    assert!(CURRENT_USER.open(&reg_rel).is_err());
    assert!(locked_file.exists());

    // 验证重启删除 dry_run 接口对非系统临时文件正常预览
    let reboot_preview = schedule_delete_on_reboot_with_options(&locked_file, true, None)
        .expect("重启删除演练模式应当成功");
    assert!(matches!(reboot_preview, RebootDeleteOutcome::DryRun { .. }));

    // 终止子进程释放文件锁后，对已成功条目执行回滚恢复
    drop(_child_guard);
    let restore = restore_all_in(
        &q_root,
        &report.manifest.tx_id,
        &RestoreOptions {
            quarantine_root: Some(q_root.clone()),
            conflict_policy: ConflictPolicy::Overwrite,
            ..Default::default()
        },
        None,
    )
    .expect("部分失败后的已成功条目应当可完整回滚");

    assert_eq!(restore.tx_status, TxStatus::RolledBack);
    assert_eq!(restore.restored_count, 3);
    assert_eq!(fs::read(&ok_file).unwrap(), b"ok file bytes");
    assert_eq!(fs::read(&ok_nested).unwrap(), b"ok nested dll bytes");
    assert_eq!(
        CURRENT_USER
            .open(&reg_rel)
            .unwrap()
            .get_string("KeyVal")
            .unwrap(),
        "preserved"
    );
}

#[test]
fn test_4_crash_pending_transaction_detection_rollback_and_resume() {
    let root = TempDirGuard::new("crash_pending");
    let q_root = root.path.join("QuarantineRoot");
    let app_dir = root.path.join("CrashApp");
    fs::create_dir_all(&app_dir).unwrap();

    let item1_orig = app_dir.join("already_moved.txt");
    let item2_orig = app_dir.join("still_on_disk.txt");
    fs::write(&item1_orig, b"payload moved before crash").unwrap();
    fs::write(&item2_orig, b"payload left before crash").unwrap();

    // 使用正常隔离事务构造 1 个真实备份，随后手动将第 2 条置为 Pending、事务整体置为 Pending 模拟崩溃现场
    let app = make_test_app(&app_dir);
    let approved = approve_items(
        &app,
        vec![make_leftover_path(
            "crash_1",
            LeftoverKind::File,
            item1_orig.clone(),
            24,
        )],
        &root.path,
    );
    let initial = execute_cleanup(
        CleanupPlan::from_approved(app, approved),
        &CleanupOptions {
            quarantine_root: Some(q_root.clone()),
            ..Default::default()
        },
        None,
    )
    .unwrap();

    let mut crashed_manifest = initial.manifest.clone();
    crashed_manifest.status = TxStatus::Pending;
    crashed_manifest
        .items
        .push(uninstaller_core::quarantine::QuarantinedItem {
            id: "crash_2_pending".to_owned(),
            kind: LeftoverKind::File,
            location: LeftoverLocation::Path(item2_orig.clone()),
            quarantine_path: None,
            external_quarantine: false,
            reg_backup: None,
            size_bytes: 23,
            original_metadata: None,
            status: ItemExecStatus::Pending,
            error_message: None,
            pending_reboot: false,
            used_elevation: false,
            confidence: Confidence::High,
            data_nature: DataNature::ProgramResidue,
            evidence: vec![Evidence::PathUnderInstallLocation],
        });
    write_manifest_atomic(&initial.tx_dir, &crashed_manifest).unwrap();

    // 启动崩溃自检应精准检出该 Pending 事务
    let pending = find_pending_transactions_in(&q_root).unwrap();
    assert_eq!(pending.len(), 1);
    assert_eq!(pending[0].tx_id, crashed_manifest.tx_id);

    // 选项 A：回滚恢复已隔离条目
    let rollback_res = restore_all_in(
        &q_root,
        &crashed_manifest.tx_id,
        &RestoreOptions {
            quarantine_root: Some(q_root.clone()),
            conflict_policy: ConflictPolicy::Overwrite,
            ..Default::default()
        },
        None,
    )
    .unwrap();
    assert_eq!(rollback_res.tx_status, TxStatus::RolledBack);
    assert_eq!(rollback_res.restored_count, 1);
    assert_eq!(
        fs::read(&item1_orig).unwrap(),
        b"payload moved before crash"
    );
    assert_eq!(fs::read(&item2_orig).unwrap(), b"payload left before crash");
    assert!(
        find_pending_transactions_in(&q_root).unwrap().is_empty(),
        "回滚后 Pending 队列应已清空"
    );

    // 选项 B：再构造一次 Pending 状态并测试「继续完成」恢复
    let mut crashed_resume = read_manifest(&initial.tx_dir).unwrap();
    crashed_resume.status = TxStatus::Pending;
    crashed_resume.items[0].status = ItemExecStatus::Done;
    fs::write(
        crashed_resume.items[0].quarantine_path.as_ref().unwrap(),
        b"payload moved before crash",
    )
    .unwrap();
    fs::remove_file(&item1_orig).unwrap();
    crashed_resume.items[1].status = ItemExecStatus::Pending;
    write_manifest_atomic(&initial.tx_dir, &crashed_resume).unwrap();

    let resumed = resume_pending_transaction_in(
        &q_root,
        &crashed_resume.tx_id,
        &CleanupOptions {
            quarantine_root: Some(q_root.clone()),
            ..Default::default()
        },
        None,
    )
    .unwrap();
    assert_eq!(resumed.manifest.status, TxStatus::Committed);
    assert!(!item2_orig.exists(), "继续完成后待处理项也应移入隔离区");
}

#[test]
fn test_5_retention_policy_expiry_and_quota_evicts_oldest_non_pending() {
    let root = TempDirGuard::new("retention");
    let q_root = root.path.join("QuarantineRoot");
    let src_dir = root.path.join("Sources");
    fs::create_dir_all(&src_dir).unwrap();

    let now: u64 = 1_800_000_000;

    let create_dummy_tx =
        |name: &str, byte_len: usize, age_days: u64, status: TxStatus| -> String {
            let f = src_dir.join(format!("{name}.bin"));
            fs::write(&f, vec![0xABu8; byte_len]).unwrap();
            let app = InstalledApp {
                key_name: name.to_owned(),
                name: name.to_owned(),
                ..Default::default()
            };
            let approved = approve_items(
                &app,
                vec![make_leftover_path(
                    name,
                    LeftoverKind::File,
                    f,
                    byte_len as u64,
                )],
                &root.path,
            );
            let rep = execute_cleanup(
                CleanupPlan::from_approved(app, approved),
                &CleanupOptions {
                    quarantine_root: Some(q_root.clone()),
                    ..Default::default()
                },
                None,
            )
            .unwrap();
            let mut m = rep.manifest;
            m.created_at_epoch_secs = now - age_days * 86_400;
            m.status = status;
            write_manifest_atomic(&rep.tx_dir, &m).unwrap();
            m.tx_id
        };

    let tx_expired = create_dummy_tx("tx_expired_16d", 10_000, 16, TxStatus::Committed);
    let tx_pending_old = create_dummy_tx("tx_pending_20d", 10_000, 20, TxStatus::Pending);
    let tx_older_valid = create_dummy_tx("tx_older_3d", 20_000, 3, TxStatus::Committed);
    let tx_newest_valid = create_dummy_tx("tx_newest_1d", 20_000, 1, TxStatus::Committed);

    let total_before = total_quarantine_size_in(&q_root).unwrap();
    assert!(total_before >= 60_000);

    // 策略：保留 14 天、容量上限动态设为 pending + newest 两笔事务总字节 + 1024
    // 1) 超期淘汰应删 tx_expired_16d，绝不删 tx_pending_20d
    // 2) 容量仍 > keep_budget，继续淘汰最旧非 Pending 的 tx_older_3d
    // 3) 最终保留 tx_pending_20d 与 tx_newest_1d
    let keep_budget = total_quarantine_size_in(&q_root.join(&tx_pending_old)).unwrap()
        + total_quarantine_size_in(&q_root.join(&tx_newest_valid)).unwrap()
        + 1024;
    let policy = RetentionPolicy {
        max_age_days: 14,
        max_total_bytes: keep_budget,
    };
    let purge_rep = purge_expired_at(&q_root, policy, now).unwrap();

    assert!(purge_rep.purged_tx_ids.contains(&tx_expired));
    assert!(purge_rep.purged_tx_ids.contains(&tx_older_valid));
    assert!(!purge_rep.purged_tx_ids.contains(&tx_pending_old));
    assert!(!purge_rep.purged_tx_ids.contains(&tx_newest_valid));

    let remaining: Vec<String> = list_transactions_in(&q_root)
        .unwrap()
        .into_iter()
        .map(|m| m.tx_id)
        .collect();
    assert_eq!(remaining.len(), 2);
    assert!(remaining.contains(&tx_pending_old));
    assert!(remaining.contains(&tx_newest_valid));
}

#[test]
fn test_6_safety_approved_type_constraint_rejects_unapproved_items() {
    let temp = TempDirGuard::new("safety_gate");
    let fake_win = temp.path.join("Windows");
    let fake_pf = temp.path.join("Program Files");
    fs::create_dir_all(&fake_win).unwrap();
    fs::create_dir_all(&fake_pf).unwrap();

    let mut blacklist = KnownFoldersBlacklist::default();
    blacklist.add_protected_subtree(&fake_win, "模拟 Windows 目录");
    blacklist.add_protected_exact_dir(&fake_pf, "模拟 Program Files 根目录");

    let app = make_test_app(&fake_pf);
    let ctx = SafetyContext::for_test(app, Vec::new(), blacklist);

    let bad_item = LeftoverItem {
        id: "bad_win".to_owned(),
        kind: LeftoverKind::Dir,
        location: LeftoverLocation::Path(fake_win.join("System32")),
        size_bytes: 0,
        evidence: vec![Evidence::NameMatchesAppName {
            matched_term: "Windows".to_owned(),
        }],
        confidence: Confidence::Low,
        data_nature: DataNature::ProgramResidue,
    };

    let verdict = evaluate_item(&bad_item, &ctx);
    assert!(!verdict.allowed, "黑名单路径必须被安全引擎阻断");

    let approved_res = uninstaller_core::safety::evaluate_and_approve(bad_item, &ctx);
    assert!(
        matches!(approved_res, Err(SafetyError::RejectedByPolicy(_))),
        "未通过安全引擎裁决的项目绝不允许构造 SafetyApproved"
    );
}

#[test]
fn partial_restore_shred_dry_run_and_worker_helpers() {
    let temp = TempDirGuard::new("extras");
    let q_root = temp.path.join("QuarantineRoot");
    let dir = temp.path.join("App");
    fs::create_dir_all(&dir).unwrap();

    let f1 = dir.join("a.txt");
    let f2 = dir.join("b.txt");
    let shred_f = dir.join("secret.key");
    fs::write(&f1, b"alpha").unwrap();
    fs::write(&f2, b"beta").unwrap();
    fs::write(&shred_f, b"super-secret-payload-1234567890").unwrap();

    let app = make_test_app(&dir);

    // 1) Dry-run 不应创建事务目录或改动文件
    let approved_dry = approve_items(
        &app,
        vec![make_leftover_path("f1", LeftoverKind::File, f1.clone(), 5)],
        &temp.path,
    );
    let dry_rep = execute_cleanup(
        CleanupPlan::from_approved(app.clone(), approved_dry),
        &CleanupOptions {
            quarantine_root: Some(q_root.clone()),
            dry_run: true,
            ..Default::default()
        },
        None,
    )
    .unwrap();
    assert!(dry_rep.dry_run);
    assert!(!dry_rep.tx_dir.exists());
    assert!(f1.exists());

    // 2) 部分条目还原（仅还原 f1，保留 f2 在隔离区，全部还原后才转 RolledBack）
    let approved_two = approve_items(
        &app,
        vec![
            make_leftover_path("f1", LeftoverKind::File, f1.clone(), 5),
            make_leftover_path("f2", LeftoverKind::File, f2.clone(), 4),
        ],
        &temp.path,
    );
    let rep = execute_cleanup(
        CleanupPlan::from_approved(app.clone(), approved_two),
        &CleanupOptions {
            quarantine_root: Some(q_root.clone()),
            ..Default::default()
        },
        None,
    )
    .unwrap();

    let r1 = restore_items_in(
        &q_root,
        &rep.manifest.tx_id,
        &["f1".to_owned()],
        &RestoreOptions {
            quarantine_root: Some(q_root.clone()),
            conflict_policy: ConflictPolicy::Overwrite,
            ..Default::default()
        },
        None,
    )
    .unwrap();
    assert_eq!(r1.restored_count, 1);
    assert_eq!(r1.tx_status, TxStatus::Committed);
    assert!(f1.exists());
    assert!(!f2.exists());

    let r2 = restore_items_in(
        &q_root,
        &rep.manifest.tx_id,
        &["f2".to_owned()],
        &RestoreOptions {
            quarantine_root: Some(q_root.clone()),
            conflict_policy: ConflictPolicy::Overwrite,
            ..Default::default()
        },
        None,
    )
    .unwrap();
    assert_eq!(r2.tx_status, TxStatus::RolledBack);
    assert!(f2.exists());

    // 3) 文件粉碎与永久删除模式验证不可还原且磁盘已擦除
    let perm_f = dir.join("perm.tmp");
    fs::write(&perm_f, b"permanent-delete-me").unwrap();

    let approved_shred = approve_items(
        &app,
        vec![make_leftover_path(
            "shred1",
            LeftoverKind::File,
            shred_f.clone(),
            31,
        )],
        &temp.path,
    );
    let shred_rep = execute_cleanup(
        CleanupPlan::from_approved(app.clone(), approved_shred),
        &CleanupOptions {
            quarantine_root: Some(q_root.clone()),
            delete_mode: DeleteMode::Shred,
            ..Default::default()
        },
        None,
    )
    .unwrap();
    assert!(!shred_f.exists());
    assert!(!shred_rep.manifest.items[0].is_restorable());

    let approved_perm = approve_items(
        &app,
        vec![make_leftover_path(
            "perm1",
            LeftoverKind::File,
            perm_f.clone(),
            19,
        )],
        &temp.path,
    );
    let perm_rep = execute_cleanup(
        CleanupPlan::from_approved(app.clone(), approved_perm),
        &CleanupOptions {
            quarantine_root: Some(q_root.clone()),
            delete_mode: DeleteMode::PermanentDelete,
            ..Default::default()
        },
        None,
    )
    .unwrap();
    assert!(!perm_f.exists());
    assert!(!perm_rep.manifest.items[0].is_restorable());

    // 4) 单笔事务彻底清除 purge_in
    purge_in(&q_root, &rep.manifest.tx_id).unwrap();
    assert!(!rep.tx_dir.exists());

    // 5) 异步系统还原点不阻塞且安全返回状态
    let rp_handle = create_restore_point_async("单元测试还原点探针");
    let rp_out = rp_handle.join();
    assert!(!rp_out.summary().is_empty());

    // 6) Worker 调度函数 dry-run 与 HKCU 测试键覆盖验证
    let user_ctx = UserContext::capture_current().unwrap();
    let reg_guard = TestRegGuard::new("worker_ops");
    let worker_rel = reg_guard.rel_path();
    let reg_backup_dir = temp.path.join("reg_backup");
    fs::create_dir_all(&reg_backup_dir).unwrap();
    let hive_out = reg_backup_dir.join("worker_probe.hiv");

    let w_hive_dry = worker_exec_backup_reg_hive(
        &user_ctx,
        RegistryHive::Hkcu,
        RegistryView::Default,
        &worker_rel,
        &hive_out.display().to_string(),
        true,
    )
    .unwrap();
    assert!(matches!(
        w_hive_dry,
        uninstaller_core::ipc::Response::QuarantineBackupRegHiveResult { dry_run: true, .. }
    ));

    let w_write = worker_exec_reg_write(
        &user_ctx,
        RegistryHive::Hkcu,
        RegistryView::Default,
        &worker_rel,
        &[uninstaller_core::ipc::IpcRegKeyEntry {
            subkey_rel: String::new(),
            values: vec![uninstaller_core::ipc::IpcRegValue {
                name: "WorkerVal".to_owned(),
                reg_type: REG_DWORD.0,
                raw_bytes: 99u32.to_le_bytes().to_vec(),
            }],
        }],
        false,
        false,
    )
    .unwrap();
    assert!(matches!(
        w_write,
        uninstaller_core::ipc::Response::PrivilegedRegWriteResult {
            values_written: 1,
            ..
        }
    ));
    assert_eq!(
        CURRENT_USER
            .open(&worker_rel)
            .unwrap()
            .get_u32("WorkerVal")
            .unwrap(),
        99
    );

    let w_del_val = worker_exec_reg_delete_value(
        &user_ctx,
        RegistryHive::Hkcu,
        RegistryView::Default,
        &worker_rel,
        "WorkerVal",
        false,
    )
    .unwrap();
    assert!(matches!(
        w_del_val,
        uninstaller_core::ipc::Response::PrivilegedRegDeleteValueResult { deleted: true, .. }
    ));

    let w_reboot_dry =
        worker_exec_schedule_delete_on_reboot(&user_ctx, &f1.display().to_string(), true).unwrap();
    assert!(matches!(
        w_reboot_dry,
        uninstaller_core::ipc::Response::ScheduleDeleteOnRebootResult { dry_run: true, .. }
    ));

    let w_file_dry = worker_exec_quarantine_file_op(
        &user_ctx,
        &f1.display().to_string(),
        None,
        uninstaller_core::ipc::IpcFileOpMode::PermanentDelete,
        true,
    )
    .unwrap();
    assert!(matches!(
        w_file_dry,
        uninstaller_core::ipc::Response::QuarantineMoveOrDeleteResult { dry_run: true, .. }
    ));

    // 黑名单与受保护注册表路径应被 Worker 坚决拒绝
    assert!(worker_exec_schedule_delete_on_reboot(&user_ctx, r"C:\", true).is_err());
    assert!(
        worker_exec_backup_reg_hive(
            &user_ctx,
            RegistryHive::Hklm,
            RegistryView::Native64,
            r"SOFTWARE\Microsoft",
            &hive_out.display().to_string(),
            true,
        )
        .is_err()
    );

    // 验证空键导出 .reg 文本不崩且格式合法
    let empty_snap = RegTreeSnapshot {
        hive: RegistryHive::Hkcu,
        view: RegistryView::Default,
        key_path: worker_rel.clone(),
        root: RegKeySnapshot {
            values: vec![RegValueSnapshot {
                name: "k".to_owned(),
                reg_type: REG_SZ.0,
                raw_bytes: encode_utf16_sz("v"),
            }],
            subkeys: BTreeMap::new(),
        },
    };
    assert!(format_reg_v5_text(&empty_snap).contains("[HKEY_CURRENT_USER\\"));

    let art = backup_registry_key(
        &user_ctx,
        RegistryHive::Hkcu,
        RegistryView::Default,
        &worker_rel,
        &temp.path.join("reg_bak"),
        "probe",
        None,
    )
    .unwrap();
    assert!(art.reg_file.is_file());
    assert!(art.snapshot_file.is_file());
    let _ = OpenOptions::new().read(true).open(&art.reg_file).unwrap();
    let _ = File::open(&art.snapshot_file).unwrap();
    let _ = QuarantineError::InvalidArgument("ok".to_owned());
}
