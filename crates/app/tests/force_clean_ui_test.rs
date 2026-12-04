#[path = "../src/drag_drop.rs"]
mod drag_drop;
#[path = "../src/force_clean_ui.rs"]
mod force_clean_ui;

use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, mpsc};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use drag_drop::{
    DropLocateAction, FORCE_CLEAN_NOT_FOUND_PROMPT, category_to_tab_index, dispatch_dropped_paths,
    dispatch_locate_path, find_main_window_on_current_thread, install_drop_files_on_current_thread,
    install_drop_files_subclass, parse_locate_arg, parse_locate_arg_from_env,
    resolve_drop_or_locate_input,
};
use force_clean_ui::{
    ForceCleanController, ForceCleanDialogSnapshot, ForceCleanLeftoverRowView,
    pick_exe_or_shortcut_dialog, pick_folder_dialog, spawn_force_clean_cleanup_task,
    spawn_force_clean_inspect_task,
};
use slint::{ModelRc, SharedString, VecModel};
use uninstaller_core::leftovers::{RegistryRootOverride, ScanContext, ShortcutSearchDir};
use uninstaller_core::model::{AppCategory, AppFlags, InstalledApp, Scope};
use uninstaller_core::quarantine::{CleanupOptions, DeleteMode, RestoreOptions, restore_all_in};
use windows::Win32::Foundation::{LPARAM, RPC_E_CHANGED_MODE, S_FALSE, S_OK, WPARAM};
use windows::Win32::System::Com::{
    CLSCTX_INPROC_SERVER, COINIT_APARTMENTTHREADED, CoCreateInstance, CoInitializeEx,
    CoUninitialize, IPersistFile,
};
use windows::Win32::UI::Shell::{IShellLinkW, ShellLink};
use windows::Win32::UI::WindowsAndMessaging::{
    CreateWindowExW, DestroyWindow, HMENU, SendMessageW, WINDOW_EX_STYLE, WM_NULL, WS_OVERLAPPED,
};
use windows::core::{HSTRING, Interface, w};

slint::slint! {
    #[edition = "1.19"]
    import { ForceCleanDialog, ForceCleanPreviewUi } from "ui/force_clean_dialog.slint";
    import { LeftoverRowUi } from "ui/leftover_dialog.slint";

    export component TestForceCleanHost inherits Window {
        width: 960px;
        height: 760px;

        in-out property <bool> dialog-open: false;
        in-out property <string> target-path-input: "";
        in-out property <bool> from-drop-not-found: false;
        in-out property <string> drop-guidance-text: "";
        in-out property <bool> is-analyzing: false;
        in-out property <bool> is-cleaning: false;
        in-out property <string> status-text: "";
        in-out property <bool> precheck-blocked: false;
        in-out property <string> blocked-kind-label: "";
        in-out property <string> blocked-reason: "";
        in-out property <string> conflicting-apps-text: "";
        in-out property <bool> has-located-match: false;
        in-out property <string> located-app-name: "";
        in-out property <string> located-app-detail: "";
        in-out property <ForceCleanPreviewUi> preview;
        in-out property <bool> has-scan-result: false;
        in-out property <[LeftoverRowUi]> leftover-rows: [];
        in-out property <int> high-count: 0;
        in-out property <int> personal-count: 0;
        in-out property <int> medium-count: 0;
        in-out property <int> low-count: 0;
        in-out property <int> blocked-count: 0;
        in-out property <int> selected-count: 0;
        in-out property <string> selected-size-text: "0 B";
        in-out property <bool> use-recycle-bin: false;
        in-out property <bool> show-low-confidence: false;
        in-out property <bool> has-cleanup-result: false;
        in-out property <string> cleanup-summary-text: "";
        in-out property <string> tx-id: "";

        callback host-target-path-changed(string);
        callback host-browse-folder();
        callback host-browse-exe();
        callback host-preview-only(string);
        callback host-start-scan(string);
        callback host-locate-existing();
        callback host-toggle-item(string);
        callback host-select-group(int, bool);
        callback host-delete-mode-changed(bool);
        callback host-confirm-cleanup();
        callback host-open-undo();
        callback host-close-requested();

        ForceCleanDialog {
            width: 100%;
            height: 100%;
            dialog-open <=> root.dialog-open;
            target-path-input <=> root.target-path-input;
            from-drop-not-found <=> root.from-drop-not-found;
            drop-guidance-text <=> root.drop-guidance-text;
            is-analyzing: root.is-analyzing;
            is-cleaning: root.is-cleaning;
            status-text: root.status-text;
            precheck-blocked: root.precheck-blocked;
            blocked-kind-label: root.blocked-kind-label;
            blocked-reason: root.blocked-reason;
            conflicting-apps-text: root.conflicting-apps-text;
            has-located-match: root.has-located-match;
            located-app-name: root.located-app-name;
            located-app-detail: root.located-app-detail;
            preview: root.preview;
            has-scan-result: root.has-scan-result;
            leftover-rows: root.leftover-rows;
            high-count: root.high-count;
            personal-count: root.personal-count;
            medium-count: root.medium-count;
            low-count: root.low-count;
            blocked-count: root.blocked-count;
            selected-count: root.selected-count;
            selected-size-text: root.selected-size-text;
            use-recycle-bin <=> root.use-recycle-bin;
            show-low-confidence <=> root.show-low-confidence;
            has-cleanup-result: root.has-cleanup-result;
            cleanup-summary-text: root.cleanup-summary-text;
            tx-id: root.tx-id;

            target-path-changed(p) => { root.host-target-path-changed(p); }
            browse-folder-requested => { root.host-browse-folder(); }
            browse-exe-requested => { root.host-browse-exe(); }
            preview-only-requested(p) => { root.host-preview-only(p); }
            start-scan-requested(p) => { root.host-start-scan(p); }
            locate-existing-app-requested => { root.host-locate-existing(); }
            toggle-item-requested(id) => { root.host-toggle-item(id); }
            select-group-requested(g, c) => { root.host-select-group(g, c); }
            delete-mode-changed(b) => { root.host-delete-mode-changed(b); }
            confirm-cleanup-requested => { root.host-confirm-cleanup(); }
            open-undo-center-requested => { root.host-open-undo(); }
            close-requested => { root.host-close-requested(); }
        }
    }
}

static TEST_SEQ: AtomicU64 = AtomicU64::new(0);

struct TempSandbox {
    path: PathBuf,
}

impl TempSandbox {
    fn new(prefix: &str) -> Self {
        let seq = TEST_SEQ.fetch_add(1, Ordering::Relaxed);
        let ts = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_millis();
        let path = std::env::temp_dir().join(format!(
            "uninstaller_p2_3_ui_test_{prefix}_{}_{}_{}",
            std::process::id(),
            ts,
            seq
        ));
        fs::create_dir_all(&path).unwrap();
        Self { path }
    }
}

impl Drop for TempSandbox {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

fn create_test_lnk(lnk_path: &Path, target: &Path, working_dir: Option<&Path>) {
    unsafe {
        let hr = CoInitializeEx(None, COINIT_APARTMENTTHREADED);
        let should_uninit = hr == S_OK || hr == S_FALSE;
        if hr != S_OK && hr != S_FALSE && hr != RPC_E_CHANGED_MODE {
            panic!("CoInitializeEx failed: {hr:?}");
        }

        let link: IShellLinkW =
            CoCreateInstance(&ShellLink, None, CLSCTX_INPROC_SERVER).expect("CoCreateInstance");
        link.SetPath(&HSTRING::from(target.as_os_str()))
            .expect("SetPath");
        if let Some(wd) = working_dir {
            link.SetWorkingDirectory(&HSTRING::from(wd.as_os_str()))
                .expect("SetWorkingDirectory");
        }
        let persist: IPersistFile = link.cast().expect("cast IPersistFile");
        persist
            .Save(&HSTRING::from(lnk_path.as_os_str()), true)
            .expect("Save .lnk");

        if should_uninit {
            CoUninitialize();
        }
    }
}

fn build_version_info_words(strings: &[(&str, &str)]) -> Vec<u16> {
    fn push_utf16(buf: &mut Vec<u16>, s: &str) {
        buf.extend(s.encode_utf16());
        buf.push(0);
    }
    fn align_dword(buf: &mut Vec<u16>) {
        if !buf.len().is_multiple_of(2) {
            buf.push(0);
        }
    }

    let mut string_entries = Vec::new();
    for (k, v) in strings {
        let start = string_entries.len();
        string_entries.push(0u16);
        string_entries.push((v.encode_utf16().count() + 1) as u16);
        string_entries.push(1u16);
        push_utf16(&mut string_entries, k);
        align_dword(&mut string_entries);
        push_utf16(&mut string_entries, v);
        align_dword(&mut string_entries);
        string_entries[start] = ((string_entries.len() - start) * 2) as u16;
    }

    let mut table = Vec::new();
    table.push(0u16);
    table.push(0u16);
    table.push(1u16);
    push_utf16(&mut table, "040904b0");
    align_dword(&mut table);
    table.extend_from_slice(&string_entries);
    table[0] = (table.len() * 2) as u16;

    let mut sfi = Vec::new();
    sfi.push(0u16);
    sfi.push(0u16);
    sfi.push(1u16);
    push_utf16(&mut sfi, "StringFileInfo");
    align_dword(&mut sfi);
    sfi.extend_from_slice(&table);
    sfi[0] = (sfi.len() * 2) as u16;

    let mut root = Vec::new();
    root.push(0u16);
    root.push(0u16);
    root.push(0u16);
    push_utf16(&mut root, "VS_VERSION_INFO");
    align_dword(&mut root);
    root.extend_from_slice(&sfi);
    root[0] = (root.len() * 2) as u16;
    root
}

fn build_synthetic_pe_with_version(version_words: Option<&[u16]>) -> Vec<u8> {
    let mut buf = vec![0u8; 0x1000];
    buf[0..2].copy_from_slice(b"MZ");
    let pe_off: usize = 0x80;
    buf[0x3C..0x40].copy_from_slice(&(pe_off as u32).to_le_bytes());

    buf[pe_off..pe_off + 4].copy_from_slice(b"PE\0\0");
    let coff = pe_off + 4;
    buf[coff..coff + 2].copy_from_slice(&0x8664u16.to_le_bytes());
    buf[coff + 2..coff + 4].copy_from_slice(&2u16.to_le_bytes());
    buf[coff + 16..coff + 18].copy_from_slice(&240u16.to_le_bytes());
    buf[coff + 18..coff + 20].copy_from_slice(&0x0022u16.to_le_bytes());

    let opt = coff + 20;
    buf[opt..opt + 2].copy_from_slice(&0x020Bu16.to_le_bytes());
    buf[opt + 56..opt + 60].copy_from_slice(&0x3000u32.to_le_bytes());
    buf[opt + 60..opt + 64].copy_from_slice(&0x400u32.to_le_bytes());
    buf[opt + 108..opt + 112].copy_from_slice(&16u32.to_le_bytes());

    let dd_res = opt + 112 + 2 * 8;
    if version_words.is_some() {
        buf[dd_res..dd_res + 4].copy_from_slice(&0x2000u32.to_le_bytes());
        buf[dd_res + 4..dd_res + 8].copy_from_slice(&0x400u32.to_le_bytes());
    }

    let sec_off = opt + 240;
    buf[sec_off..sec_off + 6].copy_from_slice(b".text\0");
    buf[sec_off + 8..sec_off + 12].copy_from_slice(&0x200u32.to_le_bytes());
    buf[sec_off + 12..sec_off + 16].copy_from_slice(&0x1000u32.to_le_bytes());
    buf[sec_off + 16..sec_off + 20].copy_from_slice(&0x200u32.to_le_bytes());
    buf[sec_off + 20..sec_off + 24].copy_from_slice(&0x400u32.to_le_bytes());

    let rsec = sec_off + 40;
    buf[rsec..rsec + 6].copy_from_slice(b".rsrc\0");
    buf[rsec + 8..rsec + 12].copy_from_slice(&0x400u32.to_le_bytes());
    buf[rsec + 12..rsec + 16].copy_from_slice(&0x2000u32.to_le_bytes());
    buf[rsec + 16..rsec + 20].copy_from_slice(&0x400u32.to_le_bytes());
    buf[rsec + 20..rsec + 24].copy_from_slice(&0x600u32.to_le_bytes());

    if let Some(words) = version_words {
        let rsrc_off = 0x600usize;
        let put_u32 =
            |b: &mut [u8], o: usize, v: u32| b[o..o + 4].copy_from_slice(&v.to_le_bytes());
        let put_u16 =
            |b: &mut [u8], o: usize, v: u16| b[o..o + 2].copy_from_slice(&v.to_le_bytes());

        put_u16(&mut buf, rsrc_off + 14, 1);
        put_u32(&mut buf, rsrc_off + 16, 16);
        put_u32(&mut buf, rsrc_off + 20, 0x8000_0000 | 0x18);

        put_u16(&mut buf, rsrc_off + 0x18 + 14, 1);
        put_u32(&mut buf, rsrc_off + 0x18 + 16, 1);
        put_u32(&mut buf, rsrc_off + 0x18 + 20, 0x8000_0000 | 0x30);

        put_u16(&mut buf, rsrc_off + 0x30 + 14, 1);
        put_u32(&mut buf, rsrc_off + 0x30 + 16, 0x0409);
        put_u32(&mut buf, rsrc_off + 0x30 + 20, 0x48);

        let payload_len = (words.len() * 2) as u32;
        put_u32(&mut buf, rsrc_off + 0x48, 0x2060);
        put_u32(&mut buf, rsrc_off + 0x4C, payload_len);

        let data_off = rsrc_off + 0x60;
        for (i, w) in words.iter().enumerate() {
            put_u16(&mut buf, data_off + i * 2, *w);
        }
    }
    buf
}

fn row_view_to_slint(r: &ForceCleanLeftoverRowView) -> LeftoverRowUi {
    LeftoverRowUi {
        id: SharedString::from(&r.id),
        kind_label: SharedString::from(&r.kind_label),
        location: SharedString::from(&r.location),
        size_text: SharedString::from(&r.size_text),
        evidence_summary: SharedString::from(&r.evidence_summary),
        evidence_full: SharedString::from(&r.evidence_full),
        group: r.group,
        checked: r.checked,
        blocked: r.blocked,
        reason: SharedString::from(&r.reason),
    }
}

fn sync_snapshot_to_slint_host(host: &TestForceCleanHost, snap: &ForceCleanDialogSnapshot) {
    host.set_dialog_open(snap.dialog_open);
    host.set_target_path_input(SharedString::from(&snap.target_path_input));
    host.set_from_drop_not_found(snap.from_drop_not_found);
    host.set_drop_guidance_text(SharedString::from(&snap.drop_guidance_text));
    host.set_is_analyzing(snap.is_analyzing);
    host.set_is_cleaning(snap.is_cleaning);
    host.set_status_text(SharedString::from(&snap.status_text));
    host.set_precheck_blocked(snap.precheck_blocked);
    host.set_blocked_kind_label(SharedString::from(&snap.blocked_kind_label));
    host.set_blocked_reason(SharedString::from(&snap.blocked_reason));
    host.set_conflicting_apps_text(SharedString::from(&snap.conflicting_apps_text));
    host.set_has_located_match(snap.has_located_match);
    host.set_located_app_name(SharedString::from(&snap.located_app_name));
    host.set_located_app_detail(SharedString::from(&snap.located_app_detail));
    let _located_idx = snap.located_app_index;
    host.set_preview(ForceCleanPreviewUi {
        has_preview: snap.preview.has_preview,
        app_name: SharedString::from(&snap.preview.app_name),
        publisher: SharedString::from(&snap.preview.publisher),
        version: SharedString::from(&snap.preview.version),
        file_description: SharedString::from(&snap.preview.file_description),
        main_exe: SharedString::from(&snap.preview.main_exe),
        target_dir: SharedString::from(&snap.preview.target_dir),
        resolved_target: SharedString::from(&snap.preview.resolved_target),
        shortcut_path: SharedString::from(&snap.preview.shortcut_path),
        inferred_terms: SharedString::from(&snap.preview.inferred_terms),
        pe_source_note: SharedString::from(&snap.preview.pe_source_note),
    });
    host.set_has_scan_result(snap.has_scan_result);
    let ui_rows: Vec<LeftoverRowUi> = snap.leftover_rows.iter().map(row_view_to_slint).collect();
    host.set_leftover_rows(ModelRc::new(VecModel::from(ui_rows)));
    host.set_high_count(snap.high_count);
    host.set_personal_count(snap.personal_count);
    host.set_medium_count(snap.medium_count);
    host.set_low_count(snap.low_count);
    host.set_blocked_count(snap.blocked_count);
    host.set_selected_count(snap.selected_count);
    host.set_selected_size_text(SharedString::from(&snap.selected_size_text));
    host.set_use_recycle_bin(snap.use_recycle_bin);
    host.set_show_low_confidence(snap.show_low_confidence);
    host.set_has_cleanup_result(snap.has_cleanup_result);
    host.set_cleanup_summary_text(SharedString::from(&snap.cleanup_summary_text));
    host.set_tx_id(SharedString::from(&snap.tx_id));
}

#[test]
fn force_clean_dialog_slint_compiles_and_aligns_1_to_1_with_controller() {
    let _host_fn: fn(&TestForceCleanHost, &ForceCleanDialogSnapshot) = sync_snapshot_to_slint_host;
    let _pick_folder: fn(Option<isize>) -> Result<Option<PathBuf>, String> = pick_folder_dialog;
    let _pick_exe: fn(Option<isize>) -> Result<Option<PathBuf>, String> =
        pick_exe_or_shortcut_dialog;
    let _env_parser: fn() -> Option<PathBuf> = parse_locate_arg_from_env;

    // 校验与 crates/app/src/main.rs category_from_index 完全一致的 6 标签下标
    assert_eq!(category_to_tab_index(AppCategory::Apps), 0);
    assert_eq!(category_to_tab_index(AppCategory::SystemComponents), 1);
    assert_eq!(category_to_tab_index(AppCategory::Store), 2);
    assert_eq!(category_to_tab_index(AppCategory::Portable), 3);
    assert_eq!(category_to_tab_index(AppCategory::HiddenAndUpdates), 4);
    assert_eq!(category_to_tab_index(AppCategory::Broken), 5);
}

#[test]
fn drag_drop_and_cli_locate_dispatch_resolves_lnk_matches_deepest_app_and_prompts_force_clean() {
    let sb = TempSandbox::new("locate_dispatch");
    let suite_dir = sb.path.join("VendorSuite");
    let plugin_dir = suite_dir.join("Plugins").join("AudioPro");
    let portable_dir = sb.path.join("Portable").join("SoloPad");
    fs::create_dir_all(&plugin_dir).unwrap();
    fs::create_dir_all(&portable_dir).unwrap();

    let plugin_exe = plugin_dir.join("audiopro.exe");
    let portable_exe = portable_dir.join("solopad.exe");
    fs::write(&plugin_exe, b"exe").unwrap();
    fs::write(&portable_exe, b"exe").unwrap();

    let lnk_hit = sb.path.join("AudioPro.lnk");
    let lnk_miss = sb.path.join("SoloPad.lnk");
    create_test_lnk(&lnk_hit, &plugin_exe, Some(&plugin_dir));
    create_test_lnk(&lnk_miss, &portable_exe, Some(&portable_dir));

    let apps = vec![
        InstalledApp {
            key_name: "VendorSuite".to_owned(),
            scope: Some(Scope::MachineX64),
            registry_path: Scope::MachineX64.registry_path("VendorSuite"),
            name: "Vendor Suite Base".to_owned(),
            install_location: suite_dir.display().to_string(),
            uninstall_string: r"C:\Dummy\suite_uninst.exe".to_owned(),
            ..Default::default()
        },
        InstalledApp {
            key_name: "AudioProPlugin".to_owned(),
            scope: Some(Scope::MachineX64),
            registry_path: Scope::MachineX64.registry_path("AudioProPlugin"),
            name: "AudioPro Plugin".to_owned(),
            install_location: plugin_dir.display().to_string(),
            uninstall_string: format!(r#""{}""#, plugin_dir.join("uninst.exe").display()),
            flags: AppFlags::empty(),
            ..Default::default()
        },
    ];

    // 1. CLI --locate 解析与 .lnk 目标提取
    let cli_target = parse_locate_arg([
        "uninstaller.exe",
        "--locate",
        &lnk_hit.display().to_string(),
    ])
    .expect("应解析出 --locate 参数");
    assert_eq!(cli_target, lnk_hit);
    assert_eq!(
        resolve_drop_or_locate_input(&lnk_hit).resolved_path,
        plugin_exe
    );

    // 2. 命中 .lnk -> 精确匹配最深插件并返回切换到「全部应用」、清空搜索与筛选、滚动并展开详情指令
    match dispatch_locate_path(&cli_target, &apps) {
        DropLocateAction::LocateExistingApp(inst) => {
            assert!(inst.switch_to_all_apps);
            assert_eq!(inst.category_index, 0);
            assert_eq!(inst.actual_category, AppCategory::Apps);
            assert_eq!(inst.actual_category_index, 0);
            assert!(inst.clear_search);
            assert!(inst.clear_quick_filters);
            assert!(inst.scroll_to_item);
            assert!(inst.open_details_drawer);
            assert_eq!(inst.key_name, "AudioProPlugin");
            assert_eq!(inst.app_index, 1);
            assert_eq!(inst.app_id, 1);
            assert_eq!(inst.app_name, "AudioPro Plugin");
            assert_eq!(inst.shortcut_path.as_deref(), Some(lnk_hit.as_path()));
            assert_eq!(inst.resolved_target, plugin_exe);
            assert!(!inst.matched_source_label.is_empty());
            assert!(!inst.status_message.is_empty());
        }
        other => panic!("应命中 AudioProPlugin，实际得到：{other:?}"),
    }

    // 3. 批量拖入包含命中的组合时，优先命中并定位已安装项
    match dispatch_dropped_paths(&[lnk_miss.clone(), lnk_hit.clone()], &apps) {
        Some(DropLocateAction::LocateExistingApp(inst)) => {
            assert_eq!(inst.key_name, "AudioProPlugin");
        }
        other => panic!("批量拖入含已知软件时应优先定位：{other:?}"),
    }

    // 4. 仅拖入未命中路径 -> 给出标准引导提示并预填解析后的目标路径
    match dispatch_dropped_paths(std::slice::from_ref(&lnk_miss), &apps) {
        Some(DropLocateAction::PromptForceClean(prompt)) => {
            assert_eq!(prompt.prompt_message, FORCE_CLEAN_NOT_FOUND_PROMPT);
            assert_eq!(prompt.prefill_path, portable_exe);
            assert_eq!(prompt.raw_path, lnk_miss);
            assert_eq!(prompt.shortcut_path.as_deref(), Some(lnk_miss.as_path()));
        }
        other => panic!("未命中应弹出强制清理引导，实际：{other:?}"),
    }
}

#[test]
fn force_clean_controller_blocks_unsafe_paths_and_runs_full_scan_quarantine_restore() {
    let sb = TempSandbox::new("controller_e2e");
    let desktop = sb.path.join("Desktop");
    let local_appdata = sb.path.join("LocalAppData");
    let roaming = sb.path.join("Roaming");
    let q_root = sb.path.join("Quarantine");
    let apps_parent = sb.path.join("Software");
    let existing_app_dir = apps_parent.join("InstalledSuite");
    let target_dir = sb.path.join("GreenTools").join("TurboNote-v2.0-portable");
    for d in [
        &desktop,
        &local_appdata,
        &roaming,
        &q_root,
        &existing_app_dir,
        &target_dir,
    ] {
        fs::create_dir_all(d).unwrap();
    }

    let words = build_version_info_words(&[
        ("ProductName", "TurboNote"),
        ("CompanyName", "NoteForge Labs"),
        ("FileDescription", "TurboNote Lightweight Editor"),
        ("FileVersion", "2.0.5.1"),
    ]);
    let pe = build_synthetic_pe_with_version(Some(&words));
    let exe_path = target_dir.join("turbonote.exe");
    fs::write(&exe_path, &pe).unwrap();
    fs::write(target_dir.join("readme.txt"), b"hello").unwrap();

    let lnk = desktop.join("TurboNote.lnk");
    create_test_lnk(&lnk, &exe_path, Some(&target_dir));

    let apps = vec![InstalledApp {
        key_name: "InstalledSuite".to_owned(),
        scope: Some(Scope::MachineX64),
        registry_path: Scope::MachineX64.registry_path("InstalledSuite"),
        name: "Installed Suite".to_owned(),
        install_location: existing_app_dir.display().to_string(),
        uninstall_string: r"C:\Dummy\uninst.exe".to_owned(),
        ..Default::default()
    }];

    let mut scan_ctx = ScanContext::empty_for_test();
    scan_ctx.installed_apps = apps.clone();
    scan_ctx.local_appdata = Some(local_appdata);
    scan_ctx.roaming_appdata = Some(roaming);
    scan_ctx.user_ctx.desktop = desktop.display().to_string();
    scan_ctx.shortcut_dirs = vec![ShortcutSearchDir::shallow(&desktop)];
    scan_ctx.registry_roots_override = Some(Vec::<RegistryRootOverride>::new());

    // A. 打开空白弹窗 + 拦截受保护系统根目录
    let mut ctrl = ForceCleanController::default();
    let opened = ctrl.open_empty();
    assert!(opened.dialog_open);
    assert!(!opened.from_drop_not_found);

    ctrl.set_target_path_input(r"D:\");
    let _ = ctrl.mark_analyzing(r"D:\", true);
    let (tx_p1, rx_p1) = mpsc::channel();
    spawn_force_clean_inspect_task(
        PathBuf::from(r"D:\"),
        apps.clone(),
        true,
        Some(scan_ctx.clone()),
        move |res| {
            let _ = tx_p1.send(res);
        },
    );
    let p1 = rx_p1
        .recv_timeout(Duration::from_secs(10))
        .unwrap()
        .unwrap();
    let blocked_root = ctrl.apply_inspect_result(p1, true);
    assert!(blocked_root.precheck_blocked);
    assert!(!blocked_root.blocked_kind_label.is_empty());
    assert!(!blocked_root.blocked_reason.is_empty());
    assert!(ctrl.build_cleanup_payload().is_none());

    // B. 拦截包含其他已安装软件的父目录
    let (tx_p2, rx_p2) = mpsc::channel();
    spawn_force_clean_inspect_task(
        apps_parent.clone(),
        apps.clone(),
        true,
        Some(scan_ctx.clone()),
        move |res| {
            let _ = tx_p2.send(res);
        },
    );
    let p2 = rx_p2
        .recv_timeout(Duration::from_secs(10))
        .unwrap()
        .unwrap();
    let blocked_conflict = ctrl.apply_inspect_result(p2, true);
    assert!(blocked_conflict.precheck_blocked);
    assert!(
        blocked_conflict
            .conflicting_apps_text
            .contains("Installed Suite")
    );

    // C. 若预览/检查命中已安装软件本身的路径，提供一键跳转定位指令
    let (tx_p3, rx_p3) = mpsc::channel();
    spawn_force_clean_inspect_task(
        existing_app_dir.clone(),
        apps.clone(),
        true,
        Some(scan_ctx.clone()),
        move |res| {
            let _ = tx_p3.send(res);
        },
    );
    let p3 = rx_p3
        .recv_timeout(Duration::from_secs(10))
        .unwrap()
        .unwrap();
    let matched_snap = ctrl.apply_inspect_result(p3, true);
    assert!(matched_snap.has_located_match);
    assert_eq!(matched_snap.located_app_name, "Installed Suite");
    assert_eq!(matched_snap.located_app_index, Some(0));
    let instr = ctrl
        .located_locate_instruction()
        .expect("应返回已命中软件定位指令");
    assert_eq!(instr.key_name, "InstalledSuite");

    // D. 未命中拖放引导预填 + 全链路扫描 + 勾选控制 + 隔离清理 + 100% 撤销还原
    let prompt = match dispatch_locate_path(&exe_path, &apps) {
        DropLocateAction::PromptForceClean(p) => p,
        other => panic!("预期 PromptForceClean，实际：{other:?}"),
    };
    let drop_snap = ctrl.open_from_drop_prompt(&prompt);
    assert!(drop_snap.from_drop_not_found);
    assert_eq!(drop_snap.drop_guidance_text, FORCE_CLEAN_NOT_FOUND_PROMPT);
    assert_eq!(drop_snap.target_path_input, exe_path.display().to_string());

    let analyzing = ctrl.mark_analyzing(&drop_snap.target_path_input, false);
    assert!(analyzing.is_analyzing);

    let (tx_scan, rx_scan) = mpsc::channel();
    spawn_force_clean_inspect_task(
        exe_path.clone(),
        apps.clone(),
        false,
        Some(scan_ctx),
        move |res| {
            let _ = tx_scan.send(res);
        },
    );
    let scan_res = rx_scan
        .recv_timeout(Duration::from_secs(10))
        .expect("后台扫描应在超时前完成")
        .expect("ScanContext 已提供");
    let after_scan = ctrl.apply_inspect_result(scan_res, false);
    assert!(!after_scan.is_analyzing);
    assert!(!after_scan.precheck_blocked);
    assert!(after_scan.has_scan_result);
    assert!(after_scan.preview.has_preview);
    assert_eq!(after_scan.preview.app_name, "TurboNote");
    assert_eq!(after_scan.preview.publisher, "NoteForge Labs");
    assert_eq!(after_scan.preview.version, "2.0.5.1");
    assert!(after_scan.high_count >= 2);
    assert!(after_scan.selected_count >= 2);

    // 验证分组全不选 / 单项切换 / 展示开关 / 删除模式切换
    assert_eq!(ctrl.select_group(0, false).selected_count, 0);
    assert!(ctrl.select_group(0, true).selected_count >= 2);
    let first_id = ctrl.snapshot().leftover_rows[0].id.clone();
    assert!(!ctrl.toggle_item(&first_id).leftover_rows[0].checked);
    assert!(ctrl.toggle_item(&first_id).leftover_rows[0].checked);
    assert!(ctrl.set_show_low_confidence(true).show_low_confidence);
    assert!(!ctrl.set_show_low_confidence(false).show_low_confidence);
    assert_eq!(ctrl.delete_mode(), DeleteMode::Quarantine);
    assert!(ctrl.set_use_recycle_bin(true).use_recycle_bin);
    assert_eq!(ctrl.delete_mode(), DeleteMode::RecycleBin);
    assert!(!ctrl.set_use_recycle_bin(false).use_recycle_bin);

    // 通过后台执行器完成事务隔离清理，再由控制器回写结果
    let (app, evaluated, selected_ids, delete_mode) =
        ctrl.build_cleanup_payload().expect("应当产出有效清理载荷");
    assert_eq!(delete_mode, DeleteMode::Quarantine);
    assert!(ctrl.mark_cleaning().is_cleaning);

    let (tx_clean, rx_clean) = mpsc::channel();
    spawn_force_clean_cleanup_task(
        app,
        evaluated,
        selected_ids,
        CleanupOptions {
            delete_mode,
            quarantine_root: Some(q_root.clone()),
            ..Default::default()
        },
        None,
        move |res| {
            let _ = tx_clean.send(res);
        },
    );
    let exec_res = rx_clean
        .recv_timeout(Duration::from_secs(10))
        .expect("后台清理应在超时前完成");
    let after_clean = ctrl.apply_cleanup_result(exec_res);
    assert!(after_clean.has_cleanup_result);
    assert!(!ctrl.active_tx_id().is_empty());
    assert_eq!(after_clean.tx_id, ctrl.active_tx_id());
    assert!(!exe_path.exists());
    assert!(!lnk.exists());

    // 100% 撤销还原
    let restore = restore_all_in(
        &q_root,
        ctrl.active_tx_id(),
        &RestoreOptions {
            quarantine_root: Some(q_root.clone()),
            ..Default::default()
        },
        None,
    )
    .unwrap();
    assert_eq!(restore.failed_count, 0);
    assert!(exe_path.is_file());
    assert!(lnk.is_file());

    let closed = ctrl.close();
    assert!(!closed.dialog_open);
}

#[test]
fn win32_enum_thread_windows_and_subclass_lifecycle_work_safely() {
    let class_name = w!("STATIC");
    let window_title = w!("AntigravityDropSubclassHost");

    // SAFETY: 在当前测试线程创建一个不可见顶层 `STATIC` 窗口用于验证 `EnumThreadWindows` + `SetWindowSubclass`；
    // 窗口使用完后通过 `DestroyWindow` 销毁并触发 `WM_NCDESTROY` 自动回收子类状态。
    let hwnd = unsafe {
        CreateWindowExW(
            WINDOW_EX_STYLE(0),
            class_name,
            window_title,
            WS_OVERLAPPED,
            0,
            0,
            100,
            100,
            None,
            Some(HMENU::default()),
            None,
            None,
        )
        .expect("CreateWindowExW 应当成功")
    };

    let found = find_main_window_on_current_thread();
    assert!(found.is_some());

    let dropped_batches: Arc<Mutex<Vec<Vec<PathBuf>>>> = Arc::new(Mutex::new(Vec::new()));
    let batches_ref = Arc::clone(&dropped_batches);
    let reg = install_drop_files_subclass(hwnd, move |paths| {
        if let Ok(mut guard) = batches_ref.lock() {
            guard.push(paths);
        }
    })
    .expect("SetWindowSubclass 注册拖放子类应当成功");

    assert_eq!(reg.hwnd_raw(), hwnd.0 as isize);
    assert!(reg.is_active());

    // 校验同线程自动定位挂载入口与显式卸载安全
    let reg_auto = install_drop_files_on_current_thread(|_| {})
        .expect("当前线程存在测试窗口，自动绑定拖放应当成功");
    assert!(reg_auto.is_active());
    drop(reg_auto);

    // 验证普通 Win32 消息通过 `DefSubclassProc` 正常透传
    // SAFETY: 向当前线程有效测试窗口投递无害 `WM_NULL` 验证子类透传链路。
    let _ = unsafe { SendMessageW(hwnd, WM_NULL, Some(WPARAM(0)), Some(LPARAM(0))) };
    assert!(reg.is_active());

    // 销毁窗口触发 `WM_NCDESTROY`，自动卸除子类并释放状态指针，之后 `reg.drop` 应安全幂等不重复释放
    // SAFETY: `hwnd` 由本测试独占创建且仍存活。
    unsafe {
        let _ = DestroyWindow(hwnd);
    }
    assert!(!reg.is_active());
    drop(reg);
}
