//! 注册表残留扫描器（严格只读，带深度与数量上限）。
//!
//! 扫描范围（覆盖 `HKCU` 与 `HKLM` 64/32 位视图）：
//! - `Software\<Publisher>\<App>` 与 `Software\<App>`
//! - 目标软件自身的 `Uninstall\<key_name>` 子键
//! - `...\CurrentVersion\App Paths\<exe>`
//! - `...\CurrentVersion\Run` 与 `RunOnce`（值引用安装目录或命中主程序）
//!
//! 本任务明确**不扫描** `HKCR\CLSID` 等巨大子树：
// TODO(P2-2): 扩展至 HKCR\CLSID / TypeLib / Interface 等全链路注册表扫描（PLAN.md 3.1）

use std::path::Path;

use windows::Win32::Foundation::ERROR_ACCESS_DENIED;
use windows_registry::{CURRENT_USER, Key, LOCAL_MACHINE, USERS};

use crate::ipc::protocol::{RegistryHive, RegistryView};
use crate::model::{Evidence, InstalledApp, LeftoverItem, LeftoverKind, LeftoverLocation, Scope};
use crate::uninstall::{expand_env, split_command};

use super::{
    MatchTerms, RegistryRootOverride, ScanContext, is_generic_exe_name, is_path_equal_or_under,
    is_unsafe_substring_anchor, make_leftover_item, match_name_against_terms, normalize_path,
    text_references_dir,
};

/// `Software` 子树最大扫描深度（第 1 层 `<App>` / `<Publisher>`，第 2 层 `<Publisher>\<App>`）。
#[allow(dead_code)]
const MAX_SOFTWARE_SCAN_DEPTH: usize = 2;

/// 单层注册表子键最大枚举数量，防止异常注册表节点拖慢扫描。
const MAX_SUBKEYS_PER_KEY: usize = 2_000;

/// 单个注册表键内最多读取的值数量。
const MAX_VALUES_PER_KEY: usize = 500;

/// 单次注册表残留扫描最多产出的条目上限。
const MAX_TOTAL_REG_ITEMS: usize = 500;

/// 单次注册表残留扫描输出。
#[derive(Debug, Default)]
pub(crate) struct RegistryScanOutput {
    pub items: Vec<LeftoverItem>,
    pub skipped_reasons: Vec<String>,
}

/// 扫描目标软件在注册表中的候选残留键与值。
pub(crate) fn scan_registry(
    app: &InstalledApp,
    terms: &MatchTerms,
    ctx: &ScanContext,
) -> RegistryScanOutput {
    let mut items = Vec::new();
    let mut skipped_reasons = Vec::new();

    let roots = match &ctx.registry_roots_override {
        Some(custom) => custom.clone(),
        None => default_registry_roots(),
    };

    for root in roots {
        if items.len() >= MAX_TOTAL_REG_ITEMS {
            skipped_reasons.push("注册表候选条目达到扫描上限，已提前截断".to_owned());
            break;
        }

        scan_software_tree(app, terms, ctx, &root, &mut items, &mut skipped_reasons);
        if items.len() >= MAX_TOTAL_REG_ITEMS {
            continue;
        }
        scan_uninstall_self(app, ctx, &root, &mut items, &mut skipped_reasons);
        if items.len() >= MAX_TOTAL_REG_ITEMS {
            continue;
        }
        scan_app_paths(terms, ctx, &root, &mut items, &mut skipped_reasons);
        if items.len() >= MAX_TOTAL_REG_ITEMS {
            continue;
        }
        scan_run_keys(terms, ctx, &root, &mut items, &mut skipped_reasons);
    }

    items.truncate(MAX_TOTAL_REG_ITEMS);

    RegistryScanOutput {
        items,
        skipped_reasons,
    }
}

fn default_registry_roots() -> Vec<RegistryRootOverride> {
    let run_bases = vec![
        r"SOFTWARE\Microsoft\Windows\CurrentVersion\Run".to_owned(),
        r"SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce".to_owned(),
    ];
    let uninstall_base = r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall".to_owned();
    let app_paths_base = r"SOFTWARE\Microsoft\Windows\CurrentVersion\App Paths".to_owned();

    vec![
        RegistryRootOverride {
            hive: RegistryHive::Hkcu,
            view: RegistryView::Default,
            physical_hive: RegistryHive::Hkcu,
            software_base: "SOFTWARE".to_owned(),
            uninstall_base: uninstall_base.clone(),
            app_paths_base: app_paths_base.clone(),
            run_bases: run_bases.clone(),
        },
        RegistryRootOverride {
            hive: RegistryHive::Hklm,
            view: RegistryView::Native64,
            physical_hive: RegistryHive::Hklm,
            software_base: "SOFTWARE".to_owned(),
            uninstall_base: uninstall_base.clone(),
            app_paths_base: app_paths_base.clone(),
            run_bases: run_bases.clone(),
        },
        RegistryRootOverride {
            hive: RegistryHive::Hklm,
            view: RegistryView::Wow6432,
            physical_hive: RegistryHive::Hklm,
            software_base: "SOFTWARE".to_owned(),
            uninstall_base,
            app_paths_base,
            run_bases,
        },
    ]
}

fn open_read_key(
    ctx: &ScanContext,
    root: &RegistryRootOverride,
    sub_path: &str,
) -> windows_registry::Result<Key> {
    let clean_sub = sub_path.trim_matches('\\');
    match root.physical_hive {
        RegistryHive::Hklm => {
            let mut opts = LOCAL_MACHINE.options();
            opts.read();
            apply_view(&mut opts, root.view);
            opts.open(clean_sub)
        }
        RegistryHive::Hkcu => {
            if ctx.is_elevated && !ctx.user_ctx.user_sid.trim().is_empty() {
                let user_sub = format!("{}\\{clean_sub}", ctx.user_ctx.user_sid.trim());
                let mut opts = USERS.options();
                opts.read();
                apply_view(&mut opts, root.view);
                if let Ok(key) = opts.open(&user_sub) {
                    return Ok(key);
                }
            }
            let mut opts = CURRENT_USER.options();
            opts.read();
            apply_view(&mut opts, root.view);
            opts.open(clean_sub)
        }
    }
}

fn apply_view(opts: &mut windows_registry::OpenOptions<'_>, view: RegistryView) {
    match view {
        RegistryView::Native64 => {
            opts.wow64_64();
        }
        RegistryView::Wow6432 => {
            opts.wow64_32();
        }
        RegistryView::Default => {}
    }
}

fn scan_software_tree(
    app: &InstalledApp,
    terms: &MatchTerms,
    ctx: &ScanContext,
    root: &RegistryRootOverride,
    items: &mut Vec<LeftoverItem>,
    skipped: &mut Vec<String>,
) {
    let software_base = root.software_base.trim_matches('\\');
    if software_base.is_empty() {
        return;
    }

    let sw_key = match open_read_key(ctx, root, software_base) {
        Ok(k) => k,
        Err(err) => {
            if err.code() == ERROR_ACCESS_DENIED.to_hresult() {
                skipped.push(format!("无权读取注册表键：{software_base}"));
            }
            return;
        }
    };

    let Ok(key_iter) = sw_key.keys() else {
        return;
    };

    for l1_name in key_iter.take(MAX_SUBKEYS_PER_KEY) {
        if items.len() >= MAX_TOTAL_REG_ITEMS {
            break;
        }
        let l1_lower = l1_name.to_ascii_lowercase();
        if matches!(
            l1_lower.as_str(),
            "classes" | "wow6432node" | "policies" | "registeredapplications" | "clients"
        ) {
            continue;
        }

        let l1_path = format!(r"{software_base}\{l1_name}");

        // 对 `Software\Microsoft` 只在第 2 层做非系统核心子键的名称匹配（例如 `Edge`），绝不报告 `Microsoft` 本身。
        if l1_lower == "microsoft" {
            if should_peek_microsoft_subkeys(app, terms) {
                scan_microsoft_layer2(terms, ctx, root, &l1_path, items);
            }
            continue;
        }

        let hit1 = match_name_against_terms(&l1_name, terms);
        let mut l1_ev = Vec::new();
        if let Some(term) = hit1.app_term {
            l1_ev.push(Evidence::NameMatchesAppName { matched_term: term });
        }
        if let Some(exe) = hit1.exe_name {
            l1_ev.push(Evidence::ExecutableNameMatch { exe_name: exe });
        }

        if !l1_ev.is_empty() {
            if let Some(pub_term) = hit1.publisher_term {
                l1_ev.push(Evidence::NameMatchesPublisher {
                    matched_term: pub_term,
                });
            }
            items.push(make_leftover_item(
                LeftoverKind::RegKey,
                LeftoverLocation::Registry {
                    hive: root.hive,
                    view: root.view,
                    key_path: l1_path,
                    value_name: None,
                },
                0,
                l1_ev,
            ));
            continue;
        }

        // 第 1 层命中发布者（如 `Software\Tencent`），继续检查第 2 层 `Software\<Publisher>\<App>`。
        if let Some(pub_term) = hit1.publisher_term {
            let Ok(pub_key) = open_read_key(ctx, root, &l1_path) else {
                continue;
            };
            let mut found_l2 = false;

            if let Ok(sub_iter) = pub_key.keys() {
                for l2_name in sub_iter.take(MAX_SUBKEYS_PER_KEY) {
                    if items.len() >= MAX_TOTAL_REG_ITEMS {
                        break;
                    }
                    let l2_path = format!(r"{l1_path}\{l2_name}");
                    let hit2 = match_name_against_terms(&l2_name, terms);

                    let mut l2_ev = Vec::new();
                    if let Some(term) = hit2.app_term {
                        l2_ev.push(Evidence::NameMatchesAppName { matched_term: term });
                    }
                    if let Some(exe) = hit2.exe_name {
                        l2_ev.push(Evidence::ExecutableNameMatch { exe_name: exe });
                    }

                    // 同时核验第 2 层键下的字符串值是否引用 InstallLocation
                    if let Ok(l2_key) = open_read_key(ctx, root, &l2_path)
                        && let Some(val_name) = find_value_referencing_install_dir(&l2_key, terms)
                    {
                        l2_ev.push(Evidence::ValueReferencesInstallDir {
                            value_name: val_name,
                        });
                    }

                    if !l2_ev.is_empty() {
                        found_l2 = true;
                        items.push(make_leftover_item(
                            LeftoverKind::RegKey,
                            LeftoverLocation::Registry {
                                hive: root.hive,
                                view: root.view,
                                key_path: l2_path,
                                value_name: None,
                            },
                            0,
                            l2_ev,
                        ));
                    }
                }
            }

            if !found_l2 && items.len() < MAX_TOTAL_REG_ITEMS {
                let mut pub_ev = vec![Evidence::NameMatchesPublisher {
                    matched_term: pub_term,
                }];
                if let Some(val_name) = find_value_referencing_install_dir(&pub_key, terms) {
                    pub_ev.push(Evidence::ValueReferencesInstallDir {
                        value_name: val_name,
                    });
                }
                items.push(make_leftover_item(
                    LeftoverKind::RegKey,
                    LeftoverLocation::Registry {
                        hive: root.hive,
                        view: root.view,
                        key_path: l1_path,
                        value_name: None,
                    },
                    0,
                    pub_ev,
                ));
            }
        }
    }
}

fn should_peek_microsoft_subkeys(app: &InstalledApp, terms: &MatchTerms) -> bool {
    if terms.app_terms.is_empty() {
        return false;
    }
    app.publisher.to_ascii_lowercase().contains("microsoft")
        || app.name.to_ascii_lowercase().starts_with("microsoft ")
}

fn scan_microsoft_layer2(
    terms: &MatchTerms,
    ctx: &ScanContext,
    root: &RegistryRootOverride,
    ms_path: &str,
    items: &mut Vec<LeftoverItem>,
) {
    let Ok(ms_key) = open_read_key(ctx, root, ms_path) else {
        return;
    };
    let Ok(sub_iter) = ms_key.keys() else {
        return;
    };

    for l2_name in sub_iter.take(MAX_SUBKEYS_PER_KEY) {
        if items.len() >= MAX_TOTAL_REG_ITEMS {
            break;
        }
        let lower = l2_name.to_ascii_lowercase();
        if matches!(
            lower.as_str(),
            "windows"
                | "windows nt"
                | ".netframework"
                | "active setup"
                | "cryptography"
                | "internet explorer"
                | "systemcertificates"
                | "tracing"
                | "updates"
                | "directdraw"
                | "direct3d"
                | "com3"
        ) {
            continue;
        }

        let hit = match_name_against_terms(&l2_name, terms);
        let mut ev = Vec::new();
        if let Some(term) = hit.app_term {
            ev.push(Evidence::NameMatchesAppName { matched_term: term });
        }
        if let Some(exe) = hit.exe_name {
            ev.push(Evidence::ExecutableNameMatch { exe_name: exe });
        }
        if !ev.is_empty() {
            items.push(make_leftover_item(
                LeftoverKind::RegKey,
                LeftoverLocation::Registry {
                    hive: root.hive,
                    view: root.view,
                    key_path: format!(r"{ms_path}\{l2_name}"),
                    value_name: None,
                },
                0,
                ev,
            ));
        }
    }
}

fn scan_uninstall_self(
    app: &InstalledApp,
    ctx: &ScanContext,
    root: &RegistryRootOverride,
    items: &mut Vec<LeftoverItem>,
    skipped: &mut Vec<String>,
) {
    let key_name = app.key_name.trim();
    if key_name.is_empty() {
        return;
    }

    if let Some(scope) = app.scope {
        let matches_scope = match scope {
            Scope::MachineX64 => {
                root.hive == RegistryHive::Hklm && root.view == RegistryView::Native64
            }
            Scope::MachineX86 => {
                root.hive == RegistryHive::Hklm && root.view == RegistryView::Wow6432
            }
            Scope::User => root.hive == RegistryHive::Hkcu,
        };
        if !matches_scope {
            return;
        }
    }

    let uninstall_base = root.uninstall_base.trim_matches('\\');
    if uninstall_base.is_empty() {
        return;
    }
    let full_sub = format!(r"{uninstall_base}\{key_name}");
    match open_read_key(ctx, root, &full_sub) {
        Ok(_) => {
            items.push(make_leftover_item(
                LeftoverKind::RegKey,
                LeftoverLocation::Registry {
                    hive: root.hive,
                    view: root.view,
                    key_path: full_sub,
                    value_name: None,
                },
                0,
                vec![Evidence::UninstallKeySelf],
            ));
        }
        Err(err) if err.code() == ERROR_ACCESS_DENIED.to_hresult() => {
            skipped.push(format!("无权读取 Uninstall 自有键：{full_sub}"));
        }
        Err(_) => {}
    }
}

fn scan_app_paths(
    terms: &MatchTerms,
    ctx: &ScanContext,
    root: &RegistryRootOverride,
    items: &mut Vec<LeftoverItem>,
    skipped: &mut Vec<String>,
) {
    let base = root.app_paths_base.trim_matches('\\');
    if base.is_empty() {
        return;
    }
    let ap_root = match open_read_key(ctx, root, base) {
        Ok(k) => k,
        Err(err) => {
            if err.code() == ERROR_ACCESS_DENIED.to_hresult() {
                skipped.push(format!("无权读取 App Paths：{base}"));
            }
            return;
        }
    };

    let Ok(sub_iter) = ap_root.keys() else {
        return;
    };

    for sub_name in sub_iter.take(MAX_SUBKEYS_PER_KEY) {
        if items.len() >= MAX_TOTAL_REG_ITEMS {
            break;
        }
        let sub_lower = sub_name.to_ascii_lowercase();
        let full_sub = format!(r"{base}\{sub_name}");

        let exe_match = terms
            .exe_names
            .iter()
            .any(|e| e.eq_ignore_ascii_case(&sub_name));
        let stem = Path::new(&sub_name)
            .file_stem()
            .and_then(|s| s.to_str())
            .unwrap_or(&sub_name);
        let stem_hit = if !is_generic_exe_name(&sub_lower) {
            match_name_against_terms(stem, terms)
        } else {
            super::NameMatchHit::default()
        };

        let Ok(sub_key) = open_read_key(ctx, root, &full_sub) else {
            continue;
        };

        let default_val = sub_key.get_string("").ok().unwrap_or_default();
        let path_val = sub_key.get_string("Path").ok().unwrap_or_default();

        let mut ev = Vec::new();
        if let Some(ref install_dir) = terms.normalized_install_location
            && !is_unsafe_substring_anchor(install_dir)
        {
            if !default_val.is_empty() && text_references_dir(&default_val, install_dir) {
                ev.push(Evidence::ValueReferencesInstallDir {
                    value_name: String::new(),
                });
            } else if !path_val.is_empty() && text_references_dir(&path_val, install_dir) {
                ev.push(Evidence::ValueReferencesInstallDir {
                    value_name: "Path".to_owned(),
                });
            }
        }

        if exe_match || stem_hit.app_term.is_some() {
            // 若默认可执行文件路径仍存在于其它目录中，避免误命中同名同系列其它安装实例。
            let points_to_other_existing =
                if let Some(ref install_dir) = terms.normalized_install_location {
                    normalize_path(&default_val)
                        .is_some_and(|p| p.exists() && !is_path_equal_or_under(&p, install_dir))
                } else {
                    false
                };

            if !points_to_other_existing {
                if exe_match {
                    ev.push(Evidence::ExecutableNameMatch {
                        exe_name: sub_name.clone(),
                    });
                }
                if let Some(term) = stem_hit.app_term
                    && !ev
                        .iter()
                        .any(|e| matches!(e, Evidence::NameMatchesAppName { .. }))
                {
                    ev.push(Evidence::NameMatchesAppName { matched_term: term });
                }
            }
        }

        if !ev.is_empty() {
            items.push(make_leftover_item(
                LeftoverKind::RegKey,
                LeftoverLocation::Registry {
                    hive: root.hive,
                    view: root.view,
                    key_path: full_sub,
                    value_name: None,
                },
                0,
                ev,
            ));
        }
    }
}

fn scan_run_keys(
    terms: &MatchTerms,
    ctx: &ScanContext,
    root: &RegistryRootOverride,
    items: &mut Vec<LeftoverItem>,
    skipped: &mut Vec<String>,
) {
    for run_base in &root.run_bases {
        if items.len() >= MAX_TOTAL_REG_ITEMS {
            break;
        }
        let clean_run = run_base.trim_matches('\\');
        if clean_run.is_empty() {
            continue;
        }
        let run_key = match open_read_key(ctx, root, clean_run) {
            Ok(k) => k,
            Err(err) => {
                if err.code() == ERROR_ACCESS_DENIED.to_hresult() {
                    skipped.push(format!("无权读取自启动注册表键：{clean_run}"));
                }
                continue;
            }
        };

        let Ok(val_iter) = run_key.values() else {
            continue;
        };

        for (val_name, val_data) in val_iter.take(MAX_VALUES_PER_KEY) {
            if items.len() >= MAX_TOTAL_REG_ITEMS {
                break;
            }
            let Ok(raw_cmd) = String::try_from(val_data) else {
                continue;
            };
            let trimmed_cmd = raw_cmd.trim();
            if trimmed_cmd.is_empty() {
                continue;
            }

            let mut ev = Vec::new();
            if let Some(ref install_dir) = terms.normalized_install_location
                && text_references_dir(trimmed_cmd, install_dir)
            {
                ev.push(Evidence::ValueReferencesInstallDir {
                    value_name: val_name.clone(),
                });
            }

            let expanded = expand_env(trimmed_cmd);
            let (exe_raw, _params) = split_command(&expanded);
            let exe_clean = exe_raw.trim().trim_matches('"').trim();
            if let Some(exe_name) = Path::new(exe_clean).file_name().and_then(|n| n.to_str()) {
                let exe_lower = exe_name.to_ascii_lowercase();
                if !is_generic_exe_name(&exe_lower)
                    && terms
                        .exe_names
                        .iter()
                        .any(|e| e.eq_ignore_ascii_case(exe_name))
                {
                    let points_to_other_existing = if let Some(ref install_dir) =
                        terms.normalized_install_location
                    {
                        normalize_path(exe_clean)
                            .is_some_and(|p| p.exists() && !is_path_equal_or_under(&p, install_dir))
                    } else {
                        false
                    };
                    if !points_to_other_existing {
                        ev.push(Evidence::ExecutableNameMatch {
                            exe_name: exe_name.to_owned(),
                        });
                    }
                }
            }

            if !ev.is_empty() {
                items.push(make_leftover_item(
                    LeftoverKind::RegValue,
                    LeftoverLocation::Registry {
                        hive: root.hive,
                        view: root.view,
                        key_path: clean_run.to_owned(),
                        value_name: Some(val_name),
                    },
                    0,
                    ev,
                ));
            }
        }
    }
}

fn find_value_referencing_install_dir(key: &Key, terms: &MatchTerms) -> Option<String> {
    let install_dir = terms.normalized_install_location.as_ref()?;
    if is_unsafe_substring_anchor(install_dir) {
        return None;
    }
    let val_iter = key.values().ok()?;
    for (val_name, val_data) in val_iter.take(MAX_VALUES_PER_KEY) {
        let Ok(raw_s) = String::try_from(val_data) else {
            continue;
        };
        if text_references_dir(&raw_s, install_dir) {
            return Some(val_name);
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicU64, Ordering};
    use std::time::{SystemTime, UNIX_EPOCH};

    use super::*;
    use crate::leftovers::match_terms;

    const TEST_REG_ROOT: &str = r"Software\FastUninstallerTest";
    static SEQ: AtomicU64 = AtomicU64::new(0);

    struct RegTestGuard {
        test_id: String,
    }

    impl RegTestGuard {
        fn new(tag: &str) -> (Self, Key, String) {
            let test_id = format!(
                "p1_3_{tag}_{}_{}_{}",
                std::process::id(),
                SystemTime::now()
                    .duration_since(UNIX_EPOCH)
                    .map(|d| d.as_nanos())
                    .unwrap_or(0),
                SEQ.fetch_add(1, Ordering::Relaxed)
            );
            let root = CURRENT_USER
                .create(TEST_REG_ROOT)
                .expect("创建测试注册表根键失败");
            let case_key = root.create(&test_id).expect("创建隔离测试注册表键失败");
            let base = format!(r"{TEST_REG_ROOT}\{test_id}");
            (Self { test_id }, case_key, base)
        }
    }

    impl Drop for RegTestGuard {
        fn drop(&mut self) {
            if let Ok(root) = CURRENT_USER.options().read().write().open(TEST_REG_ROOT) {
                let _ = root.remove_tree(&self.test_id);
            }
        }
    }

    #[test]
    fn registry_scan_finds_software_uninstall_app_paths_and_run_in_hkcu_test_root() {
        let (_guard, root_key, base_path) = RegTestGuard::new("regscan");

        let sw = root_key.create("Software").unwrap();
        let vendor = sw.create("NovaVendor").unwrap();
        let vendor_app = vendor.create("NovaPad").unwrap();
        vendor_app
            .set_string("InstallDir", r"D:\Apps\NovaPad")
            .unwrap();
        // 同厂商另一软件不应误报
        let other_app = vendor.create("OtherSuite").unwrap();
        other_app.set_string("Version", "1.0").unwrap();

        // 通用停用词键不应误报
        let _noise1 = sw.create("Common").unwrap();
        let _noise2 = sw.create("Update").unwrap();
        let _noise3 = sw.create("Microsoft").unwrap();

        // 自身 Uninstall 键
        let uninst = root_key.create("Uninstall").unwrap();
        let uninst_self = uninst.create("NovaPad_is1").unwrap();
        uninst_self
            .set_string("DisplayName", "NovaPad 3.2.1")
            .unwrap();

        // App Paths
        let ap = root_key.create("AppPaths").unwrap();
        let ap_exe = ap.create("novapad.exe").unwrap();
        ap_exe
            .set_string("", r"D:\Apps\NovaPad\novapad.exe")
            .unwrap();
        ap_exe.set_string("Path", r"D:\Apps\NovaPad").unwrap();
        let ap_other = ap.create("other.exe").unwrap();
        ap_other.set_string("", r"D:\Apps\Other\other.exe").unwrap();

        // Run & RunOnce
        let run = root_key.create("Run").unwrap();
        run.set_string("NovaPadTray", r#""D:\Apps\NovaPad\novapad.exe" --tray"#)
            .unwrap();
        run.set_string("UnrelatedApp", r#""D:\Apps\NovaPad2\other.exe""#)
            .unwrap();

        let run_once = root_key.create("RunOnce").unwrap();
        run_once
            .set_string("NovaPadCleanup", r#"cmd.exe /c echo "D:\Apps\NovaPad""#)
            .unwrap();

        let app = InstalledApp {
            key_name: "NovaPad_is1".into(),
            scope: Some(Scope::User),
            name: "NovaPad 3.2.1 (x64)".into(),
            publisher: "NovaVendor Ltd.".into(),
            install_location: r"D:\Apps\NovaPad".into(),
            display_icon: r"D:\Apps\NovaPad\novapad.exe,0".into(),
            uninstall_string: r#""D:\Apps\NovaPad\unins000.exe""#.into(),
            ..Default::default()
        };
        let terms = match_terms(&app);

        let mut ctx = ScanContext::empty_for_test();
        ctx.registry_roots_override = Some(vec![RegistryRootOverride {
            hive: RegistryHive::Hkcu,
            view: RegistryView::Default,
            physical_hive: RegistryHive::Hkcu,
            software_base: format!(r"{base_path}\Software"),
            uninstall_base: format!(r"{base_path}\Uninstall"),
            app_paths_base: format!(r"{base_path}\AppPaths"),
            run_bases: vec![format!(r"{base_path}\Run"), format!(r"{base_path}\RunOnce")],
        }]);

        let out = scan_registry(&app, &terms, &ctx);
        assert!(out.skipped_reasons.is_empty(), "{:?}", out.skipped_reasons);

        let displays: Vec<String> = out
            .items
            .iter()
            .map(|i| i.location.display_path())
            .collect();

        assert_eq!(
            out.items.len(),
            5,
            "应精准命中 Software\\NovaVendor\\NovaPad、Uninstall、AppPaths、Run、RunOnce：{displays:?}"
        );

        assert!(out.items.iter().any(|i| matches!(
            &i.location,
            LeftoverLocation::Registry { key_path, value_name: None, .. }
            if key_path.ends_with(r"Software\NovaVendor\NovaPad")
        )));
        assert!(out.items.iter().any(|i| matches!(
            &i.location,
            LeftoverLocation::Registry { key_path, value_name: None, .. }
            if key_path.ends_with(r"Uninstall\NovaPad_is1")
                && i.evidence.contains(&Evidence::UninstallKeySelf)
        )));
        assert!(out.items.iter().any(|i| matches!(
            &i.location,
            LeftoverLocation::Registry { key_path, value_name: None, .. }
            if key_path.ends_with(r"AppPaths\novapad.exe")
        )));
        assert!(
            out.items.iter().any(|i| matches!(
                &i.location,
                LeftoverLocation::Registry { value_name: Some(v), .. }
                if v == "NovaPadTray"
                    && i.kind == LeftoverKind::RegValue
                    && i.evidence.iter().any(|e| matches!(e, Evidence::ValueReferencesInstallDir { .. }))
            ))
        );
        assert!(out.items.iter().any(|i| matches!(
            &i.location,
            LeftoverLocation::Registry { value_name: Some(v), .. }
            if v == "NovaPadCleanup" && i.kind == LeftoverKind::RegValue
        )));

        // 确认 NovaPad2 前缀旁路干扰项与通用停用词键均未命中
        assert!(!displays.iter().any(|d| d.contains("UnrelatedApp")));
        assert!(!displays.iter().any(|d| d.contains("Common")));
        assert!(!displays.iter().any(|d| d.contains("OtherSuite")));
    }
}
