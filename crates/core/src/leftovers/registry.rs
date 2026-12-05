//! 注册表残留扫描器（严格只读，带深度与数量上限）。
//!
//! 扫描范围（覆盖 `HKCU` 与 `HKLM` 64/32 位视图）：
//! - `Software\<Publisher>\<App>` 与 `Software\<App>`
//! - 目标软件自身的 `Uninstall\<key_name>` 子键
//! - `...\CurrentVersion\App Paths\<exe>`
//! - `...\CurrentVersion\Run` 与 `RunOnce`（值引用安装目录或命中主程序）
//! - 文件关联（`.ext` 默认值、`ProgID`、`OpenWithProgids`、`Explorer\FileExts`、`RegisteredApplications`）— 铁律：绝不删除 `HKCR\.ext` 整键
//! - Explorer 右键菜单（`*\shell`、`Directory\shell`、`Directory\Background\shell`、`Drive\shell`、`shellex\ContextMenuHandlers`）
//! - COM 注册对象（`CLSID`、`TypeLib`、`Interface`，使用 `rayon` + `RegGetValueW` 高性能只读扫描）
//! - MSI 深度残留（`Installer\Products` / `Features` / `UpgradeCodes` / `Folders` / `UserData`，仅在确认属对应产品 GUID 且卸载后仍残留时产出）
//! - `SharedDLLs` 引用计数（`<= 1` 且文件缺失或位于独占目录时删值；`> 1` 时生成 `SharedDllDecrement` 安全减一）
//! - `MUICache` 与 `AppCompatFlags\Compatibility Assistant\Store` / `Layers` 系统痕迹

use std::collections::HashSet;
use std::path::{Path, PathBuf};

use rayon::prelude::*;
use windows::Win32::Foundation::{
    ERROR_ACCESS_DENIED, ERROR_MORE_DATA, ERROR_SUCCESS, WIN32_ERROR,
};
use windows::Win32::System::Registry::{
    HKEY, REG_EXPAND_SZ, REG_SZ, REG_VALUE_TYPE, RRF_NOEXPAND, RRF_RT_ANY, RegGetValueW,
};
use windows::core::{HSTRING, PCWSTR};
use windows_registry::{CURRENT_USER, Key, LOCAL_MACHINE, USERS};

use crate::ipc::protocol::{RegistryHive, RegistryView};
use crate::model::{
    AppFlags, Evidence, InstalledApp, LeftoverItem, LeftoverKind, LeftoverLocation, Scope,
};
use crate::safety::CoreWhitelist;
use crate::safety::whitelist::{is_protected_builtin_progid, is_protected_system_extension};
use crate::uninstall::{expand_env, split_command};

use super::{
    ExtendedRegistryOverride, MatchTerms, RegistryRootOverride, ScanContext, is_generic_exe_name,
    is_path_equal_or_under, is_unsafe_substring_anchor, make_leftover_item,
    match_name_against_terms, normalize_path, normalize_path_buf, text_references_dir,
};

/// `Software` 子树最大扫描深度（第 1 层 `<App>` / `<Publisher>`，第 2 层 `<Publisher>\<App>`）。
#[allow(dead_code)]
const MAX_SOFTWARE_SCAN_DEPTH: usize = 2;

/// 单层常规注册表子键最大枚举数量，防止异常注册表节点拖慢扫描。
const MAX_SUBKEYS_PER_KEY: usize = 2_000;

/// 巨大系统 Classes 子树（`CLSID` / `TypeLib` / `Interface` / `ProgID`）的最大枚举保护上限。
const MAX_CLASSES_ENUM_KEYS: usize = 100_000;

/// 单个注册表键内最多读取的值数量。
const MAX_VALUES_PER_KEY: usize = 5_000;

/// 单次 COM 扫描最多产出的条目上限。
const MAX_COM_ITEMS: usize = 500;

/// 单次注册表残留扫描最多产出的条目上限。
const MAX_TOTAL_REG_ITEMS: usize = 1_500;

/// 跨线程只读共享 `HKEY` 包装，专用于 `rayon` 并行调用 `RegGetValueW`。
struct ReadOnlyHkey(HKEY);

// SAFETY: 仅在对应父 `Key` 存活期间用于并发只读调用 `RegGetValueW`，不关闭句柄也不修改任何注册表数据。
unsafe impl Send for ReadOnlyHkey {}
// SAFETY: Win32 `RegGetValueW` 对只读 `HKEY` 线程安全，本结构只暴露只读句柄值。
unsafe impl Sync for ReadOnlyHkey {}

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

    for root in &roots {
        if items.len() >= MAX_TOTAL_REG_ITEMS {
            skipped_reasons.push("注册表候选条目达到扫描上限，已提前截断".to_owned());
            break;
        }

        scan_software_tree(app, terms, ctx, root, &mut items, &mut skipped_reasons);
        if items.len() >= MAX_TOTAL_REG_ITEMS {
            continue;
        }
        scan_uninstall_self(app, ctx, root, &mut items, &mut skipped_reasons);
        if items.len() >= MAX_TOTAL_REG_ITEMS {
            continue;
        }
        scan_app_paths(terms, ctx, root, &mut items, &mut skipped_reasons);
        if items.len() >= MAX_TOTAL_REG_ITEMS {
            continue;
        }
        scan_run_keys(terms, ctx, root, &mut items, &mut skipped_reasons);
    }

    // 扩展注册表扫描：文件关联 / 右键菜单 / MSI / SharedDLLs / MUICache / COM 对象
    let ext_roots = match &ctx.extended_registry_override {
        Some(custom) => custom.clone(),
        None if ctx.registry_roots_override.is_none() && ctx.scan_system_objects => {
            default_extended_registry_roots()
        }
        None => Vec::new(),
    };

    if !ext_roots.is_empty() && items.len() < MAX_TOTAL_REG_ITEMS {
        scan_extended_registry_roots(
            app,
            terms,
            ctx,
            &ext_roots,
            &mut items,
            &mut skipped_reasons,
        );
    }

    items.truncate(MAX_TOTAL_REG_ITEMS);

    RegistryScanOutput {
        items,
        skipped_reasons,
    }
}

/// 将标准 `{XXXXXXXX-XXXX-XXXX-XXXX-XXXXXXXXXXXX}` GUID 转换为 32 字符 Windows Installer Packed GUID。
pub fn standard_guid_to_packed(guid: &str) -> Option<String> {
    let trimmed = guid.trim();
    let inner = trimmed.strip_prefix('{')?.strip_suffix('}')?;
    let parts: Vec<&str> = inner.split('-').collect();
    if parts.len() != 5 {
        return None;
    }
    let expected_lens = [8, 4, 4, 4, 12];
    for (part, &len) in parts.iter().zip(&expected_lens) {
        if part.len() != len || !part.bytes().all(|b| b.is_ascii_hexdigit()) {
            return None;
        }
    }

    let g1 = parts[0].to_ascii_uppercase();
    let g2 = parts[1].to_ascii_uppercase();
    let g3 = parts[2].to_ascii_uppercase();
    let g4 = parts[3].to_ascii_uppercase();
    let g5 = parts[4].to_ascii_uppercase();

    let mut out = String::with_capacity(32);
    out.extend(g1.chars().rev());
    out.extend(g2.chars().rev());
    out.extend(g3.chars().rev());
    push_byte_swapped_pairs(&g4, &mut out);
    push_byte_swapped_pairs(&g5, &mut out);
    Some(out)
}

/// 将 32 字符 Windows Installer Packed GUID 还原为标准 `{XXXXXXXX-XXXX-XXXX-XXXX-XXXXXXXXXXXX}`。
pub fn packed_guid_to_standard(packed: &str) -> Option<String> {
    let trimmed = packed.trim();
    if trimmed.len() != 32 || !trimmed.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    let upper = trimmed.to_ascii_uppercase();
    let g1: String = upper[0..8].chars().rev().collect();
    let g2: String = upper[8..12].chars().rev().collect();
    let g3: String = upper[12..16].chars().rev().collect();
    let mut g4 = String::with_capacity(4);
    push_byte_swapped_pairs(&upper[16..20], &mut g4);
    let mut g5 = String::with_capacity(12);
    push_byte_swapped_pairs(&upper[20..32], &mut g5);
    Some(format!("{{{g1}-{g2}-{g3}-{g4}-{g5}}}"))
}

fn push_byte_swapped_pairs(hex: &str, out: &mut String) {
    let (chunks, _) = hex.as_bytes().as_chunks::<2>();
    for pair in chunks {
        out.push(pair[1] as char);
        out.push(pair[0] as char);
    }
}

/// 从 [`InstalledApp`] 中提取并规范化关联的 MSI 产品 `{GUID}`（若确认为 MSI 条目）。
pub fn extract_msi_product_guid(app: &InstalledApp) -> Option<String> {
    let looks_msi = app.is_msi
        || app.flags.contains(AppFlags::WINDOWS_INSTALLER)
        || app
            .uninstall_string
            .to_ascii_lowercase()
            .contains("msiexec")
        || app
            .quiet_uninstall_string
            .to_ascii_lowercase()
            .contains("msiexec")
        || app.modify_path.to_ascii_lowercase().contains("msiexec");
    if !looks_msi {
        return None;
    }
    if standard_guid_to_packed(&app.key_name).is_some() {
        return Some(app.key_name.trim().to_ascii_uppercase());
    }

    for cmd in [
        &app.uninstall_string,
        &app.quiet_uninstall_string,
        &app.modify_path,
    ] {
        if let Some(guid) = find_first_guid_in_text(cmd) {
            return Some(guid);
        }
    }
    None
}

fn find_first_guid_in_text(text: &str) -> Option<String> {
    let bytes = text.as_bytes();
    let mut i = 0;
    while i + 38 <= bytes.len() {
        if bytes[i] == b'{' && bytes[i + 37] == b'}' {
            let candidate = &text[i..i + 38];
            if standard_guid_to_packed(candidate).is_some() {
                return Some(candidate.to_ascii_uppercase());
            }
        }
        i += 1;
    }
    None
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
            // HKLM\...\App Paths 为 64/32 共享非重定向键，仅在 Native64 扫描一次避免重复产出。
            app_paths_base: String::new(),
            run_bases,
        },
    ]
}

fn default_extended_registry_roots() -> Vec<ExtendedRegistryOverride> {
    vec![
        ExtendedRegistryOverride {
            hive: RegistryHive::Hkcu,
            view: RegistryView::Default,
            physical_hive: RegistryHive::Hkcu,
            classes_bases: vec![r"SOFTWARE\Classes".to_owned()],
            file_exts_base: Some(
                r"SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\FileExts".to_owned(),
            ),
            registered_apps_base: Some(r"SOFTWARE\RegisteredApplications".to_owned()),
            shared_dlls_base: None,
            mui_cache_bases: vec![
                r"SOFTWARE\Classes\Local Settings\Software\Microsoft\Windows\Shell\MuiCache"
                    .to_owned(),
                r"SOFTWARE\Microsoft\Windows\ShellNoRoam\MUICache".to_owned(),
            ],
            app_compat_bases: vec![
                r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\AppCompatFlags\Compatibility Assistant\Store"
                    .to_owned(),
                r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\AppCompatFlags\Layers".to_owned(),
            ],
            msi_classes_installer_bases: vec![r"SOFTWARE\Microsoft\Installer".to_owned()],
            msi_userdata_base: None,
            msi_folders_base: None,
        },
        ExtendedRegistryOverride {
            hive: RegistryHive::Hklm,
            view: RegistryView::Native64,
            physical_hive: RegistryHive::Hklm,
            classes_bases: vec![
                r"SOFTWARE\Classes".to_owned(),
                r"SOFTWARE\Classes\WOW6432Node".to_owned(),
            ],
            file_exts_base: None,
            registered_apps_base: Some(r"SOFTWARE\RegisteredApplications".to_owned()),
            shared_dlls_base: Some(
                r"SOFTWARE\Microsoft\Windows\CurrentVersion\SharedDLLs".to_owned(),
            ),
            mui_cache_bases: Vec::new(),
            app_compat_bases: vec![
                r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\AppCompatFlags\Layers".to_owned(),
            ],
            msi_classes_installer_bases: vec![r"SOFTWARE\Classes\Installer".to_owned()],
            msi_userdata_base: Some(
                r"SOFTWARE\Microsoft\Windows\CurrentVersion\Installer\UserData".to_owned(),
            ),
            msi_folders_base: Some(
                r"SOFTWARE\Microsoft\Windows\CurrentVersion\Installer\Folders".to_owned(),
            ),
        },
        ExtendedRegistryOverride {
            hive: RegistryHive::Hklm,
            view: RegistryView::Wow6432,
            physical_hive: RegistryHive::Hklm,
            classes_bases: Vec::new(),
            file_exts_base: None,
            // HKLM\SOFTWARE\RegisteredApplications 为 64/32 共享键，无需在 Wow6432 重复扫描。
            registered_apps_base: None,
            shared_dlls_base: Some(
                r"SOFTWARE\Microsoft\Windows\CurrentVersion\SharedDLLs".to_owned(),
            ),
            mui_cache_bases: Vec::new(),
            app_compat_bases: Vec::new(),
            msi_classes_installer_bases: Vec::new(),
            msi_userdata_base: None,
            msi_folders_base: None,
        },
    ]
}

fn open_read_key_ex(
    ctx: &ScanContext,
    physical_hive: RegistryHive,
    view: RegistryView,
    sub_path: &str,
) -> windows_registry::Result<Key> {
    let clean_sub = sub_path.trim_matches('\\');
    match physical_hive {
        RegistryHive::Hklm => {
            let mut opts = LOCAL_MACHINE.options();
            opts.read();
            apply_view(&mut opts, view);
            opts.open(clean_sub)
        }
        RegistryHive::Hkcu => {
            if ctx.is_elevated && !ctx.user_ctx.user_sid.trim().is_empty() {
                let user_sub = format!("{}\\{clean_sub}", ctx.user_ctx.user_sid.trim());
                let mut opts = USERS.options();
                opts.read();
                apply_view(&mut opts, view);
                if let Ok(key) = opts.open(&user_sub) {
                    return Ok(key);
                }
            }
            let mut opts = CURRENT_USER.options();
            opts.read();
            apply_view(&mut opts, view);
            opts.open(clean_sub)
        }
    }
}

fn open_read_key(
    ctx: &ScanContext,
    root: &RegistryRootOverride,
    sub_path: &str,
) -> windows_registry::Result<Key> {
    open_read_key_ex(ctx, root.physical_hive, root.view, sub_path)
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

fn read_subkey_default_str_fast(parent_hkey: &ReadOnlyHkey, sub_path: &str) -> Option<String> {
    let sub_h = HSTRING::from(sub_path);
    let mut reg_type = REG_VALUE_TYPE(0);
    let mut stack_buf = [0u8; 520];
    let mut size = stack_buf.len() as u32;

    // SAFETY: `parent_hkey.0` 为存活的只读 `HKEY`，单次栈缓冲区优先读取避免堆分配。
    let err: WIN32_ERROR = unsafe {
        RegGetValueW(
            parent_hkey.0,
            &sub_h,
            PCWSTR::null(),
            RRF_RT_ANY | RRF_NOEXPAND,
            Some(&mut reg_type),
            Some(stack_buf.as_mut_ptr().cast()),
            Some(&mut size),
        )
    };

    if err == ERROR_SUCCESS {
        if reg_type != REG_SZ && reg_type != REG_EXPAND_SZ {
            return None;
        }
        return decode_reg_utf16_slice(&stack_buf[..size as usize]);
    }

    if err != ERROR_MORE_DATA || size == 0 || size > 16_384 {
        return None;
    }
    if reg_type != REG_SZ && reg_type != REG_EXPAND_SZ {
        return None;
    }

    let mut heap_buf = vec![0u8; size as usize];
    let mut actual = size;
    // SAFETY: 按首次返回所需长度扩容后再次读取。
    let err2: WIN32_ERROR = unsafe {
        RegGetValueW(
            parent_hkey.0,
            &sub_h,
            PCWSTR::null(),
            RRF_RT_ANY | RRF_NOEXPAND,
            Some(&mut reg_type),
            Some(heap_buf.as_mut_ptr().cast()),
            Some(&mut actual),
        )
    };
    if err2 != ERROR_SUCCESS {
        return None;
    }
    decode_reg_utf16_slice(&heap_buf[..actual as usize])
}

fn decode_reg_utf16_slice(bytes: &[u8]) -> Option<String> {
    if bytes.is_empty() {
        return None;
    }
    let (chunks, _) = bytes.as_chunks::<2>();
    let units: Vec<u16> = chunks.iter().map(|c| u16::from_le_bytes(*c)).collect();
    let end = units.iter().position(|&u| u == 0).unwrap_or(units.len());
    let text = String::from_utf16_lossy(&units[..end]);
    let trimmed = text.trim();
    if trimmed.is_empty() {
        None
    } else {
        Some(trimmed.to_owned())
    }
}

fn scan_extended_registry_roots(
    app: &InstalledApp,
    terms: &MatchTerms,
    ctx: &ScanContext,
    ext_roots: &[ExtendedRegistryOverride],
    items: &mut Vec<LeftoverItem>,
    skipped: &mut Vec<String>,
) {
    let install_dir = terms
        .normalized_install_location
        .as_deref()
        .filter(|d| !is_unsafe_substring_anchor(d));

    // 1. 跨视图收集 ProgID 与文件关联（铁律：绝不删除 `.ext` 整键，只删引用值或独占 ProgID 键）
    let matched_progids = if let Some(dir) = install_dir {
        scan_file_associations(terms, dir, ctx, ext_roots, items)
    } else {
        HashSet::new()
    };

    // 2. Explorer\FileExts\.ext\OpenWithProgids 与 RegisteredApplications
    for ext_root in ext_roots {
        if items.len() >= MAX_TOTAL_REG_ITEMS {
            break;
        }
        scan_file_exts_and_registered_apps(
            terms,
            install_dir,
            &matched_progids,
            ctx,
            ext_root,
            items,
        );
    }

    // 3. 右键菜单（静态 shell 与 shellex\ContextMenuHandlers）
    if let Some(dir) = install_dir {
        for ext_root in ext_roots {
            if items.len() >= MAX_TOTAL_REG_ITEMS {
                break;
            }
            scan_context_menus(terms, dir, ctx, ext_root, ext_roots, items);
        }
    }

    // 4. SharedDLLs 引用计数（<= 1 且缺失/独占删值；> 1 改为安全减一）
    for ext_root in ext_roots {
        if items.len() >= MAX_TOTAL_REG_ITEMS {
            break;
        }
        scan_shared_dlls(terms, install_dir, ctx, ext_root, items);
    }

    // 5. MUICache & AppCompatFlags
    if let Some(dir) = install_dir {
        for ext_root in ext_roots {
            if items.len() >= MAX_TOTAL_REG_ITEMS {
                break;
            }
            scan_mui_and_compat(dir, ctx, ext_root, items);
        }
    }

    // 6. MSI 深度残留（仅在确认属于对应产品 GUID 且 MSI 卸载后仍残留时产出）
    if let Some(std_guid) = extract_msi_product_guid(app)
        && let Some(packed_guid) = standard_guid_to_packed(&std_guid)
    {
        let msi_finished =
            ctx.msi_uninstaller_finished || !is_msi_uninstall_key_present(app, &std_guid, ctx);
        if msi_finished {
            for ext_root in ext_roots {
                if items.len() >= MAX_TOTAL_REG_ITEMS {
                    break;
                }
                scan_msi_residue(&std_guid, &packed_guid, install_dir, ctx, ext_root, items);
            }
        }
    }

    // 7. COM 对象（CLSID / TypeLib / Interface）高性能并发扫描
    if let Some(dir) = install_dir {
        let com_items = scan_com_objects(dir, ctx, ext_roots, skipped);
        for item in com_items {
            if items.len() >= MAX_TOTAL_REG_ITEMS {
                break;
            }
            items.push(item);
        }
    }
}

fn is_system_classes_non_progid_key(lower: &str) -> bool {
    lower.starts_with('.')
        || matches!(
            lower,
            "*" | "clsid"
                | "typelib"
                | "interface"
                | "appid"
                | "directory"
                | "drive"
                | "folder"
                | "installer"
                | "allfilesystemobjects"
                | "systemfileassociations"
                | "applications"
                | "unknown"
                | "lnkfile"
                | "urlfile"
                | "exefile"
                | "wow6432node"
                | "directshow"
                | "media type"
                | "mediafoundation"
                | "local settings"
                | "protocols"
                | "activatableclasses"
                | "mime"
                | "component categories"
                | "licenses"
        )
}

fn scan_file_associations(
    terms: &MatchTerms,
    install_dir: &Path,
    ctx: &ScanContext,
    ext_roots: &[ExtendedRegistryOverride],
    items: &mut Vec<LeftoverItem>,
) -> HashSet<String> {
    let mut matched_progids_lower = HashSet::new();
    let mut dot_keys_per_root: Vec<(&ExtendedRegistryOverride, String, Vec<String>)> = Vec::new();

    // 第一遍：并发扫描各 Classes 根下的 ProgID 与 Applications\<exe>
    for ext_root in ext_roots {
        for classes_base in &ext_root.classes_bases {
            let clean_base = classes_base.trim_matches('\\');
            let Ok(classes_key) =
                open_read_key_ex(ctx, ext_root.physical_hive, ext_root.view, clean_base)
            else {
                continue;
            };
            let Ok(sub_iter) = classes_key.keys() else {
                continue;
            };

            let mut progid_candidates = Vec::new();
            let mut dot_keys = Vec::new();
            for sub in sub_iter.take(MAX_CLASSES_ENUM_KEYS) {
                if sub.starts_with('.') {
                    dot_keys.push(sub);
                } else if !is_system_classes_non_progid_key(&sub.to_ascii_lowercase())
                    && !is_protected_builtin_progid(&sub)
                {
                    progid_candidates.push(sub);
                }
            }

            enum ProgIdHitKind {
                WholeProgId { prog_id: String, detail: String },
                EditVerbOnly { prog_id: String, detail: String },
            }

            let h_wrap = ReadOnlyHkey(HKEY(classes_key.as_raw()));
            let progid_hits: Vec<ProgIdHitKind> = progid_candidates
                .par_iter()
                .filter_map(|prog_id| {
                    let open_cmd = read_subkey_default_str_fast(
                        &h_wrap,
                        &format!(r"{prog_id}\shell\open\command"),
                    );
                    if let Some(ref val) = open_cmd
                        && text_references_dir(val, install_dir)
                    {
                        return Some(ProgIdHitKind::WholeProgId {
                            prog_id: prog_id.clone(),
                            detail: val.clone(),
                        });
                    }

                    // 若 shell\open\command 指向其他程序（非目标安装目录），绝不可删除整个 ProgID：
                    // 仅当 shell\edit\command 指向目标目录时，只清理 shell\edit 子键，且不清除 `.ext` 默认关联。
                    if let Some(edit_val) = read_subkey_default_str_fast(
                        &h_wrap,
                        &format!(r"{prog_id}\shell\edit\command"),
                    ) && text_references_dir(&edit_val, install_dir)
                    {
                        if open_cmd.is_some() {
                            return Some(ProgIdHitKind::EditVerbOnly {
                                prog_id: prog_id.clone(),
                                detail: edit_val,
                            });
                        }
                        return Some(ProgIdHitKind::WholeProgId {
                            prog_id: prog_id.clone(),
                            detail: edit_val,
                        });
                    }

                    if open_cmd.is_none() {
                        for suffix in ["DefaultIcon", "Application"] {
                            let query_sub = format!(r"{prog_id}\{suffix}");
                            if let Some(val) = read_subkey_default_str_fast(&h_wrap, &query_sub)
                                && text_references_dir(&val, install_dir)
                            {
                                return Some(ProgIdHitKind::WholeProgId {
                                    prog_id: prog_id.clone(),
                                    detail: val,
                                });
                            }
                        }
                    }
                    None
                })
                .collect();

            for hit in progid_hits {
                if items.len() >= MAX_TOTAL_REG_ITEMS {
                    break;
                }
                match hit {
                    ProgIdHitKind::WholeProgId { prog_id, detail } => {
                        matched_progids_lower.insert(prog_id.to_ascii_lowercase());
                        items.push(make_leftover_item(
                            LeftoverKind::FileAssoc,
                            LeftoverLocation::Registry {
                                hive: ext_root.hive,
                                view: ext_root.view,
                                key_path: format!(r"{clean_base}\{prog_id}"),
                                value_name: None,
                            },
                            0,
                            vec![Evidence::FileAssocTargetsInstallDir { prog_id, detail }],
                        ));
                    }
                    ProgIdHitKind::EditVerbOnly { prog_id, detail } => {
                        items.push(make_leftover_item(
                            LeftoverKind::FileAssoc,
                            LeftoverLocation::Registry {
                                hive: ext_root.hive,
                                view: ext_root.view,
                                key_path: format!(r"{clean_base}\{prog_id}\shell\edit"),
                                value_name: None,
                            },
                            0,
                            vec![Evidence::FileAssocTargetsInstallDir {
                                prog_id: format!(r"{prog_id}\shell\edit"),
                                detail,
                            }],
                        ));
                    }
                }
            }

            // Applications\<exe>
            let apps_sub = format!(r"{clean_base}\Applications");
            if let Ok(apps_key) =
                open_read_key_ex(ctx, ext_root.physical_hive, ext_root.view, &apps_sub)
                && let Ok(app_iter) = apps_key.keys()
            {
                let app_h = ReadOnlyHkey(HKEY(apps_key.as_raw()));
                for exe_key_name in app_iter.take(MAX_SUBKEYS_PER_KEY) {
                    if items.len() >= MAX_TOTAL_REG_ITEMS {
                        break;
                    }
                    let cmd = read_subkey_default_str_fast(
                        &app_h,
                        &format!(r"{exe_key_name}\shell\open\command"),
                    );
                    if let Some(cmd_str) = cmd
                        && text_references_dir(&cmd_str, install_dir)
                    {
                        items.push(make_leftover_item(
                            LeftoverKind::FileAssoc,
                            LeftoverLocation::Registry {
                                hive: ext_root.hive,
                                view: ext_root.view,
                                key_path: format!(r"{apps_sub}\{exe_key_name}"),
                                value_name: None,
                            },
                            0,
                            vec![Evidence::FileAssocTargetsInstallDir {
                                prog_id: format!(r"Applications\{exe_key_name}"),
                                detail: cmd_str,
                            }],
                        ));
                    }
                }
            }

            if !dot_keys.is_empty() {
                dot_keys_per_root.push((ext_root, clean_base.to_owned(), dot_keys));
            }
        }
    }

    // 第二遍：检查 `.ext`（铁律：只删默认值引用或 OpenWithProgids/OpenWithList 里的目标项，绝不删 `.ext` 整键！）
    if !matched_progids_lower.is_empty() || !terms.exe_names.is_empty() {
        for (ext_root, clean_base, dot_keys) in dot_keys_per_root {
            if items.len() >= MAX_TOTAL_REG_ITEMS {
                break;
            }
            for dot_ext in dot_keys {
                if items.len() >= MAX_TOTAL_REG_ITEMS {
                    break;
                }
                let ext_path = format!(r"{clean_base}\{dot_ext}");
                let Ok(ext_key) =
                    open_read_key_ex(ctx, ext_root.physical_hive, ext_root.view, &ext_path)
                else {
                    continue;
                };

                // `.ext` (Default) 值指向本软件 ProgID -> 仅删除默认键值 `Some("")`
                // 铁律：受保护的系统关键扩展名（.exe/.bat/.cmd/.reg/.lnk/.msc/.txt 等）绝不清空默认关联！
                if !matched_progids_lower.is_empty()
                    && !is_protected_system_extension(&dot_ext)
                    && let Ok(def_prog) = ext_key.get_string("")
                {
                    let trimmed = def_prog.trim();
                    if !trimmed.is_empty()
                        && matched_progids_lower.contains(&trimmed.to_ascii_lowercase())
                    {
                        items.push(make_leftover_item(
                            LeftoverKind::FileAssoc,
                            LeftoverLocation::Registry {
                                hive: ext_root.hive,
                                view: ext_root.view,
                                key_path: ext_path.clone(),
                                value_name: Some(String::new()),
                            },
                            0,
                            vec![Evidence::FileAssocTargetsInstallDir {
                                prog_id: trimmed.to_owned(),
                                detail: format!("{dot_ext} 默认关联"),
                            }],
                        ));
                    }
                }

                // `.ext\OpenWithProgids` 值
                if !matched_progids_lower.is_empty() {
                    let owp_path = format!(r"{ext_path}\OpenWithProgids");
                    if let Ok(owp_key) =
                        open_read_key_ex(ctx, ext_root.physical_hive, ext_root.view, &owp_path)
                        && let Ok(vals) = owp_key.values()
                    {
                        for (val_name, _) in vals.take(MAX_VALUES_PER_KEY) {
                            if !val_name.is_empty()
                                && matched_progids_lower.contains(&val_name.to_ascii_lowercase())
                            {
                                items.push(make_leftover_item(
                                    LeftoverKind::FileAssoc,
                                    LeftoverLocation::Registry {
                                        hive: ext_root.hive,
                                        view: ext_root.view,
                                        key_path: owp_path.clone(),
                                        value_name: Some(val_name.clone()),
                                    },
                                    0,
                                    vec![Evidence::FileAssocTargetsInstallDir {
                                        prog_id: val_name,
                                        detail: format!(r"{dot_ext}\OpenWithProgids"),
                                    }],
                                ));
                            }
                        }
                    }
                }

                // `.ext\OpenWithList\<exe>`
                if !terms.exe_names.is_empty() {
                    let owl_path = format!(r"{ext_path}\OpenWithList");
                    if let Ok(owl_key) =
                        open_read_key_ex(ctx, ext_root.physical_hive, ext_root.view, &owl_path)
                        && let Ok(sub_iter) = owl_key.keys()
                    {
                        for exe_sub in sub_iter.take(MAX_SUBKEYS_PER_KEY) {
                            if !is_generic_exe_name(&exe_sub.to_ascii_lowercase())
                                && terms
                                    .exe_names
                                    .iter()
                                    .any(|e| e.eq_ignore_ascii_case(&exe_sub))
                            {
                                items.push(make_leftover_item(
                                    LeftoverKind::FileAssoc,
                                    LeftoverLocation::Registry {
                                        hive: ext_root.hive,
                                        view: ext_root.view,
                                        key_path: format!(r"{owl_path}\{exe_sub}"),
                                        value_name: None,
                                    },
                                    0,
                                    vec![Evidence::FileAssocTargetsInstallDir {
                                        prog_id: exe_sub,
                                        detail: format!(r"{dot_ext}\OpenWithList"),
                                    }],
                                ));
                            }
                        }
                    }
                }
            }
        }
    }

    matched_progids_lower
}

fn scan_file_exts_and_registered_apps(
    terms: &MatchTerms,
    install_dir: Option<&Path>,
    matched_progids_lower: &HashSet<String>,
    ctx: &ScanContext,
    ext_root: &ExtendedRegistryOverride,
    items: &mut Vec<LeftoverItem>,
) {
    // 1. Explorer\FileExts\.ext\OpenWithProgids
    if !matched_progids_lower.is_empty()
        && let Some(ref fe_base) = ext_root.file_exts_base
    {
        let clean_fe = fe_base.trim_matches('\\');
        if let Ok(fe_key) = open_read_key_ex(ctx, ext_root.physical_hive, ext_root.view, clean_fe)
            && let Ok(ext_iter) = fe_key.keys()
        {
            for ext_name in ext_iter.take(MAX_SUBKEYS_PER_KEY) {
                if items.len() >= MAX_TOTAL_REG_ITEMS {
                    break;
                }
                let owp_path = format!(r"{clean_fe}\{ext_name}\OpenWithProgids");
                let Ok(owp_key) =
                    open_read_key_ex(ctx, ext_root.physical_hive, ext_root.view, &owp_path)
                else {
                    continue;
                };
                if let Ok(vals) = owp_key.values() {
                    for (val_name, _) in vals.take(MAX_VALUES_PER_KEY) {
                        if !val_name.is_empty()
                            && matched_progids_lower.contains(&val_name.to_ascii_lowercase())
                        {
                            items.push(make_leftover_item(
                                LeftoverKind::FileAssoc,
                                LeftoverLocation::Registry {
                                    hive: ext_root.hive,
                                    view: ext_root.view,
                                    key_path: owp_path.clone(),
                                    value_name: Some(val_name.clone()),
                                },
                                0,
                                vec![Evidence::FileAssocTargetsInstallDir {
                                    prog_id: val_name,
                                    detail: format!(r"FileExts\{ext_name}\OpenWithProgids"),
                                }],
                            ));
                        }
                    }
                }
            }
        }
    }

    // 2. RegisteredApplications 值
    if let Some(ref ra_base) = ext_root.registered_apps_base {
        let clean_ra = ra_base.trim_matches('\\');
        if let Ok(ra_key) = open_read_key_ex(ctx, ext_root.physical_hive, ext_root.view, clean_ra)
            && let Ok(vals) = ra_key.values()
        {
            for (app_reg_name, val_data) in vals.take(MAX_VALUES_PER_KEY) {
                if items.len() >= MAX_TOTAL_REG_ITEMS {
                    break;
                }
                let Ok(cap_rel_path) = String::try_from(val_data) else {
                    continue;
                };
                let cap_clean = cap_rel_path.trim().trim_matches('\\');
                if cap_clean.is_empty() {
                    continue;
                }

                let mut matched_detail: Option<String> = None;
                if let Ok(cap_key) =
                    open_read_key_ex(ctx, ext_root.physical_hive, ext_root.view, cap_clean)
                {
                    if let Some(dir) = install_dir {
                        for val_key in ["ApplicationIcon", "ApplicationDescription"] {
                            if let Ok(s) = cap_key.get_string(val_key)
                                && text_references_dir(&s, dir)
                            {
                                matched_detail = Some(s);
                                break;
                            }
                        }
                    }
                    if matched_detail.is_none() && !matched_progids_lower.is_empty() {
                        let fa_sub = format!(r"{cap_clean}\FileAssociations");
                        if let Ok(fa_key) =
                            open_read_key_ex(ctx, ext_root.physical_hive, ext_root.view, &fa_sub)
                            && let Ok(fa_vals) = fa_key.values()
                        {
                            for (_, prog_val) in fa_vals.take(MAX_VALUES_PER_KEY) {
                                if let Ok(prog_str) = String::try_from(prog_val)
                                    && matched_progids_lower
                                        .contains(&prog_str.trim().to_ascii_lowercase())
                                {
                                    matched_detail = Some(format!(
                                        "{cap_clean} (关联 ProgID: {})",
                                        prog_str.trim()
                                    ));
                                    break;
                                }
                            }
                        }
                    }
                } else if let Some(dir) = install_dir
                    && text_references_dir(cap_clean, dir)
                {
                    matched_detail = Some(cap_clean.to_owned());
                } else {
                    let hit = match_name_against_terms(&app_reg_name, terms);
                    if hit.app_term.is_some()
                        && let Some(dir) = install_dir
                    {
                        let _ = dir;
                    }
                }

                if let Some(detail) = matched_detail {
                    items.push(make_leftover_item(
                        LeftoverKind::FileAssoc,
                        LeftoverLocation::Registry {
                            hive: ext_root.hive,
                            view: ext_root.view,
                            key_path: clean_ra.to_owned(),
                            value_name: Some(app_reg_name.clone()),
                        },
                        0,
                        vec![Evidence::FileAssocTargetsInstallDir {
                            prog_id: app_reg_name,
                            detail,
                        }],
                    ));
                }
            }
        }
    }
}

fn scan_context_menus(
    terms: &MatchTerms,
    install_dir: &Path,
    ctx: &ScanContext,
    ext_root: &ExtendedRegistryOverride,
    all_ext_roots: &[ExtendedRegistryOverride],
    items: &mut Vec<LeftoverItem>,
) {
    const STATIC_SHELL_CONTAINERS: &[&str] = &[
        r"*\shell",
        r"Directory\shell",
        r"Directory\Background\shell",
        r"Drive\shell",
    ];
    const SHELLEX_CONTAINERS: &[&str] = &[
        r"*\shellex\ContextMenuHandlers",
        r"Directory\shellex\ContextMenuHandlers",
        r"Directory\Background\shellex\ContextMenuHandlers",
        r"Drive\shellex\ContextMenuHandlers",
    ];

    for classes_base in &ext_root.classes_bases {
        let clean_base = classes_base.trim_matches('\\');

        // 1. 静态 shell 动词
        for container in STATIC_SHELL_CONTAINERS {
            if items.len() >= MAX_TOTAL_REG_ITEMS {
                break;
            }
            let container_path = format!(r"{clean_base}\{container}");
            let Ok(container_key) =
                open_read_key_ex(ctx, ext_root.physical_hive, ext_root.view, &container_path)
            else {
                continue;
            };
            let Ok(verb_iter) = container_key.keys() else {
                continue;
            };
            let h_wrap = ReadOnlyHkey(HKEY(container_key.as_raw()));
            for verb in verb_iter.take(MAX_SUBKEYS_PER_KEY) {
                if items.len() >= MAX_TOTAL_REG_ITEMS {
                    break;
                }
                let verb_path = format!(r"{container_path}\{verb}");
                let mut matched_target: Option<String> = None;

                if let Some(cmd) =
                    read_subkey_default_str_fast(&h_wrap, &format!(r"{verb}\command"))
                {
                    if text_references_dir(&cmd, install_dir) {
                        matched_target = Some(cmd);
                    } else {
                        let expanded = expand_env(&cmd);
                        let (exe_raw, _) = split_command(&expanded);
                        if let Some(exe_name) = Path::new(exe_raw.trim().trim_matches('"'))
                            .file_name()
                            .and_then(|n| n.to_str())
                            && !is_generic_exe_name(&exe_name.to_ascii_lowercase())
                            && terms
                                .exe_names
                                .iter()
                                .any(|e| e.eq_ignore_ascii_case(exe_name))
                        {
                            let points_other = normalize_path(exe_raw.trim()).is_some_and(|p| {
                                p.exists() && !is_path_equal_or_under(&p, install_dir)
                            });
                            if !points_other {
                                matched_target = Some(cmd);
                            }
                        }
                    }
                }
                if matched_target.is_none()
                    && let Ok(verb_key) =
                        open_read_key_ex(ctx, ext_root.physical_hive, ext_root.view, &verb_path)
                    && let Ok(icon) = verb_key.get_string("Icon")
                    && text_references_dir(&icon, install_dir)
                {
                    matched_target = Some(icon);
                }

                if let Some(target) = matched_target {
                    items.push(make_leftover_item(
                        LeftoverKind::ContextMenu,
                        LeftoverLocation::Registry {
                            hive: ext_root.hive,
                            view: ext_root.view,
                            key_path: verb_path,
                            value_name: None,
                        },
                        0,
                        vec![Evidence::ContextMenuTargetsInstallDir {
                            handler_name: verb,
                            target,
                        }],
                    ));
                }
            }
        }

        // 2. shellex\ContextMenuHandlers COM 扩展
        for container in SHELLEX_CONTAINERS {
            if items.len() >= MAX_TOTAL_REG_ITEMS {
                break;
            }
            let container_path = format!(r"{clean_base}\{container}");
            let Ok(container_key) =
                open_read_key_ex(ctx, ext_root.physical_hive, ext_root.view, &container_path)
            else {
                continue;
            };
            let Ok(handler_iter) = container_key.keys() else {
                continue;
            };
            let h_wrap = ReadOnlyHkey(HKEY(container_key.as_raw()));
            for handler_name in handler_iter.take(MAX_SUBKEYS_PER_KEY) {
                if items.len() >= MAX_TOTAL_REG_ITEMS {
                    break;
                }
                let raw_val = read_subkey_default_str_fast(&h_wrap, &handler_name)
                    .unwrap_or_else(|| handler_name.clone());
                let clsid = raw_val.trim();
                if standard_guid_to_packed(clsid).is_none() {
                    continue;
                }
                if let Some(server_path) = resolve_clsid_inproc_server(clsid, ctx, all_ext_roots)
                    && let Some(norm_srv) = parse_com_server_path(&server_path, false)
                    && is_path_equal_or_under(&norm_srv, install_dir)
                {
                    items.push(make_leftover_item(
                        LeftoverKind::ContextMenu,
                        LeftoverLocation::Registry {
                            hive: ext_root.hive,
                            view: ext_root.view,
                            key_path: format!(r"{container_path}\{handler_name}"),
                            value_name: None,
                        },
                        0,
                        vec![Evidence::ContextMenuTargetsInstallDir {
                            handler_name,
                            target: format!("{clsid} -> {}", norm_srv.display()),
                        }],
                    ));
                }
            }
        }
    }
}

fn resolve_clsid_inproc_server(
    clsid: &str,
    ctx: &ScanContext,
    all_ext_roots: &[ExtendedRegistryOverride],
) -> Option<String> {
    for root in all_ext_roots {
        for base in &root.classes_bases {
            let sub = format!(r"{}\CLSID\{clsid}\InprocServer32", base.trim_matches('\\'));
            if let Ok(key) = open_read_key_ex(ctx, root.physical_hive, root.view, &sub)
                && let Ok(val) = key.get_string("")
                && !val.trim().is_empty()
            {
                return Some(val);
            }
        }
    }
    None
}

fn parse_com_server_path(raw: &str, is_local_server: bool) -> Option<PathBuf> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    let expanded = expand_env(trimmed);
    let candidate = if is_local_server {
        let (exe, _) = split_command(&expanded);
        exe.trim().trim_matches('"').trim().to_owned()
    } else {
        expanded.trim().trim_matches('"').trim().to_owned()
    };
    if candidate.is_empty() {
        return None;
    }
    let norm = normalize_path_buf(Path::new(&candidate));
    Some(norm)
}

fn scan_com_objects(
    install_dir: &Path,
    ctx: &ScanContext,
    ext_roots: &[ExtendedRegistryOverride],
    _skipped: &mut Vec<String>,
) -> Vec<LeftoverItem> {
    let mut out = Vec::new();
    let mut matched_clsids_lower = HashSet::new();
    let mut matched_typelibs_lower = HashSet::new();

    // 1. CLSID 并行扫描（仅通过单次 RegGetValueW 读 InprocServer32 / LocalServer32 默认值）
    for ext_root in ext_roots {
        if out.len() >= MAX_COM_ITEMS {
            break;
        }
        for classes_base in &ext_root.classes_bases {
            if out.len() >= MAX_COM_ITEMS {
                break;
            }
            let clsid_base = format!(r"{}\CLSID", classes_base.trim_matches('\\'));
            let Ok(clsid_key) =
                open_read_key_ex(ctx, ext_root.physical_hive, ext_root.view, &clsid_base)
            else {
                continue;
            };
            let Ok(key_iter) = clsid_key.keys() else {
                continue;
            };
            let guids: Vec<String> = key_iter.take(MAX_CLASSES_ENUM_KEYS).collect();
            let h_wrap = ReadOnlyHkey(HKEY(clsid_key.as_raw()));

            let hits: Vec<(String, &'static str, PathBuf)> = guids
                .par_iter()
                .filter_map(|guid| {
                    if let Some(raw_inproc) =
                        read_subkey_default_str_fast(&h_wrap, &format!(r"{guid}\InprocServer32"))
                        && let Some(norm) = parse_com_server_path(&raw_inproc, false)
                        && is_path_equal_or_under(&norm, install_dir)
                    {
                        return Some((guid.clone(), "InprocServer32", norm));
                    }
                    if let Some(raw_local) =
                        read_subkey_default_str_fast(&h_wrap, &format!(r"{guid}\LocalServer32"))
                        && let Some(norm) = parse_com_server_path(&raw_local, true)
                        && is_path_equal_or_under(&norm, install_dir)
                    {
                        return Some((guid.clone(), "LocalServer32", norm));
                    }
                    None
                })
                .collect();

            for (guid, server_type, norm_path) in hits {
                if out.len() >= MAX_COM_ITEMS {
                    break;
                }
                matched_clsids_lower.insert(guid.to_ascii_lowercase());
                let missing = !norm_path.exists();
                out.push(make_leftover_item(
                    LeftoverKind::ComObject,
                    LeftoverLocation::Registry {
                        hive: ext_root.hive,
                        view: ext_root.view,
                        key_path: format!(r"{clsid_base}\{guid}"),
                        value_name: None,
                    },
                    0,
                    vec![Evidence::ComServerInInstallDir {
                        server_type: server_type.to_owned(),
                        server_path: norm_path.display().to_string(),
                        missing_on_disk: missing,
                    }],
                ));
            }
        }
    }

    // 2. TypeLib 并行扫描
    for ext_root in ext_roots {
        if out.len() >= MAX_COM_ITEMS {
            break;
        }
        for classes_base in &ext_root.classes_bases {
            if out.len() >= MAX_COM_ITEMS {
                break;
            }
            let tl_base = format!(r"{}\TypeLib", classes_base.trim_matches('\\'));
            let Ok(tl_key) = open_read_key_ex(ctx, ext_root.physical_hive, ext_root.view, &tl_base)
            else {
                continue;
            };
            let Ok(tl_iter) = tl_key.keys() else {
                continue;
            };
            let guids: Vec<String> = tl_iter.take(MAX_CLASSES_ENUM_KEYS).collect();

            enum TypeLibHit {
                WholeGuid {
                    guid: String,
                    norm_path: PathBuf,
                },
                PartialBranches {
                    guid: String,
                    branches: Vec<(String, PathBuf)>,
                },
            }

            let hits: Vec<TypeLibHit> = guids
                .par_iter()
                .filter_map(|guid| {
                    let guid_sub = format!(r"{tl_base}\{guid}");
                    let gkey =
                        open_read_key_ex(ctx, ext_root.physical_hive, ext_root.view, &guid_sub)
                            .ok()?;
                    let ver_iter = gkey.keys().ok()?;
                    let mut matched_branches: Vec<(String, PathBuf)> = Vec::new();
                    let mut has_other_branch = false;

                    for ver in ver_iter.take(16) {
                        let ver_sub = format!(r"{guid_sub}\{ver}");
                        let Ok(vkey) =
                            open_read_key_ex(ctx, ext_root.physical_hive, ext_root.view, &ver_sub)
                        else {
                            continue;
                        };
                        let Ok(lcid_iter) = vkey.keys() else {
                            continue;
                        };
                        for lcid in lcid_iter.take(16) {
                            let lcid_sub = format!(r"{ver_sub}\{lcid}");
                            let Ok(lkey) = open_read_key_ex(
                                ctx,
                                ext_root.physical_hive,
                                ext_root.view,
                                &lcid_sub,
                            ) else {
                                continue;
                            };
                            let l_wrap = ReadOnlyHkey(HKEY(lkey.as_raw()));
                            for arch in ["win64", "win32"] {
                                if let Some(raw_tlb) = read_subkey_default_str_fast(&l_wrap, arch)
                                    && let Some(norm) = parse_com_server_path(&raw_tlb, false)
                                {
                                    if is_path_equal_or_under(&norm, install_dir) {
                                        matched_branches
                                            .push((format!(r"{ver}\{lcid}\{arch}"), norm));
                                    } else {
                                        has_other_branch = true;
                                    }
                                }
                            }
                        }
                    }

                    if matched_branches.is_empty() {
                        None
                    } else if has_other_branch {
                        Some(TypeLibHit::PartialBranches {
                            guid: guid.clone(),
                            branches: matched_branches,
                        })
                    } else {
                        let first_path = matched_branches[0].1.clone();
                        Some(TypeLibHit::WholeGuid {
                            guid: guid.clone(),
                            norm_path: first_path,
                        })
                    }
                })
                .collect();

            for hit in hits {
                if out.len() >= MAX_COM_ITEMS {
                    break;
                }
                match hit {
                    TypeLibHit::WholeGuid { guid, norm_path } => {
                        matched_typelibs_lower.insert(guid.to_ascii_lowercase());
                        let missing = !norm_path.exists();
                        out.push(make_leftover_item(
                            LeftoverKind::ComObject,
                            LeftoverLocation::Registry {
                                hive: ext_root.hive,
                                view: ext_root.view,
                                key_path: format!(r"{tl_base}\{guid}"),
                                value_name: None,
                            },
                            0,
                            vec![Evidence::ComServerInInstallDir {
                                server_type: "TypeLib".to_owned(),
                                server_path: norm_path.display().to_string(),
                                missing_on_disk: missing,
                            }],
                        ));
                    }
                    TypeLibHit::PartialBranches { guid, branches } => {
                        // 仅清理指向目标目录的特定版本/架构分支，保留其他软件依赖的同 GUID 分支，
                        // 且不将此 GUID 加入 `matched_typelibs_lower` 以免级联删除共享 Interface。
                        for (rel_branch, norm_path) in branches {
                            if out.len() >= MAX_COM_ITEMS {
                                break;
                            }
                            let missing = !norm_path.exists();
                            out.push(make_leftover_item(
                                LeftoverKind::ComObject,
                                LeftoverLocation::Registry {
                                    hive: ext_root.hive,
                                    view: ext_root.view,
                                    key_path: format!(r"{tl_base}\{guid}\{rel_branch}"),
                                    value_name: None,
                                },
                                0,
                                vec![Evidence::ComServerInInstallDir {
                                    server_type: "TypeLib".to_owned(),
                                    server_path: norm_path.display().to_string(),
                                    missing_on_disk: missing,
                                }],
                            ));
                        }
                    }
                }
            }
        }
    }

    // 3. Interface 并行扫描（仅当已有命中 CLSID 或 TypeLib 时检查 ProxyStubClsid32 / TypeLib 关联，避免无意义全扫）
    if !matched_clsids_lower.is_empty() || !matched_typelibs_lower.is_empty() {
        for ext_root in ext_roots {
            if out.len() >= MAX_COM_ITEMS {
                break;
            }
            for classes_base in &ext_root.classes_bases {
                if out.len() >= MAX_COM_ITEMS {
                    break;
                }
                let iface_base = format!(r"{}\Interface", classes_base.trim_matches('\\'));
                let Ok(iface_key) =
                    open_read_key_ex(ctx, ext_root.physical_hive, ext_root.view, &iface_base)
                else {
                    continue;
                };
                let Ok(iface_iter) = iface_key.keys() else {
                    continue;
                };
                let guids: Vec<String> = iface_iter.take(MAX_CLASSES_ENUM_KEYS).collect();
                let h_wrap = ReadOnlyHkey(HKEY(iface_key.as_raw()));

                let hits: Vec<(String, &'static str, String)> = guids
                    .par_iter()
                    .filter_map(|guid| {
                        if !matched_clsids_lower.is_empty()
                            && let Some(ps) = read_subkey_default_str_fast(
                                &h_wrap,
                                &format!(r"{guid}\ProxyStubClsid32"),
                            )
                            && matched_clsids_lower.contains(&ps.trim().to_ascii_lowercase())
                        {
                            return Some((guid.clone(), "Interface(ProxyStubClsid32)", ps));
                        }
                        if !matched_typelibs_lower.is_empty()
                            && let Some(tl) =
                                read_subkey_default_str_fast(&h_wrap, &format!(r"{guid}\TypeLib"))
                            && matched_typelibs_lower.contains(&tl.trim().to_ascii_lowercase())
                        {
                            return Some((guid.clone(), "Interface(TypeLib)", tl));
                        }
                        None
                    })
                    .collect();

                for (guid, server_type, ref_guid) in hits {
                    if out.len() >= MAX_COM_ITEMS {
                        break;
                    }
                    out.push(make_leftover_item(
                        LeftoverKind::ComObject,
                        LeftoverLocation::Registry {
                            hive: ext_root.hive,
                            view: ext_root.view,
                            key_path: format!(r"{iface_base}\{guid}"),
                            value_name: None,
                        },
                        0,
                        vec![Evidence::ComServerInInstallDir {
                            server_type: server_type.to_owned(),
                            server_path: ref_guid,
                            missing_on_disk: true,
                        }],
                    ));
                }
            }
        }
    }

    out
}

fn is_msi_uninstall_key_present(app: &InstalledApp, std_guid: &str, ctx: &ScanContext) -> bool {
    let key_name = if !app.key_name.trim().is_empty() {
        app.key_name.trim()
    } else {
        std_guid
    };
    let roots = match &ctx.registry_roots_override {
        Some(custom) => custom.clone(),
        None => default_registry_roots(),
    };
    for root in roots {
        let base = root.uninstall_base.trim_matches('\\');
        if base.is_empty() {
            continue;
        }
        if open_read_key(ctx, &root, &format!(r"{base}\{key_name}")).is_ok()
            || (!std_guid.eq_ignore_ascii_case(key_name)
                && open_read_key(ctx, &root, &format!(r"{base}\{std_guid}")).is_ok())
        {
            return true;
        }
    }
    false
}

fn scan_msi_residue(
    std_guid: &str,
    packed_guid: &str,
    install_dir: Option<&Path>,
    ctx: &ScanContext,
    ext_root: &ExtendedRegistryOverride,
    items: &mut Vec<LeftoverItem>,
) {
    let packed_lower = packed_guid.to_ascii_lowercase();
    let msi_ev = vec![Evidence::MsiProductResidue {
        product_guid: std_guid.to_owned(),
        packed_guid: packed_guid.to_owned(),
    }];

    // 1. Installer\Products\<packed>, Installer\Features\<packed>, Installer\UpgradeCodes
    for base in &ext_root.msi_classes_installer_bases {
        let clean_base = base.trim_matches('\\');

        for sub_kind in ["Products", "Features"] {
            let sub_path = format!(r"{clean_base}\{sub_kind}\{packed_guid}");
            if open_read_key_ex(ctx, ext_root.physical_hive, ext_root.view, &sub_path).is_ok() {
                items.push(make_leftover_item(
                    LeftoverKind::MsiResidue,
                    LeftoverLocation::Registry {
                        hive: ext_root.hive,
                        view: ext_root.view,
                        key_path: sub_path,
                        value_name: None,
                    },
                    0,
                    msi_ev.clone(),
                ));
            }
        }

        // UpgradeCodes 下每个键可能挂多个同系列产品 Packed GUID 值，仅在匹配本产品时删除该值（若唯一值也可删该键）
        let uc_base = format!(r"{clean_base}\UpgradeCodes");
        if let Ok(uc_key) = open_read_key_ex(ctx, ext_root.physical_hive, ext_root.view, &uc_base)
            && let Ok(uc_iter) = uc_key.keys()
        {
            for uc_sub in uc_iter.take(MAX_SUBKEYS_PER_KEY) {
                if items.len() >= MAX_TOTAL_REG_ITEMS {
                    break;
                }
                let uc_sub_path = format!(r"{uc_base}\{uc_sub}");
                let Ok(sub_key) =
                    open_read_key_ex(ctx, ext_root.physical_hive, ext_root.view, &uc_sub_path)
                else {
                    continue;
                };
                let Ok(vals_iter) = sub_key.values() else {
                    continue;
                };
                let val_names: Vec<String> = vals_iter.take(64).map(|(n, _)| n).collect();
                if let Some(matched_val) = val_names
                    .iter()
                    .find(|v| v.trim().to_ascii_lowercase() == packed_lower)
                {
                    let non_empty_vals = val_names.iter().filter(|v| !v.is_empty()).count();
                    let value_name = if non_empty_vals <= 1 {
                        None
                    } else {
                        Some(matched_val.clone())
                    };
                    items.push(make_leftover_item(
                        LeftoverKind::MsiResidue,
                        LeftoverLocation::Registry {
                            hive: ext_root.hive,
                            view: ext_root.view,
                            key_path: uc_sub_path,
                            value_name,
                        },
                        0,
                        msi_ev.clone(),
                    ));
                }
            }
        }
    }

    // 2. Installer\UserData\<SID>\Products\<packed>
    if let Some(ref ud_base) = ext_root.msi_userdata_base {
        let clean_ud = ud_base.trim_matches('\\');
        if let Ok(ud_key) = open_read_key_ex(ctx, ext_root.physical_hive, ext_root.view, clean_ud)
            && let Ok(sid_iter) = ud_key.keys()
        {
            for sid in sid_iter.take(32) {
                let prod_path = format!(r"{clean_ud}\{sid}\Products\{packed_guid}");
                if open_read_key_ex(ctx, ext_root.physical_hive, ext_root.view, &prod_path).is_ok()
                {
                    items.push(make_leftover_item(
                        LeftoverKind::MsiResidue,
                        LeftoverLocation::Registry {
                            hive: ext_root.hive,
                            view: ext_root.view,
                            key_path: prod_path,
                            value_name: None,
                        },
                        0,
                        msi_ev.clone(),
                    ));
                }
            }
        }
    }

    // 3. Installer\Folders 中指向安装目录的单个值
    if let Some(dir) = install_dir
        && let Some(ref folders_base) = ext_root.msi_folders_base
    {
        let clean_folders = folders_base.trim_matches('\\');
        if let Ok(f_key) =
            open_read_key_ex(ctx, ext_root.physical_hive, ext_root.view, clean_folders)
            && let Ok(val_iter) = f_key.values()
        {
            for (val_name, _) in val_iter.take(MAX_VALUES_PER_KEY) {
                if items.len() >= MAX_TOTAL_REG_ITEMS {
                    break;
                }
                if let Some(norm_folder) = normalize_path(&val_name)
                    && is_path_equal_or_under(&norm_folder, dir)
                {
                    items.push(make_leftover_item(
                        LeftoverKind::MsiResidue,
                        LeftoverLocation::Registry {
                            hive: ext_root.hive,
                            view: ext_root.view,
                            key_path: clean_folders.to_owned(),
                            value_name: Some(val_name),
                        },
                        0,
                        msi_ev.clone(),
                    ));
                }
            }
        }
    }
}

fn scan_shared_dlls(
    terms: &MatchTerms,
    install_dir: Option<&Path>,
    ctx: &ScanContext,
    ext_root: &ExtendedRegistryOverride,
    items: &mut Vec<LeftoverItem>,
) {
    let Some(ref sdll_base) = ext_root.shared_dlls_base else {
        return;
    };
    let clean_sdll = sdll_base.trim_matches('\\');
    let Ok(sdll_key) = open_read_key_ex(ctx, ext_root.physical_hive, ext_root.view, clean_sdll)
    else {
        return;
    };
    let Ok(val_iter) = sdll_key.values() else {
        return;
    };
    let wl = CoreWhitelist::default();

    for (val_name, val_data) in val_iter.take(MAX_VALUES_PER_KEY) {
        if items.len() >= MAX_TOTAL_REG_ITEMS {
            break;
        }
        let Some(dll_path) = normalize_path(&val_name) else {
            continue;
        };
        if let Ok(norm_wl) = crate::safety::normalize_path(&dll_path)
            && wl.check_path(&norm_wl).is_some()
        {
            continue;
        }

        let missing_on_disk = !dll_path.exists();
        let in_exclusive_dir = install_dir.is_some_and(|dir| {
            !is_unsafe_substring_anchor(dir) && is_path_equal_or_under(&dll_path, dir)
        });

        let matches_terms = if !in_exclusive_dir && missing_on_disk {
            dll_path.components().any(|c| match c {
                std::path::Component::Normal(os) => {
                    let s = os.to_string_lossy();
                    let hit = match_name_against_terms(&s, terms);
                    hit.app_term.is_some() || hit.exe_name.is_some()
                }
                _ => false,
            })
        } else {
            false
        };

        if !in_exclusive_dir && !matches_terms {
            continue;
        }

        let raw_bytes = val_data.to_vec();
        let ref_count = if raw_bytes.len() >= 4 {
            u32::from_le_bytes([raw_bytes[0], raw_bytes[1], raw_bytes[2], raw_bytes[3]])
        } else {
            1
        };

        let ev = vec![Evidence::SharedDllReference {
            dll_path: val_name.clone(),
            ref_count,
            missing_on_disk,
        }];

        if ref_count <= 1 {
            // 仅当引用计数 <= 1 且路径位于独占目录或文件已不存在时才允许删除值
            if in_exclusive_dir || missing_on_disk {
                items.push(make_leftover_item(
                    LeftoverKind::RegValue,
                    LeftoverLocation::Registry {
                        hive: ext_root.hive,
                        view: ext_root.view,
                        key_path: clean_sdll.to_owned(),
                        value_name: Some(val_name),
                    },
                    0,
                    ev,
                ));
            }
        } else {
            // 引用计数 > 1 时严禁删除值，改为「安全减一」操作（可还原）
            items.push(make_leftover_item(
                LeftoverKind::SharedDllDecrement,
                LeftoverLocation::SharedDllRef {
                    hive: ext_root.hive,
                    view: ext_root.view,
                    key_path: clean_sdll.to_owned(),
                    value_name: val_name,
                    current_count: ref_count,
                },
                0,
                ev,
            ));
        }
    }
}

fn scan_mui_and_compat(
    install_dir: &Path,
    ctx: &ScanContext,
    ext_root: &ExtendedRegistryOverride,
    items: &mut Vec<LeftoverItem>,
) {
    // 1. MUICache
    for mui_base in &ext_root.mui_cache_bases {
        if items.len() >= MAX_TOTAL_REG_ITEMS {
            break;
        }
        let clean_mui = mui_base.trim_matches('\\');
        let Ok(mui_key) = open_read_key_ex(ctx, ext_root.physical_hive, ext_root.view, clean_mui)
        else {
            continue;
        };
        let Ok(val_iter) = mui_key.values() else {
            continue;
        };
        for (val_name, _) in val_iter.take(MAX_VALUES_PER_KEY) {
            if items.len() >= MAX_TOTAL_REG_ITEMS {
                break;
            }
            let stripped = val_name
                .strip_suffix(".FriendlyAppName")
                .or_else(|| val_name.strip_suffix(".ApplicationCompany"))
                .unwrap_or(&val_name);
            let Some(exe_path) = normalize_path(stripped) else {
                continue;
            };
            if is_path_equal_or_under(&exe_path, install_dir) {
                items.push(make_leftover_item(
                    LeftoverKind::MuiAndCompat,
                    LeftoverLocation::Registry {
                        hive: ext_root.hive,
                        view: ext_root.view,
                        key_path: clean_mui.to_owned(),
                        value_name: Some(val_name),
                    },
                    0,
                    vec![Evidence::MuiOrCompatReferencesInstallDir {
                        source: "MUICache".to_owned(),
                        exe_path: exe_path.display().to_string(),
                    }],
                ));
            }
        }
    }

    // 2. AppCompatFlags\Compatibility Assistant\Store 与 Layers
    for compat_base in &ext_root.app_compat_bases {
        if items.len() >= MAX_TOTAL_REG_ITEMS {
            break;
        }
        let clean_compat = compat_base.trim_matches('\\');
        let Ok(compat_key) =
            open_read_key_ex(ctx, ext_root.physical_hive, ext_root.view, clean_compat)
        else {
            continue;
        };
        let Ok(val_iter) = compat_key.values() else {
            continue;
        };
        for (val_name, _) in val_iter.take(MAX_VALUES_PER_KEY) {
            if items.len() >= MAX_TOTAL_REG_ITEMS {
                break;
            }
            let Some(exe_path) = normalize_path(&val_name) else {
                continue;
            };
            if is_path_equal_or_under(&exe_path, install_dir) {
                items.push(make_leftover_item(
                    LeftoverKind::MuiAndCompat,
                    LeftoverLocation::Registry {
                        hive: ext_root.hive,
                        view: ext_root.view,
                        key_path: clean_compat.to_owned(),
                        value_name: Some(val_name),
                    },
                    0,
                    vec![Evidence::MuiOrCompatReferencesInstallDir {
                        source: "AppCompatFlags".to_owned(),
                        exe_path: exe_path.display().to_string(),
                    }],
                ));
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicU64, Ordering};
    use std::time::{Instant, SystemTime, UNIX_EPOCH};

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

    #[test]
    fn standard_and_packed_guid_roundtrip_matches_windows_installer_spec() {
        let std_guid = "{90160000-008C-0000-1000-0000000FF1CE}";
        let packed = standard_guid_to_packed(std_guid).unwrap();
        assert_eq!(packed, "00006109C80000000100000000F01FEC");
        assert_eq!(packed_guid_to_standard(&packed).unwrap(), std_guid);

        let sample2 = "{12345678-ABCD-EF01-2345-6789ABCDEF01}";
        let packed2 = standard_guid_to_packed(&sample2.to_lowercase()).unwrap();
        assert_eq!(packed2, "87654321DCBA10FE32547698BADCFE10");
        assert_eq!(packed_guid_to_standard(&packed2).unwrap(), sample2);

        assert!(standard_guid_to_packed("not-a-guid").is_none());
        assert!(packed_guid_to_standard("1234").is_none());
    }

    #[test]
    fn extended_registry_scans_file_assoc_context_menu_com_msi_shareddll_and_mui_in_hkcu_sandbox() {
        let (_guard, root_key, base_path) = RegTestGuard::new("ext_reg");
        let install_dir = r"D:\Apps\OrionSuite";
        let std_guid = "{11223344-5566-7788-99AA-BBCCDDEEFF00}";
        let packed_guid = standard_guid_to_packed(std_guid).unwrap();

        // 1. Classes: ProgID, .orion (绝不能删整键!), */shell, shellex, CLSID, TypeLib, Interface, Installer
        let classes = root_key.create("Classes").unwrap();
        let prog = classes.create("OrionSuite.Document").unwrap();
        prog.create("shell")
            .unwrap()
            .create("open")
            .unwrap()
            .create("command")
            .unwrap()
            .set_string("", r#""D:\Apps\OrionSuite\orion.exe" "%1""#)
            .unwrap();

        let dot_ext = classes.create(".orion").unwrap();
        dot_ext.set_string("", "OrionSuite.Document").unwrap();
        dot_ext
            .create("OpenWithProgids")
            .unwrap()
            .set_string("OrionSuite.Document", "")
            .unwrap();
        // 保护同扩展名下的其他 ProgID
        dot_ext
            .create("OpenWithProgids")
            .unwrap()
            .set_string("OtherViewer.Doc", "")
            .unwrap();

        // FileExts & RegisteredApplications
        let file_exts = root_key.create("FileExts").unwrap();
        file_exts
            .create(".orion")
            .unwrap()
            .create("OpenWithProgids")
            .unwrap()
            .set_string("OrionSuite.Document", "")
            .unwrap();

        let reg_apps = root_key.create("RegisteredApplications").unwrap();
        let cap_rel = format!(r"{base_path}\OrionCap");
        reg_apps.set_string("OrionSuite", &cap_rel).unwrap();
        let cap = root_key.create("OrionCap").unwrap();
        cap.set_string("ApplicationIcon", r"D:\Apps\OrionSuite\orion.exe,0")
            .unwrap();

        // 右键菜单
        classes
            .create("*")
            .unwrap()
            .create("shell")
            .unwrap()
            .create("OpenWithOrion")
            .unwrap()
            .create("command")
            .unwrap()
            .set_string("", r#""D:\Apps\OrionSuite\orion.exe" "%1""#)
            .unwrap();

        let handler_clsid = "{AABBCCDD-1122-3344-5566-778899AABBCC}";
        classes
            .create("Directory")
            .unwrap()
            .create("shellex")
            .unwrap()
            .create("ContextMenuHandlers")
            .unwrap()
            .create("OrionCtx")
            .unwrap()
            .set_string("", handler_clsid)
            .unwrap();

        // COM: CLSID, TypeLib, Interface
        let clsid_key = classes.create("CLSID").unwrap();
        clsid_key
            .create(handler_clsid)
            .unwrap()
            .create("InprocServer32")
            .unwrap()
            .set_string("", r"D:\Apps\OrionSuite\orion_shell.dll")
            .unwrap();

        let tlb_guid = "{DEAD0001-0002-0003-0004-000000000005}";
        classes
            .create("TypeLib")
            .unwrap()
            .create(tlb_guid)
            .unwrap()
            .create("1.0")
            .unwrap()
            .create("0")
            .unwrap()
            .create("win64")
            .unwrap()
            .set_string("", r"D:\Apps\OrionSuite\orion.tlb")
            .unwrap();

        classes
            .create("Interface")
            .unwrap()
            .create("{FEED0001-0002-0003-0004-000000000006}")
            .unwrap()
            .create("ProxyStubClsid32")
            .unwrap()
            .set_string("", handler_clsid)
            .unwrap();

        // MSI: Products, Features, UpgradeCodes, Folders
        let inst = classes.create("Installer").unwrap();
        inst.create("Products")
            .unwrap()
            .create(&packed_guid)
            .unwrap();
        inst.create("Features")
            .unwrap()
            .create(&packed_guid)
            .unwrap();
        let uc = inst
            .create("UpgradeCodes")
            .unwrap()
            .create("AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA")
            .unwrap();
        uc.set_string(&packed_guid, "").unwrap();
        uc.set_string("BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB", "")
            .unwrap();

        let folders = root_key.create("MsiFolders").unwrap();
        folders.set_u32(r"D:\Apps\OrionSuite\", 1).unwrap();

        // SharedDLLs: count == 1 (删值) vs count == 3 (安全减一)
        let sdll = root_key.create("SharedDLLs").unwrap();
        sdll.set_u32(r"D:\Apps\OrionSuite\single_ref.dll", 1)
            .unwrap();
        sdll.set_u32(r"D:\Apps\OrionSuite\multi_ref.dll", 3)
            .unwrap();

        // MUICache & AppCompatFlags
        let mui = root_key.create("MuiCache").unwrap();
        mui.set_string(
            r"D:\Apps\OrionSuite\orion.exe.FriendlyAppName",
            "Orion Suite",
        )
        .unwrap();
        let compat = root_key.create("CompatStore").unwrap();
        compat
            .set_string(r"D:\Apps\OrionSuite\uninst.exe", "RUNAS")
            .unwrap();

        let app = InstalledApp {
            key_name: std_guid.to_owned(),
            name: "OrionSuite".into(),
            publisher: "OrionVendor".into(),
            install_location: install_dir.to_owned(),
            is_msi: true,
            uninstall_string: format!("msiexec.exe /x {std_guid}"),
            ..Default::default()
        };
        let terms = match_terms(&app);

        let mut ctx = ScanContext::empty_for_test();
        ctx.msi_uninstaller_finished = false; // 注意：卸载键本身不存在也会自动判定 MSI 卸载已完成
        ctx.extended_registry_override = Some(vec![ExtendedRegistryOverride {
            hive: RegistryHive::Hkcu,
            view: RegistryView::Default,
            physical_hive: RegistryHive::Hkcu,
            classes_bases: vec![format!(r"{base_path}\Classes")],
            file_exts_base: Some(format!(r"{base_path}\FileExts")),
            registered_apps_base: Some(format!(r"{base_path}\RegisteredApplications")),
            shared_dlls_base: Some(format!(r"{base_path}\SharedDLLs")),
            mui_cache_bases: vec![format!(r"{base_path}\MuiCache")],
            app_compat_bases: vec![format!(r"{base_path}\CompatStore")],
            msi_classes_installer_bases: vec![format!(r"{base_path}\Classes\Installer")],
            msi_userdata_base: None,
            msi_folders_base: Some(format!(r"{base_path}\MsiFolders")),
        }]);

        let out = scan_registry(&app, &terms, &ctx);

        // 铁律核查：绝不存在删除 `.orion` 整键的候选项
        assert!(
            !out.items.iter().any(|i| matches!(
                &i.location,
                LeftoverLocation::Registry { key_path, value_name: None, .. }
                if key_path.ends_with(r"\.orion")
            )),
            "严禁将 .orion 整键列入删除候选"
        );

        // ProgID、.orion 默认值、OpenWithProgids 值、FileExts、RegisteredApplications 均命中
        assert!(
            out.items
                .iter()
                .filter(|i| i.kind == LeftoverKind::FileAssoc)
                .count()
                >= 5
        );
        // ContextMenu 静态与 COM Handler 命中 2 条
        assert_eq!(
            out.items
                .iter()
                .filter(|i| i.kind == LeftoverKind::ContextMenu)
                .count(),
            2
        );
        // COM CLSID + TypeLib + Interface 命中 3 条
        assert_eq!(
            out.items
                .iter()
                .filter(|i| i.kind == LeftoverKind::ComObject)
                .count(),
            3
        );
        // MSI Products + Features + UpgradeCodes(单值!) + Folders 命中 4 条
        let msi_items: Vec<&LeftoverItem> = out
            .items
            .iter()
            .filter(|i| i.kind == LeftoverKind::MsiResidue)
            .collect();
        assert_eq!(msi_items.len(), 4, "{msi_items:?}");
        // 确认 UpgradeCodes 存在多个兄弟值时只删对应值，不删 UpgradeCodes 子键本身
        assert!(msi_items.iter().any(|i| matches!(
            &i.location,
            LeftoverLocation::Registry { key_path, value_name: Some(v), .. }
            if key_path.contains("UpgradeCodes") && v == &packed_guid
        )));
        // SharedDLLs: 1 条删值 + 1 条安全减一
        assert!(out.items.iter().any(|i| {
            i.kind == LeftoverKind::RegValue
                && matches!(
                    &i.location,
                    LeftoverLocation::Registry { value_name: Some(v), .. }
                    if v.ends_with("single_ref.dll")
                )
        }));
        assert!(out.items.iter().any(|i| {
            i.kind == LeftoverKind::SharedDllDecrement
                && matches!(
                    &i.location,
                    LeftoverLocation::SharedDllRef { value_name, current_count: 3, .. }
                    if value_name.ends_with("multi_ref.dll")
                )
        }));
        // MUICache & AppCompatFlags 命中 2 条
        assert_eq!(
            out.items
                .iter()
                .filter(|i| i.kind == LeftoverKind::MuiAndCompat)
                .count(),
            2
        );

        // 若 Uninstall\{GUID} 仍存在且 msi_uninstaller_finished = false，不应生成 MSI 残留候选
        let uninst = root_key.create("Uninstall").unwrap();
        uninst.create(std_guid).unwrap();
        ctx.registry_roots_override = Some(vec![RegistryRootOverride {
            hive: RegistryHive::Hkcu,
            view: RegistryView::Default,
            physical_hive: RegistryHive::Hkcu,
            software_base: String::new(),
            uninstall_base: format!(r"{base_path}\Uninstall"),
            app_paths_base: String::new(),
            run_bases: Vec::new(),
        }]);
        let out_before_uninst = scan_registry(&app, &terms, &ctx);
        assert_eq!(
            out_before_uninst
                .items
                .iter()
                .filter(|i| i.kind == LeftoverKind::MsiResidue)
                .count(),
            0,
            "MSI 尚未卸载完成前绝不应把 Installer 元数据列为残留"
        );
    }

    #[test]
    fn real_machine_com_clsid_parallel_readonly_scan_benchmark() {
        let mut ctx = ScanContext::empty_for_test();
        ctx.scan_system_objects = true;
        let ext_roots = default_extended_registry_roots();
        let fake_dir = Path::new(r"C:\__FastUninstaller_Bench_NonExistent_COM__");
        let mut skipped = Vec::new();

        let t0 = Instant::now();
        let items = scan_com_objects(fake_dir, &ctx, &ext_roots, &mut skipped);
        let elapsed = t0.elapsed();
        assert!(items.is_empty());
        println!(
            "[P2-2 基准] 本机全量 COM (HKCU+HKLM64+WOW6432 CLSID/TypeLib) 并行只读扫描耗时：{:.2} ms（跳过：{:?}）",
            elapsed.as_secs_f64() * 1000.0,
            skipped
        );
    }
}
