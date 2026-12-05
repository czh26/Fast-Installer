//! 多来源实体归并引擎（保守合并策略：宁可不合并，绝不错误合并）。
//!
//! - **主源**：Windows 注册表（Win32 / MSI） + Windows 商店（UWP / MSIX）；
//! - **增强源**：Scoop + Chocolatey + Winget；
//! - 匹配依据（全部实现为无副作用纯函数）：
//!   1. `ProductCode` / 包 ID 精确匹配（如 `{GUID}`、UWP `PackageFullName` / `PackageFamilyName`）；
//!   2. 规范化 `InstallLocation` 前缀匹配（避开系统/公共父目录与无关同名兄弟目录）；
//!   3. 规范化 `name + publisher` 精确组合（要求双方 `name` 与 `publisher` 均非空，且无互相冲突的安装路径）；
//!   4. Winget 索引标注匹配（仅附加 `[winget]` 徽章与 `package_id`，绝不新增独立行）。
//! - 匹配成功时，**仅向主源条目附加来源徽章与 `package_id`**，保留主源条目原有的 [`crate::model::AppCategory`] 分类；
//! - 只有未匹配到任何主源的独立 Scoop / Chocolatey 应用，才作为 [`crate::model::SourceKind::Scoop`] /
//!   [`crate::model::SourceKind::Chocolatey`] 条目加入列表（归入「绿色便携」标签页）。

use std::collections::HashSet;
use std::path::{Path, PathBuf};

use crate::model::{InstalledApp, SourceKind};
use crate::uninstall::expand_env;

use super::winget::WingetEntry;

/// 实体归并匹配命中的具体依据。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MergeReason {
    /// `ProductCode`（`{GUID}`）或 UWP/包管理 ID 精确匹配。
    ProductCodeOrPackageId,
    /// 规范化后的专属安装目录相同或安全嵌套。
    InstallLocationPrefix,
    /// 规范化后的 `name + publisher` 精确组合一致。
    NameAndPublisherExact,
}

/// 一条实际发生归并的记录样本（用于诊断与测试验收报告）。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MergeExample {
    /// 主源条目展示名。
    pub primary_name: String,
    /// 增强源名称（`scoop` / `choco` / `winget`）。
    pub secondary_source: String,
    /// 增强源包 ID 或展示名。
    pub secondary_id: String,
    /// 命中的匹配依据。
    pub reason: MergeReason,
}

/// 多来源归并统计结果。
#[derive(Debug, Clone)]
pub struct MergeOutput {
    /// 归并后的最终已安装条目列表。
    pub apps: Vec<InstalledApp>,
    /// 增强源（Scoop + Choco）匹配主源成功的次数。
    pub merged_package_managers: usize,
    /// Winget 匹配主源并附加徽章的条目数。
    pub winget_annotated: usize,
    /// 合并前各源原始条目总数（含增强源候选）。
    pub total_before_merge: usize,
    /// 合并后最终条目总数。
    pub total_after_merge: usize,
    /// 真实合并样例（最多保留若干条供日志/报告展示）。
    pub examples: Vec<MergeExample>,
}

/// 将名称规范化用于保守比较：转小写、合并空白、去掉常见无关符号差异。
pub fn normalize_app_name(raw: &str) -> String {
    raw.split_whitespace()
        .collect::<Vec<_>>()
        .join(" ")
        .trim()
        .to_lowercase()
}

/// 将发布者名称规范化（去除常见公司后缀如 `Inc.`、`Corp.`、`Ltd.`、`有限公司`）。
pub fn normalize_publisher(raw: &str) -> String {
    let mut s = raw
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ")
        .trim()
        .trim_end_matches(['.', ',', ';'])
        .to_lowercase();

    const CORP_SUFFIXES: &[&str] = &[
        " incorporated",
        " corporation",
        " limited",
        " company",
        " gmbh",
        " corp",
        " inc",
        " ltd",
        " llc",
        " co",
        "股份有限公司",
        "科技有限公司",
        "有限公司",
    ];
    loop {
        let mut stripped = false;
        for suffix in CORP_SUFFIXES {
            if let Some(head) = s.strip_suffix(suffix) {
                let candidate = head.trim().trim_end_matches(['.', ',', ';']).trim();
                if !candidate.is_empty() {
                    s = candidate.to_owned();
                    stripped = true;
                    break;
                }
            }
        }
        if !stripped {
            break;
        }
    }
    s
}

/// 规范化安装目录路径；若是无效路径、盘符根目录或共享系统/包管理器容器根路径，返回 `None`。
pub fn normalize_app_install_location(raw: &str) -> Option<PathBuf> {
    let trimmed = raw.trim().trim_matches('"').trim();
    if trimmed.is_empty() {
        return None;
    }
    let expanded = expand_env(trimmed);
    let normalized = expanded.trim().replace('/', "\\");
    let stripped = if let Some(unc) = normalized.strip_prefix(r"\\?\UNC\") {
        format!(r"\\{unc}")
    } else if let Some(local) = normalized.strip_prefix(r"\\?\") {
        local.to_owned()
    } else {
        normalized
    };
    let clean = stripped.trim().trim_end_matches('\\').to_lowercase();
    if clean.len() < 4 {
        // 排除 "c:" 或过短路径
        return None;
    }
    if is_shared_container_dir(&clean) {
        return None;
    }
    Some(PathBuf::from(clean))
}

fn is_shared_container_dir(path_lc: &str) -> bool {
    let parts: Vec<&str> = path_lc.split('\\').filter(|p| !p.is_empty()).collect();
    if parts.len() <= 1 {
        return true;
    }
    // 例如 "c:\program files", "c:\program files (x86)", "c:\windows", "c:\programdata",
    // "c:\programdata\chocolatey", "c:\programdata\chocolatey\lib", "c:\users\<name>\scoop\apps"
    let last = *parts.last().unwrap_or(&"");
    let parent = if parts.len() >= 2 {
        parts[parts.len() - 2]
    } else {
        ""
    };

    if matches!(
        last,
        "windows"
            | "system32"
            | "syswow64"
            | "program files"
            | "program files (x86)"
            | "common files"
            | "programdata"
            | "users"
            | "appdata"
            | "local"
            | "roaming"
            | "locallow"
            | "programs"
            | "windowsapps"
            | "chocolatey"
            | "scoop"
    ) {
        return true;
    }
    if last == "apps" && parent == "scoop" {
        return true;
    }
    if last == "lib" && parent == "chocolatey" {
        return true;
    }
    false
}

/// 判断两个路径是否满足安全组件级前缀关系（严格按路径组件边界，避免 `C:\App` 误匹配 `C:\App2`）。
fn path_is_equal_or_parent(parent: &Path, child: &Path) -> bool {
    let mut p_iter = parent.components();
    let mut c_iter = child.components();
    loop {
        match (p_iter.next(), c_iter.next()) {
            (None, _) => return true,
            (Some(_), None) => return false,
            (Some(a), Some(b)) => {
                if a != b {
                    return false;
                }
            }
        }
    }
}

/// 若路径属于 Scoop 的 `...\scoop\apps\<pkg>\current` 或 `...\scoop\apps\<pkg>\<ver>`，
/// 提取到 `...\scoop\apps\<pkg>` 以便把 `current` 与具体版本目录视为同一安装实例。
fn scoop_pkg_root_if_applicable(path: &Path) -> Option<PathBuf> {
    let comps: Vec<String> = path
        .components()
        .map(|c| c.as_os_str().to_string_lossy().to_lowercase())
        .collect();
    for i in 0..comps.len() {
        if comps[i] == "scoop"
            && comps.get(i + 1).is_some_and(|s| s == "apps")
            && comps.get(i + 2).is_some()
        {
            let mut root = PathBuf::new();
            for comp in path.components().take(i + 3) {
                root.push(comp.as_os_str());
            }
            return Some(root);
        }
    }
    None
}

/// 纯函数：判断两条记录是否通过规范化 `InstallLocation` 前缀安全匹配。
///
/// 安全约束：
/// - 任意一方为空或为系统/包管理器共享容器目录时返回 `false`；
/// - 两目录完全相同（或同属同一 Scoop 包目录）时返回 `true`；
/// - 若存在嵌套（一方为另一方的严格父目录），仅当末端相对子路径是常见内部子目录
///   （`bin` / `app` / `tools` / `current` / `x64` / `x86`）或两边名称有明显交集时才返回 `true`，
///   防止共享母目录（如 `D:\Tools` 与 `D:\Tools\OtherApp`）被错误归并。
pub fn match_install_location(
    primary_loc: &str,
    secondary_loc: &str,
    primary_name: &str,
    secondary_name: &str,
) -> bool {
    let Some(p1) = normalize_app_install_location(primary_loc) else {
        return false;
    };
    let Some(p2) = normalize_app_install_location(secondary_loc) else {
        return false;
    };

    if p1 == p2 {
        return true;
    }

    if let (Some(r1), Some(r2)) = (
        scoop_pkg_root_if_applicable(&p1),
        scoop_pkg_root_if_applicable(&p2),
    ) && r1 == r2
    {
        return true;
    }

    let (parent, child) = if path_is_equal_or_parent(&p1, &p2) {
        (&p1, &p2)
    } else if path_is_equal_or_parent(&p2, &p1) {
        (&p2, &p1)
    } else {
        return false;
    };

    let Ok(rel) = child.strip_prefix(parent) else {
        return false;
    };
    let rel_parts: Vec<String> = rel
        .components()
        .map(|c| c.as_os_str().to_string_lossy().to_lowercase())
        .collect();
    if rel_parts.len() == 1
        && matches!(
            rel_parts[0].as_str(),
            "bin" | "app" | "tools" | "current" | "x64" | "x86" | "amd64"
        )
    {
        return true;
    }

    names_share_meaningful_identity(primary_name, secondary_name)
}

fn names_share_meaningful_identity(a: &str, b: &str) -> bool {
    let na = normalize_app_name(a);
    let nb = normalize_app_name(b);
    if na.is_empty() || nb.is_empty() {
        return false;
    }
    if na == nb {
        return true;
    }
    let ca: String = na.chars().filter(|c| c.is_alphanumeric()).collect();
    let cb: String = nb.chars().filter(|c| c.is_alphanumeric()).collect();
    if ca.len() >= 3 && ca == cb {
        return true;
    }
    // 严格要求词边界匹配（如 "Git" 与 "Git for Windows" 匹配，但 "git" 绝不误匹配 "lazygit"）
    let ta = tokenize_name_for_merge(&na);
    let tb = tokenize_name_for_merge(&nb);
    if ta.is_empty() || tb.is_empty() {
        return false;
    }
    let (shorter, longer) = if ta.len() <= tb.len() {
        (&ta, &tb)
    } else {
        (&tb, &ta)
    };
    let shorter_chars: usize = shorter.iter().map(|t| t.chars().count()).sum();
    if shorter_chars < 3 {
        return false;
    }
    longer
        .windows(shorter.len())
        .any(|w| w == shorter.as_slice())
}

fn tokenize_name_for_merge(name_lc: &str) -> Vec<&str> {
    name_lc
        .split(|c: char| !c.is_alphanumeric())
        .filter(|s| !s.is_empty())
        .collect()
}

fn is_isolated_pkg_manager_dir(path: &Path) -> bool {
    let lc = path.to_string_lossy().to_ascii_lowercase();
    lc.contains(r"\scoop\apps\") || lc.contains(r"\chocolatey\lib\")
}

/// 纯函数：判断两条记录是否通过 `ProductCode`（`{GUID}`）或包 ID 精确匹配。
pub fn match_product_code_or_id(primary: &InstalledApp, secondary: &InstalledApp) -> bool {
    let p_guid = extract_guid(&primary.key_name)
        .or_else(|| extract_guid(&primary.package_id))
        .or_else(|| extract_guid(&primary.uninstall_string));
    let s_guid = extract_guid(&secondary.key_name)
        .or_else(|| extract_guid(&secondary.package_id))
        .or_else(|| extract_guid(&secondary.uninstall_string));

    if let (Some(g1), Some(g2)) = (p_guid, s_guid)
        && g1 == g2
    {
        return true;
    }

    !primary.package_id.trim().is_empty()
        && !secondary.package_id.trim().is_empty()
        && primary
            .package_id
            .trim()
            .eq_ignore_ascii_case(secondary.package_id.trim())
}

fn extract_guid(raw: &str) -> Option<String> {
    let bytes = raw.as_bytes();
    for (i, &b) in bytes.iter().enumerate() {
        if b == b'{' && i + 38 <= bytes.len() && bytes[i + 37] == b'}' {
            let slice = &raw[i..i + 38];
            if slice.as_bytes()[9] == b'-'
                && slice.as_bytes()[14] == b'-'
                && slice.as_bytes()[19] == b'-'
                && slice.as_bytes()[24] == b'-'
            {
                return Some(slice.to_ascii_lowercase());
            }
        }
    }
    None
}

/// 纯函数：判断两条记录是否满足「规范化 `name + publisher` 精确组合」归并条件。
///
/// 保守策略：
/// - 双方 `name` 均非空且规范化后相等；
/// - 双方 `publisher` 均非空且规范化后相等（任意一方发布者为空则绝不按此规则合并）；
/// - 若双方均配置了有效安装目录，且目录互不相交，则视为两个独立安装实例，绝不合并。
pub fn match_name_and_publisher(primary: &InstalledApp, secondary: &InstalledApp) -> bool {
    let na = normalize_app_name(primary.display_name());
    let nb = normalize_app_name(secondary.display_name());
    if na.is_empty() || nb.is_empty() || na != nb {
        return false;
    }

    let pa = normalize_publisher(&primary.publisher);
    let pb = normalize_publisher(&secondary.publisher);
    if pa.is_empty() || pb.is_empty() || pa != pb {
        return false;
    }

    // 若双方都有明确且不相交的安装目录，说明是两份独立安装（如 x64 vs 便携版），不可误合并；
    // 若一方缺少 InstallLocation 而另一方位于独立包管理器隔离目录（scoop\apps / chocolatey\lib），同样不可贸然归并。
    match (
        normalize_app_install_location(&primary.install_location),
        normalize_app_install_location(&secondary.install_location),
    ) {
        (Some(la), Some(lb))
            if !path_is_equal_or_parent(&la, &lb) && !path_is_equal_or_parent(&lb, &la) =>
        {
            return false;
        }
        (None, Some(lb)) if is_isolated_pkg_manager_dir(&lb) => return false,
        (Some(la), None) if is_isolated_pkg_manager_dir(&la) => return false,
        _ => {}
    }

    true
}

/// 纯函数：判定增强源条目 `secondary` 是否应归并进主源条目 `primary`。
pub fn match_primary_and_secondary(
    primary: &InstalledApp,
    secondary: &InstalledApp,
) -> Option<MergeReason> {
    if match_product_code_or_id(primary, secondary) {
        return Some(MergeReason::ProductCodeOrPackageId);
    }
    if match_install_location(
        &primary.install_location,
        &secondary.install_location,
        primary.display_name(),
        secondary.display_name(),
    ) {
        return Some(MergeReason::InstallLocationPrefix);
    }
    if match_name_and_publisher(primary, secondary) {
        return Some(MergeReason::NameAndPublisherExact);
    }
    None
}

/// 将增强源徽章与 `package_id` 合并进主源条目，不改动主源分类及原有关键字段。
pub fn apply_secondary_annotation(primary: &mut InstalledApp, secondary: &InstalledApp) {
    for badge in &secondary.source_badges {
        push_unique_badge(&mut primary.source_badges, badge);
    }
    if primary.package_id.trim().is_empty() && !secondary.package_id.trim().is_empty() {
        primary.package_id = secondary.package_id.trim().to_owned();
    }
    if primary.url_info_about.trim().is_empty() && !secondary.url_info_about.trim().is_empty() {
        primary.url_info_about = secondary.url_info_about.clone();
    }
    if primary.comments.trim().is_empty() && !secondary.comments.trim().is_empty() {
        primary.comments = secondary.comments.clone();
    }
}

fn push_unique_badge(badges: &mut Vec<String>, badge: &str) {
    let trimmed = badge.trim();
    if trimmed.is_empty() {
        return;
    }
    if !badges.iter().any(|b| b.eq_ignore_ascii_case(trimmed)) {
        badges.push(trimmed.to_owned());
    }
}

/// 纯函数：将主源（Registry + UWP）与 Scoop / Chocolatey / Winget 索引进行实体归并。
///
/// 规则：
/// - 主源全部保留；
/// - Scoop / Chocolatey 优先尝试匹配主源：命中则附加徽章与 `package_id`，保留主源原有分类；
///   未命中则作为独立条目保留（归入「绿色便携」）；
/// - Winget 仅做来源标注：命中则附加 `"winget"` 徽章与 `package_id`，绝不新增独立行。
pub fn merge_all_sources(
    registry_apps: Vec<InstalledApp>,
    uwp_apps: Vec<InstalledApp>,
    scoop_apps: Vec<InstalledApp>,
    chocolatey_apps: Vec<InstalledApp>,
    winget_entries: &[WingetEntry],
) -> MergeOutput {
    let total_before_merge =
        registry_apps.len() + uwp_apps.len() + scoop_apps.len() + chocolatey_apps.len();

    let mut primary_apps = Vec::with_capacity(registry_apps.len() + uwp_apps.len());
    primary_apps.extend(registry_apps);
    primary_apps.extend(uwp_apps);

    let mut merged_package_managers = 0usize;
    let mut standalone = Vec::new();
    let mut examples = Vec::new();

    for sec in scoop_apps.into_iter().chain(chocolatey_apps) {
        let mut matched_idx = None;
        let mut matched_reason = None;
        for (idx, prim) in primary_apps.iter().enumerate() {
            if let Some(reason) = match_primary_and_secondary(prim, &sec) {
                matched_idx = Some(idx);
                matched_reason = Some(reason);
                break;
            }
        }

        if let (Some(idx), Some(reason)) = (matched_idx, matched_reason) {
            apply_secondary_annotation(&mut primary_apps[idx], &sec);
            merged_package_managers += 1;
            if examples.len() < 12 {
                examples.push(MergeExample {
                    primary_name: primary_apps[idx].display_name().to_owned(),
                    secondary_source: sec.source_kind.label().to_owned(),
                    secondary_id: sec.package_id.clone(),
                    reason,
                });
            }
        } else {
            standalone.push(sec);
        }
    }

    primary_apps.extend(standalone);

    let (winget_annotated, winget_examples) =
        annotate_with_winget(&mut primary_apps, winget_entries);
    for ex in winget_examples {
        if examples.len() >= 12 {
            break;
        }
        examples.push(ex);
    }

    primary_apps.sort_unstable_by_key(|a| a.display_name().to_lowercase());
    let total_after_merge = primary_apps.len();

    MergeOutput {
        apps: primary_apps,
        merged_package_managers,
        winget_annotated,
        total_before_merge,
        total_after_merge,
        examples,
    }
}

/// 仅对已存在条目执行 Winget 来源标注（返回 `(成功标注条数, 样例)`）。
///
/// 匹配规则（保守，防止同名不同软件误标注）：
/// 1. 直接对比 `package_id` 或 `key_name`；
/// 2. 规范化名称一致（或去除尾随版本号/架构标记后一致），且：
///    - 版本一致或兼容（含前缀匹配），且发布者与 Winget ID 厂商前缀无冲突；或
///    - 版本为 `Unknown` / 差异较大时，要求发布者与 Winget ID 厂商前缀明确匹配；
/// 3. 若出现多个无倾向性冲突候选，宁可跳过也不错误合并。
pub fn annotate_with_winget(
    apps: &mut [InstalledApp],
    winget_entries: &[WingetEntry],
) -> (usize, Vec<MergeExample>) {
    let mut annotated_indices = HashSet::new();
    let mut examples = Vec::new();

    for wg in winget_entries {
        if wg.id.trim().is_empty() {
            continue;
        }
        let mut best_candidates: Vec<(usize, u8)> = Vec::new();
        for (idx, app) in apps.iter().enumerate() {
            if let Some(score) = score_winget_match(app, wg) {
                best_candidates.push((idx, score));
            }
        }
        if best_candidates.is_empty() {
            continue;
        }
        let max_score = best_candidates.iter().map(|&(_, s)| s).max().unwrap_or(0);
        let top: Vec<usize> = best_candidates
            .into_iter()
            .filter(|&(_, s)| s == max_score)
            .map(|(idx, _)| idx)
            .collect();

        // 若多条完全同分（例如 64 位与 32 位同一软件，或用户/系统双安装且包名相同），仅当最高分为高置信度 (>=2) 才标注；
        // 低分歧义时跳过，防止误标注。
        if top.len() > 1 && max_score < 3 {
            continue;
        }

        for idx in top {
            let app = &mut apps[idx];
            let was_annotated = app
                .source_badges
                .iter()
                .any(|b| b.eq_ignore_ascii_case("winget"));
            push_unique_badge(&mut app.source_badges, "winget");
            if app.package_id.trim().is_empty() || app.source_kind == SourceKind::Registry {
                app.package_id = wg.id.trim().to_owned();
            }
            if !was_annotated && annotated_indices.insert(idx) && examples.len() < 8 {
                examples.push(MergeExample {
                    primary_name: app.display_name().to_owned(),
                    secondary_source: "Winget".to_owned(),
                    secondary_id: wg.id.clone(),
                    reason: MergeReason::NameAndPublisherExact,
                });
            }
        }
    }

    (annotated_indices.len(), examples)
}

fn score_winget_match(app: &InstalledApp, wg: &WingetEntry) -> Option<u8> {
    if !app.package_id.is_empty() && app.package_id.eq_ignore_ascii_case(wg.id.trim()) {
        return Some(5);
    }

    let app_name = normalize_app_name(app.display_name());
    let wg_name = normalize_app_name(&wg.name);
    if app_name.is_empty() || wg_name.is_empty() {
        return None;
    }

    let app_base = strip_version_and_arch(&app_name, &app.version);
    let wg_base = strip_version_and_arch(&wg_name, &wg.version);
    let exact_name_match = app_name == wg_name;
    let base_name_match = !app_base.is_empty() && app_base == wg_base;
    if !exact_name_match && !base_name_match {
        return None;
    }

    let wg_vendor = wg
        .id
        .split('.')
        .next()
        .unwrap_or_default()
        .to_lowercase()
        .chars()
        .filter(|c| c.is_alphanumeric())
        .collect::<String>();
    let app_pub_compact: String = normalize_publisher(&app.publisher)
        .chars()
        .filter(|c| c.is_alphanumeric())
        .collect();

    let vendor_matches = !wg_vendor.is_empty()
        && !app_pub_compact.is_empty()
        && (app_pub_compact.contains(&wg_vendor) || wg_vendor.contains(&app_pub_compact));

    let ver_match = versions_compatible(&app.version, &wg.version);

    if exact_name_match && ver_match {
        return Some(if vendor_matches { 4 } else { 3 });
    }
    if base_name_match && ver_match {
        return Some(if vendor_matches { 3 } else { 2 });
    }
    if (exact_name_match || base_name_match) && vendor_matches {
        return Some(2);
    }

    None
}

fn strip_version_and_arch(name_lc: &str, version: &str) -> String {
    let mut s = name_lc.to_owned();
    let ver_lc = version.trim().to_lowercase();
    if !ver_lc.is_empty()
        && ver_lc != "unknown"
        && let Some(stripped) = s.strip_suffix(&ver_lc)
    {
        s = stripped.trim().to_owned();
    }
    for suffix in [
        "(user)", "(64-bit)", "(32-bit)", "(x64)", "(x86)", "x64", "x86",
    ] {
        if let Some(head) = s.strip_suffix(suffix) {
            s = head.trim().to_owned();
        }
    }
    // 兼容 "FlClash 版本 0.8.94"
    if let Some(head) = s.strip_suffix("版本") {
        s = head.trim().to_owned();
    }
    s
}

fn versions_compatible(v1: &str, v2: &str) -> bool {
    let a = v1.trim().to_ascii_lowercase();
    let b = v2.trim().to_ascii_lowercase();
    if a.is_empty() || b.is_empty() || a == "unknown" || b == "unknown" {
        return false;
    }
    if a == b {
        return true;
    }
    // 处理 1.2.3 vs 1.2.3.0 或 2.55.0 vs 2.55.0.5
    let trim_a = a.trim_end_matches(".0");
    let trim_b = b.trim_end_matches(".0");
    if !trim_a.is_empty() && trim_a == trim_b {
        return true;
    }
    a.starts_with(&format!("{b}.")) || b.starts_with(&format!("{a}."))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{AppCategory, Scope};

    #[test]
    fn merge_matches_by_location_product_code_and_name_publisher() {
        let primary_apps = vec![
            // 0: 将通过 InstallLocation 匹配 Scoop
            InstalledApp {
                key_name: "Git_is1".into(),
                scope: Some(Scope::User),
                name: "Git".into(),
                publisher: "The Git Development Community".into(),
                version: "2.47.0".into(),
                install_location: r"C:\Users\Alice\scoop\apps\git\current".into(),
                uninstall_string: r"C:\Users\Alice\scoop\apps\git\current\unins000.exe".into(),
                ..Default::default()
            },
            // 1: 将通过 ProductCode 匹配 Chocolatey
            InstalledApp {
                key_name: "{11111111-2222-3333-4444-555555555555}".into(),
                scope: Some(Scope::MachineX64),
                name: "7-Zip 24.08 (x64)".into(),
                publisher: "Igor Pavlov".into(),
                version: "24.08".into(),
                install_location: r"C:\Program Files\7-Zip".into(),
                uninstall_string: "MsiExec.exe /X{11111111-2222-3333-4444-555555555555}".into(),
                is_msi: true,
                ..Default::default()
            },
            // 2: 将通过 name + publisher 精确组合匹配 Chocolatey
            InstalledApp {
                key_name: "Bandizip".into(),
                scope: Some(Scope::MachineX64),
                name: "Bandizip".into(),
                publisher: "Bandisoft Inc.".into(),
                version: "7.47".into(),
                install_location: r"C:\Program Files\Bandizip".into(),
                uninstall_string: r"C:\Program Files\Bandizip\Uninstall.exe".into(),
                ..Default::default()
            },
        ];

        let scoop_apps = vec![
            // 匹配主源 0（注意目录指向具体的版本号 2.47.0，应识别同一 scoop 包根目录）
            InstalledApp {
                key_name: "scoop:git".into(),
                scope: Some(Scope::User),
                name: "git".into(),
                version: "2.47.0".into(),
                install_location: r"C:\Users\Alice\scoop\apps\git\2.47.0".into(),
                source_kind: SourceKind::Scoop,
                source_badges: vec!["scoop".into()],
                package_id: "git".into(),
                ..Default::default()
            },
            // 独立 Scoop 包 -> 不匹配主源，应保留为 Portable
            InstalledApp {
                key_name: "scoop:ripgrep".into(),
                scope: Some(Scope::User),
                name: "ripgrep".into(),
                version: "14.1.1".into(),
                install_location: r"C:\Users\Alice\scoop\apps\ripgrep\14.1.1".into(),
                source_kind: SourceKind::Scoop,
                source_badges: vec!["scoop".into()],
                package_id: "ripgrep".into(),
                ..Default::default()
            },
        ];

        let choco_apps = vec![
            InstalledApp {
                key_name: "choco:7zip.install".into(),
                scope: Some(Scope::MachineX64),
                name: "7-Zip".into(),
                publisher: "Igor Pavlov".into(),
                version: "24.8.0".into(),
                uninstall_string: "MsiExec.exe /X{11111111-2222-3333-4444-555555555555}".into(),
                source_kind: SourceKind::Chocolatey,
                source_badges: vec!["choco".into()],
                package_id: "7zip.install".into(),
                ..Default::default()
            },
            InstalledApp {
                key_name: "choco:bandizip".into(),
                scope: Some(Scope::MachineX64),
                name: "Bandizip".into(),
                publisher: "Bandisoft".into(),
                version: "7.47".into(),
                source_kind: SourceKind::Chocolatey,
                source_badges: vec!["choco".into()],
                package_id: "bandizip".into(),
                ..Default::default()
            },
        ];

        let winget_entries = vec![
            WingetEntry {
                name: "Bandizip".into(),
                id: "Bandisoft.Bandizip".into(),
                version: "7.47".into(),
                source: "winget".into(),
            },
            // 未在主源安装的 Winget 列表项 -> 绝不新增独立行
            WingetEntry {
                name: "Never Installed App".into(),
                id: "Ghost.NeverInstalled".into(),
                version: "1.0.0".into(),
                source: "winget".into(),
            },
        ];

        let out = merge_all_sources(
            primary_apps,
            Vec::new(),
            scoop_apps,
            choco_apps,
            &winget_entries,
        );

        assert_eq!(out.total_before_merge, 7);
        assert_eq!(out.merged_package_managers, 3);
        assert_eq!(out.winget_annotated, 1);
        assert_eq!(out.total_after_merge, 4);

        let git = out.apps.iter().find(|a| a.key_name == "Git_is1").unwrap();
        assert_eq!(git.source_kind, SourceKind::Registry);
        assert_eq!(git.category(), AppCategory::Apps);
        assert!(git.source_badges.contains(&"scoop".to_owned()));
        assert_eq!(git.package_id, "git");

        let bandizip = out.apps.iter().find(|a| a.key_name == "Bandizip").unwrap();
        assert!(bandizip.source_badges.contains(&"choco".to_owned()));
        assert!(bandizip.source_badges.contains(&"winget".to_owned()));

        let rg = out
            .apps
            .iter()
            .find(|a| a.key_name == "scoop:ripgrep")
            .unwrap();
        assert_eq!(rg.category(), AppCategory::Portable);

        assert!(
            !out.apps
                .iter()
                .any(|a| a.package_id == "Ghost.NeverInstalled")
        );
    }

    #[test]
    fn merge_counterexamples_never_merge_same_name_different_software() {
        // 反例 1：同名不同发布者（绝不错误合并）
        let win32_notes = InstalledApp {
            key_name: "AcmeNotes".into(),
            name: "Quick Notes".into(),
            publisher: "Acme Studio".into(),
            version: "2.0.0".into(),
            install_location: r"C:\Program Files\AcmeNotes".into(),
            uninstall_string: r"C:\Program Files\AcmeNotes\uninst.exe".into(),
            ..Default::default()
        };
        let scoop_notes = InstalledApp {
            key_name: "scoop:quick-notes".into(),
            name: "Quick Notes".into(),
            publisher: "Beta Labs".into(),
            version: "2.0.0".into(),
            install_location: r"C:\Users\Alice\scoop\apps\quick-notes\2.0.0".into(),
            source_kind: SourceKind::Scoop,
            source_badges: vec!["scoop".into()],
            package_id: "quick-notes".into(),
            ..Default::default()
        };
        assert_eq!(
            match_primary_and_secondary(&win32_notes, &scoop_notes),
            None
        );

        // 反例 2：同名但一方发布者为空（例如 Scoop manifest 无发布者字段）且安装目录不同
        let scoop_no_pub = InstalledApp {
            publisher: String::new(),
            ..scoop_notes.clone()
        };
        assert_eq!(
            match_primary_and_secondary(&win32_notes, &scoop_no_pub),
            None
        );

        // 反例 3：同名同发布者但安装目录明显不相交（分别安装在不同路径）
        let choco_other_dir = InstalledApp {
            key_name: "choco:quick-notes".into(),
            name: "Quick Notes".into(),
            publisher: "Acme Studio".into(),
            install_location: r"D:\PortableApps\QuickNotes".into(),
            source_kind: SourceKind::Chocolatey,
            source_badges: vec!["choco".into()],
            package_id: "quick-notes".into(),
            ..Default::default()
        };
        assert_eq!(
            match_primary_and_secondary(&win32_notes, &choco_other_dir),
            None
        );

        // 反例 4：同一母目录 D:\Tools 下的两个不同工具，绝不按路径前缀合并
        assert!(!match_install_location(
            r"D:\Tools\Alpha",
            r"D:\Tools\Beta",
            "Alpha",
            "Beta",
        ));
        assert!(!match_install_location(
            r"D:\Tools",
            r"D:\Tools\UnrelatedApp",
            "MyTools",
            "UnrelatedApp",
        ));
        // C:\Program Files 公共目录本身绝不参与匹配
        assert!(!match_install_location(
            r"C:\Program Files",
            r"C:\Program Files\Demo",
            "Demo",
            "Demo",
        ));

        // 完整跑一次 merge_all_sources 确认全部保留为独立条目
        let out = merge_all_sources(
            vec![win32_notes],
            Vec::new(),
            vec![scoop_notes],
            vec![choco_other_dir],
            &[],
        );
        assert_eq!(out.merged_package_managers, 0);
        assert_eq!(out.apps.len(), 3);
    }
}
