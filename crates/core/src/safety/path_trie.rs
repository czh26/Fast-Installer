//! 跨软件路径前缀树（Path Prefix Trie）排他校验。
//!
//! 在清理任何候选目录前，将本机所有「其他仍在安装状态」软件的
//! `InstallLocation`、`UninstallString` 所在目录与 `DisplayIcon` 所在目录
//! 按路径分量构建不区分大小写的前缀树：
//! - 若待删目录等于或为任一其他在装软件路径的**祖先目录**，立即阻断并列出涉事软件名；
//! - 自动过滤 `System32` 等系统宿主程序目录与纯 DLL 资源库，避免产生全盘误冲突；
//! - 支持排除正在被卸载的软件自身多个条目（如同时卸载同软件的 x86 与 x64 条目）。

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};

use crate::model::InstalledApp;
use crate::uninstall::{expand_env, split_command};

use super::path_guard::{KnownFoldersBlacklist, NormalizedPath, normalize_path, ordinal_eq};

/// 绝不应纳入跨软件路径树节点的系统宿主程序文件名（全小写）。
const SYSTEM_HOST_EXES: &[&str] = &[
    "msiexec.exe",
    "rundll32.exe",
    "regsvr32.exe",
    "cmd.exe",
    "powershell.exe",
    "pwsh.exe",
    "wscript.exe",
    "cscript.exe",
    "mshta.exe",
    "sdbinst.exe",
    "explorer.exe",
    "control.exe",
    "reg.exe",
    "sc.exe",
    "schtasks.exe",
    "taskkill.exe",
    "wmic.exe",
    "conhost.exe",
    "svchost.exe",
];

/// 纯资源/库文件扩展名（全小写），从 `DisplayIcon` 提取目录时予以排除。
const RESOURCE_BINARY_EXTS: &[&str] = &["dll", "ocx", "cpl", "mun", "sys", "drv", "tsp", "acm"];

/// 路径前缀树命中冲突时的详细信息。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConflictInfo {
    /// 与目标目录存在重合或包含关系的其他已安装软件名称列表。
    pub conflicting_apps: Vec<String>,
    /// 命中的具体子级或重合安装路径列表。
    pub matched_child_paths: Vec<PathBuf>,
}

impl ConflictInfo {
    /// 构造用于界面向用户解释冲突原因的简体中文描述。
    pub fn describe(&self) -> String {
        format!(
            "该目录还包含其他已安装软件的文件（{}），禁止整目录删除",
            self.conflicting_apps.join("、")
        )
    }
}

#[derive(Debug, Clone, Default)]
struct TrieNode {
    children: Vec<(String, TrieNode)>,
    apps_here: Vec<(String, PathBuf)>,
}

/// 基于其他在装软件路径构建的大小写不敏感路径分量前缀树。
#[derive(Debug, Clone, Default)]
pub struct PathPrefixTrie {
    root: TrieNode,
    recorded_count: usize,
}

impl PathPrefixTrie {
    /// 创建空前缀树。
    pub fn empty() -> Self {
        Self::default()
    }

    /// 根据全量软件列表构建排他前缀树，并自动排除正在卸载的目标软件（支持多个自身条目）。
    pub fn build(
        all_apps: &[InstalledApp],
        excluded_apps: &[&InstalledApp],
        blacklist: &KnownFoldersBlacklist,
    ) -> Self {
        let mut trie = Self::empty();
        for app in all_apps {
            if is_app_excluded_by_instances(app, excluded_apps) {
                continue;
            }
            trie.insert_app(app, blacklist);
        }
        trie
    }

    /// 根据显式传入的自身 `registry_path` 与 `key_name` 列表排除目标软件后构建前缀树。
    ///
    /// 适用于同软件存在 x86 / x64 双注册表条目或通过外部列表指定排除项的场景。
    pub fn build_with_exclusions(
        all_apps: &[InstalledApp],
        excluded_registry_paths: &[String],
        excluded_key_names: &[String],
        blacklist: &KnownFoldersBlacklist,
    ) -> Self {
        let mut trie = Self::empty();
        for app in all_apps {
            if is_app_excluded_by_keys(app, excluded_registry_paths, excluded_key_names) {
                continue;
            }
            trie.insert_app(app, blacklist);
        }
        trie
    }

    /// 返回前缀树内已记录的路径条目数。
    pub fn len(&self) -> usize {
        self.recorded_count
    }

    /// 前缀树是否为空。
    pub fn is_empty(&self) -> bool {
        self.recorded_count == 0
    }

    /// 将一个其他在装软件的安装路径、卸载程序目录与图标目录写入前缀树。
    pub fn insert_app(&mut self, app: &InstalledApp, blacklist: &KnownFoldersBlacklist) {
        let app_label = app.display_name().trim();
        let app_name = if app_label.is_empty() {
            app.key_name.trim()
        } else {
            app_label
        };
        if app_name.is_empty() {
            return;
        }

        for dir in extract_app_paths(app, blacklist) {
            self.insert_normalized(app_name, &dir);
        }
    }

    /// 手动插入一条规范化路径与所属软件名称（主要用于测试或扩展来源）。
    pub fn insert_path(&mut self, app_name: &str, path: &Path) {
        if let Ok(norm) = normalize_path(path) {
            self.insert_normalized(app_name, &norm);
        }
    }

    /// 判断候选目录 `candidate_dir` 是否等于或为任一其他在装软件路径的**祖先目录**。
    ///
    /// 若命中冲突，返回涉事软件名称与子路径列表；否则返回 `None`。
    pub fn conflicts(&self, candidate_dir: &Path) -> Option<ConflictInfo> {
        let norm = normalize_path(candidate_dir).ok()?;
        let mut cur = &self.root;
        for comp in norm.components() {
            cur = find_child(&cur.children, comp)?;
        }

        let mut apps = BTreeSet::new();
        let mut paths = BTreeSet::new();
        collect_subtree_entries(cur, &mut apps, &mut paths);

        if apps.is_empty() {
            return None;
        }
        Some(ConflictInfo {
            conflicting_apps: apps.into_iter().collect(),
            matched_child_paths: paths.into_iter().collect(),
        })
    }

    /// 检查给定文件或快捷方式路径是否意外落入其他已安装软件专属目录内部。
    ///
    /// 若该路径已位于目标软件自身已校验的 `target_install_dir` 内部，则不视作他人目录冲突。
    pub fn ancestor_owner_conflict(
        &self,
        candidate_path: &Path,
        target_install_dir: Option<&NormalizedPath>,
    ) -> Option<ConflictInfo> {
        let norm = normalize_path(candidate_path).ok()?;
        if let Some(target_dir) = target_install_dir
            && norm.starts_with_components(target_dir)
        {
            return None;
        }

        let mut cur = &self.root;
        let mut apps = BTreeSet::new();
        let mut paths = BTreeSet::new();

        for comp in norm.components() {
            let Some(next) = find_child(&cur.children, comp) else {
                break;
            };
            cur = next;
            for (app_name, recorded_path) in &cur.apps_here {
                // 若某个其他软件登记了一条过宽且恰好包含目标安装目录的错误路径，不因此误阻目标自身文件。
                if let Some(target_dir) = target_install_dir
                    && let Ok(rec_norm) = normalize_path(recorded_path)
                    && rec_norm.is_ancestor_or_equal(target_dir)
                {
                    continue;
                }
                apps.insert(app_name.clone());
                paths.insert(recorded_path.clone());
            }
        }

        if apps.is_empty() {
            None
        } else {
            Some(ConflictInfo {
                conflicting_apps: apps.into_iter().collect(),
                matched_child_paths: paths.into_iter().collect(),
            })
        }
    }

    fn insert_normalized(&mut self, app_name: &str, dir: &NormalizedPath) {
        let mut cur = &mut self.root;
        for comp in dir.components() {
            cur = get_or_insert_child(&mut cur.children, comp);
        }
        let pb = dir.to_path_buf();
        if !cur
            .apps_here
            .iter()
            .any(|(existing_name, _)| ordinal_eq(existing_name, app_name))
        {
            cur.apps_here.push((app_name.to_owned(), pb));
            self.recorded_count += 1;
        }
    }
}

fn find_child<'a>(children: &'a [(String, TrieNode)], comp: &str) -> Option<&'a TrieNode> {
    children
        .iter()
        .find(|(k, _)| ordinal_eq(k, comp))
        .map(|(_, node)| node)
}

fn get_or_insert_child<'a>(
    children: &'a mut Vec<(String, TrieNode)>,
    comp: &str,
) -> &'a mut TrieNode {
    if let Some(idx) = children.iter().position(|(k, _)| ordinal_eq(k, comp)) {
        return &mut children[idx].1;
    }
    children.push((comp.to_owned(), TrieNode::default()));
    let last = children.len() - 1;
    &mut children[last].1
}

fn collect_subtree_entries(
    node: &TrieNode,
    apps: &mut BTreeSet<String>,
    paths: &mut BTreeSet<PathBuf>,
) {
    for (app_name, path) in &node.apps_here {
        apps.insert(app_name.clone());
        paths.insert(path.clone());
    }
    for (_, child) in &node.children {
        collect_subtree_entries(child, apps, paths);
    }
}

fn is_app_excluded_by_instances(app: &InstalledApp, excluded_apps: &[&InstalledApp]) -> bool {
    excluded_apps.iter().any(|excl| {
        if app.source_kind != excl.source_kind {
            return false;
        }
        let app_reg = app.registry_path.trim();
        let excl_reg = excl.registry_path.trim();
        if !app_reg.is_empty() && !excl_reg.is_empty() {
            return ordinal_eq(app_reg, excl_reg);
        }
        // 一方拥有正式注册表卸载路径而另一方为空（例如注册表版软件 vs 便携/Scoop 独立安装）绝不视为同一实例。
        if app_reg.is_empty() != excl_reg.is_empty() {
            return false;
        }
        let app_key = app.key_name.trim();
        let excl_key = excl.key_name.trim();
        if !app_key.is_empty() && !excl_key.is_empty() && ordinal_eq(app_key, excl_key) {
            return app.scope == excl.scope;
        }
        false
    })
}

fn is_app_excluded_by_keys(
    app: &InstalledApp,
    excluded_registry_paths: &[String],
    excluded_key_names: &[String],
) -> bool {
    let reg = app.registry_path.trim();
    if !reg.is_empty()
        && excluded_registry_paths
            .iter()
            .any(|p| !p.trim().is_empty() && ordinal_eq(reg, p.trim()))
    {
        return true;
    }
    let key = app.key_name.trim();
    !key.is_empty()
        && excluded_key_names
            .iter()
            .any(|k| !k.trim().is_empty() && ordinal_eq(key, k.trim()))
}

fn extract_app_paths(app: &InstalledApp, blacklist: &KnownFoldersBlacklist) -> Vec<NormalizedPath> {
    let mut out = Vec::new();

    // 1) InstallLocation
    push_candidate_dir_raw(&app.install_location, blacklist, &mut out);

    // 2) UninstallString 与 QuietUninstallString 所在目录（过滤系统宿主进程）
    for raw_cmd in [&app.uninstall_string, &app.quiet_uninstall_string] {
        if let Some(dir) = extract_dir_from_command(raw_cmd) {
            push_normalized_if_safe(dir, blacklist, &mut out);
        }
    }

    // 3) DisplayIcon 所在目录（过滤系统目录与纯 DLL 资源库）
    if let Some(dir) = extract_dir_from_icon(&app.display_icon) {
        push_normalized_if_safe(dir, blacklist, &mut out);
    }

    out
}

fn push_candidate_dir_raw(
    raw: &str,
    blacklist: &KnownFoldersBlacklist,
    out: &mut Vec<NormalizedPath>,
) {
    let trimmed = raw.trim().trim_matches('"').trim();
    if trimmed.is_empty() {
        return;
    }
    let expanded = expand_env(trimmed);
    let clean = expanded.trim().trim_matches('"').trim();
    if clean.is_empty() {
        return;
    }
    if let Ok(norm) = normalize_path(Path::new(clean)) {
        push_normalized_if_safe(norm, blacklist, out);
    }
}

fn push_normalized_if_safe(
    norm: NormalizedPath,
    blacklist: &KnownFoldersBlacklist,
    out: &mut Vec<NormalizedPath>,
) {
    if blacklist.is_system_host_or_root_for_trie(&norm) {
        return;
    }
    if !out.iter().any(|existing| existing == &norm) {
        out.push(norm);
    }
}

fn extract_dir_from_command(raw_cmd: &str) -> Option<NormalizedPath> {
    let trimmed = raw_cmd.trim();
    if trimmed.is_empty() {
        return None;
    }
    let expanded = expand_env(trimmed);
    let (exe_raw, _params) = split_command(&expanded);
    let exe_clean = exe_raw.trim().trim_matches('"').trim();
    if exe_clean.is_empty() || (!exe_clean.contains('\\') && !exe_clean.contains('/')) {
        return None;
    }

    let exe_path = Path::new(exe_clean);
    let file_name = exe_path.file_name()?.to_str()?;
    let lower_name = file_name.to_ascii_lowercase();
    if SYSTEM_HOST_EXES.contains(&lower_name.as_str()) {
        return None;
    }
    if is_resource_binary_name(&lower_name) {
        return None;
    }

    let parent = exe_path.parent()?;
    normalize_path(parent).ok()
}

fn extract_dir_from_icon(raw_icon: &str) -> Option<NormalizedPath> {
    let trimmed = raw_icon.trim();
    if trimmed.is_empty() {
        return None;
    }
    let path_part = if let Some(rest) = trimmed.strip_prefix('"') {
        rest.split('"').next().unwrap_or_default()
    } else if let Some((before_comma, after_comma)) = trimmed.rsplit_once(',') {
        let after_t = after_comma.trim();
        if !after_t.is_empty()
            && after_t
                .strip_prefix(['-', '+'])
                .unwrap_or(after_t)
                .bytes()
                .all(|b| b.is_ascii_digit())
        {
            before_comma
        } else {
            trimmed
        }
    } else {
        trimmed
    };

    let expanded = expand_env(path_part.trim());
    let clean = expanded.trim().trim_matches('"').trim();
    if clean.is_empty() || (!clean.contains('\\') && !clean.contains('/')) {
        return None;
    }

    let icon_path = Path::new(clean);
    let file_name = icon_path.file_name()?.to_str()?;
    let lower_name = file_name.to_ascii_lowercase();
    if SYSTEM_HOST_EXES.contains(&lower_name.as_str()) || is_resource_binary_name(&lower_name) {
        return None;
    }

    let parent = icon_path.parent()?;
    normalize_path(parent).ok()
}

fn is_resource_binary_name(file_name_lower: &str) -> bool {
    let Some((_, ext)) = file_name_lower.rsplit_once('.') else {
        return false;
    };
    RESOURCE_BINARY_EXTS.contains(&ext)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::Scope;

    fn make_app(
        key: &str,
        scope: Scope,
        name: &str,
        install_loc: &str,
        uninst: &str,
        icon: &str,
    ) -> InstalledApp {
        InstalledApp {
            key_name: key.into(),
            scope: Some(scope),
            registry_path: scope.registry_path(key),
            name: name.into(),
            install_location: install_loc.into(),
            uninstall_string: uninst.into(),
            display_icon: icon.into(),
            ..Default::default()
        }
    }

    #[test]
    fn trie_filters_system32_and_dll_icons_and_detects_ancestors() {
        let mut bl = KnownFoldersBlacklist::empty_for_test();
        bl.add_protected_subtree(Path::new(r"C:\Windows"), "Windows");
        bl.add_protected_exact_dir(Path::new(r"C:\Program Files"), "Program Files");

        let target = make_app(
            "SoloApp",
            Scope::MachineX64,
            "SoloApp",
            r"D:\Apps\SoloApp",
            r"C:\Windows\System32\msiexec.exe /x {1111}",
            r"C:\Windows\System32\shell32.dll,0",
        );
        let msi_other = make_app(
            "OtherMsi",
            Scope::MachineX64,
            "OtherMsi",
            r"D:\Apps\OtherMsi",
            r"C:\Windows\System32\msiexec.exe /x {2222}",
            r"D:\SharedRes\icons.dll,-10",
        );
        let tool_a = make_app(
            "ToolA",
            Scope::User,
            "ToolA",
            r"D:\Tools\ToolA",
            r#""D:\Tools\ToolA\uninst.exe""#,
            "",
        );
        let tool_b = make_app(
            "ToolB",
            Scope::User,
            "ToolB",
            "",
            r#""D:\Tools\ToolB\uninstall.exe" /S"#,
            r"D:\Tools\ToolB\toolb.exe,0",
        );

        let all = vec![target.clone(), msi_other, tool_a, tool_b];
        let trie = PathPrefixTrie::build(&all, &[&target], &bl);

        // SoloApp 自身不冲突；SharedRes\icons.dll（纯 DLL）与 System32\msiexec.exe 均未污染前缀树
        assert!(trie.conflicts(Path::new(r"D:\Apps\SoloApp")).is_none());
        assert!(trie.conflicts(Path::new(r"D:\SharedRes")).is_none());

        // D:\Tools 是 ToolA 与 ToolB 的共享父目录，必须返回二者名称
        let conflict = trie
            .conflicts(Path::new(r"d:\tools\"))
            .expect("D:\\Tools 应检测到子级冲突");
        assert_eq!(conflict.conflicting_apps, vec!["ToolA", "ToolB"]);
        assert_eq!(conflict.matched_child_paths.len(), 2);

        // 完全重合其他在装软件路径也必须冲突
        let exact = trie
            .conflicts(Path::new(r"\\?\D:\Tools\ToolB"))
            .expect("完全重合 ToolB 应触发冲突");
        assert_eq!(exact.conflicting_apps, vec!["ToolB"]);
    }

    #[test]
    fn trie_supports_excluding_dual_x86_and_x64_self_entries() {
        let bl = KnownFoldersBlacklist::empty_for_test();
        let app_x64 = make_app(
            "DualApp",
            Scope::MachineX64,
            "DualApp (64-bit)",
            r"D:\Apps\DualApp",
            "",
            "",
        );
        let app_x86 = make_app(
            "DualApp",
            Scope::MachineX86,
            "DualApp (32-bit)",
            r"D:\Apps\DualApp",
            "",
            "",
        );
        let unrelated = make_app(
            "Other",
            Scope::MachineX64,
            "Other",
            r"D:\Apps\Other",
            "",
            "",
        );
        let all = vec![app_x64.clone(), app_x86.clone(), unrelated];

        // 仅卸载 64 位条目时，32 位条目仍在安装，因此共享目录必须受保护
        let trie_only_x64 = PathPrefixTrie::build(&all, &[&app_x64], &bl);
        let c = trie_only_x64
            .conflicts(Path::new(r"D:\Apps\DualApp"))
            .expect("32 位版本仍在装时不应删除共享目录");
        assert_eq!(c.conflicting_apps, vec!["DualApp (32-bit)"]);

        // 同时传入 x64 与 x86 两个自身条目一起卸载时，才允许释放 DualApp 目录
        let trie_both = PathPrefixTrie::build(&all, &[&app_x64, &app_x86], &bl);
        assert!(trie_both.conflicts(Path::new(r"D:\Apps\DualApp")).is_none());

        // 通过 registry_path / key_name 列表排除同样生效
        let trie_by_keys = PathPrefixTrie::build_with_exclusions(
            &all,
            &[app_x64.registry_path, app_x86.registry_path],
            &[],
            &bl,
        );
        assert!(
            trie_by_keys
                .conflicts(Path::new(r"D:\Apps\DualApp"))
                .is_none()
        );
    }
}
