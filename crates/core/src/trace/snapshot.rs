//! 注册表增量快照与非 NTFS/重置降级目录快照比对引擎。
//!
//! # 设计要点
//! - **注册表两级 + 热点子树混合快照**：
//!   - 常规分支（`HKLM\SOFTWARE` 64/32 位视图、`HKCU\Software`）仅采集前 2 级子键名及
//!     `ftLastWriteTime`（直接由 `RegEnumKeyExW` 返回，无需逐个打开 2 级子键，速度极快）；
//!   - 热点子树（`Uninstall`、`Run`、`RunOnce`、`App Paths`、`Services`）深入采集完整键名与
//!     值哈希（[`RegValueDigest`]），安装后可精确计算 `AddedKey` / `ModifiedValue` / `RemovedValue` 等差异；
//!   - 对比快照时仅对新增或 `ftLastWriteTime` 发生变化的两级节点做深入扫描；
//!   - 支持通过 [`RegistrySnapshotConfig::test_roots`] 注入隔离测试根前缀
//!     （如 `HKCU\Software\FastUninstallerTest\<unique>`），确保单测零污染真实 `HKLM`/`HKCU`。
//! - **目录快照降级方案**：
//!   - 当固定卷不支持 NTFS USN 日志（如 ReFS/FAT32/exFAT）或安装期间 `UsnJournalID` 重置时，
//!     对热点安装目录执行两级快照对比，并对新出现的子目录做有界深度补全枚举；
//!   - 支持传入测试根路径列表，完全隔离在 `std::env::temp_dir()` 中测试。

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::time::{Instant, SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};
use windows::Win32::Foundation::{
    ERROR_ACCESS_DENIED, ERROR_NO_MORE_ITEMS, ERROR_SUCCESS, FILETIME,
};
use windows::Win32::System::Registry::{HKEY, RegEnumKeyExW, RegQueryInfoKeyW};
use windows::core::PWSTR;
use windows_registry::Key;

use crate::ipc::protocol::{RegistryHive, RegistryView, UserContext};
use crate::leftovers::files::enumerate_dir;
use crate::quarantine::reg_hive::open_reg_key_with_ctx;

/// Windows `FILETIME`（1601-01-01）与 Unix Epoch（1970-01-01）之间相差的 100ns 滴答数。
const WINDOWS_TO_UNIX_EPOCH_TICKS: u64 = 116_444_736_000_000_000;

/// 单节点最大子键枚举保护上限（防止异常巨大键拖慢快照）。
const DEFAULT_MAX_SUBKEYS_PER_NODE: usize = 8_000;

/// 热点节点单键最大值枚举上限。
const DEFAULT_MAX_VALUES_PER_KEY: usize = 4_000;

/// 新增非热点分支深入枚举时的最大相对深度。
const NEW_SUBTREE_MAX_DEPTH: usize = 8;

/// 新增非热点分支单棵子树最多收集的子键总数。
const NEW_SUBTREE_MAX_KEYS: usize = 1_500;

/// 热点子树全量采集时的最大递归深度。
const HOTSPOT_MAX_DEPTH: usize = 6;

/// 目录降级快照每根路径最大条目数上限。
const DEFAULT_MAX_DIR_ENTRIES_PER_ROOT: usize = 8_000;

/// 降级模式下发现新增目录后，补全子文件/子目录的最大数量上限。
const NEW_DIR_WALK_MAX_ENTRIES: usize = 1_000;

/// 降级模式下发现新增目录后，补全枚举的最大深度。
const NEW_DIR_WALK_MAX_DEPTH: usize = 6;

/// 注册表测试隔离根映射条目。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RegistryTestRootMapping {
    /// 逻辑展示根前缀（用于报告/匹配，例如 `"HKLM\\SOFTWARE"` 或 `"HKCU\\Software\\...\Uninstall"`）。
    pub label: String,
    /// 实际访问的物理 Hive（隔离测试一律设为 [`RegistryHive::Hkcu`]）。
    pub hive: RegistryHive,
    /// 注册表视图。
    pub view: RegistryView,
    /// 相对物理根的测试子键路径（例如 `"Software\\FastUninstallerTest\\case1\\HKLM64\\SOFTWARE"`）。
    pub root_path: String,
    /// 是否按热点子树执行全深度键+值哈希快照（`false` 时按两级 `ftLastWriteTime` 轻量快照）。
    pub is_hotspot: bool,
    /// 若该根映射模拟某个逻辑 `Uninstall` 子树（如测试模拟 `HKLM\...\Uninstall`），则标记为 `true`。
    pub is_uninstall_root: bool,
}

/// 注册表快照采集配置。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RegistrySnapshotConfig {
    /// 可选自定义根映射（测试隔离时传入，避免接触真实 `HKLM`/`HKCU`）。
    pub test_roots: Option<Vec<RegistryTestRootMapping>>,
    /// 用户上下文（在提权上下文中把 `HKCU` 自动映射到 `HKEY_USERS\<user_sid>`）。
    pub user_context: Option<UserContext>,
    /// 是否采集热点子树（`Uninstall` / `Run` / `RunOnce` / `App Paths` / `Services`）。
    pub capture_hotspots: bool,
    /// 单层最多枚举子键数上限。
    pub max_subkeys_per_node: usize,
    /// 单键最多枚举值数上限。
    pub max_values_per_key: usize,
}

impl Default for RegistrySnapshotConfig {
    fn default() -> Self {
        Self {
            test_roots: None,
            user_context: None,
            capture_hotspots: true,
            max_subkeys_per_node: DEFAULT_MAX_SUBKEYS_PER_NODE,
            max_values_per_key: DEFAULT_MAX_VALUES_PER_KEY,
        }
    }
}

impl RegistrySnapshotConfig {
    /// 构造严格隔离在 `HKCU\<test_base_subpath>` 下的测试配置（不碰真实 `HKLM`/`HKCU` 全局键）。
    ///
    /// 约定测试路径布局：
    /// - `<base>\HKLM64\SOFTWARE` -> 两级根
    /// - `<base>\HKLM32\SOFTWARE` -> 两级根
    /// - `<base>\HKCU\Software` -> 两级根
    /// - `<base>\HKLM64\SOFTWARE\Microsoft\Windows\CurrentVersion\{Uninstall,Run,RunOnce,App Paths}` -> 热点
    /// - `<base>\HKLM32\SOFTWARE\Microsoft\Windows\CurrentVersion\{Uninstall,Run,RunOnce,App Paths}` -> 热点
    /// - `<base>\HKCU\Software\Microsoft\Windows\CurrentVersion\{Uninstall,Run,RunOnce}` -> 热点
    /// - `<base>\HKLM64\SYSTEM\CurrentControlSet\Services` -> 热点
    pub fn isolated_test(test_base_subpath: impl Into<String>) -> Self {
        let base = test_base_subpath.into().trim_matches('\\').to_owned();
        let mappings = vec![
            RegistryTestRootMapping {
                label: "HKLM\\SOFTWARE".to_owned(),
                hive: RegistryHive::Hkcu,
                view: RegistryView::Default,
                root_path: format!("{base}\\HKLM64\\SOFTWARE"),
                is_hotspot: false,
                is_uninstall_root: false,
            },
            RegistryTestRootMapping {
                label: "HKLM\\SOFTWARE\\WOW6432Node".to_owned(),
                hive: RegistryHive::Hkcu,
                view: RegistryView::Default,
                root_path: format!("{base}\\HKLM32\\SOFTWARE"),
                is_hotspot: false,
                is_uninstall_root: false,
            },
            RegistryTestRootMapping {
                label: "HKCU\\Software".to_owned(),
                hive: RegistryHive::Hkcu,
                view: RegistryView::Default,
                root_path: format!("{base}\\HKCU\\Software"),
                is_hotspot: false,
                is_uninstall_root: false,
            },
            RegistryTestRootMapping {
                label: "HKLM\\Uninstall(x64)".to_owned(),
                hive: RegistryHive::Hkcu,
                view: RegistryView::Default,
                root_path: format!(
                    "{base}\\HKLM64\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Uninstall"
                ),
                is_hotspot: true,
                is_uninstall_root: true,
            },
            RegistryTestRootMapping {
                label: "HKLM\\Uninstall(x86)".to_owned(),
                hive: RegistryHive::Hkcu,
                view: RegistryView::Default,
                root_path: format!(
                    "{base}\\HKLM32\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Uninstall"
                ),
                is_hotspot: true,
                is_uninstall_root: true,
            },
            RegistryTestRootMapping {
                label: "HKCU\\Uninstall".to_owned(),
                hive: RegistryHive::Hkcu,
                view: RegistryView::Default,
                root_path: format!(
                    "{base}\\HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Uninstall"
                ),
                is_hotspot: true,
                is_uninstall_root: true,
            },
            RegistryTestRootMapping {
                label: "HKLM\\Run(x64)".to_owned(),
                hive: RegistryHive::Hkcu,
                view: RegistryView::Default,
                root_path: format!(
                    "{base}\\HKLM64\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Run"
                ),
                is_hotspot: true,
                is_uninstall_root: false,
            },
            RegistryTestRootMapping {
                label: "HKLM\\RunOnce(x64)".to_owned(),
                hive: RegistryHive::Hkcu,
                view: RegistryView::Default,
                root_path: format!(
                    "{base}\\HKLM64\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\RunOnce"
                ),
                is_hotspot: true,
                is_uninstall_root: false,
            },
            RegistryTestRootMapping {
                label: "HKLM\\App Paths(x64)".to_owned(),
                hive: RegistryHive::Hkcu,
                view: RegistryView::Default,
                root_path: format!(
                    "{base}\\HKLM64\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\App Paths"
                ),
                is_hotspot: true,
                is_uninstall_root: false,
            },
            RegistryTestRootMapping {
                label: "HKCU\\Run".to_owned(),
                hive: RegistryHive::Hkcu,
                view: RegistryView::Default,
                root_path: format!(
                    "{base}\\HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Run"
                ),
                is_hotspot: true,
                is_uninstall_root: false,
            },
            RegistryTestRootMapping {
                label: "HKCU\\RunOnce".to_owned(),
                hive: RegistryHive::Hkcu,
                view: RegistryView::Default,
                root_path: format!(
                    "{base}\\HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\RunOnce"
                ),
                is_hotspot: true,
                is_uninstall_root: false,
            },
            RegistryTestRootMapping {
                label: "HKLM\\Services".to_owned(),
                hive: RegistryHive::Hkcu,
                view: RegistryView::Default,
                root_path: format!("{base}\\HKLM64\\SYSTEM\\CurrentControlSet\\Services"),
                is_hotspot: true,
                is_uninstall_root: false,
            },
        ];

        Self {
            test_roots: Some(mappings),
            user_context: None,
            capture_hotspots: true,
            max_subkeys_per_node: DEFAULT_MAX_SUBKEYS_PER_NODE,
            max_values_per_key: DEFAULT_MAX_VALUES_PER_KEY,
        }
    }
}

/// 注册表值摘要（用于增量比对而不保存大体积原始二进制数据）。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct RegValueDigest {
    /// Win32 注册表值类型码（`REG_SZ = 1` 等）。
    pub reg_type: u32,
    /// FNV-1a 64 位内容哈希。
    pub hash64: u64,
    /// 原始字节长度。
    pub byte_len: usize,
}

/// 注册表第 2 级子键元数据。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RegLevel2Entry {
    /// 保留原始大小写的子键名。
    pub original_name: String,
    /// Win32 `ftLastWriteTime`（100ns 滴答拼接 `u64`）。
    pub last_write_ft: u64,
}

/// 注册表第 1 级子键元数据（含其第 2 级子键表）。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RegLevel1Entry {
    /// 保留原始大小写的子键名。
    pub original_name: String,
    /// 第 1 级子键自身的 `ftLastWriteTime`。
    pub last_write_ft: u64,
    /// 第 2 级子键表（以小写键名作索引）。
    pub level2: BTreeMap<String, RegLevel2Entry>,
}

/// 单个注册表根的两级轻量快照。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RegTwoLevelRoot {
    /// 逻辑展示根名。
    pub label: String,
    /// 物理 Root Hive。
    pub hive: RegistryHive,
    /// 注册表视图。
    pub view: RegistryView,
    /// 相对物理 Root 的子键路径。
    pub root_path: String,
    /// 第 1 级子键表（以小写键名作索引）。
    pub level1: BTreeMap<String, RegLevel1Entry>,
}

/// 热点子树中的单个节点快照（含完整子键与值哈希）。
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct RegHotspotNode {
    /// 原始大小写节点名。
    pub original_name: String,
    /// 自身 `ftLastWriteTime`。
    pub last_write_ft: u64,
    /// 值的完整列表（以小写值名作索引 -> `(原始值名, 摘要)`）。
    pub values: BTreeMap<String, (String, RegValueDigest)>,
    /// 子键完整树（以小写子键名作索引）。
    pub subkeys: BTreeMap<String, RegHotspotNode>,
}

/// 单个热点子树的完整快照记录。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RegHotspotRootSnapshot {
    /// 逻辑展示根名。
    pub label: String,
    /// 物理 Root Hive。
    pub hive: RegistryHive,
    /// 注册表视图。
    pub view: RegistryView,
    /// 相对物理 Root 的子键路径。
    pub root_path: String,
    /// 是否属于 `Uninstall` 注册表根（用于自动识别新安装程序 `app_id`）。
    pub is_uninstall_root: bool,
    /// 根节点内容（根键不存在时为 `None`）。
    pub root_node: Option<RegHotspotNode>,
}

/// 一次注册表全量增量快照。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RegistrySnapshot {
    /// 快照采集时刻的 Windows `FILETIME` 滴答时间戳。
    pub captured_at_ft: u64,
    /// 采集耗时（毫秒）。
    pub elapsed_ms: u64,
    /// 采集时使用的用户上下文。
    pub user_context: UserContext,
    /// 两级结构快照列表（`HKLM\SOFTWARE` x64/x86、`HKCU\Software` 或测试根）。
    pub two_level_roots: Vec<RegTwoLevelRoot>,
    /// 热点子树全深度键值哈希快照。
    pub hotspot_roots: Vec<RegHotspotRootSnapshot>,
    /// 采集过程中的温和告警（例如局部子键拒绝访问）。
    pub warnings: Vec<String>,
}

/// 注册表差分变更类型。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum RegistryChangeAction {
    /// 安装期间新建的注册表键。
    AddedKey,
    /// 安装期间写入或更新的已有注册表键。
    ModifiedKey,
    /// 安装期间被删除的注册表键。
    RemovedKey,
    /// 安装期间新增的注册表值。
    AddedValue,
    /// 安装期间内容或类型发生变化的注册表值。
    ModifiedValue,
    /// 安装期间被删除的注册表值。
    RemovedValue,
}

impl RegistryChangeAction {
    /// 返回简明中文动作标签。
    pub fn label(self) -> &'static str {
        match self {
            Self::AddedKey => "新建键",
            Self::ModifiedKey => "修改键",
            Self::RemovedKey => "删除键",
            Self::AddedValue => "新建值",
            Self::ModifiedValue => "修改值",
            Self::RemovedValue => "删除值",
        }
    }
}

/// 单条注册表差异记录。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RegDiffEntry {
    /// 注册表根。
    pub hive: RegistryHive,
    /// 注册表视图。
    pub view: RegistryView,
    /// 相对根键的子键路径。
    pub key_path: String,
    /// 受影响的值名（键级变更为 `None`；`(Default)` 值为 `Some("")`）。
    pub value_name: Option<String>,
    /// 变更类型。
    pub action: RegistryChangeAction,
    /// 是否来自热点子树（`Uninstall` / `Run` / `RunOnce` / `App Paths` / `Services`）。
    pub is_hotspot: bool,
    /// 是否属于 `Uninstall` 子树下的新增软件主子键（即潜在 `app_id`）。
    pub is_uninstall_entry: bool,
    /// 格式化展示完整路径（如 `HKLM\SOFTWARE\...`）。
    pub full_path: String,
    /// 变更前值摘要（仅 `ModifiedValue` / `RemovedValue` 有值）。
    pub old_digest: Option<RegValueDigest>,
    /// 变更后值摘要（仅 `AddedValue` / `ModifiedValue` 有值）。
    pub new_digest: Option<RegValueDigest>,
}

/// 安装前后注册表快照比对汇总。
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct RegSnapshotDiff {
    /// 全部注册表差异明细（稳定排序）。
    pub changes: Vec<RegDiffEntry>,
    /// 安装期间在 `Uninstall` 热点子树中新增的顶层软件条目（可用于自动匹配 `app_id`）。
    pub added_uninstall_keys: Vec<DetectedUninstallKey>,
}

/// 注册表快照中检测到的新增 `Uninstall` 条目线索。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DetectedUninstallKey {
    /// 注册表根。
    pub hive: RegistryHive,
    /// 注册表视图。
    pub view: RegistryView,
    /// 物理相对子键路径（可唯一标识并读取该键）。
    pub key_path: String,
    /// 完整带根前缀注册表路径（如 `HKLM\SOFTWARE\...\Uninstall\MyApp`）。
    pub full_path: String,
    /// `Uninstall` 下的末级子键名（如 `MyApp` 或 `{GUID}`）。
    pub key_name: String,
}

#[derive(Debug, Clone)]
struct RootTarget {
    label: String,
    hive: RegistryHive,
    view: RegistryView,
    root_path: String,
    is_hotspot: bool,
    is_uninstall_root: bool,
}

/// 采集当前注册表增量快照（两级结构 + `ftLastWriteTime` + 热点子树值哈希）。
///
/// 当 `cfg.test_roots` 为 `Some` 时仅扫描指定隔离测试前缀，不访问系统真实 `HKLM`/`HKCU`。
pub fn capture_registry_snapshot(cfg: &RegistrySnapshotConfig) -> RegistrySnapshot {
    let start = Instant::now();
    let captured_at_ft = current_windows_filetime_u64();
    let user_ctx = cfg.user_context.clone().unwrap_or_default();
    let targets = resolve_targets(cfg);

    let mut two_level_roots = Vec::new();
    let mut hotspot_roots = Vec::new();
    let mut warnings = Vec::new();

    for target in targets {
        if target.is_hotspot {
            if !cfg.capture_hotspots {
                continue;
            }
            let root_node = capture_hotspot_root(
                &user_ctx,
                &target,
                cfg.max_subkeys_per_node.max(1),
                cfg.max_values_per_key.max(1),
                &mut warnings,
            );
            hotspot_roots.push(RegHotspotRootSnapshot {
                label: target.label,
                hive: target.hive,
                view: target.view,
                root_path: target.root_path,
                is_uninstall_root: target.is_uninstall_root,
                root_node,
            });
        } else {
            let two_level = capture_two_level_root(
                &user_ctx,
                &target,
                cfg.max_subkeys_per_node.max(1),
                &mut warnings,
            );
            two_level_roots.push(two_level);
        }
    }

    RegistrySnapshot {
        captured_at_ft,
        elapsed_ms: start.elapsed().as_millis() as u64,
        user_context: user_ctx,
        two_level_roots,
        hotspot_roots,
        warnings,
    }
}

/// 比对安装前后两份注册表快照，并在需要时针对新增两级子键深入实时枚举子键树。
pub fn diff_registry_snapshots(
    pre: &RegistrySnapshot,
    post: &RegistrySnapshot,
    cfg: &RegistrySnapshotConfig,
) -> RegSnapshotDiff {
    let user_ctx = cfg.user_context.as_ref().unwrap_or(&post.user_context);
    let max_subkeys = cfg.max_subkeys_per_node.max(1);
    let mut changes: Vec<RegDiffEntry> = Vec::new();
    let mut added_uninstall_keys: Vec<DetectedUninstallKey> = Vec::new();

    let hotspot_prefixes_lower: Vec<(RegistryHive, RegistryView, String)> = post
        .hotspot_roots
        .iter()
        .map(|h| {
            (
                h.hive,
                h.view,
                h.root_path.trim_matches('\\').to_ascii_lowercase(),
            )
        })
        .collect();

    // 1) 精确对比热点子树（Uninstall / Run / RunOnce / App Paths / Services）。
    for post_hs in &post.hotspot_roots {
        let pre_hs = pre.hotspot_roots.iter().find(|p| {
            p.hive == post_hs.hive
                && p.view == post_hs.view
                && p.root_path.eq_ignore_ascii_case(&post_hs.root_path)
        });
        let pre_node = pre_hs.and_then(|p| p.root_node.as_ref());
        let post_node = post_hs.root_node.as_ref();

        match (pre_node, post_node) {
            (None, None) => {}
            (None, Some(pn)) => {
                // 热点根自身（如 Uninstall / Run / RunOnce）首次出现时仅作为容器，
                // 根下的直接值作为 AddedValue 记录，各子键再作为直接孩子走热点子树递归（标记 Uninstall 直接子键）。
                for (val_name, digest) in pn.values.values() {
                    changes.push(make_reg_diff_entry(
                        post_hs.hive,
                        post_hs.view,
                        post_hs.root_path.clone(),
                        Some(val_name.clone()),
                        RegistryChangeAction::AddedValue,
                        true,
                        false,
                        None,
                        Some(*digest),
                    ));
                }
                for sub in pn.subkeys.values() {
                    let child_path = join_reg_path(&post_hs.root_path, &sub.original_name);
                    emit_hotspot_subtree_added(
                        post_hs.hive,
                        post_hs.view,
                        &child_path,
                        sub,
                        post_hs.is_uninstall_root,
                        true,
                        &mut changes,
                        &mut added_uninstall_keys,
                    );
                }
            }
            (Some(old_n), None) => {
                let _ = old_n;
                changes.push(make_reg_diff_entry(
                    post_hs.hive,
                    post_hs.view,
                    post_hs.root_path.clone(),
                    None,
                    RegistryChangeAction::RemovedKey,
                    true,
                    false,
                    None,
                    None,
                ));
            }
            (Some(old_n), Some(new_n)) => {
                diff_hotspot_node_pair(
                    post_hs.hive,
                    post_hs.view,
                    &post_hs.root_path,
                    old_n,
                    new_n,
                    post_hs.is_uninstall_root,
                    0,
                    &mut changes,
                    &mut added_uninstall_keys,
                );
            }
        }
    }

    // 2) 对比两级非热点根（HKLM\SOFTWARE 64/32 与 HKCU\Software），对新增或 ftLastWriteTime 变化的键深入扫描。
    for post_root in &post.two_level_roots {
        let pre_root = pre.two_level_roots.iter().find(|p| {
            p.hive == post_root.hive
                && p.view == post_root.view
                && p.root_path.eq_ignore_ascii_case(&post_root.root_path)
        });

        let Some(pre_root) = pre_root else {
            // 整个根新增（如测试中新建根）。
            for l1 in post_root.level1.values() {
                let l1_path = join_reg_path(&post_root.root_path, &l1.original_name);
                if is_under_hotspot(
                    post_root.hive,
                    post_root.view,
                    &l1_path,
                    &hotspot_prefixes_lower,
                ) {
                    continue;
                }
                deep_collect_added_subtree(
                    user_ctx,
                    post_root.hive,
                    post_root.view,
                    &l1_path,
                    &hotspot_prefixes_lower,
                    max_subkeys,
                    0,
                    &mut changes,
                );
            }
            continue;
        };

        // 2a) 检查 L1 删除。
        for (l1_lower, pre_l1) in &pre_root.level1 {
            if is_wow64_mirror_under_native64(post_root, l1_lower) {
                continue;
            }
            if !post_root.level1.contains_key(l1_lower) {
                let path = join_reg_path(&post_root.root_path, &pre_l1.original_name);
                if !is_under_hotspot(
                    post_root.hive,
                    post_root.view,
                    &path,
                    &hotspot_prefixes_lower,
                ) {
                    changes.push(make_reg_diff_entry(
                        post_root.hive,
                        post_root.view,
                        path,
                        None,
                        RegistryChangeAction::RemovedKey,
                        false,
                        false,
                        None,
                        None,
                    ));
                }
            }
        }

        // 2b) 检查 L1 新增及 L2 差异。
        for (l1_lower, post_l1) in &post_root.level1 {
            if is_wow64_mirror_under_native64(post_root, l1_lower) {
                continue;
            }
            let l1_path = join_reg_path(&post_root.root_path, &post_l1.original_name);
            let Some(pre_l1) = pre_root.level1.get(l1_lower) else {
                // 新建 L1 键：深入遍历 L1 及全部新建子键，剔除已被热点覆盖的子路径。
                if !is_under_hotspot(
                    post_root.hive,
                    post_root.view,
                    &l1_path,
                    &hotspot_prefixes_lower,
                ) {
                    deep_collect_added_subtree(
                        user_ctx,
                        post_root.hive,
                        post_root.view,
                        &l1_path,
                        &hotspot_prefixes_lower,
                        max_subkeys,
                        0,
                        &mut changes,
                    );
                }
                continue;
            };

            // L1 已存在，检查 L2 删除。
            for (l2_lower, pre_l2) in &pre_l1.level2 {
                if !post_l1.level2.contains_key(l2_lower) {
                    let l2_path = join_reg_path(&l1_path, &pre_l2.original_name);
                    if !is_under_hotspot(
                        post_root.hive,
                        post_root.view,
                        &l2_path,
                        &hotspot_prefixes_lower,
                    ) {
                        changes.push(make_reg_diff_entry(
                            post_root.hive,
                            post_root.view,
                            l2_path,
                            None,
                            RegistryChangeAction::RemovedKey,
                            false,
                            false,
                            None,
                            None,
                        ));
                    }
                }
            }

            // 检查 L2 新增或 `ftLastWriteTime` 变化。
            for (l2_lower, post_l2) in &post_l1.level2 {
                let l2_path = join_reg_path(&l1_path, &post_l2.original_name);
                if is_under_hotspot(
                    post_root.hive,
                    post_root.view,
                    &l2_path,
                    &hotspot_prefixes_lower,
                ) {
                    continue;
                }

                match pre_l1.level2.get(l2_lower) {
                    None => {
                        // 新建 L2 键（例如 `HKLM\SOFTWARE\Vendor\NewApp`）：深入遍历所有 L3+ 新建子键。
                        deep_collect_added_subtree(
                            user_ctx,
                            post_root.hive,
                            post_root.view,
                            &l2_path,
                            &hotspot_prefixes_lower,
                            max_subkeys,
                            0,
                            &mut changes,
                        );
                    }
                    Some(pre_l2) if pre_l2.last_write_ft != post_l2.last_write_ft => {
                        // L2 写入时间戳变化：若是 `Classes` 或 `Microsoft` 等超大系统容器，仅对时间戳晚于
                        // 安装前基准的 L3 子键记录 `ModifiedKey`；对于普通软件键同时记录自身 `ModifiedKey`。
                        let is_mega_os_container = l1_lower == "classes" || l1_lower == "microsoft";
                        if !is_mega_os_container {
                            changes.push(make_reg_diff_entry(
                                post_root.hive,
                                post_root.view,
                                l2_path.clone(),
                                None,
                                RegistryChangeAction::ModifiedKey,
                                false,
                                false,
                                None,
                                None,
                            ));
                        }
                        inspect_modified_l2_children(
                            user_ctx,
                            post_root.hive,
                            post_root.view,
                            &l2_path,
                            pre.captured_at_ft,
                            &hotspot_prefixes_lower,
                            max_subkeys,
                            &mut changes,
                        );
                    }
                    Some(_) => {}
                }
            }
        }
    }

    // 按完整路径 + 值名 + 动作排序去重，确保输出确定性。
    changes.sort_by(|a, b| {
        a.full_path
            .cmp(&b.full_path)
            .then_with(|| a.value_name.cmp(&b.value_name))
            .then_with(|| a.action.label().cmp(b.action.label()))
    });
    changes.dedup_by(|a, b| {
        a.hive == b.hive
            && a.view == b.view
            && a.key_path.eq_ignore_ascii_case(&b.key_path)
            && a.value_name == b.value_name
            && a.action == b.action
    });

    added_uninstall_keys.sort_by(|a, b| a.full_path.cmp(&b.full_path));
    added_uninstall_keys.dedup_by(|a, b| {
        a.hive == b.hive && a.view == b.view && a.key_path.eq_ignore_ascii_case(&b.key_path)
    });

    RegSnapshotDiff {
        changes,
        added_uninstall_keys,
    }
}

/// 降级目录快照配置。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DirSnapshotConfig {
    /// 可选自定义扫描根目录列表（单测传入 `temp_dir` 测试子目录；`None` 时扫描系统热点目录）。
    pub roots: Option<Vec<PathBuf>>,
    /// 单根目录最大采集条目数上限。
    pub max_entries_per_root: usize,
}

impl Default for DirSnapshotConfig {
    fn default() -> Self {
        Self {
            roots: None,
            max_entries_per_root: DEFAULT_MAX_DIR_ENTRIES_PER_ROOT,
        }
    }
}

/// 单个目录快照条目。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DirFallbackEntry {
    /// 文件或子目录绝对路径。
    pub path: PathBuf,
    /// 是否为目录。
    pub is_dir: bool,
    /// 文件大小（目录为 0）。
    pub size_bytes: u64,
    /// 相对根目录的小写路径，用于跨时间点 O(1) 对比。
    pub rel_lower: String,
}

/// 单个热点根目录的两级快照。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DirRootSnapshot {
    /// 根目录路径。
    pub root: PathBuf,
    /// 小写相对路径 -> 目录条目。
    pub entries: BTreeMap<String, DirFallbackEntry>,
}

/// 一次降级目录快照汇总。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DirSnapshot {
    /// 快照采集时刻（毫秒耗时）。
    pub elapsed_ms: u64,
    /// 各根目录的两级内容快照。
    pub roots: Vec<DirRootSnapshot>,
}

/// 目录快照差分变更类型。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum DirFallbackAction {
    /// 新增文件或目录。
    Created,
    /// 已有文件大小发生变化。
    Modified,
    /// 安装期间被移除的文件或目录。
    Deleted,
}

/// 目录降级快照差异条目。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DirFallbackChange {
    /// 变更路径。
    pub path: PathBuf,
    /// 是否为目录。
    pub is_dir: bool,
    /// 变更动作。
    pub action: DirFallbackAction,
    /// 变更后文件字节大小（删除项为 `0`）。
    pub size_bytes: u64,
}

/// 采集热点安装目录两级快照（供不支持 NTFS USN 日志或日志重置时降级对比）。
pub fn capture_dir_snapshot(cfg: &DirSnapshotConfig) -> DirSnapshot {
    let start = Instant::now();
    let root_paths = match &cfg.roots {
        Some(custom) => custom.clone(),
        None => default_dir_fallback_roots(),
    };
    let max_entries = cfg.max_entries_per_root.max(1);

    let mut roots = Vec::with_capacity(root_paths.len());
    for root in root_paths {
        let mut entries = BTreeMap::new();
        if root.exists()
            && let Ok(l1_list) = enumerate_dir(&root)
        {
            for l1 in l1_list {
                if entries.len() >= max_entries {
                    break;
                }
                let l1_path = root.join(&l1.name);
                let l1_rel = l1.name.to_ascii_lowercase();
                entries.insert(
                    l1_rel.clone(),
                    DirFallbackEntry {
                        path: l1_path.clone(),
                        is_dir: l1.is_dir,
                        size_bytes: l1.size_bytes,
                        rel_lower: l1_rel.clone(),
                    },
                );

                // 遇到重解析点绝不递归下潜，避免符号链接死循环。
                if l1.is_dir
                    && !l1.is_reparse
                    && let Ok(l2_list) = enumerate_dir(&l1_path)
                {
                    for l2 in l2_list {
                        if entries.len() >= max_entries {
                            break;
                        }
                        let l2_rel = format!("{l1_rel}\\{}", l2.name.to_ascii_lowercase());
                        entries.insert(
                            l2_rel.clone(),
                            DirFallbackEntry {
                                path: l1_path.join(&l2.name),
                                is_dir: l2.is_dir,
                                size_bytes: l2.size_bytes,
                                rel_lower: l2_rel,
                            },
                        );
                    }
                }
            }
        }
        roots.push(DirRootSnapshot { root, entries });
    }

    DirSnapshot {
        elapsed_ms: start.elapsed().as_millis() as u64,
        roots,
    }
}

/// 比对安装前后的两份降级目录快照，并对新出现目录补充有限深度的内容枚举。
pub fn diff_dir_snapshots(pre: &DirSnapshot, post: &DirSnapshot) -> Vec<DirFallbackChange> {
    let mut changes = Vec::new();
    let mut covered_new_dirs_lower: Vec<String> = Vec::new();

    for post_root in &post.roots {
        let pre_entries = pre
            .roots
            .iter()
            .find(|r| path_eq_icase(&r.root, &post_root.root))
            .map(|r| &r.entries);

        let Some(pre_map) = pre_entries else {
            for entry in post_root.entries.values() {
                changes.push(DirFallbackChange {
                    path: entry.path.clone(),
                    is_dir: entry.is_dir,
                    action: DirFallbackAction::Created,
                    size_bytes: entry.size_bytes,
                });
            }
            continue;
        };

        // 1) 检查新增与文件修改。
        for (rel_lower, post_entry) in &post_root.entries {
            match pre_map.get(rel_lower) {
                None => {
                    changes.push(DirFallbackChange {
                        path: post_entry.path.clone(),
                        is_dir: post_entry.is_dir,
                        action: DirFallbackAction::Created,
                        size_bytes: post_entry.size_bytes,
                    });
                    // 若在降级模式下新出现了第 2 级（或末级）目录，对其内部做有界枚举，
                    // 以便识别安装期写入的共享运行库（如 VC++ / WebView2 DLL）。
                    let path_lower = post_entry.path.to_string_lossy().to_ascii_lowercase();
                    let already_under_new = covered_new_dirs_lower.iter().any(|p| {
                        path_lower.starts_with(p)
                            && path_lower.as_bytes().get(p.len()) == Some(&b'\\')
                    });
                    if post_entry.is_dir && !already_under_new {
                        let depth_in_root = rel_lower.matches('\\').count() + 1;
                        if depth_in_root >= 2 {
                            covered_new_dirs_lower.push(path_lower);
                            collect_new_dir_children_bounded(&post_entry.path, &mut changes);
                        }
                    }
                }
                Some(pre_entry)
                    if !post_entry.is_dir
                        && !pre_entry.is_dir
                        && pre_entry.size_bytes != post_entry.size_bytes =>
                {
                    changes.push(DirFallbackChange {
                        path: post_entry.path.clone(),
                        is_dir: false,
                        action: DirFallbackAction::Modified,
                        size_bytes: post_entry.size_bytes,
                    });
                }
                Some(_) => {}
            }
        }

        // 2) 检查删除。
        for (rel_lower, pre_entry) in pre_map {
            if !post_root.entries.contains_key(rel_lower) {
                changes.push(DirFallbackChange {
                    path: pre_entry.path.clone(),
                    is_dir: pre_entry.is_dir,
                    action: DirFallbackAction::Deleted,
                    size_bytes: 0,
                });
            }
        }
    }

    changes.sort_by(|a, b| a.path.cmp(&b.path));
    changes.dedup_by(|a, b| path_eq_icase(&a.path, &b.path) && a.action == b.action);
    changes
}

fn collect_new_dir_children_bounded(dir: &Path, out: &mut Vec<DirFallbackChange>) {
    let mut stack: Vec<(PathBuf, usize)> = vec![(dir.to_path_buf(), 0)];
    let mut emitted = 0usize;

    while let Some((cur, depth)) = stack.pop() {
        if depth >= NEW_DIR_WALK_MAX_DEPTH || emitted >= NEW_DIR_WALK_MAX_ENTRIES {
            continue;
        }
        let Ok(entries) = enumerate_dir(&cur) else {
            continue;
        };
        for entry in entries {
            if emitted >= NEW_DIR_WALK_MAX_ENTRIES {
                break;
            }
            let child = cur.join(&entry.name);
            out.push(DirFallbackChange {
                path: child.clone(),
                is_dir: entry.is_dir,
                action: DirFallbackAction::Created,
                size_bytes: entry.size_bytes,
            });
            emitted += 1;
            if entry.is_dir && !entry.is_reparse && depth + 1 < NEW_DIR_WALK_MAX_DEPTH {
                stack.push((child, depth + 1));
            }
        }
    }
}

pub(crate) fn default_dir_fallback_roots() -> Vec<PathBuf> {
    let mut roots = Vec::new();
    for var in [
        "ProgramFiles",
        "ProgramFiles(x86)",
        "CommonProgramFiles",
        "CommonProgramFiles(x86)",
        "ProgramData",
        "APPDATA",
        "LOCALAPPDATA",
    ] {
        if let Some(val) = std::env::var_os(var)
            && !val.is_empty()
        {
            let p = PathBuf::from(val);
            push_unique_dir(&mut roots, p.clone());
            if var == "LOCALAPPDATA"
                && let Some(parent) = p.parent()
            {
                push_unique_dir(&mut roots, parent.join("LocalLow"));
            }
        }
    }
    if let Some(prog_data) = std::env::var_os("ProgramData") {
        let pd = PathBuf::from(prog_data);
        push_unique_dir(
            &mut roots,
            pd.join("Microsoft")
                .join("Windows")
                .join("Start Menu")
                .join("Programs"),
        );
    }
    if let Some(appdata) = std::env::var_os("APPDATA") {
        push_unique_dir(
            &mut roots,
            PathBuf::from(appdata)
                .join("Microsoft")
                .join("Windows")
                .join("Start Menu")
                .join("Programs"),
        );
    }
    if let Some(profile) = std::env::var_os("USERPROFILE")
        && !profile.is_empty()
    {
        push_unique_dir(&mut roots, PathBuf::from(profile).join("Desktop"));
    }
    if let Some(public_dir) = std::env::var_os("PUBLIC")
        && !public_dir.is_empty()
    {
        push_unique_dir(&mut roots, PathBuf::from(public_dir).join("Desktop"));
    }
    roots
}

fn push_unique_dir(list: &mut Vec<PathBuf>, candidate: PathBuf) {
    if !list.iter().any(|p| path_eq_icase(p, &candidate)) {
        list.push(candidate);
    }
}

fn path_eq_icase(a: &Path, b: &Path) -> bool {
    a.as_os_str()
        .to_string_lossy()
        .eq_ignore_ascii_case(&b.as_os_str().to_string_lossy())
}

fn resolve_targets(cfg: &RegistrySnapshotConfig) -> Vec<RootTarget> {
    if let Some(custom) = &cfg.test_roots {
        return custom
            .iter()
            .map(|m| RootTarget {
                label: m.label.clone(),
                hive: m.hive,
                view: m.view,
                root_path: m.root_path.trim_matches('\\').to_owned(),
                is_hotspot: m.is_hotspot,
                is_uninstall_root: m.is_uninstall_root,
            })
            .collect();
    }

    vec![
        RootTarget {
            label: "HKLM\\SOFTWARE".to_owned(),
            hive: RegistryHive::Hklm,
            view: RegistryView::Native64,
            root_path: "SOFTWARE".to_owned(),
            is_hotspot: false,
            is_uninstall_root: false,
        },
        RootTarget {
            label: "HKLM\\SOFTWARE\\WOW6432Node".to_owned(),
            hive: RegistryHive::Hklm,
            view: RegistryView::Wow6432,
            root_path: "SOFTWARE".to_owned(),
            is_hotspot: false,
            is_uninstall_root: false,
        },
        RootTarget {
            label: "HKCU\\Software".to_owned(),
            hive: RegistryHive::Hkcu,
            view: RegistryView::Default,
            root_path: "Software".to_owned(),
            is_hotspot: false,
            is_uninstall_root: false,
        },
        RootTarget {
            label: "HKLM\\Uninstall(x64)".to_owned(),
            hive: RegistryHive::Hklm,
            view: RegistryView::Native64,
            root_path: r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall".to_owned(),
            is_hotspot: true,
            is_uninstall_root: true,
        },
        RootTarget {
            label: "HKLM\\Uninstall(x86)".to_owned(),
            hive: RegistryHive::Hklm,
            view: RegistryView::Wow6432,
            root_path: r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall".to_owned(),
            is_hotspot: true,
            is_uninstall_root: true,
        },
        RootTarget {
            label: "HKCU\\Uninstall".to_owned(),
            hive: RegistryHive::Hkcu,
            view: RegistryView::Default,
            root_path: r"Software\Microsoft\Windows\CurrentVersion\Uninstall".to_owned(),
            is_hotspot: true,
            is_uninstall_root: true,
        },
        RootTarget {
            label: "HKLM\\Run(x64)".to_owned(),
            hive: RegistryHive::Hklm,
            view: RegistryView::Native64,
            root_path: r"SOFTWARE\Microsoft\Windows\CurrentVersion\Run".to_owned(),
            is_hotspot: true,
            is_uninstall_root: false,
        },
        RootTarget {
            label: "HKLM\\RunOnce(x64)".to_owned(),
            hive: RegistryHive::Hklm,
            view: RegistryView::Native64,
            root_path: r"SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce".to_owned(),
            is_hotspot: true,
            is_uninstall_root: false,
        },
        RootTarget {
            label: "HKLM\\App Paths(x64)".to_owned(),
            hive: RegistryHive::Hklm,
            view: RegistryView::Native64,
            root_path: r"SOFTWARE\Microsoft\Windows\CurrentVersion\App Paths".to_owned(),
            is_hotspot: true,
            is_uninstall_root: false,
        },
        RootTarget {
            label: "HKLM\\Run(x86)".to_owned(),
            hive: RegistryHive::Hklm,
            view: RegistryView::Wow6432,
            root_path: r"SOFTWARE\Microsoft\Windows\CurrentVersion\Run".to_owned(),
            is_hotspot: true,
            is_uninstall_root: false,
        },
        RootTarget {
            label: "HKLM\\RunOnce(x86)".to_owned(),
            hive: RegistryHive::Hklm,
            view: RegistryView::Wow6432,
            root_path: r"SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce".to_owned(),
            is_hotspot: true,
            is_uninstall_root: false,
        },
        RootTarget {
            label: "HKLM\\App Paths(x86)".to_owned(),
            hive: RegistryHive::Hklm,
            view: RegistryView::Wow6432,
            root_path: r"SOFTWARE\Microsoft\Windows\CurrentVersion\App Paths".to_owned(),
            is_hotspot: true,
            is_uninstall_root: false,
        },
        RootTarget {
            label: "HKCU\\Run".to_owned(),
            hive: RegistryHive::Hkcu,
            view: RegistryView::Default,
            root_path: r"Software\Microsoft\Windows\CurrentVersion\Run".to_owned(),
            is_hotspot: true,
            is_uninstall_root: false,
        },
        RootTarget {
            label: "HKCU\\RunOnce".to_owned(),
            hive: RegistryHive::Hkcu,
            view: RegistryView::Default,
            root_path: r"Software\Microsoft\Windows\CurrentVersion\RunOnce".to_owned(),
            is_hotspot: true,
            is_uninstall_root: false,
        },
        RootTarget {
            label: "HKLM\\Services".to_owned(),
            hive: RegistryHive::Hklm,
            view: RegistryView::Native64,
            root_path: r"SYSTEM\CurrentControlSet\Services".to_owned(),
            is_hotspot: true,
            is_uninstall_root: false,
        },
    ]
}

fn capture_two_level_root(
    user_ctx: &UserContext,
    target: &RootTarget,
    max_subkeys: usize,
    warnings: &mut Vec<String>,
) -> RegTwoLevelRoot {
    let mut level1 = BTreeMap::new();
    let root_key = match open_reg_key_with_ctx(
        user_ctx,
        target.hive,
        target.view,
        &target.root_path,
        false,
        false,
    ) {
        Ok(k) => k,
        Err(err) => {
            // 测试中尚未创建该根或访问受限时记录告警并平稳返回空树。
            if !is_not_found_code(err.code().0 as u32) {
                warnings.push(format!(
                    "打开两级快照根 {} 失败：{}",
                    target.label,
                    err.message()
                ));
            }
            return RegTwoLevelRoot {
                label: target.label.clone(),
                hive: target.hive,
                view: target.view,
                root_path: target.root_path.clone(),
                level1,
            };
        }
    };

    let l1_children = enum_subkeys_with_ft(&root_key, max_subkeys);
    for (l1_name, l1_ft) in l1_children {
        let mut level2 = BTreeMap::new();
        if let Ok(l1_key) = root_key.open(&l1_name) {
            for (l2_name, l2_ft) in enum_subkeys_with_ft(&l1_key, max_subkeys) {
                level2.insert(
                    l2_name.to_ascii_lowercase(),
                    RegLevel2Entry {
                        original_name: l2_name,
                        last_write_ft: l2_ft,
                    },
                );
            }
        }
        level1.insert(
            l1_name.to_ascii_lowercase(),
            RegLevel1Entry {
                original_name: l1_name,
                last_write_ft: l1_ft,
                level2,
            },
        );
    }

    RegTwoLevelRoot {
        label: target.label.clone(),
        hive: target.hive,
        view: target.view,
        root_path: target.root_path.clone(),
        level1,
    }
}

fn capture_hotspot_root(
    user_ctx: &UserContext,
    target: &RootTarget,
    max_subkeys: usize,
    max_values: usize,
    warnings: &mut Vec<String>,
) -> Option<RegHotspotNode> {
    let key = match open_reg_key_with_ctx(
        user_ctx,
        target.hive,
        target.view,
        &target.root_path,
        false,
        false,
    ) {
        Ok(k) => k,
        Err(err) => {
            if !is_not_found_code(err.code().0 as u32) {
                warnings.push(format!(
                    "打开热点快照根 {} 失败：{}",
                    target.label,
                    err.message()
                ));
            }
            return None;
        }
    };
    Some(capture_hotspot_node_recursive(
        &key,
        "",
        0,
        max_subkeys,
        max_values,
    ))
}

fn capture_hotspot_node_recursive(
    key: &Key,
    original_name: &str,
    depth: usize,
    max_subkeys: usize,
    max_values: usize,
) -> RegHotspotNode {
    let mut node = RegHotspotNode {
        original_name: original_name.to_owned(),
        last_write_ft: query_key_last_write_ft(key),
        values: BTreeMap::new(),
        subkeys: BTreeMap::new(),
    };

    if let Ok(val_iter) = key.values() {
        for (idx, (val_name, val)) in val_iter.enumerate() {
            if idx >= max_values {
                break;
            }
            let raw = val.to_vec();
            let reg_type = u32::from(val.ty());
            let digest = RegValueDigest {
                reg_type,
                hash64: fnv1a_64_reg_value(reg_type, &raw),
                byte_len: raw.len(),
            };
            node.values
                .insert(val_name.to_ascii_lowercase(), (val_name, digest));
        }
    }

    if depth < HOTSPOT_MAX_DEPTH {
        for (sub_name, sub_ft) in enum_subkeys_with_ft(key, max_subkeys) {
            let child = match key.open(&sub_name) {
                Ok(sub_key) => capture_hotspot_node_recursive(
                    &sub_key,
                    &sub_name,
                    depth + 1,
                    max_subkeys,
                    max_values,
                ),
                Err(_) => RegHotspotNode {
                    original_name: sub_name.clone(),
                    last_write_ft: sub_ft,
                    values: BTreeMap::new(),
                    subkeys: BTreeMap::new(),
                },
            };
            node.subkeys.insert(sub_name.to_ascii_lowercase(), child);
        }
    }

    node
}

#[allow(clippy::too_many_arguments)]
fn emit_hotspot_subtree_added(
    hive: RegistryHive,
    view: RegistryView,
    key_path: &str,
    node: &RegHotspotNode,
    is_uninstall_root: bool,
    is_direct_uninstall_child: bool,
    changes: &mut Vec<RegDiffEntry>,
    added_uninstall_keys: &mut Vec<DetectedUninstallKey>,
) {
    let full = format_reg_full_path(hive, view, key_path);
    changes.push(make_reg_diff_entry(
        hive,
        view,
        key_path.to_owned(),
        None,
        RegistryChangeAction::AddedKey,
        true,
        is_uninstall_root && is_direct_uninstall_child,
        None,
        None,
    ));

    if is_uninstall_root && is_direct_uninstall_child {
        let key_name = key_path.rsplit('\\').next().unwrap_or(key_path).to_owned();
        if !key_name.is_empty() {
            added_uninstall_keys.push(DetectedUninstallKey {
                hive,
                view,
                key_path: key_path.to_owned(),
                full_path: full,
                key_name,
            });
        }
    }

    for (val_name, digest) in node.values.values() {
        changes.push(make_reg_diff_entry(
            hive,
            view,
            key_path.to_owned(),
            Some(val_name.clone()),
            RegistryChangeAction::AddedValue,
            true,
            false,
            None,
            Some(*digest),
        ));
    }

    for sub in node.subkeys.values() {
        let child_path = join_reg_path(key_path, &sub.original_name);
        emit_hotspot_subtree_added(
            hive,
            view,
            &child_path,
            sub,
            is_uninstall_root,
            false,
            changes,
            added_uninstall_keys,
        );
    }
}

#[allow(clippy::too_many_arguments)]
fn diff_hotspot_node_pair(
    hive: RegistryHive,
    view: RegistryView,
    key_path: &str,
    pre: &RegHotspotNode,
    post: &RegHotspotNode,
    is_uninstall_root: bool,
    depth: usize,
    changes: &mut Vec<RegDiffEntry>,
    added_uninstall_keys: &mut Vec<DetectedUninstallKey>,
) {
    // 1) 值对比
    for (v_lower, (old_name, old_dig)) in &pre.values {
        if !post.values.contains_key(v_lower) {
            changes.push(make_reg_diff_entry(
                hive,
                view,
                key_path.to_owned(),
                Some(old_name.clone()),
                RegistryChangeAction::RemovedValue,
                true,
                false,
                Some(*old_dig),
                None,
            ));
        }
    }

    for (v_lower, (new_name, new_dig)) in &post.values {
        match pre.values.get(v_lower) {
            None => changes.push(make_reg_diff_entry(
                hive,
                view,
                key_path.to_owned(),
                Some(new_name.clone()),
                RegistryChangeAction::AddedValue,
                true,
                false,
                None,
                Some(*new_dig),
            )),
            Some((_, old_dig)) if old_dig != new_dig => changes.push(make_reg_diff_entry(
                hive,
                view,
                key_path.to_owned(),
                Some(new_name.clone()),
                RegistryChangeAction::ModifiedValue,
                true,
                false,
                Some(*old_dig),
                Some(*new_dig),
            )),
            Some(_) => {}
        }
    }

    // 2) 子键对比
    for (s_lower, old_sub) in &pre.subkeys {
        if !post.subkeys.contains_key(s_lower) {
            let child_path = join_reg_path(key_path, &old_sub.original_name);
            changes.push(make_reg_diff_entry(
                hive,
                view,
                child_path,
                None,
                RegistryChangeAction::RemovedKey,
                true,
                false,
                None,
                None,
            ));
        }
    }

    for (s_lower, new_sub) in &post.subkeys {
        let child_path = join_reg_path(key_path, &new_sub.original_name);
        match pre.subkeys.get(s_lower) {
            None => emit_hotspot_subtree_added(
                hive,
                view,
                &child_path,
                new_sub,
                is_uninstall_root,
                depth == 0,
                changes,
                added_uninstall_keys,
            ),
            Some(old_sub) => diff_hotspot_node_pair(
                hive,
                view,
                &child_path,
                old_sub,
                new_sub,
                is_uninstall_root,
                depth + 1,
                changes,
                added_uninstall_keys,
            ),
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn deep_collect_added_subtree(
    user_ctx: &UserContext,
    hive: RegistryHive,
    view: RegistryView,
    root_subpath: &str,
    hotspot_prefixes_lower: &[(RegistryHive, RegistryView, String)],
    max_subkeys: usize,
    depth: usize,
    out: &mut Vec<RegDiffEntry>,
) {
    if depth >= NEW_SUBTREE_MAX_DEPTH || out.len() >= NEW_SUBTREE_MAX_KEYS {
        return;
    }
    out.push(make_reg_diff_entry(
        hive,
        view,
        root_subpath.to_owned(),
        None,
        RegistryChangeAction::AddedKey,
        false,
        false,
        None,
        None,
    ));

    let Ok(key) = open_reg_key_with_ctx(user_ctx, hive, view, root_subpath, false, false) else {
        return;
    };
    for (sub_name, _) in enum_subkeys_with_ft(&key, max_subkeys) {
        if out.len() >= NEW_SUBTREE_MAX_KEYS {
            break;
        }
        let child_path = join_reg_path(root_subpath, &sub_name);
        if is_under_hotspot(hive, view, &child_path, hotspot_prefixes_lower) {
            continue;
        }
        deep_collect_added_subtree(
            user_ctx,
            hive,
            view,
            &child_path,
            hotspot_prefixes_lower,
            max_subkeys,
            depth + 1,
            out,
        );
    }
}

#[allow(clippy::too_many_arguments)]
fn inspect_modified_l2_children(
    user_ctx: &UserContext,
    hive: RegistryHive,
    view: RegistryView,
    l2_path: &str,
    pre_captured_ft: u64,
    hotspot_prefixes_lower: &[(RegistryHive, RegistryView, String)],
    max_subkeys: usize,
    out: &mut Vec<RegDiffEntry>,
) {
    let Ok(l2_key) = open_reg_key_with_ctx(user_ctx, hive, view, l2_path, false, false) else {
        return;
    };
    for (sub_name, sub_ft) in enum_subkeys_with_ft(&l2_key, max_subkeys) {
        if sub_ft == 0 || sub_ft < pre_captured_ft {
            continue;
        }
        let child_path = join_reg_path(l2_path, &sub_name);
        if is_under_hotspot(hive, view, &child_path, hotspot_prefixes_lower) {
            continue;
        }
        out.push(make_reg_diff_entry(
            hive,
            view,
            child_path,
            None,
            RegistryChangeAction::ModifiedKey,
            false,
            false,
            None,
            None,
        ));
    }
}

fn enum_subkeys_with_ft(key: &Key, max_subkeys: usize) -> Vec<(String, u64)> {
    let mut out = Vec::new();
    let hkey = HKEY(key.as_raw());
    let mut name_buf = vec![0u16; 512];

    for idx in 0..max_subkeys as u32 {
        let mut cch_name = name_buf.len() as u32;
        let mut last_write = FILETIME::default();

        // SAFETY: `hkey` 为有效打开中的注册表键句柄，`name_buf` 为可写 UTF-16 缓冲区，
        // `cch_name` 与 `last_write` 为有效栈指针。
        let status = unsafe {
            RegEnumKeyExW(
                hkey,
                idx,
                Some(PWSTR(name_buf.as_mut_ptr())),
                &mut cch_name,
                None,
                None,
                None,
                Some(&mut last_write),
            )
        };

        if status == ERROR_NO_MORE_ITEMS {
            break;
        }
        if status == ERROR_ACCESS_DENIED {
            continue;
        }
        if status != ERROR_SUCCESS {
            break;
        }

        let len = (cch_name as usize).min(name_buf.len());
        let name = String::from_utf16_lossy(&name_buf[..len]);
        if !name.is_empty() {
            let ft = ((last_write.dwHighDateTime as u64) << 32) | (last_write.dwLowDateTime as u64);
            out.push((name, ft));
        }
    }
    out
}

fn query_key_last_write_ft(key: &Key) -> u64 {
    let mut last_write = FILETIME::default();
    let hkey = HKEY(key.as_raw());
    // SAFETY: `hkey` 在当前作用域有效，`last_write` 为栈上可写结构体。
    let status = unsafe {
        RegQueryInfoKeyW(
            hkey,
            None,
            None,
            None,
            None,
            None,
            None,
            None,
            None,
            None,
            None,
            Some(&mut last_write),
        )
    };
    if status == ERROR_SUCCESS {
        ((last_write.dwHighDateTime as u64) << 32) | (last_write.dwLowDateTime as u64)
    } else {
        0
    }
}

fn is_wow64_mirror_under_native64(root: &RegTwoLevelRoot, l1_lower: &str) -> bool {
    root.hive == RegistryHive::Hklm
        && root.view == RegistryView::Native64
        && l1_lower == "wow6432node"
}

fn is_under_hotspot(
    hive: RegistryHive,
    view: RegistryView,
    key_path: &str,
    hotspot_prefixes_lower: &[(RegistryHive, RegistryView, String)],
) -> bool {
    let norm = key_path.trim_matches('\\').to_ascii_lowercase();
    hotspot_prefixes_lower.iter().any(|(h, v, prefix)| {
        *h == hive
            && *v == view
            && (norm == *prefix
                || (norm.starts_with(prefix) && norm.as_bytes().get(prefix.len()) == Some(&b'\\')))
    })
}

fn join_reg_path(parent: &str, child: &str) -> String {
    let p = parent.trim_matches('\\');
    let c = child.trim_matches('\\');
    if p.is_empty() {
        c.to_owned()
    } else if c.is_empty() {
        p.to_owned()
    } else {
        format!("{p}\\{c}")
    }
}

pub(crate) fn format_reg_full_path(
    hive: RegistryHive,
    view: RegistryView,
    key_path: &str,
) -> String {
    let hive_label = match hive {
        RegistryHive::Hklm => "HKLM",
        RegistryHive::Hkcu => "HKCU",
    };
    let clean = key_path.trim_matches('\\');
    match (hive, view) {
        (RegistryHive::Hklm, RegistryView::Wow6432) => {
            if clean.eq_ignore_ascii_case("SOFTWARE") {
                r"HKLM\SOFTWARE\WOW6432Node".to_owned()
            } else if let Some(rest) = clean
                .get(.."SOFTWARE\\".len())
                .filter(|p| p.eq_ignore_ascii_case("SOFTWARE\\"))
                .and_then(|_| clean.get("SOFTWARE\\".len()..))
            {
                format!(r"HKLM\SOFTWARE\WOW6432Node\{rest}")
            } else {
                format!("{hive_label}\\{clean}")
            }
        }
        _ => format!("{hive_label}\\{clean}"),
    }
}

#[allow(clippy::too_many_arguments)]
fn make_reg_diff_entry(
    hive: RegistryHive,
    view: RegistryView,
    key_path: String,
    value_name: Option<String>,
    action: RegistryChangeAction,
    is_hotspot: bool,
    is_uninstall_entry: bool,
    old_digest: Option<RegValueDigest>,
    new_digest: Option<RegValueDigest>,
) -> RegDiffEntry {
    let full_path = format_reg_full_path(hive, view, &key_path);
    RegDiffEntry {
        hive,
        view,
        key_path,
        value_name,
        action,
        is_hotspot,
        is_uninstall_entry,
        full_path,
        old_digest,
        new_digest,
    }
}

fn fnv1a_64_reg_value(reg_type: u32, raw_bytes: &[u8]) -> u64 {
    let mut hash: u64 = 0xcbf2_9ce4_8422_2325;
    let prime: u64 = 0x0100_0000_01b3;
    for b in reg_type.to_le_bytes() {
        hash ^= b as u64;
        hash = hash.wrapping_mul(prime);
    }
    for b in (raw_bytes.len() as u64).to_le_bytes() {
        hash ^= b as u64;
        hash = hash.wrapping_mul(prime);
    }
    for &b in raw_bytes {
        hash ^= b as u64;
        hash = hash.wrapping_mul(prime);
    }
    hash
}

fn current_windows_filetime_u64() -> u64 {
    let since_unix = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default();
    let ticks_100ns = (since_unix.as_nanos() / 100) as u64;
    WINDOWS_TO_UNIX_EPOCH_TICKS.saturating_add(ticks_100ns)
}

fn is_not_found_code(code: u32) -> bool {
    code == windows::Win32::Foundation::ERROR_FILE_NOT_FOUND
        .to_hresult()
        .0 as u32
        || code
            == windows::Win32::Foundation::ERROR_PATH_NOT_FOUND
                .to_hresult()
                .0 as u32
        || code == windows::Win32::Foundation::ERROR_FILE_NOT_FOUND.0
}

#[cfg(test)]
mod tests {
    use std::fs;
    use std::sync::atomic::{AtomicU64, Ordering};

    use windows_registry::CURRENT_USER;

    use super::*;

    static NEXT_TEST_ID: AtomicU64 = AtomicU64::new(1);

    struct RegTestGuard {
        subpath: String,
    }

    impl RegTestGuard {
        fn new(tag: &str) -> Self {
            let seq = NEXT_TEST_ID.fetch_add(1, Ordering::Relaxed);
            let pid = std::process::id();
            Self {
                subpath: format!("Software\\FastUninstallerTest\\p3_1_{tag}_{pid}_{seq}"),
            }
        }
    }

    impl Drop for RegTestGuard {
        fn drop(&mut self) {
            let _ = CURRENT_USER.remove_tree(&self.subpath);
        }
    }

    struct DirTestGuard {
        path: PathBuf,
    }

    impl DirTestGuard {
        fn new(tag: &str) -> Self {
            let seq = NEXT_TEST_ID.fetch_add(1, Ordering::Relaxed);
            let pid = std::process::id();
            let path = std::env::temp_dir().join(format!("fast_uninstall_p3_1_{tag}_{pid}_{seq}"));
            let _ = fs::create_dir_all(&path);
            Self { path }
        }
    }

    impl Drop for DirTestGuard {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.path);
        }
    }

    #[test]
    fn isolated_registry_snapshot_detects_added_modified_removed_keys_and_values() {
        let guard = RegTestGuard::new("snapshot");
        let base = &guard.subpath;

        // 安装前基线：创建隔离测试根，放入已有键与已有热点值。
        let existing_app_path = format!("{base}\\HKCU\\Software\\ExistingVendor\\OldPlugin");
        let _ = CURRENT_USER.create(&existing_app_path).expect("create L2");

        let to_remove_path = format!("{base}\\HKLM64\\SOFTWARE\\ToRemoveVendor\\OldTool");
        let _ = CURRENT_USER
            .create(&to_remove_path)
            .expect("create remove L2");

        let run_path = format!("{base}\\HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Run");
        let run_key = CURRENT_USER.create(&run_path).expect("create Run");
        run_key
            .set_string("ExistingStartup", "C:\\old.exe")
            .expect("set ExistingStartup");
        run_key
            .set_string("TransientStartup", "C:\\gone.exe")
            .expect("set TransientStartup");

        let cfg = RegistrySnapshotConfig::isolated_test(base);
        let pre = capture_registry_snapshot(&cfg);

        // 模拟安装器写入：
        // 1) 新建 Uninstall\MyTracedApp 条目
        let uninstall_app_path = format!(
            "{base}\\HKLM64\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Uninstall\\MyTracedApp"
        );
        let uninst_key = CURRENT_USER
            .create(&uninstall_app_path)
            .expect("create Uninstall entry");
        uninst_key
            .set_string("DisplayName", "我的被追踪软件")
            .expect("set DisplayName");

        // 2) 新建 L1/L2 非热点软件树及其子键
        let new_l1_sub = format!("{base}\\HKLM64\\SOFTWARE\\TracedVendor\\TracedApp\\Settings");
        let _ = CURRENT_USER.create(&new_l1_sub).expect("create L3");

        // 3) 修改/新增/删除 Run 热点值
        run_key
            .set_string("ExistingStartup", "C:\\updated.exe")
            .expect("modify ExistingStartup");
        run_key
            .set_string("NewHelper", "C:\\helper.exe")
            .expect("add NewHelper");
        let _ = run_key.remove_value("TransientStartup");

        // 4) 删除旧软件键
        let _ = CURRENT_USER.remove_tree(format!("{base}\\HKLM64\\SOFTWARE\\ToRemoveVendor"));

        let post = capture_registry_snapshot(&cfg);
        let diff = diff_registry_snapshots(&pre, &post, &cfg);

        assert!(
            diff.added_uninstall_keys
                .iter()
                .any(|u| u.key_name == "MyTracedApp"),
            "应自动捕获 Uninstall\\MyTracedApp 新增条目：{:?}",
            diff.added_uninstall_keys
        );

        assert!(
            diff.changes.iter().any(|c| {
                c.action == RegistryChangeAction::AddedKey
                    && c.key_path.ends_with("TracedVendor\\TracedApp\\Settings")
            }),
            "新建两级软件键下的深层子键应被 AddedKey 捕获：{:?}",
            diff.changes
        );

        assert!(
            diff.changes.iter().any(|c| {
                c.action == RegistryChangeAction::ModifiedValue
                    && c.value_name.as_deref() == Some("ExistingStartup")
            }),
            "Run 下的修改值应命中 ModifiedValue"
        );
        assert!(
            diff.changes.iter().any(|c| {
                c.action == RegistryChangeAction::AddedValue
                    && c.value_name.as_deref() == Some("NewHelper")
            }),
            "Run 下的新增值应命中 AddedValue"
        );
        assert!(
            diff.changes.iter().any(|c| {
                c.action == RegistryChangeAction::RemovedValue
                    && c.value_name.as_deref() == Some("TransientStartup")
            }),
            "Run 下的删除值应命中 RemovedValue"
        );
        assert!(
            diff.changes.iter().any(|c| {
                c.action == RegistryChangeAction::RemovedKey
                    && c.key_path.ends_with("ToRemoveVendor")
            }),
            "被移除的软件根键应命中 RemovedKey"
        );
    }

    #[test]
    fn dir_fallback_snapshot_detects_new_dirs_nested_files_and_modifications() {
        let dir_guard = DirTestGuard::new("dir_snap");
        let root_pf = dir_guard.path.join("ProgramFiles");
        let existing_app = root_pf.join("PreExistingApp");
        fs::create_dir_all(&existing_app).expect("mkdir existing");
        fs::write(existing_app.join("readme.txt"), b"v1").expect("write readme");
        fs::write(root_pf.join("temp_old.log"), b"old").expect("write old log");

        let cfg = DirSnapshotConfig {
            roots: Some(vec![root_pf.clone()]),
            max_entries_per_root: 1_000,
        };
        let pre = capture_dir_snapshot(&cfg);

        // 模拟安装写入：新建品牌目录/应用目录/嵌套文件，更新文件大小，删除旧文件
        let new_app = root_pf.join("TracedVendor").join("CoolApp");
        fs::create_dir_all(&new_app).expect("mkdir new app");
        fs::write(new_app.join("cool.exe"), b"MZ-binary").expect("write exe");
        fs::write(new_app.join("vcruntime140.dll"), b"shared-dll").expect("write dll");
        fs::write(existing_app.join("readme.txt"), b"v2-longer").expect("modify readme");
        fs::remove_file(root_pf.join("temp_old.log")).expect("remove old");

        let post = capture_dir_snapshot(&cfg);
        let diff = diff_dir_snapshots(&pre, &post);

        assert!(
            diff.iter().any(|c| c.action == DirFallbackAction::Created
                && c.path.ends_with("TracedVendor\\CoolApp\\cool.exe")),
            "降级快照应捕获新建两级目录内部的程序文件：{diff:?}"
        );
        assert!(
            diff.iter()
                .any(|c| c.action == DirFallbackAction::Created
                    && c.path.ends_with("vcruntime140.dll")),
            "降级快照应捕获新建目录内部的 DLL 供安全引擎二次裁决"
        );
        assert!(
            diff.iter()
                .any(|c| c.action == DirFallbackAction::Modified && c.path.ends_with("readme.txt")),
            "文件大小变化应标记为 Modified"
        );
        assert!(
            diff.iter().any(|c| c.action == DirFallbackAction::Deleted
                && c.path.ends_with("temp_old.log")),
            "删除文件应标记为 Deleted"
        );
    }
}
