//! 多来源程序枚举与实体归并聚合模块。
//!
//! 整合主源（注册表 + UWP/MSIX）与包管理器增强源（Scoop + Chocolatey + Winget）：
//! - [`registry`]：向后兼容保留的 Windows 注册表（HKLM 64/32 + HKCU）枚举器；
//! - [`uwp`]：基于 `Windows.Management.Deployment.PackageManager` 的 UWP/MSIX 应用枚举与卸载；
//! - [`scoop`]：Scoop 本地 `apps\*\current\manifest.json` 扫描器；
//! - [`chocolatey`]：Chocolatey 本地 `lib\*\*.nuspec` 扫描器；
//! - [`winget`]：Winget 来源标注器（后台 CLI 刷新 + 本地 `winget_index.bin` 缓存）；
//! - [`portable`]：绿色便携软件目录扫描与 Tier 2 MFT 辅助发现；
//! - [`merge`]：保守实体归并去重引擎。

pub mod chocolatey;
pub mod merge;
pub mod portable;
pub mod scoop;
pub mod uwp;
pub mod winget;

pub use crate::registry;

use std::time::{Duration, Instant};

use thiserror::Error;

use crate::model::InstalledApp;
use merge::merge_all_sources;
use winget::{
    DEFAULT_WINGET_TIMEOUT, default_winget_cache_path, load_default_winget_cache,
    refresh_winget_index,
};

pub use chocolatey::{ChocolateyScanResult, scan_chocolatey_apps};
pub use merge::{MergeExample, MergeOutput, MergeReason, annotate_with_winget};
pub use portable::{
    MAX_PORTABLE_SCAN_DEPTH, PORTABLE_SOURCE_BADGE, PortableMftDiscoveryResult, PortableScanResult,
    discover_portable_dirs_from_mft, discover_portable_dirs_via_worker_or_local,
    read_pe_version_info, scan_portable_apps, scan_portable_directories, scan_portable_with_mft,
};
pub use scoop::{ScoopRoot, ScoopScanResult, is_scoop_available, scan_scoop_apps};
pub use uwp::{
    UwpScanResult, UwpUninstallReport, scan_uwp_apps, uninstall_uwp_package,
    uninstall_uwp_package_with_progress,
};
pub use winget::{WingetEntry, WingetLocalDbInfo, inspect_local_state_dbs, is_winget_available};

/// 多来源扫描与包管理器交互过程中的错误类型。
#[derive(Debug, Error)]
pub enum SourceError {
    /// 调用 Windows WinRT API 失败。
    #[error("WinRT 调用失败（{context}）：{message}")]
    WinRt {
        /// 发生错误的调用上下文。
        context: &'static str,
        /// 详细错误信息。
        message: String,
    },

    /// 调用 WinRT `RemovePackageAsync` 移除 UWP 应用失败。
    #[error("移除 UWP 应用「{package_full_name}」失败（错误码 {code:#010x}）：{message}")]
    UwpRemoveFailed {
        /// 目标包的 `PackageFullName`。
        package_full_name: String,
        /// 扩展 HRESULT 错误码。
        code: u32,
        /// 失败描述。
        message: String,
    },

    /// 参数校验不通过。
    #[error("无效参数：{0}")]
    InvalidArgument(String),

    /// Winget 索引刷新或缓存读取失败。
    #[error("Winget 操作失败：{0}")]
    Winget(String),

    /// 文件系统 I/O 错误。
    #[error("文件 I/O 错误：{0}")]
    Io(#[from] std::io::Error),
}

/// 一次多来源联合扫描中各数据源的统计数量。
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct SourceStats {
    /// 注册表原始去重条目数。
    pub registry: usize,
    /// UWP / MSIX 条目数（含系统 UWP 与商店 UWP）。
    pub uwp: usize,
    /// Scoop 扫描到的条目数。
    pub scoop: usize,
    /// Chocolatey 扫描到的条目数。
    pub chocolatey: usize,
    /// Winget 索引条目数。
    pub winget_index: usize,
    /// Scoop + Chocolatey 成功合并进主源的条目数。
    pub merged_package_managers: usize,
    /// 成功附加 `[winget]` 徽章的主源条目数。
    pub winget_annotated: usize,
    /// 合并前各来源条目之和。
    pub total_before_merge: usize,
    /// 合并后最终条目数。
    pub total_after_merge: usize,
}

/// 多来源扫描与归并的完整汇总结果。
#[derive(Debug, Clone)]
pub struct AllSourcesScanResult {
    /// 归并后的全部已安装程序列表。
    pub apps: Vec<InstalledApp>,
    /// 各来源条目统计与归并统计。
    pub stats: SourceStats,
    /// 真实合并样本（供诊断输出与测试验证）。
    pub merge_examples: Vec<MergeExample>,
    /// 总耗时。
    pub elapsed: Duration,
}

/// 快速扫描所有本地主源与即时可读增强源（注册表 + UWP + Scoop + Chocolatey + 磁盘缓存的 Winget 索引）。
///
/// 该接口绝不等待外部 CLI 子进程，适合在界面启动首屏中毫秒级返回；
/// 随后可由后台低优先级任务调用 [`winget::refresh_winget_index`] 增量回填最新的 `[winget]` 徽章。
pub fn scan_primary_sources() -> AllSourcesScanResult {
    let start = Instant::now();

    let (reg_res, (uwp_res, (scoop_res, choco_res))) =
        rayon::join(registry::scan_installed_apps, || {
            rayon::join(
                || scan_uwp_apps().map(|r| r.apps).unwrap_or_default(),
                || rayon::join(scan_scoop_apps, scan_chocolatey_apps),
            )
        });

    let winget_cached = load_default_winget_cache();
    let reg_count = reg_res.apps.len();
    let uwp_count = uwp_res.len();
    let scoop_count = scoop_res.apps.len();
    let choco_count = choco_res.apps.len();
    let winget_count = winget_cached.len();

    let merged = merge_all_sources(
        reg_res.apps,
        uwp_res,
        scoop_res.apps,
        choco_res.apps,
        &winget_cached,
    );

    AllSourcesScanResult {
        apps: merged.apps,
        stats: SourceStats {
            registry: reg_count,
            uwp: uwp_count,
            scoop: scoop_count,
            chocolatey: choco_count,
            winget_index: winget_count,
            merged_package_managers: merged.merged_package_managers,
            winget_annotated: merged.winget_annotated,
            total_before_merge: merged.total_before_merge,
            total_after_merge: merged.total_after_merge,
        },
        merge_examples: merged.examples,
        elapsed: start.elapsed(),
    }
}

/// 全量扫描所有来源（注册表 + UWP + Scoop + Chocolatey + 实时刷新或加载 Winget 索引并落盘缓存）。
pub fn scan_all_sources() -> AllSourcesScanResult {
    let start = Instant::now();

    let (reg_res, (uwp_res, (scoop_res, choco_res))) =
        rayon::join(registry::scan_installed_apps, || {
            rayon::join(
                || scan_uwp_apps().map(|r| r.apps).unwrap_or_default(),
                || rayon::join(scan_scoop_apps, scan_chocolatey_apps),
            )
        });

    let cache_path = default_winget_cache_path();
    let winget_entries = match refresh_winget_index(Some(&cache_path), DEFAULT_WINGET_TIMEOUT) {
        Ok(list) if !list.is_empty() => list,
        _ => load_default_winget_cache(),
    };

    let reg_count = reg_res.apps.len();
    let uwp_count = uwp_res.len();
    let scoop_count = scoop_res.apps.len();
    let choco_count = choco_res.apps.len();
    let winget_count = winget_entries.len();

    let merged = merge_all_sources(
        reg_res.apps,
        uwp_res,
        scoop_res.apps,
        choco_res.apps,
        &winget_entries,
    );

    AllSourcesScanResult {
        apps: merged.apps,
        stats: SourceStats {
            registry: reg_count,
            uwp: uwp_count,
            scoop: scoop_count,
            chocolatey: choco_count,
            winget_index: winget_count,
            merged_package_managers: merged.merged_package_managers,
            winget_annotated: merged.winget_annotated,
            total_before_merge: merged.total_before_merge,
            total_after_merge: merged.total_after_merge,
        },
        merge_examples: merged.examples,
        elapsed: start.elapsed(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::AppCategory;

    #[test]
    fn host_multi_source_scan_and_merge_verification_readonly() {
        let res = scan_all_sources();

        let cat_apps = res
            .apps
            .iter()
            .filter(|a| a.category() == AppCategory::Apps)
            .count();
        let cat_sys = res
            .apps
            .iter()
            .filter(|a| a.category() == AppCategory::SystemComponents)
            .count();
        let cat_store = res
            .apps
            .iter()
            .filter(|a| a.category() == AppCategory::Store)
            .count();
        let cat_portable = res
            .apps
            .iter()
            .filter(|a| a.category() == AppCategory::Portable)
            .count();
        let cat_hidden = res
            .apps
            .iter()
            .filter(|a| a.category() == AppCategory::HiddenAndUpdates)
            .count();
        let cat_broken = res
            .apps
            .iter()
            .filter(|a| a.category() == AppCategory::Broken)
            .count();

        println!(
            "[P2-4 本机多来源只读统计] 注册表={}, UWP={}, Scoop={}, Choco={}, Winget索引={}, 合并前总数={}, 合并后总数={}, 包管理器合并={}, Winget标注={}, 用时={:?}",
            res.stats.registry,
            res.stats.uwp,
            res.stats.scoop,
            res.stats.chocolatey,
            res.stats.winget_index,
            res.stats.total_before_merge,
            res.stats.total_after_merge,
            res.stats.merged_package_managers,
            res.stats.winget_annotated,
            res.elapsed
        );
        println!(
            "[P2-4 分类计数] Apps={}, System={}, Store={}, Portable={}, Hidden={}, Broken={} (Sum={})",
            cat_apps,
            cat_sys,
            cat_store,
            cat_portable,
            cat_hidden,
            cat_broken,
            cat_apps + cat_sys + cat_store + cat_portable + cat_hidden + cat_broken
        );
        for ex in &res.merge_examples {
            println!(
                "  - 合并样例: 主源「{}」 <- {} ({}) [原因: {:?}]",
                ex.primary_name, ex.secondary_source, ex.secondary_id, ex.reason
            );
        }

        assert_eq!(
            cat_apps + cat_sys + cat_store + cat_portable + cat_hidden + cat_broken,
            res.apps.len(),
            "6 个分类数量之和必须严格等于总条目数"
        );
        assert!(res.stats.registry > 0);
        assert!(res.stats.uwp > 0);
    }
}
