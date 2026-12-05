//! 零误删安全引擎：路径规范化与硬黑名单、跨软件路径前缀树、核心保护白名单与双维度分类裁决。
//!
//! 在任何文件、目录或注册表清理动作执行前，所有 P1-3 扫描产出的候选项必须经本模块裁决：
//! - [`path_guard`]：Windows 路径严格规范化（拒绝 `..`、解析 `\\?\` 与 8.3 短路径、`CompareStringOrdinal` 序数大小写比较）、系统与用户已知目录硬黑名单、混装目录启发式检测；
//! - [`path_trie`]：基于其他仍在安装软件的路径分量前缀树，阻断共享父目录或重合目录的误删；
//! - [`whitelist`]：内置核心保护白名单（系统基建、运行库、WebView2、DirectX、驱动组件等），支持路径前缀、注册表前缀与发布者/名称关键词匹配及运行时追加；
//! - [`classifier`]：注册表父子键安全保护、证据置信度 × 数据性质（程序残留 vs 个人数据）双维度分类、5 组结果分区，以及类型安全的 [`SafetyApproved<T>`] 防绕过包装。

pub mod classifier;
pub mod path_guard;
pub mod path_trie;
pub mod whitelist;

use thiserror::Error;

pub use classifier::{
    EvaluatedItem, EvaluatedLeftovers, SafetyApproved, SafetyContext, SafetyGroup, Verdict,
    approve_user_selected_unlock_target, evaluate_and_approve, evaluate_and_partition,
    evaluate_item, evaluate_leftovers,
};
pub use path_guard::{
    BlacklistHit, KnownFoldersBlacklist, MIXED_UNRELATED_EXES_THRESHOLD,
    MIXED_UNRELATED_SUBDIRS_THRESHOLD, MixedDirReason, NormalizedPath, detect_mixed_install_dir,
    is_generic_container_name, normalize_for_compare, normalize_path, ordinal_eq,
    ordinal_starts_with_components, resolve_final_target_path, verify_path_against_guards,
};
pub use path_trie::{ConflictInfo, PathPrefixTrie};
pub use whitelist::{CoreWhitelist, WhitelistMatch, WhitelistRuleKind};

/// 安全引擎错误类型。
#[derive(Debug, Error)]
pub enum SafetyError {
    /// 输入路径为空字符串或仅包含空白字符。
    #[error("路径不能为空")]
    EmptyPath,

    /// 输入路径包含 `..` 父目录跳转片段等未规范化或不安全成分。
    #[error("路径包含不安全的父目录跳转片段（..）：{0}")]
    UnsafePathComponent(String),

    /// 输入路径不是有效的绝对 Windows 盘符路径或 UNC 路径。
    #[error("路径不是合法的绝对路径：{0}")]
    NonAbsolutePath(String),

    /// 路径包含非法字符、设备命名空间或无效 Unicode 编码。
    #[error("路径格式无效：{0}")]
    InvalidPath(String),

    /// 调用 Win32 API 失败。
    #[error("Windows 路径系统调用失败（{context}，错误码 {code:#010x}）：{message}")]
    Win32 {
        /// 发生错误的调用上下文。
        context: &'static str,
        /// Win32 错误码。
        code: u32,
        /// 错误描述信息。
        message: String,
    },

    /// 安全策略拒绝为未通过校验的条目颁发执行许可。
    #[error("安全策略已阻止清理操作：{0}")]
    RejectedByPolicy(String),

    /// 请求确认的条目 ID 在评估结果中不存在。
    #[error("未找到对应的评估条目（ID：{0}）")]
    UnknownItemId(String),
}
