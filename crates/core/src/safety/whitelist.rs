//! 内置核心保护白名单（[`CoreWhitelist`]）。
//!
//! 覆盖系统基建、核心运行库与硬件驱动共享组件：
//! - `Microsoft`、`Windows`、`Windows Defender`
//! - `.NET`（`Microsoft.NET` / `dotnet`）
//! - VC++ 运行库（`VCRuntime` / `Visual C++` / `msvcp*` / `vcruntime*`）
//! - `WebView2` / `EdgeWebView`
//! - `DirectX`
//! - 硬件驱动核心组件（`NVIDIA` / `AMD` / `Intel` / `Realtek` 共享目录与 `DriverStore`）
//! - `Windows Installer` 共享基建
//!
//! 支持「路径/目录前缀」「注册表路径前缀」「发布者/名称关键词」三种匹配维度，并支持运行时动态追加自定义规则。

use std::path::Path;

use crate::ipc::protocol::RegistryHive;
use crate::model::{Evidence, InstalledApp, LeftoverItem, LeftoverKind, LeftoverLocation};

use super::path_guard::{NormalizedPath, normalize_path, ordinal_eq};

/// 白名单命中规则类别。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum WhitelistRuleKind {
    /// 命中受保护文件系统路径或目录前缀/特征组件。
    PathPrefix,
    /// 命中受保护注册表路径前缀。
    RegistryPrefix,
    /// 命中受保护发布者或核心组件名称关键词。
    Keyword,
}

impl WhitelistRuleKind {
    /// 返回规则类别的简体中文标签。
    pub fn label(self) -> &'static str {
        match self {
            WhitelistRuleKind::PathPrefix => "受保护路径规则",
            WhitelistRuleKind::RegistryPrefix => "受保护注册表规则",
            WhitelistRuleKind::Keyword => "受保护厂商/组件关键词",
        }
    }
}

/// 白名单命中结果详情。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WhitelistMatch {
    /// 命中的规则类型。
    pub kind: WhitelistRuleKind,
    /// 命中的规则标识或目标描述。
    pub rule: String,
    /// 面向普通用户的简体中文阻断说明。
    pub reason: String,
}

/// 核心保护白名单，默认内置系统核心保护规则，并支持运行时追加自定义条目。
#[derive(Debug, Clone)]
pub struct CoreWhitelist {
    /// 自定义绝对文件系统路径前缀（按分量前缀匹配）。
    custom_path_prefixes: Vec<(NormalizedPath, String)>,
    /// 受保护目录或文件组件规则（精确分量或连续子路径匹配）。
    protected_path_segments: Vec<(&'static [&'static str], &'static str)>,
    /// 受保护的单级目录名（出现在路径任意层级即视为核心组件目录）。
    protected_component_names: Vec<(&'static str, &'static str)>,
    /// 受保护核心运行库/系统文件名精确或前缀规则（全小写，末尾 `*` 表示前缀匹配）。
    protected_file_patterns: Vec<(&'static str, &'static str)>,
    /// 注册表精确保护键（不可删除键本身，但其下第三方应用子键/值不必然受保护）。
    protected_registry_exact: Vec<(Option<RegistryHive>, &'static str, &'static str)>,
    /// 注册表前缀保护（键本身及全部子孙键均受保护）。
    protected_registry_prefixes: Vec<(Option<RegistryHive>, String, String)>,
    /// 发布者保护关键词。
    publisher_keywords: Vec<(String, String)>,
    /// 组件/产品名称关键词（支持末尾 `*` 前缀通配）。
    name_keywords: Vec<(String, String)>,
}

impl Default for CoreWhitelist {
    fn default() -> Self {
        Self::new_builtin()
    }
}

impl CoreWhitelist {
    /// 构造包含全部内置核心保护规则的默认白名单。
    pub fn new_builtin() -> Self {
        let protected_path_segments: Vec<(&'static [&'static str], &'static str)> = vec![
            (
                &["Microsoft", "EdgeWebView"],
                "Microsoft EdgeWebView2 运行库",
            ),
            (&["Microsoft", "WebView2"], "Microsoft WebView2 运行库"),
            (
                &["Microsoft", "Windows Defender"],
                "Windows Defender 安全组件",
            ),
            (&["Microsoft", "DirectX"], "Microsoft DirectX 运行库"),
            (&["Microsoft", "NET Framework"], ".NET Framework 核心组件"),
            (&["Microsoft", "Microsoft.NET"], "Microsoft.NET 核心组件"),
            (
                &["Microsoft", "VisualStudio"],
                "Visual Studio / VC++ 共享组件",
            ),
            (&["Microsoft", "Installer"], "Windows Installer 共享基建"),
            (
                &["Common Files", "Microsoft Shared"],
                "Microsoft Shared 公共组件目录",
            ),
            (&["Common Files", "System"], "Windows Common Files 系统目录"),
            (&["Windows", "Installer"], "Windows Installer 共享缓存目录"),
            (&["Windows", "WinSxS"], "Windows WinSxS 并行组件存储"),
            (&["Windows", "Microsoft.NET"], "Windows .NET 核心运行库"),
        ];

        let protected_component_names: Vec<(&'static str, &'static str)> = vec![
            ("Windows Defender", "Windows Defender 核心安全组件"),
            (
                "Windows Defender Advanced Threat Protection",
                "Windows Defender ATP 安全组件",
            ),
            ("WindowsApps", "Microsoft Store / UWP 核心容器"),
            ("Microsoft.NET", ".NET 运行库核心目录"),
            ("dotnet", ".NET (dotnet) 运行库目录"),
            ("VCRuntime", "Visual C++ 运行库 (VCRuntime)"),
            ("Visual C++", "Microsoft Visual C++ 运行库"),
            ("EdgeWebView", "EdgeWebView2 公共运行库"),
            ("WebView2", "WebView2 公共运行库"),
            ("Microsoft.WebView2", "Microsoft.WebView2 运行库"),
            ("DirectX", "DirectX 图形运行库"),
            ("DriverStore", "Windows 驱动程序存储 (DriverStore)"),
            ("Windows Installer", "Windows Installer 共享基建"),
            ("NVIDIA", "NVIDIA 显卡驱动/共享组件目录"),
            ("NVIDIA Corporation", "NVIDIA 显卡驱动/共享组件目录"),
            ("AMD", "AMD 驱动/共享组件目录"),
            ("ATI Technologies", "AMD/ATI 驱动共享组件目录"),
            ("Intel", "Intel 驱动/共享组件目录"),
            ("Intel Corporation", "Intel 驱动共享组件目录"),
            ("Realtek", "Realtek 声卡/网卡驱动共享组件目录"),
        ];

        let protected_file_patterns: Vec<(&'static str, &'static str)> = vec![
            ("msvcp*", "Visual C++ 标准库 (msvcp*)"),
            ("vcruntime*", "Visual C++ 运行库 (vcruntime*)"),
            ("msvcr*", "Visual C++ C 运行库 (msvcr*)"),
            ("concrt*", "Visual C++ 并发运行库 (concrt*)"),
            ("vcomp*", "Visual C++ OpenMP 运行库 (vcomp*)"),
            ("ucrtbase*", "Universal CRT 核心运行库"),
            ("mfc1*", "Microsoft Foundation Class 运行库"),
            ("d3d*", "DirectX Direct3D 核心库"),
            ("xinput*", "DirectX XInput 核心库"),
            ("msedgewebview2.exe", "Microsoft Edge WebView2 运行时主程序"),
            ("msiexec.exe", "Windows Installer 核心执行程序"),
        ];

        let protected_registry_exact: Vec<(Option<RegistryHive>, &'static str, &'static str)> = vec![
            (None, r"SOFTWARE\Microsoft", "Microsoft 注册表根分支"),
            (
                None,
                r"SOFTWARE\Microsoft\Windows",
                "Windows 注册表核心分支",
            ),
            (
                None,
                r"SOFTWARE\Microsoft\Windows\CurrentVersion",
                "Windows CurrentVersion 注册表分支",
            ),
            (
                None,
                r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall",
                "Windows Uninstall 卸载列表根键",
            ),
            (
                None,
                r"SOFTWARE\Microsoft\Windows\CurrentVersion\Run",
                "Windows 自启动 Run 根键",
            ),
            (
                None,
                r"SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce",
                "Windows 自启动 RunOnce 根键",
            ),
            (
                None,
                r"SOFTWARE\Microsoft\Windows\CurrentVersion\App Paths",
                "Windows App Paths 根键",
            ),
        ];

        let protected_registry_prefixes: Vec<(Option<RegistryHive>, String, String)> = vec![
            (
                None,
                r"SOFTWARE\Microsoft\Windows NT".to_owned(),
                "Windows NT 核心注册表分支".to_owned(),
            ),
            (
                None,
                r"SOFTWARE\Microsoft\Windows Defender".to_owned(),
                "Windows Defender 安全注册表分支".to_owned(),
            ),
            (
                None,
                r"SOFTWARE\Microsoft\.NETFramework".to_owned(),
                ".NET Framework 核心注册表分支".to_owned(),
            ),
            (
                None,
                r"SOFTWARE\Microsoft\NET Framework Setup".to_owned(),
                ".NET Framework 安装基建注册表分支".to_owned(),
            ),
            (
                None,
                r"SOFTWARE\Microsoft\EdgeWebView".to_owned(),
                "EdgeWebView2 核心注册表分支".to_owned(),
            ),
            (
                None,
                r"SOFTWARE\Microsoft\WebView2".to_owned(),
                "WebView2 核心注册表分支".to_owned(),
            ),
            (
                None,
                r"SOFTWARE\Microsoft\DirectX".to_owned(),
                "DirectX 核心注册表分支".to_owned(),
            ),
            (
                None,
                r"SOFTWARE\Microsoft\Direct3D".to_owned(),
                "Direct3D 核心注册表分支".to_owned(),
            ),
            (
                None,
                r"SOFTWARE\Microsoft\DirectDraw".to_owned(),
                "DirectDraw 核心注册表分支".to_owned(),
            ),
            (
                None,
                r"SOFTWARE\Microsoft\DevDiv".to_owned(),
                "Visual C++ / .NET 运行库分发注册表分支".to_owned(),
            ),
            (
                None,
                r"SOFTWARE\Microsoft\VisualStudio\14.0\VC".to_owned(),
                "Visual C++ 运行库注册表分支".to_owned(),
            ),
            (
                None,
                r"SOFTWARE\Microsoft\Windows\CurrentVersion\Installer".to_owned(),
                "Windows Installer 共享基建".to_owned(),
            ),
            (
                None,
                r"SOFTWARE\Microsoft\Windows\CurrentVersion\SharedDLLs".to_owned(),
                "Windows SharedDLLs 共享计数表".to_owned(),
            ),
            (
                None,
                r"SOFTWARE\Microsoft\Windows\CurrentVersion\SideBySide".to_owned(),
                "Windows WinSxS 并行组件基建".to_owned(),
            ),
            (
                None,
                r"SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing".to_owned(),
                "Windows CBS 组件服务注册表分支".to_owned(),
            ),
            (
                None,
                r"SOFTWARE\Microsoft\Cryptography".to_owned(),
                "Windows 加密与证书核心注册表分支".to_owned(),
            ),
            (
                None,
                r"SOFTWARE\Microsoft\SystemCertificates".to_owned(),
                "Windows 系统证书存储".to_owned(),
            ),
            (
                None,
                r"SOFTWARE\Classes\Installer".to_owned(),
                "Windows Installer 产品注册表基建".to_owned(),
            ),
            (
                None,
                r"SOFTWARE\Classes\exefile".to_owned(),
                "Windows 可执行文件关联核心子树 (exefile)".to_owned(),
            ),
            (
                None,
                r"SOFTWARE\Classes\lnkfile".to_owned(),
                "Windows 快捷方式关联核心子树 (lnkfile)".to_owned(),
            ),
            (
                None,
                r"SOFTWARE\Classes\batfile".to_owned(),
                "Windows 批处理脚本关联核心子树 (batfile)".to_owned(),
            ),
            (
                None,
                r"SOFTWARE\Classes\cmdfile".to_owned(),
                "Windows 命令脚本关联核心子树 (cmdfile)".to_owned(),
            ),
            (
                None,
                r"SOFTWARE\Classes\regfile".to_owned(),
                "Windows 注册表脚本关联核心子树 (regfile)".to_owned(),
            ),
            (
                None,
                r"SOFTWARE\Classes\inffile".to_owned(),
                "Windows 驱动安装信息关联核心子树 (inffile)".to_owned(),
            ),
            (
                None,
                r"SOFTWARE\Classes\mscfile".to_owned(),
                "Windows 管理控制台关联核心子树 (mscfile)".to_owned(),
            ),
            (
                None,
                r"SOFTWARE\Classes\Folder\shell\open".to_owned(),
                "Windows 资源管理器双击打开文件夹核心动词".to_owned(),
            ),
            (
                None,
                r"SOFTWARE\Policies".to_owned(),
                "Windows 系统组策略注册表子树".to_owned(),
            ),
            (
                None,
                r"SOFTWARE\NVIDIA Corporation".to_owned(),
                "NVIDIA 驱动核心注册表分支".to_owned(),
            ),
            (
                None,
                r"SOFTWARE\NVIDIA".to_owned(),
                "NVIDIA 驱动核心注册表分支".to_owned(),
            ),
            (
                None,
                r"SOFTWARE\AMD".to_owned(),
                "AMD 驱动核心注册表分支".to_owned(),
            ),
            (
                None,
                r"SOFTWARE\ATI".to_owned(),
                "AMD/ATI 驱动核心注册表分支".to_owned(),
            ),
            (
                None,
                r"SOFTWARE\ATI Technologies".to_owned(),
                "AMD/ATI 驱动核心注册表分支".to_owned(),
            ),
            (
                None,
                r"SOFTWARE\Intel".to_owned(),
                "Intel 驱动核心注册表分支".to_owned(),
            ),
            (
                None,
                r"SOFTWARE\Realtek".to_owned(),
                "Realtek 驱动核心注册表分支".to_owned(),
            ),
            (
                Some(RegistryHive::Hklm),
                r"SYSTEM".to_owned(),
                "HKLM\\SYSTEM 系统核心配置分支".to_owned(),
            ),
            (
                Some(RegistryHive::Hklm),
                r"SAM".to_owned(),
                "HKLM\\SAM 安全账户管理分支".to_owned(),
            ),
            (
                Some(RegistryHive::Hklm),
                r"SECURITY".to_owned(),
                "HKLM\\SECURITY 系统安全策略分支".to_owned(),
            ),
            (
                Some(RegistryHive::Hklm),
                r"HARDWARE".to_owned(),
                "HKLM\\HARDWARE 硬件配置分支".to_owned(),
            ),
            (
                Some(RegistryHive::Hklm),
                r"BCD00000000".to_owned(),
                "Windows 启动配置数据 (BCD) 分支".to_owned(),
            ),
            (
                Some(RegistryHive::Hklm),
                r"COMPONENTS".to_owned(),
                "Windows 组件存储 (COMPONENTS) 分支".to_owned(),
            ),
        ];

        let publisher_keywords: Vec<(String, String)> = vec![
            (
                "microsoft".to_owned(),
                "Microsoft 系统与基础组件发布者".to_owned(),
            ),
            (
                "nvidia".to_owned(),
                "NVIDIA 硬件驱动核心组件发布者".to_owned(),
            ),
            ("amd".to_owned(), "AMD 硬件驱动核心组件发布者".to_owned()),
            (
                "advanced micro devices".to_owned(),
                "AMD 硬件驱动核心组件发布者".to_owned(),
            ),
            (
                "ati technologies".to_owned(),
                "AMD/ATI 驱动组件发布者".to_owned(),
            ),
            (
                "intel".to_owned(),
                "Intel 硬件驱动核心组件发布者".to_owned(),
            ),
            (
                "realtek".to_owned(),
                "Realtek 声卡/网卡驱动核心发布者".to_owned(),
            ),
        ];

        let name_keywords: Vec<(String, String)> = vec![
            (
                "windows defender".to_owned(),
                "Windows Defender 安全组件".to_owned(),
            ),
            (
                "windows installer".to_owned(),
                "Windows Installer 共享基建".to_owned(),
            ),
            ("microsoft.net".to_owned(), ".NET 核心运行库".to_owned()),
            (".net".to_owned(), ".NET 核心运行库".to_owned()),
            ("dotnet".to_owned(), ".NET (dotnet) 核心运行库".to_owned()),
            (
                "vcruntime*".to_owned(),
                "Visual C++ 运行库 (VCRuntime)".to_owned(),
            ),
            ("msvcp*".to_owned(), "Visual C++ 标准库 (msvcp*)".to_owned()),
            (
                "msvcr*".to_owned(),
                "Visual C++ C 运行库 (msvcr*)".to_owned(),
            ),
            (
                "visual c++".to_owned(),
                "Microsoft Visual C++ 运行库".to_owned(),
            ),
            (
                "webview2".to_owned(),
                "Microsoft Edge WebView2 运行库".to_owned(),
            ),
            (
                "edgewebview".to_owned(),
                "Microsoft Edge WebView2 运行库".to_owned(),
            ),
            ("directx".to_owned(), "Microsoft DirectX 运行库".to_owned()),
            (
                "driverstore".to_owned(),
                "Windows 驱动存储 (DriverStore)".to_owned(),
            ),
            ("nvidia".to_owned(), "NVIDIA 硬件驱动核心组件".to_owned()),
            ("realtek".to_owned(), "Realtek 硬件驱动核心组件".to_owned()),
            ("windows".to_owned(), "Windows 系统组件".to_owned()),
        ];

        Self {
            custom_path_prefixes: Vec::new(),
            protected_path_segments,
            protected_component_names,
            protected_file_patterns,
            protected_registry_exact,
            protected_registry_prefixes,
            publisher_keywords,
            name_keywords,
        }
    }

    /// 构造不含任何默认规则的空白白名单（仅用于测试自定义规则增量添加）。
    pub fn empty() -> Self {
        Self {
            custom_path_prefixes: Vec::new(),
            protected_path_segments: Vec::new(),
            protected_component_names: Vec::new(),
            protected_file_patterns: Vec::new(),
            protected_registry_exact: Vec::new(),
            protected_registry_prefixes: Vec::new(),
            publisher_keywords: Vec::new(),
            name_keywords: Vec::new(),
        }
    }

    /// 运行时追加自定义文件系统路径前缀保护规则。
    pub fn add_path_prefix(&mut self, prefix: &Path, label: impl Into<String>) {
        if let Ok(norm) = normalize_path(prefix) {
            self.custom_path_prefixes.push((norm, label.into()));
        }
    }

    /// 运行时追加自定义注册表路径前缀保护规则。
    pub fn add_registry_prefix(
        &mut self,
        hive: Option<RegistryHive>,
        key_prefix: impl Into<String>,
        label: impl Into<String>,
    ) {
        let cleaned = key_prefix.into().trim().trim_matches('\\').to_owned();
        if !cleaned.is_empty() {
            self.protected_registry_prefixes
                .push((hive, cleaned, label.into()));
        }
    }

    /// 运行时追加自定义发布者名称关键词保护规则。
    pub fn add_publisher_keyword(&mut self, keyword: impl Into<String>, label: impl Into<String>) {
        let kw = keyword.into().trim().to_ascii_lowercase();
        if !kw.is_empty() {
            self.publisher_keywords.push((kw, label.into()));
        }
    }

    /// 运行时追加自定义软件/组件名称关键词保护规则（支持末尾 `*` 通配）。
    pub fn add_name_keyword(&mut self, keyword: impl Into<String>, label: impl Into<String>) {
        let kw = keyword.into().trim().to_ascii_lowercase();
        if !kw.is_empty() {
            self.name_keywords.push((kw, label.into()));
        }
    }

    /// 检查规范化文件系统路径是否命中保护白名单。
    pub fn check_path(&self, path: &NormalizedPath) -> Option<WhitelistMatch> {
        // 1) 自定义绝对路径前缀
        for (prefix, label) in &self.custom_path_prefixes {
            if path.starts_with_components(prefix) {
                return Some(WhitelistMatch {
                    kind: WhitelistRuleKind::PathPrefix,
                    rule: prefix.as_str().to_owned(),
                    reason: format!("命中核心保护白名单（{label}）：{}", path.as_str()),
                });
            }
        }

        let comps = path.components();

        // 2) 检查末级目录或文件是否直接名为 Microsoft / Windows（排除 Start Menu 下的常规应用路径）
        if let Some(leaf) = path.leaf_name() {
            if ordinal_eq(leaf, "Microsoft") {
                return Some(WhitelistMatch {
                    kind: WhitelistRuleKind::PathPrefix,
                    rule: "Microsoft".to_owned(),
                    reason: format!(
                        "命中核心保护白名单（Microsoft 公共目录）：{}",
                        path.as_str()
                    ),
                });
            }
            if ordinal_eq(leaf, "Windows") {
                return Some(WhitelistMatch {
                    kind: WhitelistRuleKind::PathPrefix,
                    rule: "Windows".to_owned(),
                    reason: format!("命中核心保护白名单（Windows 核心目录）：{}", path.as_str()),
                });
            }

            // 核心运行库与系统 DLL/EXE 文件名模式（msvcp*、vcruntime* 等）
            let leaf_lower = leaf.to_ascii_lowercase();
            for (pattern, desc) in &self.protected_file_patterns {
                if match_glob_prefix(&leaf_lower, pattern) {
                    return Some(WhitelistMatch {
                        kind: WhitelistRuleKind::PathPrefix,
                        rule: (*pattern).to_owned(),
                        reason: format!("命中核心保护白名单（{desc}）：{leaf}"),
                    });
                }
            }
        }

        // 3) 若位于 Start Menu / Quick Launch 内，仅检查其下的专属子路径部分，避免被 OS 路径前缀
        //    `AppData\Roaming\Microsoft\Windows\Start Menu` 误伤普通软件的快捷方式。
        let effective_comps = slice_after_user_shell_container(comps);

        // 3.5) 顶层系统盘符下的 Windows 目录（即使未注入 KnownFoldersBlacklist 也进行兜底保护）
        if comps.len() >= 2
            && ordinal_eq(&comps[1], "Windows")
            && effective_comps.len() == comps.len()
        {
            return Some(WhitelistMatch {
                kind: WhitelistRuleKind::PathPrefix,
                rule: "Windows".to_owned(),
                reason: format!("命中核心保护白名单（Windows 系统目录）：{}", path.as_str()),
            });
        }

        // 4) 检查单级核心受保护组件目录名（如 EdgeWebView、VCRuntime、NVIDIA、DriverStore 等）
        for comp in effective_comps {
            for (protected_name, desc) in &self.protected_component_names {
                if ordinal_eq(comp, protected_name) {
                    return Some(WhitelistMatch {
                        kind: WhitelistRuleKind::PathPrefix,
                        rule: (*protected_name).to_owned(),
                        reason: format!("命中核心保护白名单（{desc}）：{}", path.as_str()),
                    });
                }
            }
        }

        // 5) 检查连续多级组件组合（如 Microsoft\EdgeWebView、Common Files\Microsoft Shared 等）
        for (seq, desc) in &self.protected_path_segments {
            if contains_component_sequence(effective_comps, seq) {
                let joined = seq.join("\\");
                return Some(WhitelistMatch {
                    kind: WhitelistRuleKind::PathPrefix,
                    rule: joined,
                    reason: format!("命中核心保护白名单（{desc}）：{}", path.as_str()),
                });
            }
        }

        None
    }

    /// 检查注册表路径是否命中保护白名单。
    pub fn check_registry(&self, hive: RegistryHive, key_path: &str) -> Option<WhitelistMatch> {
        self.check_registry_with_skip(hive, key_path, None, false)
    }

    fn check_registry_with_skip(
        &self,
        hive: RegistryHive,
        key_path: &str,
        skip_prefix_ci: Option<&str>,
        allow_exact_container_for_value: bool,
    ) -> Option<WhitelistMatch> {
        let clean = key_path.trim().trim_matches('\\');
        if clean.is_empty() {
            return None;
        }
        let unwrapped = unwrap_wow6432_node(clean);

        for candidate in [clean, unwrapped.as_str()] {
            if !allow_exact_container_for_value {
                for (rule_hive, exact_key, desc) in &self.protected_registry_exact {
                    if rule_hive.is_some_and(|h| h != hive) {
                        continue;
                    }
                    if ordinal_eq(candidate, exact_key) {
                        return Some(WhitelistMatch {
                            kind: WhitelistRuleKind::RegistryPrefix,
                            rule: (*exact_key).to_owned(),
                            reason: format!("命中注册表保护白名单（{desc}）：{clean}"),
                        });
                    }
                }
            }

            for (rule_hive, prefix_key, desc) in &self.protected_registry_prefixes {
                if rule_hive.is_some_and(|h| h != hive) {
                    continue;
                }
                if skip_prefix_ci.is_some_and(|skip| ordinal_eq(prefix_key, skip)) {
                    continue;
                }
                if registry_key_starts_with(candidate, prefix_key) {
                    return Some(WhitelistMatch {
                        kind: WhitelistRuleKind::RegistryPrefix,
                        rule: prefix_key.clone(),
                        reason: format!("命中注册表保护白名单（{desc}）：{clean}"),
                    });
                }
            }
        }

        // 若注册表键末段直接属于高度敏感组件（如 Microsoft\EdgeWebView / VCRuntime / NVIDIA）
        if let Some(leaf) = clean.rsplit('\\').next()
            && let Some(hit) = self.check_name_keyword(leaf)
        {
            return Some(WhitelistMatch {
                kind: WhitelistRuleKind::RegistryPrefix,
                rule: hit.rule,
                reason: format!("注册表键名称命中核心保护白名单（{}）：{clean}", hit.reason),
            });
        }

        None
    }

    /// 检查发布者名称是否命中核心保护厂商白名单。
    pub fn check_publisher(&self, publisher: &str) -> Option<WhitelistMatch> {
        let trimmed = publisher.trim();
        if trimmed.is_empty() {
            return None;
        }
        for (kw, desc) in &self.publisher_keywords {
            if contains_keyword_boundary(trimmed, kw, false) {
                return Some(WhitelistMatch {
                    kind: WhitelistRuleKind::Keyword,
                    rule: kw.clone(),
                    reason: format!("发布者命中核心保护白名单（{desc}）：{trimmed}"),
                });
            }
        }
        None
    }

    /// 检查软件名或条目名称是否命中核心保护组件关键词。
    pub fn check_name_keyword(&self, name: &str) -> Option<WhitelistMatch> {
        let trimmed = name.trim();
        if trimmed.is_empty() {
            return None;
        }
        for (kw, desc) in &self.name_keywords {
            let is_windows_special = kw == "windows";
            if contains_keyword_boundary(trimmed, kw, is_windows_special) {
                return Some(WhitelistMatch {
                    kind: WhitelistRuleKind::Keyword,
                    rule: kw.clone(),
                    reason: format!("名称命中核心保护白名单（{desc}）：{trimmed}"),
                });
            }
        }
        None
    }

    /// 检查被卸载软件本身的元数据是否属于核心保护白名单组件。
    pub fn check_app_metadata(&self, app: &InstalledApp) -> Option<WhitelistMatch> {
        if let Some(hit) = self.check_publisher(&app.publisher) {
            return Some(hit);
        }
        if let Some(hit) = self.check_name_keyword(&app.name) {
            return Some(hit);
        }
        if !app.install_location.trim().is_empty()
            && let Ok(norm) = normalize_path(Path::new(app.install_location.trim()))
            && let Some(hit) = self.check_path(&norm)
        {
            return Some(hit);
        }
        None
    }

    /// 对单个 [`LeftoverItem`] 执行全维度（路径/注册表/证据关键词 + 可选目标软件元数据）白名单核验。
    pub fn check_item(
        &self,
        item: &LeftoverItem,
        target_app: Option<&InstalledApp>,
    ) -> Option<WhitelistMatch> {
        match &item.location {
            LeftoverLocation::Path(path) => {
                if let Ok(norm) = normalize_path(path)
                    && let Some(hit) = self.check_path(&norm)
                {
                    return Some(hit);
                }
            }
            LeftoverLocation::Registry {
                hive,
                key_path,
                value_name,
                ..
            } => {
                let skip_prefix =
                    scoped_p2_container_prefix(item.kind, *hive, key_path, value_name.as_deref());
                let allow_exact_for_val = value_name.is_some();
                if let Some(hit) =
                    self.check_registry_with_skip(*hive, key_path, skip_prefix, allow_exact_for_val)
                {
                    return Some(hit);
                }
                if let Some(val) = value_name {
                    if !val.is_empty()
                        && let Some(hit) = self.check_name_keyword(val)
                    {
                        return Some(hit);
                    }
                    // 若值名本身是文件路径（如 SharedDLLs / MUICache / AppCompatFlags / Installer\Folders），检查路径白名单
                    let val_path_candidate = val
                        .strip_suffix(".FriendlyAppName")
                        .or_else(|| val.strip_suffix(".ApplicationCompany"))
                        .unwrap_or(val);
                    if looks_like_absolute_win_path(val_path_candidate)
                        && let Ok(norm) = normalize_path(Path::new(val_path_candidate))
                        && let Some(hit) = self.check_path(&norm)
                    {
                        return Some(hit);
                    }
                }
            }
            LeftoverLocation::Service {
                name,
                display_name,
                binary_path,
                ..
            } => {
                if is_critical_windows_service(name) {
                    return Some(WhitelistMatch {
                        kind: WhitelistRuleKind::Keyword,
                        rule: name.clone(),
                        reason: format!("命中 Windows 核心服务白名单：{name}"),
                    });
                }
                if let Some(hit) = self.check_name_keyword(name) {
                    return Some(hit);
                }
                if let Some(hit) = self.check_name_keyword(display_name) {
                    return Some(hit);
                }
                let expanded = expand_env_vars_simple(binary_path);
                if looks_like_absolute_win_path(&expanded)
                    && let Ok(norm) = normalize_path(Path::new(&expanded))
                    && let Some(hit) = self.check_path(&norm)
                {
                    return Some(hit);
                }
            }
            LeftoverLocation::ScheduledTask {
                task_path,
                action_summary,
            } => {
                let lower_task = task_path.trim().to_ascii_lowercase();
                if lower_task.starts_with(r"\microsoft\windows\")
                    || lower_task.starts_with(r"microsoft\windows\")
                {
                    return Some(WhitelistMatch {
                        kind: WhitelistRuleKind::PathPrefix,
                        rule: r"\Microsoft\Windows\".to_owned(),
                        reason: format!("命中 Windows 系统计划任务保护白名单：{task_path}"),
                    });
                }
                if let Some(task_leaf) = task_path.rsplit('\\').next()
                    && let Some(hit) = self.check_name_keyword(task_leaf)
                {
                    return Some(hit);
                }
                let expanded = expand_env_vars_simple(action_summary);
                let trimmed = expanded.trim().trim_matches('"');
                if looks_like_absolute_win_path(trimmed)
                    && let Ok(norm) = normalize_path(Path::new(trimmed))
                    && let Some(hit) = self.check_path(&norm)
                {
                    return Some(hit);
                }
            }
            LeftoverLocation::FirewallRule {
                name,
                application_name,
                ..
            } => {
                if let Some(hit) = self.check_name_keyword(name) {
                    return Some(hit);
                }
                let app_clean = application_name.trim().trim_matches('"');
                if app_clean.eq_ignore_ascii_case("system") {
                    return Some(WhitelistMatch {
                        kind: WhitelistRuleKind::Keyword,
                        rule: "System".to_owned(),
                        reason: format!("命中 Windows System 内核防火墙规则保护：{name}"),
                    });
                }
                let expanded = expand_env_vars_simple(app_clean);
                if looks_like_absolute_win_path(&expanded)
                    && let Ok(norm) = normalize_path(Path::new(&expanded))
                    && let Some(hit) = self.check_path(&norm)
                {
                    return Some(hit);
                }
            }
            LeftoverLocation::EnvPathSegment { segment, .. } => {
                let cleaned = segment.trim().trim_matches('"').trim();
                if is_protected_system_path_segment(cleaned) {
                    return Some(WhitelistMatch {
                        kind: WhitelistRuleKind::PathPrefix,
                        rule: "Windows System PATH".to_owned(),
                        reason: format!("命中系统关键 PATH 路径段保护：{segment}"),
                    });
                }
                let expanded = expand_env_vars_simple(cleaned);
                if looks_like_absolute_win_path(&expanded)
                    && let Ok(norm) = normalize_path(Path::new(&expanded))
                    && let Some(hit) = self.check_path(&norm)
                {
                    return Some(hit);
                }
            }
            LeftoverLocation::SharedDllRef { value_name, .. } => {
                if looks_like_absolute_win_path(value_name)
                    && let Ok(norm) = normalize_path(Path::new(value_name))
                    && let Some(hit) = self.check_path(&norm)
                {
                    return Some(hit);
                }
                if let Some(hit) = self.check_name_keyword(value_name) {
                    return Some(hit);
                }
            }
        }

        // 若证据明确显示该条目仅以厂商/程序关键词命中了核心受保护品牌（例如 `NameMatchesPublisher("Microsoft")`）
        for ev in &item.evidence {
            match ev {
                Evidence::NameMatchesPublisher { matched_term } => {
                    if let Some(hit) = self.check_publisher(matched_term) {
                        return Some(hit);
                    }
                }
                Evidence::NameMatchesAppName { matched_term } => {
                    if let Some(hit) = self.check_name_keyword(matched_term) {
                        return Some(hit);
                    }
                }
                Evidence::ExecutableNameMatch { exe_name } => {
                    if let Some(hit) = self.check_name_keyword(exe_name) {
                        return Some(hit);
                    }
                }
                _ => {}
            }
        }

        if let Some(app) = target_app
            && let Some(hit) = self.check_app_metadata(app)
        {
            return Some(hit);
        }

        None
    }
}

fn slice_after_user_shell_container(comps: &[String]) -> &[String] {
    // 跳过 `...\Microsoft\Windows\Start Menu\Programs` 与 `...\Microsoft\Internet Explorer\Quick Launch`
    // 的前导操作系统容器路径，仅对后面的具体目标子路径做白名单扫描。
    for i in 0..comps.len() {
        if i + 1 < comps.len()
            && ordinal_eq(&comps[i], "Start Menu")
            && ordinal_eq(&comps[i + 1], "Programs")
        {
            return &comps[i + 2..];
        }
        if ordinal_eq(&comps[i], "Quick Launch") {
            return &comps[i + 1..];
        }
    }
    comps
}

fn contains_component_sequence(comps: &[String], seq: &[&str]) -> bool {
    if seq.is_empty() || comps.len() < seq.len() {
        return false;
    }
    comps
        .windows(seq.len())
        .any(|win| win.iter().zip(seq).all(|(c, pat)| ordinal_eq(c, pat)))
}

fn match_glob_prefix(candidate_lower: &str, pattern_lower: &str) -> bool {
    if let Some(prefix) = pattern_lower.strip_suffix('*') {
        candidate_lower.starts_with(prefix)
    } else {
        candidate_lower == pattern_lower
    }
}

fn unwrap_wow6432_node(clean_key: &str) -> String {
    let segs: Vec<&str> = clean_key.split('\\').collect();
    if segs.len() >= 2 && ordinal_eq(segs[0], "SOFTWARE") && ordinal_eq(segs[1], "WOW6432Node") {
        if segs.len() == 2 {
            return "SOFTWARE".to_owned();
        }
        return format!(r"SOFTWARE\{}", segs[2..].join("\\"));
    }
    clean_key.to_owned()
}

fn registry_key_starts_with(key_path: &str, prefix: &str) -> bool {
    let k_segs: Vec<&str> = key_path.split('\\').filter(|s| !s.is_empty()).collect();
    let p_segs: Vec<&str> = prefix.split('\\').filter(|s| !s.is_empty()).collect();
    if p_segs.is_empty() || k_segs.len() < p_segs.len() {
        return false;
    }
    p_segs.iter().zip(&k_segs).all(|(p, k)| ordinal_eq(p, k))
}

fn contains_keyword_boundary(text: &str, keyword: &str, is_windows_special: bool) -> bool {
    let text_lower = text.to_ascii_lowercase();
    let kw_lower = keyword.to_ascii_lowercase();

    if let Some(prefix) = kw_lower.strip_suffix('*') {
        return split_tokens(&text_lower)
            .into_iter()
            .any(|tok| tok.starts_with(prefix));
    }

    if is_windows_special {
        // 防止把 "Git for Windows" / "Python for Windows" 等普通第三方软件误判为 Windows 系统组件
        if text_lower == "windows" {
            return true;
        }
        if text_lower.starts_with("windows ")
            || text_lower.starts_with("windows-")
            || text_lower.starts_with("windows_")
            || text_lower.starts_with("microsoft windows")
        {
            return true;
        }
        return false;
    }

    if kw_lower.contains(' ') || kw_lower.starts_with('.') {
        // 多词短语（如 `visual c++`、`windows defender`）或以点开头（`.net`）执行词界匹配
        let mut search_from = 0usize;
        while let Some(pos) = text_lower[search_from..].find(&kw_lower) {
            let start = search_from + pos;
            let end = start + kw_lower.len();
            let before_ok = start == 0 || !is_word_char(text_lower.as_bytes()[start - 1]);
            let after_ok = end == text_lower.len() || !is_word_char(text_lower.as_bytes()[end]);
            if before_ok && after_ok {
                return true;
            }
            search_from = start + kw_lower.len();
        }
        return false;
    }

    split_tokens(&text_lower)
        .into_iter()
        .any(|tok| tok == kw_lower)
}

fn split_tokens(s: &str) -> Vec<&str> {
    s.split(|c: char| !c.is_ascii_alphanumeric() && c != '.' && c != '+')
        .filter(|t| !t.is_empty())
        .collect()
}

fn is_word_char(b: u8) -> bool {
    b.is_ascii_alphanumeric()
}

fn is_packed_hex32(s: &str) -> bool {
    s.len() == 32 && s.bytes().all(|b| b.is_ascii_hexdigit())
}

fn is_msi_packed_guid_leaf(unwrapped_lower: &str) -> bool {
    if let Some(rest) = unwrapped_lower
        .strip_prefix(r"software\classes\installer\products\")
        .or_else(|| unwrapped_lower.strip_prefix(r"software\classes\installer\features\"))
        .or_else(|| unwrapped_lower.strip_prefix(r"software\classes\installer\upgradecodes\"))
    {
        return !rest.contains('\\') && is_packed_hex32(rest);
    }
    if let Some(rest) = unwrapped_lower
        .strip_prefix(r"software\microsoft\windows\currentversion\installer\userdata\")
    {
        let parts: Vec<&str> = rest.split('\\').collect();
        return parts.len() == 3
            && !parts[0].is_empty()
            && parts[1] == "products"
            && is_packed_hex32(parts[2]);
    }
    false
}

fn scoped_p2_container_prefix(
    kind: LeftoverKind,
    hive: RegistryHive,
    key_path: &str,
    value_name: Option<&str>,
) -> Option<&'static str> {
    let clean = key_path.trim().trim_matches('\\');
    let unwrapped_lower = unwrap_wow6432_node(clean).to_ascii_lowercase();

    match kind {
        LeftoverKind::MsiResidue => {
            if value_name.is_some()
                && unwrapped_lower == r"software\microsoft\windows\currentversion\installer\folders"
            {
                return Some(r"SOFTWARE\Microsoft\Windows\CurrentVersion\Installer");
            }
            if hive == RegistryHive::Hklm && is_msi_packed_guid_leaf(&unwrapped_lower) {
                if unwrapped_lower.starts_with(r"software\classes\installer\") {
                    return Some(r"SOFTWARE\Classes\Installer");
                }
                if unwrapped_lower
                    .starts_with(r"software\microsoft\windows\currentversion\installer\")
                {
                    return Some(r"SOFTWARE\Microsoft\Windows\CurrentVersion\Installer");
                }
            }
            None
        }
        LeftoverKind::RegValue => {
            if value_name.is_some()
                && unwrapped_lower == r"software\microsoft\windows\currentversion\shareddlls"
            {
                return Some(r"SOFTWARE\Microsoft\Windows\CurrentVersion\SharedDLLs");
            }
            None
        }
        LeftoverKind::MuiAndCompat => {
            if value_name.is_some()
                && (unwrapped_lower
                    == r"software\microsoft\windows nt\currentversion\appcompatflags\compatibility assistant\store"
                    || unwrapped_lower
                        == r"software\microsoft\windows nt\currentversion\appcompatflags\layers")
            {
                return Some(r"SOFTWARE\Microsoft\Windows NT");
            }
            None
        }
        _ => None,
    }
}

pub(crate) fn is_critical_windows_service(name: &str) -> bool {
    const CRITICAL: &[&str] = &[
        "wuauserv",
        "bits",
        "eventlog",
        "rpcss",
        "rpceptmapper",
        "dcomlaunch",
        "lsm",
        "plugplay",
        "power",
        "dhcp",
        "dnscache",
        "lanmanserver",
        "lanmanworkstation",
        "netlogon",
        "samss",
        "schedule",
        "winmgmt",
        "wscsvc",
        "windefend",
        "mpssvc",
        "bfe",
        "trustedinstaller",
        "cryptsvc",
        "w32time",
        "audiosrv",
        "audioendpointbuilder",
        "sppsvc",
        "themes",
        "tcpip",
        "afd",
        "ntfs",
        "disk",
        "volmgr",
        "partmgr",
        "mountmgr",
        "pci",
        "acpi",
        "i8042prt",
        "kbdclass",
        "mouclass",
        "nvlddmkm",
        "amdkmdag",
        "igdkmd64",
        "rt640x64",
        "e1d68x64",
        "msisadrv",
        "vmbus",
        "storvsc",
        "stornvme",
        "storahci",
        "iastorv",
        "iastorac",
        "fvevol",
        "fltmgr",
        "volsnap",
        "cng",
        "ksecdd",
        "ksecpkg",
        "clfs",
        "mup",
        "ndis",
        "netio",
        "wdf01000",
        "profsvc",
        "appinfo",
        "brokerinfrastructure",
        "gpsvc",
        "usermanager",
        "staterepository",
        "keyiso",
        "vaultsvc",
        "dxgkrnl",
        "hidusb",
        "usbhub",
        "usbhub3",
        "usbxhci",
        "mpsdrv",
        "wfplwfs",
        "coremessagingregistrar",
    ];
    let lower = name.trim().to_ascii_lowercase();
    CRITICAL.iter().any(|c| *c == lower)
}

/// 判断给定 `Classes` 下的 ProgID 名称是否属于 Windows 系统内置核心关联类型，严禁整键删除或清空其默认扩展名关联。
pub(crate) fn is_protected_builtin_progid(prog_id: &str) -> bool {
    const BUILTIN_PROGIDS: &[&str] = &[
        "exefile",
        "lnkfile",
        "urlfile",
        "batfile",
        "cmdfile",
        "comfile",
        "piffile",
        "scrfile",
        "regfile",
        "inffile",
        "inifile",
        "txtfile",
        "mscfile",
        "htafile",
        "vbsfile",
        "vbefile",
        "jsfile",
        "jsefile",
        "wsffile",
        "wshfile",
        "ps1file",
        "microsoft.powershellscript.1",
        "htmlfile",
        "xmlfile",
        "dllfile",
        "sysfile",
        "drvfile",
        "ocxfile",
        "cplfile",
        "chm.file",
        "hlpfile",
        "fonfile",
        "ttffile",
        "otffile",
        "compressedfolder",
        "cabfolder",
        "msifile",
        "msi.package",
        "msi.patch",
        "rtffile",
        "jpegfile",
        "pjpegfile",
        "pngfile",
        "giffile",
        "bmpfile",
        "icofile",
        "tifimage.document",
        "paint.picture",
        "wdpfile",
        "windows.isofile",
        "windows.vhdfile",
        "applications",
        "directory",
        "drive",
        "folder",
        "unknown",
    ];
    let lower = prog_id.trim().to_ascii_lowercase();
    BUILTIN_PROGIDS.contains(&lower.as_str())
}

/// 判断给定文件扩展名（含前导 `.`）是否属于 Windows 系统执行/脚本/注册表核心扩展名，禁止删除其 `(Default)` 关联值。
pub(crate) fn is_protected_system_extension(dot_ext: &str) -> bool {
    const PROTECTED_EXTS: &[&str] = &[
        ".exe", ".com", ".bat", ".cmd", ".lnk", ".pif", ".scr", ".reg", ".inf", ".msc", ".msi",
        ".msp", ".hta", ".vbs", ".vbe", ".js", ".jse", ".wsf", ".wsh", ".ps1", ".dll", ".sys",
        ".cpl", ".drv", ".ocx", ".zip", ".cab",
    ];
    let lower = dot_ext.trim().to_ascii_lowercase();
    PROTECTED_EXTS.contains(&lower.as_str())
}

pub(crate) fn is_protected_system_path_segment(cleaned: &str) -> bool {
    if cleaned.is_empty() {
        return true;
    }
    let lower = cleaned
        .replace('/', "\\")
        .trim_end_matches('\\')
        .to_ascii_lowercase();
    if lower.len() <= 3 && lower.ends_with(':') {
        return true;
    }
    if lower == "%systemroot%"
        || lower.starts_with(r"%systemroot%\")
        || lower == "%windir%"
        || lower.starts_with(r"%windir%\")
        || lower == "%programfiles%"
        || lower == "%programfiles(x86)%"
        || lower == "%commonprogramfiles%"
        || lower == "%commonprogramfiles(x86)%"
    {
        return true;
    }
    false
}

fn looks_like_absolute_win_path(s: &str) -> bool {
    let b = s.trim().as_bytes();
    (b.len() >= 3 && b[0].is_ascii_alphabetic() && b[1] == b':' && (b[2] == b'\\' || b[2] == b'/'))
        || s.trim().starts_with(r"\\")
}

fn expand_env_vars_simple(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    let mut rest = raw;
    while let Some(start) = rest.find('%') {
        out.push_str(&rest[..start]);
        let after = &rest[start + 1..];
        if let Some(end) = after.find('%') {
            let var_name = &after[..end];
            if !var_name.is_empty()
                && let Some(val) = std::env::var_os(var_name)
            {
                out.push_str(&val.to_string_lossy());
            } else {
                out.push('%');
                out.push_str(var_name);
                out.push('%');
            }
            rest = &after[end + 1..];
        } else {
            out.push('%');
            out.push_str(after);
            rest = "";
            break;
        }
    }
    out.push_str(rest);
    out
}

#[cfg(test)]
mod tests {
    use std::path::PathBuf;

    use super::*;
    use crate::ipc::protocol::RegistryView;

    #[test]
    fn builtin_whitelist_protects_core_paths_registry_and_keywords() {
        let wl = CoreWhitelist::default();

        // 1) 路径规则命中
        let protected_paths = [
            r"C:\Program Files\Microsoft\EdgeWebView",
            r"C:\Program Files (x86)\Microsoft\EdgeWebView\Application",
            r"D:\Fake\VCRuntime",
            r"C:\Temp\vcruntime140.dll",
            r"C:\Temp\msvcp140_1.dll",
            r"C:\Program Files\NVIDIA Corporation\PhysX",
            r"D:\Shared\NVIDIA",
            r"C:\Program Files\dotnet",
            r"C:\Program Files\Common Files\Microsoft Shared",
            r"C:\Windows\System32\DriverStore\FileRepository",
            r"C:\ProgramData\Microsoft",
        ];
        for p in protected_paths {
            let norm = normalize_path(Path::new(p)).unwrap();
            assert!(wl.check_path(&norm).is_some(), "路径应命中白名单：{p}");
        }

        // 2) 注册表规则命中（含 WOW6432Node 透明展开）
        assert!(
            wl.check_registry(RegistryHive::Hklm, r"SOFTWARE\Microsoft\EdgeWebView")
                .is_some()
        );
        assert!(
            wl.check_registry(
                RegistryHive::Hklm,
                r"SOFTWARE\WOW6432Node\Microsoft\Windows Defender"
            )
            .is_some()
        );
        assert!(
            wl.check_registry(RegistryHive::Hklm, r"SOFTWARE\NVIDIA Corporation\Global")
                .is_some()
        );
        assert!(
            wl.check_registry(RegistryHive::Hklm, r"SOFTWARE\Classes\Installer\Products")
                .is_some()
        );
        assert!(
            wl.check_registry(
                RegistryHive::Hklm,
                r"SYSTEM\CurrentControlSet\Services\Tcpip"
            )
            .is_some()
        );

        // 3) 关键避坑：开始菜单普通软件快捷方式、第三方 Uninstall 键与不含受保护词的相似名称绝不误伤
        let start_menu_lnk = normalize_path(Path::new(
            r"C:\Users\Alice\AppData\Roaming\Microsoft\Windows\Start Menu\Programs\DemoApp.lnk",
        ))
        .unwrap();
        assert!(
            wl.check_path(&start_menu_lnk).is_none(),
            "Start Menu 普通软件快捷方式不应被 Microsoft\\Windows 前缀误伤"
        );

        let third_party_uninst = LeftoverItem {
            id: "u1".into(),
            kind: LeftoverKind::RegKey,
            location: LeftoverLocation::Registry {
                hive: RegistryHive::Hklm,
                view: RegistryView::Native64,
                key_path: r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\7-Zip".into(),
                value_name: None,
            },
            size_bytes: 0,
            evidence: vec![Evidence::UninstallKeySelf],
            confidence: Default::default(),
            data_nature: Default::default(),
        };
        assert!(wl.check_item(&third_party_uninst, None).is_none());

        assert!(wl.check_name_keyword("Git for Windows").is_none());
        assert!(wl.check_name_keyword("IntelliJ IDEA").is_none());
        assert!(wl.check_name_keyword("CommandCenter").is_none());
        assert!(wl.check_name_keyword("Planet Earth").is_none());

        // 而明确的 Microsoft / Windows Defender / Visual C++ / NVIDIA 关键词必须命中
        assert!(wl.check_publisher("Microsoft Corporation").is_some());
        assert!(wl.check_publisher("NVIDIA Corporation").is_some());
        assert!(wl.check_name_keyword("Windows Defender").is_some());
        assert!(
            wl.check_name_keyword("Microsoft Visual C++ 2015-2022 Redistributable")
                .is_some()
        );
        assert!(
            wl.check_name_keyword("Microsoft Edge WebView2 Runtime")
                .is_some()
        );
    }

    #[test]
    fn whitelist_supports_runtime_custom_rules() {
        let mut wl = CoreWhitelist::empty();
        wl.add_path_prefix(Path::new(r"D:\Enterprise\CoreAgent"), "企业安全代理目录");
        wl.add_registry_prefix(
            Some(RegistryHive::Hklm),
            r"SOFTWARE\Enterprise\CoreAgent",
            "企业安全代理注册表",
        );
        wl.add_publisher_keyword("EnterpriseSec", "企业安全厂商");
        wl.add_name_keyword("CorpGuard*", "企业终端保护组件");

        let hit_path = normalize_path(&PathBuf::from(r"D:\Enterprise\CoreAgent\bin")).unwrap();
        assert_eq!(
            wl.check_path(&hit_path).unwrap().kind,
            WhitelistRuleKind::PathPrefix
        );
        assert_eq!(
            wl.check_registry(
                RegistryHive::Hklm,
                r"SOFTWARE\Enterprise\CoreAgent\Settings"
            )
            .unwrap()
            .kind,
            WhitelistRuleKind::RegistryPrefix
        );
        assert!(wl.check_publisher("EnterpriseSec Co., Ltd.").is_some());
        assert!(wl.check_name_keyword("CorpGuardSvc").is_some());
    }

    #[test]
    fn whitelist_allows_scoped_p2_items_and_blocks_core_system_objects() {
        let wl = CoreWhitelist::default();

        // 1) 系统关键服务、系统计划任务、System32 PATH 段必须被白名单拦截
        let core_svc = LeftoverItem {
            id: "svc-wuauserv".into(),
            kind: LeftoverKind::Service,
            location: LeftoverLocation::Service {
                name: "wuauserv".into(),
                display_name: "Windows Update".into(),
                service_type: 0x20,
                is_driver: false,
                binary_path: r"C:\Windows\System32\svchost.exe".into(),
            },
            size_bytes: 0,
            evidence: Vec::new(),
            confidence: Default::default(),
            data_nature: Default::default(),
        };
        assert!(wl.check_item(&core_svc, None).is_some());

        let sys_path_seg = LeftoverItem {
            id: "env-sys32".into(),
            kind: LeftoverKind::EnvPathSegment,
            location: LeftoverLocation::EnvPathSegment {
                hive: RegistryHive::Hklm,
                key_path: r"SYSTEM\CurrentControlSet\Control\Session Manager\Environment".into(),
                value_name: "Path".into(),
                segment: r"%SystemRoot%\System32".into(),
            },
            size_bytes: 0,
            evidence: Vec::new(),
            confidence: Default::default(),
            data_nature: Default::default(),
        };
        assert!(wl.check_item(&sys_path_seg, None).is_some());

        let win_task = LeftoverItem {
            id: "task-win".into(),
            kind: LeftoverKind::ScheduledTask,
            location: LeftoverLocation::ScheduledTask {
                task_path: r"\Microsoft\Windows\Defrag\ScheduledDefrag".into(),
                action_summary: r"C:\Windows\System32\defrag.exe".into(),
            },
            size_bytes: 0,
            evidence: Vec::new(),
            confidence: Default::default(),
            data_nature: Default::default(),
        };
        assert!(wl.check_item(&win_task, None).is_some());

        // 2) 精准级 P2-2 对象（第三方服务、MSI 32-hex 叶子、SharedDLL 减一、Compat Store 单值）允许通过
        let app_svc = LeftoverItem {
            id: "svc-demo".into(),
            kind: LeftoverKind::Service,
            location: LeftoverLocation::Service {
                name: "DemoAppUpdater".into(),
                display_name: "DemoApp Update Service".into(),
                service_type: 0x10,
                is_driver: false,
                binary_path: r"C:\Program Files\DemoApp\updater.exe".into(),
            },
            size_bytes: 0,
            evidence: Vec::new(),
            confidence: Default::default(),
            data_nature: Default::default(),
        };
        assert!(wl.check_item(&app_svc, None).is_none());

        let msi_leaf = LeftoverItem {
            id: "msi-leaf".into(),
            kind: LeftoverKind::MsiResidue,
            location: LeftoverLocation::Registry {
                hive: RegistryHive::Hklm,
                view: RegistryView::Native64,
                key_path: r"SOFTWARE\Classes\Installer\Products\7856341290ABDEF0123456789ABCDEF0"
                    .into(),
                value_name: None,
            },
            size_bytes: 0,
            evidence: Vec::new(),
            confidence: Default::default(),
            data_nature: Default::default(),
        };
        assert!(wl.check_item(&msi_leaf, None).is_none());

        let shared_dec = LeftoverItem {
            id: "sdll-dec".into(),
            kind: LeftoverKind::SharedDllDecrement,
            location: LeftoverLocation::SharedDllRef {
                hive: RegistryHive::Hklm,
                view: RegistryView::Native64,
                key_path: r"SOFTWARE\Microsoft\Windows\CurrentVersion\SharedDLLs".into(),
                value_name: r"C:\Program Files\DemoApp\shared.dll".into(),
                current_count: 3,
            },
            size_bytes: 0,
            evidence: Vec::new(),
            confidence: Default::default(),
            data_nature: Default::default(),
        };
        assert!(wl.check_item(&shared_dec, None).is_none());

        let compat_val = LeftoverItem {
            id: "compat-val".into(),
            kind: LeftoverKind::MuiAndCompat,
            location: LeftoverLocation::Registry {
                hive: RegistryHive::Hkcu,
                view: RegistryView::Native64,
                key_path: r"Software\Microsoft\Windows NT\CurrentVersion\AppCompatFlags\Compatibility Assistant\Store".into(),
                value_name: Some(r"C:\Program Files\DemoApp\app.exe".into()),
            },
            size_bytes: 0,
            evidence: Vec::new(),
            confidence: Default::default(),
            data_nature: Default::default(),
        };
        assert!(wl.check_item(&compat_val, None).is_none());

        // 3) Startup Run 单值允许删除（供 P3-3 启动项隔离删除），但 Run 整个容器键仍必须被拦截
        let run_single_val = LeftoverItem {
            id: "run-val".into(),
            kind: LeftoverKind::RegValue,
            location: LeftoverLocation::Registry {
                hive: RegistryHive::Hkcu,
                view: RegistryView::Native64,
                key_path: r"Software\Microsoft\Windows\CurrentVersion\Run".into(),
                value_name: Some("DemoAppHelper".into()),
            },
            size_bytes: 0,
            evidence: Vec::new(),
            confidence: Default::default(),
            data_nature: Default::default(),
        };
        assert!(wl.check_item(&run_single_val, None).is_none());

        let run_whole_key = LeftoverItem {
            id: "run-key".into(),
            kind: LeftoverKind::RegValue,
            location: LeftoverLocation::Registry {
                hive: RegistryHive::Hkcu,
                view: RegistryView::Native64,
                key_path: r"Software\Microsoft\Windows\CurrentVersion\Run".into(),
                value_name: None,
            },
            size_bytes: 0,
            evidence: Vec::new(),
            confidence: Default::default(),
            data_nature: Default::default(),
        };
        assert!(wl.check_item(&run_whole_key, None).is_some());
    }
}
