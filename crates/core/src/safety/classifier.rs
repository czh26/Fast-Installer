//! 注册表子树保护、双维度残留评估模型（置信度 × 数据性质）与类型安全防绕过包装。
//!
//! 对 P1-3 产出的每一条 [`LeftoverItem`] 执行保守且可解释的安全裁决：
//! 1. **是否允许（`allowed`）**：综合路径规范化、硬黑名单、跨软件前缀树、混装目录探测、
//!    核心保护白名单、同厂商目录/注册表子树保护与系统注册表结构保护；任意一条不通过即阻断并写入中文原因。
//! 2. **证据置信度（`confidence`）**：`High` / `Medium` / `Low`。
//! 3. **数据性质（`nature`）**：`ProgramResidue`（程序残留）与 `PersonalData`（个人数据/存档/配置）。
//! 4. **默认勾选（`default_checked`）**：严格满足 `allowed && confidence == High && nature == PersonalData 否`（即 `DataNature::ProgramResidue`）。
//! 5. **防绕过约束**：[`SafetyApproved<T>`] 内部字段私有，仅本模块在 `verdict.allowed == true` 时构造，
//!    供 P1-5 事务隔离区强类型消费，从编译期杜绝未经安全校验的直接删除。

use std::collections::{HashMap, HashSet};
use std::fmt;
use std::path::Path;

use windows_registry::{CURRENT_USER, Key, LOCAL_MACHINE, USERS};

use crate::ipc::protocol::{RegistryHive, RegistryView, UserContext};
use crate::leftovers::files::enumerate_dir;
use crate::leftovers::services::{
    collect_all_registered_driver_binaries, collect_pnp_class_filter_drivers,
    query_service_boot_risk,
};
use crate::leftovers::tasks::{is_protected_system_task_folder, split_task_path};
use crate::leftovers::{
    MatchTerms, RegistryRootOverride, ScanContext, match_name_against_terms, match_terms,
    publisher_matches_name, term_matches_name,
};
use crate::model::{
    Confidence, DataNature, Evidence, InstalledApp, LeftoverItem, LeftoverKind, LeftoverLocation,
};
use crate::uninstall::expand_env;

use super::SafetyError;
use super::path_guard::{
    KnownFoldersBlacklist, NormalizedPath, detect_mixed_install_dir, normalize_path, ordinal_eq,
    verify_path_against_guards,
};
use super::path_trie::PathPrefixTrie;
use super::whitelist::{CoreWhitelist, is_critical_windows_service};

/// 检查目录下是否含个人数据文件时的最大递归深度。
const PERSONAL_SCAN_MAX_DEPTH: usize = 3;

/// 检查目录下是否含个人数据文件时最多扫描的条目总数。
const PERSONAL_SCAN_MAX_ENTRIES: usize = 256;

/// 注册表父子键安全校验时单次最多读取的子键/值数量。
const REG_SIBLING_INSPECT_LIMIT: usize = 128;

/// 属于个人数据或用户工作成果的文件扩展名（全小写，含前导点；在任意目录下扫描均归为个人数据）。
const PERSONAL_DATA_EXTENSIONS: &[&str] = &[
    ".sav", ".db", ".sqlite", ".sqlite3", ".psd", ".docx", ".xlsx", ".pptx", ".doc", ".xls",
];

/// 在非安装目录/非程序数据区的散落文件场景下，进一步视为个人文档/媒体/归档/源码的文件扩展名。
const EXTENDED_USER_FILE_EXTENSIONS: &[&str] = &[
    ".pdf", ".txt", ".md", ".zip", ".7z", ".rar", ".jpg", ".jpeg", ".png", ".mp4", ".mov", ".rs",
    ".py", ".c", ".cpp", ".h", ".ts", ".js",
];

/// 个人数据相关目录名完整词元（全小写）。
const PERSONAL_DIR_KEYWORDS: &[&str] = &[
    "save",
    "saves",
    "savegame",
    "savegames",
    "profile",
    "profiles",
    "backup",
    "backups",
    "userdata",
    "存档",
    "聊天记录",
];

/// 明确归属个人数据的特定目录名或复合词（全小写）。
const PERSONAL_EXACT_DIR_NAMES: &[&str] = &[
    "saved games",
    "my games",
    "wechat files",
    "tencent files",
    "user data",
    "userdata",
    "profiles",
    ".vscode",
    ".cursor",
    ".antigravity-ide",
    ".idea",
    ".eclipse",
    ".zed",
];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct VerdictSeal;

/// 单条残留项的完整安全裁决结果。
///
/// 内部含私有密封字段，外部模块无法直接构造或伪造 `Verdict`：
///
/// ```compile_fail
/// use uninstaller_core::model::{Confidence, DataNature};
/// use uninstaller_core::safety::Verdict;
///
/// let _forged = Verdict {
///     allowed: true,
///     confidence: Confidence::High,
///     nature: DataNature::ProgramResidue,
///     default_checked: true,
///     danger_warning: false,
///     reasons: vec![],
/// };
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Verdict {
    /// 是否允许执行隔离/清理操作；任意安全门槛未通过时为 `false`。
    pub allowed: bool,
    /// 证据置信度等级。
    pub confidence: Confidence,
    /// 数据性质（程序残留 vs 个人数据）。
    pub nature: DataNature,
    /// 是否建议在确认界面中默认勾选（仅当 `allowed && High && ProgramResidue` 时为 `true`）。
    pub default_checked: bool,
    /// 是否包含需要高亮红字预警的高风险提示（例如内核/文件系统驱动服务 BSOD 警告）。
    pub danger_warning: bool,
    /// 解释裁决依据或阻断原因的简体中文列表。
    pub reasons: Vec<String>,
    _seal: VerdictSeal,
}

/// 类型安全防绕过包装：仅允许由安全引擎内部对 `verdict.allowed == true` 的条目构造。
///
/// 内部字段与 [`SafetyApproved::try_from_verdict`] 均受可见性限制且故意不实现 `Deserialize`，
/// 下游清理/隔离区执行模块（P1-5）只接收本包装类型，从而在编译期保证
/// “未通过安全引擎裁决的条目绝无可能进入清理流程”：
///
/// ```compile_fail
/// use uninstaller_core::model::{LeftoverItem, LeftoverKind, LeftoverLocation};
/// use uninstaller_core::safety::{SafetyApproved, SafetyContext, evaluate_item};
///
/// let item = LeftoverItem {
///     id: "raw".into(),
///     kind: LeftoverKind::File,
///     location: LeftoverLocation::Path(std::path::PathBuf::from(r"C:\Temp\demo.txt")),
///     size_bytes: 0,
///     evidence: vec![],
///     confidence: Default::default(),
///     data_nature: Default::default(),
/// };
/// let ctx = SafetyContext::for_test(
///     Default::default(),
///     vec![],
///     uninstaller_core::safety::KnownFoldersBlacklist::default(),
/// );
/// let verdict = evaluate_item(&item, &ctx);
/// // 编译失败：外部 crate 不得直接调用 crate 私有的 try_from_verdict 绕过安全审批绑定
/// let _approved = SafetyApproved::try_from_verdict(item, &verdict);
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SafetyApproved<T>(T);

impl<T> SafetyApproved<T> {
    /// 仅当安全裁决 `verdict.allowed == true` 时才允许在本 crate 安全边界内构造；
    /// 否则返回 [`SafetyError::RejectedByPolicy`]。
    pub(crate) fn try_from_verdict(item: T, verdict: &Verdict) -> Result<Self, SafetyError> {
        if !verdict.allowed {
            let reason = if verdict.reasons.is_empty() {
                "安全引擎拒绝清理该条目".to_owned()
            } else {
                verdict.reasons.join("；")
            };
            return Err(SafetyError::RejectedByPolicy(reason));
        }
        Ok(Self(item))
    }

    /// 返回内部受保护载荷的只读引用。
    pub fn inner(&self) -> &T {
        &self.0
    }

    /// 消费包装并取出内部已通过安全校验的条目。
    pub fn into_inner(self) -> T {
        self.0
    }
}

/// UI 确认界面与报告使用的 5 个安全分组。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum SafetyGroup {
    /// 🟢 程序残留（高置信度，默认勾选）。
    HighProgramResidue,
    /// 🛡️ 个人数据 / 存档 / 用户配置（强制默认不勾选）。
    PersonalData,
    /// 🟡 疑似关联项（中置信度，默认不勾选）。
    MediumSuspected,
    /// 🔴 低置信度（弱匹配，默认折叠隐藏）。
    LowConfidence,
    /// ⛔ 已阻止（未通过安全校验，只读并展示阻断原因）。
    Blocked,
}

impl SafetyGroup {
    /// 返回面向界面展示的简体中文分组标题。
    pub fn label(self) -> &'static str {
        match self {
            SafetyGroup::HighProgramResidue => "程序残留（高）",
            SafetyGroup::PersonalData => "个人数据",
            SafetyGroup::MediumSuspected => "疑似（中）",
            SafetyGroup::LowConfidence => "低置信度",
            SafetyGroup::Blocked => "已阻止",
        }
    }
}

impl fmt::Display for SafetyGroup {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.label())
    }
}

/// 绑定了安全裁决与 UI 分组信息的候选残留项。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EvaluatedItem {
    /// 已回填 `confidence` 与 `data_nature` 的残留项目。
    pub item: LeftoverItem,
    /// 安全引擎给出的完整裁决。
    pub verdict: Verdict,
    /// 所属 UI 5 分组。
    pub group: SafetyGroup,
}

/// 批量安全裁决的 5 分组汇总输出。
#[derive(Debug, Clone, Default)]
pub struct EvaluatedLeftovers {
    /// 按原顺序或排序保留的全部已评估条目。
    pub items: Vec<EvaluatedItem>,
    /// 🟢 高置信程序残留（`default_checked == true`）。
    pub high_program_residue: Vec<EvaluatedItem>,
    /// 🛡️ 个人数据（即使高置信也默认不勾选）。
    pub personal_data: Vec<EvaluatedItem>,
    /// 🟡 中置信疑似残留。
    pub medium_suspected: Vec<EvaluatedItem>,
    /// 🔴 低置信弱命中残留。
    pub low_confidence: Vec<EvaluatedItem>,
    /// ⛔ 安全策略已阻止项。
    pub blocked: Vec<EvaluatedItem>,
}

impl EvaluatedLeftovers {
    /// 按给定条目 ID 检索已评估项。
    pub fn find_by_id(&self, id: &str) -> Option<&EvaluatedItem> {
        self.items.iter().find(|e| e.item.id == id)
    }

    /// 为所有默认勾选条目构造 [`SafetyApproved<LeftoverItem>`]。
    pub fn approve_default(&self) -> Vec<SafetyApproved<LeftoverItem>> {
        self.items
            .iter()
            .filter(|e| e.verdict.default_checked)
            .filter_map(|e| SafetyApproved::try_from_verdict(e.item.clone(), &e.verdict).ok())
            .collect()
    }

    /// 为所有通过校验（`allowed == true`）的条目构造 [`SafetyApproved<LeftoverItem>`]。
    pub fn approve_all_allowed(&self) -> Vec<SafetyApproved<LeftoverItem>> {
        self.items
            .iter()
            .filter(|e| e.verdict.allowed)
            .filter_map(|e| SafetyApproved::try_from_verdict(e.item.clone(), &e.verdict).ok())
            .collect()
    }

    /// 根据用户界面勾选的条目 ID 列表构造 [`SafetyApproved<LeftoverItem>`]。
    ///
    /// 若列表中包含未知 ID 或安全策略已阻止（`allowed == false`）的条目，立即返回错误并拒绝颁发任何清理许可。
    pub fn approve_by_ids(
        &self,
        selected_ids: &[String],
    ) -> Result<Vec<SafetyApproved<LeftoverItem>>, SafetyError> {
        let mut out = Vec::with_capacity(selected_ids.len());
        for id in selected_ids {
            let entry = self
                .find_by_id(id)
                .ok_or_else(|| SafetyError::UnknownItemId(id.clone()))?;
            out.push(SafetyApproved::try_from_verdict(
                entry.item.clone(),
                &entry.verdict,
            )?);
        }
        Ok(out)
    }
}

/// 安全引擎裁决所需的上下文（目标软件、其他在装软件前缀树、已知目录黑名单与核心白名单）。
#[derive(Debug, Clone)]
pub struct SafetyContext {
    /// 正在卸载的目标软件元数据。
    pub target_app: InstalledApp,
    /// 从目标软件提取的匹配词集合。
    pub target_terms: MatchTerms,
    /// 与目标软件同批卸载的其他自身条目（如 x86/x64 双条目），用于前缀树排除。
    pub self_apps: Vec<InstalledApp>,
    /// 本机其他仍在安装状态的软件列表。
    pub other_apps: Vec<InstalledApp>,
    /// 已知系统与用户核心目录硬黑名单。
    pub blacklist: KnownFoldersBlacklist,
    /// 其他仍在安装软件的路径前缀树。
    pub trie: PathPrefixTrie,
    /// 核心保护白名单。
    pub whitelist: CoreWhitelist,
    /// 当前桌面用户上下文。
    pub user_ctx: UserContext,
    /// 当前进程是否已提权。
    pub is_elevated: bool,
    /// 单测用注册表根路径覆盖（生产环境为 `None`）。
    pub registry_roots_override: Option<Vec<RegistryRootOverride>>,
    /// 已在 SCM 中注册的内核/文件系统驱动二进制路径（全小写）-> 服务名，防止孤立删除仍在用的 `.sys` 文件或目录。
    pub registered_driver_binaries: HashMap<String, String>,
    /// 注册在 `Control\Class\*\UpperFilters` 或 `LowerFilters` 的 PnP 过滤驱动名（全小写）。
    pub pnp_filter_drivers: HashSet<String>,
}

impl SafetyContext {
    /// 基于 P1-3 的 [`ScanContext`] 与目标 [`InstalledApp`] 构建安全上下文。
    pub fn from_scan_context(target_app: &InstalledApp, scan_ctx: &ScanContext) -> Self {
        let mut blacklist = KnownFoldersBlacklist::from_user_context(&scan_ctx.user_ctx);
        Self::merge_scan_ctx_roots(&mut blacklist, scan_ctx);

        let self_refs = [target_app];
        let trie = PathPrefixTrie::build(&scan_ctx.installed_apps, &self_refs, &blacklist);
        let other_apps = filter_other_apps(&scan_ctx.installed_apps, &self_refs);
        let (registered_driver_binaries, pnp_filter_drivers) = if scan_ctx.scan_system_objects {
            (
                collect_all_registered_driver_binaries(),
                collect_pnp_class_filter_drivers(),
            )
        } else {
            (HashMap::new(), HashSet::new())
        };

        Self {
            target_app: target_app.clone(),
            target_terms: match_terms(target_app),
            self_apps: vec![target_app.clone()],
            other_apps,
            blacklist,
            trie,
            whitelist: CoreWhitelist::default(),
            user_ctx: scan_ctx.user_ctx.clone(),
            is_elevated: scan_ctx.is_elevated,
            registry_roots_override: scan_ctx.registry_roots_override.clone(),
            registered_driver_binaries,
            pnp_filter_drivers,
        }
    }

    /// 构造包含完整参数的安全上下文（支持传入多个同软件自身条目，如同软件 x86/x64 双条目一起卸载）。
    pub fn new(
        target_app: InstalledApp,
        mut self_apps: Vec<InstalledApp>,
        all_installed_apps: Vec<InstalledApp>,
        blacklist: KnownFoldersBlacklist,
        whitelist: CoreWhitelist,
        user_ctx: UserContext,
    ) -> Self {
        if !self_apps
            .iter()
            .any(|a| is_same_app_identity(a, &target_app))
        {
            self_apps.insert(0, target_app.clone());
        }
        let self_refs: Vec<&InstalledApp> = self_apps.iter().collect();
        let trie = PathPrefixTrie::build(&all_installed_apps, &self_refs, &blacklist);
        let other_apps = filter_other_apps(&all_installed_apps, &self_refs);
        let target_terms = match_terms(&target_app);

        Self {
            target_app,
            target_terms,
            self_apps,
            other_apps,
            blacklist,
            trie,
            whitelist,
            user_ctx,
            is_elevated: false,
            registry_roots_override: None,
            registered_driver_binaries: HashMap::new(),
            pnp_filter_drivers: HashSet::new(),
        }
    }

    /// 构造单元测试专用安全上下文（自动将自身排除，直接注入 `other_apps` 与 `blacklist`）。
    pub fn for_test(
        target_app: InstalledApp,
        other_apps: Vec<InstalledApp>,
        blacklist: KnownFoldersBlacklist,
    ) -> Self {
        let self_refs = [&target_app];
        let trie = PathPrefixTrie::build(&other_apps, &self_refs, &blacklist);
        let filtered_other = filter_other_apps(&other_apps, &self_refs);
        let target_terms = match_terms(&target_app);

        Self {
            target_app,
            target_terms,
            self_apps: Vec::new(),
            other_apps: filtered_other,
            blacklist,
            trie,
            whitelist: CoreWhitelist::default(),
            user_ctx: UserContext::default(),
            is_elevated: false,
            registry_roots_override: None,
            registered_driver_binaries: HashMap::new(),
            pnp_filter_drivers: HashSet::new(),
        }
    }

    /// 注入活动驱动二进制与 PnP 过滤驱动状态（用于测试或预加载复用）。
    pub fn with_driver_guard_state(
        mut self,
        registered_driver_binaries: HashMap<String, String>,
        pnp_filter_drivers: HashSet<String>,
    ) -> Self {
        self.registered_driver_binaries = registered_driver_binaries;
        self.pnp_filter_drivers = pnp_filter_drivers;
        self
    }

    /// 替换核心白名单配置。
    pub fn with_whitelist(mut self, whitelist: CoreWhitelist) -> Self {
        self.whitelist = whitelist;
        self
    }

    /// 注入注册表根路径覆盖（仅单测使用）。
    pub fn with_registry_roots_override(mut self, roots: Vec<RegistryRootOverride>) -> Self {
        self.registry_roots_override = Some(roots);
        self
    }

    /// 设置用户上下文。
    pub fn with_user_context(mut self, user_ctx: UserContext) -> Self {
        if !user_ctx.documents.trim().is_empty() {
            self.blacklist
                .add_documents_dir(Path::new(user_ctx.documents.trim()));
        }
        self.user_ctx = user_ctx;
        self
    }

    fn merge_scan_ctx_roots(blacklist: &mut KnownFoldersBlacklist, scan_ctx: &ScanContext) {
        let exact_fields = [
            (&scan_ctx.roaming_appdata, "AppData\\Roaming 根目录本身"),
            (&scan_ctx.local_appdata, "AppData\\Local 根目录本身"),
            (&scan_ctx.local_appdata_low, "AppData\\LocalLow 根目录本身"),
            (&scan_ctx.program_data, "ProgramData 公共数据根目录本身"),
            (&scan_ctx.program_files, "Program Files 安装根目录本身"),
            (
                &scan_ctx.program_files_x86,
                "Program Files (x86) 安装根目录本身",
            ),
            (&scan_ctx.common_files, "Common Files 公共组件根目录本身"),
            (
                &scan_ctx.common_files_x86,
                "Common Files (x86) 公共组件根目录本身",
            ),
            (&scan_ctx.user_profile, "用户主目录 (%UserProfile%) 本身"),
            (&scan_ctx.temp_dir, "临时目录 (Temp) 本身"),
        ];
        for (opt_path, label) in exact_fields {
            if let Some(p) = opt_path {
                blacklist.add_protected_exact_dir(p, label);
            }
        }
    }

    /// 实时校验目标软件自身的 `InstallLocation` 是否安全独占且有效。
    fn validated_install_location(&self) -> Option<NormalizedPath> {
        let raw = self.target_app.install_location.trim();
        if raw.is_empty() {
            return None;
        }
        let norm = normalize_path(Path::new(raw)).ok()?;
        if self.blacklist.check_path(&norm).is_some() {
            return None;
        }
        if self.whitelist.check_path(&norm).is_some() {
            return None;
        }
        if self.trie.conflicts(norm.as_path()).is_some() {
            return None;
        }
        if detect_mixed_install_dir(norm.as_path(), &self.target_terms).is_some() {
            return None;
        }
        if self.is_shared_publisher_dir(&norm) {
            return None;
        }
        Some(norm)
    }

    /// 判断目录是否仅为“厂商名目录”（未命中软件名）且同厂商另有其他安装项或非本软件子目录。
    pub(crate) fn is_shared_publisher_dir(&self, norm: &NormalizedPath) -> bool {
        let Some(leaf) = norm.leaf_name() else {
            return false;
        };
        if !matches_publisher_only(leaf, &self.target_terms) {
            return false;
        }
        if self.has_other_app_with_publisher(leaf) {
            return true;
        }
        if norm.as_path().is_dir()
            && let Ok(entries) = enumerate_dir(norm.as_path())
        {
            for entry in entries.into_iter().take(64) {
                if entry.is_dir
                    && !entry.is_reparse
                    && !name_belongs_to_target_app(&entry.name, &self.target_terms)
                {
                    return true;
                }
            }
        }
        false
    }

    fn has_other_app_with_publisher(&self, candidate_name: &str) -> bool {
        self.other_apps.iter().any(|other| {
            let other_terms = match_terms(other);
            other_terms
                .publisher_terms
                .iter()
                .any(|p| publisher_matches_name(candidate_name, p))
                || (!other.publisher.trim().is_empty()
                    && ordinal_eq(other.publisher.trim(), candidate_name))
        })
    }
}

/// 对单个候选残留项执行零误删安全裁决。
pub fn evaluate_item(item: &LeftoverItem, ctx: &SafetyContext) -> Verdict {
    let mut reasons = Vec::new();
    let mut allowed = true;
    let mut danger_warning = false;

    let valid_install_dir = ctx.validated_install_location();

    // 1) 白名单核心保护（覆盖路径、注册表、证据与目标软件元数据）
    if let Some(hit) = ctx.whitelist.check_item(item, Some(&ctx.target_app)) {
        allowed = false;
        reasons.push(hit.reason);
    }

    // 2) 分类型专项安全检查（文件系统 vs 注册表）
    match &item.location {
        LeftoverLocation::Path(path) => {
            evaluate_path_safety(
                path,
                item,
                ctx,
                valid_install_dir.as_ref(),
                &mut allowed,
                &mut reasons,
            );
        }
        LeftoverLocation::Registry {
            hive,
            view,
            key_path,
            value_name,
        } => {
            evaluate_registry_safety(
                *hive,
                *view,
                key_path,
                value_name.as_deref(),
                item,
                ctx,
                &mut allowed,
                &mut reasons,
            );
        }
        LeftoverLocation::Service {
            name,
            binary_path,
            service_type,
            is_driver,
            ..
        } => {
            if name.trim().is_empty() || binary_path.trim().is_empty() {
                allowed = false;
                reasons.push("服务名称或可执行路径为空".to_owned());
            } else {
                let name_lc = name.trim().to_ascii_lowercase();
                if is_critical_windows_service(name) {
                    allowed = false;
                    danger_warning = true;
                    reasons.push(format!(
                        "服务 \"{name}\" 属于 Windows 核心系统服务或关键驱动，硬性禁止删除"
                    ));
                }
                if ctx.pnp_filter_drivers.contains(&name_lc) {
                    allowed = false;
                    danger_warning = true;
                    reasons.push(format!(
                        "驱动服务 \"{name}\" 仍注册在设备类 UpperFilters/LowerFilters 过滤链中，删除会导致设备失灵或蓝屏（BSOD），已硬性阻止"
                    ));
                }
                if let Some((start_type, error_control)) = query_service_boot_risk(name)
                    && (start_type <= 1 || error_control >= 2)
                {
                    allowed = false;
                    danger_warning = true;
                    reasons.push(format!(
                        "服务 \"{name}\" 为启动关键驱动/服务（StartType={start_type}, ErrorControl={error_control}），删除会导致系统无法启动或蓝屏，已硬性阻止"
                    ));
                }
                if let Ok(norm_bin) = normalize_path(Path::new(binary_path.trim())) {
                    if let Err(err) = verify_path_against_guards(
                        norm_bin.as_path(),
                        &ctx.blacklist,
                        &ctx.whitelist,
                    ) {
                        allowed = false;
                        reasons.push(format!("服务可执行路径命中系统保护：{err}"));
                    }
                    if let Some(conflict) = ctx
                        .trie
                        .ancestor_owner_conflict(norm_bin.as_path(), valid_install_dir.as_ref())
                    {
                        allowed = false;
                        reasons.push(format!(
                            "服务程序位于其他已安装软件（{}）的专属目录内，禁止误删",
                            conflict.conflicting_apps.join("、")
                        ));
                    }
                }
            }
            if *is_driver || *service_type == 1 || *service_type == 2 {
                danger_warning = true;
                reasons.push(format!(
                    "⚠️ 高风险警告：内核/文件系统驱动服务（Type={}）若在系统尚依赖该驱动时卸载或误删，可能导致系统无法启动或蓝屏（BSOD），已强制降级为低置信度并取消默认勾选，请人工核验后谨慎操作。",
                    service_type
                ));
            }
        }
        LeftoverLocation::ScheduledTask { task_path, .. } => {
            let trimmed = task_path.trim();
            if trimmed.is_empty() || !trimmed.starts_with('\\') {
                allowed = false;
                reasons.push(format!("计划任务路径非法：{task_path}"));
            } else {
                match split_task_path(trimmed) {
                    Ok((folder, _)) => {
                        if is_protected_system_task_folder(&folder) {
                            allowed = false;
                            reasons.push(format!(
                                "计划任务位于受保护的 Windows 系统命名空间（{folder}），禁止删除"
                            ));
                        }
                    }
                    Err(err) => {
                        allowed = false;
                        reasons.push(err.to_string());
                    }
                }
            }
        }
        LeftoverLocation::FirewallRule {
            name,
            application_name,
            ..
        } => {
            if name.trim().is_empty() || application_name.trim().is_empty() {
                allowed = false;
                reasons.push("防火墙规则名称或关联程序路径为空".to_owned());
            } else {
                let expanded_app = expand_env(application_name.trim());
                if let Ok(norm_app) = normalize_path(Path::new(expanded_app.trim())) {
                    if let Err(err) = verify_path_against_guards(
                        norm_app.as_path(),
                        &ctx.blacklist,
                        &ctx.whitelist,
                    ) {
                        allowed = false;
                        reasons.push(format!("防火墙规则关联程序命中系统保护：{err}"));
                    }
                    if let Some(conflict) = ctx
                        .trie
                        .ancestor_owner_conflict(norm_app.as_path(), valid_install_dir.as_ref())
                    {
                        allowed = false;
                        reasons.push(format!(
                            "防火墙规则关联程序位于其他已安装软件（{}）目录内，禁止误删",
                            conflict.conflicting_apps.join("、")
                        ));
                    }
                }
            }
        }
        LeftoverLocation::EnvPathSegment {
            key_path,
            value_name,
            segment,
            ..
        } => {
            if key_path.trim().is_empty()
                || value_name.trim().is_empty()
                || segment.trim().is_empty()
            {
                allowed = false;
                reasons.push("环境变量 PATH 分段定位信息不完整".to_owned());
            } else {
                let expanded_seg = expand_env(segment.trim().trim_matches('"').trim());
                if let Ok(norm_seg) = normalize_path(Path::new(expanded_seg.trim())) {
                    if let Err(err) = verify_path_against_guards(
                        norm_seg.as_path(),
                        &ctx.blacklist,
                        &ctx.whitelist,
                    ) {
                        allowed = false;
                        reasons.push(format!("PATH 环境变量分段命中受保护系统路径：{err}"));
                    }
                    if let Some(conflict) = ctx.trie.conflicts(norm_seg.as_path()) {
                        allowed = false;
                        reasons.push(format!(
                            "PATH 环境变量分段归属其他已安装软件（{}），禁止移除",
                            conflict.conflicting_apps.join("、")
                        ));
                    } else if let Some(owner_conflict) = ctx
                        .trie
                        .ancestor_owner_conflict(norm_seg.as_path(), valid_install_dir.as_ref())
                    {
                        allowed = false;
                        reasons.push(format!(
                            "PATH 环境变量分段位于其他已安装软件（{}）目录内，禁止移除",
                            owner_conflict.conflicting_apps.join("、")
                        ));
                    }
                }
            }
        }
        LeftoverLocation::SharedDllRef {
            hive,
            view,
            key_path,
            value_name,
            ..
        } => {
            if value_name.trim().is_empty() {
                allowed = false;
                reasons.push("SharedDLLs 值为空，禁止操作".to_owned());
            } else {
                evaluate_registry_safety(
                    *hive,
                    *view,
                    key_path,
                    Some(value_name.as_str()),
                    item,
                    ctx,
                    &mut allowed,
                    &mut reasons,
                );
            }
        }
    }

    // 3) 数据性质判定（程序残留 vs 个人数据）
    let (nature, personal_reason) = classify_data_nature(item, ctx);
    if let Some(pr) = personal_reason {
        reasons.push(pr);
    }

    // 4) 证据置信度判定（硬约束：内核/文件系统驱动服务 Type == 1 || 2 强制降级为 Low 且不可默认勾选）
    let is_driver_service = matches!(
        &item.location,
        LeftoverLocation::Service {
            service_type,
            is_driver,
            ..
        } if *is_driver || *service_type == 1 || *service_type == 2
    );
    let confidence = if is_driver_service {
        Confidence::Low
    } else {
        classify_confidence(item, ctx, valid_install_dir.as_ref())
    };

    // 5) 默认勾选仅限：安全允许 && 非驱动服务 && 高置信度 && 非个人数据（纯程序残留）
    let default_checked = allowed
        && !is_driver_service
        && confidence == Confidence::High
        && nature == DataNature::ProgramResidue;

    if reasons.is_empty() {
        reasons.push(build_default_reason(allowed, confidence, nature, item));
    }

    Verdict {
        allowed,
        confidence,
        nature,
        default_checked,
        danger_warning,
        reasons,
        _seal: VerdictSeal,
    }
}

/// 原子化执行单项安全评估并在通过时颁发 [`SafetyApproved<LeftoverItem>`]。
pub fn evaluate_and_approve(
    mut item: LeftoverItem,
    ctx: &SafetyContext,
) -> Result<SafetyApproved<LeftoverItem>, SafetyError> {
    let verdict = evaluate_item(&item, ctx);
    item.confidence = verdict.confidence;
    item.data_nature = verdict.nature;
    SafetyApproved::try_from_verdict(item, &verdict)
}

/// 为“解除文件占用后立即删除”场景的用户明确选中目标颁发受控 [`SafetyApproved<LeftoverItem>`]。
///
/// 内部强制执行 [`normalize_path`]、[`KnownFoldersBlacklist::capture_current`] 与
/// [`CoreWhitelist::new_builtin`] 校验，任何命中受保护系统/用户根目录或核心白名单的目标均会被拒绝。
pub fn approve_user_selected_unlock_target(
    target_path: &Path,
    is_dir: bool,
    size_bytes: u64,
) -> Result<SafetyApproved<LeftoverItem>, SafetyError> {
    let blacklist = KnownFoldersBlacklist::capture_current();
    let whitelist = CoreWhitelist::new_builtin();
    let norm = verify_path_against_guards(target_path, &blacklist, &whitelist)?;

    let item = LeftoverItem {
        id: "unlock_target_0".to_owned(),
        kind: if is_dir {
            LeftoverKind::Dir
        } else {
            LeftoverKind::File
        },
        location: LeftoverLocation::Path(norm.as_path().to_path_buf()),
        size_bytes,
        evidence: vec![Evidence::PathEqualsInstallLocation],
        confidence: Confidence::High,
        data_nature: DataNature::ProgramResidue,
    };
    let verdict = Verdict {
        allowed: true,
        confidence: Confidence::High,
        nature: DataNature::ProgramResidue,
        default_checked: true,
        danger_warning: false,
        reasons: vec![
            "用户通过解除占用工具显式确认删除（已通过系统目录黑名单与核心白名单校验）".to_owned(),
        ],
        _seal: VerdictSeal,
    };
    SafetyApproved::try_from_verdict(item, &verdict)
}

/// 批量评估全部残留候选项，回填 `confidence` / `data_nature`，并按 UI 5 组分区返回。
pub fn evaluate_leftovers(items: Vec<LeftoverItem>, ctx: &SafetyContext) -> EvaluatedLeftovers {
    let mut out = EvaluatedLeftovers::default();

    for mut item in items {
        let verdict = evaluate_item(&item, ctx);
        item.confidence = verdict.confidence;
        item.data_nature = verdict.nature;

        let group = if !verdict.allowed {
            SafetyGroup::Blocked
        } else if verdict.nature == DataNature::PersonalData {
            SafetyGroup::PersonalData
        } else {
            match verdict.confidence {
                Confidence::High => SafetyGroup::HighProgramResidue,
                Confidence::Medium => SafetyGroup::MediumSuspected,
                Confidence::Low | Confidence::Unknown => SafetyGroup::LowConfidence,
            }
        };

        let evaluated = EvaluatedItem {
            item,
            verdict,
            group,
        };
        out.items.push(evaluated.clone());
        match group {
            SafetyGroup::HighProgramResidue => out.high_program_residue.push(evaluated),
            SafetyGroup::PersonalData => out.personal_data.push(evaluated),
            SafetyGroup::MediumSuspected => out.medium_suspected.push(evaluated),
            SafetyGroup::LowConfidence => out.low_confidence.push(evaluated),
            SafetyGroup::Blocked => out.blocked.push(evaluated),
        }
    }

    out
}

/// 一步完成安全评估并返回「5 分组评估报告 + 默认勾选的 [`SafetyApproved`] 列表」。
pub fn evaluate_and_partition(
    items: Vec<LeftoverItem>,
    ctx: &SafetyContext,
) -> (EvaluatedLeftovers, Vec<SafetyApproved<LeftoverItem>>) {
    let evaluated = evaluate_leftovers(items, ctx);
    let default_approved = evaluated.approve_default();
    (evaluated, default_approved)
}

fn evaluate_path_safety(
    raw_path: &Path,
    item: &LeftoverItem,
    ctx: &SafetyContext,
    valid_install_dir: Option<&NormalizedPath>,
    allowed: &mut bool,
    reasons: &mut Vec<String>,
) {
    let norm = match normalize_path(raw_path) {
        Ok(n) => n,
        Err(err) => {
            *allowed = false;
            reasons.push(format!("路径未通过安全规范化校验：{err}"));
            return;
        }
    };

    if let Err(err) = verify_path_against_guards(raw_path, &ctx.blacklist, &ctx.whitelist) {
        *allowed = false;
        reasons.push(err.to_string());
    }

    let is_dir_item = item.kind == LeftoverKind::Dir || norm.as_path().is_dir();

    // 活动内核/文件系统驱动二进制文件联动保护：防止在驱动服务仍处于注册状态时单独删除其 `.sys` 文件或所在目录导致 BSOD
    if !ctx.registered_driver_binaries.is_empty() {
        let norm_lc = norm.as_str().trim_end_matches('\\').to_ascii_lowercase();
        if let Some(svc_name) = ctx.registered_driver_binaries.get(&norm_lc) {
            *allowed = false;
            reasons.push(format!(
                "文件仍被已注册的内核/文件系统驱动服务 \"{svc_name}\" 引用，禁止在卸载驱动服务前直接删除驱动文件"
            ));
        } else if is_dir_item {
            let prefix = format!(r"{norm_lc}\");
            if let Some((drv_path, svc_name)) = ctx
                .registered_driver_binaries
                .iter()
                .find(|(p, _)| p.starts_with(&prefix))
            {
                *allowed = false;
                reasons.push(format!(
                    "目录内包含仍被已注册驱动服务 \"{svc_name}\" 引用的驱动文件（{drv_path}），禁止整目录删除"
                ));
            }
        }
    }

    if is_dir_item {
        if let Some(conflict) = ctx.trie.conflicts(norm.as_path()) {
            *allowed = false;
            reasons.push(conflict.describe());
        }

        if let Some(mixed) = detect_mixed_install_dir(norm.as_path(), &ctx.target_terms) {
            *allowed = false;
            reasons.push(mixed.describe());
        }

        // 同厂商父目录保护：例如仅匹配发布者 `JetBrains`，且同厂商还有其他软件或未匹配本软件的子目录
        if let Some(leaf) = norm.leaf_name() {
            let only_publisher_evidence = item
                .evidence
                .iter()
                .any(|e| matches!(e, Evidence::NameMatchesPublisher { .. }))
                && !item.evidence.iter().any(|e| {
                    matches!(
                        e,
                        Evidence::PathEqualsInstallLocation
                            | Evidence::NameMatchesAppName { .. }
                            | Evidence::ExecutableNameMatch { .. }
                    )
                });
            if (only_publisher_evidence || matches_publisher_only(leaf, &ctx.target_terms))
                && (ctx.has_other_app_with_publisher(leaf)
                    || dir_has_unrelated_subdir(&norm, &ctx.target_terms))
            {
                *allowed = false;
                reasons.push(format!(
                    "目录 \"{leaf}\" 属于同厂商公共父目录，其下可能包含同厂商其他软件文件，禁止整目录删除"
                ));
            }

            let is_direct_install_ev = item.evidence.iter().any(|e| {
                matches!(
                    e,
                    Evidence::PathEqualsInstallLocation | Evidence::PathUnderInstallLocation
                )
            });
            if !is_direct_install_ev
                && !name_belongs_to_target_app(leaf, &ctx.target_terms)
                && let Some(other_name) = find_matching_other_app(leaf, &ctx.other_apps)
            {
                *allowed = false;
                reasons.push(format!(
                    "目录 \"{leaf}\" 名称匹配其他已安装软件（{other_name}），禁止误删"
                ));
            }
        }
    } else if let Some(owner_conflict) = ctx
        .trie
        .ancestor_owner_conflict(norm.as_path(), valid_install_dir)
    {
        *allowed = false;
        reasons.push(format!(
            "该文件位于其他已安装软件（{}）的专属目录内，禁止误删",
            owner_conflict.conflicting_apps.join("、")
        ));
    }
}

fn dir_has_unrelated_subdir(norm: &NormalizedPath, target_terms: &MatchTerms) -> bool {
    if !norm.as_path().is_dir() {
        return false;
    }
    let Ok(entries) = enumerate_dir(norm.as_path()) else {
        return false;
    };
    entries
        .into_iter()
        .take(64)
        .any(|e| e.is_dir && !e.is_reparse && !name_belongs_to_target_app(&e.name, target_terms))
}

#[allow(clippy::too_many_arguments)]
fn evaluate_registry_safety(
    hive: RegistryHive,
    view: RegistryView,
    key_path: &str,
    value_name: Option<&str>,
    item: &LeftoverItem,
    ctx: &SafetyContext,
    allowed: &mut bool,
    reasons: &mut Vec<String>,
) {
    let trimmed = key_path.trim();
    if trimmed.is_empty() {
        *allowed = false;
        reasons.push("注册表路径不能为空".to_owned());
        return;
    }
    if trimmed.contains('/') || trimmed.contains('\0') {
        *allowed = false;
        reasons.push(format!("注册表路径包含非法字符：{key_path}"));
        return;
    }

    let stripped = trimmed.trim_matches('\\');
    if stripped.is_empty() {
        *allowed = false;
        reasons.push("禁止删除注册表根键".to_owned());
        return;
    }

    let segments: Vec<&str> = stripped.split('\\').collect();
    if segments
        .iter()
        .any(|s| s.is_empty() || *s == "." || *s == "..")
    {
        *allowed = false;
        reasons.push(format!("注册表路径包含非法跳转或空片段：{key_path}"));
        return;
    }

    if has_redundant_hive_prefix(segments[0]) {
        *allowed = false;
        reasons.push(format!("注册表路径不应包含重复的根键前缀：{key_path}"));
        return;
    }

    let clean_norm = segments.join("\\");
    let unwrapped = unwrap_wow64_segments(&segments);

    if value_name.is_none() {
        // 1) 禁止删除 Hive 根或任何一级核心系统分支（如 HKLM\SOFTWARE、HKLM\SYSTEM、HKCU\SOFTWARE）
        if segments.len() < 2 {
            *allowed = false;
            reasons.push(format!("禁止删除注册表一级系统根分支：{clean_norm}"));
            return;
        }

        // 2) 禁止删除系统核心容器键及 Classes 根下的通用扩展名/外壳项本身
        if is_protected_system_or_classes_key(hive, &segments, &unwrapped) {
            *allowed = false;
            reasons.push(format!(
                "禁止删除受保护的系统核心或 Classes 通用注册表键：{clean_norm}"
            ));
            return;
        }

        // 3) 同厂商注册表子树保护
        check_registry_sibling_subtree(
            hive,
            view,
            &clean_norm,
            &segments,
            item,
            ctx,
            allowed,
            reasons,
        );
    }
}

fn has_redundant_hive_prefix(first_seg: &str) -> bool {
    let lower = first_seg.to_ascii_lowercase();
    matches!(
        lower.as_str(),
        "hklm"
            | "hkey_local_machine"
            | "hkcu"
            | "hkey_current_user"
            | "hkcr"
            | "hkey_classes_root"
            | "hku"
            | "hkey_users"
            | "hkcc"
            | "hkey_current_config"
    )
}

fn unwrap_wow64_segments<'a>(segments: &[&'a str]) -> Vec<&'a str> {
    if segments.len() >= 2
        && ordinal_eq(segments[0], "SOFTWARE")
        && ordinal_eq(segments[1], "WOW6432Node")
    {
        let mut out = Vec::with_capacity(segments.len() - 1);
        out.push(segments[0]);
        out.extend_from_slice(&segments[2..]);
        out
    } else {
        segments.to_vec()
    }
}

fn is_protected_system_or_classes_key(
    hive: RegistryHive,
    raw_segments: &[&str],
    unwrapped: &[&str],
) -> bool {
    let raw_joined = raw_segments.join("\\").to_ascii_lowercase();
    let unwrapped_joined = unwrapped.join("\\").to_ascii_lowercase();

    for candidate in [raw_joined.as_str(), unwrapped_joined.as_str()] {
        if matches!(
            candidate,
            "software"
                | "software\\wow6432node"
                | "software\\policies"
                | "software\\clients"
                | "software\\registeredapplications"
                | "software\\classes"
                | "software\\microsoft"
                | "software\\microsoft\\installer"
                | "software\\microsoft\\windows"
                | "software\\microsoft\\windows nt"
                | "software\\microsoft\\windows nt\\currentversion"
                | "software\\microsoft\\windows nt\\currentversion\\appcompatflags"
                | "software\\microsoft\\windows nt\\currentversion\\appcompatflags\\compatibility assistant"
                | "software\\microsoft\\windows nt\\currentversion\\appcompatflags\\compatibility assistant\\store"
                | "software\\microsoft\\windows nt\\currentversion\\appcompatflags\\layers"
                | "software\\microsoft\\windows\\currentversion"
                | "software\\microsoft\\windows\\currentversion\\uninstall"
                | "software\\microsoft\\windows\\currentversion\\run"
                | "software\\microsoft\\windows\\currentversion\\runonce"
                | "software\\microsoft\\windows\\currentversion\\app paths"
                | "software\\microsoft\\windows\\currentversion\\shareddlls"
                | "software\\microsoft\\windows\\currentversion\\installer"
                | "software\\microsoft\\windows\\currentversion\\installer\\folders"
                | "software\\microsoft\\windows\\currentversion\\installer\\userdata"
                | "software\\microsoft\\windows\\currentversion\\explorer"
                | "software\\microsoft\\windows\\currentversion\\explorer\\fileexts"
                | "software\\microsoft\\windows\\currentversion\\explorer\\startupapproved"
                | "software\\microsoft\\windows\\currentversion\\explorer\\startupapproved\\run"
                | "software\\microsoft\\windows\\shellnoroam"
                | "software\\microsoft\\windows\\shellnoroam\\muicache"
                | "software\\classes\\local settings\\software\\microsoft\\windows\\shell\\muicache"
        ) {
            return true;
        }

        // 严禁删除 `Explorer\FileExts\.ext` 或其 `OpenWithProgids`/`OpenWithList` 容器键
        if let Some(fe_rel) = candidate
            .strip_prefix("software\\microsoft\\windows\\currentversion\\explorer\\fileexts\\")
            && fe_rel.starts_with('.')
        {
            let parts_count = fe_rel.split('\\').count();
            if parts_count == 1
                || (parts_count == 2
                    && (fe_rel.ends_with("\\openwithprogids")
                        || fe_rel.ends_with("\\openwithlist")))
            {
                return true;
            }
        }

        // `Classes` 根下通用外壳项本身（支持 `Software\Classes\...` 与直接 `Classes\...`）
        let classes_rel = candidate
            .strip_prefix("software\\classes\\")
            .or_else(|| candidate.strip_prefix("classes\\"));
        if let Some(rel) = classes_rel {
            // 铁律：严禁删除任何 `.ext` 扩展名主键或其 `OpenWithProgids` / `OpenWithList` 容器键本身！
            if rel.starts_with('.') {
                let parts_count = rel.split('\\').count();
                if parts_count == 1
                    || (parts_count == 2
                        && (rel.ends_with("\\openwithprogids") || rel.ends_with("\\openwithlist")))
                {
                    return true;
                }
            }
            if matches!(
                rel,
                "*" | "*\\shell"
                    | "*\\shellex"
                    | "*\\shellex\\contextmenuhandlers"
                    | "directory"
                    | "directory\\shell"
                    | "directory\\background"
                    | "directory\\background\\shell"
                    | "directory\\background\\shellex"
                    | "directory\\background\\shellex\\contextmenuhandlers"
                    | "directory\\shellex"
                    | "directory\\shellex\\contextmenuhandlers"
                    | "folder"
                    | "folder\\shell"
                    | "folder\\shellex"
                    | "folder\\shellex\\contextmenuhandlers"
                    | "drive"
                    | "drive\\shell"
                    | "drive\\shellex"
                    | "drive\\shellex\\contextmenuhandlers"
                    | "exefile"
                    | "exefile\\shell"
                    | "exefile\\shell\\open"
                    | "allfilesystemobjects"
                    | "allfilesystemobjects\\shell"
                    | "allfilesystemobjects\\shellex"
                    | "allfilesystemobjects\\shellex\\contextmenuhandlers"
                    | "clsid"
                    | "typelib"
                    | "interface"
                    | "appid"
                    | "installer"
                    | "installer\\products"
                    | "installer\\features"
                    | "installer\\folders"
                    | "installer\\upgradecodes"
                    | "applications"
                    | "systemfileassociations"
                    | "unknown"
                    | "lnkfile"
                    | "urlfile"
                    | "local settings\\software\\microsoft\\windows\\shell\\muicache"
            ) {
                return true;
            }
        }
    }

    if hive == RegistryHive::Hklm {
        let top = raw_segments[0].to_ascii_lowercase();
        if matches!(
            top.as_str(),
            "sam" | "security" | "hardware" | "bcd00000000" | "components"
        ) {
            return true;
        }
        if top == "system"
            && (raw_segments.len() <= 2
                || matches!(
                    raw_joined.as_str(),
                    "system\\currentcontrolset\\services"
                        | "system\\currentcontrolset\\control"
                        | "system\\controlset001\\services"
                        | "system\\controlset001\\control"
                ))
        {
            return true;
        }
    }

    false
}

#[allow(clippy::too_many_arguments)]
fn check_registry_sibling_subtree(
    hive: RegistryHive,
    view: RegistryView,
    clean_key: &str,
    segments: &[&str],
    item: &LeftoverItem,
    ctx: &SafetyContext,
    allowed: &mut bool,
    reasons: &mut Vec<String>,
) {
    let Some(leaf) = segments.last().copied() else {
        return;
    };

    let has_uninstall_self = item
        .evidence
        .iter()
        .any(|e| matches!(e, Evidence::UninstallKeySelf));
    if has_uninstall_self
        || matches!(
            item.kind,
            LeftoverKind::FileAssoc
                | LeftoverKind::ContextMenu
                | LeftoverKind::ComObject
                | LeftoverKind::MsiResidue
        )
    {
        return;
    }

    let only_publisher_evidence = item
        .evidence
        .iter()
        .any(|e| matches!(e, Evidence::NameMatchesPublisher { .. }))
        && !item.evidence.iter().any(|e| {
            matches!(
                e,
                Evidence::NameMatchesAppName { .. }
                    | Evidence::ExecutableNameMatch { .. }
                    | Evidence::ValueReferencesInstallDir { .. }
            )
        });
    let is_publisher_key =
        only_publisher_evidence || matches_publisher_only(leaf, &ctx.target_terms);

    // 1) 上下文同厂商已安装软件检查 + 叶子名直接命中其他在装软件检查
    if is_publisher_key && ctx.has_other_app_with_publisher(leaf) {
        *allowed = false;
        reasons.push(format!(
            "系统中仍有发布者为 \"{leaf}\" 的其他已安装软件，禁止删除同厂商注册表父键：{clean_key}"
        ));
    } else if !name_belongs_to_target_app(leaf, &ctx.target_terms)
        && let Some(other_name) = find_matching_other_app(leaf, &ctx.other_apps)
    {
        *allowed = false;
        reasons.push(format!(
            "注册表键 \"{leaf}\" 名称匹配其他已安装软件（{other_name}），禁止误删：{clean_key}"
        ));
    }

    // 2) 实际注册表只读核验（是否存在不属于当前软件的子键或值）
    if let Ok(reg_key) = open_reg_key_readonly(hive, view, clean_key, ctx) {
        if is_publisher_key {
            if let Ok(sub_iter) = reg_key.keys() {
                let unrelated_subkeys: Vec<String> = sub_iter
                    .take(REG_SIBLING_INSPECT_LIMIT)
                    .filter(|sub| !name_belongs_to_target_app(sub, &ctx.target_terms))
                    .collect();
                if !unrelated_subkeys.is_empty() {
                    let samples: Vec<String> = unrelated_subkeys.into_iter().take(5).collect();
                    *allowed = false;
                    reasons.push(format!(
                        "注册表厂商父键 \"{clean_norm}\" 下仍存在其他软件或无关子键（{}），禁止删除父键",
                        samples.join("、"),
                        clean_norm = clean_key
                    ));
                }
            }

            if let Ok(val_iter) = reg_key.values() {
                let mut unrelated_vals = Vec::new();
                for (val_name, val_data) in val_iter.take(REG_SIBLING_INSPECT_LIMIT) {
                    let data_refs_target = String::try_from(val_data).ok().is_some_and(|s| {
                        ctx.target_terms
                            .normalized_install_location
                            .as_ref()
                            .is_some_and(|dir| {
                                crate::leftovers::text_references_dir(&s, dir.as_path())
                            })
                    });
                    if !data_refs_target
                        && !name_belongs_to_target_app(&val_name, &ctx.target_terms)
                    {
                        let disp = if val_name.is_empty() {
                            "(默认)".to_owned()
                        } else {
                            val_name
                        };
                        unrelated_vals.push(disp);
                    }
                }
                if !unrelated_vals.is_empty() {
                    let samples: Vec<String> = unrelated_vals.into_iter().take(5).collect();
                    *allowed = false;
                    reasons.push(format!(
                        "注册表厂商父键 \"{clean_key}\" 下仍存在不属于当前软件的键值（{}），禁止删除父键",
                        samples.join("、")
                    ));
                }
            }
        } else if let Ok(sub_iter) = reg_key.keys() {
            // 即使非典型厂商键名，若其下存在明显对应其他在装软件的子键，同样拒绝删除该父键
            for sub in sub_iter.take(REG_SIBLING_INSPECT_LIMIT) {
                if name_belongs_to_target_app(&sub, &ctx.target_terms) {
                    continue;
                }
                if let Some(other_name) = find_matching_other_app(&sub, &ctx.other_apps) {
                    *allowed = false;
                    reasons.push(format!(
                        "注册表键 \"{clean_key}\" 下仍包含其他已安装软件（{other_name}）的子键 \"{sub}\"，禁止删除父键"
                    ));
                    break;
                }
            }
        }
    }
}

fn find_matching_other_app(subkey_name: &str, other_apps: &[InstalledApp]) -> Option<String> {
    for other in other_apps {
        let terms = match_terms(other);
        let hit = match_name_against_terms(subkey_name, &terms);
        if hit.app_term.is_some() || hit.exe_name.is_some() {
            return Some(other.display_name().to_owned());
        }
    }
    None
}

fn open_reg_key_readonly(
    hive: RegistryHive,
    view: RegistryView,
    sub_path: &str,
    ctx: &SafetyContext,
) -> windows_registry::Result<Key> {
    let clean = sub_path.trim_matches('\\');

    // 若调用方注入了单测注册表根覆盖，按匹配的物理根打开只读键
    let physical_hive = if let Some(overrides) = &ctx.registry_roots_override {
        overrides
            .iter()
            .find(|r| {
                r.hive == hive
                    && r.view == view
                    && (clean_starts_with_ci(clean, &r.software_base)
                        || clean_starts_with_ci(clean, &r.uninstall_base)
                        || clean_starts_with_ci(clean, &r.app_paths_base)
                        || r.run_bases.iter().any(|rb| clean_starts_with_ci(clean, rb)))
            })
            .map(|r| r.physical_hive)
            .unwrap_or(hive)
    } else {
        hive
    };

    match physical_hive {
        RegistryHive::Hklm => {
            let mut opts = LOCAL_MACHINE.options();
            opts.read();
            apply_reg_view(&mut opts, view);
            opts.open(clean)
        }
        RegistryHive::Hkcu => {
            if ctx.is_elevated && !ctx.user_ctx.user_sid.trim().is_empty() {
                let user_sub = format!("{}\\{clean}", ctx.user_ctx.user_sid.trim());
                let mut opts = USERS.options();
                opts.read();
                apply_reg_view(&mut opts, view);
                if let Ok(key) = opts.open(&user_sub) {
                    return Ok(key);
                }
            }
            let mut opts = CURRENT_USER.options();
            opts.read();
            apply_reg_view(&mut opts, view);
            opts.open(clean)
        }
    }
}

fn apply_reg_view(opts: &mut windows_registry::OpenOptions<'_>, view: RegistryView) {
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

fn clean_starts_with_ci(path: &str, base: &str) -> bool {
    let b = base.trim_matches('\\');
    if b.is_empty() {
        return false;
    }
    let p_segs: Vec<&str> = path.split('\\').collect();
    let b_segs: Vec<&str> = b.split('\\').collect();
    p_segs.len() >= b_segs.len() && b_segs.iter().zip(&p_segs).all(|(x, y)| ordinal_eq(x, y))
}

fn matches_publisher_only(name: &str, target_terms: &MatchTerms) -> bool {
    let is_pub = target_terms
        .publisher_terms
        .iter()
        .any(|p| publisher_matches_name(name, p));
    if !is_pub {
        return false;
    }
    !name_belongs_to_target_app(name, target_terms)
}

fn name_belongs_to_target_app(name: &str, target_terms: &MatchTerms) -> bool {
    let trimmed = name.trim();
    if trimmed.is_empty() {
        return false;
    }
    for term in &target_terms.app_terms {
        if term_matches_name(trimmed, term) {
            return true;
        }
    }
    for exe in &target_terms.exe_names {
        let stem = Path::new(exe)
            .file_stem()
            .and_then(|s| s.to_str())
            .unwrap_or(exe);
        if term_matches_name(trimmed, stem) {
            return true;
        }
    }
    false
}

/// 判定数据性质：[`DataNature::PersonalData`] vs [`DataNature::ProgramResidue`]。
fn classify_data_nature(item: &LeftoverItem, ctx: &SafetyContext) -> (DataNature, Option<String>) {
    let LeftoverLocation::Path(raw_path) = &item.location else {
        return (DataNature::ProgramResidue, None);
    };

    let norm = match normalize_path(raw_path) {
        Ok(n) => n,
        Err(_) => return (DataNature::ProgramResidue, None),
    };

    // 1) 位于用户的 Documents 目录下（包括注入或采集到的 Documents 路径，以及非 Program Files 下的 Documents 分量）
    for doc_root in ctx.blacklist.documents_dirs() {
        if norm.starts_with_components(doc_root) {
            return (
                DataNature::PersonalData,
                Some(
                    "位于用户「文档 (Documents)」目录下，归类为个人数据并强制默认不勾选".to_owned(),
                ),
            );
        }
    }

    let comps = norm.components();
    let under_program_files = comps.iter().any(|c| {
        ordinal_eq(c, "Program Files")
            || ordinal_eq(c, "Program Files (x86)")
            || ordinal_eq(c, "ProgramFiles")
    });
    if !under_program_files
        && comps
            .iter()
            .any(|c| ordinal_eq(c, "Documents") || ordinal_eq(c, "My Documents"))
    {
        return (
            DataNature::PersonalData,
            Some("位于「Documents」用户文档目录下，归类为个人数据并强制默认不勾选".to_owned()),
        );
    }

    // 1.5) 用户个人文件夹（Downloads / Pictures / Videos / Music，以及 Desktop 中的非快捷方式文件/目录）
    let is_shortcut_file = item.kind == LeftoverKind::Shortcut
        || norm.as_path().extension().is_some_and(|e| {
            let el = e.to_string_lossy().to_ascii_lowercase();
            el == "lnk" || el == "url"
        });
    for (dir_str, label) in [
        (ctx.user_ctx.downloads.as_str(), "下载 (Downloads)"),
        (ctx.user_ctx.pictures.as_str(), "图片 (Pictures)"),
        (ctx.user_ctx.music.as_str(), "音乐 (Music)"),
        (ctx.user_ctx.videos.as_str(), "视频 (Videos)"),
    ] {
        let t = dir_str.trim();
        if !t.is_empty()
            && let Ok(p_norm) = normalize_path(Path::new(t))
            && norm.starts_with_components(&p_norm)
        {
            return (
                DataNature::PersonalData,
                Some(format!(
                    "位于用户个人目录「{label}」下，归类为个人数据并强制默认不勾选"
                )),
            );
        }
    }
    if !is_shortcut_file {
        let desk = ctx.user_ctx.desktop.trim();
        if !desk.is_empty()
            && let Ok(d_norm) = normalize_path(Path::new(desk))
            && norm.starts_with_components(&d_norm)
        {
            return (
                DataNature::PersonalData,
                Some(
                    "位于用户桌面（非快捷方式文件/目录），归类为个人数据并强制默认不勾选"
                        .to_owned(),
                ),
            );
        }
    }
    if !under_program_files {
        for (idx, comp) in comps.iter().enumerate() {
            let under_users_or_onedrive = idx >= 2
                && comps[..idx].iter().any(|c| {
                    ordinal_eq(c, "Users") || c.to_ascii_lowercase().starts_with("onedrive")
                });
            if under_users_or_onedrive
                && (ordinal_eq(comp, "Downloads")
                    || ordinal_eq(comp, "Pictures")
                    || ordinal_eq(comp, "Music")
                    || ordinal_eq(comp, "Videos")
                    || (!is_shortcut_file && ordinal_eq(comp, "Desktop")))
            {
                return (
                    DataNature::PersonalData,
                    Some(format!(
                        "位于用户个人目录 \"{comp}\" 下，归类为个人数据并强制默认不勾选"
                    )),
                );
            }
        }
    }

    // 2) 命中 Saved Games / My Games / WeChat Files / Tencent Files / 浏览器 User Data & Profiles / IDE 配置
    for (idx, comp) in comps.iter().enumerate() {
        let lower = comp.to_ascii_lowercase();

        if PERSONAL_EXACT_DIR_NAMES.contains(&lower.as_str()) {
            return (
                DataNature::PersonalData,
                Some(format!(
                    "命中个人数据或用户配置目录特征 \"{comp}\"，强制默认不勾选"
                )),
            );
        }

        // JetBrains IDE 配置/工作区目录：位于 AppData / .config / Documents 下，或包含 config/workspace 子路径
        // 注意不要把 Program Files\JetBrains\IDEA 安装程序目录误归类为个人数据。
        if ordinal_eq(comp, "JetBrains") && is_jetbrains_config_or_workspace_path(comps, idx) {
            return (
                DataNature::PersonalData,
                Some(
                    "命中 JetBrains IDE 配置或工作区目录，归类为个人数据并强制默认不勾选"
                        .to_owned(),
                ),
            );
        }

        // 3) 路径分量包含个人数据关键字（save / saves / profile / profiles / backup / backups / 存档 / 聊天记录 / userdata）
        if is_personal_keyword_component(comp) {
            return (
                DataNature::PersonalData,
                Some(format!(
                    "路径目录名 \"{comp}\" 命中个人数据关键词（存档/配置/备份/聊天记录），强制默认不勾选"
                )),
            );
        }
    }

    // 4) 个人数据文件集合（.sav / .db / .sqlite / .sqlite3 / .psd / .docx / .xlsx / .pptx / .doc / .xls）
    if item.kind == LeftoverKind::File {
        if let Some(ext) = personal_extension_match(norm.as_path()) {
            return (
                DataNature::PersonalData,
                Some(format!(
                    "文件属于个人数据/数据库/文档类型（{ext}），强制默认不勾选"
                )),
            );
        }
        // 非安装目录且非 AppData/ProgramData/Temp 下的常见文档、媒体、归档与源码文件也归类为个人数据
        let in_app_storage = under_program_files
            || comps.iter().any(|c| {
                ordinal_eq(c, "AppData")
                    || ordinal_eq(c, "ProgramData")
                    || ordinal_eq(c, "Temp")
                    || ordinal_eq(c, "Windows")
            })
            || ctx
                .target_terms
                .normalized_install_location
                .as_ref()
                .and_then(|d| normalize_path(d).ok())
                .is_some_and(|inst| norm.starts_with_components(&inst));
        if !in_app_storage && let Some(ext) = extended_user_extension_match(norm.as_path()) {
            return (
                DataNature::PersonalData,
                Some(format!(
                    "位于程序目录之外的用户文档/媒体/归档/源码文件（{ext}），归类为个人数据并强制默认不勾选"
                )),
            );
        }
    } else if (item.kind == LeftoverKind::Dir || norm.as_path().is_dir())
        && let Some(matched_file) = dir_contains_personal_data_files(norm.as_path())
    {
        return (
            DataNature::PersonalData,
            Some(format!(
                "目录内包含用户数据/数据库/存档文件（如 {matched_file}），归类为个人数据并强制默认不勾选"
            )),
        );
    }

    (DataNature::ProgramResidue, None)
}

fn is_jetbrains_config_or_workspace_path(comps: &[String], jetbrains_idx: usize) -> bool {
    let direct_parent = jetbrains_idx.checked_sub(1).and_then(|i| comps.get(i));
    let parent_is_user_cfg = direct_parent.is_some_and(|p| {
        ordinal_eq(p, "Roaming")
            || ordinal_eq(p, "Local")
            || ordinal_eq(p, "LocalLow")
            || ordinal_eq(p, "AppData")
            || ordinal_eq(p, ".config")
            || ordinal_eq(p, "Documents")
    });
    if parent_is_user_cfg {
        return true;
    }
    comps[jetbrains_idx + 1..].iter().any(|c| {
        ordinal_eq(c, "config")
            || ordinal_eq(c, "options")
            || ordinal_eq(c, "workspace")
            || ordinal_eq(c, "workspaces")
            || ordinal_eq(c, "projects")
            || ordinal_eq(c, ".idea")
    })
}

fn is_personal_keyword_component(comp: &str) -> bool {
    let lower = comp.trim().to_lowercase();
    if PERSONAL_DIR_KEYWORDS.contains(&lower.as_str()) {
        return true;
    }
    if lower.contains("存档") || lower.contains("聊天记录") {
        return true;
    }
    for tok in lower.split(|c: char| !c.is_alphanumeric() && !is_cjk_char(c)) {
        if !tok.is_empty() && PERSONAL_DIR_KEYWORDS.contains(&tok) {
            return true;
        }
    }
    false
}

fn is_cjk_char(c: char) -> bool {
    ('\u{4E00}'..='\u{9FFF}').contains(&c)
        || ('\u{3400}'..='\u{4DBF}').contains(&c)
        || ('\u{F900}'..='\u{FAFF}').contains(&c)
}

fn personal_extension_match(path: &Path) -> Option<&'static str> {
    let file_name = path.file_name()?.to_str()?;
    let lower = file_name.to_ascii_lowercase();
    if lower == "thumbs.db" || lower == "ehthumbs.db" {
        return None;
    }
    PERSONAL_DATA_EXTENSIONS
        .iter()
        .copied()
        .find(|ext| lower.ends_with(ext))
}

fn extended_user_extension_match(path: &Path) -> Option<&'static str> {
    let file_name = path.file_name()?.to_str()?;
    let lower = file_name.to_ascii_lowercase();
    EXTENDED_USER_FILE_EXTENSIONS
        .iter()
        .copied()
        .find(|ext| lower.ends_with(ext))
}

fn dir_contains_personal_data_files(root: &Path) -> Option<String> {
    if !root.is_dir() {
        return None;
    }
    let mut stack = vec![(root.to_path_buf(), 0usize)];
    let mut visited_entries = 0usize;

    while let Some((dir, depth)) = stack.pop() {
        if depth > PERSONAL_SCAN_MAX_DEPTH || visited_entries >= PERSONAL_SCAN_MAX_ENTRIES {
            break;
        }
        let Ok(entries) = enumerate_dir(&dir) else {
            continue;
        };
        for entry in entries {
            visited_entries += 1;
            if visited_entries > PERSONAL_SCAN_MAX_ENTRIES {
                break;
            }
            if entry.is_reparse {
                continue;
            }
            if entry.is_dir {
                if depth < PERSONAL_SCAN_MAX_DEPTH {
                    stack.push((dir.join(&entry.name), depth + 1));
                }
            } else {
                let file_path = dir.join(&entry.name);
                if personal_extension_match(&file_path).is_some() {
                    return Some(entry.name);
                }
            }
        }
    }
    None
}

/// 判定证据置信度：[`Confidence::High`] / [`Confidence::Medium`] / [`Confidence::Low`]。
fn classify_confidence(
    item: &LeftoverItem,
    ctx: &SafetyContext,
    valid_install_dir: Option<&NormalizedPath>,
) -> Confidence {
    if item.evidence.is_empty() {
        return Confidence::Low;
    }

    let install_valid = valid_install_dir.is_some();
    let has_non_empty_install = !ctx.target_app.install_location.trim().is_empty();

    // 1) 高置信度规则：
    //    - 位于/等于通过校验的 InstallLocation
    //    - 自有 Uninstall 注册表键
    //    - 快捷方式或注册表值直接引用已校验安装目录
    //    - ExecutableNameMatch（排除跨软件冲突或混装目录）
    for ev in &item.evidence {
        match ev {
            Evidence::UninstallKeySelf => return Confidence::High,
            Evidence::TracedInstall { .. } => {
                // 取消 TracedInstall 无条件 High 直通：仅当被追踪项与目标安装目录或强特征词匹配时才给 High，
                // 安装窗口期误捕获的无关后台文件自动降级，避免默认勾选误删。
                if traced_item_matches_target(item, ctx, valid_install_dir) {
                    return Confidence::High;
                }
            }
            Evidence::PathEqualsInstallLocation | Evidence::PathUnderInstallLocation => {
                if install_valid {
                    return Confidence::High;
                }
            }
            Evidence::ShortcutTargetsInstallDir { .. }
            | Evidence::ValueReferencesInstallDir { .. }
            | Evidence::ServiceBinaryInInstallDir { .. }
            | Evidence::ServiceDllInInstallDir { .. }
            | Evidence::ScheduledTaskExecInInstallDir { .. }
            | Evidence::FirewallRuleInInstallDir { .. }
            | Evidence::EnvPathPointsToInstallDir { .. }
            | Evidence::FileAssocTargetsInstallDir { .. }
            | Evidence::ContextMenuTargetsInstallDir { .. }
            | Evidence::ComServerInInstallDir { .. }
            | Evidence::MsiProductResidue { .. }
            | Evidence::MuiOrCompatReferencesInstallDir { .. }
            | Evidence::SharedDllReference { .. } => {
                if install_valid || !has_non_empty_install {
                    return Confidence::High;
                }
            }
            Evidence::ExecutableNameMatch { .. } if is_exclusive_exe_match(item, ctx) => {
                return Confidence::High;
            }
            _ => {}
        }
    }

    // 2) 中置信度规则：
    //    - 目录/键/文件名称与软件名或厂商名精确匹配，但缺乏绝对路径指向证据
    //    - 或失效快捷方式指向明确特征目标
    let candidate_leaf = extract_candidate_leaf(&item.location);
    for ev in &item.evidence {
        match ev {
            Evidence::NameMatchesAppName { matched_term } => {
                if is_exact_name_match(candidate_leaf.as_deref(), matched_term) {
                    return Confidence::Medium;
                }
            }
            Evidence::NameMatchesPublisher { matched_term } => {
                if is_exact_name_match(candidate_leaf.as_deref(), matched_term) {
                    return Confidence::Medium;
                }
            }
            Evidence::ShortcutBrokenTarget { .. } => {
                if item
                    .evidence
                    .iter()
                    .any(|e| matches!(e, Evidence::ExecutableNameMatch { .. }))
                {
                    return Confidence::High;
                }
                return Confidence::Medium;
            }
            _ => {}
        }
    }

    // 3) 仅弱词根/缩写模糊命中或无效安装目录路径残留 -> Low
    Confidence::Low
}

fn traced_item_matches_target(
    item: &LeftoverItem,
    ctx: &SafetyContext,
    valid_install_dir: Option<&NormalizedPath>,
) -> bool {
    match &item.location {
        LeftoverLocation::Path(p) => {
            if let Ok(norm) = normalize_path(p) {
                if let Some(inst) = valid_install_dir
                    && norm.starts_with_components(inst)
                {
                    return true;
                }
                for comp in norm.components() {
                    let hit = match_name_against_terms(comp, &ctx.target_terms);
                    if hit.app_term.is_some() || hit.exe_name.is_some() {
                        return true;
                    }
                }
                if let Some(stem) = norm.as_path().file_stem().and_then(|s| s.to_str()) {
                    let hit = match_name_against_terms(stem, &ctx.target_terms);
                    if hit.app_term.is_some() || hit.exe_name.is_some() {
                        return true;
                    }
                }
            }
            false
        }
        LeftoverLocation::Registry {
            key_path,
            value_name,
            ..
        } => {
            let key_name = ctx.target_app.key_name.trim();
            for seg in key_path.trim_matches('\\').split('\\') {
                if !key_name.is_empty() && ordinal_eq(seg, key_name) {
                    return true;
                }
                let hit = match_name_against_terms(seg, &ctx.target_terms);
                if hit.app_term.is_some() || hit.exe_name.is_some() {
                    return true;
                }
            }
            if let Some(val) = value_name {
                let hit = match_name_against_terms(val, &ctx.target_terms);
                if hit.app_term.is_some() || hit.exe_name.is_some() {
                    return true;
                }
            }
            false
        }
        _ => false,
    }
}

fn is_exclusive_exe_match(item: &LeftoverItem, ctx: &SafetyContext) -> bool {
    match &item.location {
        LeftoverLocation::Path(p) => {
            let Ok(norm) = normalize_path(p) else {
                return false;
            };
            if ctx.blacklist.check_path(&norm).is_some() {
                return false;
            }
            if item.kind == LeftoverKind::Dir {
                if ctx.trie.conflicts(norm.as_path()).is_some() {
                    return false;
                }
                if detect_mixed_install_dir(norm.as_path(), &ctx.target_terms).is_some() {
                    return false;
                }
            }
            true
        }
        LeftoverLocation::Registry { .. }
        | LeftoverLocation::Service { .. }
        | LeftoverLocation::ScheduledTask { .. }
        | LeftoverLocation::FirewallRule { .. }
        | LeftoverLocation::EnvPathSegment { .. }
        | LeftoverLocation::SharedDllRef { .. } => true,
    }
}

fn extract_candidate_leaf(location: &LeftoverLocation) -> Option<String> {
    match location {
        LeftoverLocation::Path(p) => {
            let name = p
                .file_stem()
                .filter(|_| {
                    p.extension().is_some_and(|e| {
                        let el = e.to_string_lossy().to_ascii_lowercase();
                        matches!(el.as_str(), "lnk" | "url" | "exe" | "log" | "txt")
                    })
                })
                .or_else(|| p.file_name())?;
            let s = name.to_string_lossy().trim().to_owned();
            if s.is_empty() { None } else { Some(s) }
        }
        LeftoverLocation::Registry {
            key_path,
            value_name,
            ..
        } => {
            if let Some(val) = value_name
                && !val.trim().is_empty()
            {
                return Some(val.trim().to_owned());
            }
            key_path
                .trim_matches('\\')
                .rsplit('\\')
                .next()
                .map(|s| s.trim().to_owned())
                .filter(|s| !s.is_empty())
        }
        LeftoverLocation::Service { name, .. } => Some(name.trim().to_owned()),
        LeftoverLocation::ScheduledTask { task_path, .. } => task_path
            .trim()
            .rsplit('\\')
            .next()
            .map(|s| s.trim().to_owned())
            .filter(|s| !s.is_empty()),
        LeftoverLocation::FirewallRule { name, .. } => Some(name.trim().to_owned()),
        LeftoverLocation::EnvPathSegment { segment, .. } => Some(segment.trim().to_owned()),
        LeftoverLocation::SharedDllRef { value_name, .. } => Some(value_name.trim().to_owned()),
    }
}

fn is_exact_name_match(leaf_opt: Option<&str>, matched_term: &str) -> bool {
    let term = matched_term.trim();
    if term.is_empty() {
        return false;
    }
    let Some(leaf) = leaf_opt else {
        return false;
    };
    let leaf_clean = leaf.trim().trim_start_matches('.');
    if ordinal_eq(leaf_clean, term) {
        return true;
    }
    let leaf_nosep = strip_seps_lower(leaf_clean);
    let term_nosep = strip_seps_lower(term);
    !term_nosep.is_empty()
        && leaf_nosep == term_nosep
        && (term_nosep.chars().count() >= 4 || count_cjk(&term_nosep) >= 2)
}

fn strip_seps_lower(s: &str) -> String {
    s.chars()
        .filter(|c| !matches!(c, ' ' | '-' | '_' | '.' | '\t'))
        .flat_map(char::to_lowercase)
        .collect()
}

fn count_cjk(s: &str) -> usize {
    s.chars().filter(|&c| is_cjk_char(c)).count()
}

fn build_default_reason(
    allowed: bool,
    confidence: Confidence,
    nature: DataNature,
    item: &LeftoverItem,
) -> String {
    if !allowed {
        return "安全策略已阻止清理该条目".to_owned();
    }
    let ev_summary = if item.evidence.is_empty() {
        "无直接路径证据".to_owned()
    } else {
        item.evidence
            .iter()
            .map(Evidence::description)
            .collect::<Vec<_>>()
            .join("；")
    };
    match (confidence, nature) {
        (_, DataNature::PersonalData) => {
            format!("个人数据或配置，默认不勾选（{ev_summary}）")
        }
        (Confidence::High, _) => {
            format!("高置信度程序残留，默认建议清理（{ev_summary}）")
        }
        (Confidence::Medium, _) => {
            format!("中置信度疑似关联项，建议人工确认后勾选（{ev_summary}）")
        }
        (Confidence::Low | Confidence::Unknown, _) => {
            format!("低置信度弱命中项，默认折叠隐藏（{ev_summary}）")
        }
    }
}

fn filter_other_apps(
    all_apps: &[InstalledApp],
    excluded_apps: &[&InstalledApp],
) -> Vec<InstalledApp> {
    all_apps
        .iter()
        .filter(|app| {
            !excluded_apps
                .iter()
                .any(|excl| is_same_app_identity(app, excl))
        })
        .cloned()
        .collect()
}

fn is_same_app_identity(a: &InstalledApp, b: &InstalledApp) -> bool {
    if a.source_kind != b.source_kind {
        return false;
    }
    let ar = a.registry_path.trim();
    let br = b.registry_path.trim();
    if !ar.is_empty() || !br.is_empty() {
        return !ar.is_empty() && !br.is_empty() && ordinal_eq(ar, br);
    }
    let ak = a.key_name.trim();
    let bk = b.key_name.trim();
    if !ak.is_empty() && !bk.is_empty() && ordinal_eq(ak, bk) {
        return a.scope == b.scope;
    }
    false
}

#[cfg(test)]
mod tests {
    use std::fs;
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicU64, Ordering};
    use std::time::{SystemTime, UNIX_EPOCH};

    use windows::Win32::Foundation::MAX_PATH;
    use windows::Win32::Storage::FileSystem::GetShortPathNameW;
    use windows::core::HSTRING;
    use windows_registry::CURRENT_USER;

    use super::*;
    use crate::model::Scope;
    use crate::safety::path_guard::normalize_for_compare;

    static SEQ: AtomicU64 = AtomicU64::new(0);
    const TEST_REG_ROOT: &str = r"Software\FastUninstallerTest";

    struct TempSandbox {
        path: PathBuf,
    }

    impl TempSandbox {
        fn new(tag: &str) -> Self {
            let unique = format!(
                "fu_p1_4_cls_{tag}_{}_{}_{}",
                std::process::id(),
                SystemTime::now()
                    .duration_since(UNIX_EPOCH)
                    .map(|d| d.as_nanos())
                    .unwrap_or(0),
                SEQ.fetch_add(1, Ordering::Relaxed)
            );
            let path = std::env::temp_dir().join(unique);
            fs::create_dir_all(&path).expect("创建临时沙盒目录失败");
            Self { path }
        }
    }

    impl Drop for TempSandbox {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.path);
        }
    }

    struct RegSandbox {
        case_name: String,
    }

    impl RegSandbox {
        fn new(tag: &str) -> (Self, Key, String) {
            let case_name = format!(
                "p1_4_{tag}_{}_{}_{}",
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
            let case_key = root.create(&case_name).expect("创建隔离测试子键失败");
            let base_path = format!(r"{TEST_REG_ROOT}\{case_name}");
            (Self { case_name }, case_key, base_path)
        }
    }

    impl Drop for RegSandbox {
        fn drop(&mut self) {
            if let Ok(root) = CURRENT_USER.options().read().write().open(TEST_REG_ROOT) {
                let _ = root.remove_tree(&self.case_name);
            }
        }
    }

    fn dir_item(id: &str, path: PathBuf, evidence: Vec<Evidence>) -> LeftoverItem {
        LeftoverItem {
            id: id.into(),
            kind: LeftoverKind::Dir,
            location: LeftoverLocation::Path(path),
            size_bytes: 1024,
            evidence,
            confidence: Confidence::Unknown,
            data_nature: DataNature::Unknown,
        }
    }

    fn file_item(id: &str, path: PathBuf, evidence: Vec<Evidence>) -> LeftoverItem {
        LeftoverItem {
            id: id.into(),
            kind: LeftoverKind::File,
            location: LeftoverLocation::Path(path),
            size_bytes: 256,
            evidence,
            confidence: Confidence::Unknown,
            data_nature: DataNature::Unknown,
        }
    }

    fn reg_key_item(
        id: &str,
        hive: RegistryHive,
        view: RegistryView,
        key_path: &str,
        evidence: Vec<Evidence>,
    ) -> LeftoverItem {
        LeftoverItem {
            id: id.into(),
            kind: LeftoverKind::RegKey,
            location: LeftoverLocation::Registry {
                hive,
                view,
                key_path: key_path.to_owned(),
                value_name: None,
            },
            size_bytes: 0,
            evidence,
            confidence: Confidence::Unknown,
            data_nature: DataNature::Unknown,
        }
    }

    fn short_path_win32(path: &Path) -> Option<PathBuf> {
        let wide = HSTRING::from(path.as_os_str());
        let mut buf = vec![0u16; MAX_PATH as usize * 2];
        // SAFETY: `wide` 为有效以 `\0` 结尾宽字符串，`buf` 为可写缓冲区。
        let len = unsafe { GetShortPathNameW(&wide, Some(&mut buf)) };
        if len == 0 || (len as usize) >= buf.len() {
            return None;
        }
        Some(PathBuf::from(String::from_utf16_lossy(
            &buf[..len as usize],
        )))
    }

    /// 必测场景 1：InstallLocation 为盘符根目录 / 模拟根 / Program Files 本身 / 用户主目录等 → 全部阻止。
    #[test]
    fn scenario_1_blocks_drive_roots_program_files_and_user_profile() {
        let sandbox = TempSandbox::new("s1");
        let mock_drive = sandbox.path.join("MockDriveC");
        let pf = mock_drive.join("Program Files");
        let pf86 = mock_drive.join("Program Files (x86)");
        let common = pf.join("Common Files");
        let pd = mock_drive.join("ProgramData");
        let users = mock_drive.join("Users");
        let profile = users.join("Alice");
        let appdata = profile.join("AppData");
        let roaming = appdata.join("Roaming");
        let local = appdata.join("Local");
        let locallow = appdata.join("LocalLow");
        let desktop = profile.join("Desktop");
        let docs = profile.join("Documents");
        let downloads = profile.join("Downloads");
        let pictures = profile.join("Pictures");
        let music = profile.join("Music");
        let videos = profile.join("Videos");
        let windows = mock_drive.join("Windows");
        let sys32 = windows.join("System32");

        let mut bl = KnownFoldersBlacklist::empty_for_test();
        bl.add_virtual_drive_root(&mock_drive);
        bl.add_protected_subtree(&windows, "模拟 Windows 目录及其所有子目录");
        for (p, label) in [
            (&pf, "Program Files 本身"),
            (&pf86, "Program Files (x86) 本身"),
            (&common, "Common Files 本身"),
            (&pd, "ProgramData 本身"),
            (&users, "Users 目录本身"),
            (&profile, "用户主目录 (%UserProfile%) 本身"),
            (&appdata, "AppData 目录本身"),
            (&roaming, "AppData\\Roaming 本身"),
            (&local, "AppData\\Local 本身"),
            (&locallow, "AppData\\LocalLow 本身"),
            (&desktop, "Desktop 本身"),
            (&docs, "Documents 本身"),
            (&downloads, "Downloads 本身"),
            (&pictures, "Pictures 本身"),
            (&music, "Music 本身"),
            (&videos, "Videos 本身"),
        ] {
            bl.add_protected_exact_dir(p, label);
        }

        let blocked_targets = [
            PathBuf::from(r"C:\"),
            PathBuf::from(r"D:\"),
            mock_drive.clone(),
            windows,
            sys32,
            pf.clone(),
            pf86,
            common,
            pd,
            users,
            profile,
            appdata,
            roaming,
            local,
            locallow,
            desktop.clone(),
            docs,
            downloads,
            pictures,
            music,
            videos,
        ];

        for bad_loc in blocked_targets {
            let app = InstalledApp {
                key_name: "BadInstaller".into(),
                name: "BadInstaller 1.0".into(),
                publisher: "BadVendor".into(),
                install_location: bad_loc.display().to_string(),
                ..Default::default()
            };
            let ctx = SafetyContext::for_test(app, Vec::new(), bl.clone());
            let item = dir_item(
                "bad",
                bad_loc.clone(),
                vec![Evidence::PathEqualsInstallLocation],
            );
            let v = evaluate_item(&item, &ctx);
            assert!(
                !v.allowed && !v.default_checked,
                "危险目录必须被阻止：{}，实际：{v:?}",
                bad_loc.display()
            );
            assert!(!v.reasons.is_empty());
        }

        // 正面对照组：Program Files 下的专属子目录与 Desktop 下的快捷方式允许清理
        let good_dir = pf.join("BadInstaller");
        let good_app = InstalledApp {
            key_name: "BadInstaller".into(),
            name: "BadInstaller 1.0".into(),
            publisher: "BadVendor".into(),
            install_location: good_dir.display().to_string(),
            ..Default::default()
        };
        let good_ctx = SafetyContext::for_test(good_app, Vec::new(), bl);
        let good_item = dir_item("ok", good_dir, vec![Evidence::PathEqualsInstallLocation]);
        let good_v = evaluate_item(&good_item, &good_ctx);
        assert!(good_v.allowed && good_v.default_checked, "{good_v:?}");

        let lnk = LeftoverItem {
            id: "lnk".into(),
            kind: LeftoverKind::Shortcut,
            location: LeftoverLocation::Path(desktop.join("BadInstaller.lnk")),
            size_bytes: 128,
            evidence: vec![Evidence::ShortcutTargetsInstallDir {
                target: pf
                    .join("BadInstaller")
                    .join("bad.exe")
                    .display()
                    .to_string(),
            }],
            confidence: Confidence::Unknown,
            data_nature: DataNature::Unknown,
        };
        let lnk_v = evaluate_item(&lnk, &good_ctx);
        assert!(lnk_v.allowed && lnk_v.default_checked, "{lnk_v:?}");
    }

    /// 必测场景 2：模拟共享目录 temp\Tools 下另有其他 2 个软件安装目录 → 整目录阻止并在 reasons 中列出冲突软件名。
    #[test]
    fn scenario_2_shared_tools_dir_blocked_with_conflicting_app_names() {
        let sandbox = TempSandbox::new("s2");
        let tools_root = sandbox.path.join("Tools");
        let target_dir = tools_root.join("TargetUtil");
        let other_a_dir = tools_root.join("OtherToolA");
        let other_b_dir = tools_root.join("OtherToolB");
        for (d, exe) in [
            (&target_dir, "targetutil.exe"),
            (&other_a_dir, "tool_a.exe"),
            (&other_b_dir, "tool_b.exe"),
        ] {
            fs::create_dir_all(d).unwrap();
            fs::write(d.join(exe), b"MZ").unwrap();
        }

        // 情形 A：劣质安装包把 InstallLocation 错写成共享目录 temp\Tools
        let target_app = InstalledApp {
            key_name: "TargetUtil".into(),
            name: "TargetUtil 2.0".into(),
            publisher: "UtilStudio".into(),
            install_location: tools_root.display().to_string(),
            uninstall_string: format!(r#""{}\uninst.exe""#, tools_root.display()),
            ..Default::default()
        };
        let other_a = InstalledApp {
            key_name: "OtherToolA".into(),
            name: "OtherToolA".into(),
            install_location: other_a_dir.display().to_string(),
            ..Default::default()
        };
        let other_b = InstalledApp {
            key_name: "OtherToolB".into(),
            name: "OtherToolB".into(),
            install_location: other_b_dir.display().to_string(),
            ..Default::default()
        };

        let ctx = SafetyContext::for_test(
            target_app,
            vec![other_a, other_b],
            KnownFoldersBlacklist::empty_for_test(),
        );
        let shared_item = dir_item(
            "shared_tools",
            tools_root.clone(),
            vec![Evidence::PathEqualsInstallLocation],
        );
        let verdict = evaluate_item(&shared_item, &ctx);
        assert!(!verdict.allowed && !verdict.default_checked, "{verdict:?}");
        let joined = verdict.reasons.join(" | ");
        assert!(
            joined.contains("OtherToolA") && joined.contains("OtherToolB"),
            "阻断理由必须列出全部冲突软件名：{joined}"
        );

        // 也验证新增第三个无关子目录时会同时触发混装目录启发式检测
        let other_c_dir = tools_root.join("ThirdToolC");
        fs::create_dir_all(&other_c_dir).unwrap();
        fs::write(other_c_dir.join("third.exe"), b"MZ").unwrap();
        let verdict_with_mixed = evaluate_item(&shared_item, &ctx);
        assert!(!verdict_with_mixed.allowed);
        assert!(
            verdict_with_mixed
                .reasons
                .iter()
                .any(|r| r.contains("混装") || r.contains("共享目录")),
            "{:?}",
            verdict_with_mixed.reasons
        );

        // 情形 B：若目标安装目录正确指向 temp\Tools\TargetUtil，则允许安全删除该专属子目录
        let clean_target_app = InstalledApp {
            key_name: "TargetUtil".into(),
            name: "TargetUtil 2.0".into(),
            publisher: "UtilStudio".into(),
            install_location: target_dir.display().to_string(),
            ..Default::default()
        };
        let clean_ctx = SafetyContext::for_test(
            clean_target_app,
            ctx.other_apps.clone(),
            KnownFoldersBlacklist::empty_for_test(),
        );
        let own_item = dir_item("own", target_dir, vec![Evidence::PathEqualsInstallLocation]);
        let own_verdict = evaluate_item(&own_item, &clean_ctx);
        assert!(
            own_verdict.allowed && own_verdict.default_checked,
            "{own_verdict:?}"
        );
    }

    /// 必测场景 3：同厂商两软件 JetBrains\IDEA 与 JetBrains\PyCharm，卸载 IDEA → 只允许 IDEA 子目录，禁止 JetBrains 父目录。
    #[test]
    fn scenario_3_same_vendor_jetbrains_allows_idea_blocks_parent_dir() {
        let sandbox = TempSandbox::new("s3");
        let pf = sandbox.path.join("Program Files");
        let jb_parent = pf.join("JetBrains");
        let idea_dir = jb_parent.join("IDEA");
        let pycharm_dir = jb_parent.join("PyCharm");
        fs::create_dir_all(&idea_dir).unwrap();
        fs::create_dir_all(&pycharm_dir).unwrap();
        fs::write(idea_dir.join("idea64.exe"), b"MZ").unwrap();
        fs::write(pycharm_dir.join("pycharm64.exe"), b"MZ").unwrap();

        let mut bl = KnownFoldersBlacklist::empty_for_test();
        bl.add_protected_exact_dir(&pf, "Program Files 本身");

        let idea_app = InstalledApp {
            key_name: "IDEA".into(),
            name: "IntelliJ IDEA".into(),
            publisher: "JetBrains s.r.o.".into(),
            install_location: idea_dir.display().to_string(),
            display_icon: format!(r"{}\idea64.exe,0", idea_dir.display()),
            ..Default::default()
        };
        let pycharm_app = InstalledApp {
            key_name: "PyCharm".into(),
            name: "PyCharm".into(),
            publisher: "JetBrains s.r.o.".into(),
            install_location: pycharm_dir.display().to_string(),
            display_icon: format!(r"{}\pycharm64.exe,0", pycharm_dir.display()),
            ..Default::default()
        };

        let ctx = SafetyContext::for_test(idea_app, vec![pycharm_app], bl);
        let items = vec![
            dir_item(
                "idea_dir",
                idea_dir,
                vec![Evidence::PathEqualsInstallLocation],
            ),
            dir_item(
                "jb_parent",
                jb_parent,
                vec![Evidence::NameMatchesPublisher {
                    matched_term: "JetBrains".into(),
                }],
            ),
        ];

        let evaluated = evaluate_leftovers(items, &ctx);
        assert_eq!(evaluated.high_program_residue.len(), 1);
        assert_eq!(evaluated.blocked.len(), 1);

        let idea_res = evaluated.find_by_id("idea_dir").unwrap();
        assert!(idea_res.verdict.allowed);
        assert!(idea_res.verdict.default_checked);
        assert_eq!(idea_res.verdict.nature, DataNature::ProgramResidue);

        let jb_res = evaluated.find_by_id("jb_parent").unwrap();
        assert!(!jb_res.verdict.allowed);
        assert!(!jb_res.verdict.default_checked);
        let reasons_txt = jb_res.verdict.reasons.join(" | ");
        assert!(
            reasons_txt.contains("PyCharm") || reasons_txt.contains("同厂商"),
            "{reasons_txt}"
        );
    }

    /// 必测场景 4：大小写不同、末尾带反斜杠、\\?\ 前缀、真实 8.3 短路径指向同一目录 → 规范化与冲突判定完全一致。
    #[test]
    fn scenario_4_path_variants_including_verbatim_and_8_3_produce_identical_verdicts() {
        let sandbox = TempSandbox::new("s4");
        let shared_dir = sandbox.path.join("Mixed Tools Container");
        let other_dir = shared_dir.join("Sibling Utility App");
        fs::create_dir_all(&other_dir).unwrap();
        fs::write(other_dir.join("sibling.exe"), b"MZ").unwrap();

        let target_app = InstalledApp {
            key_name: "MyTool".into(),
            name: "MyTool".into(),
            install_location: shared_dir.display().to_string(),
            ..Default::default()
        };
        let other_app = InstalledApp {
            key_name: "SiblingUtility".into(),
            name: "Sibling Utility".into(),
            install_location: other_dir.display().to_string(),
            ..Default::default()
        };
        let ctx = SafetyContext::for_test(
            target_app,
            vec![other_app],
            KnownFoldersBlacklist::empty_for_test(),
        );

        let base_str = shared_dir.to_string_lossy().into_owned();
        let mut variants: Vec<(&str, PathBuf)> = vec![
            ("原始路径", shared_dir.clone()),
            (
                "全小写+正斜杠+多末尾斜杠",
                PathBuf::from(format!("{}///", base_str.to_lowercase().replace('\\', "/"))),
            ),
            (
                "\\\\?\\ 逐字前缀+大写+末尾斜杠",
                PathBuf::from(format!(r"\\?\{}\", base_str.to_uppercase())),
            ),
        ];

        if let Some(short_pb) = short_path_win32(&shared_dir) {
            variants.push(("Win32 8.3 短路径", short_pb));
        }

        let baseline = normalize_for_compare(&shared_dir).unwrap();
        for (label, var_path) in variants {
            let norm = normalize_for_compare(&var_path).expect("变体路径应规范化成功");
            assert_eq!(norm, baseline, "{label} 规范化结果不一致");
            let conflict = ctx
                .trie
                .conflicts(&var_path)
                .unwrap_or_else(|| panic!("{label} 应当命中前缀树冲突"));
            assert_eq!(conflict.conflicting_apps, vec!["Sibling Utility"]);

            let item = dir_item("v", var_path, vec![Evidence::PathEqualsInstallLocation]);
            let v = evaluate_item(&item, &ctx);
            assert!(!v.allowed, "{label} 应当同样被阻止");
        }

        // 包含 `..` 的路径变体必须直接被拒绝
        let dotdot_item = dir_item(
            "dotdot",
            PathBuf::from(format!(r"\\?\{}\..\Other", base_str)),
            vec![Evidence::PathEqualsInstallLocation],
        );
        let dotdot_v = evaluate_item(&dotdot_item, &ctx);
        assert!(!dotdot_v.allowed);
        assert!(
            dotdot_v.reasons.iter().any(|r| r.contains("..")),
            "{:?}",
            dotdot_v.reasons
        );
    }

    /// 必测场景 5：游戏存档目录与 WeChat Files → 即使具有高置信度路径证据，nature == PersonalData 且 default_checked == false。
    #[test]
    fn scenario_5_personal_data_never_default_checked_even_with_high_confidence() {
        let sandbox = TempSandbox::new("s5");
        let user_home = sandbox.path.join("UserHome");
        let docs = user_home.join("Documents");
        let saves_dir = docs.join("My Games").join("DemoGame").join("Saves");
        let wechat_dir = docs.join("WeChat Files");
        let vscode_dir = user_home.join(".vscode");
        let jetbrains_cfg = user_home
            .join("AppData")
            .join("Roaming")
            .join("JetBrains")
            .join("IntelliJIdea2024.1");
        let chrome_userdata = user_home
            .join("AppData")
            .join("Local")
            .join("Google")
            .join("Chrome")
            .join("User Data");
        let extra_data_dir = sandbox.path.join("GameInstall").join("Extra");

        for d in [
            &saves_dir,
            &wechat_dir,
            &vscode_dir,
            &jetbrains_cfg,
            &chrome_userdata,
            &extra_data_dir,
        ] {
            fs::create_dir_all(d).unwrap();
        }
        fs::write(saves_dir.join("slot1.sav"), b"SAVE").unwrap();
        fs::write(extra_data_dir.join("notes.sqlite3"), b"SQLite").unwrap();

        // Thumbs.db 不应误判为个人数据库
        let residue_with_thumbs = sandbox.path.join("DemoGameInstall");
        fs::create_dir_all(&residue_with_thumbs).unwrap();
        fs::write(residue_with_thumbs.join("Thumbs.db"), b"thumb").unwrap();

        let mut bl = KnownFoldersBlacklist::empty_for_test();
        bl.add_protected_exact_dir(&docs, "用户文档目录 (Documents) 本身");

        let app = InstalledApp {
            key_name: "DemoGame".into(),
            name: "DemoGame".into(),
            publisher: "IndieStudio".into(),
            install_location: residue_with_thumbs.display().to_string(),
            ..Default::default()
        };
        let ctx = SafetyContext::for_test(app, Vec::new(), bl);

        let high_ev = vec![Evidence::PathUnderInstallLocation];
        let personal_cases = vec![
            ("saves", saves_dir),
            ("wechat", wechat_dir),
            ("vscode", vscode_dir),
            ("jetbrains_cfg", jetbrains_cfg),
            ("chrome_ud", chrome_userdata),
            ("sqlite_dir", extra_data_dir),
            ("docx_file", sandbox.path.join("report.docx")),
        ];

        for (id, path) in personal_cases {
            let item = if id == "docx_file" {
                file_item(id, path, high_ev.clone())
            } else {
                dir_item(id, path, high_ev.clone())
            };
            let v = evaluate_item(&item, &ctx);
            assert!(v.allowed, "{id} 允许用户在显式确认下清理：{v:?}");
            assert_eq!(v.confidence, Confidence::High, "{id} 应保留高置信度");
            assert_eq!(
                v.nature,
                DataNature::PersonalData,
                "{id} 必须归类为个人数据"
            );
            assert!(!v.default_checked, "{id} 严禁默认勾选！");
        }

        // Thumbs.db 目录仍是普通程序残留
        let res_item = dir_item(
            "res",
            residue_with_thumbs,
            vec![Evidence::PathEqualsInstallLocation],
        );
        let res_v = evaluate_item(&res_item, &ctx);
        assert!(res_v.allowed && res_v.default_checked);
        assert_eq!(res_v.nature, DataNature::ProgramResidue);
    }

    /// 必测场景 6：白名单命中（Microsoft\EdgeWebView、VCRuntime、NVIDIA 等）→ 阻止（allowed == false）。
    #[test]
    fn scenario_6_whitelist_hits_are_strictly_blocked() {
        let sandbox = TempSandbox::new("s6");
        let pf = sandbox.path.join("Program Files");
        let edge_wv = pf.join("Microsoft").join("EdgeWebView");
        let vc_dir = pf.join("VCRuntime");
        let nvidia_dir = pf.join("NVIDIA");
        let vc_dll = pf.join("SomeApp").join("vcruntime140.dll");

        let app = InstalledApp {
            key_name: "AnyApp".into(),
            name: "AnyApp".into(),
            publisher: "SomeVendor".into(),
            ..Default::default()
        };
        let ctx = SafetyContext::for_test(app, Vec::new(), KnownFoldersBlacklist::empty_for_test());

        for (id, item) in [
            (
                "edge_wv",
                dir_item(
                    "edge_wv",
                    edge_wv,
                    vec![Evidence::PathEqualsInstallLocation],
                ),
            ),
            (
                "vc_dir",
                dir_item("vc_dir", vc_dir, vec![Evidence::PathEqualsInstallLocation]),
            ),
            (
                "nvidia",
                dir_item(
                    "nvidia",
                    nvidia_dir,
                    vec![Evidence::PathEqualsInstallLocation],
                ),
            ),
            (
                "vc_dll",
                file_item("vc_dll", vc_dll, vec![Evidence::PathUnderInstallLocation]),
            ),
        ] {
            let v = evaluate_item(&item, &ctx);
            assert!(
                !v.allowed && !v.default_checked,
                "白名单命中项 {id} 必须被阻止：{v:?}"
            );
            assert!(
                v.reasons.iter().any(|r| r.contains("白名单")),
                "{id} 原因应说明命中白名单：{:?}",
                v.reasons
            );
        }
    }

    /// 必测场景 7：HKCU\Software\FastUninstallerTest\<id>\Tencent 下除了目标软件外还有其他子键 → 禁止删除 Tencent 父键本身，仅允许删目标子键。
    #[test]
    fn scenario_7_registry_same_publisher_and_system_keys_protection() {
        let (_reg_guard, case_key, base_path) = RegSandbox::new("s7");
        let tencent_key = case_key.create("Tencent").unwrap();
        let target_sub = tencent_key.create("DemoTarget").unwrap();
        target_sub.set_string("Version", "1.0").unwrap();
        let sibling_sub = tencent_key.create("OtherTencentApp").unwrap();
        sibling_sub.set_string("Version", "2.0").unwrap();

        let target_app = InstalledApp {
            key_name: "DemoTarget".into(),
            scope: Some(Scope::User),
            name: "DemoTarget".into(),
            publisher: "Tencent Technology (Shenzhen) Co., Ltd.".into(),
            ..Default::default()
        };
        let ctx = SafetyContext::for_test(
            target_app,
            Vec::new(),
            KnownFoldersBlacklist::empty_for_test(),
        );

        let parent_key_path = format!(r"{base_path}\Tencent");
        let child_key_path = format!(r"{base_path}\Tencent\DemoTarget");

        let parent_item = reg_key_item(
            "tencent_parent",
            RegistryHive::Hkcu,
            RegistryView::Default,
            &parent_key_path,
            vec![Evidence::NameMatchesPublisher {
                matched_term: "Tencent".into(),
            }],
        );
        let child_item = reg_key_item(
            "tencent_child",
            RegistryHive::Hkcu,
            RegistryView::Default,
            &child_key_path,
            vec![Evidence::NameMatchesAppName {
                matched_term: "DemoTarget".into(),
            }],
        );

        let parent_verdict = evaluate_item(&parent_item, &ctx);
        assert!(
            !parent_verdict.allowed && !parent_verdict.default_checked,
            "含其他子键时严禁删除 Tencent 父键：{parent_verdict:?}"
        );
        assert!(
            parent_verdict
                .reasons
                .iter()
                .any(|r| r.contains("OtherTencentApp")),
            "原因应指出存在兄弟子键 OtherTencentApp：{:?}",
            parent_verdict.reasons
        );

        let child_verdict = evaluate_item(&child_item, &ctx);
        assert!(
            child_verdict.allowed,
            "目标专属子键 DemoTarget 应允许删除：{child_verdict:?}"
        );
        assert_eq!(child_verdict.confidence, Confidence::Medium);

        // 额外核验核心系统键与 Classes 通用项全部禁止删除
        let forbidden_reg = [
            (RegistryHive::Hklm, "SOFTWARE"),
            (RegistryHive::Hklm, "SYSTEM"),
            (RegistryHive::Hkcu, "SOFTWARE"),
            (RegistryHive::Hkcu, r"SOFTWARE\Microsoft"),
            (RegistryHive::Hklm, r"SOFTWARE\Microsoft"),
            (
                RegistryHive::Hklm,
                r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall",
            ),
            (RegistryHive::Hklm, r"SOFTWARE\Classes\*"),
            (RegistryHive::Hklm, r"SOFTWARE\Classes\Directory"),
            (RegistryHive::Hklm, r"SOFTWARE\Classes\Folder"),
            (RegistryHive::Hklm, r"SOFTWARE\Classes\Drive"),
            (RegistryHive::Hklm, r"SOFTWARE\Classes\exefile"),
            (RegistryHive::Hklm, r"SOFTWARE\Classes\AllFilesystemObjects"),
        ];
        for (hive, key) in forbidden_reg {
            let item = reg_key_item(key, hive, RegistryView::Default, key, vec![]);
            let v = evaluate_item(&item, &ctx);
            assert!(!v.allowed, "系统/Classes 核心键必须阻止：{key}");
        }
    }

    /// 额外验证：SafetyApproved 类型防绕过包装与 UI 5 分组分区。
    #[test]
    fn safety_approved_blocks_bypass_and_partitions_five_groups() {
        let sandbox = TempSandbox::new("partition");
        let install_dir = sandbox.path.join("MyApp");
        let saves_dir = sandbox.path.join("Documents").join("MyApp").join("Saves");
        let medium_dir = sandbox.path.join("AppData").join("MyApp");
        let low_dir = sandbox.path.join("AppData").join("MyAppOldCache");
        let blocked_dir = PathBuf::from(r"C:\Program Files");

        fs::create_dir_all(&install_dir).unwrap();
        fs::create_dir_all(&saves_dir).unwrap();
        fs::create_dir_all(&medium_dir).unwrap();
        fs::create_dir_all(&low_dir).unwrap();

        let mut bl = KnownFoldersBlacklist::empty_for_test();
        bl.add_protected_exact_dir(&blocked_dir, "Program Files 本身");

        let app = InstalledApp {
            key_name: "MyApp".into(),
            name: "MyApp 1.0".into(),
            install_location: install_dir.display().to_string(),
            ..Default::default()
        };
        let ctx = SafetyContext::for_test(app, Vec::new(), bl);

        let items = vec![
            dir_item(
                "high_res",
                install_dir,
                vec![Evidence::PathEqualsInstallLocation],
            ),
            dir_item(
                "personal",
                saves_dir,
                vec![Evidence::PathUnderInstallLocation],
            ),
            dir_item(
                "medium",
                medium_dir,
                vec![Evidence::NameMatchesAppName {
                    matched_term: "MyApp".into(),
                }],
            ),
            dir_item(
                "low",
                low_dir,
                vec![Evidence::NameMatchesAppName {
                    matched_term: "MyApp".into(),
                }],
            ),
            dir_item(
                "blocked",
                blocked_dir,
                vec![Evidence::PathEqualsInstallLocation],
            ),
        ];

        let (evaluated, default_approved) = evaluate_and_partition(items, &ctx);
        assert_eq!(evaluated.high_program_residue.len(), 1);
        assert_eq!(evaluated.personal_data.len(), 1);
        assert_eq!(evaluated.medium_suspected.len(), 1);
        assert_eq!(evaluated.low_confidence.len(), 1);
        assert_eq!(evaluated.blocked.len(), 1);

        // 默认授权集合只包含高置信纯程序残留
        assert_eq!(default_approved.len(), 1);
        assert_eq!(default_approved[0].inner().id, "high_res");

        // 尝试用 blocked 条目构造 SafetyApproved 必须失败
        let blocked_eval = evaluated.find_by_id("blocked").unwrap();
        let err =
            SafetyApproved::try_from_verdict(blocked_eval.item.clone(), &blocked_eval.verdict)
                .expect_err("已阻止条目绝不允许构造 SafetyApproved");
        assert!(matches!(err, SafetyError::RejectedByPolicy(_)));

        // approve_by_ids 若含 blocked 条目必须拒绝
        let batch_err = evaluated
            .approve_by_ids(&["high_res".into(), "blocked".into()])
            .expect_err("包含已阻止条目时整批授权应失败");
        assert!(matches!(batch_err, SafetyError::RejectedByPolicy(_)));

        // 用户显式确认后可清理个人数据或中/低置信度允许项
        let explicit_ok = evaluated
            .approve_by_ids(&["high_res".into(), "personal".into(), "medium".into()])
            .expect("allowed=true 的条目在显式勾选后应可构造 SafetyApproved");
        assert_eq!(explicit_ok.len(), 3);
    }

    /// 汇总打印 7 个必测安全场景的断言对比表，便于 `--nocapture` 直接审阅。
    #[test]
    fn seven_mandatory_safety_scenarios_summary_table() {
        let sandbox = TempSandbox::new("summary");
        let (_reg_guard, case_key, base_path) = RegSandbox::new("summary");

        // 准备公共数据
        let mock_pf = sandbox.path.join("Program Files");
        let mock_profile = sandbox.path.join("Users").join("Tester");
        let mock_docs = mock_profile.join("Documents");
        let tools_dir = sandbox.path.join("Tools");
        let jb_dir = mock_pf.join("JetBrains");
        let idea_dir = jb_dir.join("IDEA");
        let pycharm_dir = jb_dir.join("PyCharm");
        let saves_dir = mock_docs.join("My Games").join("DemoGame").join("Saves");
        let edge_wv = mock_pf.join("Microsoft").join("EdgeWebView");

        for d in [
            &tools_dir.join("App1"),
            &tools_dir.join("App2"),
            &idea_dir,
            &pycharm_dir,
            &saves_dir,
            &edge_wv,
        ] {
            fs::create_dir_all(d).unwrap();
        }
        fs::write(tools_dir.join("App1").join("a1.exe"), b"MZ").unwrap();
        fs::write(tools_dir.join("App2").join("a2.exe"), b"MZ").unwrap();

        let tc_reg = case_key.create("Tencent").unwrap();
        tc_reg.create("TargetApp").unwrap();
        tc_reg.create("SiblingApp").unwrap();

        let mut bl = KnownFoldersBlacklist::empty_for_test();
        bl.add_protected_exact_dir(&mock_pf, "Program Files 本身");
        bl.add_protected_exact_dir(&mock_profile, "用户主目录本身");
        bl.add_protected_exact_dir(&mock_docs, "Documents 本身");

        let mut rows: Vec<(&str, Verdict)> = Vec::new();

        // 1. 盘符根目录 / Program Files / 用户主目录
        let ctx_s1 = SafetyContext::for_test(
            InstalledApp {
                key_name: "Bad".into(),
                name: "Bad".into(),
                install_location: r"C:\".into(),
                ..Default::default()
            },
            Vec::new(),
            bl.clone(),
        );
        rows.push((
            "1. InstallLocation=C:\\ / Program Files / UserProfile",
            evaluate_item(
                &dir_item(
                    "s1",
                    PathBuf::from(r"C:\"),
                    vec![Evidence::PathEqualsInstallLocation],
                ),
                &ctx_s1,
            ),
        ));

        // 2. 共享目录 temp\Tools
        let ctx_s2 = SafetyContext::for_test(
            InstalledApp {
                key_name: "MainTool".into(),
                name: "MainTool".into(),
                install_location: tools_dir.display().to_string(),
                ..Default::default()
            },
            vec![
                InstalledApp {
                    key_name: "App1".into(),
                    name: "App1".into(),
                    install_location: tools_dir.join("App1").display().to_string(),
                    ..Default::default()
                },
                InstalledApp {
                    key_name: "App2".into(),
                    name: "App2".into(),
                    install_location: tools_dir.join("App2").display().to_string(),
                    ..Default::default()
                },
            ],
            bl.clone(),
        );
        rows.push((
            "2. 共享混装目录 Tools (含 App1/App2)",
            evaluate_item(
                &dir_item(
                    "s2",
                    tools_dir.clone(),
                    vec![Evidence::PathEqualsInstallLocation],
                ),
                &ctx_s2,
            ),
        ));

        // 3. 同厂商 JetBrains\IDEA vs JetBrains
        let ctx_s3 = SafetyContext::for_test(
            InstalledApp {
                key_name: "IDEA".into(),
                name: "IntelliJ IDEA".into(),
                publisher: "JetBrains".into(),
                install_location: idea_dir.display().to_string(),
                ..Default::default()
            },
            vec![InstalledApp {
                key_name: "PyCharm".into(),
                name: "PyCharm".into(),
                publisher: "JetBrains".into(),
                install_location: pycharm_dir.display().to_string(),
                ..Default::default()
            }],
            bl.clone(),
        );
        rows.push((
            "3a. 同厂商专属子目录 JetBrains\\IDEA",
            evaluate_item(
                &dir_item("s3a", idea_dir, vec![Evidence::PathEqualsInstallLocation]),
                &ctx_s3,
            ),
        ));
        rows.push((
            "3b. 同厂商共享父目录 JetBrains",
            evaluate_item(
                &dir_item(
                    "s3b",
                    jb_dir,
                    vec![Evidence::NameMatchesPublisher {
                        matched_term: "JetBrains".into(),
                    }],
                ),
                &ctx_s3,
            ),
        ));

        // 4. 大小写/末尾斜杠/\\?\/8.3 变体
        let verbatim_tools = PathBuf::from(format!(
            r"\\?\{}\",
            tools_dir.to_string_lossy().to_uppercase()
        ));
        rows.push((
            "4. 路径变体 (\\\\?\\+大写+尾斜杠)",
            evaluate_item(
                &dir_item(
                    "s4",
                    verbatim_tools,
                    vec![Evidence::PathEqualsInstallLocation],
                ),
                &ctx_s2,
            ),
        ));

        // 5. 个人数据存档
        let ctx_s5 = SafetyContext::for_test(
            InstalledApp {
                key_name: "DemoGame".into(),
                name: "DemoGame".into(),
                install_location: sandbox.path.join("DemoGame").display().to_string(),
                ..Default::default()
            },
            Vec::new(),
            bl.clone(),
        );
        rows.push((
            "5. 游戏存档 Documents\\My Games\\DemoGame\\Saves",
            evaluate_item(
                &dir_item("s5", saves_dir, vec![Evidence::PathUnderInstallLocation]),
                &ctx_s5,
            ),
        ));

        // 6. 白名单 Microsoft\EdgeWebView
        rows.push((
            "6. 核心白名单 Microsoft\\EdgeWebView",
            evaluate_item(
                &dir_item("s6", edge_wv, vec![Evidence::PathEqualsInstallLocation]),
                &ctx_s5,
            ),
        ));

        // 7. 注册表同厂商子树 HKCU\Software\FastUninstallerTest\<id>\Tencent
        let ctx_s7 = SafetyContext::for_test(
            InstalledApp {
                key_name: "TargetApp".into(),
                name: "TargetApp".into(),
                publisher: "Tencent".into(),
                ..Default::default()
            },
            Vec::new(),
            bl,
        );
        rows.push((
            "7a. 注册表厂商父键 Tencent (含兄弟键)",
            evaluate_item(
                &reg_key_item(
                    "s7a",
                    RegistryHive::Hkcu,
                    RegistryView::Default,
                    &format!(r"{base_path}\Tencent"),
                    vec![Evidence::NameMatchesPublisher {
                        matched_term: "Tencent".into(),
                    }],
                ),
                &ctx_s7,
            ),
        ));
        rows.push((
            "7b. 注册表专属子键 Tencent\\TargetApp",
            evaluate_item(
                &reg_key_item(
                    "s7b",
                    RegistryHive::Hkcu,
                    RegistryView::Default,
                    &format!(r"{base_path}\Tencent\TargetApp"),
                    vec![Evidence::NameMatchesAppName {
                        matched_term: "TargetApp".into(),
                    }],
                ),
                &ctx_s7,
            ),
        ));

        println!("\n=== P1-4 零误删安全引擎 7 大核心场景对比表 ===");
        println!(
            "{:<44} | {:<7} | {:<14} | {:<10} | {:<8} | 原因摘要",
            "场景", "allowed", "nature", "confidence", "default"
        );
        println!("{}", "-".repeat(120));
        for (name, v) in &rows {
            println!(
                "{:<44} | {:<7} | {:<14?} | {:<10?} | {:<8} | {}",
                name,
                v.allowed,
                v.nature,
                v.confidence,
                v.default_checked,
                v.reasons.first().map(String::as_str).unwrap_or("")
            );
        }

        assert!(!rows[0].1.allowed);
        assert!(!rows[1].1.allowed);
        assert!(rows[2].1.allowed && rows[2].1.default_checked);
        assert!(!rows[3].1.allowed);
        assert!(!rows[4].1.allowed);
        assert!(
            rows[5].1.allowed
                && rows[5].1.nature == DataNature::PersonalData
                && !rows[5].1.default_checked
        );
        assert!(!rows[6].1.allowed);
        assert!(!rows[7].1.allowed);
        assert!(rows[8].1.allowed);
    }

    /// 端到端集成测试：P1-3 `scan_leftovers` -> `SafetyContext::from_scan_context` -> P1-4 `evaluate_and_partition`。
    #[test]
    fn p1_3_scan_leftovers_integrates_with_safety_engine_end_to_end() {
        let sandbox = TempSandbox::new("e2e");
        let (_reg_guard, case_key, base_path) = RegSandbox::new("e2e");

        let pf = sandbox.path.join("Program Files");
        let roaming = sandbox.path.join("AppData").join("Roaming");
        let docs = sandbox.path.join("Documents");
        let install_dir = pf.join("OrionNote");
        let roaming_dir = roaming.join("OrionNote");
        let backup_dir = roaming_dir.join("Backups");

        fs::create_dir_all(&install_dir).unwrap();
        fs::create_dir_all(&backup_dir).unwrap();
        fs::create_dir_all(&docs).unwrap();
        fs::write(install_dir.join("orionnote.exe"), b"MZ").unwrap();
        fs::write(backup_dir.join("note.db"), b"SQLite").unwrap();

        let sw = case_key.create("Software").unwrap();
        let vendor_key = sw.create("OrionVendor").unwrap();
        vendor_key
            .create("OrionNote")
            .unwrap()
            .set_string("Path", install_dir.display().to_string())
            .unwrap();
        vendor_key.create("OrionOther").unwrap();

        let uninst = case_key.create("Uninstall").unwrap();
        uninst
            .create("OrionNote_is1")
            .unwrap()
            .set_string("DisplayName", "OrionNote")
            .unwrap();

        let app = InstalledApp {
            key_name: "OrionNote_is1".into(),
            scope: Some(Scope::User),
            registry_path: Scope::User.registry_path("OrionNote_is1"),
            name: "OrionNote 1.2.0".into(),
            publisher: "OrionVendor Inc.".into(),
            install_location: install_dir.display().to_string(),
            display_icon: format!(r"{}\orionnote.exe,0", install_dir.display()),
            ..Default::default()
        };

        let mut scan_ctx = ScanContext::empty_for_test();
        scan_ctx.program_files = Some(pf);
        scan_ctx.roaming_appdata = Some(roaming);
        scan_ctx.user_ctx.documents = docs.display().to_string();
        scan_ctx.registry_roots_override = Some(vec![RegistryRootOverride {
            hive: RegistryHive::Hkcu,
            view: RegistryView::Default,
            physical_hive: RegistryHive::Hkcu,
            software_base: format!(r"{base_path}\Software"),
            uninstall_base: format!(r"{base_path}\Uninstall"),
            app_paths_base: String::new(),
            run_bases: Vec::new(),
        }]);
        scan_ctx.installed_apps = vec![app.clone()];

        let scan_report = crate::leftovers::scan_leftovers(&app, &scan_ctx);
        let safety_ctx = SafetyContext::from_scan_context(&app, &scan_ctx);
        let (evaluated, approved) = evaluate_and_partition(scan_report.items, &safety_ctx);

        // 应包含安装目录与 Uninstall 自有键作为高置信默认勾选（注：roaming_dir 因内含 Backups\note.db 归为 PersonalData）
        assert!(
            evaluated.high_program_residue.iter().any(
                |e| matches!(&e.item.location, LeftoverLocation::Path(p) if p == &install_dir)
            )
        );
        assert!(evaluated.high_program_residue.iter().any(|e| matches!(
            &e.item.location,
            LeftoverLocation::Registry { key_path, .. } if key_path.ends_with(r"Uninstall\OrionNote_is1")
        )));
        assert!(
            evaluated.personal_data.iter().any(
                |e| matches!(&e.item.location, LeftoverLocation::Path(p) if p == &roaming_dir)
            )
        );
        assert!(approved.iter().all(|a| {
            !matches!(&a.inner().location, LeftoverLocation::Path(p) if p == &roaming_dir)
        }));
    }

    /// 额外验证：注册表厂商父键仅包含无关值（无其他子键）以及逻辑 Hive 覆盖场景下的保护。
    #[test]
    fn registry_parent_with_unrelated_value_and_override_is_blocked() {
        let (_reg_guard, case_key, base_path) = RegSandbox::new("regval");
        let sw = case_key.create("Software").unwrap();
        let pub_key = sw.create("AcmeVendor").unwrap();
        pub_key
            .set_string("SharedLicenseKey", "SECRET-123")
            .unwrap();

        let app = InstalledApp {
            key_name: "AcmeApp".into(),
            scope: Some(Scope::MachineX64),
            name: "AcmeApp".into(),
            publisher: "AcmeVendor".into(),
            ..Default::default()
        };

        let ctx = SafetyContext::for_test(app, Vec::new(), KnownFoldersBlacklist::empty_for_test())
            .with_registry_roots_override(vec![RegistryRootOverride {
                hive: RegistryHive::Hklm,
                view: RegistryView::Native64,
                physical_hive: RegistryHive::Hkcu,
                software_base: format!(r"{base_path}\Software"),
                uninstall_base: String::new(),
                app_paths_base: String::new(),
                run_bases: Vec::new(),
            }]);

        let item = reg_key_item(
            "acme_pub",
            RegistryHive::Hklm,
            RegistryView::Native64,
            &format!(r"{base_path}\Software\AcmeVendor"),
            vec![Evidence::NameMatchesPublisher {
                matched_term: "AcmeVendor".into(),
            }],
        );
        let verdict = evaluate_item(&item, &ctx);
        assert!(
            !verdict.allowed,
            "含非目标软件值时严禁删除厂商父键：{verdict:?}"
        );
        assert!(
            verdict
                .reasons
                .iter()
                .any(|r| r.contains("SharedLicenseKey")),
            "{:?}",
            verdict.reasons
        );
    }

    #[test]
    fn kernel_and_filesystem_driver_services_are_forced_low_confidence_unchecked_with_bsod_warning()
    {
        let sandbox = TempSandbox::new("driver_svc");
        let app_dir = sandbox.path.join("DriverTool");
        fs::create_dir_all(&app_dir).unwrap();

        let app = InstalledApp {
            key_name: "DriverTool".into(),
            scope: Some(Scope::MachineX64),
            name: "DriverTool".into(),
            install_location: app_dir.display().to_string(),
            ..Default::default()
        };
        let ctx = SafetyContext::for_test(app, Vec::new(), KnownFoldersBlacklist::empty_for_test());

        for svc_type in [1u32, 2u32] {
            let drv_item = LeftoverItem {
                id: format!("drv_{svc_type}"),
                kind: LeftoverKind::Service,
                location: LeftoverLocation::Service {
                    name: format!("DemoDrv_{svc_type}"),
                    display_name: "Demo Kernel Filter".into(),
                    service_type: svc_type,
                    is_driver: true,
                    binary_path: app_dir.join("demo.sys").display().to_string(),
                },
                size_bytes: 0,
                evidence: vec![Evidence::ServiceBinaryInInstallDir {
                    service_name: format!("DemoDrv_{svc_type}"),
                    binary_path: app_dir.join("demo.sys").display().to_string(),
                    is_driver: true,
                }],
                confidence: Confidence::High,
                data_nature: DataNature::ProgramResidue,
            };

            let verdict = evaluate_item(&drv_item, &ctx);
            assert!(verdict.allowed, "驱动项应允许人工手动勾选评估");
            assert_eq!(
                verdict.confidence,
                Confidence::Low,
                "内核/文件系统驱动服务必须强制降级为 Low"
            );
            assert!(
                !verdict.default_checked,
                "内核/文件系统驱动服务必须强制取消默认勾选"
            );
            assert!(
                verdict
                    .reasons
                    .iter()
                    .any(|r| r.contains("蓝屏") || r.contains("BSOD")),
                "驱动服务必须在 reasons 中附带蓝屏警告：{:?}",
                verdict.reasons
            );
        }

        // 普通应用 Win32 服务应保持高置信度并默认勾选
        let win32_svc = LeftoverItem {
            id: "svc_win32".into(),
            kind: LeftoverKind::Service,
            location: LeftoverLocation::Service {
                name: "DemoAppHelper".into(),
                display_name: "DemoApp Helper".into(),
                service_type: 0x10,
                is_driver: false,
                binary_path: app_dir.join("helper.exe").display().to_string(),
            },
            size_bytes: 0,
            evidence: vec![Evidence::ServiceBinaryInInstallDir {
                service_name: "DemoAppHelper".into(),
                binary_path: app_dir.join("helper.exe").display().to_string(),
                is_driver: false,
            }],
            confidence: Default::default(),
            data_nature: Default::default(),
        };
        let v_win32 = evaluate_item(&win32_svc, &ctx);
        assert!(v_win32.allowed);
        assert_eq!(v_win32.confidence, Confidence::High);
        assert!(v_win32.default_checked);
    }

    #[test]
    fn ext_whole_key_and_container_keys_are_blocked_but_scoped_values_allowed() {
        let sandbox = TempSandbox::new("assoc_guard");
        let app_dir = sandbox.path.join("AssocApp");
        fs::create_dir_all(&app_dir).unwrap();
        let app = InstalledApp {
            key_name: "AssocApp".into(),
            scope: Some(Scope::MachineX64),
            name: "AssocApp".into(),
            install_location: app_dir.display().to_string(),
            ..Default::default()
        };
        let ctx = SafetyContext::for_test(app, Vec::new(), KnownFoldersBlacklist::empty_for_test());

        // 严禁删除任何 `.ext` 整键（即 value_name = None），即使不是 .txt/.exe
        let delete_ext_key = LeftoverItem {
            id: "ext_whole".into(),
            kind: LeftoverKind::FileAssoc,
            location: LeftoverLocation::Registry {
                hive: RegistryHive::Hklm,
                view: RegistryView::Native64,
                key_path: r"SOFTWARE\Classes\.customdemo".into(),
                value_name: None,
            },
            size_bytes: 0,
            evidence: vec![Evidence::FileAssocTargetsInstallDir {
                prog_id: "AssocApp.doc".into(),
                detail: ".customdemo".into(),
            }],
            confidence: Default::default(),
            data_nature: Default::default(),
        };
        assert!(!evaluate_item(&delete_ext_key, &ctx).allowed);

        // 允许删除 `.ext` 默认关联值（value_name = Some("")）或 OpenWithProgids 值
        let delete_ext_val = LeftoverItem {
            id: "ext_val".into(),
            kind: LeftoverKind::FileAssoc,
            location: LeftoverLocation::Registry {
                hive: RegistryHive::Hklm,
                view: RegistryView::Native64,
                key_path: r"SOFTWARE\Classes\.customdemo\OpenWithProgids".into(),
                value_name: Some("AssocApp.doc".into()),
            },
            size_bytes: 0,
            evidence: vec![Evidence::FileAssocTargetsInstallDir {
                prog_id: "AssocApp.doc".into(),
                detail: r".customdemo\OpenWithProgids".into(),
            }],
            confidence: Default::default(),
            data_nature: Default::default(),
        };
        let v_val = evaluate_item(&delete_ext_val, &ctx);
        assert!(v_val.allowed, "{:?}", v_val.reasons);
        assert_eq!(v_val.confidence, Confidence::High);
    }

    #[test]
    fn traced_install_evidence_gives_high_confidence_but_still_blocked_by_whitelist_and_trie() {
        let mut whitelist = CoreWhitelist::empty();
        whitelist.add_path_prefix(
            Path::new(r"C:\Program Files (x86)\Microsoft\EdgeWebView"),
            "Edge WebView2",
        );
        whitelist.add_path_prefix(
            Path::new(r"C:\Windows\System32\vcruntime140.dll"),
            "VC++ Runtime",
        );

        let other_app = InstalledApp {
            key_name: "OtherApp".into(),
            name: "Other App".into(),
            install_location: r"C:\Program Files\SharedVendor\OtherApp".into(),
            ..Default::default()
        };
        let target_app = InstalledApp {
            key_name: "MyTracedApp".into(),
            name: "MyTracedApp".into(),
            publisher: "SharedVendor".into(),
            install_location: r"C:\Program Files\SharedVendor\MyTracedApp".into(),
            ..Default::default()
        };

        let mut blacklist = KnownFoldersBlacklist::empty_for_test();
        blacklist.add_protected_exact_dir(Path::new(r"C:\Windows\System32"), "System32");

        let ctx = SafetyContext::for_test(target_app, vec![other_app], blacklist)
            .with_whitelist(whitelist);

        let trace_ev = Evidence::TracedInstall {
            trace_id: "tr_test_1".into(),
            summary: "安装追踪记录".into(),
        };

        // 1) WebView2 与 VC++ 即使带有 TracedInstall 高权重证据，仍必须被 CoreWhitelist 拦截
        let webview_item = LeftoverItem {
            id: "wv".into(),
            kind: LeftoverKind::Dir,
            location: LeftoverLocation::Path(PathBuf::from(
                r"C:\Program Files (x86)\Microsoft\EdgeWebView",
            )),
            size_bytes: 1024,
            evidence: vec![trace_ev.clone()],
            confidence: Default::default(),
            data_nature: Default::default(),
        };
        let v_wv = evaluate_item(&webview_item, &ctx);
        assert!(!v_wv.allowed, "WebView2 必须被核心白名单阻断");
        assert!(!v_wv.default_checked);
        assert_eq!(
            v_wv.confidence,
            Confidence::Low,
            "无关的 TracedInstall 项不再无条件升为 High"
        );

        let vcrt_item = LeftoverItem {
            id: "vcrt".into(),
            kind: LeftoverKind::File,
            location: LeftoverLocation::Path(PathBuf::from(
                r"C:\Windows\System32\vcruntime140.dll",
            )),
            size_bytes: 2048,
            evidence: vec![trace_ev.clone()],
            confidence: Default::default(),
            data_nature: Default::default(),
        };
        let v_vcrt = evaluate_item(&vcrt_item, &ctx);
        assert!(!v_vcrt.allowed, "VC++ 系统 DLL 必须被安全引擎阻断");
        assert!(!v_vcrt.default_checked);

        // 2) 同厂商他软目录（前缀树冲突）即使带有 TracedInstall，也必须被 PathPrefixTrie 阻断
        let shared_other = LeftoverItem {
            id: "other".into(),
            kind: LeftoverKind::File,
            location: LeftoverLocation::Path(PathBuf::from(
                r"C:\Program Files\SharedVendor\OtherApp\shared.dll",
            )),
            size_bytes: 512,
            evidence: vec![trace_ev.clone()],
            confidence: Default::default(),
            data_nature: Default::default(),
        };
        assert!(!evaluate_item(&shared_other, &ctx).allowed);

        // 3) 自有安装目录下的普通程序文件带有 TracedInstall -> High + ProgramResidue + default_checked
        let own_file = LeftoverItem {
            id: "own".into(),
            kind: LeftoverKind::File,
            location: LeftoverLocation::Path(PathBuf::from(
                r"C:\Program Files\SharedVendor\MyTracedApp\mytraced.exe",
            )),
            size_bytes: 4096,
            evidence: vec![trace_ev],
            confidence: Default::default(),
            data_nature: Default::default(),
        };
        let v_own = evaluate_item(&own_file, &ctx);
        assert!(v_own.allowed, "{:?}", v_own.reasons);
        assert_eq!(v_own.confidence, Confidence::High);
        assert!(v_own.default_checked);
    }
}
