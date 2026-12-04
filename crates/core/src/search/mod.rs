//! 高性能多音字拼音与模糊打分搜索引擎（与 UI 无关）。
//!
//! 本模块在构建 [`SearchIndex`] 时为每条 [`InstalledApp`] 预计算小写字段、紧凑字段、
//! 英文词首缩写、`nucleo-matcher` UTF-32 文本、主可执行文件名以及字母位图预筛掩码，
//! 在每次输入检索时按固定优先级分层打分：
//!
//! 1. [`SCORE_EXACT_PREFIX`]：名称精确前缀命中
//! 2. [`SCORE_PINYIN_INITIALS_FULL`]：名称拼音首字母连续完整/前缀命中（支持多音字与中英混排，如 `qqyy`/`qqyl` → `QQ音乐`、`cj` → `长江`、`wx` → `微信`）
//! 3. [`SCORE_PINYIN_FULL`]：名称全拼连续或组合命中（如 `weixin` → `微信`、`dingding` → `钉钉`）
//! 4. [`SCORE_NAME_FUZZY`]：名称子串、英文词首缩写（`vsc`）、中段拼音首字母及 `nucleo-matcher` 模糊打分（`vscode`/`studio`）
//! 5. [`SCORE_EXE_OR_KEY_MATCH`]：主 `.exe` 文件名或注册表 `key_name` 命中
//! 6. [`SCORE_PUBLISHER_MATCH`]：发布者命中（含英文、全拼、简拼与模糊，权重低于名称命中）

use std::cmp::Reverse;
use std::path::Path;
use std::sync::{LazyLock, Mutex};

use ib_pinyin::{
    matcher::PinyinMatcher,
    pinyin::{PinyinData, PinyinNotation},
};
use nucleo_matcher::pattern::{Atom, AtomKind, CaseMatching, Normalization};
use nucleo_matcher::{Config, Matcher, Utf32String};

use crate::model::InstalledApp;
use crate::uninstall::{expand_env, split_command};

/// 名称精确前缀命中基础分（最高优先级）。
pub const SCORE_EXACT_PREFIX: u32 = 600_000;
/// 名称拼音首字母连续完整/前缀命中基础分（支持多音字与中英混排）。
pub const SCORE_PINYIN_INITIALS_FULL: u32 = 500_000;
/// 名称全拼连续或组合命中基础分。
pub const SCORE_PINYIN_FULL: u32 = 400_000;
/// 名称子串、首字母缩写及 `nucleo-matcher` 模糊打分基础分。
pub const SCORE_NAME_FUZZY: u32 = 300_000;
/// 主可执行文件名或注册表 `key_name` 命中基础分。
pub const SCORE_EXE_OR_KEY_MATCH: u32 = 200_000;
/// 发布者名称（含拼音/简拼/模糊）命中基础分。
pub const SCORE_PUBLISHER_MATCH: u32 = 100_000;

/// 同一层级内部允许的最大附加加分（严格小于各层 `100_000` 的间距，确保层级顺序永不倒挂）。
const MAX_TIER_BONUS: u32 = 89_999;

/// 全局共享拼音词表（仅初始化 `Ascii` 与 `AsciiFirstLetter`，约 11.8 KiB）。
static PINYIN_DATA: LazyLock<PinyinData> =
    LazyLock::new(|| PinyinData::new(PinyinNotation::Ascii | PinyinNotation::AsciiFirstLetter));

/// 系统宿主程序名（全小写）：不作为软件主 `.exe` 检索词，避免大面积误匹配。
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
    "arpproducticon.exe",
    "explorer.exe",
    "control.exe",
    "conhost.exe",
    "sdbinst.exe",
];

/// 单条搜索命中结果。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SearchHit {
    /// 对应原始 `apps` 切片的下标。
    pub index: usize,
    /// 相关度总分（越大越靠前；空查询统一为 `0`）。
    pub score: u32,
}

/// 字段预筛位掩码（`0..26` 为 `'a'..='z'`，`26..36` 为 `'0'..='9'`）。
#[derive(Debug, Clone, Copy, Default)]
struct FieldMasks {
    /// 字面 ASCII 字母数字 + 汉字拼音首字母集合。
    initials: u64,
    /// 字面 ASCII 字母数字 + 汉字全部拼音包含的字母集合。
    letters: u64,
    /// 是否包含非 ASCII 字符。
    has_non_ascii: bool,
    /// 是否可安全使用 ASCII 字母数字位图预筛（存在非拼音表覆盖的 Unicode 字母数字时置为 `false`）。
    can_use_mask: bool,
}

impl FieldMasks {
    #[inline]
    fn maybe_initials_match(self, query_mask: u64) -> bool {
        !self.can_use_mask || (self.initials & query_mask) == query_mask
    }

    #[inline]
    fn maybe_letters_match(self, query_mask: u64) -> bool {
        !self.can_use_mask || (self.letters & query_mask) == query_mask
    }
}

/// 单条已安装程序在索引中的预构建检索数据。
#[derive(Debug)]
struct SearchEntry {
    name_lower: String,
    name_compact: String,
    name_acronym: String,
    name_utf32: Utf32String,
    name_masks: FieldMasks,

    pub_lower: String,
    pub_compact: String,
    pub_acronym: String,
    pub_utf32: Utf32String,
    pub_masks: FieldMasks,

    exe_names: Vec<String>,
    exe_stems: Vec<String>,
    exe_utf32: Vec<Utf32String>,
    exe_stem_utf32: Vec<Utf32String>,
    exe_masks: Vec<FieldMasks>,
    exe_stem_masks: Vec<FieldMasks>,

    key_lower: String,
    key_utf32: Utf32String,
    key_masks: FieldMasks,

    pkg_lower: String,
    pkg_utf32: Utf32String,
    pkg_masks: FieldMasks,
}

impl SearchEntry {
    fn from_app(app: &InstalledApp) -> Self {
        let display_name = app.display_name().trim();
        let name_lower = display_name.to_lowercase();
        let name_compact = compact_text(display_name);
        let name_acronym = extract_acronym(display_name);
        let name_utf32 = Utf32String::from(display_name);
        let name_masks = build_field_masks(display_name);

        let publisher = app.publisher.trim();
        let pub_lower = publisher.to_lowercase();
        let pub_compact = compact_text(publisher);
        let pub_acronym = extract_acronym(publisher);
        let pub_utf32 = Utf32String::from(publisher);
        let pub_masks = build_field_masks(publisher);

        let exe_names = extract_exe_names(app);
        let mut exe_stems = Vec::with_capacity(exe_names.len());
        let mut exe_utf32 = Vec::with_capacity(exe_names.len());
        let mut exe_stem_utf32 = Vec::with_capacity(exe_names.len());
        let mut exe_masks = Vec::with_capacity(exe_names.len());
        let mut exe_stem_masks = Vec::with_capacity(exe_names.len());
        for exe in &exe_names {
            let stem = exe.strip_suffix(".exe").unwrap_or(exe.as_str()).to_owned();
            exe_utf32.push(Utf32String::from(exe.as_str()));
            exe_stem_utf32.push(Utf32String::from(stem.as_str()));
            exe_masks.push(build_field_masks(exe));
            exe_stem_masks.push(build_field_masks(&stem));
            exe_stems.push(stem);
        }

        let key_trimmed = app.key_name.trim();
        let key_lower = key_trimmed.to_lowercase();
        let key_utf32 = Utf32String::from(key_trimmed);
        let key_masks = build_field_masks(key_trimmed);

        let pkg_trimmed = app.package_id.trim();
        let pkg_lower = pkg_trimmed.to_lowercase();
        let pkg_utf32 = Utf32String::from(pkg_trimmed);
        let pkg_masks = build_field_masks(pkg_trimmed);

        Self {
            name_lower,
            name_compact,
            name_acronym,
            name_utf32,
            name_masks,
            pub_lower,
            pub_compact,
            pub_acronym,
            pub_utf32,
            pub_masks,
            exe_names,
            exe_stems,
            exe_utf32,
            exe_stem_utf32,
            exe_masks,
            exe_stem_masks,
            key_lower,
            key_utf32,
            key_masks,
            pkg_lower,
            pkg_utf32,
            pkg_masks,
        }
    }
}

/// 面向已安装程序列表的内存预构建搜索引擎。
///
/// 构建时一次性预计算全部检索字段；每次 [`SearchIndex::search`] 调用不修改索引主体，
/// 并通过内置复用的 [`Matcher`] 缓冲区避免重复分配 135KB 模糊匹配工作区。
pub struct SearchIndex {
    entries: Vec<SearchEntry>,
    matcher: Mutex<Matcher>,
}

impl Default for SearchIndex {
    fn default() -> Self {
        Self::new(&[])
    }
}

impl std::fmt::Debug for SearchIndex {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SearchIndex")
            .field("len", &self.entries.len())
            .finish_non_exhaustive()
    }
}

impl SearchIndex {
    /// 基于当前已安装程序切片预构建搜索索引。
    pub fn new(apps: &[InstalledApp]) -> Self {
        // 提前触发全局拼音词表初始化，避免把首次建表耗时算进第一次按键检索中。
        let _ = &*PINYIN_DATA;
        let entries = apps.iter().map(SearchEntry::from_app).collect();
        Self {
            entries,
            matcher: Mutex::new(Matcher::new(Config::DEFAULT)),
        }
    }

    /// 索引中条目总数。
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    /// 索引是否为空。
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// 执行检索并返回 `(原始下标, 分数)` 列表：
    /// - 空查询（`query.trim().is_empty()`）返回全部 `(0..len, 0)`，保持原始顺序；
    /// - 非空查询仅返回命中条目，按 `score` 降序排列，分数相同时保持原始下标升序。
    pub fn search(&self, query: &str) -> Vec<(usize, u32)> {
        let trimmed = query.trim();
        if trimmed.is_empty() {
            return (0..self.entries.len()).map(|i| (i, 0)).collect();
        }

        let ctx = QueryContext::new(trimmed);
        let mut matcher = self
            .matcher
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());

        let mut hits: Vec<(usize, u32)> = Vec::new();
        for (idx, entry) in self.entries.iter().enumerate() {
            if let Some(score) = score_entry(entry, &ctx, &mut matcher) {
                hits.push((idx, score));
            }
        }

        hits.sort_unstable_by_key(|&(idx, score)| (Reverse(score), idx));
        hits
    }

    /// 与 [`Self::search`] 相同，但返回具名 [`SearchHit`] 结构体列表。
    pub fn search_hits(&self, query: &str) -> Vec<SearchHit> {
        self.search(query)
            .into_iter()
            .map(|(index, score)| SearchHit { index, score })
            .collect()
    }
}

/// 单次查询解析后的共享匹配器与预处理文本。
struct QueryContext<'a> {
    lower: String,
    compact: String,
    alnum_mask: u64,
    has_non_ascii: bool,
    fuzzy_atom: Atom,
    pinyin: Option<PinyinQueryMatchers<'a>>,
    tokens: Vec<TokenQuery<'a>>,
}

struct PinyinQueryMatchers<'a> {
    initials: PinyinMatcher<'a>,
    full: PinyinMatcher<'a>,
    mixed: PinyinMatcher<'a>,
    partial: PinyinMatcher<'a>,
}

struct TokenQuery<'a> {
    lower: String,
    compact: String,
    alnum_mask: u64,
    has_non_ascii: bool,
    fuzzy_atom: Atom,
    pinyin: Option<PinyinMatcher<'a>>,
}

impl<'a> QueryContext<'a> {
    fn new(raw_trimmed: &'a str) -> Self {
        let lower = raw_trimmed.to_lowercase();
        let compact = compact_text(raw_trimmed);
        let alnum_mask = build_query_alnum_mask(&lower);
        let has_ascii_alpha = lower.bytes().any(|b| b.is_ascii_alphabetic());
        let has_non_ascii = !lower.is_ascii();
        let fuzzy_atom = Atom::new(
            raw_trimmed,
            CaseMatching::Ignore,
            Normalization::Smart,
            AtomKind::Fuzzy,
            false,
        );

        let tokens = if raw_trimmed.split_whitespace().count() > 1 {
            raw_trimmed
                .split_whitespace()
                .map(|tok| {
                    let tok_lower = tok.to_lowercase();
                    let tok_compact = compact_text(tok);
                    let tok_mask = build_query_alnum_mask(&tok_lower);
                    let tok_alpha = tok_lower.bytes().any(|b| b.is_ascii_alphabetic());
                    let tok_non_ascii = !tok_lower.is_ascii();
                    let tok_atom = Atom::new(
                        tok,
                        CaseMatching::Ignore,
                        Normalization::Smart,
                        AtomKind::Fuzzy,
                        false,
                    );
                    let tok_pinyin = if tok_alpha {
                        Some(
                            PinyinMatcher::builder(tok)
                                .pinyin_data(&PINYIN_DATA)
                                .pinyin_notations(
                                    PinyinNotation::Ascii | PinyinNotation::AsciiFirstLetter,
                                )
                                .case_insensitive(true)
                                .pinyin_case_insensitive(true)
                                .is_pattern_partial(true)
                                .build(),
                        )
                    } else {
                        None
                    };
                    TokenQuery {
                        lower: tok_lower,
                        compact: tok_compact,
                        alnum_mask: tok_mask,
                        has_non_ascii: tok_non_ascii,
                        fuzzy_atom: tok_atom,
                        pinyin: tok_pinyin,
                    }
                })
                .collect()
        } else {
            Vec::new()
        };

        // 用 raw_trimmed 传给 PinyinMatcher::builder，并开启 pinyin_case_insensitive(true)
        // 和 case_insensitive(true)，这样既不引入任何生命周期自引用，也能完全忽略大小写。
        let pinyin = if has_ascii_alpha {
            let data = &*PINYIN_DATA;
            Some(PinyinQueryMatchers {
                initials: PinyinMatcher::builder(raw_trimmed)
                    .pinyin_data(data)
                    .pinyin_notations(PinyinNotation::AsciiFirstLetter)
                    .case_insensitive(true)
                    .pinyin_case_insensitive(true)
                    .is_pattern_partial(false)
                    .build(),
                full: PinyinMatcher::builder(raw_trimmed)
                    .pinyin_data(data)
                    .pinyin_notations(PinyinNotation::Ascii)
                    .case_insensitive(true)
                    .pinyin_case_insensitive(true)
                    .is_pattern_partial(false)
                    .build(),
                mixed: PinyinMatcher::builder(raw_trimmed)
                    .pinyin_data(data)
                    .pinyin_notations(PinyinNotation::Ascii | PinyinNotation::AsciiFirstLetter)
                    .case_insensitive(true)
                    .pinyin_case_insensitive(true)
                    .is_pattern_partial(false)
                    .build(),
                partial: PinyinMatcher::builder(raw_trimmed)
                    .pinyin_data(data)
                    .pinyin_notations(PinyinNotation::Ascii | PinyinNotation::AsciiFirstLetter)
                    .case_insensitive(true)
                    .pinyin_case_insensitive(true)
                    .is_pattern_partial(true)
                    .build(),
            })
        } else {
            None
        };

        Self {
            lower,
            compact,
            alnum_mask,
            has_non_ascii,
            fuzzy_atom,
            pinyin,
            tokens,
        }
    }
}

fn score_entry(entry: &SearchEntry, ctx: &QueryContext<'_>, matcher: &mut Matcher) -> Option<u32> {
    // 1. 名称精确前缀命中（最高优先级）
    if let Some(score) = score_name_exact_prefix(entry, ctx) {
        return Some(score);
    }

    // 2. 名称拼音首字母连续完整/前缀命中（要求包含非 ASCII 汉字，且实际匹配段含汉字）
    if let Some(score) = score_name_pinyin_initials_prefix(entry, ctx) {
        return Some(score);
    }

    // 3. 名称全拼连续/组合命中
    if let Some(score) = score_name_pinyin_full(entry, ctx) {
        return Some(score);
    }

    // 4. 名称模糊 / 子串 / 首字母缩写 / 中段拼音首字母 / nucleo-matcher
    if let Some(score) = score_name_fuzzy(entry, ctx, matcher) {
        return Some(score);
    }

    // 5. 主 exe 文件名或 key_name 命中
    if let Some(score) = score_exe_or_key(entry, ctx, matcher) {
        return Some(score);
    }

    // 6. 发布者命中（最低优先级）
    if let Some(score) = score_publisher(entry, ctx, matcher) {
        return Some(score);
    }

    // 7. 多词跨字段组合命中（如 "microsoft code"）
    if !ctx.tokens.is_empty() {
        return score_multi_token_cross_field(entry, ctx, matcher);
    }

    None
}

fn score_name_exact_prefix(entry: &SearchEntry, ctx: &QueryContext<'_>) -> Option<u32> {
    if entry.name_lower.is_empty() {
        return None;
    }
    if entry.name_lower == ctx.lower {
        return Some(SCORE_EXACT_PREFIX + 60_000);
    }
    if entry.name_lower.starts_with(&ctx.lower) {
        let bonus = 25_000 + coverage_bonus(ctx.lower.len(), entry.name_lower.len(), 25_000);
        return Some(SCORE_EXACT_PREFIX + bonus.min(MAX_TIER_BONUS));
    }
    if !ctx.compact.is_empty() && entry.name_compact.starts_with(&ctx.compact) {
        let bonus = 5_000 + coverage_bonus(ctx.compact.len(), entry.name_compact.len(), 15_000);
        return Some(SCORE_EXACT_PREFIX + bonus.min(MAX_TIER_BONUS));
    }
    None
}

fn score_name_pinyin_initials_prefix(entry: &SearchEntry, ctx: &QueryContext<'_>) -> Option<u32> {
    let py = ctx.pinyin.as_ref()?;
    if !entry.name_masks.has_non_ascii || !entry.name_masks.maybe_initials_match(ctx.alnum_mask) {
        return None;
    }

    if let Some(m) = py.initials.test(&entry.name_lower)
        && !entry.name_lower[m.start()..m.end()].is_ascii()
    {
        if m.end() == entry.name_lower.len() {
            return Some(SCORE_PINYIN_INITIALS_FULL + 60_000);
        }
        let bonus = 25_000 + coverage_bonus(m.end(), entry.name_lower.len(), 20_000);
        return Some(SCORE_PINYIN_INITIALS_FULL + bonus.min(MAX_TIER_BONUS));
    }

    if entry.name_compact != entry.name_lower
        && let Some(m) = py.initials.test(&entry.name_compact)
        && !entry.name_compact[m.start()..m.end()].is_ascii()
    {
        if m.end() == entry.name_compact.len() {
            return Some(SCORE_PINYIN_INITIALS_FULL + 50_000);
        }
        let bonus = 15_000 + coverage_bonus(m.end(), entry.name_compact.len(), 15_000);
        return Some(SCORE_PINYIN_INITIALS_FULL + bonus.min(MAX_TIER_BONUS));
    }

    None
}

fn score_name_pinyin_full(entry: &SearchEntry, ctx: &QueryContext<'_>) -> Option<u32> {
    let py = ctx.pinyin.as_ref()?;
    if !entry.name_masks.has_non_ascii || !entry.name_masks.maybe_letters_match(ctx.alnum_mask) {
        return None;
    }

    // 1) 完整全拼（优先：从头覆盖全名 > 前缀 > 中段）
    if let Some(m) = py.full.test(&entry.name_lower)
        && !entry.name_lower[m.start()..m.end()].is_ascii()
    {
        if m.end() == entry.name_lower.len() {
            return Some(SCORE_PINYIN_FULL + 65_000);
        }
        let bonus = 50_000 + coverage_bonus(m.end(), entry.name_lower.len(), 10_000);
        return Some(SCORE_PINYIN_FULL + bonus.min(MAX_TIER_BONUS));
    }
    if entry.name_compact != entry.name_lower
        && let Some(m) = py.full.test(&entry.name_compact)
        && !entry.name_compact[m.start()..m.end()].is_ascii()
    {
        if m.end() == entry.name_compact.len() {
            return Some(SCORE_PINYIN_FULL + 60_000);
        }
        let bonus = 45_000 + coverage_bonus(m.end(), entry.name_compact.len(), 10_000);
        return Some(SCORE_PINYIN_FULL + bonus.min(MAX_TIER_BONUS));
    }
    if let Some(m) = py.full.find(&entry.name_lower)
        && !entry.name_lower[m.start()..m.end()].is_ascii()
    {
        let bonus = 35_000 + coverage_bonus(m.end() - m.start(), entry.name_lower.len(), 8_000);
        return Some(SCORE_PINYIN_FULL + bonus.min(MAX_TIER_BONUS));
    }

    // 2) 全拼 + 首字母混合（如 weix / wxin -> 微信）
    if let Some(m) = py.mixed.test(&entry.name_lower)
        && !entry.name_lower[m.start()..m.end()].is_ascii()
    {
        let bonus = 25_000 + coverage_bonus(m.end(), entry.name_lower.len(), 8_000);
        return Some(SCORE_PINYIN_FULL + bonus.min(MAX_TIER_BONUS));
    }
    if let Some(m) = py.mixed.find(&entry.name_lower)
        && !entry.name_lower[m.start()..m.end()].is_ascii()
    {
        let bonus = 18_000 + coverage_bonus(m.end() - m.start(), entry.name_lower.len(), 6_000);
        return Some(SCORE_PINYIN_FULL + bonus.min(MAX_TIER_BONUS));
    }

    // 3) 末尾未打完的半截全拼（如 weixi -> 微信、qqyiny -> QQ音乐）
    if let Some(m) = py.partial.test(&entry.name_lower)
        && !entry.name_lower[m.start()..m.end()].is_ascii()
    {
        let bonus = 10_000 + coverage_bonus(m.end(), entry.name_lower.len(), 6_000);
        return Some(SCORE_PINYIN_FULL + bonus.min(MAX_TIER_BONUS));
    }
    if let Some(m) = py.partial.find(&entry.name_lower)
        && !entry.name_lower[m.start()..m.end()].is_ascii()
    {
        let bonus = 3_000 + coverage_bonus(m.end() - m.start(), entry.name_lower.len(), 5_000);
        return Some(SCORE_PINYIN_FULL + bonus.min(MAX_TIER_BONUS));
    }

    None
}

fn score_name_fuzzy(
    entry: &SearchEntry,
    ctx: &QueryContext<'_>,
    matcher: &mut Matcher,
) -> Option<u32> {
    if entry.name_lower.is_empty() {
        return None;
    }

    // 快速位图过滤：纯 ASCII 英文查询先看是否具备必需字母数字
    if !ctx.has_non_ascii && !entry.name_masks.maybe_letters_match(ctx.alnum_mask) {
        return None;
    }

    // 1) 英文词首缩写精确命中（如 "vsc" == acronym("Visual Studio Code")）
    if !ctx.compact.is_empty()
        && !entry.name_acronym.is_empty()
        && entry.name_acronym == ctx.compact
    {
        return Some(SCORE_NAME_FUZZY + 75_000);
    }

    // 2) 名称连续子串命中（如 "studio" in "Visual Studio Code"）
    if entry.name_lower.contains(&ctx.lower) {
        let bonus = 60_000 + coverage_bonus(ctx.lower.len(), entry.name_lower.len(), 10_000);
        return Some(SCORE_NAME_FUZZY + bonus.min(MAX_TIER_BONUS));
    }

    // 3) 名称中段连续拼音首字母命中（如 "yy" -> "QQ音乐", "hy" -> "腾讯会议"）
    if entry.name_masks.has_non_ascii
        && entry.name_masks.maybe_initials_match(ctx.alnum_mask)
        && let Some(py) = ctx.pinyin.as_ref()
    {
        if let Some(m) = py.initials.find(&entry.name_lower)
            && !entry.name_lower[m.start()..m.end()].is_ascii()
        {
            let bonus = 54_000 + coverage_bonus(m.end() - m.start(), entry.name_lower.len(), 5_000);
            return Some(SCORE_NAME_FUZZY + bonus.min(MAX_TIER_BONUS));
        }
        if entry.name_compact != entry.name_lower
            && let Some(m) = py.initials.find(&entry.name_compact)
            && !entry.name_compact[m.start()..m.end()].is_ascii()
        {
            let bonus =
                52_000 + coverage_bonus(m.end() - m.start(), entry.name_compact.len(), 5_000);
            return Some(SCORE_NAME_FUZZY + bonus.min(MAX_TIER_BONUS));
        }
    }

    // 4) 英文词首缩写前缀或连续缩写子串（如 "vsc" in "Microsoft Visual Studio Code" -> "mvsc"）
    if ctx.compact.len() >= 2 && !entry.name_acronym.is_empty() {
        if entry.name_acronym.starts_with(&ctx.compact) {
            return Some(SCORE_NAME_FUZZY + 48_000);
        }
        if entry.name_acronym.contains(&ctx.compact) {
            return Some(SCORE_NAME_FUZZY + 42_000);
        }
    }

    // 5) 紧凑名称（去空格与标点）子串命中
    if !ctx.compact.is_empty() && entry.name_compact.contains(&ctx.compact) {
        let bonus = 35_000 + coverage_bonus(ctx.compact.len(), entry.name_compact.len(), 5_000);
        return Some(SCORE_NAME_FUZZY + bonus.min(MAX_TIER_BONUS));
    }

    // 6) nucleo-matcher 模糊匹配（如 "vscode" -> "Visual Studio Code"）
    if (!ctx.has_non_ascii || entry.name_masks.has_non_ascii)
        && let Some(raw_score) = ctx.fuzzy_atom.score(entry.name_utf32.slice(..), matcher)
    {
        let bonus = (u32::from(raw_score) * 10).min(30_000);
        return Some(SCORE_NAME_FUZZY + bonus);
    }

    // 7) 多词全名内分散命中（如 "code visual" 或 "qq yy" 全部词命中 name）
    if !ctx.tokens.is_empty() && all_tokens_match_name(entry, &ctx.tokens, matcher) {
        return Some(SCORE_NAME_FUZZY + 5_000);
    }

    None
}

fn score_exe_or_key(
    entry: &SearchEntry,
    ctx: &QueryContext<'_>,
    matcher: &mut Matcher,
) -> Option<u32> {
    let mut best: Option<u32> = None;
    let query_has_dot = ctx.lower.contains('.');

    for (i, exe) in entry.exe_names.iter().enumerate() {
        let stem = &entry.exe_stems[i];
        let (target_str, target_utf32, mask) = if query_has_dot {
            (exe.as_str(), &entry.exe_utf32[i], entry.exe_masks[i])
        } else {
            (
                stem.as_str(),
                &entry.exe_stem_utf32[i],
                entry.exe_stem_masks[i],
            )
        };
        if !ctx.has_non_ascii && !mask.maybe_letters_match(ctx.alnum_mask) {
            continue;
        }
        let s = if exe == &ctx.lower || stem == &ctx.lower {
            SCORE_EXE_OR_KEY_MATCH + 60_000
        } else if exe.starts_with(&ctx.lower) || stem.starts_with(&ctx.lower) {
            SCORE_EXE_OR_KEY_MATCH
                + 40_000
                + coverage_bonus(ctx.lower.len(), target_str.len(), 10_000)
        } else if target_str.contains(&ctx.lower) {
            SCORE_EXE_OR_KEY_MATCH
                + 20_000
                + coverage_bonus(ctx.lower.len(), target_str.len(), 10_000)
        } else if let Some(raw_score) = ctx.fuzzy_atom.score(target_utf32.slice(..), matcher) {
            SCORE_EXE_OR_KEY_MATCH + (u32::from(raw_score) * 10).min(19_999)
        } else {
            continue;
        };
        best = Some(best.map_or(s, |prev| prev.max(s)));
    }

    for (field_lower, field_utf32, field_masks) in [
        (&entry.key_lower, &entry.key_utf32, entry.key_masks),
        (&entry.pkg_lower, &entry.pkg_utf32, entry.pkg_masks),
    ] {
        if !field_lower.is_empty()
            && (ctx.has_non_ascii || field_masks.maybe_letters_match(ctx.alnum_mask))
        {
            let s = if field_lower == &ctx.lower {
                Some(SCORE_EXE_OR_KEY_MATCH + 55_000)
            } else if field_lower.starts_with(&ctx.lower) {
                Some(
                    SCORE_EXE_OR_KEY_MATCH
                        + 35_000
                        + coverage_bonus(ctx.lower.len(), field_lower.len(), 10_000),
                )
            } else if field_lower.contains(&ctx.lower) {
                Some(
                    SCORE_EXE_OR_KEY_MATCH
                        + 18_000
                        + coverage_bonus(ctx.lower.len(), field_lower.len(), 8_000),
                )
            } else if (!ctx.has_non_ascii || field_masks.has_non_ascii)
                && let Some(raw_score) = ctx.fuzzy_atom.score(field_utf32.slice(..), matcher)
            {
                Some(SCORE_EXE_OR_KEY_MATCH + (u32::from(raw_score) * 10).min(17_999))
            } else {
                None
            };
            if let Some(score) = s {
                best = Some(best.map_or(score, |prev| prev.max(score)));
            }
        }
    }

    best
}

fn score_publisher(
    entry: &SearchEntry,
    ctx: &QueryContext<'_>,
    matcher: &mut Matcher,
) -> Option<u32> {
    if entry.pub_lower.is_empty() {
        return None;
    }

    if !ctx.has_non_ascii && !entry.pub_masks.maybe_letters_match(ctx.alnum_mask) {
        return None;
    }

    if entry.pub_lower == ctx.lower {
        return Some(SCORE_PUBLISHER_MATCH + 70_000);
    }
    if entry.pub_lower.starts_with(&ctx.lower) {
        let bonus = 55_000 + coverage_bonus(ctx.lower.len(), entry.pub_lower.len(), 10_000);
        return Some(SCORE_PUBLISHER_MATCH + bonus.min(MAX_TIER_BONUS));
    }
    if !ctx.compact.is_empty() && entry.pub_compact.starts_with(&ctx.compact) {
        let bonus = 50_000 + coverage_bonus(ctx.compact.len(), entry.pub_compact.len(), 8_000);
        return Some(SCORE_PUBLISHER_MATCH + bonus.min(MAX_TIER_BONUS));
    }

    // 发布者拼音简拼 / 全拼 / 模糊
    if entry.pub_masks.has_non_ascii
        && entry.pub_masks.maybe_letters_match(ctx.alnum_mask)
        && let Some(py) = ctx.pinyin.as_ref()
    {
        if entry.pub_masks.maybe_initials_match(ctx.alnum_mask) {
            if let Some(m) = py.initials.test(&entry.pub_lower)
                && !entry.pub_lower[m.start()..m.end()].is_ascii()
            {
                return Some(SCORE_PUBLISHER_MATCH + 45_000);
            }
            if let Some(m) = py.initials.find(&entry.pub_lower)
                && !entry.pub_lower[m.start()..m.end()].is_ascii()
            {
                return Some(SCORE_PUBLISHER_MATCH + 30_000);
            }
        }
        if let Some(m) = py.full.test(&entry.pub_lower)
            && !entry.pub_lower[m.start()..m.end()].is_ascii()
        {
            return Some(SCORE_PUBLISHER_MATCH + 40_000);
        }
        if let Some(m) = py.mixed.find(&entry.pub_lower)
            && !entry.pub_lower[m.start()..m.end()].is_ascii()
        {
            return Some(SCORE_PUBLISHER_MATCH + 35_000);
        }
        if let Some(m) = py.partial.find(&entry.pub_lower)
            && !entry.pub_lower[m.start()..m.end()].is_ascii()
        {
            return Some(SCORE_PUBLISHER_MATCH + 28_000);
        }
    }

    if entry.pub_lower.contains(&ctx.lower) {
        let bonus = 22_000 + coverage_bonus(ctx.lower.len(), entry.pub_lower.len(), 5_000);
        return Some(SCORE_PUBLISHER_MATCH + bonus.min(MAX_TIER_BONUS));
    }

    if ctx.compact.len() >= 2
        && !entry.pub_acronym.is_empty()
        && (entry.pub_acronym == ctx.compact || entry.pub_acronym.starts_with(&ctx.compact))
    {
        return Some(SCORE_PUBLISHER_MATCH + 20_000);
    }

    if (!ctx.has_non_ascii || entry.pub_masks.has_non_ascii)
        && let Some(raw_score) = ctx.fuzzy_atom.score(entry.pub_utf32.slice(..), matcher)
    {
        return Some(SCORE_PUBLISHER_MATCH + (u32::from(raw_score) * 10).min(19_999));
    }

    None
}

fn all_tokens_match_name(
    entry: &SearchEntry,
    tokens: &[TokenQuery<'_>],
    matcher: &mut Matcher,
) -> bool {
    tokens
        .iter()
        .all(|tok| token_matches_name(entry, tok, matcher))
}

fn token_matches_name(entry: &SearchEntry, tok: &TokenQuery<'_>, matcher: &mut Matcher) -> bool {
    if !tok.has_non_ascii && !entry.name_masks.maybe_letters_match(tok.alnum_mask) {
        return false;
    }
    if entry.name_lower.contains(&tok.lower)
        || (!tok.compact.is_empty() && entry.name_compact.contains(&tok.compact))
        || (tok.compact.len() >= 2 && entry.name_acronym.contains(&tok.compact))
    {
        return true;
    }
    if entry.name_masks.has_non_ascii
        && let Some(py) = tok.pinyin.as_ref()
    {
        if let Some(m) = py.find(&entry.name_lower)
            && !entry.name_lower[m.start()..m.end()].is_ascii()
        {
            return true;
        }
        if entry.name_compact != entry.name_lower
            && let Some(m) = py.find(&entry.name_compact)
            && !entry.name_compact[m.start()..m.end()].is_ascii()
        {
            return true;
        }
    }
    (!tok.has_non_ascii || entry.name_masks.has_non_ascii)
        && tok
            .fuzzy_atom
            .score(entry.name_utf32.slice(..), matcher)
            .is_some()
}

fn score_multi_token_cross_field(
    entry: &SearchEntry,
    ctx: &QueryContext<'_>,
    matcher: &mut Matcher,
) -> Option<u32> {
    let all_hit = ctx.tokens.iter().all(|tok| {
        token_matches_name(entry, tok, matcher)
            || entry.exe_names.iter().enumerate().any(|(i, exe)| {
                let (target_str, target_utf32, mask) = if tok.lower.contains('.') {
                    (exe.as_str(), &entry.exe_utf32[i], entry.exe_masks[i])
                } else {
                    (
                        entry.exe_stems[i].as_str(),
                        &entry.exe_stem_utf32[i],
                        entry.exe_stem_masks[i],
                    )
                };
                (tok.has_non_ascii || mask.maybe_letters_match(tok.alnum_mask))
                    && (target_str.contains(&tok.lower)
                        || tok
                            .fuzzy_atom
                            .score(target_utf32.slice(..), matcher)
                            .is_some())
            })
            || (!entry.key_lower.is_empty()
                && (tok.has_non_ascii || entry.key_masks.maybe_letters_match(tok.alnum_mask))
                && (entry.key_lower.contains(&tok.lower)
                    || tok
                        .fuzzy_atom
                        .score(entry.key_utf32.slice(..), matcher)
                        .is_some()))
            || (!entry.pkg_lower.is_empty()
                && (tok.has_non_ascii || entry.pkg_masks.maybe_letters_match(tok.alnum_mask))
                && (entry.pkg_lower.contains(&tok.lower)
                    || tok
                        .fuzzy_atom
                        .score(entry.pkg_utf32.slice(..), matcher)
                        .is_some()))
            || (!entry.pub_lower.is_empty()
                && (tok.has_non_ascii || entry.pub_masks.maybe_letters_match(tok.alnum_mask))
                && (entry.pub_lower.contains(&tok.lower)
                    || tok
                        .fuzzy_atom
                        .score(entry.pub_utf32.slice(..), matcher)
                        .is_some()))
    });

    if all_hit {
        Some(SCORE_PUBLISHER_MATCH + 5_000)
    } else {
        None
    }
}

#[inline]
fn coverage_bonus(matched_len: usize, total_len: usize, max_bonus: u32) -> u32 {
    if total_len == 0 || matched_len == 0 {
        return 0;
    }
    let ratio = (matched_len.min(total_len) as u64 * u64::from(max_bonus)) / (total_len as u64);
    ratio as u32
}

fn compact_text(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for ch in input.chars() {
        if is_compact_separator(ch) {
            continue;
        }
        for lc in ch.to_lowercase() {
            out.push(lc);
        }
    }
    out
}

#[inline]
fn is_compact_separator(ch: char) -> bool {
    ch.is_whitespace()
        || matches!(
            ch,
            '-' | '_'
                | '.'
                | ','
                | '('
                | ')'
                | '['
                | ']'
                | '{'
                | '}'
                | '/'
                | '\\'
                | ':'
                | ';'
                | '（'
                | '）'
                | '【'
                | '】'
                | '·'
                | '—'
        )
}

fn extract_acronym(input: &str) -> String {
    let mut out = String::new();
    let mut prev: Option<char> = None;
    for ch in input.chars() {
        if ch.is_ascii_alphanumeric() {
            let is_word_start = prev.is_none_or(|p| !p.is_ascii_alphanumeric());
            let is_camel_start =
                ch.is_ascii_uppercase() && prev.is_some_and(|p| p.is_ascii_lowercase());
            let is_digit_alpha =
                ch.is_ascii_alphabetic() && prev.is_some_and(|p| p.is_ascii_digit());
            if is_word_start || is_camel_start || is_digit_alpha {
                out.push(ch.to_ascii_lowercase());
            }
        }
        prev = Some(ch);
    }
    out
}

#[inline]
fn ascii_alnum_bit(b: u8) -> Option<u64> {
    if b.is_ascii_lowercase() {
        Some(1u64 << (b - b'a'))
    } else if b.is_ascii_uppercase() {
        Some(1u64 << (b - b'A'))
    } else if b.is_ascii_digit() {
        Some(1u64 << (26 + (b - b'0')))
    } else {
        None
    }
}

fn build_query_alnum_mask(lower: &str) -> u64 {
    let mut mask = 0u64;
    for b in lower.bytes() {
        if let Some(bit) = ascii_alnum_bit(b) {
            mask |= bit;
        }
    }
    mask
}

fn build_field_masks(text: &str) -> FieldMasks {
    let mut masks = FieldMasks {
        initials: 0,
        letters: 0,
        has_non_ascii: false,
        can_use_mask: true,
    };

    for ch in text.chars() {
        if ch.is_ascii() {
            if let Some(bit) = ascii_alnum_bit(ch as u8) {
                masks.initials |= bit;
                masks.letters |= bit;
            }
            continue;
        }

        masks.has_non_ascii = true;
        let mut found_pinyin = false;
        PINYIN_DATA.get_pinyins_and_for_each(ch, |py| {
            found_pinyin = true;
            if let Some(ascii_py) = py.notation(PinyinNotation::Ascii) {
                for (i, b) in ascii_py.bytes().enumerate() {
                    if let Some(bit) = ascii_alnum_bit(b) {
                        masks.letters |= bit;
                        if i == 0 {
                            masks.initials |= bit;
                        }
                    }
                }
            }
        });

        // 非汉字的 Unicode 字母/数字（如带变音符号字母 "é"）可能被 nucleo 规范化为 ASCII，
        // 遇到此类字符时放弃位图预筛以保证零漏召回。
        if !found_pinyin && ch.is_alphanumeric() {
            masks.can_use_mask = false;
        }
    }

    masks
}

fn extract_exe_names(app: &InstalledApp) -> Vec<String> {
    let mut out = Vec::new();
    if let Some(path) = extract_icon_path(&app.display_icon) {
        push_exe_if_valid(&path, &mut out);
    }
    if let Some(path) = extract_command_exe_path(&app.uninstall_string) {
        push_exe_if_valid(&path, &mut out);
    }
    if let Some(path) = extract_command_exe_path(&app.quiet_uninstall_string) {
        push_exe_if_valid(&path, &mut out);
    }
    out
}

fn extract_icon_path(raw_icon: &str) -> Option<String> {
    let trimmed = raw_icon.trim();
    if trimmed.is_empty() {
        return None;
    }
    let path_part = if let Some(rest) = trimmed.strip_prefix('"') {
        rest.split('"').next().unwrap_or_default()
    } else if let Some((before_comma, after_comma)) = trimmed.rsplit_once(',') {
        let after_t = after_comma.trim();
        let digits = after_t.strip_prefix(['-', '+']).unwrap_or(after_t);
        if !digits.is_empty() && digits.bytes().all(|b| b.is_ascii_digit()) {
            before_comma
        } else {
            trimmed
        }
    } else {
        trimmed
    };

    let clean = expand_env(path_part.trim())
        .trim()
        .trim_matches('"')
        .trim()
        .to_owned();
    if clean.is_empty() { None } else { Some(clean) }
}

fn extract_command_exe_path(raw_cmd: &str) -> Option<String> {
    let trimmed = raw_cmd.trim();
    if trimmed.is_empty() {
        return None;
    }
    let expanded = expand_env(trimmed);
    let (exe_raw, _params) = split_command(&expanded);
    let clean = exe_raw.trim().trim_matches('"').trim().to_owned();
    if clean.is_empty() { None } else { Some(clean) }
}

fn push_exe_if_valid(raw_path: &str, out: &mut Vec<String>) {
    let normalized = raw_path.replace('/', "\\");
    let lower_path = normalized.to_ascii_lowercase();
    if lower_path.contains(r"\windows\system32\")
        || lower_path.contains(r"\windows\syswow64\")
        || lower_path.contains(r"\windows\installer\")
    {
        return;
    }

    let Some(file_name) = Path::new(&normalized).file_name().and_then(|n| n.to_str()) else {
        return;
    };
    let lower = file_name.trim().to_ascii_lowercase();
    if !lower.ends_with(".exe") || SYSTEM_HOST_EXES.contains(&lower.as_str()) {
        return;
    }
    if !out.iter().any(|existing| existing == &lower) {
        out.push(lower);
    }
}

#[cfg(test)]
mod tests {
    use std::time::Instant;

    use super::*;

    fn fake_app(name: &str, publisher: &str, exe_icon: &str, key_name: &str) -> InstalledApp {
        InstalledApp {
            key_name: key_name.to_owned(),
            name: name.to_owned(),
            publisher: publisher.to_owned(),
            display_icon: exe_icon.to_owned(),
            uninstall_string: if exe_icon.is_empty() {
                String::new()
            } else {
                format!(r#""{exe_icon}" /uninstall"#)
            },
            ..Default::default()
        }
    }

    #[test]
    fn qq_music_heteronym_qqyy_and_qqyl() {
        let apps = vec![
            fake_app(
                "Google Chrome",
                "Google LLC",
                r"C:\Chrome\chrome.exe,0",
                "Chrome",
            ),
            fake_app("QQ音乐", "Tencent", r"C:\QQMusic\QQMusic.exe,0", "QQMusic"),
            fake_app("微信", "Tencent", r"C:\WeChat\WeChat.exe", "WeChat"),
        ];
        let index = SearchIndex::new(&apps);

        let hits_yy = index.search("qqyy");
        assert!(!hits_yy.is_empty(), "qqyy 应命中 QQ音乐");
        assert_eq!(hits_yy[0].0, 1);
        assert!(hits_yy[0].1 >= SCORE_PINYIN_INITIALS_FULL);

        let hits_yl = index.search("qqyl");
        assert!(!hits_yl.is_empty(), "qqyl 应命中 QQ音乐（多音字 乐=le）");
        assert_eq!(hits_yl[0].0, 1);
        assert!(hits_yl[0].1 >= SCORE_PINYIN_INITIALS_FULL);

        let hits_full = index.search("qqyinle");
        assert_eq!(hits_full.first().map(|h| h.0), Some(1));
        assert!(hits_full[0].1 >= SCORE_PINYIN_FULL);

        let hits_full_yue = index.search("qqyinyue");
        assert_eq!(hits_full_yue.first().map(|h| h.0), Some(1));
        assert!(hits_full_yue[0].1 >= SCORE_PINYIN_FULL);
    }

    #[test]
    fn wechat_dingtalk_and_changjiang_pinyin() {
        let apps = vec![
            fake_app("微信", "腾讯科技", r"C:\WeChat\WeChat.exe", "WeChat"),
            fake_app("钉钉", "阿里巴巴", r"C:\DingTalk\DingTalk.exe", "DingTalk"),
            fake_app(
                "长江浏览器",
                "长江科技",
                r"C:\CJ\cjbrowser.exe",
                "ChangJiang",
            ),
            fake_app("长江", "长江科技", r"C:\CJ\cj.exe", "CJ"),
        ];
        let index = SearchIndex::new(&apps);

        // 微信 -> wx / weixin
        let wx = index.search("wx");
        assert_eq!(wx.first().map(|h| h.0), Some(0));
        assert!(wx[0].1 >= SCORE_PINYIN_INITIALS_FULL);

        let weixin = index.search("weixin");
        assert_eq!(weixin.first().map(|h| h.0), Some(0));
        assert!(weixin[0].1 >= SCORE_PINYIN_FULL);

        // 钉钉 -> dd / dingding
        let dd = index.search("dd");
        assert_eq!(dd.first().map(|h| h.0), Some(1));
        assert!(dd[0].1 >= SCORE_PINYIN_INITIALS_FULL);

        let dingding = index.search("dingding");
        assert_eq!(dingding.first().map(|h| h.0), Some(1));
        assert!(dingding[0].1 >= SCORE_PINYIN_FULL);

        // 长江 / 长江浏览器 -> cj，且完整匹配的「长江」排在前缀「长江浏览器」前面
        let cj = index.search("cj");
        let cj_indices: Vec<usize> = cj.iter().map(|h| h.0).collect();
        assert!(cj_indices.contains(&2), "cj 应命中 长江浏览器");
        assert!(cj_indices.contains(&3), "cj 应命中 长江");
        assert_eq!(cj[0].0, 3, "完整拼音首字母命中的 长江 应排在最前");
        assert!(cj[0].1 > cj[1].1);
    }

    #[test]
    fn visual_studio_code_fuzzy_acronym_and_substring() {
        let apps = vec![
            fake_app(
                "Visual Studio Code",
                "Microsoft Corporation",
                r"C:\Users\demo\AppData\Local\Programs\Microsoft VS Code\Code.exe,0",
                "{771FD6B0-FA20-440A-A002-3B3BAC16DC50}_is1",
            ),
            fake_app(
                "7-Zip 24.08 (x64)",
                "Igor Pavlov",
                r"C:\Program Files\7-Zip\7zFM.exe",
                "7-Zip",
            ),
            fake_app(
                "Git",
                "The Git Development Community",
                r"C:\Program Files\Git\unins000.exe",
                "Git_is1",
            ),
        ];
        let index = SearchIndex::new(&apps);

        for q in ["vscode", "vsc", "studio", "VSC", "Code.exe"] {
            let hits = index.search(q);
            assert_eq!(
                hits.first().map(|h| h.0),
                Some(0),
                "查询 {q:?} 应首先命中 Visual Studio Code，实际: {hits:?}"
            );
        }
    }

    #[test]
    fn empty_query_preserves_order_and_prefix_outranks_publisher() {
        let apps = vec![
            fake_app("Visual Studio Code", "Microsoft Corporation", "", "VSCode"),
            fake_app(
                "Microsoft Edge",
                "Microsoft Corporation",
                "",
                "MicrosoftEdge",
            ),
            fake_app("钉钉", "Alibaba", "", "DingTalk"),
            fake_app("QQ音乐", "Tencent", "", "QQMusic"),
        ];
        let index = SearchIndex::new(&apps);

        let empty = index.search("   ");
        assert_eq!(empty, vec![(0, 0), (1, 0), (2, 0), (3, 0)]);

        let ms = index.search("microsoft");
        assert_eq!(ms.len(), 2);
        assert_eq!(
            ms[0].0, 1,
            "名称精确前缀命中 Microsoft Edge 应高于仅发布者命中"
        );
        assert!(ms[0].1 >= SCORE_EXACT_PREFIX);
        assert_eq!(ms[1].0, 0);
        assert!(ms[1].1 >= SCORE_PUBLISHER_MATCH && ms[1].1 < SCORE_EXE_OR_KEY_MATCH);

        // 分数完全相同时保持原顺序
        let same_score_apps = vec![
            fake_app("Alpha Beta", "VendorA", "", "k1"),
            fake_app("Alpha Beta", "VendorB", "", "k2"),
            fake_app("Alpha Beta", "VendorC", "", "k3"),
        ];
        let same_idx = SearchIndex::new(&same_score_apps);
        let hits = same_idx.search("alpha");
        assert_eq!(hits.iter().map(|h| h.0).collect::<Vec<_>>(), vec![0, 1, 2]);
    }

    #[test]
    fn mixed_english_chinese_does_not_boost_plain_english_as_pinyin() {
        let apps = vec![
            fake_app("Visual Studio Code", "Microsoft", "", "vscode"),
            fake_app("Visual Studio 中文组件", "Microsoft", "", "vs_cn"),
        ];
        let index = SearchIndex::new(&apps);
        let hits = index.search("studio");
        assert_eq!(hits.len(), 2);
        // "Visual Studio 中文组件" 不应因为带中文而被错误归入 SCORE_PINYIN_FULL (400_000+)
        assert!(hits[0].1 < SCORE_PINYIN_FULL);
        assert!(hits[1].1 < SCORE_PINYIN_FULL);
        assert_eq!(hits[0].0, 0, "更短更贴合的 Visual Studio Code 应靠前");
    }

    #[test]
    fn exe_and_key_name_and_publisher_pinyin_match() {
        let apps = vec![
            fake_app(
                "某音视频套件",
                "腾讯科技",
                r"C:\Apps\potplayer64.exe",
                "PotPlayer_Key",
            ),
            fake_app("网易云音乐", "杭州网易雷火科技有限公司", "", "NeteaseMusic"),
        ];
        let index = SearchIndex::new(&apps);

        let exe_hits = index.search("potplayer64.exe");
        assert_eq!(exe_hits.first().map(|h| h.0), Some(0));
        assert!(exe_hits[0].1 >= SCORE_EXE_OR_KEY_MATCH && exe_hits[0].1 < SCORE_NAME_FUZZY);

        let key_hits = index.search("NeteaseMusic");
        assert_eq!(key_hits.first().map(|h| h.0), Some(1));
        assert!(key_hits[0].1 >= SCORE_EXE_OR_KEY_MATCH);

        let pub_py_hits = index.search("txkj");
        assert_eq!(pub_py_hits.first().map(|h| h.0), Some(0));
        assert!(
            pub_py_hits[0].1 >= SCORE_PUBLISHER_MATCH && pub_py_hits[0].1 < SCORE_EXE_OR_KEY_MATCH
        );
    }

    #[test]
    fn heteronym_and_mixed_spacing_and_case_insensitive_cases() {
        let apps = vec![
            fake_app("QQ 音乐", "Tencent", "", "qq_spaced"),
            fake_app(
                "长江浏览器",
                "长江科技",
                r"C:\CJ\cjbrowser.exe",
                "cj_browser",
            ),
            fake_app("腾讯会议", "Tencent", r"C:\WeMeet\wemeetapp.exe", "wemeet"),
            fake_app("中国银行客户端", "Bank of China", "", "boc"),
            fake_app(
                "Visual Studio Code",
                "Microsoft Corporation",
                r"C:\VSCode\Code.exe",
                "vscode",
            ),
        ];
        let index = SearchIndex::new(&apps);

        // 带空格的 "QQ 音乐" 同样能命中 qqyy / qqyl 以及大写 QQYY / QQYL
        for q in ["qqyy", "qqyl", "QQYY", "QQYL"] {
            let hits = index.search(q);
            assert_eq!(
                hits.first().map(|h| h.0),
                Some(0),
                "查询 {q:?} 应命中 QQ 音乐"
            );
            assert!(hits[0].1 >= SCORE_PINYIN_INITIALS_FULL);
        }

        // "长" 多音字 zhang/chang：zj 与 cj 均应命中长江浏览器
        assert_eq!(index.search("zj").first().map(|h| h.0), Some(1));
        assert_eq!(index.search("cj").first().map(|h| h.0), Some(1));

        // "行" 多音字 hang/xing：zgyhk 和 zgyxk 均应命中 中国银行客户端
        assert_eq!(index.search("zgyhk").first().map(|h| h.0), Some(3));
        assert_eq!(index.search("zgyxk").first().map(|h| h.0), Some(3));

        // 多词与跨字段查询："visual code"、"microsoft code"
        assert_eq!(index.search("visual code").first().map(|h| h.0), Some(4));
        assert_eq!(index.search("microsoft code").first().map(|h| h.0), Some(4));

        // "wx" 不应因 .exe 后缀里的 x 而误命中 wemeetapp.exe 或 cjbrowser.exe
        assert!(index.search("wx").is_empty());

        // SearchHit 结构体接口与 search 一致
        assert_eq!(
            index.search_hits("vscode"),
            vec![SearchHit {
                index: 4,
                score: index.search("vscode")[0].1
            }]
        );
    }

    #[test]
    fn score_hierarchy_ordering_strict() {
        // 构造在同一查询 "tx" 下分别命中各层级的条目，验证严格分层：
        // 名称精确前缀 > 名称拼音首字母 > 名称全拼 > 名称模糊 > exe/key > 发布者
        let apps = vec![
            fake_app("某工具", "腾讯科技", "", "other_key"), // 0: 发布者拼音 tx
            fake_app("某客户端", "Other", r"C:\Apps\txclient.exe", "k"), // 1: exe 前缀 tx
            fake_app("Test Xray", "Other", "", "k2"),        // 2: 名称缩写/模糊 tx
            fake_app("腾讯", "Other", "", "k3"),             // 3: 名称拼音首字母完整 tx
            fake_app("TXHelper", "Other", "", "k4"),         // 4: 名称精确前缀 tx
        ];
        let index = SearchIndex::new(&apps);
        let hits = index.search("tx");
        let order: Vec<usize> = hits.iter().map(|h| h.0).collect();
        assert_eq!(order, vec![4, 3, 2, 1, 0], "实际命中排序: {hits:?}");
        assert!(hits[0].1 >= SCORE_EXACT_PREFIX);
        assert!(hits[1].1 >= SCORE_PINYIN_INITIALS_FULL && hits[1].1 < SCORE_EXACT_PREFIX);
        assert!(hits[2].1 >= SCORE_NAME_FUZZY && hits[2].1 < SCORE_PINYIN_FULL);
        assert!(hits[3].1 >= SCORE_EXE_OR_KEY_MATCH && hits[3].1 < SCORE_NAME_FUZZY);
        assert!(hits[4].1 >= SCORE_PUBLISHER_MATCH && hits[4].1 < SCORE_EXE_OR_KEY_MATCH);
    }

    #[test]
    fn bench_1000_mixed_apps_under_1ms() {
        let templates = [
            (
                "QQ音乐",
                "Tencent",
                r"C:\Program Files\Tencent\QQMusic\QQMusic.exe,0",
            ),
            (
                "微信",
                "腾讯科技(深圳)有限公司",
                r"C:\Program Files\Tencent\WeChat\WeChat.exe",
            ),
            (
                "钉钉",
                "Alibaba (China) Co., Ltd.",
                r"C:\Program Files\DingTalk\DingtalkLauncher.exe",
            ),
            (
                "长江浏览器",
                "长江软件",
                r"C:\Program Files\ChangJiang\cjbrowser.exe",
            ),
            (
                "Visual Studio Code",
                "Microsoft Corporation",
                r"C:\Users\u\AppData\Local\Programs\Microsoft VS Code\Code.exe,0",
            ),
            (
                "7-Zip 24.08 (x64)",
                "Igor Pavlov",
                r"C:\Program Files\7-Zip\7zFM.exe",
            ),
            (
                "网易云音乐",
                "NetEase Cloud Music",
                r"C:\Program Files\Netease\CloudMusic\cloudmusic.exe",
            ),
            (
                "百度网盘",
                "Beijing Baidu Netcom Science Technology Co., Ltd",
                r"C:\Program Files\BaiduNetdisk\baidunetdisk.exe",
            ),
            (
                "JetBrains RustRover 2024.3",
                "JetBrains s.r.o.",
                r"C:\Program Files\JetBrains\RustRover\bin\rustrover64.exe",
            ),
            (
                "腾讯会议",
                "Tencent Technology",
                r"C:\Program Files\Tencent\WeMeet\wemeetapp.exe",
            ),
        ];

        let mut apps = Vec::with_capacity(1000);
        for i in 0..1000 {
            let (name, publisher, icon) = templates[i % templates.len()];
            let suffix = i / templates.len();
            let full_name = if suffix == 0 {
                name.to_owned()
            } else {
                format!("{name} #{suffix}")
            };
            apps.push(fake_app(
                &full_name,
                publisher,
                icon,
                &format!("AppKey_{i}"),
            ));
        }

        let build_start = Instant::now();
        let index = SearchIndex::new(&apps);
        let build_elapsed = build_start.elapsed();
        println!("构建 1000 条 SearchIndex 耗时: {build_elapsed:?}");

        let queries = ["", "wx", "qqyy", "vscode", "microsoft"];
        let iterations = 50usize;

        for q in queries {
            let start = Instant::now();
            let mut last_hits = Vec::new();
            for _ in 0..iterations {
                last_hits = index.search(q);
            }
            let avg = start.elapsed() / (iterations as u32);
            let sample: Vec<(&str, u32)> = last_hits
                .iter()
                .take(3)
                .map(|&(idx, score)| (apps[idx].display_name(), score))
                .collect();
            println!(
                "1000 条查询 {q:?} 平均耗时: {avg:?}（命中 {} 条，Top3: {sample:?}）",
                last_hits.len()
            );
            assert!(!last_hits.is_empty(), "查询 {q:?} 应有命中结果");
            if !cfg!(debug_assertions) {
                assert!(
                    avg.as_micros() < 1000,
                    "release 下查询 {q:?} 平均耗时 {avg:?} 超过 1ms"
                );
            }
        }
    }
}
