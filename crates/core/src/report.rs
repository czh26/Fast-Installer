//! 多格式软件清单报告导出引擎（CSV / JSON / 单文件离线 HTML）。
//!
//! 特性：
//! - **CSV**：UTF-8 BOM (`\u{FEFF}`)，严格 RFC 4180 转义（逗号、双引号、多行换行），并对高危公式前缀字符（`=`、`+`、`-`、`@`、`\t`、`\r`）自动前置 `'` 防止表格公式注入；
//! - **JSON**：字段名固定稳定的 [`JsonReport`] / [`JsonAppItem`] 结构；
//! - **HTML**：单文件完全离线自包含（零外链），内置暗/亮主题自适应 CSS、`@media print` 打印专用排版、
//!   `png` + 自实现 RFC 4648 Base64 内嵌软件图标（`data:image/png;base64,...`），以及原生内联 JS 搜索过滤与按列点击排序。

use std::fmt::Write as _;
use std::fs::{self, File};
use std::io::Write as _;
use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};

use rayon::prelude::*;
use serde::{Deserialize, Serialize};
use thiserror::Error;
use windows::Win32::System::SystemInformation::GetLocalTime;

use crate::cache::{
    IconCache, IconPixels, default_icon_cache_path, icon_cache_key_for_file, is_portable_mode,
};
use crate::enrich::{extract_icon_rgba, resolve_app_icon_source};
use crate::model::{AppCategory, AppFlags, InstalledApp};
use crate::quarantine::format_bytes_human;
use crate::uninstall::{InstallerKind, detect};

/// JSON 报告固定 Schema 版本号。
pub const REPORT_SCHEMA_VERSION: u32 = 1;

static REPORT_TMP_SEQ: AtomicU64 = AtomicU64::new(0);

/// 报告导出格式枚举。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ExportFormat {
    /// 带 UTF-8 BOM 与 RFC4180 转义的 CSV 表格。
    Csv,
    /// 字段结构稳定的 JSON 文档。
    Json,
    /// 带内嵌 CSS、Base64 PNG 图标、可排序/搜索且适配打印的单文件离线 HTML。
    Html,
}

impl ExportFormat {
    /// 返回小写格式名称。
    pub fn as_str(self) -> &'static str {
        match self {
            ExportFormat::Csv => "csv",
            ExportFormat::Json => "json",
            ExportFormat::Html => "html",
        }
    }

    /// 返回默认文件扩展名。
    pub fn extension(self) -> &'static str {
        self.as_str()
    }
}

/// 报告导出错误类型。
#[derive(Debug, Error)]
pub enum ReportError {
    /// 写入报告文件失败。
    #[error("导出报告文件 I/O 失败：{0}")]
    Io(#[from] std::io::Error),

    /// JSON 序列化失败。
    #[error("序列化 JSON 报告失败：{0}")]
    Json(#[from] serde_json::Error),

    /// 图标像素数据尺寸或长度不合法。
    #[error("图标像素数据无效（{width}x{height}，字节数 {byte_len}）")]
    InvalidIcon {
        /// 图标宽度。
        width: u32,
        /// 图标高度。
        height: u32,
        /// 实际像素缓冲区字节长度。
        byte_len: usize,
    },

    /// PNG 编码失败。
    #[error("将图标编码为 PNG 失败：{0}")]
    PngEncode(String),
}

/// 报告元信息（标题、生成时间、运行模式与可选筛选描述）。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReportMetadata {
    /// 报告主标题。
    pub title: String,
    /// 生成时间（本地可读格式 `YYYY-MM-DD HH:MM:SS`）。
    pub generated_at: String,
    /// 是否处于便携模式（存在 `portable.flag`）。
    pub is_portable: bool,
    /// 可选过滤范围说明（如 `"分类：全部应用 · 搜索：chrome"`）。
    pub filter_summary: Option<String>,
}

impl Default for ReportMetadata {
    fn default() -> Self {
        Self {
            title: "Fast Uninstaller 软件清单报告".to_owned(),
            generated_at: capture_local_datetime_string(),
            is_portable: is_portable_mode(),
            filter_summary: None,
        }
    }
}

/// 单条待导出的软件报告视图。
#[derive(Debug, Clone, Copy)]
pub struct ReportEntry<'a> {
    /// 软件元数据引用。
    pub app: &'a InstalledApp,
    /// 可选精确计算出的真实目录字节数（未传入时回退 `app.size_kb * 1024`）。
    pub real_size_bytes: Option<u64>,
    /// 可选 RGBA8 图标像素（在 HTML 导出中编码为 Base64 PNG 内嵌）。
    pub icon: Option<&'a IconPixels>,
    /// 可选预识别的安装器类型（未传入时按需调用 [`detect`] 识别）。
    pub installer_kind: Option<InstallerKind>,
}

impl<'a> ReportEntry<'a> {
    /// 从 [`InstalledApp`] 构造基础导出条目（无附加真实体积与图标）。
    pub fn from_app(app: &'a InstalledApp) -> Self {
        Self {
            app,
            real_size_bytes: None,
            icon: None,
            installer_kind: None,
        }
    }

    /// 附加预识别的安装器指纹类型。
    pub fn with_installer_kind(mut self, kind: InstallerKind) -> Self {
        self.installer_kind = Some(kind);
        self
    }

    fn effective_size_bytes(&self) -> u64 {
        self.real_size_bytes
            .unwrap_or_else(|| self.app.size_kb.saturating_mul(1024))
    }

    fn effective_size_display(&self) -> String {
        if let Some(bytes) = self.real_size_bytes {
            format_bytes_human(bytes)
        } else {
            self.app.size_display()
        }
    }

    fn effective_real_size_display(&self) -> String {
        self.real_size_bytes
            .map(format_bytes_human)
            .unwrap_or_default()
    }

    fn effective_installer_kind(&self) -> InstallerKind {
        self.installer_kind.unwrap_or_else(|| detect(self.app))
    }
}

/// JSON 报告顶层稳定数据结构。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct JsonReport {
    /// 报告 Schema 版本（固定为 `1`）。
    pub schema_version: u32,
    /// 生成工具标识。
    pub tool: String,
    /// 生成时间戳（`YYYY-MM-DD HH:MM:SS`）。
    pub generated_at: String,
    /// 是否在便携模式下生成。
    pub is_portable: bool,
    /// 可选过滤范围描述。
    pub filter_summary: String,
    /// 本报告包含的软件条目总数。
    pub total_count: usize,
    /// 固定字段结构的软件条目数组。
    pub apps: Vec<JsonAppItem>,
}

/// JSON 报告中单款软件的固定字段结构。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct JsonAppItem {
    /// 显示名称。
    pub name: String,
    /// 注册表子键名或包键名。
    pub key_name: String,
    /// 发布者。
    pub publisher: String,
    /// 版本号。
    pub version: String,
    /// 可读体积字符串（如 `12.5 MB`）。
    pub size_display: String,
    /// 体积字节数（若未知则为 `0`）。
    pub size_bytes: u64,
    /// 注册表 `EstimatedSize` 原始估算大小（KB）。
    pub estimated_size_kb: u64,
    /// 估算大小可读字符串（如 `2.0 MB`）。
    pub estimated_size_display: String,
    /// 后台实测安装目录大小（字节；未测量或无目录时为 `null`）。
    pub real_size_bytes: Option<u64>,
    /// 实测大小可读字符串（未测量时为空）。
    pub real_size_display: String,
    /// 安装日期（`YYYY-MM-DD`，未知为空）。
    pub install_date: String,
    /// 安装日期是否由注册表写入时间推断。
    pub install_date_inferred: bool,
    /// 最近使用日期（`YYYY-MM-DD`，未知为空）。
    pub last_used_date: String,
    /// 主数据来源标签（注册表 / Windows 商店 / Scoop / Chocolatey / 绿色便携）。
    pub source: String,
    /// 附加来源徽章数组（如 `["winget"]`）。
    pub source_badges: Vec<String>,
    /// 识别到的安装器指纹类型（如 `Windows Installer (MSI)` / `NSIS (Nullsoft)` / `Inno Setup` / `未知 / 自定义`）。
    pub installer_kind: String,
    /// 作用域与架构（`系统 (64位)` / `系统 (32位)` / `当前用户` 等）。
    pub scope: String,
    /// 所属分类中文名称。
    pub category: String,
    /// 数字签名校验状态中文标签。
    pub signature_status: String,
    /// 数字签名签署者名称。
    pub signature_signer: String,
    /// 包管理器或商店包唯一 ID。
    pub package_id: String,
    /// 安装目录。
    pub install_location: String,
    /// 注册表卸载键完整路径。
    pub registry_path: String,
    /// 卸载命令行。
    pub uninstall_string: String,
    /// 静默卸载命令行。
    pub quiet_uninstall_string: String,
    /// 是否标记为卸载程序已失效的僵尸条目。
    pub is_broken: bool,
}

impl JsonAppItem {
    /// 从 [`ReportEntry`] 构造结构稳定的 JSON 软件条目。
    pub fn from_entry(entry: &ReportEntry<'_>) -> Self {
        let app = entry.app;
        Self {
            name: app.display_name().to_owned(),
            key_name: app.key_name.clone(),
            publisher: app.publisher.clone(),
            version: app.version.clone(),
            size_display: entry.effective_size_display(),
            size_bytes: entry.effective_size_bytes(),
            estimated_size_kb: app.size_kb,
            estimated_size_display: app.size_display(),
            real_size_bytes: entry.real_size_bytes,
            real_size_display: entry.effective_real_size_display(),
            install_date: app.install_date.clone(),
            install_date_inferred: app.install_date_inferred,
            last_used_date: app.last_used_date.clone(),
            source: app.source_kind.label().to_owned(),
            source_badges: app.source_badges.clone(),
            installer_kind: entry.effective_installer_kind().label().to_owned(),
            scope: app.scope.map(|s| s.to_string()).unwrap_or_default(),
            category: category_zh_label(app.category()).to_owned(),
            signature_status: app.signature_status.label().to_owned(),
            signature_signer: app.signature_signer.clone(),
            package_id: app.package_id.clone(),
            install_location: app.install_location.clone(),
            registry_path: app.registry_path.clone(),
            uninstall_string: app.uninstall_string.clone(),
            quiet_uninstall_string: app.quiet_uninstall_string.clone(),
            is_broken: app.flags.contains(AppFlags::BROKEN_UNINSTALLER),
        }
    }
}

/// 返回分类对应的简体中文显示名称。
pub fn category_zh_label(category: AppCategory) -> &'static str {
    match category {
        AppCategory::Apps => "全部应用",
        AppCategory::SystemComponents => "系统组件",
        AppCategory::Store => "Windows 商店",
        AppCategory::Portable => "绿色便携",
        AppCategory::HiddenAndUpdates => "隐藏与更新",
        AppCategory::Broken => "失效条目",
    }
}

/// 批量构造 [`ReportEntry`] 切片，便于在主界面与 CLI 中传入可选真实体积与图标列表。
pub fn build_report_entries<'a>(
    apps: &'a [InstalledApp],
    real_sizes: Option<&'a [Option<u64>]>,
    icons: Option<&'a [Option<IconPixels>]>,
) -> Vec<ReportEntry<'a>> {
    build_report_entries_with_kinds(apps, real_sizes, icons, None)
}

/// 批量构造包含预识别安装器类型的 [`ReportEntry`] 切片。
pub fn build_report_entries_with_kinds<'a>(
    apps: &'a [InstalledApp],
    real_sizes: Option<&'a [Option<u64>]>,
    icons: Option<&'a [Option<IconPixels>]>,
    installer_kinds: Option<&'a [InstallerKind]>,
) -> Vec<ReportEntry<'a>> {
    apps.iter()
        .enumerate()
        .map(|(idx, app)| ReportEntry {
            app,
            real_size_bytes: real_sizes.and_then(|s| s.get(idx).copied().flatten()),
            icon: icons.and_then(|ic| ic.get(idx).and_then(|opt| opt.as_ref())),
            installer_kind: installer_kinds.and_then(|k| k.get(idx).copied()),
        })
        .collect()
}

/// 使用 `rayon` 并行识别软件列表对应的安装器指纹类型。
pub fn collect_report_installer_kinds(apps: &[InstalledApp]) -> Vec<InstallerKind> {
    apps.par_iter().map(detect).collect()
}

/// 优先从本地磁盘 [`IconCache`] 读取软件图标像素；
/// 当 `extract_missing == true` 时对未命中的软件按需提取并回写缓存。
pub fn collect_report_icons(
    apps: &[InstalledApp],
    icon_size: u32,
    extract_missing: bool,
) -> Vec<Option<IconPixels>> {
    let cache_path = default_icon_cache_path();
    let mut cache = IconCache::load(&cache_path);
    let mut result = Vec::with_capacity(apps.len());
    let clamped_size = icon_size.clamp(16, 128);

    for app in apps {
        let mut found = None;
        if let Some(src) = resolve_app_icon_source(app) {
            let key = icon_cache_key_for_file(&src.path, src.index, clamped_size);
            if let Some(k) = key
                && let Some(px) = cache.get(k)
            {
                found = Some(px.clone());
            } else if extract_missing && let Ok(px) = extract_icon_rgba(&src, clamped_size) {
                if let Some(k) = key {
                    cache.insert(k, px.clone());
                }
                found = Some(px);
            }
        }
        result.push(found);
    }

    if extract_missing {
        let _ = cache.save_if_dirty(&cache_path);
    }
    result
}

/// 构造稳定结构的 [`JsonReport`]（同时供 JSON 文件导出与 CLI `--json` 复用）。
pub fn build_json_report(entries: &[ReportEntry<'_>], meta: &ReportMetadata) -> JsonReport {
    let apps = entries.iter().map(JsonAppItem::from_entry).collect();
    JsonReport {
        schema_version: REPORT_SCHEMA_VERSION,
        tool: "Fast Uninstaller".to_owned(),
        generated_at: meta.generated_at.clone(),
        is_portable: meta.is_portable,
        filter_summary: meta.filter_summary.clone().unwrap_or_default(),
        total_count: entries.len(),
        apps,
    }
}

/// 导出为结构稳定的美化 JSON 字符串。
pub fn export_json(
    entries: &[ReportEntry<'_>],
    meta: &ReportMetadata,
) -> Result<String, ReportError> {
    let report = build_json_report(entries, meta);
    Ok(serde_json::to_string_pretty(&report)?)
}

/// 按 RFC 4180 规则转义单个 CSV 单元格，并对潜在表格公式注入前缀自动前置 `'`。
pub fn escape_csv_field(raw: &str, neutralize_formula: bool) -> String {
    let sanitized = if neutralize_formula {
        let trimmed_start = raw.trim_start_matches(' ');
        let starts_formula_raw = raw
            .chars()
            .next()
            .is_some_and(|c| matches!(c, '=' | '+' | '-' | '@' | '\t' | '\r'));
        let starts_formula_trimmed = trimmed_start
            .chars()
            .next()
            .is_some_and(|c| matches!(c, '=' | '+' | '-' | '@' | '\t' | '\r'));
        if starts_formula_raw || starts_formula_trimmed {
            format!("'{raw}")
        } else {
            raw.to_owned()
        }
    } else {
        raw.to_owned()
    };

    let needs_quotes = sanitized
        .bytes()
        .any(|b| matches!(b, b',' | b'"' | b'\n' | b'\r'));
    if !needs_quotes {
        return sanitized;
    }

    let mut out = String::with_capacity(sanitized.len() + 4);
    out.push('"');
    for ch in sanitized.chars() {
        if ch == '"' {
            out.push('"');
            out.push('"');
        } else {
            out.push(ch);
        }
    }
    out.push('"');
    out
}

/// 导出带 UTF-8 BOM (`\u{FEFF}`) 的 CSV 字符串（使用 CRLF 行结束符）。
pub fn export_csv(entries: &[ReportEntry<'_>]) -> String {
    let mut out = String::with_capacity(entries.len().saturating_mul(192) + 160);
    out.push('\u{FEFF}');
    out.push_str(
        "名称,版本,发布者,估计大小,实测大小,大小(字节),安装日期,最近使用,来源,安装器类型,作用域,分类,签名状态,包ID,安装路径,注册表路径,卸载命令\r\n",
    );

    for entry in entries {
        let app = entry.app;
        let est_display = app.size_display();
        let real_display = entry.effective_real_size_display();
        let size_bytes = entry.effective_size_bytes().to_string();
        let source_text = format_source_for_report(app);
        let installer_text = entry.effective_installer_kind().short_label();
        let scope_text = app.scope.map(|s| s.to_string()).unwrap_or_default();
        let category_text = category_zh_label(app.category());
        let fields = [
            escape_csv_field(app.display_name(), true),
            escape_csv_field(&app.version, true),
            escape_csv_field(&app.publisher, true),
            escape_csv_field(&est_display, true),
            escape_csv_field(&real_display, true),
            escape_csv_field(&size_bytes, false),
            escape_csv_field(&app.install_date, true),
            escape_csv_field(&app.last_used_date, true),
            escape_csv_field(&source_text, true),
            escape_csv_field(installer_text, true),
            escape_csv_field(&scope_text, true),
            escape_csv_field(category_text, true),
            escape_csv_field(app.signature_status.label(), true),
            escape_csv_field(&app.package_id, true),
            escape_csv_field(&app.install_location, true),
            escape_csv_field(&app.registry_path, true),
            escape_csv_field(&app.uninstall_string, true),
        ];
        for (i, field) in fields.iter().enumerate() {
            if i > 0 {
                out.push(',');
            }
            out.push_str(field);
        }
        out.push_str("\r\n");
    }

    out
}

fn format_source_for_report(app: &InstalledApp) -> String {
    if app.source_badges.is_empty() {
        return app.source_kind.label().to_owned();
    }
    let badges: Vec<String> = app
        .source_badges
        .iter()
        .map(|b| b.trim())
        .filter(|b| !b.is_empty())
        .map(|b| format!("[{b}]"))
        .collect();
    if badges.is_empty() {
        app.source_kind.label().to_owned()
    } else {
        format!("{} {}", app.source_kind.label(), badges.join(" "))
    }
}

/// 标准 RFC 4648 Base64 编码器（零额外依赖）。
pub fn encode_base64(input: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    if input.is_empty() {
        return String::new();
    }
    let mut out = String::with_capacity(input.len().div_ceil(3) * 4);
    let mut i = 0usize;
    while i < input.len() {
        let b0 = input[i] as u32;
        let b1 = if i + 1 < input.len() {
            input[i + 1] as u32
        } else {
            0
        };
        let b2 = if i + 2 < input.len() {
            input[i + 2] as u32
        } else {
            0
        };
        let triple = (b0 << 16) | (b1 << 8) | b2;

        out.push(TABLE[((triple >> 18) & 0x3F) as usize] as char);
        out.push(TABLE[((triple >> 12) & 0x3F) as usize] as char);
        if i + 1 < input.len() {
            out.push(TABLE[((triple >> 6) & 0x3F) as usize] as char);
        } else {
            out.push('=');
        }
        if i + 2 < input.len() {
            out.push(TABLE[(triple & 0x3F) as usize] as char);
        } else {
            out.push('=');
        }
        i += 3;
    }
    out
}

/// 将 [`IconPixels`]（RGBA8）使用 `png` crate 编码为 PNG 并返回 Base64 字符串。
pub fn encode_icon_pixels_to_png_base64(pixels: &IconPixels) -> Result<String, ReportError> {
    if !pixels.is_valid() {
        return Err(ReportError::InvalidIcon {
            width: pixels.width,
            height: pixels.height,
            byte_len: pixels.rgba.len(),
        });
    }
    let mut png_bytes = Vec::new();
    {
        let mut encoder = png::Encoder::new(&mut png_bytes, pixels.width, pixels.height);
        encoder.set_color(png::ColorType::Rgba);
        encoder.set_depth(png::BitDepth::Eight);
        let mut writer = encoder
            .write_header()
            .map_err(|e| ReportError::PngEncode(e.to_string()))?;
        writer
            .write_image_data(&pixels.rgba)
            .map_err(|e| ReportError::PngEncode(e.to_string()))?;
        writer
            .finish()
            .map_err(|e| ReportError::PngEncode(e.to_string()))?;
    }
    Ok(encode_base64(&png_bytes))
}

/// 将 [`IconPixels`] 编码为可用于 HTML `<img src="...">` 的 Base64 PNG Data URI。
pub fn icon_pixels_to_data_uri(pixels: &IconPixels) -> Result<String, ReportError> {
    let b64 = encode_icon_pixels_to_png_base64(pixels)?;
    Ok(format!("data:image/png;base64,{b64}"))
}

/// 转义 HTML 文本与属性值中的特殊字符，防止 XSS / 标签破坏。
pub fn escape_html(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    for ch in raw.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#39;"),
            other => out.push(other),
        }
    }
    out
}

/// 导出单文件完全离线自包含 HTML 报告（内嵌 CSS + `@media print` + Base64 PNG 图标 + 内联搜索与排序 JS）。
pub fn export_html(
    entries: &[ReportEntry<'_>],
    meta: &ReportMetadata,
) -> Result<String, ReportError> {
    let total_bytes: u64 = entries
        .iter()
        .map(ReportEntry::effective_size_bytes)
        .fold(0u64, u64::saturating_add);
    let broken_count = entries
        .iter()
        .filter(|e| e.app.flags.contains(AppFlags::BROKEN_UNINSTALLER))
        .count();
    let mode_badge = if meta.is_portable {
        "便携模式"
    } else {
        "标准模式"
    };
    let filter_note = meta
        .filter_summary
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or("全量扫描列表");

    let mut rows_html = String::with_capacity(entries.len().saturating_mul(512));
    for entry in entries {
        let app = entry.app;
        let name = app.display_name();
        let publisher = if app.publisher.trim().is_empty() {
            "—"
        } else {
            app.publisher.trim()
        };
        let version = if app.version.trim().is_empty() {
            "—"
        } else {
            app.version.trim()
        };
        let size_bytes = entry.effective_size_bytes();
        let size_disp = entry.effective_size_display();
        let size_cell = if size_disp.is_empty() {
            "—".to_owned()
        } else {
            size_disp
        };
        let install_date = if app.install_date.trim().is_empty() {
            "—".to_owned()
        } else if app.install_date_inferred {
            format!("{} (推断)", app.install_date.trim())
        } else {
            app.install_date.trim().to_owned()
        };
        let last_used = if app.last_used_date.trim().is_empty() {
            "—"
        } else {
            app.last_used_date.trim()
        };
        let source_text = format_source_for_report(app);
        let installer_text = entry.effective_installer_kind().short_label();
        let category_text = category_zh_label(app.category());
        let sig_text = app.signature_status.label();
        let est_tip = {
            let s = app.size_display();
            if s.is_empty() { "未知".to_owned() } else { s }
        };
        let real_tip = {
            let r = entry.effective_real_size_display();
            if r.is_empty() {
                "未测量".to_owned()
            } else {
                r
            }
        };
        let size_title = format!("估计: {est_tip} | 实测: {real_tip}");
        let id_or_path = if !app.package_id.trim().is_empty() {
            app.package_id.trim()
        } else if !app.install_location.trim().is_empty() {
            app.install_location.trim()
        } else {
            app.registry_path.trim()
        };

        let icon_html = match entry.icon.and_then(|px| icon_pixels_to_data_uri(px).ok()) {
            Some(uri) => {
                format!(r#"<img class="app-icon" src="{uri}" width="24" height="24" alt="">"#)
            }
            None => DEFAULT_INLINE_SVG_ICON.to_owned(),
        };

        let broken_tag = if app.flags.contains(AppFlags::BROKEN_UNINSTALLER) {
            r#"<span class="badge badge-danger">失效</span>"#
        } else {
            ""
        };

        let _ = writeln!(
            rows_html,
            r#"<tr data-cat="{cat_esc}">
  <td class="col-name" data-sort="{name_esc}">
    <div class="name-cell">{icon_html}<div class="name-meta"><div class="name-title">{name_esc} {broken_tag}</div><div class="sub-path" title="{path_esc}">{path_esc}</div></div></div>
  </td>
  <td data-sort="{pub_esc}">{pub_esc}</td>
  <td data-sort="{ver_esc}">{ver_esc}</td>
  <td class="num" data-sort="{size_bytes}" title="{size_title_esc}">{size_esc}</td>
  <td data-sort="{date_sort}">{date_esc}</td>
  <td data-sort="{used_sort}">{used_esc}</td>
  <td data-sort="{src_esc}"><span class="badge">{src_esc}</span></td>
  <td data-sort="{inst_esc}">{inst_esc}</td>
  <td data-sort="{cat_esc}">{cat_esc}</td>
  <td data-sort="{sig_esc}">{sig_esc}</td>
</tr>"#,
            icon_html = icon_html,
            broken_tag = broken_tag,
            name_esc = escape_html(name),
            path_esc = escape_html(id_or_path),
            pub_esc = escape_html(publisher),
            ver_esc = escape_html(version),
            size_bytes = size_bytes,
            size_title_esc = escape_html(&size_title),
            size_esc = escape_html(&size_cell),
            date_sort = escape_html(app.install_date.trim()),
            date_esc = escape_html(&install_date),
            used_sort = escape_html(app.last_used_date.trim()),
            used_esc = escape_html(last_used),
            src_esc = escape_html(&source_text),
            inst_esc = escape_html(installer_text),
            cat_esc = escape_html(category_text),
            sig_esc = escape_html(sig_text),
        );
    }

    let html = format!(
        r##"<!DOCTYPE html>
<html lang="zh-CN">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<title>{title_esc}</title>
<style>
:root {{
  color-scheme: light dark;
  --bg: #f6f8fb;
  --surface: #ffffff;
  --surface-alt: #f8fafc;
  --text: #18181b;
  --muted: #64748b;
  --border: #e2e8f0;
  --accent: #0078d4;
  --accent-soft: #e0f2fe;
  --danger-bg: #fee2e2;
  --danger-fg: #b91c1c;
}}
@media (prefers-color-scheme: dark) {{
  :root:not([data-theme="light"]) {{
    --bg: #111318;
    --surface: #1b1d24;
    --surface-alt: #22252e;
    --text: #f1f5f9;
    --muted: #94a3b8;
    --border: #2e3340;
    --accent: #60a5fa;
    --accent-soft: #1e3a8a66;
    --danger-bg: #7f1d1d66;
    --danger-fg: #fca5a5;
  }}
}}
:root[data-theme="dark"] {{
  --bg: #111318;
  --surface: #1b1d24;
  --surface-alt: #22252e;
  --text: #f1f5f9;
  --muted: #94a3b8;
  --border: #2e3340;
  --accent: #60a5fa;
  --accent-soft: #1e3a8a66;
  --danger-bg: #7f1d1d66;
  --danger-fg: #fca5a5;
}}
* {{ box-sizing: border-box; }}
body {{
  margin: 0;
  padding: 24px;
  font-family: "Microsoft YaHei UI", "Segoe UI", system-ui, -apple-system, sans-serif;
  background: var(--bg);
  color: var(--text);
  line-height: 1.5;
}}
.container {{ max-width: 1440px; margin: 0 auto; }}
.header {{
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  justify-content: space-between;
  gap: 12px;
  background: var(--surface);
  border: 1px solid var(--border);
  border-radius: 10px;
  padding: 16px 20px;
  margin-bottom: 14px;
}}
.header h1 {{ margin: 0 0 4px 0; font-size: 20px; }}
.meta-line {{ font-size: 12.5px; color: var(--muted); display: flex; flex-wrap: wrap; gap: 10px; }}
.stats-grid {{
  display: grid;
  grid-template-columns: repeat(auto-fit, minmax(180px, 1fr));
  gap: 10px;
  margin-bottom: 14px;
}}
.stat-card {{
  background: var(--surface);
  border: 1px solid var(--border);
  border-radius: 8px;
  padding: 12px 14px;
}}
.stat-label {{ font-size: 12px; color: var(--muted); }}
.stat-value {{ font-size: 19px; font-weight: 700; margin-top: 2px; }}
.toolbar {{
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  gap: 10px;
  margin-bottom: 12px;
  background: var(--surface);
  border: 1px solid var(--border);
  border-radius: 8px;
  padding: 10px 14px;
}}
.toolbar input, .toolbar select {{
  height: 34px;
  padding: 0 10px;
  border-radius: 6px;
  border: 1px solid var(--border);
  background: var(--surface-alt);
  color: var(--text);
  font-size: 13px;
}}
.toolbar input {{ flex: 1 1 260px; }}
.btn {{
  height: 34px;
  padding: 0 12px;
  border-radius: 6px;
  border: 1px solid var(--border);
  background: var(--surface-alt);
  color: var(--text);
  cursor: pointer;
  font-size: 12.5px;
  font-weight: 600;
}}
.btn:hover {{ border-color: var(--accent); }}
.count-info {{ font-size: 12.5px; color: var(--muted); }}
.table-wrap {{
  background: var(--surface);
  border: 1px solid var(--border);
  border-radius: 10px;
  overflow-x: auto;
}}
table {{ width: 100%; border-collapse: collapse; font-size: 12.5px; }}
thead th {{
  position: sticky;
  top: 0;
  background: var(--surface-alt);
  border-bottom: 1px solid var(--border);
  padding: 10px 10px;
  text-align: left;
  font-weight: 700;
  cursor: pointer;
  user-select: none;
  white-space: nowrap;
}}
thead th.num {{ text-align: right; }}
thead th::after {{ content: ""; margin-left: 4px; color: var(--accent); font-size: 10px; }}
thead th.sort-asc::after {{ content: "▲"; }}
thead th.sort-desc::after {{ content: "▼"; }}
tbody tr {{ border-bottom: 1px solid var(--border); }}
tbody tr:nth-child(even) {{ background: var(--surface-alt); }}
tbody td {{ padding: 8px 10px; vertical-align: middle; }}
tbody td.num {{ text-align: right; font-variant-numeric: tabular-nums; white-space: nowrap; }}
.name-cell {{ display: flex; align-items: center; gap: 9px; min-width: 220px; }}
.app-icon {{ width: 24px; height: 24px; border-radius: 4px; flex: 0 0 24px; object-fit: contain; }}
.name-meta {{ min-width: 0; }}
.name-title {{ font-weight: 600; word-break: break-word; }}
.sub-path {{
  font-size: 11px;
  color: var(--muted);
  max-width: 340px;
  overflow: hidden;
  text-overflow: ellipsis;
  white-space: nowrap;
}}
.badge {{
  display: inline-block;
  padding: 2px 7px;
  border-radius: 999px;
  font-size: 11px;
  font-weight: 600;
  background: var(--accent-soft);
  color: var(--accent);
  white-space: nowrap;
}}
.badge-danger {{ background: var(--danger-bg); color: var(--danger-fg); margin-left: 4px; }}
@media print {{
  @page {{ size: landscape; margin: 10mm; }}
  body {{ background: #ffffff !important; color: #000000 !important; padding: 0; font-size: 10pt; }}
  .no-print {{ display: none !important; }}
  .header, .stat-card, .table-wrap {{
    background: #ffffff !important;
    border-color: #cbd5e1 !important;
    box-shadow: none !important;
  }}
  .table-wrap {{ overflow: visible !important; }}
  table {{ font-size: 9pt; }}
  thead th {{ background: #f1f5f9 !important; color: #000000 !important; position: static; }}
  tbody tr {{ break-inside: avoid; page-break-inside: avoid; }}
  tbody tr:nth-child(even) {{ background: #f8fafc !important; }}
  .sub-path {{ max-width: 240px; color: #475569 !important; }}
  .badge {{ border: 1px solid #94a3b8; background: transparent !important; color: #000000 !important; }}
}}
</style>
</head>
<body>
<div class="container">
  <header class="header">
    <div>
      <h1>{title_esc}</h1>
      <div class="meta-line">
        <span>生成时间：{generated_esc}</span>
        <span>运行模式：<span class="badge">{mode_esc}</span></span>
        <span>范围：{filter_esc}</span>
      </div>
    </div>
    <div class="no-print" style="display:flex;gap:8px;">
      <button class="btn" id="theme-toggle" type="button">切换亮/暗</button>
      <button class="btn" id="print-btn" type="button">打印 / 另存为 PDF</button>
    </div>
  </header>

  <section class="stats-grid">
    <div class="stat-card">
      <div class="stat-label">导出条目数</div>
      <div class="stat-value">{total_count}</div>
    </div>
    <div class="stat-card">
      <div class="stat-label">累计估算/已测体积</div>
      <div class="stat-value">{total_size_esc}</div>
    </div>
    <div class="stat-card">
      <div class="stat-label">失效条目数</div>
      <div class="stat-value">{broken_count}</div>
    </div>
  </section>

  <section class="toolbar no-print">
    <input id="search-input" type="search" placeholder="输入名称、发布者、包 ID 或安装路径过滤…">
    <select id="category-filter">
      <option value="">全部分类</option>
      <option value="全部应用">全部应用</option>
      <option value="系统组件">系统组件</option>
      <option value="Windows 商店">Windows 商店</option>
      <option value="绿色便携">绿色便携</option>
      <option value="隐藏与更新">隐藏与更新</option>
      <option value="失效条目">失效条目</option>
    </select>
    <span class="count-info" id="visible-count">显示 {total_count} / {total_count} 项</span>
  </section>

  <div class="table-wrap">
    <table id="apps-table">
      <thead>
        <tr>
          <th data-col="0" data-type="text">名称</th>
          <th data-col="1" data-type="text">发布者</th>
          <th data-col="2" data-type="text">版本</th>
          <th class="num" data-col="3" data-type="number">大小</th>
          <th data-col="4" data-type="text">安装日期</th>
          <th data-col="5" data-type="text">最近使用</th>
          <th data-col="6" data-type="text">来源</th>
          <th data-col="7" data-type="text">安装器</th>
          <th data-col="8" data-type="text">分类</th>
          <th data-col="9" data-type="text">签名状态</th>
        </tr>
      </thead>
      <tbody id="apps-tbody">
{rows_html}      </tbody>
    </table>
  </div>
</div>

<script>
(function() {{
  var searchInput = document.getElementById("search-input");
  var catSelect = document.getElementById("category-filter");
  var tbody = document.getElementById("apps-tbody");
  var countEl = document.getElementById("visible-count");
  var rows = Array.prototype.slice.call(tbody.querySelectorAll("tr"));
  var total = rows.length;

  function applyFilter() {{
    var q = (searchInput.value || "").trim().toLowerCase();
    var cat = catSelect.value || "";
    var shown = 0;
    for (var i = 0; i < rows.length; i++) {{
      var row = rows[i];
      var rowCat = row.getAttribute("data-cat") || "";
      var txt = (row.textContent || "").toLowerCase();
      var match = (!cat || rowCat === cat) && (!q || txt.indexOf(q) !== -1);
      row.style.display = match ? "" : "none";
      if (match) shown++;
    }}
    countEl.textContent = "显示 " + shown + " / " + total + " 项";
  }}

  searchInput.addEventListener("input", applyFilter);
  catSelect.addEventListener("change", applyFilter);

  var headers = document.querySelectorAll("#apps-table thead th");
  var sortState = {{ col: -1, asc: true }};
  for (var h = 0; h < headers.length; h++) {{
    headers[h].addEventListener("click", function() {{
      var col = parseInt(this.getAttribute("data-col"), 10);
      var typ = this.getAttribute("data-type") || "text";
      var asc = sortState.col === col ? !sortState.asc : true;
      sortState = {{ col: col, asc: asc }};
      for (var k = 0; k < headers.length; k++) {{
        headers[k].classList.remove("sort-asc", "sort-desc");
      }}
      this.classList.add(asc ? "sort-asc" : "sort-desc");
      rows.sort(function(a, b) {{
        var ca = a.children[col];
        var cb = b.children[col];
        var va = ca ? (ca.getAttribute("data-sort") || "") : "";
        var vb = cb ? (cb.getAttribute("data-sort") || "") : "";
        var cmp = 0;
        if (typ === "number") {{
          cmp = (parseFloat(va) || 0) - (parseFloat(vb) || 0);
        }} else {{
          cmp = va.localeCompare(vb, "zh-CN", {{ sensitivity: "base", numeric: true }});
        }}
        return asc ? cmp : -cmp;
      }});
      var frag = document.createDocumentFragment();
      for (var r = 0; r < rows.length; r++) {{
        frag.appendChild(rows[r]);
      }}
      tbody.appendChild(frag);
    }});
  }}

  var themeBtn = document.getElementById("theme-toggle");
  themeBtn.addEventListener("click", function() {{
    var root = document.documentElement;
    var cur = root.getAttribute("data-theme");
    if (cur === "dark") {{
      root.setAttribute("data-theme", "light");
    }} else if (cur === "light") {{
      root.setAttribute("data-theme", "dark");
    }} else {{
      var sysDark = window.matchMedia && window.matchMedia("(prefers-color-scheme: dark)").matches;
      root.setAttribute("data-theme", sysDark ? "light" : "dark");
    }}
  }});

  document.getElementById("print-btn").addEventListener("click", function() {{
    window.print();
  }});
}})();
</script>
</body>
</html>
"##,
        title_esc = escape_html(&meta.title),
        generated_esc = escape_html(&meta.generated_at),
        mode_esc = escape_html(mode_badge),
        filter_esc = escape_html(filter_note),
        total_count = entries.len(),
        total_size_esc = escape_html(&format_bytes_human(total_bytes)),
        broken_count = broken_count,
        rows_html = rows_html,
    );

    Ok(html)
}

const DEFAULT_INLINE_SVG_ICON: &str = r##"<svg class="app-icon" viewBox="0 0 24 24" width="24" height="24" aria-hidden="true"><rect x="2" y="2" width="20" height="20" rx="5" fill="#64748b22" stroke="#94a3b8" stroke-width="1.2"/><path d="M8 9h8v6H8z" fill="#64748b66"/></svg>"##;

/// 按指定格式生成报告文本并原子写入目标文件（自动创建父目录）。
pub fn write_report_to_file(
    path: &Path,
    format: ExportFormat,
    entries: &[ReportEntry<'_>],
    meta: &ReportMetadata,
) -> Result<(), ReportError> {
    let content = match format {
        ExportFormat::Csv => export_csv(entries),
        ExportFormat::Json => export_json(entries, meta)?,
        ExportFormat::Html => export_html(entries, meta)?,
    };

    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        fs::create_dir_all(parent)?;
    }

    let file_name = path
        .file_name()
        .and_then(|n| n.to_str())
        .filter(|n| !n.is_empty())
        .unwrap_or("report");
    let seq = REPORT_TMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let tmp_path = path.with_file_name(format!("{file_name}.tmp.{}.{seq}", std::process::id()));

    let write_res = (|| -> Result<(), std::io::Error> {
        let mut f = File::create(&tmp_path)?;
        f.write_all(content.as_bytes())?;
        f.flush()?;
        Ok(())
    })();

    if let Err(err) = write_res {
        let _ = fs::remove_file(&tmp_path);
        return Err(ReportError::Io(err));
    }

    if let Err(err) = fs::rename(&tmp_path, path) {
        let _ = fs::remove_file(&tmp_path);
        return Err(ReportError::Io(err));
    }

    Ok(())
}

/// 采集当前本地时间字符串（`YYYY-MM-DD HH:MM:SS`）。
pub fn capture_local_datetime_string() -> String {
    // SAFETY: `GetLocalTime` 为线程安全、无前置条件的 Win32 API。
    let st = unsafe { GetLocalTime() };
    format!(
        "{:04}-{:02}-{:02} {:02}:{:02}:{:02}",
        st.wYear, st.wMonth, st.wDay, st.wHour, st.wMinute, st.wSecond
    )
}

#[cfg(test)]
mod tests {
    use std::path::PathBuf;
    use std::time::{SystemTime, UNIX_EPOCH};

    use super::*;
    use crate::model::{Scope, SignatureStatus, SourceKind};

    static TEST_SEQ: AtomicU64 = AtomicU64::new(0);

    struct TempDirGuard {
        path: PathBuf,
    }

    impl TempDirGuard {
        fn new(tag: &str) -> Self {
            let unique = format!(
                "fu_report_{tag}_{}_{}_{}",
                std::process::id(),
                SystemTime::now()
                    .duration_since(UNIX_EPOCH)
                    .map(|d| d.as_nanos())
                    .unwrap_or(0),
                TEST_SEQ.fetch_add(1, Ordering::Relaxed)
            );
            let path = std::env::temp_dir().join(unique);
            fs::create_dir_all(&path).expect("创建报告测试临时目录失败");
            Self { path }
        }
    }

    impl Drop for TempDirGuard {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.path);
        }
    }

    fn sample_apps() -> Vec<InstalledApp> {
        vec![
            InstalledApp {
                key_name: "CommaQuoteKey".into(),
                scope: Some(Scope::MachineX64),
                registry_path: Scope::MachineX64.registry_path("CommaQuoteKey"),
                name: "Demo, \"Quoted\"\nApp".into(),
                publisher: "=SUM(A1:A2)".into(),
                version: "1.2.3".into(),
                install_date: "2026-12-01".into(),
                install_location: r"C:\Apps\Demo".into(),
                size_kb: 2048,
                uninstall_string: r#""C:\Apps\Demo\uninst.exe" /S"#.into(),
                source_kind: SourceKind::Registry,
                source_badges: vec!["winget".into()],
                package_id: "Demo.App".into(),
                signature_status: SignatureStatus::Valid,
                signature_signer: "Demo Inc".into(),
                last_used_date: "2026-12-03".into(),
                ..Default::default()
            },
            InstalledApp {
                key_name: "FormulaTest".into(),
                scope: Some(Scope::User),
                registry_path: Scope::User.registry_path("FormulaTest"),
                name: "+EvilName".into(),
                publisher: "@Injected".into(),
                version: "-1.0".into(),
                install_date: "2026-11-15".into(),
                install_date_inferred: true,
                size_kb: 512,
                uninstall_string: r"C:\Missing\uninst.exe".into(),
                flags: AppFlags::BROKEN_UNINSTALLER,
                source_kind: SourceKind::Portable,
                signature_status: SignatureStatus::Unsigned,
                ..Default::default()
            },
        ]
    }

    #[test]
    fn base64_matches_rfc4648_vectors() {
        assert_eq!(encode_base64(b""), "");
        assert_eq!(encode_base64(b"f"), "Zg==");
        assert_eq!(encode_base64(b"fo"), "Zm8=");
        assert_eq!(encode_base64(b"foo"), "Zm9v");
        assert_eq!(encode_base64(b"foob"), "Zm9vYg==");
        assert_eq!(encode_base64(b"fooba"), "Zm9vYmE=");
        assert_eq!(encode_base64(b"foobar"), "Zm9vYmFy");
    }

    #[test]
    fn csv_handles_bom_commas_quotes_newlines_and_formula_injection() {
        let apps = sample_apps();
        let real_sizes = [Some(4 * 1024 * 1024u64), None];
        let kinds = [InstallerKind::Inno, InstallerKind::Msi];
        let entries = build_report_entries_with_kinds(&apps, Some(&real_sizes), None, Some(&kinds));
        let csv = export_csv(&entries);

        // 必须带 UTF-8 BOM
        assert!(csv.starts_with('\u{FEFF}'));
        let without_bom = csv.trim_start_matches('\u{FEFF}');
        assert!(without_bom.starts_with(
            "名称,版本,发布者,估计大小,实测大小,大小(字节),安装日期,最近使用,来源,安装器类型,作用域,分类,签名状态,包ID,安装路径,注册表路径,卸载命令"
        ));

        // 逗号、双引号（""）、换行符必须被双引号包裹并正确转义
        assert!(without_bom.contains("\"Demo, \"\"Quoted\"\"\nApp\""));
        // 估计大小（2.0 MB）、实测大小（4.0 MB）与安装器类型均独立存在
        assert!(without_bom.contains("2.0 MB"));
        assert!(without_bom.contains("4.0 MB"));
        assert!(without_bom.contains("Inno Setup"));
        assert!(without_bom.contains("MSI"));
        // 公式注入前缀（= / + / - / @）必须前置单引号防御
        assert!(without_bom.contains("'=SUM(A1:A2)"));
        assert!(without_bom.contains("'+EvilName"));
        assert!(without_bom.contains("'@Injected"));
        assert!(without_bom.contains("'-1.0"));
    }

    #[test]
    fn json_export_has_stable_fixed_schema_and_roundtrips() {
        let apps = sample_apps();
        let real_sizes = [Some(4 * 1024 * 1024u64), None];
        let kinds = [InstallerKind::Nsis, InstallerKind::Msi];
        let entries = build_report_entries_with_kinds(&apps, Some(&real_sizes), None, Some(&kinds));
        let meta = ReportMetadata {
            title: "Test JSON Report".into(),
            generated_at: "2026-12-04 12:00:00".into(),
            is_portable: true,
            filter_summary: Some("测试筛选".into()),
        };

        let json_str = export_json(&entries, &meta).unwrap();
        let val: serde_json::Value = serde_json::from_str(&json_str).unwrap();
        let obj = val.as_object().unwrap();
        for key in [
            "schema_version",
            "tool",
            "generated_at",
            "is_portable",
            "filter_summary",
            "total_count",
            "apps",
        ] {
            assert!(obj.contains_key(key), "JSON 顶层缺少固定字段 {key}");
        }
        assert_eq!(obj["schema_version"], 1);
        assert_eq!(obj["total_count"], 2);
        assert_eq!(obj["is_portable"], true);

        let item0 = obj["apps"][0].as_object().unwrap();
        for key in [
            "name",
            "key_name",
            "publisher",
            "version",
            "size_display",
            "size_bytes",
            "estimated_size_kb",
            "estimated_size_display",
            "real_size_bytes",
            "real_size_display",
            "install_date",
            "install_date_inferred",
            "last_used_date",
            "source",
            "source_badges",
            "installer_kind",
            "scope",
            "category",
            "signature_status",
            "signature_signer",
            "package_id",
            "install_location",
            "registry_path",
            "uninstall_string",
            "quiet_uninstall_string",
            "is_broken",
        ] {
            assert!(item0.contains_key(key), "JSON 条目缺少固定字段 {key}");
        }
        assert_eq!(item0["size_bytes"], 4 * 1024 * 1024u64);
        assert_eq!(item0["size_display"], "4.0 MB");
        assert_eq!(item0["estimated_size_kb"], 2048);
        assert_eq!(item0["estimated_size_display"], "2.0 MB");
        assert_eq!(item0["real_size_bytes"], 4 * 1024 * 1024u64);
        assert_eq!(item0["real_size_display"], "4.0 MB");
        assert_eq!(item0["installer_kind"], "NSIS (Nullsoft)");

        let parsed: JsonReport = serde_json::from_str(&json_str).unwrap();
        assert_eq!(parsed.apps.len(), 2);
        assert!(parsed.apps[1].is_broken);
        assert_eq!(parsed.apps[1].real_size_bytes, None);
    }

    #[test]
    fn html_export_embeds_valid_base64_png_print_css_and_has_no_external_links() {
        let apps = sample_apps();
        let icon = IconPixels {
            width: 2,
            height: 2,
            rgba: vec![
                255, 0, 0, 255, // 红
                0, 255, 0, 255, // 绿
                0, 0, 255, 255, // 蓝
                255, 255, 255, 255, // 白
            ],
        };
        let icons = [Some(icon.clone()), None];
        let kinds = [InstallerKind::Inno, InstallerKind::Unknown];
        let entries = build_report_entries_with_kinds(&apps, None, Some(&icons), Some(&kinds));
        let meta = ReportMetadata {
            title: "Offline HTML Report".into(),
            generated_at: "2026-12-04 12:34:56".into(),
            is_portable: true,
            filter_summary: None,
        };

        // 验证 PNG Base64 编码本身包含有效的 PNG 头（iVBORw0KGgo...）并验证 data URI 为完整 PNG
        let b64 = encode_icon_pixels_to_png_base64(&icon).unwrap();
        assert!(
            b64.starts_with("iVBORw0KGgo"),
            "合法 PNG 的 Base64 编码必须以 iVBORw0KGgo 开头，实际为：{b64}"
        );

        let html = export_html(&entries, &meta).unwrap();
        assert!(html.contains("<!DOCTYPE html>"));
        assert!(html.contains(r#"<img class="app-icon" src="data:image/png;base64,iVBORw0KGgo"#));
        assert!(html.contains("@media print"));
        assert!(html.contains("@media (prefers-color-scheme: dark)"));
        assert!(html.contains("便携模式"));
        assert!(html.contains("Inno Setup"));
        assert!(html.contains("<script>"));
        assert!(html.contains("Demo, &quot;Quoted&quot;"));

        // 严禁包含任何外部 CDN/字体/样式/脚本引用（离线自包含）
        assert!(!html.contains("http://"));
        assert!(!html.contains("https://"));
        assert!(!html.contains("<link "));
        assert!(!html.contains("<script src="));
        assert!(!html.contains("@import"));

        // 写入临时文件往返验证
        let dir = TempDirGuard::new("write");
        let out_file = dir.path.join("out").join("report.html");
        write_report_to_file(&out_file, ExportFormat::Html, &entries, &meta).unwrap();
        assert_eq!(fs::read_to_string(&out_file).unwrap(), html);
    }
}
