//! 异步图标源解析与 Win32 RGBA 像素提取器。
//!
//! 支持：
//! - 解析各类 `DisplayIcon` 注册表格式（带引号、索引在引号内/外、负资源 ID、环境变量、纯 `.ico`/`.exe`）；
//! - 无 `DisplayIcon` 时回退至 `InstallLocation` 主 `.exe` 或 `UninstallString` / `ModifyPath` 可执行文件；
//! - 基于 `LoadImageW`（`.ico`）、`PrivateExtractIconsW`、`ExtractIconExW` 与 `SHGetFileInfoW` 提取图标句柄；
//! - 基于 `GetIconInfo` + `GetDIBits`（top-down 32bpp `BI_RGB`）转换为 RGBA8，并兼容传统无 Alpha 通道位图（结合 `hbmMask` 计算透明度）。

use std::ffi::c_void;
use std::fs::{self, File};
use std::io::BufReader;
use std::mem::size_of;
use std::os::windows::ffi::OsStrExt;
use std::path::{Path, PathBuf};

use windows::Win32::Foundation::MAX_PATH;
use windows::Win32::Graphics::Gdi::{
    BI_RGB, BITMAP, BITMAPINFO, BITMAPINFOHEADER, DIB_RGB_COLORS, DeleteObject, GetDC, GetDIBits,
    GetObjectW, HBITMAP, HDC, HGDIOBJ, ReleaseDC,
};
use windows::Win32::Storage::FileSystem::{FILE_FLAGS_AND_ATTRIBUTES, SearchPathW};
use windows::Win32::UI::Shell::{
    ExtractIconExW, SHFILEINFOW, SHGFI_ICON, SHGFI_LARGEICON, SHGFI_SMALLICON, SHGetFileInfoW,
};
use windows::Win32::UI::WindowsAndMessaging::{
    DestroyIcon, GetIconInfo, HICON, ICONINFO, IMAGE_ICON, LR_LOADFROMFILE, LoadImageW,
    PrivateExtractIconsW,
};
use windows::core::{HSTRING, PCWSTR};

use crate::cache::IconPixels;
use crate::model::InstalledApp;
use crate::uninstall::{expand_env, split_command};

use super::EnrichError;
use super::dir_size::is_protected_dir_for_size;

/// 解析后的图标来源描述（文件路径 + 图标资源索引/负资源 ID）。
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct IconSource {
    /// 图标源文件（`.exe`、`.dll`、`.ico` 等）。
    pub path: PathBuf,
    /// 图标索引（非负数为位置索引，负数为 Win32 资源 ID）。
    pub index: i32,
}

/// 不可作为软件特征图标的通用系统宿主程序名（全小写）。
const GENERIC_HOST_EXES: &[&str] = &[
    "msiexec.exe",
    "rundll32.exe",
    "cmd.exe",
    "powershell.exe",
    "pwsh.exe",
    "wscript.exe",
    "cscript.exe",
    "mshta.exe",
    "control.exe",
    "regsvr32.exe",
    "sdbinst.exe",
];

/// 解析注册表 `DisplayIcon` 字符串为 [`IconSource`]。
///
/// 兼容常见格式：
/// - `"C:\x\a.exe,0"`、`"C:\x\a.exe",-101`（逗号位于引号内或引号外）
/// - `C:\Program Files\App\a.exe,1`（不带引号且含空格）
/// - `%ProgramFiles%\App\app.ico`、`"%SystemRoot%\System32\shell32.dll",-4`
/// - 纯 `.ico` / `.exe` / `.dll` 路径（默认 `index = 0`）
pub fn parse_display_icon(raw: &str) -> Option<IconSource> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }

    let expanded = expand_env(trimmed);
    let mut s = expanded.trim();
    if s.is_empty() {
        return None;
    }

    // 兼容以 `@` 开头的 MUI/资源引用路径（如 `@%SystemRoot%\System32\foo.dll,-101`）
    if let Some(rest) = s.strip_prefix('@')
        && !rest.trim().is_empty()
    {
        s = rest.trim();
    }

    if has_http_scheme(s) {
        return None;
    }

    let (path_str, index) = if let Some(after_open_quote) = s.strip_prefix('"') {
        if let Some(close_idx) = after_open_quote.find('"') {
            let inside = after_open_quote[..close_idx].trim();
            let outside = after_open_quote[close_idx + 1..].trim();
            if inside.is_empty() {
                return None;
            }
            if outside.is_empty() {
                split_trailing_icon_index(inside)?
            } else {
                let idx_part = outside.strip_prefix(',')?;
                let idx_trimmed = idx_part.trim();
                let idx = if idx_trimmed.is_empty() {
                    0
                } else {
                    idx_trimmed.parse::<i32>().ok()?
                };
                (inside.to_owned(), idx)
            }
        } else {
            // 容错：未闭合引号
            let unquoted = after_open_quote.trim();
            if unquoted.is_empty() {
                return None;
            }
            split_trailing_icon_index(unquoted)?
        }
    } else {
        split_trailing_icon_index(s)?
    };

    let clean_path = path_str.trim().trim_matches('"').trim();
    if !is_plausible_icon_path(clean_path) {
        return None;
    }

    Some(IconSource {
        path: PathBuf::from(clean_path),
        index,
    })
}

fn has_http_scheme(s: &str) -> bool {
    let lower = s.to_ascii_lowercase();
    lower.starts_with("http://") || lower.starts_with("https://")
}

fn split_trailing_icon_index(s: &str) -> Option<(String, i32)> {
    let trimmed = s.trim();
    if trimmed.is_empty() {
        return None;
    }
    if let Some((head, tail)) = trimmed.rsplit_once(',') {
        let head_clean = head.trim().trim_matches('"').trim();
        let tail_clean = tail.trim();
        if let Ok(idx) = tail_clean.parse::<i32>() {
            if head_clean.is_empty() {
                return None;
            }
            return Some((head_clean.to_owned(), idx));
        }
        if tail_clean.is_empty() {
            if head_clean.is_empty() {
                return None;
            }
            return Some((head_clean.to_owned(), 0));
        }
    }
    Some((trimmed.trim_matches('"').trim().to_owned(), 0))
}

fn is_plausible_icon_path(p: &str) -> bool {
    if p.is_empty() || has_http_scheme(p) {
        return false;
    }
    // 拒绝纯数字或无路径分隔符且无扩展名的残片（如 "0"、"-101"）
    if p.parse::<i64>().is_ok() {
        return false;
    }
    if p.chars().any(|c| matches!(c, '"' | '<' | '>' | '|' | '*')) {
        return false;
    }
    // 避免把未配对路径中的 '?' 误认为有效文件名（允许 UNC/长路径前缀 `\\?\`）
    let after_prefix = p.strip_prefix(r"\\?\").unwrap_or(p);
    !after_prefix.contains('?')
}

/// 将相对或系统文件名（如 `shell32.dll` / `notepad.exe`）或绝对路径解析为真实存在的本地文件路径。
///
/// 对于 UWP / MSIX 应用清单中的未缩放 `.png` Logo 路径（例如 `Assets\StoreLogo.png`），
/// 若原文件名不存在，会自动通过 [`resolve_msix_logo_path`] 回退查找同目录下的 `.scale-*` / `.targetsize-*` 变体。
pub fn resolve_icon_file_path(path: &Path) -> Option<PathBuf> {
    if path.as_os_str().is_empty() {
        return None;
    }
    if path.is_file() {
        return Some(path.to_path_buf());
    }

    if path
        .extension()
        .and_then(|e| e.to_str())
        .is_some_and(|e| e.eq_ignore_ascii_case("png"))
        && let Some(resolved_png) = resolve_msix_logo_path(path)
    {
        return Some(resolved_png);
    }

    // 仅当路径不包含目录分隔符（纯文件名）时尝试 SearchPathW 在系统目录与 PATH 中定位。
    let raw = path.to_string_lossy();
    if !raw.contains('\\') && !raw.contains('/') {
        let wide_name = HSTRING::from(raw.as_ref());
        let mut buf = vec![0u16; MAX_PATH as usize * 2];
        // SAFETY: `wide_name` 为有效以 `\0` 结尾宽字符串，`buf` 为可写缓冲区。
        let len = unsafe { SearchPathW(None, &wide_name, None, Some(&mut buf), None) };
        if len > 0 {
            if (len as usize) > buf.len() {
                buf.resize(len as usize, 0);
                // SAFETY: 按首次返回长度扩容后的缓冲区足以容纳完整路径。
                let len2 = unsafe { SearchPathW(None, &wide_name, None, Some(&mut buf), None) };
                if len2 > 0 && (len2 as usize) < buf.len() {
                    let candidate = PathBuf::from(String::from_utf16_lossy(&buf[..len2 as usize]));
                    if candidate.is_file() {
                        return Some(candidate);
                    }
                }
            } else {
                let candidate = PathBuf::from(String::from_utf16_lossy(&buf[..len as usize]));
                if candidate.is_file() {
                    return Some(candidate);
                }
            }
        }
    }

    None
}

/// 为指定 [`InstalledApp`] 推导最合适的本地图标来源。
///
/// 解析优先级：
/// 1. `DisplayIcon`（若存在且可定位到真实文件）；
/// 2. `InstallLocation` 下的主 `.exe`（避开公共保护目录与通用卸载器，优先匹配软件名）或 `.ico`；
/// 3. `UninstallString` / `QuietUninstallString` / `ModifyPath` 对应的非通用宿主 `.exe`。
pub fn resolve_app_icon_source(app: &InstalledApp) -> Option<IconSource> {
    if let Some(src) = parse_display_icon(&app.display_icon)
        && let Some(resolved) = resolve_icon_file_path(&src.path)
    {
        return Some(IconSource {
            path: resolved,
            index: src.index,
        });
    }

    if let Some(src) = fallback_from_install_location(app) {
        return Some(src);
    }

    for cmd in [
        &app.uninstall_string,
        &app.quiet_uninstall_string,
        &app.modify_path,
    ] {
        if cmd.trim().is_empty() {
            continue;
        }
        let expanded = expand_env(cmd);
        let (exe, _) = split_command(&expanded);
        let exe_trimmed = exe.trim().trim_matches('"');
        if exe_trimmed.is_empty() || is_generic_host_exe(exe_trimmed) {
            continue;
        }
        if let Some(resolved) = resolve_icon_file_path(Path::new(exe_trimmed)) {
            return Some(IconSource {
                path: resolved,
                index: 0,
            });
        }
    }

    None
}

fn is_generic_host_exe(exe_path: &str) -> bool {
    let name = Path::new(exe_path)
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or(exe_path)
        .to_ascii_lowercase();
    GENERIC_HOST_EXES.contains(&name.as_str())
}

fn fallback_from_install_location(app: &InstalledApp) -> Option<IconSource> {
    let raw_loc = app.install_location.trim().trim_matches('"').trim();
    if raw_loc.is_empty() {
        return None;
    }
    let expanded = expand_env(raw_loc);
    let dir = Path::new(expanded.trim());
    if !dir.is_dir() || is_protected_dir_for_size(dir) {
        return None;
    }

    let app_name_lc = app.display_name().to_ascii_lowercase();
    let key_name_lc = app.key_name.to_ascii_lowercase();

    let mut candidates = collect_exe_or_ico_candidates(dir);
    if candidates.is_empty() {
        for sub_name in ["bin", "app"] {
            let sub = dir.join(sub_name);
            if sub.is_dir() {
                candidates.extend(collect_exe_or_ico_candidates(&sub));
            }
        }
    }

    candidates.sort_by(|a, b| {
        score_candidate(b, &app_name_lc, &key_name_lc)
            .cmp(&score_candidate(a, &app_name_lc, &key_name_lc))
            .then_with(|| a.0.cmp(&b.0))
    });

    candidates
        .into_iter()
        .next()
        .map(|(path, _, _)| IconSource { path, index: 0 })
}

fn collect_exe_or_ico_candidates(dir: &Path) -> Vec<(PathBuf, bool, u64)> {
    let Ok(entries) = fs::read_dir(dir) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for entry in entries.flatten() {
        let Ok(ft) = entry.file_type() else {
            continue;
        };
        if !ft.is_file() {
            continue;
        }
        let path = entry.path();
        let ext = path
            .extension()
            .and_then(|e| e.to_str())
            .map(|e| e.to_ascii_lowercase());
        let is_exe = match ext.as_deref() {
            Some("exe") => true,
            Some("ico") => false,
            _ => continue,
        };
        let size = entry.metadata().map(|m| m.len()).unwrap_or(0);
        out.push((path, is_exe, size));
    }
    out
}

fn score_candidate(
    item: &(PathBuf, bool, u64),
    app_name_lc: &str,
    key_name_lc: &str,
) -> (u8, u8, u64) {
    let (path, is_exe, size) = item;
    let stem = path
        .file_stem()
        .and_then(|s| s.to_str())
        .unwrap_or_default()
        .to_ascii_lowercase();
    let is_uninst = stem.starts_with("unins")
        || stem.contains("uninstall")
        || stem == "setup"
        || stem.starts_with("update")
        || stem.starts_with("crash")
        || stem.starts_with("vc_redist");

    let name_match = if !stem.is_empty()
        && ((stem.len() >= 2 && app_name_lc.contains(&stem))
            || (!key_name_lc.is_empty() && key_name_lc.contains(&stem)))
    {
        2
    } else if !is_uninst {
        1
    } else {
        0
    };

    let kind_score = if *is_exe { 1 } else { 0 };
    (name_match, kind_score, *size)
}

/// `HICON` 的 RAII 包装，离开作用域时自动调用 `DestroyIcon`。
struct OwnedIcon(HICON);

impl OwnedIcon {
    fn from_raw(raw: HICON) -> Option<Self> {
        if raw.is_invalid() || raw.0.is_null() {
            None
        } else {
            Some(Self(raw))
        }
    }

    fn raw(&self) -> HICON {
        self.0
    }
}

impl Drop for OwnedIcon {
    fn drop(&mut self) {
        if !self.0.is_invalid() && !self.0.0.is_null() {
            // SAFETY: `self.0` 为本包装独占的有效 `HICON` 句柄，且尚未销毁。
            unsafe {
                let _ = DestroyIcon(self.0);
            }
        }
    }
}

/// `HBITMAP` 的 RAII 包装，离开作用域时自动调用 `DeleteObject`。
struct OwnedBitmap(HBITMAP);

impl OwnedBitmap {
    fn new(raw: HBITMAP) -> Self {
        Self(raw)
    }

    fn is_valid(&self) -> bool {
        !self.0.is_invalid() && !self.0.0.is_null()
    }

    fn raw(&self) -> HBITMAP {
        self.0
    }
}

impl Drop for OwnedBitmap {
    fn drop(&mut self) {
        if self.is_valid() {
            // SAFETY: `self.0` 为尚未释放的 GDI 位图对象句柄。
            unsafe {
                let _ = DeleteObject(HGDIOBJ(self.0.0));
            }
        }
    }
}

/// 屏幕 `HDC` 的 RAII 包装，离开作用域时自动调用 `ReleaseDC(None, hdc)`。
struct ScreenDc(HDC);

impl ScreenDc {
    fn acquire() -> Result<Self, EnrichError> {
        // SAFETY: 传入 `None` 请求桌面窗口设备上下文，并由 `Drop` 成对调用 `ReleaseDC`。
        let hdc = unsafe { GetDC(None) };
        if hdc.is_invalid() || hdc.0.is_null() {
            return Err(EnrichError::Win32 {
                context: "GetDC(NULL)",
                message: "获取屏幕设备上下文失败".into(),
            });
        }
        Ok(Self(hdc))
    }

    fn raw(&self) -> HDC {
        self.0
    }
}

impl Drop for ScreenDc {
    fn drop(&mut self) {
        if !self.0.is_invalid() && !self.0.0.is_null() {
            // SAFETY: `self.0` 由 `GetDC(None)` 返回且尚未释放。
            unsafe {
                let _ = ReleaseDC(None, self.0);
            }
        }
    }
}

/// 解析 UWP / MSIX 应用的 MRT 资源 Logo 路径（自动匹配 `.scale-*` / `.targetsize-*` 变体）。
pub fn resolve_msix_logo_path(path: &Path) -> Option<PathBuf> {
    if path.is_file() {
        return Some(path.to_path_buf());
    }
    let parent = path.parent()?;
    if !parent.is_dir() {
        return None;
    }
    let stem = path.file_stem()?.to_str()?.to_ascii_lowercase();
    let ext = path
        .extension()
        .and_then(|e| e.to_str())
        .unwrap_or("png")
        .to_ascii_lowercase();
    if stem.is_empty() {
        return None;
    }

    let entries = fs::read_dir(parent).ok()?;
    let prefix = format!("{stem}.");
    let suffix = format!(".{ext}");
    let mut best: Option<(i32, PathBuf)> = None;

    for entry in entries.flatten() {
        let Ok(ft) = entry.file_type() else {
            continue;
        };
        if !ft.is_file() {
            continue;
        }
        let candidate = entry.path();
        let Some(name_str) = candidate.file_name().and_then(|n| n.to_str()) else {
            continue;
        };
        let lower = name_str.to_ascii_lowercase();
        if !lower.starts_with(&prefix) || !lower.ends_with(&suffix) {
            continue;
        }
        let score = score_msix_logo_variant(&lower);
        if best.as_ref().is_none_or(|(best_s, _)| score > *best_s) {
            best = Some((score, candidate));
        }
    }

    best.map(|(_, p)| p)
}

fn score_msix_logo_variant(name_lc: &str) -> i32 {
    let mut score = 0i32;
    if name_lc.contains("contrast-black") || name_lc.contains("contrast-white") {
        score -= 500;
    }
    if name_lc.contains("theme-dark") {
        score -= 80;
    }
    if name_lc.contains("altform-unplated") {
        score += 40;
    } else if name_lc.contains("altform-lightunplated") {
        score -= 20;
    }

    // 优先选择清晰度适中的尺寸（48 / 32 / 64 / scale-200 / scale-150 / scale-125 / scale-100）
    if name_lc.contains("targetsize-48") {
        score += 220;
    } else if name_lc.contains("targetsize-32") {
        score += 210;
    } else if name_lc.contains("targetsize-64") {
        score += 200;
    } else if name_lc.contains("targetsize-24") {
        score += 180;
    } else if name_lc.contains("targetsize-96") || name_lc.contains("targetsize-256") {
        score += 160;
    } else if name_lc.contains("scale-200") {
        score += 150;
    } else if name_lc.contains("scale-150") {
        score += 140;
    } else if name_lc.contains("scale-125") {
        score += 130;
    } else if name_lc.contains("scale-100") {
        score += 120;
    } else if name_lc.contains("scale-400") {
        score += 110;
    }

    score
}

/// 从指定 [`IconSource`] 提取目标像素尺寸（如 `32` 或 `48`）的 RGBA8 图标像素。
///
/// 支持：
/// - `.png` 图片图标（UWP / MSIX `Package::Logo`）：直接通过 `png` 解码并双线性缩放到目标尺寸；
/// - `.ico` 图标文件（`LoadImageW`）；
/// - `.exe` / `.dll` 等 PE 资源（`PrivateExtractIconsW` / `ExtractIconExW` / `SHGetFileInfoW`）。
///
/// 提取出的 `HICON` 通过 `GetIconInfo` + `GetDIBits`（32bpp `BI_RGB` top-down DIB）转为 RGBA8，
/// 并针对无 Alpha 通道的传统位图结合 `hbmMask` 恢复透明度。
pub fn extract_icon_rgba(source: &IconSource, target_size: u32) -> Result<IconPixels, EnrichError> {
    if target_size == 0 || target_size > 512 {
        return Err(EnrichError::InvalidIconSize(target_size));
    }

    let resolved_path = resolve_icon_file_path(&source.path)
        .ok_or_else(|| EnrichError::SourceNotFound(source.path.display().to_string()))?;

    let is_png = resolved_path
        .extension()
        .and_then(|e| e.to_str())
        .is_some_and(|e| e.eq_ignore_ascii_case("png"));
    if is_png {
        let pixels = decode_png_to_rgba(&resolved_path)?;
        if pixels.width == target_size && pixels.height == target_size {
            return Ok(pixels);
        }
        return Ok(resize_rgba_bilinear(&pixels, target_size, target_size));
    }

    let icon = extract_hicon(&resolved_path, source.index, target_size)?;
    let pixels = decode_hicon_to_rgba(&icon)?;
    if pixels.width == target_size && pixels.height == target_size {
        return Ok(pixels);
    }
    Ok(resize_rgba_bilinear(&pixels, target_size, target_size))
}

fn decode_png_to_rgba(path: &Path) -> Result<IconPixels, EnrichError> {
    let file = File::open(path).map_err(|e| EnrichError::IconExtractFailed {
        path: path.display().to_string(),
        index: 0,
        reason: e.to_string(),
    })?;
    let mut decoder = png::Decoder::new(BufReader::new(file));
    decoder.set_transformations(png::Transformations::EXPAND | png::Transformations::STRIP_16);
    let mut reader = decoder
        .read_info()
        .map_err(|e| EnrichError::IconBitmapDecode(format!("读取 PNG 头部失败：{e}")))?;

    let buf_len = reader
        .output_buffer_size()
        .ok_or_else(|| EnrichError::IconBitmapDecode("PNG 图像输出缓冲区过大".into()))?;
    if buf_len > 32 * 1024 * 1024 {
        return Err(EnrichError::IconBitmapDecode(
            "PNG 图像尺寸超出安全上限".into(),
        ));
    }
    let mut raw = vec![0u8; buf_len];
    let info = reader
        .next_frame(&mut raw)
        .map_err(|e| EnrichError::IconBitmapDecode(format!("解码 PNG 帧数据失败：{e}")))?;
    if info.width == 0 || info.height == 0 || info.width > 4096 || info.height > 4096 {
        return Err(EnrichError::IconBitmapDecode(format!(
            "非法 PNG 尺寸：{}x{}",
            info.width, info.height
        )));
    }
    let data = &raw[..info.buffer_size()];
    let pixel_count = (info.width as usize)
        .checked_mul(info.height as usize)
        .ok_or_else(|| EnrichError::IconBitmapDecode("PNG 像素总数溢出".into()))?;
    let mut rgba = Vec::with_capacity(pixel_count * 4);

    match info.color_type {
        png::ColorType::Rgba => {
            if data.len() < pixel_count * 4 {
                return Err(EnrichError::IconBitmapDecode("PNG RGBA 数据不完整".into()));
            }
            rgba.extend_from_slice(&data[..pixel_count * 4]);
        }
        png::ColorType::Rgb => {
            if data.len() < pixel_count * 3 {
                return Err(EnrichError::IconBitmapDecode("PNG RGB 数据不完整".into()));
            }
            for px in data[..pixel_count * 3].as_chunks::<3>().0 {
                rgba.extend_from_slice(&[px[0], px[1], px[2], 255]);
            }
        }
        png::ColorType::GrayscaleAlpha => {
            if data.len() < pixel_count * 2 {
                return Err(EnrichError::IconBitmapDecode(
                    "PNG GrayscaleAlpha 数据不完整".into(),
                ));
            }
            for px in data[..pixel_count * 2].as_chunks::<2>().0 {
                rgba.extend_from_slice(&[px[0], px[0], px[0], px[1]]);
            }
        }
        png::ColorType::Grayscale => {
            if data.len() < pixel_count {
                return Err(EnrichError::IconBitmapDecode(
                    "PNG Grayscale 数据不完整".into(),
                ));
            }
            for &g in &data[..pixel_count] {
                rgba.extend_from_slice(&[g, g, g, 255]);
            }
        }
        other => {
            return Err(EnrichError::IconBitmapDecode(format!(
                "不支持的 PNG 颜色类型：{other:?}"
            )));
        }
    }

    Ok(IconPixels {
        width: info.width,
        height: info.height,
        rgba,
    })
}

fn extract_hicon(path: &Path, index: i32, target_size: u32) -> Result<OwnedIcon, EnrichError> {
    let is_ico = path
        .extension()
        .and_then(|e| e.to_str())
        .is_some_and(|e| e.eq_ignore_ascii_case("ico"));
    let size_i32 = target_size as i32;

    if is_ico && index == 0 {
        let hpath = HSTRING::from(path.as_os_str());
        // SAFETY: `hpath` 为有效以 `\0` 结尾宽路径，加载结果句柄立即由 `OwnedIcon` 托管。
        if let Ok(handle) = unsafe {
            LoadImageW(
                None,
                &hpath,
                IMAGE_ICON,
                size_i32,
                size_i32,
                LR_LOADFROMFILE,
            )
        } && let Some(owned) = OwnedIcon::from_raw(HICON(handle.0))
        {
            return Ok(owned);
        }
    }

    // 1) 首选 PrivateExtractIconsW：支持精确像素尺寸及负数资源 ID。
    let wide: Vec<u16> = path
        .as_os_str()
        .encode_wide()
        .chain(std::iter::once(0))
        .collect();
    if wide.len() <= 260 {
        let mut path_buf = [0u16; 260];
        path_buf[..wide.len()].copy_from_slice(&wide);
        let mut hicons = [HICON::default()];
        let mut icon_id = [0u32];
        // SAFETY: `path_buf` 为以 `\0` 结尾的 260 长度 UTF-16 数组，输出数组长度均为 1。
        let count = unsafe {
            PrivateExtractIconsW(
                &path_buf,
                index,
                size_i32,
                size_i32,
                Some(&mut hicons),
                Some(icon_id.as_mut_ptr()),
                0,
            )
        };
        if count != u32::MAX
            && count > 0
            && let Some(owned) = OwnedIcon::from_raw(hicons[0])
        {
            return Ok(owned);
        }
    }

    // 2) 回退 ExtractIconExW（支持 > 260 字符路径及负数资源 ID）。
    let hpath = HSTRING::from(path.as_os_str());
    let mut large = HICON::default();
    let mut small = HICON::default();
    // SAFETY: `hpath` 为有效的以 `\0` 结尾宽字符串；返回的句柄立即交由 `OwnedIcon` 接管。
    let extracted = unsafe { ExtractIconExW(&hpath, index, Some(&mut large), Some(&mut small), 1) };
    let large_guard = OwnedIcon::from_raw(large);
    let small_guard = OwnedIcon::from_raw(small);
    if extracted > 0 {
        if target_size > 20 {
            if let Some(owned) = large_guard {
                return Ok(owned);
            }
            if let Some(owned) = small_guard {
                return Ok(owned);
            }
        } else {
            if let Some(owned) = small_guard {
                return Ok(owned);
            }
            if let Some(owned) = large_guard {
                return Ok(owned);
            }
        }
    }

    // 3) 若索引为 0，回退 SHGetFileInfoW 获取外壳默认文件/程序图标。
    if index == 0 {
        let mut sfi = SHFILEINFOW::default();
        let flags = SHGFI_ICON
            | if target_size <= 20 {
                SHGFI_SMALLICON
            } else {
                SHGFI_LARGEICON
            };
        // SAFETY: `hpath` 与 `sfi` 在调用期均有效，返回的 `sfi.hIcon` 立即交由 `OwnedIcon` 释放。
        let ok = unsafe {
            SHGetFileInfoW(
                PCWSTR(hpath.as_ptr()),
                FILE_FLAGS_AND_ATTRIBUTES(0),
                Some(&mut sfi),
                size_of::<SHFILEINFOW>() as u32,
                flags,
            )
        };
        if ok != 0
            && let Some(owned) = OwnedIcon::from_raw(sfi.hIcon)
        {
            return Ok(owned);
        }
    }

    Err(EnrichError::IconExtractFailed {
        path: path.display().to_string(),
        index,
        reason: "文件不包含指定索引的图标或无法解码".into(),
    })
}

fn decode_hicon_to_rgba(icon: &OwnedIcon) -> Result<IconPixels, EnrichError> {
    let mut info = ICONINFO::default();
    // SAFETY: `icon.raw()` 为有效 `HICON`，`info` 为可写栈结构体；
    // 调用成功后立即把 `hbmColor` 与 `hbmMask` 放入 RAII `OwnedBitmap`。
    unsafe { GetIconInfo(icon.raw(), &mut info) }.map_err(|e| EnrichError::Win32 {
        context: "GetIconInfo",
        message: e.to_string(),
    })?;
    let color_bmp = OwnedBitmap::new(info.hbmColor);
    let mask_bmp = OwnedBitmap::new(info.hbmMask);

    let dc = ScreenDc::acquire()?;

    if color_bmp.is_valid() {
        let bm = query_bitmap_info(&color_bmp)?;
        let width = u32::try_from(bm.bmWidth)
            .ok()
            .filter(|&w| w > 0 && w <= 1024)
            .ok_or_else(|| EnrichError::IconBitmapDecode(format!("非法位图宽度 {}", bm.bmWidth)))?;
        let height = u32::try_from(bm.bmHeight)
            .ok()
            .filter(|&h| h > 0 && h <= 1024)
            .ok_or_else(|| {
                EnrichError::IconBitmapDecode(format!("非法位图高度 {}", bm.bmHeight))
            })?;

        let bgra = read_dib_top_down_32bpp(dc.raw(), color_bmp.raw(), width, height, height)?;
        let has_alpha = bgra.as_chunks::<4>().0.iter().any(|px| px[3] != 0);

        let mut rgba = vec![0u8; bgra.len()];
        if has_alpha {
            for (dst, src) in rgba
                .as_chunks_mut::<4>()
                .0
                .iter_mut()
                .zip(bgra.as_chunks::<4>().0.iter())
            {
                dst[0] = src[2];
                dst[1] = src[1];
                dst[2] = src[0];
                dst[3] = src[3];
            }
        } else {
            // 传统 16/24 位图标 Alpha 字节全为 0，必须读取单色 hbmMask 还原透明度，
            // 否则整张图标会全透明不可见（AND mask: 白色=透明 0，黑色=不透明 255）。
            let mask_bgra = read_color_icon_mask(dc.raw(), &mask_bmp, width, height);
            for (i, (dst, src)) in rgba
                .as_chunks_mut::<4>()
                .0
                .iter_mut()
                .zip(bgra.as_chunks::<4>().0.iter())
                .enumerate()
            {
                dst[0] = src[2];
                dst[1] = src[1];
                dst[2] = src[0];
                dst[3] = match &mask_bgra {
                    Some(mask) => {
                        let base = i * 4;
                        let is_transparent =
                            mask[base] != 0 || mask[base + 1] != 0 || mask[base + 2] != 0;
                        if is_transparent { 0 } else { 255 }
                    }
                    None => 255,
                };
            }
        }

        return Ok(IconPixels {
            width,
            height,
            rgba,
        });
    }

    // 纯单色图标（hbmColor 为空）：hbmMask 高度为 2 * icon_height（上半部分 AND 掩码，下半部分 XOR 掩码）。
    if mask_bmp.is_valid() {
        let bm = query_bitmap_info(&mask_bmp)?;
        let width = u32::try_from(bm.bmWidth)
            .ok()
            .filter(|&w| w > 0 && w <= 1024)
            .ok_or_else(|| {
                EnrichError::IconBitmapDecode(format!("非法单色图标宽度 {}", bm.bmWidth))
            })?;
        let full_h = u32::try_from(bm.bmHeight)
            .ok()
            .filter(|h| (2..=2048).contains(h))
            .ok_or_else(|| {
                EnrichError::IconBitmapDecode(format!("非法单色图标高度 {}", bm.bmHeight))
            })?;
        let icon_h = full_h / 2;
        let mask_bgra = read_dib_top_down_32bpp(dc.raw(), mask_bmp.raw(), width, full_h, full_h)?;
        let half_bytes = (width as usize) * (icon_h as usize) * 4;
        let and_slice = &mask_bgra[..half_bytes];
        let xor_slice = &mask_bgra[half_bytes..half_bytes * 2];

        let mut rgba = vec![0u8; half_bytes];
        for (i, dst) in rgba.as_chunks_mut::<4>().0.iter_mut().enumerate() {
            let base = i * 4;
            let and_white = and_slice[base] != 0;
            let xor_white = xor_slice[base] != 0;
            match (and_white, xor_white) {
                (true, false) => {
                    dst.copy_from_slice(&[0, 0, 0, 0]);
                }
                (false, false) => {
                    dst.copy_from_slice(&[0, 0, 0, 255]);
                }
                (false, true) => {
                    dst.copy_from_slice(&[255, 255, 255, 255]);
                }
                (true, true) => {
                    dst.copy_from_slice(&[128, 128, 128, 255]);
                }
            }
        }

        return Ok(IconPixels {
            width,
            height: icon_h,
            rgba,
        });
    }

    Err(EnrichError::IconBitmapDecode(
        "图标同时缺少彩色位图与掩码位图".into(),
    ))
}

fn read_color_icon_mask(
    hdc: HDC,
    mask_bmp: &OwnedBitmap,
    width: u32,
    height: u32,
) -> Option<Vec<u8>> {
    if !mask_bmp.is_valid() {
        return None;
    }
    let bm = query_bitmap_info(mask_bmp).ok()?;
    let mask_w = u32::try_from(bm.bmWidth).ok()?;
    let mask_h = u32::try_from(bm.bmHeight).ok()?;
    if mask_w != width || mask_h < height {
        return None;
    }
    let mut full = read_dib_top_down_32bpp(hdc, mask_bmp.raw(), width, mask_h, mask_h).ok()?;
    let needed = (width as usize) * (height as usize) * 4;
    if full.len() < needed {
        return None;
    }
    full.truncate(needed);
    Some(full)
}

fn query_bitmap_info(bmp: &OwnedBitmap) -> Result<BITMAP, EnrichError> {
    let mut bm = BITMAP::default();
    // SAFETY: `bmp` 持有有效 `HBITMAP`，`bm` 为栈上可写 `BITMAP` 结构体。
    let ret = unsafe {
        GetObjectW(
            HGDIOBJ(bmp.raw().0),
            size_of::<BITMAP>() as i32,
            Some((&mut bm as *mut BITMAP).cast::<c_void>()),
        )
    };
    if ret == 0 {
        return Err(EnrichError::IconBitmapDecode(
            "GetObjectW 查询位图尺寸失败".into(),
        ));
    }
    Ok(bm)
}

fn read_dib_top_down_32bpp(
    hdc: HDC,
    hbm: HBITMAP,
    width: u32,
    bmp_height: u32,
    lines_to_read: u32,
) -> Result<Vec<u8>, EnrichError> {
    let byte_len = (width as usize)
        .checked_mul(lines_to_read as usize)
        .and_then(|n| n.checked_mul(4))
        .ok_or_else(|| EnrichError::IconBitmapDecode("图标像素缓冲区大小溢出".into()))?;
    let mut buf = vec![0u8; byte_len];

    let mut bmi = BITMAPINFO {
        bmiHeader: BITMAPINFOHEADER {
            biSize: size_of::<BITMAPINFOHEADER>() as u32,
            biWidth: width as i32,
            // 负高度指定 top-down DIB，首行即为图标顶部。
            biHeight: -(bmp_height as i32),
            biPlanes: 1,
            biBitCount: 32,
            biCompression: BI_RGB.0,
            ..Default::default()
        },
        ..Default::default()
    };

    // SAFETY: `hdc` 与 `hbm` 为有效句柄，`buf` 容量严格等于 `width * lines_to_read * 4` 字节。
    let copied = unsafe {
        GetDIBits(
            hdc,
            hbm,
            0,
            lines_to_read,
            Some(buf.as_mut_ptr().cast::<c_void>()),
            &mut bmi,
            DIB_RGB_COLORS,
        )
    };
    if copied == 0 {
        return Err(EnrichError::IconBitmapDecode(
            "GetDIBits 读取 32bpp 像素失败".into(),
        ));
    }
    Ok(buf)
}

fn resize_rgba_bilinear(src: &IconPixels, dst_w: u32, dst_h: u32) -> IconPixels {
    let sw = src.width as usize;
    let sh = src.height as usize;
    let dw = dst_w as usize;
    let dh = dst_h as usize;
    let mut out = vec![0u8; dw * dh * 4];

    for dy in 0..dh {
        let sy_f = ((dy as f32 + 0.5) * sh as f32 / dh as f32) - 0.5;
        let y0 = sy_f.floor().clamp(0.0, (sh - 1) as f32) as usize;
        let y1 = (y0 + 1).min(sh - 1);
        let wy = (sy_f - y0 as f32).clamp(0.0, 1.0);

        for dx in 0..dw {
            let sx_f = ((dx as f32 + 0.5) * sw as f32 / dw as f32) - 0.5;
            let x0 = sx_f.floor().clamp(0.0, (sw - 1) as f32) as usize;
            let x1 = (x0 + 1).min(sw - 1);
            let wx = (sx_f - x0 as f32).clamp(0.0, 1.0);

            let idx00 = (y0 * sw + x0) * 4;
            let idx10 = (y0 * sw + x1) * 4;
            let idx01 = (y1 * sw + x0) * 4;
            let idx11 = (y1 * sw + x1) * 4;
            let dst_idx = (dy * dw + dx) * 4;

            for c in 0..4 {
                let v00 = src.rgba[idx00 + c] as f32;
                let v10 = src.rgba[idx10 + c] as f32;
                let v01 = src.rgba[idx01 + c] as f32;
                let v11 = src.rgba[idx11 + c] as f32;
                let top = v00 + (v10 - v00) * wx;
                let bot = v01 + (v11 - v01) * wx;
                let val = (top + (bot - top) * wy).round().clamp(0.0, 255.0) as u8;
                out[dst_idx + c] = val;
            }
        }
    }

    IconPixels {
        width: dst_w,
        height: dst_h,
        rgba: out,
    }
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicU64, Ordering};
    use std::time::{Instant, SystemTime, UNIX_EPOCH};

    use super::*;
    use crate::cache::{IconCache, compute_icon_cache_key, icon_cache_key_for_file};

    static TEST_SEQ: AtomicU64 = AtomicU64::new(0);

    struct TempDirGuard {
        path: PathBuf,
    }

    impl TempDirGuard {
        fn new(tag: &str) -> Self {
            let unique = format!(
                "fu_p0_4_icons_{tag}_{}_{}_{}",
                std::process::id(),
                SystemTime::now()
                    .duration_since(UNIX_EPOCH)
                    .map(|d| d.as_nanos())
                    .unwrap_or(0),
                TEST_SEQ.fetch_add(1, Ordering::Relaxed)
            );
            let path = std::env::temp_dir().join(unique);
            fs::create_dir_all(&path).expect("创建临时图标测试目录失败");
            Self { path }
        }
    }

    impl Drop for TempDirGuard {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.path);
        }
    }

    #[test]
    fn parse_display_icon_covers_all_formats() {
        assert_eq!(
            parse_display_icon(r#""C:\x\a.exe,0""#),
            Some(IconSource {
                path: PathBuf::from(r"C:\x\a.exe"),
                index: 0
            })
        );
        assert_eq!(
            parse_display_icon(r#""C:\x\a.exe",-101"#),
            Some(IconSource {
                path: PathBuf::from(r"C:\x\a.exe"),
                index: -101
            })
        );
        assert_eq!(
            parse_display_icon(r"C:\Program Files\App\a.exe,1"),
            Some(IconSource {
                path: PathBuf::from(r"C:\Program Files\App\a.exe"),
                index: 1
            })
        );
        assert_eq!(
            parse_display_icon(r"C:\Program Files\App\a.exe, -42"),
            Some(IconSource {
                path: PathBuf::from(r"C:\Program Files\App\a.exe"),
                index: -42
            })
        );
        assert_eq!(
            parse_display_icon(r"C:\Program Files\App\app.ico"),
            Some(IconSource {
                path: PathBuf::from(r"C:\Program Files\App\app.ico"),
                index: 0
            })
        );

        let env_parsed = parse_display_icon(r#"%SystemRoot%\System32\shell32.dll,0"#).unwrap();
        assert!(!env_parsed.path.to_string_lossy().contains('%'));
        assert_eq!(env_parsed.index, 0);

        let quoted_env = parse_display_icon(r#""%ProgramFiles%\Demo\demo.exe",-5"#).unwrap();
        assert!(!quoted_env.path.to_string_lossy().contains('%'));
        assert_eq!(quoted_env.index, -5);

        // 含逗号目录名且无索引后缀不应被误劈裂
        assert_eq!(
            parse_display_icon(r"C:\Vendor,Inc\App\app.ico"),
            Some(IconSource {
                path: PathBuf::from(r"C:\Vendor,Inc\App\app.ico"),
                index: 0
            })
        );

        // 非法或空串
        assert_eq!(parse_display_icon(""), None);
        assert_eq!(parse_display_icon("   "), None);
        assert_eq!(parse_display_icon(r#""""#), None);
        assert_eq!(parse_display_icon(",0"), None);
        assert_eq!(parse_display_icon("-101"), None);
        assert_eq!(parse_display_icon(r#""C:\x\a.exe",bad"#), None);
        assert_eq!(parse_display_icon("https://example.com/icon.ico"), None);
    }

    #[test]
    fn resolve_app_icon_source_fallbacks() {
        let root = TempDirGuard::new("resolve");
        let app_dir = root.path.join("MyTool");
        fs::create_dir_all(&app_dir).unwrap();

        let main_exe = app_dir.join("MyTool.exe");
        let uninst_exe = app_dir.join("uninstall.exe");
        fs::write(&main_exe, b"MZ-main").unwrap();
        fs::write(&uninst_exe, b"MZ-uninst").unwrap();

        // 1) 无 DisplayIcon 时从 InstallLocation 优先挑出主程序 MyTool.exe（而非 uninstall.exe）
        let app_no_icon = InstalledApp {
            key_name: "MyTool".into(),
            name: "MyTool 1.0".into(),
            install_location: app_dir.display().to_string(),
            uninstall_string: format!(r#""{}" /S"#, uninst_exe.display()),
            ..Default::default()
        };
        assert_eq!(
            resolve_app_icon_source(&app_no_icon),
            Some(IconSource {
                path: main_exe.clone(),
                index: 0
            })
        );

        // 2) 无 DisplayIcon 且无 InstallLocation 时回退到 UninstallString 的可执行文件
        let app_uninstall_only = InstalledApp {
            key_name: "OnlyUninst".into(),
            name: "Only Uninst".into(),
            uninstall_string: format!(r#""{}" /S"#, uninst_exe.display()),
            ..Default::default()
        };
        assert_eq!(
            resolve_app_icon_source(&app_uninstall_only),
            Some(IconSource {
                path: uninst_exe,
                index: 0
            })
        );

        // 3) 仅 msiexec.exe 时不返回通用系统宿主图标
        let msi_only = InstalledApp {
            key_name: "{12345678-1234-1234-1234-1234567890AB}".into(),
            name: "MSI Demo".into(),
            uninstall_string: "MsiExec.exe /X{12345678-1234-1234-1234-1234567890AB}".into(),
            is_msi: true,
            ..Default::default()
        };
        assert_eq!(resolve_app_icon_source(&msi_only), None);
    }

    #[test]
    fn extract_legacy_no_alpha_ico_preserves_mask_transparency() {
        let root = TempDirGuard::new("legacy_ico");
        let ico_path = root.path.join("legacy_no_alpha.ico");

        // 构造标准 32x32 24bpp（无 Alpha 通道）+ 1bpp AND 掩码的传统 .ico 文件：
        // 外围透明（AND=1），中心 16x16 红色不透明（AND=0）。
        let w = 32usize;
        let h = 32usize;
        let xor_stride = w * 3; // 96 字节（4 字节对齐）
        let xor_size = xor_stride * h;
        let and_stride = 4usize; // 32px / 8 = 4 字节（已 4 字节对齐）
        let and_size = and_stride * h;
        let dib_size = 40 + xor_size + and_size;

        let mut ico = Vec::with_capacity(6 + 16 + dib_size);
        // ICONDIR
        ico.extend_from_slice(&0u16.to_le_bytes()); // Reserved
        ico.extend_from_slice(&1u16.to_le_bytes()); // Type = 1 (ICO)
        ico.extend_from_slice(&1u16.to_le_bytes()); // Count = 1
        // ICONDIRENTRY
        ico.push(w as u8);
        ico.push(h as u8);
        ico.push(0); // ColorCount
        ico.push(0); // Reserved
        ico.extend_from_slice(&1u16.to_le_bytes()); // Planes
        ico.extend_from_slice(&24u16.to_le_bytes()); // BitCount = 24bpp (无 alpha)
        ico.extend_from_slice(&(dib_size as u32).to_le_bytes());
        ico.extend_from_slice(&(22u32).to_le_bytes()); // ImageOffset

        // BITMAPINFOHEADER (biHeight = 2 * h = 64，bottom-up)
        ico.extend_from_slice(&40u32.to_le_bytes());
        ico.extend_from_slice(&(w as i32).to_le_bytes());
        ico.extend_from_slice(&((h * 2) as i32).to_le_bytes());
        ico.extend_from_slice(&1u16.to_le_bytes()); // Planes
        ico.extend_from_slice(&24u16.to_le_bytes()); // BitCount
        ico.extend_from_slice(&0u32.to_le_bytes()); // BI_RGB
        ico.extend_from_slice(&((xor_size + and_size) as u32).to_le_bytes());
        ico.extend_from_slice(&0i32.to_le_bytes());
        ico.extend_from_slice(&0i32.to_le_bytes());
        ico.extend_from_slice(&0u32.to_le_bytes());
        ico.extend_from_slice(&0u32.to_le_bytes());

        // XOR bitmap (BGR, bottom-up)：中心 [8..24, 8..24] 为纯红 (0,0,255)，其余全黑
        for y in 0..h {
            for x in 0..w {
                if (8..24).contains(&x) && (8..24).contains(&y) {
                    ico.extend_from_slice(&[0, 0, 255]); // BGR
                } else {
                    ico.extend_from_slice(&[0, 0, 0]);
                }
            }
        }
        // AND mask (1bpp, MSB first, bottom-up)：中心 [8..24, 8..24] 为 0（不透明），外围为 1（透明）
        for y in 0..h {
            let row_bits: u32 = if (8..24).contains(&y) {
                0xFF00_00FFu32 // x in 0..8 -> 1, 8..24 -> 0, 24..32 -> 1
            } else {
                0xFFFF_FFFFu32
            };
            ico.extend_from_slice(&row_bits.to_be_bytes());
        }

        fs::write(&ico_path, &ico).unwrap();

        let src = IconSource {
            path: ico_path,
            index: 0,
        };
        let px = extract_icon_rgba(&src, 32).expect("提取传统 24bpp .ico 应当成功");
        assert_eq!(px.width, 32);
        assert_eq!(px.height, 32);

        // 左上角 (0, 0) 必须由 AND 掩码保留为全透明
        assert_eq!(&px.rgba[0..4], &[0, 0, 0, 0]);
        // 中心 (16, 16) 必须为不透明红色，绝不能因缺少 Alpha 字节变成全透明
        let center = (16 * 32 + 16) * 4;
        assert_eq!(&px.rgba[center..center + 4], &[255, 0, 0, 255]);
    }

    #[test]
    fn extract_icon_rgba_and_cache_speed_comparison() {
        let root = TempDirGuard::new("extract_perf");
        let cache_file = root.path.join("icons.bin");

        let mut sources = vec![
            parse_display_icon(r"%SystemRoot%\System32\shell32.dll,0").unwrap(),
            parse_display_icon(r"%SystemRoot%\System32\cmd.exe,0").unwrap(),
            parse_display_icon(r"%SystemRoot%\System32\notepad.exe,0").unwrap(),
        ];
        // 补充更多真实系统图标，模拟冷启动批量首帧对比
        for idx in 1..=25 {
            sources.push(IconSource {
                path: parse_display_icon(r"%SystemRoot%\System32\shell32.dll,0")
                    .unwrap()
                    .path,
                index: idx,
            });
        }

        // 首次提取：真实 Win32 提取并写入缓存
        let t_extract_start = Instant::now();
        let mut cache = IconCache::new();
        let mut extracted_keys = Vec::new();
        for (i, src) in sources.iter().enumerate() {
            let resolved = resolve_icon_file_path(&src.path).unwrap();
            let pixels = extract_icon_rgba(src, 32).expect("提取本机系统图标应当成功");
            assert_eq!(pixels.width, 32, "{}", src.path.display());
            assert_eq!(pixels.height, 32, "{}", src.path.display());
            assert_eq!(pixels.rgba.len(), 32 * 32 * 4);
            if i < 3 {
                assert!(
                    pixels.has_non_zero_pixel(),
                    "{} 提取结果不应全为零",
                    src.path.display()
                );
                assert!(
                    pixels.has_visible_alpha(),
                    "{} 提取结果不应全透明",
                    src.path.display()
                );
            }

            let key = icon_cache_key_for_file(&resolved, src.index, 32)
                .unwrap_or_else(|| compute_icon_cache_key(&resolved, src.index, 32, 0, 0, 0));
            cache.insert(key, pixels);
            extracted_keys.push(key);
        }
        let first_extract_elapsed = t_extract_start.elapsed();
        cache.save(&cache_file).unwrap();

        // 二次启动：从磁盘 icons.bin 批量加载并按键命中
        let t_cache_start = Instant::now();
        let loaded = IconCache::load(&cache_file);
        for key in &extracted_keys {
            let hit = loaded.get(*key).expect("二次缓存加载应当命中");
            assert_eq!(hit.width, 32);
            assert_eq!(hit.height, 32);
        }
        let cache_load_elapsed = t_cache_start.elapsed();

        println!(
            "[P0-4 图标性能对比] 首次提取 {} 个系统图标耗时: {:?} | 二次磁盘缓存加载+命中耗时: {:?}",
            sources.len(),
            first_extract_elapsed,
            cache_load_elapsed
        );
    }

    #[test]
    fn resolve_msix_mrt_logo_and_decode_png_rgba() {
        let root = TempDirGuard::new("png_mrt");
        let assets = root.path.join("Assets");
        fs::create_dir_all(&assets).unwrap();

        // 构造一个 2x2 RGBA PNG 文件到 StoreLogo.scale-100.png
        let scaled_png = assets.join("StoreLogo.scale-100.png");
        let mut png_bytes = Vec::new();
        {
            let mut encoder = png::Encoder::new(&mut png_bytes, 2, 2);
            encoder.set_color(png::ColorType::Rgba);
            encoder.set_depth(png::BitDepth::Eight);
            let mut writer = encoder.write_header().unwrap();
            writer
                .write_image_data(&[
                    255, 0, 0, 255, 0, 255, 0, 255, 0, 0, 255, 255, 255, 255, 255, 128,
                ])
                .unwrap();
        }
        fs::write(&scaled_png, &png_bytes).unwrap();

        // 也放一个 contrast-white 干扰文件，确保偏好常规 scale-100
        fs::write(
            assets.join("StoreLogo.scale-200_contrast-white.png"),
            &png_bytes,
        )
        .unwrap();

        let manifest_logo = assets.join("StoreLogo.png");
        let resolved = resolve_msix_logo_path(&manifest_logo).expect("应解析到 scale-100 变体");
        assert_eq!(resolved, scaled_png);

        // 通过 extract_icon_rgba 直接从虚拟基础路径解析并缩放到 32x32 RGBA
        let px = extract_icon_rgba(
            &IconSource {
                path: manifest_logo,
                index: 0,
            },
            32,
        )
        .expect("PNG 图标提取应当成功");
        assert_eq!(px.width, 32);
        assert_eq!(px.height, 32);
        assert!(px.has_non_zero_pixel());
        assert!(px.has_visible_alpha());
    }
}
