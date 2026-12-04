//! 后台富化引擎（图标提取与目录真实体积计算，与 UI 无关）。
//!
//! - [`icons`]：解析 `DisplayIcon` / 推导回退程序路径，并提取 32bpp RGBA 图标像素
//! - [`dir_size`]：低 I/O 优先级并行目录真实占用体积计算（含系统目录保护、重解析点跳过与云占位符过滤）

pub mod dir_size;
pub mod icons;

use thiserror::Error;

pub use dir_size::{compute_dir_size_bytes, is_protected_dir_for_size};
pub use icons::{
    IconSource, extract_icon_rgba, parse_display_icon, resolve_app_icon_source,
    resolve_icon_file_path,
};

/// 后台富化模块统一错误类型。
#[derive(Debug, Error)]
pub enum EnrichError {
    /// 目标图标像素尺寸非法（例如 `0` 或过大）。
    #[error("图标目标尺寸无效：{0}")]
    InvalidIconSize(u32),

    /// 未能定位到有效的图标源文件。
    #[error("图标源文件不存在或无法解析：{0}")]
    SourceNotFound(String),

    /// 从可执行文件/DLL/`.ico` 提取图标句柄失败。
    #[error("提取图标失败（{path}，索引 {index}）：{reason}")]
    IconExtractFailed {
        /// 图标源文件路径。
        path: String,
        /// 图标资源索引。
        index: i32,
        /// 失败原因说明。
        reason: String,
    },

    /// 将 `HICON` 解码为 32bpp RGBA 位图失败。
    #[error("解码图标位图像素失败：{0}")]
    IconBitmapDecode(String),

    /// 目录命中系统/用户公共目录保护黑名单，拒绝遍历计算。
    #[error("受保护的系统或公共目录，禁止计算体积：{0}")]
    ProtectedDirectory(String),

    /// 目标目录不存在或无法访问。
    #[error("目录不存在或无法访问：{0}")]
    PathNotFound(String),

    /// 传入路径不是目录。
    #[error("目标路径不是目录：{0}")]
    NotADirectory(String),

    /// 任务在执行期间被取消。
    #[error("后台富化操作已取消")]
    Cancelled,

    /// Win32 系统调用返回异常。
    #[error("Win32 调用失败（{context}）：{message}")]
    Win32 {
        /// 失败调用的上下文说明。
        context: &'static str,
        /// 详细错误描述。
        message: String,
    },
}
