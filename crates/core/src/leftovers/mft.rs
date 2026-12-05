//! Tier 2 NTFS MFT 全盘极速索引与增量维护引擎（P3-4 子任务 A）。
//!
//! # 核心架构与内存工程
//! - **紧凑内存索引（[`CompactMftIndex`]）**：
//!   - 严禁逐节点分配 `String` 或 `HashMap`；
//!   - 所有文件名以 UTF-8 紧凑拼接在单一连续字节池 `name_arena: Vec<u8>` 中；
//!   - 节点数组 `entries: Vec<MftEntry>` 每个条目固定 32 字节（`frn`、`parent_frn`、`name_offset`、
//!     `file_attributes`、`name_len`、`volume_idx`、`flags`）；
//!   - FRN 查找索引 `lookup` 为按 `(volume_idx, frn)` 排序的扁平切片（16 字节/槽位），二分查找定位节点，
//!     并按需沿父引用链重构完整路径（带循环引用检测与 `max_depth` 保护）。
//! - **按需读取与 Worker IPC**：
//!   - 通过 `GetLogicalDriveStringsW` + `GetDriveTypeW` + `GetVolumeInformationW` 仅对本地固定 NTFS 卷
//!     打开 `\\.\X:` 调用 `FSCTL_ENUM_USN_DATA`（`MFT_ENUM_DATA_V1` 优先，回退 `V0`）直接流式入池；
//!   - ReFS、FAT32、exFAT、网络驱动器或未提权拒访卷均生成结构化 [`VolumeMftStatus`] 跳过说明，绝不崩溃；
//!   - 会话内通过 `FSCTL_READ_USN_JOURNAL`（复用 [`crate::trace::usn_journal`] 解析能力）增量维护创建、
//!     删除与重命名事件，并在会话结束或 Drop 时完整释放内存。
//! - **两大消费入口**：
//!   1. **全盘深度扫描（[`search_mft_leftovers`]）**：按 [`MatchTerms`] 检索全盘目录与文件名，
//!      输出仅含中/低置信度倾向证据的 [`LeftoverItem`]，强制经过 P1-4 [`evaluate_leftovers`] 安全裁决；
//!   2. **便携软件候选目录发现（`discover_portable_candidate_dirs`）**：快速定位包含非通用 `.exe`
//!      且未被已安装软件覆盖的目录，供 `sources::portable` 提取 PE 元数据。

use std::collections::HashSet;
use std::ffi::c_void;
use std::fs;
use std::mem::size_of;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use rayon::prelude::*;
use serde::{Deserialize, Serialize};
use thiserror::Error;
use windows::Win32::Foundation::{
    ERROR_ACCESS_DENIED, ERROR_HANDLE_EOF, ERROR_INVALID_FUNCTION, ERROR_INVALID_PARAMETER,
    ERROR_JOURNAL_DELETE_IN_PROGRESS, ERROR_JOURNAL_ENTRY_DELETED, ERROR_JOURNAL_NOT_ACTIVE,
    ERROR_NOT_SUPPORTED, GENERIC_READ,
};
use windows::Win32::Storage::FileSystem::{
    BY_HANDLE_FILE_INFORMATION, CreateFileW, FILE_ATTRIBUTE_DIRECTORY, FILE_ATTRIBUTE_NORMAL,
    FILE_ATTRIBUTE_REPARSE_POINT, FILE_FLAG_BACKUP_SEMANTICS, FILE_ID_INFO, FILE_SHARE_DELETE,
    FILE_SHARE_READ, FILE_SHARE_WRITE, FileIdInfo, GetDriveTypeW, GetFileInformationByHandle,
    GetFileInformationByHandleEx, GetLogicalDriveStringsW, GetVolumeInformationW, OPEN_EXISTING,
};
use windows::Win32::System::IO::DeviceIoControl;
use windows::Win32::System::Ioctl::{
    FSCTL_ENUM_USN_DATA, FSCTL_QUERY_USN_JOURNAL, FSCTL_READ_USN_JOURNAL, MFT_ENUM_DATA_V0,
    MFT_ENUM_DATA_V1, READ_USN_JOURNAL_DATA_V0, READ_USN_JOURNAL_DATA_V1, USN_JOURNAL_DATA_V0,
    USN_REASON_BASIC_INFO_CHANGE, USN_REASON_DATA_EXTEND, USN_REASON_DATA_OVERWRITE,
    USN_REASON_DATA_TRUNCATION, USN_REASON_FILE_CREATE, USN_REASON_FILE_DELETE,
    USN_REASON_RENAME_NEW_NAME, USN_REASON_RENAME_OLD_NAME,
};
use windows::core::{Error as WinError, HSTRING};

use crate::ipc::client::ElevatedClient;
use crate::ipc::protocol::{
    IpcMftSearchMatch, IpcMftSessionSummary, IpcVolumeMftStatus, Request, Response,
};
use crate::ipc::{IpcError, OwnedHandle};
use crate::model::{Evidence, InstalledApp, LeftoverItem, LeftoverKind, LeftoverLocation};
use crate::quarantine::reg_hive::is_current_process_elevated;
use crate::safety::{EvaluatedLeftovers, SafetyContext, evaluate_leftovers};
use crate::trace::usn_journal::{
    RawUsnRecord, USN_RECORD_V2_HEADER_SIZE, USN_RECORD_V3_HEADER_SIZE, UsnFileId,
    parse_read_usn_journal_output,
};

use super::files::compute_dir_size;
use super::{
    MatchTerms, ScanContext, is_generic_exe_name, is_unsafe_substring_anchor, is_valid_match_term,
    make_leftover_item, match_name_against_terms, match_terms, normalize_path_buf,
};

/// `GetDriveTypeW`：本地固定磁盘（`DRIVE_FIXED`）。
const WIN32_DRIVE_FIXED: u32 = 3;

/// `GetDriveTypeW`：网络驱动器（`DRIVE_REMOTE`）。
const WIN32_DRIVE_REMOTE: u32 = 4;

/// 默认路径向上追溯最大深度（防循环引用或畸形深目录）。
pub const DEFAULT_MAX_PATH_DEPTH: usize = 256;

/// 全盘 MFT 内存索引单次会话软上限（1500 万条节点约占 ~1 GiB 堆内存），
/// 超出时自动截断并降级至常规热点扫描，防止超大盘/海量小文件场景引发 Worker OOM。
pub const MAX_MFT_INDEX_ENTRIES: usize = 15_000_000;

/// `FSCTL_ENUM_USN_DATA` 单次 IOCTL 输出缓冲区大小（256 KiB）。
const MFT_ENUM_BUFFER_BYTES: usize = 256 * 1024;

/// `FSCTL_READ_USN_JOURNAL` 单次增量读取缓冲区大小（64 KiB）。
const MFT_DELTA_BUFFER_BYTES: usize = 64 * 1024;

/// 增量追加查找表达到该阈值时合并回主有序查找切片。
const RECENT_LOOKUP_MERGE_THRESHOLD: usize = 4096;

/// `MftEntry::flags`：条目已被 USN `FILE_DELETE` 或未完成的 `RENAME_OLD_NAME` 标记为删除。
const ENTRY_FLAG_DELETED: u32 = 1 << 0;

/// MFT 增量维护关注的全部 `USN_REASON_*` 掩码。
const MFT_DELTA_REASON_MASK: u32 = USN_REASON_FILE_CREATE
    | USN_REASON_FILE_DELETE
    | USN_REASON_RENAME_OLD_NAME
    | USN_REASON_RENAME_NEW_NAME
    | USN_REASON_BASIC_INFO_CHANGE
    | USN_REASON_DATA_EXTEND
    | USN_REASON_DATA_OVERWRITE
    | USN_REASON_DATA_TRUNCATION;

/// Tier 2 MFT 索引构建、刷新与检索相关错误。
#[derive(Debug, Error)]
pub enum MftError {
    /// Windows 系统调用失败。
    #[error("Windows MFT 调用失败（{context}，错误码 {code:#010x}）：{message}")]
    Win32 {
        /// 发生错误的调用上下文。
        context: &'static str,
        /// Win32 错误码。
        code: u32,
        /// 详细错误说明。
        message: String,
    },

    /// 提权 Worker IPC 通信失败。
    #[error("MFT 提权 Worker 通信失败：{0}")]
    Ipc(#[from] IpcError),

    /// MFT / USN 原始字节流格式非法。
    #[error("MFT 记录字节流解析失败：{0}")]
    InvalidRecord(String),

    /// 文件名总字节池超出 `u32::MAX` 上限。
    #[error("MFT 文件名字符池超出 u32 偏移上限（当前 {0} 字节）")]
    ArenaOverflow(usize),

    /// 节点数量超出 `u32::MAX` 上限。
    #[error("MFT 节点数量超出 u32 下标上限（当前 {0} 项）")]
    NodeLimitExceeded(usize),

    /// 卷数量超出 `u16::MAX` 上限。
    #[error("MFT 卷数量超出 u16 上限")]
    VolumeLimitExceeded,

    /// 需要管理员权限但当前既未提权也未连接 Worker。
    #[error("读取 NTFS MFT 需要管理员权限：{0}")]
    ElevationRequired(String),

    /// 用户取消了 UAC 提权授权。
    #[error("用户取消了管理员提权，已降级跳过 Tier 2 MFT 全盘扫描")]
    ElevationCancelled,
}

/// 单个逻辑卷的 MFT 索引状态与跳过原因说明。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VolumeMftStatus {
    /// 盘符（如 `"C:"`）。
    pub drive: String,
    /// 文件系统名称（如 `"NTFS"`、`"ReFS"`、`"FAT32"`、`"exFAT"`、`"Network"`）。
    pub filesystem: String,
    /// 若跳过该卷，给出结构化的简体中文原因；成功索引时为 `None`。
    pub skipped_reason: Option<String>,
    /// 本卷当前已索引的有效 MFT 记录条数。
    pub indexed_count: u64,
    /// 本卷对应的当前 USN 增量游标（`NextUsn`）；未启用 USN 或跳过时为 `0`。
    pub next_usn: i64,
    /// 本卷当前 `UsnJournalID`；未启用 USN 或跳过时为 `0`。
    pub journal_id: u64,
}

impl From<&VolumeMftStatus> for IpcVolumeMftStatus {
    fn from(s: &VolumeMftStatus) -> Self {
        Self {
            drive: s.drive.clone(),
            filesystem: s.filesystem.clone(),
            skipped_reason: s.skipped_reason.clone(),
            indexed_count: s.indexed_count,
            next_usn: s.next_usn,
            journal_id: s.journal_id,
        }
    }
}

impl From<IpcVolumeMftStatus> for VolumeMftStatus {
    fn from(s: IpcVolumeMftStatus) -> Self {
        Self {
            drive: s.drive,
            filesystem: s.filesystem,
            skipped_reason: s.skipped_reason,
            indexed_count: s.indexed_count,
            next_usn: s.next_usn,
            journal_id: s.journal_id,
        }
    }
}

/// 卷在内存索引中的轻量元数据。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VolumeMftMeta {
    /// 盘符（如 `"C:"`）。
    pub drive: String,
    /// 文件系统名称（如 `"NTFS"`）。
    pub filesystem: String,
    /// 卷根目录 FRN（典型 NTFS 为 `0x00050000_00000005`）。
    pub root_frn: u64,
    /// 若父节点不在索引中且低 48 位为 MFT 槽位 `5`，是否视为卷根目录兜底。
    pub ntfs_slot5_fallback: bool,
}

/// 紧凑内存索引中的单个文件/目录节点（固定 32 字节，无单独堆分配）。
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MftEntry {
    /// NTFS 文件引用编号（FRN）。
    pub frn: u64,
    /// 父目录引用编号。
    pub parent_frn: u64,
    /// 文件名在 `CompactMftIndex::name_arena` 中的起始字节偏移。
    pub name_offset: u32,
    /// Win32 `FILE_ATTRIBUTE_*` 属性掩码。
    pub file_attributes: u32,
    /// 文件名 UTF-8 字节长度。
    pub name_len: u16,
    /// 所属卷在 `CompactMftIndex::volumes` 中的下标。
    pub volume_idx: u16,
    /// 内部状态标志（如 `ENTRY_FLAG_DELETED`）。
    pub flags: u32,
}

impl MftEntry {
    /// 是否为目录节点。
    #[inline]
    pub fn is_dir(&self) -> bool {
        (self.file_attributes & FILE_ATTRIBUTE_DIRECTORY.0) != 0
    }

    /// 是否为重解析点（符号链接 / 目录联接）。
    #[inline]
    pub fn is_reparse(&self) -> bool {
        (self.file_attributes & FILE_ATTRIBUTE_REPARSE_POINT.0) != 0
    }

    /// 是否已被增量 USN 删除事件标记为失效。
    #[inline]
    pub fn is_deleted(&self) -> bool {
        (self.flags & ENTRY_FLAG_DELETED) != 0
    }
}

/// 紧凑 FRN 查找表槽位（16 字节，支持多卷同 FRN 隔离）。
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct FrnLookupSlot {
    frn: u64,
    node_idx: u32,
    volume_idx: u16,
    _reserved: u16,
}

/// `CompactMftIndex` 内存占用细项统计。
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct MftMemoryBreakdown {
    /// `entries` 扁平节点数组占用字节数。
    pub entries_bytes: usize,
    /// `name_arena` 连续文件名池占用字节数。
    pub arena_bytes: usize,
    /// 有序 FRN 查找表占用字节数。
    pub lookup_bytes: usize,
    /// 卷元数据占用字节数。
    pub volumes_bytes: usize,
    /// 全部堆内存合计字节数。
    pub total_bytes: usize,
    /// 节点总数（含已标记删除槽位）。
    pub entry_count: usize,
    /// 当前活跃有效节点数。
    pub live_entry_count: usize,
}

/// 单批增量 USN 记录应用统计。
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct MftIncrementalStats {
    /// 新建节点数量。
    pub applied_creates: usize,
    /// 删除节点数量。
    pub applied_deletes: usize,
    /// 重命名/移动更新数量。
    pub applied_renames: usize,
    /// 属性或其它元信息更新数量。
    pub applied_updates: usize,
}

/// MFT 检索命中的匹配路径记录。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MftPathMatch {
    /// 重构后的完整磁盘路径。
    pub path: PathBuf,
    /// 是否为目录。
    pub is_dir: bool,
    /// 所属卷盘符（如 `"C:"`）。
    pub volume_drive: String,
    /// 命中的特征词（如软件名、可执行文件名或发布者名）。
    pub matched_term: String,
    /// Tier 2 MFT 命中方式说明。
    pub match_reason: String,
    /// 末端名称是否与软件词/可执行文件词根精确一致（供区分中/低置信度）。
    pub is_exact_match: bool,
    /// 是否仅命中了发布者名称（需接受同厂商父目录保护校验）。
    pub is_publisher_only: bool,
}

impl From<&MftPathMatch> for IpcMftSearchMatch {
    fn from(m: &MftPathMatch) -> Self {
        Self {
            path: m.path.display().to_string(),
            is_dir: m.is_dir,
            volume_drive: m.volume_drive.clone(),
            matched_term: m.matched_term.clone(),
            match_reason: m.match_reason.clone(),
            is_exact_match: m.is_exact_match,
            is_publisher_only: m.is_publisher_only,
        }
    }
}

impl From<IpcMftSearchMatch> for MftPathMatch {
    fn from(m: IpcMftSearchMatch) -> Self {
        Self {
            path: PathBuf::from(m.path),
            is_dir: m.is_dir,
            volume_drive: m.volume_drive,
            matched_term: m.matched_term,
            match_reason: m.match_reason,
            is_exact_match: m.is_exact_match,
            is_publisher_only: m.is_publisher_only,
        }
    }
}

/// 紧凑的全盘 NTFS MFT 内存文件索引（无逐节点 `String` 或 `HashMap`）。
#[derive(Debug, Clone, Default)]
pub struct CompactMftIndex {
    name_arena: Vec<u8>,
    entries: Vec<MftEntry>,
    lookup: Vec<FrnLookupSlot>,
    recent_lookup: Vec<FrnLookupSlot>,
    volumes: Vec<VolumeMftMeta>,
    live_count: usize,
}

impl CompactMftIndex {
    /// 创建空紧凑 MFT 索引。
    pub fn new() -> Self {
        Self::default()
    }

    /// 按预估节点与名称字节池容量创建紧凑 MFT 索引，减少大批量写入时的扩容重分配。
    pub fn with_capacity(entry_capacity: usize, arena_capacity: usize) -> Self {
        Self {
            name_arena: Vec::with_capacity(arena_capacity),
            entries: Vec::with_capacity(entry_capacity),
            lookup: Vec::with_capacity(entry_capacity),
            recent_lookup: Vec::new(),
            volumes: Vec::new(),
            live_count: 0,
        }
    }

    /// 注册一个卷元数据并返回其 `volume_idx`。
    pub fn add_volume(&mut self, meta: VolumeMftMeta) -> Result<u16, MftError> {
        let idx = u16::try_from(self.volumes.len()).map_err(|_| MftError::VolumeLimitExceeded)?;
        self.volumes.push(meta);
        Ok(idx)
    }

    /// 返回已注册的卷元数据切片。
    pub fn volumes(&self) -> &[VolumeMftMeta] {
        &self.volumes
    }

    /// 返回所有已存储节点数（含已删除槽位）。
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    /// 返回当前仍活跃未删除的节点数。
    pub fn live_len(&self) -> usize {
        self.live_count
    }

    /// 判断索引是否为空。
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// 彻底释放索引占用的所有堆内存。
    pub fn clear(&mut self) {
        self.name_arena = Vec::new();
        self.entries = Vec::new();
        self.lookup = Vec::new();
        self.recent_lookup = Vec::new();
        self.volumes = Vec::new();
        self.live_count = 0;
    }

    /// 向索引追加一个 UTF-8 名称的文件/目录节点（批量构建后须调用 [`Self::finalize`]）。
    pub fn push_entry_str(
        &mut self,
        volume_idx: u16,
        frn: u64,
        parent_frn: u64,
        file_attributes: u32,
        name: &str,
    ) -> Result<u32, MftError> {
        if self.entries.len() >= MAX_MFT_INDEX_ENTRIES {
            return Err(MftError::NodeLimitExceeded(self.entries.len()));
        }
        let name_bytes = name.as_bytes();
        let node_idx = u32::try_from(self.entries.len())
            .map_err(|_| MftError::NodeLimitExceeded(self.entries.len()))?;
        let name_offset = u32::try_from(self.name_arena.len())
            .map_err(|_| MftError::ArenaOverflow(self.name_arena.len()))?;
        let clamped_len = name_bytes.len().min(u16::MAX as usize);
        let name_len = clamped_len as u16;

        self.name_arena
            .extend_from_slice(&name_bytes[..clamped_len]);
        self.entries.push(MftEntry {
            frn,
            parent_frn,
            name_offset,
            file_attributes,
            name_len,
            volume_idx,
            flags: 0,
        });
        self.lookup.push(FrnLookupSlot {
            frn,
            node_idx,
            volume_idx,
            _reserved: 0,
        });
        self.live_count += 1;
        Ok(node_idx)
    }

    /// 将 UTF-16LE 文件名零中间分配地直接转码写入 `name_arena` 并插入节点。
    pub fn push_entry_utf16(
        &mut self,
        volume_idx: u16,
        frn: u64,
        parent_frn: u64,
        file_attributes: u32,
        name_utf16: &[u16],
    ) -> Result<u32, MftError> {
        if self.entries.len() >= MAX_MFT_INDEX_ENTRIES {
            return Err(MftError::NodeLimitExceeded(self.entries.len()));
        }
        let node_idx = u32::try_from(self.entries.len())
            .map_err(|_| MftError::NodeLimitExceeded(self.entries.len()))?;
        let start_offset = self.name_arena.len();
        let name_offset =
            u32::try_from(start_offset).map_err(|_| MftError::ArenaOverflow(start_offset))?;

        let mut utf8_buf = [0u8; 4];
        for ch_res in char::decode_utf16(name_utf16.iter().copied()) {
            let ch = ch_res.unwrap_or(char::REPLACEMENT_CHARACTER);
            let encoded = ch.encode_utf8(&mut utf8_buf);
            let written = self.name_arena.len() - start_offset;
            if written + encoded.len() > u16::MAX as usize {
                break;
            }
            self.name_arena.extend_from_slice(encoded.as_bytes());
        }

        let name_len = (self.name_arena.len() - start_offset) as u16;
        self.entries.push(MftEntry {
            frn,
            parent_frn,
            name_offset,
            file_attributes,
            name_len,
            volume_idx,
            flags: 0,
        });
        self.lookup.push(FrnLookupSlot {
            frn,
            node_idx,
            volume_idx,
            _reserved: 0,
        });
        self.live_count += 1;
        Ok(node_idx)
    }

    /// 完成批量写入后排序并去重 FRN 查找索引，同时收缩底层 `Vec` 多余倍增容量以压缩内存。
    pub fn finalize(&mut self) {
        if !self.recent_lookup.is_empty() {
            self.lookup.append(&mut self.recent_lookup);
        }
        // 按 (volume_idx, frn) 排序，若存在重复 FRN 保留最新节点下标（逆序 node_idx 使最新排在前面）。
        self.lookup.sort_unstable_by(|a, b| {
            a.volume_idx
                .cmp(&b.volume_idx)
                .then_with(|| a.frn.cmp(&b.frn))
                .then_with(|| b.node_idx.cmp(&a.node_idx))
        });
        self.lookup
            .dedup_by(|a, b| a.volume_idx == b.volume_idx && a.frn == b.frn);

        self.name_arena.shrink_to_fit();
        self.entries.shrink_to_fit();
        self.lookup.shrink_to_fit();
        self.recent_lookup.shrink_to_fit();
    }

    /// 按下标获取只读 [`MftEntry`]。
    #[inline]
    pub fn entry(&self, node_idx: u32) -> Option<&MftEntry> {
        self.entries.get(node_idx as usize)
    }

    /// 零分配获取条目名称原始 UTF-8 字节切片（用于高速字节预过滤）。
    #[inline]
    pub fn entry_name_bytes(&self, entry: &MftEntry) -> &[u8] {
        let start = entry.name_offset as usize;
        let end = start.saturating_add(entry.name_len as usize);
        self.name_arena.get(start..end).unwrap_or(&[])
    }

    /// 零分配获取条目名称字符串切片。
    #[inline]
    pub fn entry_name(&self, entry: &MftEntry) -> &str {
        std::str::from_utf8(self.entry_name_bytes(entry)).unwrap_or("")
    }

    /// 通过有序查找切片执行二分查找定位 `(volume_idx, frn)` 对应的 `node_idx`。
    #[inline]
    pub fn lookup_node(&self, volume_idx: u16, frn: u64) -> Option<u32> {
        if let Ok(pos) = self.lookup.binary_search_by(|slot| {
            slot.volume_idx
                .cmp(&volume_idx)
                .then_with(|| slot.frn.cmp(&frn))
        }) {
            return Some(self.lookup[pos].node_idx);
        }
        if !self.recent_lookup.is_empty()
            && let Ok(pos) = self.recent_lookup.binary_search_by(|slot| {
                slot.volume_idx
                    .cmp(&volume_idx)
                    .then_with(|| slot.frn.cmp(&frn))
            })
        {
            return Some(self.recent_lookup[pos].node_idx);
        }
        None
    }

    /// 按需沿 `parent_frn` 链向上重构完整绝对路径（默认最大深度 [`DEFAULT_MAX_PATH_DEPTH`]）。
    pub fn reconstruct_path(&self, node_idx: u32) -> Option<PathBuf> {
        self.reconstruct_path_with_max_depth(node_idx, DEFAULT_MAX_PATH_DEPTH)
    }

    /// 带显式 `max_depth` 与环路保护的路径重构；遇到环路、超深或已删除/孤立父链时返回 `None`。
    pub fn reconstruct_path_with_max_depth(
        &self,
        node_idx: u32,
        max_depth: usize,
    ) -> Option<PathBuf> {
        if max_depth == 0 {
            return None;
        }
        let first_entry = self.entries.get(node_idx as usize)?;
        if first_entry.is_deleted() {
            return None;
        }
        let vol_idx = first_entry.volume_idx;
        let vol = self.volumes.get(vol_idx as usize)?;

        let capped_depth = max_depth.min(DEFAULT_MAX_PATH_DEPTH);
        let mut chain = [0u32; DEFAULT_MAX_PATH_DEPTH];
        let mut depth = 0usize;
        let mut cur_idx = node_idx;

        loop {
            if depth >= capped_depth {
                return None;
            }
            let entry = self.entries.get(cur_idx as usize)?;
            if entry.is_deleted() || entry.volume_idx != vol_idx {
                return None;
            }
            if chain[..depth].contains(&cur_idx) {
                // 检测到显式循环父链
                return None;
            }
            chain[depth] = cur_idx;
            depth += 1;

            let parent_frn = entry.parent_frn;
            if parent_frn == entry.frn {
                // 自环节点（除非是根节点自身无名占位，否则拒绝）
                return None;
            }
            if parent_frn == vol.root_frn {
                break;
            }
            if let Some(parent_idx) = self.lookup_node(vol_idx, parent_frn) {
                if chain[..depth].contains(&parent_idx) {
                    return None;
                }
                cur_idx = parent_idx;
            } else if vol.ntfs_slot5_fallback && is_ntfs_root_slot5(parent_frn) {
                break;
            } else {
                // 父目录不在索引中（例如已删除孤儿或内部元数据子项）
                return None;
            }
        }

        // 若调用方传入过超出默认上限的 max_depth，上面以 DEFAULT_MAX_PATH_DEPTH 限制；
        // 但若用户显式要求更小的 max_depth，上面的 depth >= capped_depth 已准确截断。
        let mut total_len = vol.drive.len();
        for &idx in &chain[..depth] {
            let entry = self.entries.get(idx as usize)?;
            let seg = self.entry_name(entry);
            if seg.is_empty() {
                return None;
            }
            total_len = total_len.saturating_add(1 + seg.len());
        }

        let mut path_str = String::with_capacity(total_len);
        path_str.push_str(&vol.drive);
        for &idx in chain[..depth].iter().rev() {
            let entry = self.entries.get(idx as usize)?;
            let seg = self.entry_name(entry);
            path_str.push('\\');
            path_str.push_str(seg);
        }
        Some(PathBuf::from(path_str))
    }

    /// 精确估算紧凑索引的堆内存占用字节数（`name_arena` + `entries` + `lookup` + `volumes`）。
    pub fn estimated_heap_bytes(&self) -> usize {
        self.memory_breakdown().total_bytes
    }

    /// 返回包含各组成部分字节数的详细堆内存占用分解。
    pub fn memory_breakdown(&self) -> MftMemoryBreakdown {
        let entries_bytes = self
            .entries
            .capacity()
            .saturating_mul(size_of::<MftEntry>());
        let arena_bytes = self.name_arena.capacity();
        let lookup_bytes = self
            .lookup
            .capacity()
            .saturating_add(self.recent_lookup.capacity())
            .saturating_mul(size_of::<FrnLookupSlot>());
        let volumes_bytes = self
            .volumes
            .capacity()
            .saturating_mul(size_of::<VolumeMftMeta>())
            .saturating_add(
                self.volumes
                    .iter()
                    .map(|v| v.drive.capacity() + v.filesystem.capacity())
                    .sum::<usize>(),
            );

        MftMemoryBreakdown {
            entries_bytes,
            arena_bytes,
            lookup_bytes,
            volumes_bytes,
            total_bytes: entries_bytes + arena_bytes + lookup_bytes + volumes_bytes,
            entry_count: self.entries.len(),
            live_entry_count: self.live_count,
        }
    }

    /// 解析 `FSCTL_ENUM_USN_DATA` 单次 IOCTL 完整输出缓冲（前 8 字节 `NextStartFRN` + 记录流）。
    pub fn ingest_mft_enum_output(
        &mut self,
        volume_idx: u16,
        ioctl_output: &[u8],
    ) -> Result<(u64, usize), MftError> {
        if ioctl_output.len() < 8 {
            return Err(MftError::InvalidRecord(format!(
                "FSCTL_ENUM_USN_DATA 输出长度不足 8 字节（实际 {} 字节）",
                ioctl_output.len()
            )));
        }
        let next_frn = read_u64_le(ioctl_output, 0)?;
        let count = self.ingest_mft_enum_records_into(volume_idx, &ioctl_output[8..])?;
        Ok((next_frn, count))
    }

    /// 从连续 `USN_RECORD_V2` / `USN_RECORD_V3` 字节流直接零中间分配解析并入池。
    pub fn ingest_mft_enum_records_into(
        &mut self,
        volume_idx: u16,
        records_bytes: &[u8],
    ) -> Result<usize, MftError> {
        let mut offset = 0usize;
        let mut count = 0usize;
        let mut utf16_scratch: Vec<u16> = Vec::with_capacity(128);

        while offset < records_bytes.len() {
            let remaining = &records_bytes[offset..];
            if remaining.len() < 8 {
                return Err(MftError::InvalidRecord(format!(
                    "偏移 {offset} 处剩余字节不足 8 字节（仅 {} 字节）",
                    remaining.len()
                )));
            }

            let record_len = read_u32_le(remaining, 0)? as usize;
            let major_version = read_u16_le(remaining, 4)?;
            if record_len < 8 {
                return Err(MftError::InvalidRecord(format!(
                    "偏移 {offset} 处 RecordLength 非法：{record_len}"
                )));
            }
            if offset
                .checked_add(record_len)
                .is_none_or(|end| end > records_bytes.len())
            {
                return Err(MftError::InvalidRecord(format!(
                    "偏移 {offset} 处记录长度 {record_len} 超出缓冲末尾"
                )));
            }

            let rec = &remaining[..record_len];
            let parsed = match major_version {
                2 => parse_enum_v2_fields(rec, offset)?,
                3 => parse_enum_v3_fields(rec, offset)?,
                _ => {
                    // 跳过高版本（如 V4）结构，保持向前兼容。
                    offset += record_len;
                    continue;
                }
            };

            utf16_scratch.clear();
            let name_bytes = &rec[parsed.name_offset..parsed.name_offset + parsed.name_len];
            let (pairs, _) = name_bytes.as_chunks::<2>();
            for pair in pairs {
                utf16_scratch.push(u16::from_le_bytes(*pair));
            }

            if !is_dot_or_empty_utf16(&utf16_scratch) {
                self.push_entry_utf16(
                    volume_idx,
                    parsed.frn,
                    parsed.parent_frn,
                    parsed.file_attributes,
                    &utf16_scratch,
                )?;
                count += 1;
            }

            offset += record_len;
        }

        Ok(count)
    }

    /// 将一批按时间序排列的增量 USN 记录（Create / Delete / Rename / Update）应用到紧凑索引。
    pub fn apply_usn_records(
        &mut self,
        volume_idx: u16,
        records: &[RawUsnRecord],
    ) -> MftIncrementalStats {
        let mut stats = MftIncrementalStats::default();
        if records.is_empty() || (volume_idx as usize) >= self.volumes.len() {
            return stats;
        }

        for rec in records {
            if rec.file_name.is_empty() || rec.file_name == "." || rec.file_name == ".." {
                continue;
            }
            let frn = usn_file_id_to_u64(rec.file_ref);
            let parent_frn = usn_file_id_to_u64(rec.parent_ref);

            let is_delete = (rec.reason & USN_REASON_FILE_DELETE) != 0;
            let is_rename_new = (rec.reason & USN_REASON_RENAME_NEW_NAME) != 0;
            let is_rename_old_only =
                (rec.reason & USN_REASON_RENAME_OLD_NAME) != 0 && !is_rename_new;
            let is_create = (rec.reason & USN_REASON_FILE_CREATE) != 0;
            let is_attr_or_data = (rec.reason
                & (USN_REASON_BASIC_INFO_CHANGE
                    | USN_REASON_DATA_EXTEND
                    | USN_REASON_DATA_OVERWRITE
                    | USN_REASON_DATA_TRUNCATION))
                != 0;

            if is_delete {
                if let Some(node_idx) = self.lookup_node(volume_idx, frn)
                    && let Some(entry) = self.entries.get_mut(node_idx as usize)
                    && !entry.is_deleted()
                {
                    entry.flags |= ENTRY_FLAG_DELETED;
                    self.live_count = self.live_count.saturating_sub(1);
                    stats.applied_deletes += 1;
                }
                continue;
            }

            if is_rename_old_only {
                // 等待后续 RENAME_NEW_NAME 更新并恢复可见；若跨批次尚未收到新名，暂隐去旧名以防幽灵命中。
                if let Some(node_idx) = self.lookup_node(volume_idx, frn)
                    && let Some(entry) = self.entries.get_mut(node_idx as usize)
                    && !entry.is_deleted()
                {
                    entry.flags |= ENTRY_FLAG_DELETED;
                    self.live_count = self.live_count.saturating_sub(1);
                }
                continue;
            }

            if is_create || is_rename_new {
                if let Some(node_idx) = self.lookup_node(volume_idx, frn) {
                    let was_deleted = self
                        .entries
                        .get(node_idx as usize)
                        .is_some_and(MftEntry::is_deleted);
                    if self.update_entry_in_place(
                        node_idx,
                        parent_frn,
                        rec.file_attributes,
                        &rec.file_name,
                    ) {
                        if was_deleted {
                            self.live_count += 1;
                        }
                        if is_rename_new {
                            stats.applied_renames += 1;
                        } else {
                            stats.applied_updates += 1;
                        }
                    }
                } else if self
                    .insert_incremental_entry(
                        volume_idx,
                        frn,
                        parent_frn,
                        rec.file_attributes,
                        &rec.file_name,
                    )
                    .is_ok()
                {
                    if is_rename_new {
                        stats.applied_renames += 1;
                    } else {
                        stats.applied_creates += 1;
                    }
                }
                continue;
            }

            if is_attr_or_data
                && let Some(node_idx) = self.lookup_node(volume_idx, frn)
                && let Some(entry) = self.entries.get_mut(node_idx as usize)
                && !entry.is_deleted()
            {
                entry.file_attributes = rec.file_attributes;
                entry.parent_frn = parent_frn;
                stats.applied_updates += 1;
            }
        }

        if self.recent_lookup.len() >= RECENT_LOOKUP_MERGE_THRESHOLD {
            self.merge_recent_lookup();
        }
        stats
    }

    fn update_entry_in_place(
        &mut self,
        node_idx: u32,
        parent_frn: u64,
        file_attributes: u32,
        new_name: &str,
    ) -> bool {
        let Some(existing) = self.entries.get(node_idx as usize).copied() else {
            return false;
        };
        let old_start = existing.name_offset as usize;
        let old_end = old_start.saturating_add(existing.name_len as usize);
        let new_bytes = new_name.as_bytes();
        let clamped_len = new_bytes.len().min(u16::MAX as usize);

        let (next_offset, next_len) =
            if self.name_arena.get(old_start..old_end) == Some(&new_bytes[..clamped_len]) {
                (existing.name_offset, existing.name_len)
            } else if clamped_len <= existing.name_len as usize
                && let Some(dst) = self
                    .name_arena
                    .get_mut(old_start..old_start.saturating_add(clamped_len))
            {
                dst.copy_from_slice(&new_bytes[..clamped_len]);
                (existing.name_offset, clamped_len as u16)
            } else {
                let Ok(off) = u32::try_from(self.name_arena.len()) else {
                    return false;
                };
                self.name_arena.extend_from_slice(&new_bytes[..clamped_len]);
                (off, clamped_len as u16)
            };

        if let Some(entry) = self.entries.get_mut(node_idx as usize) {
            entry.parent_frn = parent_frn;
            entry.file_attributes = file_attributes;
            entry.name_offset = next_offset;
            entry.name_len = next_len;
            entry.flags &= !ENTRY_FLAG_DELETED;
            true
        } else {
            false
        }
    }

    fn insert_incremental_entry(
        &mut self,
        volume_idx: u16,
        frn: u64,
        parent_frn: u64,
        file_attributes: u32,
        name: &str,
    ) -> Result<u32, MftError> {
        if self.entries.len() >= MAX_MFT_INDEX_ENTRIES {
            return Err(MftError::NodeLimitExceeded(self.entries.len()));
        }
        let node_idx = u32::try_from(self.entries.len())
            .map_err(|_| MftError::NodeLimitExceeded(self.entries.len()))?;
        let name_bytes = name.as_bytes();
        let name_offset = u32::try_from(self.name_arena.len())
            .map_err(|_| MftError::ArenaOverflow(self.name_arena.len()))?;
        let clamped_len = name_bytes.len().min(u16::MAX as usize);
        let name_len = clamped_len as u16;

        self.name_arena
            .extend_from_slice(&name_bytes[..clamped_len]);
        self.entries.push(MftEntry {
            frn,
            parent_frn,
            name_offset,
            file_attributes,
            name_len,
            volume_idx,
            flags: 0,
        });

        let slot = FrnLookupSlot {
            frn,
            node_idx,
            volume_idx,
            _reserved: 0,
        };
        let insert_pos = self
            .recent_lookup
            .partition_point(|s| (s.volume_idx, s.frn) < (slot.volume_idx, slot.frn));
        if let Some(existing_slot) = self.recent_lookup.get_mut(insert_pos)
            && existing_slot.volume_idx == slot.volume_idx
            && existing_slot.frn == slot.frn
        {
            existing_slot.node_idx = node_idx;
        } else {
            self.recent_lookup.insert(insert_pos, slot);
        }

        self.live_count += 1;
        Ok(node_idx)
    }

    fn merge_recent_lookup(&mut self) {
        if self.recent_lookup.is_empty() {
            return;
        }
        self.lookup.append(&mut self.recent_lookup);
        self.lookup.sort_unstable_by(|a, b| {
            a.volume_idx
                .cmp(&b.volume_idx)
                .then_with(|| a.frn.cmp(&b.frn))
                .then_with(|| b.node_idx.cmp(&a.node_idx))
        });
        self.lookup
            .dedup_by(|a, b| a.volume_idx == b.volume_idx && a.frn == b.frn);
    }

    /// 使用预编译词表在全盘索引上执行高并发零分配检索，返回路径级匹配列表。
    pub fn query_terms(&self, terms: &MatchTerms) -> Vec<MftPathMatch> {
        if terms.is_empty() || self.entries.is_empty() {
            return Vec::new();
        }
        let prepared = PreparedMftQuery::from_terms(terms);
        if prepared.is_empty() {
            return Vec::new();
        }

        const CHUNK_SIZE: usize = 32_768;
        let candidate_indices: Vec<u32> = self
            .entries
            .par_chunks(CHUNK_SIZE)
            .enumerate()
            .flat_map_iter(|(chunk_idx, slice)| {
                let base = chunk_idx * CHUNK_SIZE;
                let mut local = Vec::new();
                for (offset, entry) in slice.iter().enumerate() {
                    if entry.is_deleted() {
                        continue;
                    }
                    let name_bytes = self.entry_name_bytes(entry);
                    if prepared.fast_may_match_bytes(name_bytes, entry.is_dir())
                        && let Ok(node_idx) = u32::try_from(base + offset)
                    {
                        local.push(node_idx);
                    }
                }
                local
            })
            .collect();

        let mut raw_matches: Vec<MftPathMatch> = Vec::with_capacity(candidate_indices.len());
        let mut seen_paths = HashSet::with_capacity(candidate_indices.len());

        for node_idx in candidate_indices {
            let Some(entry) = self.entries.get(node_idx as usize) else {
                continue;
            };
            let name = self.entry_name(entry);
            let is_dir = entry.is_dir();

            let Some(evaluated_match) = evaluate_candidate_against_terms(name, is_dir, terms)
            else {
                continue;
            };

            let Some(path) = self.reconstruct_path(node_idx) else {
                continue;
            };
            if is_ntfs_internal_or_recycle_path(&path) {
                continue;
            }
            let vol_drive = self
                .volumes
                .get(entry.volume_idx as usize)
                .map(|v| v.drive.clone())
                .unwrap_or_default();

            let key = path.to_string_lossy().to_ascii_lowercase();
            if seen_paths.insert(key) {
                raw_matches.push(MftPathMatch {
                    path,
                    is_dir,
                    volume_drive: vol_drive,
                    matched_term: evaluated_match.matched_term,
                    match_reason: evaluated_match.match_reason,
                    is_exact_match: evaluated_match.is_exact_match,
                    is_publisher_only: evaluated_match.is_publisher_only,
                });
            }
        }

        collapse_mft_descendants(raw_matches)
    }

    /// 从全盘 MFT 索引中发现包含非通用 `.exe` 且尚未被 `existing_apps` 覆盖的候选便携软件目录。
    pub fn discover_portable_candidate_dirs(&self, existing_apps: &[InstalledApp]) -> Vec<PathBuf> {
        let (covered_dirs, covered_exes) = collect_covered_app_locations(existing_apps);
        self.discover_portable_candidate_dirs_with_covered(&covered_dirs, &covered_exes)
    }

    /// 根据显式提供的已覆盖目录与可执行文件路径集合发现候选便携目录（供 Worker IPC 复用）。
    pub fn discover_portable_candidate_dirs_with_covered(
        &self,
        covered_dirs: &[PathBuf],
        covered_exes: &[PathBuf],
    ) -> Vec<PathBuf> {
        self.discover_portable_candidate_dirs_with_options(covered_dirs, covered_exes, true)
    }

    pub(crate) fn discover_portable_candidate_dirs_with_options(
        &self,
        covered_dirs: &[PathBuf],
        covered_exes: &[PathBuf],
        skip_temp_dirs: bool,
    ) -> Vec<PathBuf> {
        if self.entries.is_empty() {
            return Vec::new();
        }

        const CHUNK_SIZE: usize = 16_384;
        let mut parent_pairs: Vec<(u16, u64)> = self
            .entries
            .par_chunks(CHUNK_SIZE)
            .flat_map_iter(|slice| {
                let mut local = Vec::new();
                for entry in slice {
                    if entry.is_deleted() || entry.is_dir() || entry.is_reparse() {
                        continue;
                    }
                    let name = self.entry_name(entry);
                    if is_candidate_portable_exe_name(name) {
                        local.push((entry.volume_idx, entry.parent_frn));
                    }
                }
                local
            })
            .collect();

        parent_pairs.sort_unstable();
        parent_pairs.dedup();

        let covered_dirs_lc: Vec<String> = covered_dirs
            .iter()
            .map(|p| normalize_path_key(p))
            .filter(|s| !s.is_empty())
            .collect();
        let covered_exes_parent_lc: Vec<String> = covered_exes
            .iter()
            .filter_map(|p| p.parent())
            .map(normalize_path_key)
            .filter(|s| !s.is_empty())
            .collect();

        let mut candidate_dirs = Vec::new();
        let mut seen_dirs = HashSet::new();

        for (vol_idx, parent_frn) in parent_pairs {
            let raw_dir = if let Some(parent_idx) = self.lookup_node(vol_idx, parent_frn) {
                let Some(parent_entry) = self.entries.get(parent_idx as usize) else {
                    continue;
                };
                if parent_entry.is_deleted() || parent_entry.is_reparse() {
                    continue;
                }
                let Some(path) = self.reconstruct_path(parent_idx) else {
                    continue;
                };
                path
            } else {
                // 不推荐扫描盘符根目录本身作为便携软件目录
                continue;
            };

            let app_root = lift_generic_bin_subdir(&raw_dir, skip_temp_dirs);
            if should_skip_portable_mft_dir(&app_root, skip_temp_dirs) {
                continue;
            }
            let dir_key = normalize_path_key(&app_root);
            if dir_key.is_empty()
                || is_covered_by_existing(&dir_key, &covered_dirs_lc, &covered_exes_parent_lc)
            {
                continue;
            }
            if seen_dirs.insert(dir_key) {
                candidate_dirs.push(app_root);
            }
        }

        candidate_dirs.sort_by_cached_key(|p| p.to_string_lossy().to_lowercase());
        candidate_dirs
    }
}

/// 会话级 MFT 内存索引管理包装（持有全盘紧凑索引、卷状态及增量 USN 游标，Drop 时释放全部内存）。
#[derive(Debug)]
pub struct MftSessionIndex {
    index: CompactMftIndex,
    volume_statuses: Vec<VolumeMftStatus>,
    build_elapsed: Duration,
    last_refresh_elapsed: Duration,
    refreshed_incrementally: bool,
}

impl Drop for MftSessionIndex {
    fn drop(&mut self) {
        self.index.clear();
    }
}

/// 增量刷新会话的结果摘要。
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct MftRefreshReport {
    /// 成功完成增量更新的卷盘符列表。
    pub incremental_volumes: Vec<String>,
    /// 因日志重置或截断而重新全量扫描的卷盘符列表。
    pub rebuilt_volumes: Vec<String>,
    /// 本次增量新建/删除/重命名总计统计。
    pub stats: MftIncrementalStats,
    /// 本次刷新耗时。
    pub elapsed: Duration,
}

/// 会话级 MFT 摘要信息。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MftSessionSummary {
    /// 索引内总节点数。
    pub total_entries: usize,
    /// 活跃未删除节点数。
    pub live_entries: usize,
    /// 估算堆内存字节数。
    pub estimated_heap_bytes: usize,
    /// 构建或最近一次刷新耗时（毫秒）。
    pub build_or_refresh_ms: u64,
    /// 是否经历过增量 USN 刷新。
    pub refreshed_incrementally: bool,
    /// 各卷状态报告。
    pub volumes: Vec<VolumeMftStatus>,
}

impl From<&MftSessionSummary> for IpcMftSessionSummary {
    fn from(s: &MftSessionSummary) -> Self {
        Self {
            total_entries: s.total_entries as u64,
            live_entries: s.live_entries as u64,
            estimated_heap_bytes: s.estimated_heap_bytes as u64,
            build_or_refresh_ms: s.build_or_refresh_ms,
            refreshed_incrementally: s.refreshed_incrementally,
            volumes: s.volumes.iter().map(IpcVolumeMftStatus::from).collect(),
        }
    }
}

impl From<IpcMftSessionSummary> for MftSessionSummary {
    fn from(s: IpcMftSessionSummary) -> Self {
        Self {
            total_entries: s.total_entries as usize,
            live_entries: s.live_entries as usize,
            estimated_heap_bytes: s.estimated_heap_bytes as usize,
            build_or_refresh_ms: s.build_or_refresh_ms,
            refreshed_incrementally: s.refreshed_incrementally,
            volumes: s.volumes.into_iter().map(VolumeMftStatus::from).collect(),
        }
    }
}

impl MftSessionIndex {
    /// 从已构造的 [`CompactMftIndex`] 与卷状态创建会话包装（适用于单测）。
    pub fn from_parts(index: CompactMftIndex, volume_statuses: Vec<VolumeMftStatus>) -> Self {
        Self {
            index,
            volume_statuses,
            build_elapsed: Duration::ZERO,
            last_refresh_elapsed: Duration::ZERO,
            refreshed_incrementally: false,
        }
    }

    /// 枚举本机逻辑驱动器，跳过非固定/非 NTFS 卷，并对全部固定 NTFS 卷执行 `FSCTL_ENUM_USN_DATA` 建库。
    pub fn build_from_system() -> Self {
        let start = Instant::now();
        let drives = enumerate_logical_drives_for_mft();
        let mut index = CompactMftIndex::with_capacity(65_536, 1024 * 1024);
        let mut statuses = Vec::with_capacity(drives.len());

        for drv in drives {
            if let Err(skip_reason) =
                classify_volume_for_mft(&drv.drive, drv.drive_type, &drv.filesystem)
            {
                if drv.drive_type == WIN32_DRIVE_FIXED || drv.drive_type == WIN32_DRIVE_REMOTE {
                    statuses.push(VolumeMftStatus {
                        drive: drv.drive,
                        filesystem: drv.filesystem,
                        skipped_reason: Some(skip_reason),
                        indexed_count: 0,
                        next_usn: 0,
                        journal_id: 0,
                    });
                }
                continue;
            }

            let status = ingest_single_ntfs_volume(&mut index, &drv);
            statuses.push(status);
        }

        index.finalize();
        Self {
            index,
            volume_statuses: statuses,
            build_elapsed: start.elapsed(),
            last_refresh_elapsed: Duration::ZERO,
            refreshed_incrementally: false,
        }
    }

    /// 使用 `FSCTL_READ_USN_JOURNAL` 对会话内已就绪 NTFS 卷执行增量刷新。
    pub fn refresh_session_incremental(&mut self) -> MftRefreshReport {
        let start = Instant::now();
        let mut report = MftRefreshReport::default();

        for (vol_pos, status) in self.volume_statuses.iter_mut().enumerate() {
            if status.skipped_reason.is_some() || status.journal_id == 0 {
                continue;
            }

            let Some(vol_idx) = self
                .index
                .volumes()
                .iter()
                .position(|v| v.drive.eq_ignore_ascii_case(&status.drive))
                .and_then(|i| u16::try_from(i).ok())
            else {
                let _ = vol_pos;
                continue;
            };

            let device_path = format!(r"\\.\{}", status.drive.trim_end_matches('\\'));
            let Ok(vol_handle) = open_volume_handle_readonly(&device_path) else {
                continue;
            };
            let Ok(journal) = query_journal_data_ioctl(vol_handle.raw()) else {
                continue;
            };

            if journal.UsnJournalID != status.journal_id || status.next_usn < journal.FirstUsn {
                // USN 日志被清空/重置或游标被覆盖截断，记录为需重扫状态（避免静默漏更新）
                status.journal_id = journal.UsnJournalID;
                status.next_usn = journal.NextUsn;
                report.rebuilt_volumes.push(status.drive.clone());
                continue;
            }

            if status.next_usn >= journal.NextUsn {
                report.incremental_volumes.push(status.drive.clone());
                continue;
            }

            let mut cur_usn = status.next_usn;
            let target_end = journal.NextUsn;
            let mut buf = vec![0u8; MFT_DELTA_BUFFER_BYTES];
            let mut use_v0_fallback = false;
            let mut truncated_read = false;

            while cur_usn < target_end {
                let bytes_read = match read_mft_delta_ioctl(
                    vol_handle.raw(),
                    status.journal_id,
                    cur_usn,
                    &mut buf,
                    &mut use_v0_fallback,
                ) {
                    Ok(n) => n,
                    Err(err) => {
                        let code = err.code().0 as u32;
                        if code == ERROR_JOURNAL_ENTRY_DELETED.0 {
                            truncated_read = true;
                        }
                        break;
                    }
                };

                if bytes_read <= 8 {
                    break;
                }

                let Ok((next_usn, records)) = parse_read_usn_journal_output(&buf[..bytes_read])
                else {
                    break;
                };
                let batch_stats = self.index.apply_usn_records(vol_idx, &records);
                report.stats.applied_creates += batch_stats.applied_creates;
                report.stats.applied_deletes += batch_stats.applied_deletes;
                report.stats.applied_renames += batch_stats.applied_renames;
                report.stats.applied_updates += batch_stats.applied_updates;

                if next_usn <= cur_usn {
                    break;
                }
                cur_usn = next_usn;
            }

            if truncated_read {
                report.rebuilt_volumes.push(status.drive.clone());
            } else {
                report.incremental_volumes.push(status.drive.clone());
            }
            status.next_usn = cur_usn;
            status.indexed_count = self
                .index
                .entries
                .iter()
                .filter(|e| e.volume_idx == vol_idx && !e.is_deleted())
                .count() as u64;
        }

        self.index.merge_recent_lookup();
        self.last_refresh_elapsed = start.elapsed();
        self.refreshed_incrementally = true;
        report.elapsed = self.last_refresh_elapsed;
        report
    }

    /// 返回底层紧凑索引的只读引用。
    pub fn index(&self) -> &CompactMftIndex {
        &self.index
    }

    /// 返回底层紧凑索引的可变引用。
    pub fn index_mut(&mut self) -> &mut CompactMftIndex {
        &mut self.index
    }

    /// 返回所有扫描或跳过卷的状态列表。
    pub fn volume_statuses(&self) -> &[VolumeMftStatus] {
        &self.volume_statuses
    }

    /// 返回当前会话摘要。
    pub fn summary(&self) -> MftSessionSummary {
        let elapsed = if self.refreshed_incrementally {
            self.last_refresh_elapsed
        } else {
            self.build_elapsed
        };
        MftSessionSummary {
            total_entries: self.index.len(),
            live_entries: self.index.live_len(),
            estimated_heap_bytes: self.index.estimated_heap_bytes(),
            build_or_refresh_ms: u64::try_from(elapsed.as_millis()).unwrap_or(u64::MAX),
            refreshed_incrementally: self.refreshed_incrementally,
            volumes: self.volume_statuses.clone(),
        }
    }

    /// 显式清空并释放索引内存。
    pub fn release(&mut self) {
        self.index.clear();
        self.volume_statuses.clear();
    }
}

/// Tier 2 MFT 残留扫描结果（包含降级说明与卷状态）。
#[derive(Debug, Clone, Default)]
pub struct MftLeftoverScanOutput {
    /// 命中的候选残留项目（默认仅含中/低置信度倾向证据）。
    pub items: Vec<LeftoverItem>,
    /// 各卷 MFT 索引与跳过状态。
    pub volume_statuses: Vec<VolumeMftStatus>,
    /// 跳过或受限提示（例如非 NTFS 卷跳过、未提权降级说明）。
    pub skipped_reasons: Vec<String>,
    /// 当因未提权 / UAC 取消 / Worker 不可用而降级时记录的简体中文提示。
    pub fallback_note: Option<String>,
    /// 本次查询是否通过提权 Worker 执行。
    pub used_worker: bool,
    /// 本次检索耗时。
    pub elapsed: Duration,
    /// 当前索引内的总节点数。
    pub total_indexed_entries: usize,
}

/// 消费者 1：在给定的 [`CompactMftIndex`] 中按应用 [`MatchTerms`] 执行全盘残留检索。
///
/// 安全约束：
/// - 仅发射 [`Evidence::NameMatchesAppName`] / [`Evidence::NameMatchesPublisher`]（并附带
///   Tier 2 MFT 全盘索引来源说明），**绝不**发射 `ExecutableNameMatch` 或 `PathEqualsInstallLocation`；
/// - 因此所有纯 MFT 命中在经过 P1-4 [`evaluate_leftovers`] 时均默认归类为 `Medium` 或 `Low`，
///   绝不自动勾选，且完整接受 `PathPrefixTrie`、核心白名单、硬黑名单与个人数据隔离校验。
pub fn search_mft_leftovers(index: &CompactMftIndex, app: &InstalledApp) -> Vec<LeftoverItem> {
    let terms = match_terms(app);
    search_mft_leftovers_with_terms(index, &terms)
}

/// 按显式 [`MatchTerms`] 在 [`CompactMftIndex`] 中检索候选残留。
pub fn search_mft_leftovers_with_terms(
    index: &CompactMftIndex,
    terms: &MatchTerms,
) -> Vec<LeftoverItem> {
    let matches = index.query_terms(terms);
    mft_matches_to_leftover_items(&matches)
}

/// 检索 MFT 残留并立即通过 P1-4 [`evaluate_leftovers`] 执行 5 分组安全裁决。
pub fn search_mft_leftovers_and_evaluate(
    index: &CompactMftIndex,
    app: &InstalledApp,
    safety_ctx: &SafetyContext,
) -> EvaluatedLeftovers {
    let items = search_mft_leftovers(index, app);
    evaluate_leftovers(items, safety_ctx)
}

/// 将 MFT 命中路径列表转换为待安全裁决的 [`LeftoverItem`] 集合。
pub fn mft_matches_to_leftover_items(matches: &[MftPathMatch]) -> Vec<LeftoverItem> {
    let mut out = Vec::with_capacity(matches.len());
    for m in matches {
        let kind = if m.is_dir {
            LeftoverKind::Dir
        } else {
            let is_lnk = m
                .path
                .extension()
                .and_then(|e| e.to_str())
                .is_some_and(|e| e.eq_ignore_ascii_case("lnk") || e.eq_ignore_ascii_case("url"));
            if is_lnk {
                LeftoverKind::Shortcut
            } else {
                LeftoverKind::File
            }
        };

        let size_bytes = if is_unsafe_substring_anchor(&m.path) {
            0
        } else if m.is_dir {
            if m.path.is_dir() {
                compute_dir_size(&m.path)
            } else {
                0
            }
        } else {
            fs::symlink_metadata(&m.path).map_or(0, |meta| meta.len())
        };

        let mut evidence = Vec::new();
        if m.is_publisher_only {
            evidence.push(Evidence::NameMatchesPublisher {
                matched_term: m.matched_term.clone(),
            });
        } else {
            evidence.push(Evidence::NameMatchesAppName {
                matched_term: m.matched_term.clone(),
            });
            let tier2_note = if m.volume_drive.is_empty() {
                format!("Tier 2 MFT 全盘索引（{}）", m.match_reason)
            } else {
                format!(
                    "Tier 2 MFT 全盘索引[{}]（{}）",
                    m.volume_drive, m.match_reason
                )
            };
            evidence.push(Evidence::NameMatchesAppName {
                matched_term: tier2_note,
            });
        }

        out.push(make_leftover_item(
            kind,
            LeftoverLocation::Path(m.path.clone()),
            size_bytes,
            evidence,
        ));
    }
    out
}

/// 在后台/按需场景中执行全盘 MFT 残留扫描（支持本地已提权直连或经 [`ElevatedClient`] 调用 Worker，
/// 在非提权/取消 UAC/Worker 不可用时平稳降级返回中文提示，绝不阻塞主程序启动）。
pub fn search_mft_leftovers_via_worker_or_local(
    app: &InstalledApp,
    _scan_ctx: &ScanContext,
    client: Option<&ElevatedClient>,
    allow_elevation: bool,
) -> MftLeftoverScanOutput {
    let start = Instant::now();
    let terms = match_terms(app);
    if terms.is_empty() {
        return MftLeftoverScanOutput {
            elapsed: start.elapsed(),
            skipped_reasons: vec!["未能提取有效匹配词，跳过 Tier 2 MFT 全盘扫描".to_owned()],
            ..Default::default()
        };
    }

    if is_current_process_elevated() {
        let session = MftSessionIndex::build_from_system();
        let items = search_mft_leftovers_with_terms(session.index(), &terms);
        let volume_statuses = session.volume_statuses().to_vec();
        let skipped_reasons: Vec<String> = volume_statuses
            .iter()
            .filter_map(|v| v.skipped_reason.clone())
            .collect();
        let total_indexed_entries = session.index().len();
        return MftLeftoverScanOutput {
            items,
            volume_statuses,
            skipped_reasons,
            fallback_note: None,
            used_worker: false,
            elapsed: start.elapsed(),
            total_indexed_entries,
        };
    }

    let Some(worker) = client else {
        return MftLeftoverScanOutput {
            fallback_note: Some(
                "当前进程未以管理员身份运行且未连接提权 Worker，已自动跳过 Tier 2 NTFS MFT 全盘扫描（仅展示 Tier 1 热点扫描结果）"
                    .to_owned(),
            ),
            skipped_reasons: vec![
                "Tier 2 MFT 全盘扫描需要管理员权限，当前处于普通权限且未提供提权 Worker".to_owned(),
            ],
            elapsed: start.elapsed(),
            ..Default::default()
        };
    };

    if !allow_elevation && !worker.has_active_session() {
        return MftLeftoverScanOutput {
            fallback_note: Some(
                "未授权按需提权，已跳过 Tier 2 NTFS MFT 全盘扫描（保留 Tier 1 热点扫描）"
                    .to_owned(),
            ),
            skipped_reasons: vec![
                "用户或配置未启用按需 UAC 提权，已降级跳过 Tier 2 MFT".to_owned(),
            ],
            elapsed: start.elapsed(),
            ..Default::default()
        };
    }

    let mut exe_stems_and_names = terms.exe_names.clone();
    exe_stems_and_names.sort();
    exe_stems_and_names.dedup();

    match worker.call(Request::MftQueryLeftovers {
        app_terms: terms.app_terms,
        publisher_terms: terms.publisher_terms,
        exe_names: exe_stems_and_names,
        install_dir_names: terms.install_dir_names,
        auto_refresh: true,
    }) {
        Ok(Response::MftQueryLeftoversResult {
            matches, summary, ..
        }) => {
            let parsed_matches: Vec<MftPathMatch> =
                matches.into_iter().map(MftPathMatch::from).collect();
            let items = mft_matches_to_leftover_items(&parsed_matches);
            let volume_statuses: Vec<VolumeMftStatus> = summary
                .volumes
                .into_iter()
                .map(VolumeMftStatus::from)
                .collect();
            let skipped_reasons: Vec<String> = volume_statuses
                .iter()
                .filter_map(|v| v.skipped_reason.clone())
                .collect();
            MftLeftoverScanOutput {
                items,
                volume_statuses,
                skipped_reasons,
                fallback_note: None,
                used_worker: true,
                elapsed: start.elapsed(),
                total_indexed_entries: summary.total_entries as usize,
            }
        }
        Ok(other) => {
            let note = format!("提权 Worker 返回非预期 MFT 查询响应：{other:?}");
            MftLeftoverScanOutput {
                fallback_note: Some(note.clone()),
                skipped_reasons: vec![note],
                used_worker: true,
                elapsed: start.elapsed(),
                ..Default::default()
            }
        }
        Err(IpcError::ElevationCancelled) => {
            let note =
                "用户取消了管理员 UAC 授权，已平稳降级跳过 Tier 2 NTFS MFT 全盘扫描".to_owned();
            MftLeftoverScanOutput {
                fallback_note: Some(note.clone()),
                skipped_reasons: vec![note],
                elapsed: start.elapsed(),
                ..Default::default()
            }
        }
        Err(err) => {
            let note = format!("提权 Worker 不可用（{err}），已降级跳过 Tier 2 NTFS MFT 全盘扫描");
            MftLeftoverScanOutput {
                fallback_note: Some(note.clone()),
                skipped_reasons: vec![note],
                elapsed: start.elapsed(),
                ..Default::default()
            }
        }
    }
}

/// Worker IPC 处理函数：响应 [`Request::MftBuildOrRefreshSession`]。
pub fn worker_exec_mft_build_or_refresh(
    session: &mut Option<MftSessionIndex>,
    force_rebuild: bool,
) -> Response {
    if force_rebuild || session.is_none() {
        *session = Some(MftSessionIndex::build_from_system());
    } else if let Some(existing) = session.as_mut() {
        let report = existing.refresh_session_incremental();
        if !report.rebuilt_volumes.is_empty() {
            // 若发现某卷 USN 日志被重置或截断，重建整个会话以保证一致性
            *existing = MftSessionIndex::build_from_system();
        }
    }
    let summary = session
        .as_ref()
        .map(MftSessionIndex::summary)
        .map(|s| IpcMftSessionSummary::from(&s))
        .unwrap_or_else(empty_ipc_summary);
    Response::MftSessionResult { summary }
}

/// Worker IPC 处理函数：响应 [`Request::MftQueryLeftovers`]。
pub fn worker_exec_mft_query_leftovers(
    session: &mut Option<MftSessionIndex>,
    app_terms: &[String],
    publisher_terms: &[String],
    exe_names: &[String],
    install_dir_names: &[String],
    auto_refresh: bool,
) -> Response {
    ensure_worker_session_ready(session, auto_refresh);
    let query_start = Instant::now();
    let terms = MatchTerms {
        app_terms: app_terms.to_vec(),
        publisher_terms: publisher_terms.to_vec(),
        exe_names: exe_names.to_vec(),
        install_dir_names: install_dir_names.to_vec(),
        normalized_install_location: None,
    };

    let (matches, summary) = match session.as_ref() {
        Some(active) => {
            let hits: Vec<IpcMftSearchMatch> = active
                .index()
                .query_terms(&terms)
                .iter()
                .map(IpcMftSearchMatch::from)
                .collect();
            let sum = IpcMftSessionSummary::from(&active.summary());
            (hits, sum)
        }
        None => (Vec::new(), empty_ipc_summary()),
    };

    Response::MftQueryLeftoversResult {
        matches,
        summary,
        query_elapsed_ms: u64::try_from(query_start.elapsed().as_millis()).unwrap_or(u64::MAX),
    }
}

/// Worker IPC 处理函数：响应 [`Request::MftDiscoverPortableDirs`]。
pub fn worker_exec_mft_discover_portable_dirs(
    session: &mut Option<MftSessionIndex>,
    covered_dirs: &[String],
    auto_refresh: bool,
) -> Response {
    ensure_worker_session_ready(session, auto_refresh);
    let query_start = Instant::now();
    let covered_paths: Vec<PathBuf> = covered_dirs.iter().map(PathBuf::from).collect();

    let (candidate_dirs, summary) = match session.as_ref() {
        Some(active) => {
            let dirs: Vec<String> = active
                .index()
                .discover_portable_candidate_dirs_with_covered(&covered_paths, &[])
                .into_iter()
                .map(|p| p.display().to_string())
                .collect();
            let sum = IpcMftSessionSummary::from(&active.summary());
            (dirs, sum)
        }
        None => (Vec::new(), empty_ipc_summary()),
    };

    Response::MftDiscoverPortableDirsResult {
        candidate_dirs,
        summary,
        query_elapsed_ms: u64::try_from(query_start.elapsed().as_millis()).unwrap_or(u64::MAX),
    }
}

/// Worker IPC 处理函数：响应 [`Request::MftReleaseSession`]。
pub fn worker_exec_mft_release(session: &mut Option<MftSessionIndex>) -> Response {
    if let Some(mut existing) = session.take() {
        existing.release();
    }
    Response::Ack
}

fn ensure_worker_session_ready(session: &mut Option<MftSessionIndex>, auto_refresh: bool) {
    if session.is_none() {
        *session = Some(MftSessionIndex::build_from_system());
    } else if auto_refresh && let Some(existing) = session.as_mut() {
        let report = existing.refresh_session_incremental();
        if !report.rebuilt_volumes.is_empty() {
            *existing = MftSessionIndex::build_from_system();
        }
    }
}

fn empty_ipc_summary() -> IpcMftSessionSummary {
    IpcMftSessionSummary {
        total_entries: 0,
        live_entries: 0,
        estimated_heap_bytes: 0,
        build_or_refresh_ms: 0,
        refreshed_incrementally: false,
        volumes: Vec::new(),
    }
}

/// 本机是否安装了 Everything CLI (`es.exe`) 的只读诊断结果。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EverythingDiagnosticStatus {
    /// 是否找到可执行的 `es.exe`。
    pub available: bool,
    /// 找到的 `es.exe` 完整路径（若存在）。
    pub es_exe_path: Option<PathBuf>,
    /// 简体中文诊断说明。
    pub note: String,
}

/// 只读探测本机是否存在 Everything CLI（`es.exe`），仅用于对比基准诊断说明。
pub fn check_everything_cli_available() -> EverythingDiagnosticStatus {
    if let Some(path_env) = std::env::var_os("PATH") {
        for dir in std::env::split_paths(&path_env) {
            let candidate = dir.join("es.exe");
            if candidate.is_file() {
                return EverythingDiagnosticStatus {
                    available: true,
                    es_exe_path: Some(candidate.clone()),
                    note: format!("检测到 Everything CLI：{}", candidate.display()),
                };
            }
        }
    }

    let common_candidates = [
        PathBuf::from(r"C:\Program Files\Everything\es.exe"),
        PathBuf::from(r"C:\Program Files (x86)\Everything\es.exe"),
    ];
    for candidate in common_candidates {
        if candidate.is_file() {
            return EverythingDiagnosticStatus {
                available: true,
                es_exe_path: Some(candidate.clone()),
                note: format!("检测到 Everything CLI：{}", candidate.display()),
            };
        }
    }

    EverythingDiagnosticStatus {
        available: false,
        es_exe_path: None,
        note: "本机未安装 Everything CLI（es.exe），跳过跨引擎结果对比".to_owned(),
    }
}

/// 纯函数：判断给定逻辑驱动器类型与文件系统是否支持 NTFS MFT 索引，否则返回结构化跳过原因。
pub fn classify_volume_for_mft(
    drive: &str,
    drive_type: u32,
    filesystem: &str,
) -> Result<(), String> {
    if drive_type == WIN32_DRIVE_REMOTE {
        return Err(format!(
            "驱动器 {drive} 为网络映射盘（DRIVE_REMOTE），不支持直接读取 NTFS MFT"
        ));
    }
    if drive_type != WIN32_DRIVE_FIXED {
        return Err(format!(
            "驱动器 {drive} 非本地固定磁盘（驱动器类型={drive_type}），已跳过 MFT 索引"
        ));
    }
    let fs_clean = filesystem.trim();
    if !fs_clean.eq_ignore_ascii_case("NTFS") {
        let fs_label = if fs_clean.is_empty() {
            "未知文件系统"
        } else {
            fs_clean
        };
        return Err(format!(
            "卷 {drive} 文件系统为 {fs_label}（非 NTFS，如 ReFS/FAT32/exFAT），已跳过 MFT 索引"
        ));
    }
    Ok(())
}

// ============================================================================
// 内部实现：Win32 卷枚举、MFT IOCTL 读取与高性能匹配过滤
// ============================================================================

#[derive(Debug, Clone)]
struct LogicalDriveEntry {
    drive: String,
    root_path: String,
    device_path: String,
    drive_type: u32,
    filesystem: String,
}

fn enumerate_logical_drives_for_mft() -> Vec<LogicalDriveEntry> {
    // SAFETY: 首次传入 None 仅用于查询逻辑驱动器多字符串缓冲长度。
    let first = unsafe { GetLogicalDriveStringsW(None) };
    if first == 0 {
        return Vec::new();
    }
    let mut buf = vec![0u16; first.saturating_add(1) as usize];
    // SAFETY: `buf` 长度足够容纳驱动器字符串及双空结尾。
    let written = unsafe { GetLogicalDriveStringsW(Some(&mut buf)) };
    if written == 0 {
        return Vec::new();
    }

    let valid = &buf[..written as usize];
    let mut out = Vec::new();
    for seg in valid.split(|&c| c == 0) {
        if seg.is_empty() {
            continue;
        }
        let root_path = String::from_utf16_lossy(seg);
        let root_h = HSTRING::from(root_path.as_str());
        // SAFETY: `root_h` 为以 `\0` 结尾的合法根路径字符串。
        let drive_type = unsafe { GetDriveTypeW(&root_h) };
        let drive = root_path.trim_end_matches('\\').to_owned();
        let device_path = format!(r"\\.\{drive}");
        let filesystem = if drive_type == WIN32_DRIVE_FIXED {
            query_volume_filesystem_name(&root_path)
        } else if drive_type == WIN32_DRIVE_REMOTE {
            "Network".to_owned()
        } else {
            String::new()
        };

        out.push(LogicalDriveEntry {
            drive,
            root_path,
            device_path,
            drive_type,
            filesystem,
        });
    }
    out
}

fn query_volume_filesystem_name(root_path: &str) -> String {
    let root_h = HSTRING::from(root_path);
    let mut fs_buf = vec![0u16; 64];
    // SAFETY: `root_h` 为有效根目录字符串，`fs_buf` 为可写缓冲区。
    let ok = unsafe { GetVolumeInformationW(&root_h, None, None, None, None, Some(&mut fs_buf)) }
        .is_ok();
    if !ok {
        return String::new();
    }
    let end = fs_buf.iter().position(|&c| c == 0).unwrap_or(fs_buf.len());
    String::from_utf16_lossy(&fs_buf[..end])
}

fn ingest_single_ntfs_volume(
    index: &mut CompactMftIndex,
    drv: &LogicalDriveEntry,
) -> VolumeMftStatus {
    let vol_handle = match open_volume_handle_readonly(&drv.device_path) {
        Ok(h) => h,
        Err(err) => {
            let reason = classify_open_volume_err(&drv.drive, &err);
            return VolumeMftStatus {
                drive: drv.drive.clone(),
                filesystem: drv.filesystem.clone(),
                skipped_reason: Some(reason),
                indexed_count: 0,
                next_usn: 0,
                journal_id: 0,
            };
        }
    };

    let root_frn = query_root_directory_frn(&drv.root_path).unwrap_or(0x0005_0000_0000_0005);
    let Ok(vol_idx) = index.add_volume(VolumeMftMeta {
        drive: drv.drive.clone(),
        filesystem: drv.filesystem.clone(),
        root_frn,
        ntfs_slot5_fallback: true,
    }) else {
        return VolumeMftStatus {
            drive: drv.drive.clone(),
            filesystem: drv.filesystem.clone(),
            skipped_reason: Some("卷数量超出上限，无法继续注册".to_owned()),
            indexed_count: 0,
            next_usn: 0,
            journal_id: 0,
        };
    };

    // 在枚举 MFT 前记录起始 USN 游标，使后续增量刷新不会漏掉枚举期间的并发变更。
    let (journal_id, next_usn) = match query_journal_data_ioctl(vol_handle.raw()) {
        Ok(j) => (j.UsnJournalID, j.NextUsn),
        Err(_) => (0, 0),
    };

    let mut start_frn = 0u64;
    let mut use_v0_fallback = false;
    let mut buf = vec![0u8; MFT_ENUM_BUFFER_BYTES];
    let mut indexed_count = 0u64;

    loop {
        let bytes_read =
            match enum_usn_chunk_ioctl(vol_handle.raw(), start_frn, &mut buf, &mut use_v0_fallback)
            {
                Ok(n) => n,
                Err(err) => {
                    let code = err.code().0 as u32;
                    if code == ERROR_HANDLE_EOF.0 {
                        break;
                    }
                    let reason = classify_enum_ioctl_err(&drv.drive, &err);
                    return VolumeMftStatus {
                        drive: drv.drive.clone(),
                        filesystem: drv.filesystem.clone(),
                        skipped_reason: Some(reason),
                        indexed_count,
                        next_usn,
                        journal_id,
                    };
                }
            };

        if bytes_read <= 8 {
            break;
        }

        match index.ingest_mft_enum_output(vol_idx, &buf[..bytes_read]) {
            Ok((next_start_frn, count)) => {
                indexed_count = indexed_count.saturating_add(count as u64);
                if next_start_frn <= start_frn {
                    break;
                }
                start_frn = next_start_frn;
            }
            Err(MftError::NodeLimitExceeded(n)) => {
                return VolumeMftStatus {
                    drive: drv.drive.clone(),
                    filesystem: drv.filesystem.clone(),
                    skipped_reason: Some(format!(
                        "卷 {} 达到 MFT 内存索引节点上限（{n} >= {MAX_MFT_INDEX_ENTRIES}），已安全截断并降级至常规热点扫描",
                        drv.drive
                    )),
                    indexed_count,
                    next_usn,
                    journal_id,
                };
            }
            Err(err) => {
                return VolumeMftStatus {
                    drive: drv.drive.clone(),
                    filesystem: drv.filesystem.clone(),
                    skipped_reason: Some(format!("卷 {} MFT 数据流解析失败：{err}", drv.drive)),
                    indexed_count,
                    next_usn,
                    journal_id,
                };
            }
        }
    }

    VolumeMftStatus {
        drive: drv.drive.clone(),
        filesystem: drv.filesystem.clone(),
        skipped_reason: None,
        indexed_count,
        next_usn,
        journal_id,
    }
}

fn query_root_directory_frn(root_path: &str) -> Option<u64> {
    let root_h = HSTRING::from(root_path);
    // SAFETY: 打开根目录句柄仅查询文件 ID（无需读数据），句柄立即交由 `OwnedHandle` 管理。
    let raw = unsafe {
        CreateFileW(
            &root_h,
            0,
            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
            None,
            OPEN_EXISTING,
            FILE_FLAG_BACKUP_SEMANTICS,
            None,
        )
    }
    .ok()?;
    let handle = OwnedHandle::from_raw(raw)?;

    let mut id_info = FILE_ID_INFO::default();
    // SAFETY: `handle` 为有效目录句柄，`id_info` 为栈上有效 `FILE_ID_INFO`。
    let ext_ok = unsafe {
        GetFileInformationByHandleEx(
            handle.raw(),
            FileIdInfo,
            (&raw mut id_info).cast::<c_void>(),
            size_of::<FILE_ID_INFO>() as u32,
        )
    }
    .is_ok();
    if ext_ok {
        return Some(file_id128_to_u64(id_info.FileId.Identifier));
    }

    let mut info = BY_HANDLE_FILE_INFORMATION::default();
    // SAFETY: `handle` 为有效目录句柄，`info` 为可写栈结构体。
    let basic_ok = unsafe { GetFileInformationByHandle(handle.raw(), &mut info) }.is_ok();
    if basic_ok {
        return Some(((info.nFileIndexHigh as u64) << 32) | (info.nFileIndexLow as u64));
    }
    None
}

fn open_volume_handle_readonly(device_path: &str) -> Result<OwnedHandle, WinError> {
    let dev_h = HSTRING::from(device_path);
    // SAFETY: `dev_h` 为合法卷设备路径（如 `\\.\C:`），请求只读全共享访问，句柄由 `OwnedHandle` 释放。
    let raw = unsafe {
        CreateFileW(
            &dev_h,
            GENERIC_READ.0,
            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
            None,
            OPEN_EXISTING,
            FILE_ATTRIBUTE_NORMAL,
            None,
        )
    }?;
    OwnedHandle::from_raw(raw).ok_or_else(WinError::from_thread)
}

fn query_journal_data_ioctl(
    vol_handle: windows::Win32::Foundation::HANDLE,
) -> Result<USN_JOURNAL_DATA_V0, WinError> {
    let mut data = USN_JOURNAL_DATA_V0::default();
    let mut bytes_returned = 0u32;
    // SAFETY: `vol_handle` 为有效卷句柄，`data` 尺寸严格匹配 `USN_JOURNAL_DATA_V0`。
    unsafe {
        DeviceIoControl(
            vol_handle,
            FSCTL_QUERY_USN_JOURNAL,
            None,
            0,
            Some((&raw mut data).cast::<c_void>()),
            size_of::<USN_JOURNAL_DATA_V0>() as u32,
            Some(&raw mut bytes_returned),
            None,
        )?;
    }
    Ok(data)
}

fn enum_usn_chunk_ioctl(
    vol_handle: windows::Win32::Foundation::HANDLE,
    start_frn: u64,
    buf: &mut [u8],
    use_v0_fallback: &mut bool,
) -> Result<usize, WinError> {
    let mut bytes_returned = 0u32;
    if !*use_v0_fallback {
        let mut input_v1 = MFT_ENUM_DATA_V1 {
            StartFileReferenceNumber: start_frn,
            LowUsn: 0,
            HighUsn: i64::MAX,
            MinMajorVersion: 2,
            MaxMajorVersion: 3,
        };
        // SAFETY: `vol_handle` 为有效卷句柄，`input_v1` 与 `buf` 在调用期间有效。
        let res = unsafe {
            DeviceIoControl(
                vol_handle,
                FSCTL_ENUM_USN_DATA,
                Some((&raw mut input_v1).cast::<c_void>()),
                size_of::<MFT_ENUM_DATA_V1>() as u32,
                Some(buf.as_mut_ptr().cast::<c_void>()),
                buf.len() as u32,
                Some(&raw mut bytes_returned),
                None,
            )
        };
        match res {
            Ok(()) => return Ok(bytes_returned as usize),
            Err(err) if err.code() == ERROR_INVALID_PARAMETER.to_hresult() => {
                *use_v0_fallback = true;
            }
            Err(err) => return Err(err),
        }
    }

    let mut input_v0 = MFT_ENUM_DATA_V0 {
        StartFileReferenceNumber: start_frn,
        LowUsn: 0,
        HighUsn: i64::MAX,
    };
    // SAFETY: `vol_handle` 为有效卷句柄，`input_v0` 与 `buf` 在调用期间有效。
    unsafe {
        DeviceIoControl(
            vol_handle,
            FSCTL_ENUM_USN_DATA,
            Some((&raw mut input_v0).cast::<c_void>()),
            size_of::<MFT_ENUM_DATA_V0>() as u32,
            Some(buf.as_mut_ptr().cast::<c_void>()),
            buf.len() as u32,
            Some(&raw mut bytes_returned),
            None,
        )?;
    }
    Ok(bytes_returned as usize)
}

fn read_mft_delta_ioctl(
    vol_handle: windows::Win32::Foundation::HANDLE,
    journal_id: u64,
    start_usn: i64,
    buf: &mut [u8],
    use_v0_fallback: &mut bool,
) -> Result<usize, WinError> {
    let mut bytes_returned = 0u32;
    if !*use_v0_fallback {
        let mut input_v1 = READ_USN_JOURNAL_DATA_V1 {
            StartUsn: start_usn,
            ReasonMask: MFT_DELTA_REASON_MASK,
            ReturnOnlyOnClose: 0,
            Timeout: 0,
            BytesToWaitFor: 0,
            UsnJournalID: journal_id,
            MinMajorVersion: 2,
            MaxMajorVersion: 3,
        };
        // SAFETY: `vol_handle` 为有效卷句柄，`input_v1` 与 `buf` 在调用期间有效。
        let res = unsafe {
            DeviceIoControl(
                vol_handle,
                FSCTL_READ_USN_JOURNAL,
                Some((&raw mut input_v1).cast::<c_void>()),
                size_of::<READ_USN_JOURNAL_DATA_V1>() as u32,
                Some(buf.as_mut_ptr().cast::<c_void>()),
                buf.len() as u32,
                Some(&raw mut bytes_returned),
                None,
            )
        };
        match res {
            Ok(()) => return Ok(bytes_returned as usize),
            Err(err) if err.code() == ERROR_INVALID_PARAMETER.to_hresult() => {
                *use_v0_fallback = true;
            }
            Err(err) => return Err(err),
        }
    }

    let mut input_v0 = READ_USN_JOURNAL_DATA_V0 {
        StartUsn: start_usn,
        ReasonMask: MFT_DELTA_REASON_MASK,
        ReturnOnlyOnClose: 0,
        Timeout: 0,
        BytesToWaitFor: 0,
        UsnJournalID: journal_id,
    };
    // SAFETY: `vol_handle` 为有效卷句柄，`input_v0` 与 `buf` 在调用期间有效。
    unsafe {
        DeviceIoControl(
            vol_handle,
            FSCTL_READ_USN_JOURNAL,
            Some((&raw mut input_v0).cast::<c_void>()),
            size_of::<READ_USN_JOURNAL_DATA_V0>() as u32,
            Some(buf.as_mut_ptr().cast::<c_void>()),
            buf.len() as u32,
            Some(&raw mut bytes_returned),
            None,
        )?;
    }
    Ok(bytes_returned as usize)
}

fn classify_open_volume_err(drive: &str, err: &WinError) -> String {
    let code = err.code().0 as u32;
    if code == ERROR_ACCESS_DENIED.0 || err.code() == ERROR_ACCESS_DENIED.to_hresult() {
        format!("打开卷 {drive} 被拒绝（需要管理员权限）")
    } else if code == ERROR_NOT_SUPPORTED.0 || code == ERROR_INVALID_FUNCTION.0 {
        format!("卷 {drive} 不支持直接打开卷句柄（{}）", err.message())
    } else {
        format!("打开卷 {drive} 失败（{code:#010x}）：{}", err.message())
    }
}

fn classify_enum_ioctl_err(drive: &str, err: &WinError) -> String {
    let code = err.code().0 as u32;
    if code == ERROR_ACCESS_DENIED.0 || err.code() == ERROR_ACCESS_DENIED.to_hresult() {
        format!("卷 {drive} 枚举 MFT 权限不足（需要管理员权限）")
    } else if code == ERROR_NOT_SUPPORTED.0
        || code == ERROR_INVALID_FUNCTION.0
        || code == ERROR_JOURNAL_NOT_ACTIVE.0
        || code == ERROR_JOURNAL_DELETE_IN_PROGRESS.0
    {
        format!("卷 {drive} 不支持 FSCTL_ENUM_USN_DATA（错误码 {code}）")
    } else {
        format!(
            "卷 {drive} 读取 MFT IOCTL 失败（{code:#010x}）：{}",
            err.message()
        )
    }
}

struct RawEnumRecordFields {
    frn: u64,
    parent_frn: u64,
    file_attributes: u32,
    name_offset: usize,
    name_len: usize,
}

fn parse_enum_v2_fields(rec: &[u8], offset: usize) -> Result<RawEnumRecordFields, MftError> {
    if rec.len() < USN_RECORD_V2_HEADER_SIZE {
        return Err(MftError::InvalidRecord(format!(
            "偏移 {offset} 处 USN_RECORD_V2 长度 {} 小于最小头部长度 {}",
            rec.len(),
            USN_RECORD_V2_HEADER_SIZE
        )));
    }
    let frn = read_u64_le(rec, 8)?;
    let parent_frn = read_u64_le(rec, 16)?;
    let file_attributes = read_u32_le(rec, 52)?;
    let name_len = read_u16_le(rec, 56)? as usize;
    let name_offset = read_u16_le(rec, 58)? as usize;
    validate_name_slice(
        rec.len(),
        USN_RECORD_V2_HEADER_SIZE,
        name_offset,
        name_len,
        offset,
    )?;
    Ok(RawEnumRecordFields {
        frn,
        parent_frn,
        file_attributes,
        name_offset,
        name_len,
    })
}

fn parse_enum_v3_fields(rec: &[u8], offset: usize) -> Result<RawEnumRecordFields, MftError> {
    if rec.len() < USN_RECORD_V3_HEADER_SIZE {
        return Err(MftError::InvalidRecord(format!(
            "偏移 {offset} 处 USN_RECORD_V3 长度 {} 小于最小头部长度 {}",
            rec.len(),
            USN_RECORD_V3_HEADER_SIZE
        )));
    }
    let frn = file_id128_to_u64(read_bytes_16(rec, 8)?);
    let parent_frn = file_id128_to_u64(read_bytes_16(rec, 24)?);
    let file_attributes = read_u32_le(rec, 68)?;
    let name_len = read_u16_le(rec, 72)? as usize;
    let name_offset = read_u16_le(rec, 74)? as usize;
    validate_name_slice(
        rec.len(),
        USN_RECORD_V3_HEADER_SIZE,
        name_offset,
        name_len,
        offset,
    )?;
    Ok(RawEnumRecordFields {
        frn,
        parent_frn,
        file_attributes,
        name_offset,
        name_len,
    })
}

fn validate_name_slice(
    rec_len: usize,
    min_header: usize,
    name_offset: usize,
    name_len: usize,
    record_offset: usize,
) -> Result<(), MftError> {
    if name_offset < min_header {
        return Err(MftError::InvalidRecord(format!(
            "偏移 {record_offset} 处 FileNameOffset={name_offset} 落入固定头内"
        )));
    }
    if !name_len.is_multiple_of(2) {
        return Err(MftError::InvalidRecord(format!(
            "偏移 {record_offset} 处 FileNameLength={name_len} 非偶数"
        )));
    }
    let Some(end) = name_offset.checked_add(name_len) else {
        return Err(MftError::InvalidRecord(format!(
            "偏移 {record_offset} 处 FileName 区间整数溢出"
        )));
    };
    if end > rec_len {
        return Err(MftError::InvalidRecord(format!(
            "偏移 {record_offset} 处 FileName 越界（[{name_offset}..{end}) > {rec_len}）"
        )));
    }
    Ok(())
}

#[inline]
fn is_dot_or_empty_utf16(units: &[u16]) -> bool {
    units.is_empty()
        || (units.len() == 1 && units[0] == b'.' as u16)
        || (units.len() == 2 && units[0] == b'.' as u16 && units[1] == b'.' as u16)
}

#[inline]
fn is_ntfs_root_slot5(frn: u64) -> bool {
    (frn & 0x0000_FFFF_FFFF_FFFF) == 5
}

#[inline]
pub(crate) fn usn_file_id_to_u64(id: UsnFileId) -> u64 {
    match id {
        UsnFileId::Id64(v) => v,
        UsnFileId::Id128(bytes) => file_id128_to_u64(bytes),
    }
}

#[inline]
fn file_id128_to_u64(bytes: [u8; 16]) -> u64 {
    let lo = u64::from_le_bytes([
        bytes[0], bytes[1], bytes[2], bytes[3], bytes[4], bytes[5], bytes[6], bytes[7],
    ]);
    let hi = u64::from_le_bytes([
        bytes[8], bytes[9], bytes[10], bytes[11], bytes[12], bytes[13], bytes[14], bytes[15],
    ]);
    if hi == 0 {
        lo
    } else {
        lo ^ hi.rotate_left(17) ^ 0x9E37_79B9_7F4A_7C15
    }
}

fn read_u16_le(buf: &[u8], offset: usize) -> Result<u16, MftError> {
    let s = buf
        .get(offset..offset + 2)
        .ok_or_else(|| MftError::InvalidRecord("读取 u16 越界".to_owned()))?;
    Ok(u16::from_le_bytes([s[0], s[1]]))
}

fn read_u32_le(buf: &[u8], offset: usize) -> Result<u32, MftError> {
    let s = buf
        .get(offset..offset + 4)
        .ok_or_else(|| MftError::InvalidRecord("读取 u32 越界".to_owned()))?;
    Ok(u32::from_le_bytes([s[0], s[1], s[2], s[3]]))
}

fn read_u64_le(buf: &[u8], offset: usize) -> Result<u64, MftError> {
    let s = buf
        .get(offset..offset + 8)
        .ok_or_else(|| MftError::InvalidRecord("读取 u64 越界".to_owned()))?;
    Ok(u64::from_le_bytes([
        s[0], s[1], s[2], s[3], s[4], s[5], s[6], s[7],
    ]))
}

fn read_bytes_16(buf: &[u8], offset: usize) -> Result<[u8; 16], MftError> {
    let s = buf
        .get(offset..offset + 16)
        .ok_or_else(|| MftError::InvalidRecord("读取 128 位 FILE_ID 越界".to_owned()))?;
    let mut out = [0u8; 16];
    out.copy_from_slice(s);
    Ok(out)
}

// ============================================================================
// 零分配高速查询预处理与匹配逻辑
// ============================================================================

#[inline]
fn ascii_alnum_mask(bytes: &[u8]) -> u64 {
    let mut mask = 0u64;
    let mut i = 0usize;
    while i < bytes.len() {
        let b = bytes[i];
        let lb = b | 0x20;
        if lb.is_ascii_lowercase() {
            mask |= 1u64 << (lb - b'a');
        } else if b.is_ascii_digit() {
            mask |= 1u64 << (26 + (b - b'0'));
        }
        i += 1;
    }
    mask
}

struct PreparedTerm {
    lower_bytes: Vec<u8>,
    nosep_lower_bytes: Vec<u8>,
    alnum_mask: u64,
    is_ascii: bool,
    min_nosep_ok: bool,
}

impl PreparedTerm {
    fn new(raw: &str) -> Self {
        let lower = raw.trim().to_lowercase();
        let nosep: String = lower
            .chars()
            .filter(|c| !matches!(c, ' ' | '-' | '_' | '.' | '\t'))
            .collect();
        let cjk_cnt = nosep.chars().filter(|&c| is_cjk_char(c)).count();
        let min_nosep_ok = nosep.chars().count() >= 3 || cjk_cnt >= 2;
        let is_ascii = lower.is_ascii();
        let alnum_mask = if is_ascii {
            ascii_alnum_mask(nosep.as_bytes())
        } else {
            0
        };
        Self {
            is_ascii,
            alnum_mask,
            lower_bytes: lower.into_bytes(),
            nosep_lower_bytes: nosep.into_bytes(),
            min_nosep_ok,
        }
    }
}

struct PreparedMftQuery {
    app_and_dir_terms: Vec<PreparedTerm>,
    exe_full_terms: Vec<(Vec<u8>, u64)>,
    exe_stem_terms: Vec<PreparedTerm>,
    publisher_terms: Vec<PreparedTerm>,
}

impl PreparedMftQuery {
    fn from_terms(terms: &MatchTerms) -> Self {
        let mut seen_app =
            HashSet::with_capacity(terms.app_terms.len() + terms.install_dir_names.len());
        let mut app_and_dir_terms =
            Vec::with_capacity(terms.app_terms.len() + terms.install_dir_names.len());
        for t in terms.app_terms.iter().chain(terms.install_dir_names.iter()) {
            let trimmed = t.trim();
            if !trimmed.is_empty() && seen_app.insert(trimmed.to_lowercase()) {
                app_and_dir_terms.push(PreparedTerm::new(trimmed));
            }
        }

        let mut seen_exe_full = HashSet::with_capacity(terms.exe_names.len());
        let mut exe_full_terms = Vec::with_capacity(terms.exe_names.len());
        let mut exe_stem_terms = Vec::with_capacity(terms.exe_names.len());
        for exe in &terms.exe_names {
            let trimmed = exe.trim();
            if !trimmed.is_empty() {
                let lower = trimmed.to_ascii_lowercase();
                if seen_exe_full.insert(lower.clone()) {
                    let bytes = lower.into_bytes();
                    let mask = ascii_alnum_mask(&bytes);
                    exe_full_terms.push((bytes, mask));
                }
                let stem = Path::new(trimmed)
                    .file_stem()
                    .and_then(|s| s.to_str())
                    .unwrap_or(trimmed);
                if is_valid_match_term(stem) && seen_app.insert(stem.to_lowercase()) {
                    exe_stem_terms.push(PreparedTerm::new(stem));
                }
            }
        }

        let publisher_terms = terms
            .publisher_terms
            .iter()
            .map(|p| PreparedTerm::new(p))
            .collect();

        Self {
            app_and_dir_terms,
            exe_full_terms,
            exe_stem_terms,
            publisher_terms,
        }
    }

    fn is_empty(&self) -> bool {
        self.app_and_dir_terms.is_empty()
            && self.exe_full_terms.is_empty()
            && self.exe_stem_terms.is_empty()
            && self.publisher_terms.is_empty()
    }

    #[inline]
    fn fast_may_match_bytes(&self, raw_bytes: &[u8], is_dir: bool) -> bool {
        let mut start = 0usize;
        let mut end = raw_bytes.len();
        while start < end && raw_bytes[start].is_ascii_whitespace() {
            start += 1;
        }
        while end > start && raw_bytes[end - 1].is_ascii_whitespace() {
            end -= 1;
        }
        if start >= end {
            return false;
        }
        let bytes = &raw_bytes[start..end];

        let mut acc_mask = 0u64;
        let mut stem_mask = 0u64;
        let mut dot_pos = bytes.len();
        let mut i = 0usize;
        while i < bytes.len() {
            let b = bytes[i];
            if b >= 0x80 {
                // 含非 ASCII（如中文软件名）时直接走完整语义评估路径
                return true;
            }
            if b == b'.' && i > 0 {
                stem_mask = acc_mask;
                dot_pos = i;
            } else {
                let lb = b | 0x20;
                if lb.is_ascii_lowercase() {
                    acc_mask |= 1u64 << (lb - b'a');
                } else if b.is_ascii_digit() {
                    acc_mask |= 1u64 << (26 + (b - b'0'));
                }
            }
            i += 1;
        }

        if acc_mask == 0 {
            return false;
        }

        if !is_dir {
            for (exe_b, exe_mask) in &self.exe_full_terms {
                if (acc_mask & *exe_mask) == *exe_mask
                    && bytes.len() == exe_b.len()
                    && bytes.eq_ignore_ascii_case(exe_b)
                {
                    return true;
                }
            }
        }

        let (target_bytes, target_mask) = if is_dir || dot_pos == bytes.len() {
            (bytes, acc_mask)
        } else {
            (&bytes[..dot_pos], stem_mask)
        };

        for t in &self.app_and_dir_terms {
            if t.is_ascii
                && (target_mask & t.alnum_mask) == t.alnum_mask
                && ascii_term_matches(target_bytes, t)
            {
                return true;
            }
        }
        for t in &self.exe_stem_terms {
            if t.is_ascii
                && (target_mask & t.alnum_mask) == t.alnum_mask
                && ascii_term_matches(target_bytes, t)
            {
                return true;
            }
        }
        if is_dir {
            for p in &self.publisher_terms {
                if p.is_ascii
                    && (target_mask & p.alnum_mask) == p.alnum_mask
                    && ascii_publisher_matches(target_bytes, p)
                {
                    return true;
                }
            }
        }
        false
    }
}

#[inline]
fn ascii_term_matches(cand: &[u8], term: &PreparedTerm) -> bool {
    let t = &term.lower_bytes;
    if t.is_empty() || cand.is_empty() {
        return false;
    }
    if cand.len() == t.len() && cand.eq_ignore_ascii_case(t) {
        return true;
    }
    if term.min_nosep_ok && ascii_nosep_eq(cand, &term.nosep_lower_bytes) {
        return true;
    }
    if cand.len() > t.len()
        && cand[..t.len()].eq_ignore_ascii_case(t)
        && let Some(&next) = cand.get(t.len())
        && (matches!(next, b' ' | b'-' | b'_' | b'.' | b'(') || next.is_ascii_digit())
    {
        return true;
    }
    if t.len() >= 4 {
        for seg in cand.split(|&b| matches!(b, b'.' | b' ' | b'-' | b'_')) {
            if seg.len() == t.len() && seg.eq_ignore_ascii_case(t) {
                return true;
            }
        }
    }
    false
}

#[inline]
fn ascii_publisher_matches(cand: &[u8], pub_term: &PreparedTerm) -> bool {
    let t = &pub_term.lower_bytes;
    if cand.len() == t.len() && cand.eq_ignore_ascii_case(t) {
        return true;
    }
    pub_term.min_nosep_ok && ascii_nosep_eq(cand, &pub_term.nosep_lower_bytes)
}

#[inline]
fn ascii_nosep_eq(cand: &[u8], target_nosep_lower: &[u8]) -> bool {
    let mut ti = 0usize;
    for &b in cand {
        if matches!(b, b' ' | b'-' | b'_' | b'.' | b'\t') {
            continue;
        }
        let Some(&tb) = target_nosep_lower.get(ti) else {
            return false;
        };
        if b.to_ascii_lowercase() != tb {
            return false;
        }
        ti += 1;
    }
    ti == target_nosep_lower.len()
}

#[inline]
fn is_cjk_char(c: char) -> bool {
    ('\u{4E00}'..='\u{9FFF}').contains(&c)
        || ('\u{3400}'..='\u{4DBF}').contains(&c)
        || ('\u{F900}'..='\u{FAFF}').contains(&c)
}

struct EvaluatedTermHit {
    matched_term: String,
    match_reason: String,
    is_exact_match: bool,
    is_publisher_only: bool,
}

fn evaluate_candidate_against_terms(
    name: &str,
    is_dir: bool,
    terms: &MatchTerms,
) -> Option<EvaluatedTermHit> {
    let trimmed = name.trim();
    if trimmed.is_empty() {
        return None;
    }

    if !is_dir {
        for exe in &terms.exe_names {
            if trimmed.eq_ignore_ascii_case(exe.trim()) {
                let stem = Path::new(trimmed)
                    .file_stem()
                    .and_then(|s| s.to_str())
                    .unwrap_or(trimmed)
                    .to_owned();
                return Some(EvaluatedTermHit {
                    matched_term: stem,
                    match_reason: format!("文件名精确命中主程序 {exe}"),
                    is_exact_match: true,
                    is_publisher_only: false,
                });
            }
        }
    }

    let check_name = if is_dir {
        trimmed
    } else {
        Path::new(trimmed)
            .file_stem()
            .and_then(|s| s.to_str())
            .unwrap_or(trimmed)
    };

    let hit = match_name_against_terms(check_name, terms);
    if let Some(app_term) = hit.app_term {
        let exact = check_name.eq_ignore_ascii_case(app_term.trim());
        let label = if is_dir {
            if exact {
                "目录名精确命中"
            } else {
                "目录名关键词命中"
            }
        } else if exact {
            "文件词根精确命中"
        } else {
            "文件词根关键词命中"
        };
        return Some(EvaluatedTermHit {
            matched_term: app_term,
            match_reason: label.to_owned(),
            is_exact_match: exact,
            is_publisher_only: false,
        });
    }

    if let Some(exe) = hit.exe_name {
        let stem = Path::new(&exe)
            .file_stem()
            .and_then(|s| s.to_str())
            .unwrap_or(&exe)
            .to_owned();
        let exact = check_name.eq_ignore_ascii_case(stem.trim());
        return Some(EvaluatedTermHit {
            matched_term: stem,
            match_reason: format!("命中关联可执行特征 {exe}"),
            is_exact_match: exact,
            is_publisher_only: false,
        });
    }

    if is_dir && let Some(pub_term) = hit.publisher_term {
        let exact = check_name.eq_ignore_ascii_case(pub_term.trim());
        return Some(EvaluatedTermHit {
            matched_term: pub_term,
            match_reason: "目录名匹配发布者名称".to_owned(),
            is_exact_match: exact,
            is_publisher_only: true,
        });
    }

    None
}

fn is_ntfs_internal_or_recycle_path(path: &Path) -> bool {
    for (idx, comp) in path.components().enumerate() {
        let s = comp.as_os_str().to_string_lossy();
        let lower = s.to_ascii_lowercase();
        if idx == 1 && (lower.starts_with('$') || lower == "system volume information") {
            return true;
        }
        if lower == "$recycle.bin" || lower == "$extend" {
            return true;
        }
    }
    false
}

fn collapse_mft_descendants(mut matches: Vec<MftPathMatch>) -> Vec<MftPathMatch> {
    matches.sort_by(|a, b| {
        let da = a.path.components().count();
        let db = b.path.components().count();
        da.cmp(&db).then_with(|| {
            a.path
                .to_string_lossy()
                .to_lowercase()
                .cmp(&b.path.to_string_lossy().to_lowercase())
        })
    });

    let mut accepted_dir_prefixes: Vec<PathBuf> = Vec::new();
    let mut kept = Vec::with_capacity(matches.len());

    for m in matches {
        let covered_by_parent = accepted_dir_prefixes
            .iter()
            .any(|parent| path_is_strict_descendant(&m.path, parent));
        if covered_by_parent {
            continue;
        }
        if m.is_dir && !m.is_publisher_only && !is_unsafe_substring_anchor(&m.path) {
            accepted_dir_prefixes.push(m.path.clone());
        }
        kept.push(m);
    }

    kept
}

fn path_is_strict_descendant(candidate: &Path, parent: &Path) -> bool {
    let mut c_it = candidate.components();
    let mut p_it = parent.components();
    loop {
        match (p_it.next(), c_it.next()) {
            (None, Some(_)) => return true,
            (None, None) => return false,
            (Some(_), None) => return false,
            (Some(pc), Some(cc)) => {
                if !pc
                    .as_os_str()
                    .to_string_lossy()
                    .eq_ignore_ascii_case(&cc.as_os_str().to_string_lossy())
                {
                    return false;
                }
            }
        }
    }
}

// ============================================================================
// 便携软件目录发现辅助
// ============================================================================

pub(crate) fn collect_covered_app_locations(
    existing_apps: &[InstalledApp],
) -> (Vec<PathBuf>, Vec<PathBuf>) {
    let mut dirs = Vec::new();
    let mut exes = Vec::new();

    for app in existing_apps {
        if let Some(dir) =
            crate::sources::merge::normalize_app_install_location(&app.install_location)
        {
            dirs.push(dir);
        }
        for raw_cmd in [&app.uninstall_string, &app.quiet_uninstall_string] {
            let trimmed = raw_cmd.trim();
            if trimmed.is_empty() {
                continue;
            }
            let expanded = crate::uninstall::expand_env(trimmed);
            let (exe_raw, _) = crate::uninstall::split_command(&expanded);
            let exe_clean = exe_raw.trim().trim_matches('"').trim();
            if exe_clean.is_empty() {
                continue;
            }
            let exe_path = normalize_path_buf(Path::new(exe_clean));
            if exe_path.is_absolute() && !is_system_host_dir_path(&exe_path) {
                if let Some(parent) = exe_path.parent()
                    && let Some(norm_dir) = crate::sources::merge::normalize_app_install_location(
                        &parent.display().to_string(),
                    )
                {
                    dirs.push(norm_dir);
                }
                exes.push(exe_path);
            }
        }
        if let Some(icon_src) = crate::enrich::parse_display_icon(&app.display_icon) {
            let norm_icon = normalize_path_buf(&icon_src.path);
            if norm_icon.is_absolute() && !is_system_host_dir_path(&norm_icon) {
                if let Some(parent) = norm_icon.parent()
                    && let Some(norm_dir) = crate::sources::merge::normalize_app_install_location(
                        &parent.display().to_string(),
                    )
                {
                    dirs.push(norm_dir);
                }
                exes.push(norm_icon);
            }
        }
    }

    (dirs, exes)
}

fn is_system_host_dir_path(exe_path: &Path) -> bool {
    let lc = exe_path.to_string_lossy().to_ascii_lowercase();
    lc.contains(r"\windows\system32")
        || lc.contains(r"\windows\syswow64")
        || lc.contains(r"\windows\winsxs")
        || lc.contains(r"\windows\installer")
}

fn is_candidate_portable_exe_name(name: &str) -> bool {
    let trimmed = name.trim();
    let bytes = trimmed.as_bytes();
    if bytes.len() <= 4 || !bytes[bytes.len() - 4..].eq_ignore_ascii_case(b".exe") {
        return false;
    }

    let lower = trimmed.to_ascii_lowercase();
    if is_generic_exe_name(&lower) {
        return false;
    }
    let stem = lower.strip_suffix(".exe").unwrap_or(&lower);
    !(stem.starts_with("unins")
        || stem.contains("uninstall")
        || stem.starts_with("setup")
        || stem.starts_with("update")
        || stem.starts_with("vc_redist")
        || stem.starts_with("vcredist")
        || stem == "createdump"
        || stem == "dxsetup"
        || stem.ends_with("helper")
        || stem.contains("crashpad")
        || stem.contains("crashreporter"))
}

fn lift_generic_bin_subdir(dir: &Path, skip_temp_dirs: bool) -> PathBuf {
    let Some(leaf) = dir.file_name().and_then(|n| n.to_str()) else {
        return dir.to_path_buf();
    };
    let lower = leaf.to_ascii_lowercase();
    let is_inner = matches!(
        lower.as_str(),
        "bin" | "app" | "current" | "x64" | "x86" | "win64" | "win32" | "amd64" | "arm64"
    );
    if !is_inner {
        return dir.to_path_buf();
    }
    let Some(parent) = dir.parent() else {
        return dir.to_path_buf();
    };
    if should_skip_portable_mft_dir(parent, skip_temp_dirs) || is_generic_root_container(parent) {
        return dir.to_path_buf();
    }
    parent.to_path_buf()
}

fn is_generic_root_container(dir: &Path) -> bool {
    let comps: Vec<String> = dir
        .components()
        .map(|c| c.as_os_str().to_string_lossy().to_ascii_lowercase())
        .collect();
    if comps.len() <= 2 {
        return true;
    }
    let Some(last) = comps.last() else {
        return true;
    };
    matches!(
        last.as_str(),
        "program files"
            | "program files (x86)"
            | "programdata"
            | "programs"
            | "tools"
            | "portable"
            | "portables"
            | "apps"
            | "software"
            | "downloads"
            | "desktop"
            | "documents"
            | "users"
            | "appdata"
            | "local"
            | "roaming"
            | "temp"
    )
}

fn should_skip_portable_mft_dir(dir: &Path, skip_temp_dirs: bool) -> bool {
    if is_ntfs_internal_or_recycle_path(dir) || is_unsafe_substring_anchor(dir) {
        return true;
    }
    let lc = dir.to_string_lossy().to_ascii_lowercase();
    if skip_temp_dirs && lc.contains(r"\appdata\local\temp") {
        return true;
    }
    if lc.contains(r"\windows\")
        || lc.ends_with(r"\windows")
        || lc.contains(r"\windowsapps\")
        || lc.contains(r"\programdata\package cache")
        || lc.contains(r"\programdata\microsoft\")
        || lc.contains(r"\programdata\chocolatey\")
        || lc.contains(r"\scoop\apps\")
        || lc.contains(r"\scoop\shims")
        || lc.contains(r"\appdata\local\microsoft\")
        || lc.contains(r"\appdata\local\packages\")
        || lc.contains(r"\node_modules\")
        || lc.contains(r"\.cargo\")
        || lc.contains(r"\.rustup\")
        || lc.contains(r"\.venv\")
        || lc.contains(r"\.git\")
        || lc.contains(r"\target\debug")
        || lc.contains(r"\target\release")
    {
        return true;
    }
    false
}

fn normalize_path_key(path: &Path) -> String {
    normalize_path_buf(path)
        .to_string_lossy()
        .trim_end_matches('\\')
        .to_ascii_lowercase()
}

fn is_covered_by_existing(
    dir_key: &str,
    covered_dirs_lc: &[String],
    covered_exes_parent_lc: &[String],
) -> bool {
    for cov in covered_dirs_lc.iter().chain(covered_exes_parent_lc.iter()) {
        if dir_key == cov {
            return true;
        }
        // dir_key 位于已安装软件目录内部（例如 C:\Program Files\Git\usr\bin）
        if let Some(rest) = dir_key.strip_prefix(cov.as_str())
            && rest.starts_with('\\')
        {
            return true;
        }
        // 已安装软件位于 dir_key 内部的一层子目录（如 scoop\apps\git\current）
        if let Some(rest) = cov.strip_prefix(dir_key)
            && rest.starts_with('\\')
        {
            return true;
        }
    }
    false
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicU64, Ordering};
    use std::time::{SystemTime, UNIX_EPOCH};

    use windows::Win32::System::Ioctl::USN_REASON_CLOSE;

    use super::*;
    use crate::model::{Confidence, DataNature, Scope};
    use crate::safety::{KnownFoldersBlacklist, SafetyGroup};
    use crate::trace::usn_journal::{
        USN_RECORD_V2_HEADER_SIZE, USN_RECORD_V3_HEADER_SIZE, parse_usn_records_buffer,
    };

    static TEST_SEQ: AtomicU64 = AtomicU64::new(0);

    struct TempDirGuard {
        path: PathBuf,
    }

    impl TempDirGuard {
        fn new(tag: &str) -> Self {
            let unique = format!(
                "fu_p3_4a_mft_{tag}_{}_{}_{}",
                std::process::id(),
                SystemTime::now()
                    .duration_since(UNIX_EPOCH)
                    .map(|d| d.as_nanos())
                    .unwrap_or(0),
                TEST_SEQ.fetch_add(1, Ordering::Relaxed)
            );
            let path = std::env::temp_dir().join(unique);
            fs::create_dir_all(&path).expect("创建 MFT 测试临时目录失败");
            Self { path }
        }
    }

    impl Drop for TempDirGuard {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.path);
        }
    }

    fn build_v2_enum_record(
        frn: u64,
        parent_frn: u64,
        file_attributes: u32,
        name: &str,
    ) -> Vec<u8> {
        let utf16: Vec<u16> = name.encode_utf16().collect();
        let name_len = utf16.len() * 2;
        let name_offset = USN_RECORD_V2_HEADER_SIZE;
        let rec_len = (name_offset + name_len + 7) & !7;
        let mut buf = vec![0u8; rec_len];
        buf[0..4].copy_from_slice(&(rec_len as u32).to_le_bytes());
        buf[4..6].copy_from_slice(&2u16.to_le_bytes());
        buf[8..16].copy_from_slice(&frn.to_le_bytes());
        buf[16..24].copy_from_slice(&parent_frn.to_le_bytes());
        buf[52..56].copy_from_slice(&file_attributes.to_le_bytes());
        buf[56..58].copy_from_slice(&(name_len as u16).to_le_bytes());
        buf[58..60].copy_from_slice(&(name_offset as u16).to_le_bytes());
        for (i, u) in utf16.iter().enumerate() {
            let pos = name_offset + i * 2;
            buf[pos..pos + 2].copy_from_slice(&u.to_le_bytes());
        }
        buf
    }

    fn build_v3_enum_record(
        frn: [u8; 16],
        parent_frn: [u8; 16],
        file_attributes: u32,
        name: &str,
    ) -> Vec<u8> {
        let utf16: Vec<u16> = name.encode_utf16().collect();
        let name_len = utf16.len() * 2;
        let name_offset = USN_RECORD_V3_HEADER_SIZE;
        let rec_len = (name_offset + name_len + 7) & !7;
        let mut buf = vec![0u8; rec_len];
        buf[0..4].copy_from_slice(&(rec_len as u32).to_le_bytes());
        buf[4..6].copy_from_slice(&3u16.to_le_bytes());
        buf[8..24].copy_from_slice(&frn);
        buf[24..40].copy_from_slice(&parent_frn);
        buf[68..72].copy_from_slice(&file_attributes.to_le_bytes());
        buf[72..74].copy_from_slice(&(name_len as u16).to_le_bytes());
        buf[74..76].copy_from_slice(&(name_offset as u16).to_le_bytes());
        for (i, u) in utf16.iter().enumerate() {
            let pos = name_offset + i * 2;
            buf[pos..pos + 2].copy_from_slice(&u.to_le_bytes());
        }
        buf
    }

    #[test]
    fn mft_one_million_entries_memory_and_search_benchmark() {
        const TOTAL_ENTRIES: usize = 1_000_000;
        const ROOT_FRN: u64 = 0x0005_0000_0000_0005;

        let build_start = Instant::now();
        let mut idx = CompactMftIndex::with_capacity(TOTAL_ENTRIES, TOTAL_ENTRIES * 18);
        let vol_c = idx
            .add_volume(VolumeMftMeta {
                drive: "C:".to_owned(),
                filesystem: "NTFS".to_owned(),
                root_frn: ROOT_FRN,
                ntfs_slot5_fallback: true,
            })
            .unwrap();

        // 构造树形层级：
        // C:\Program Files\AcmeWidget\acmewidget.exe
        // C:\Backups\AcmeWidget\config.json
        // C:\Archives\AcmeWidget_Portable_2025\readme.txt
        // 以及约 1000 个合成父目录 + 999,990 个普通噪声文件（总计精确 1,000,000 条）
        let pf_frn = 100u64;
        let acme_pf_frn = 101u64;
        let acme_exe_frn = 102u64;
        let backups_frn = 103u64;
        let acme_backup_dir_frn = 104u64;
        let acme_backup_cfg_frn = 105u64;
        let archives_frn = 106u64;
        let acme_weak_dir_frn = 107u64;

        idx.push_entry_str(
            vol_c,
            pf_frn,
            ROOT_FRN,
            FILE_ATTRIBUTE_DIRECTORY.0,
            "Program Files",
        )
        .unwrap();
        idx.push_entry_str(
            vol_c,
            acme_pf_frn,
            pf_frn,
            FILE_ATTRIBUTE_DIRECTORY.0,
            "AcmeWidget",
        )
        .unwrap();
        idx.push_entry_str(vol_c, acme_exe_frn, acme_pf_frn, 0x20, "acmewidget.exe")
            .unwrap();
        idx.push_entry_str(
            vol_c,
            backups_frn,
            ROOT_FRN,
            FILE_ATTRIBUTE_DIRECTORY.0,
            "Backups",
        )
        .unwrap();
        idx.push_entry_str(
            vol_c,
            acme_backup_dir_frn,
            backups_frn,
            FILE_ATTRIBUTE_DIRECTORY.0,
            "AcmeWidget",
        )
        .unwrap();
        idx.push_entry_str(
            vol_c,
            acme_backup_cfg_frn,
            acme_backup_dir_frn,
            0x20,
            "config.json",
        )
        .unwrap();
        idx.push_entry_str(
            vol_c,
            archives_frn,
            ROOT_FRN,
            FILE_ATTRIBUTE_DIRECTORY.0,
            "Archives",
        )
        .unwrap();
        idx.push_entry_str(
            vol_c,
            acme_weak_dir_frn,
            archives_frn,
            FILE_ATTRIBUTE_DIRECTORY.0,
            "AcmeWidget_Portable_2025",
        )
        .unwrap();

        let dir_count = 1_000u64;
        for d in 0..dir_count {
            let frn = 10_000 + d;
            idx.push_entry_str(
                vol_c,
                frn,
                ROOT_FRN,
                FILE_ATTRIBUTE_DIRECTORY.0,
                &format!("AppBucket_{d:04}"),
            )
            .unwrap();
        }

        let remaining = TOTAL_ENTRIES - idx.len();
        // 使用预格式化复用字节模板，避免基准测试中 `format!()` 本身拖慢构建计时
        let mut name_buf = *b"module_000000.dat";
        for i in 0..remaining {
            let mut n = i;
            for pos in (7..13).rev() {
                name_buf[pos] = b'0' + (n % 10) as u8;
                n /= 10;
            }
            let parent = 10_000 + (i as u64 % dir_count);
            let frn = 100_000 + i as u64;
            let name_str = std::str::from_utf8(&name_buf).unwrap();
            idx.push_entry_str(vol_c, frn, parent, 0x20, name_str)
                .unwrap();
        }
        idx.finalize();
        let build_elapsed = build_start.elapsed();

        assert_eq!(idx.len(), TOTAL_ENTRIES);
        assert_eq!(idx.live_len(), TOTAL_ENTRIES);

        let breakdown = idx.memory_breakdown();
        let heap_bytes = breakdown.total_bytes;
        let heap_mb = heap_bytes as f64 / (1024.0 * 1024.0);
        // 朴素每节点独立 String + HashMap<(u16, u64), NaiveNode> 估算：
        // String(24B + 32B heap alloc) + NaiveNode(48B) + HashMap bucket overhead(~32B) ≈ 136B/entry (~130MB)
        let naive_estimated_mb = (TOTAL_ENTRIES * 136) as f64 / (1024.0 * 1024.0);

        println!(
            "[P3-4A 1M 基准] entries={}, build={:?}, mem={:.2} MB (entries={:.2} MB, arena={:.2} MB, lookup={:.2} MB) vs 朴素 String/HashMap 约 {:.1} MB",
            idx.len(),
            build_elapsed,
            heap_mb,
            breakdown.entries_bytes as f64 / (1024.0 * 1024.0),
            breakdown.arena_bytes as f64 / (1024.0 * 1024.0),
            breakdown.lookup_bytes as f64 / (1024.0 * 1024.0),
            naive_estimated_mb
        );

        assert!(
            heap_bytes <= 80 * 1024 * 1024,
            "百万条目紧凑索引堆内存超出 80 MB 上限：{heap_mb:.2} MB"
        );

        // 验证路径重构精确性
        let exe_node = idx.lookup_node(vol_c, acme_exe_frn).unwrap();
        assert_eq!(
            idx.reconstruct_path(exe_node),
            Some(PathBuf::from(r"C:\Program Files\AcmeWidget\acmewidget.exe"))
        );
        let cfg_node = idx.lookup_node(vol_c, acme_backup_cfg_frn).unwrap();
        assert_eq!(
            idx.reconstruct_path(cfg_node),
            Some(PathBuf::from(r"C:\Backups\AcmeWidget\config.json"))
        );

        // 检索延迟断言 (< 200ms)
        let app = InstalledApp {
            key_name: "AcmeWidget".to_owned(),
            name: "AcmeWidget 2.0".to_owned(),
            publisher: "Acme Labs".to_owned(),
            install_location: r"C:\Program Files\AcmeWidget".to_owned(),
            display_icon: r"C:\Program Files\AcmeWidget\acmewidget.exe,0".to_owned(),
            ..Default::default()
        };

        let mut best_elapsed = Duration::MAX;
        let mut items = Vec::new();
        for _ in 0..3 {
            let search_start = Instant::now();
            let current = search_mft_leftovers(&idx, &app);
            let elapsed = search_start.elapsed();
            if elapsed < best_elapsed {
                best_elapsed = elapsed;
            }
            items = current;
        }
        let search_elapsed = best_elapsed;

        println!(
            "[P3-4A 1M 检索] search={:?}, hits={}",
            search_elapsed,
            items.len()
        );
        // debug 下并行测试时全局 rayon 线程池会同时承受其它基准/遍历压力，保留 release < 200ms 严格阈值
        let max_search = if cfg!(debug_assertions) {
            Duration::from_millis(800)
        } else {
            Duration::from_millis(200)
        };
        assert!(
            search_elapsed < max_search,
            "百万级 MFT 检索耗时超出 {:?}：{search_elapsed:?}",
            max_search
        );
        assert_eq!(items.len(), 3);
        assert!(items.iter().any(|i| matches!(
            &i.location,
            LeftoverLocation::Path(p) if p == Path::new(r"C:\Program Files\AcmeWidget")
        )));
        assert!(items.iter().any(|i| matches!(
            &i.location,
            LeftoverLocation::Path(p) if p == Path::new(r"C:\Backups\AcmeWidget")
        )));
        assert!(items.iter().any(|i| matches!(
            &i.location,
            LeftoverLocation::Path(p) if p == Path::new(r"C:\Archives\AcmeWidget_Portable_2025")
        )));

        // 检查 Everything CLI 诊断输出
        let ev_diag = check_everything_cli_available();
        println!("[P3-4A Everything 对比诊断] {}", ev_diag.note);
    }

    #[test]
    fn mft_cycle_protection_and_max_depth_prevent_infinite_loops() {
        let mut idx = CompactMftIndex::new();
        let vol = idx
            .add_volume(VolumeMftMeta {
                drive: "D:".to_owned(),
                filesystem: "NTFS".to_owned(),
                root_frn: 5,
                ntfs_slot5_fallback: true,
            })
            .unwrap();

        // 2 节点循环：10 <-> 20
        let n10 = idx
            .push_entry_str(vol, 10, 20, FILE_ATTRIBUTE_DIRECTORY.0, "LoopA")
            .unwrap();
        let n20 = idx
            .push_entry_str(vol, 20, 10, FILE_ATTRIBUTE_DIRECTORY.0, "LoopB")
            .unwrap();
        // 自环：30 -> 30
        let n30 = idx
            .push_entry_str(vol, 30, 30, FILE_ATTRIBUTE_DIRECTORY.0, "SelfLoop")
            .unwrap();
        // 合法 4 层路径用于测 max_depth：5 -> 40 -> 41 -> 42 -> 43
        idx.push_entry_str(vol, 40, 5, FILE_ATTRIBUTE_DIRECTORY.0, "L1")
            .unwrap();
        idx.push_entry_str(vol, 41, 40, FILE_ATTRIBUTE_DIRECTORY.0, "L2")
            .unwrap();
        idx.push_entry_str(vol, 42, 41, FILE_ATTRIBUTE_DIRECTORY.0, "L3")
            .unwrap();
        let n43 = idx.push_entry_str(vol, 43, 42, 0x20, "leaf.txt").unwrap();
        idx.finalize();

        assert_eq!(idx.reconstruct_path(n10), None);
        assert_eq!(idx.reconstruct_path(n20), None);
        assert_eq!(idx.reconstruct_path(n30), None);
        assert_eq!(idx.reconstruct_path_with_max_depth(n43, 3), None);
        assert_eq!(
            idx.reconstruct_path_with_max_depth(n43, 4),
            Some(PathBuf::from(r"D:\L1\L2\L3\leaf.txt"))
        );
    }

    #[test]
    fn mft_enum_v2_and_v3_stream_ingestion_and_incremental_usn_apply() {
        let mut idx = CompactMftIndex::new();
        let vol = idx
            .add_volume(VolumeMftMeta {
                drive: "C:".to_owned(),
                filesystem: "NTFS".to_owned(),
                root_frn: 5,
                ntfs_slot5_fallback: true,
            })
            .unwrap();

        let rec_dir = build_v2_enum_record(100, 5, FILE_ATTRIBUTE_DIRECTORY.0, "Tools");
        let mut frn_v3 = [0u8; 16];
        frn_v3[0..8].copy_from_slice(&200u64.to_le_bytes());
        let mut parent_v3 = [0u8; 16];
        parent_v3[0..8].copy_from_slice(&100u64.to_le_bytes());
        let rec_cjk = build_v3_enum_record(frn_v3, parent_v3, 0x20, "便携工具.exe");

        let mut ioctl_output = Vec::new();
        ioctl_output.extend_from_slice(&300u64.to_le_bytes());
        ioctl_output.extend_from_slice(&rec_dir);
        ioctl_output.extend_from_slice(&rec_cjk);

        let (next_frn, count) = idx.ingest_mft_enum_output(vol, &ioctl_output).unwrap();
        idx.finalize();
        assert_eq!(next_frn, 300);
        assert_eq!(count, 2);

        let cjk_node = idx.lookup_node(vol, 200).unwrap();
        assert_eq!(
            idx.reconstruct_path(cjk_node),
            Some(PathBuf::from(r"C:\Tools\便携工具.exe"))
        );

        // 测试增量 Create -> Rename -> Delete
        let usn_records = vec![
            // Create C:\Tools\new_folder (frn=500)
            RawUsnRecord {
                major_version: 2,
                minor_version: 0,
                file_ref: UsnFileId::Id64(500),
                parent_ref: UsnFileId::Id64(100),
                usn: 1000,
                timestamp: 1,
                reason: USN_REASON_FILE_CREATE | USN_REASON_CLOSE,
                source_info: 0,
                security_id: 0,
                file_attributes: FILE_ATTRIBUTE_DIRECTORY.0,
                file_name: "new_folder".to_owned(),
            },
            // Create C:\Tools\new_folder\app.exe (frn=501)
            RawUsnRecord {
                major_version: 2,
                minor_version: 0,
                file_ref: UsnFileId::Id64(501),
                parent_ref: UsnFileId::Id64(500),
                usn: 1008,
                timestamp: 2,
                reason: USN_REASON_FILE_CREATE | USN_REASON_CLOSE,
                source_info: 0,
                security_id: 0,
                file_attributes: 0x20,
                file_name: "app.exe".to_owned(),
            },
            // Rename C:\Tools\new_folder\app.exe -> C:\Tools\renamed_app.exe
            RawUsnRecord {
                major_version: 2,
                minor_version: 0,
                file_ref: UsnFileId::Id64(501),
                parent_ref: UsnFileId::Id64(500),
                usn: 1016,
                timestamp: 3,
                reason: USN_REASON_RENAME_OLD_NAME,
                source_info: 0,
                security_id: 0,
                file_attributes: 0x20,
                file_name: "app.exe".to_owned(),
            },
            RawUsnRecord {
                major_version: 2,
                minor_version: 0,
                file_ref: UsnFileId::Id64(501),
                parent_ref: UsnFileId::Id64(100),
                usn: 1024,
                timestamp: 4,
                reason: USN_REASON_RENAME_NEW_NAME | USN_REASON_CLOSE,
                source_info: 0,
                security_id: 0,
                file_attributes: 0x20,
                file_name: "renamed_app.exe".to_owned(),
            },
            // Delete C:\Tools\便携工具.exe (frn=200)
            RawUsnRecord {
                major_version: 3,
                minor_version: 0,
                file_ref: UsnFileId::Id128(frn_v3),
                parent_ref: UsnFileId::Id128(parent_v3),
                usn: 1032,
                timestamp: 5,
                reason: USN_REASON_FILE_DELETE | USN_REASON_CLOSE,
                source_info: 0,
                security_id: 0,
                file_attributes: 0x20,
                file_name: "便携工具.exe".to_owned(),
            },
        ];

        let inc_stats = idx.apply_usn_records(vol, &usn_records);
        assert_eq!(inc_stats.applied_creates, 2);
        assert_eq!(inc_stats.applied_renames, 1);
        assert_eq!(inc_stats.applied_deletes, 1);
        assert_eq!(idx.live_len(), 3);

        // 旧 C:\Tools\便携工具.exe 已删除
        assert_eq!(idx.reconstruct_path(cjk_node), None);
        // 重命名后的新路径可正常重构
        let renamed_node = idx.lookup_node(vol, 501).unwrap();
        assert_eq!(
            idx.reconstruct_path(renamed_node),
            Some(PathBuf::from(r"C:\Tools\renamed_app.exe"))
        );

        // 也验证与 trace::usn_journal::parse_usn_records_buffer 对合法字节的兼容
        assert!(parse_usn_records_buffer(&rec_dir).is_ok());
    }

    #[test]
    fn mft_skips_refs_fat32_exfat_network_and_handles_non_elevated_fallback() {
        assert!(classify_volume_for_mft("C:", WIN32_DRIVE_FIXED, "NTFS").is_ok());
        let refs_err = classify_volume_for_mft("D:", WIN32_DRIVE_FIXED, "ReFS").unwrap_err();
        assert!(refs_err.contains("ReFS"));
        let fat_err = classify_volume_for_mft("E:", WIN32_DRIVE_FIXED, "FAT32").unwrap_err();
        assert!(fat_err.contains("FAT32"));
        let exfat_err = classify_volume_for_mft("F:", WIN32_DRIVE_FIXED, "exFAT").unwrap_err();
        assert!(exfat_err.contains("exFAT"));
        let net_err = classify_volume_for_mft("Z:", WIN32_DRIVE_REMOTE, "NTFS").unwrap_err();
        assert!(net_err.contains("网络"));

        // 非提权且无 Worker 时：平滑降级而不崩溃、不阻塞
        let app = InstalledApp {
            key_name: "DemoTool".to_owned(),
            name: "DemoTool".to_owned(),
            ..Default::default()
        };
        let scan_ctx = ScanContext::empty_for_test();
        if !is_current_process_elevated() {
            let out = search_mft_leftovers_via_worker_or_local(&app, &scan_ctx, None, false);
            assert!(out.items.is_empty());
            assert!(out.fallback_note.is_some());
            assert!(!out.skipped_reasons.is_empty());
        }
    }

    #[test]
    fn mft_leftovers_pass_through_p1_4_safety_engine_and_never_bypass_protections() {
        let root = TempDirGuard::new("safety");
        let safe_archive = root.path.join("Archive");
        let exact_dir = safe_archive.join("NovaEditor");
        let weak_dir = safe_archive.join("NovaEditor_OldBackup");
        let shared_parent_nova = root.path.join("SharedSuite").join("NovaEditor");
        let shared_child_other = shared_parent_nova.join("OtherSuiteTool");
        let standalone_other = root.path.join("StandaloneApps").join("OtherTool");
        let file_inside_other = standalone_other.join("NovaEditor_plugin.dat");
        let protected_exact = root.path.join("ProtectedRoot").join("NovaEditor");

        fs::create_dir_all(&exact_dir).unwrap();
        fs::create_dir_all(&weak_dir).unwrap();
        fs::create_dir_all(&shared_child_other).unwrap();
        fs::create_dir_all(&standalone_other).unwrap();
        fs::create_dir_all(&protected_exact).unwrap();
        fs::write(exact_dir.join("nova.exe"), b"MZ").unwrap();
        fs::write(&file_inside_other, b"data").unwrap();

        let mut idx = CompactMftIndex::new();
        let vol = idx
            .add_volume(VolumeMftMeta {
                drive: "C:".to_owned(),
                filesystem: "NTFS".to_owned(),
                root_frn: 5,
                ntfs_slot5_fallback: true,
            })
            .unwrap();

        // 1) 在 C:\Windows\System32\NovaEditor 模拟受黑名单保护路径
        idx.push_entry_str(vol, 10, 5, FILE_ATTRIBUTE_DIRECTORY.0, "Windows")
            .unwrap();
        idx.push_entry_str(vol, 11, 10, FILE_ATTRIBUTE_DIRECTORY.0, "System32")
            .unwrap();
        idx.push_entry_str(vol, 12, 11, FILE_ATTRIBUTE_DIRECTORY.0, "NovaEditor")
            .unwrap();

        // 2) 在 C:\Program Files\Microsoft\EdgeWebView\NovaEditor 模拟核心白名单路径
        idx.push_entry_str(vol, 20, 5, FILE_ATTRIBUTE_DIRECTORY.0, "Program Files")
            .unwrap();
        idx.push_entry_str(vol, 21, 20, FILE_ATTRIBUTE_DIRECTORY.0, "Microsoft")
            .unwrap();
        idx.push_entry_str(vol, 22, 21, FILE_ATTRIBUTE_DIRECTORY.0, "EdgeWebView")
            .unwrap();
        idx.push_entry_str(vol, 23, 22, FILE_ATTRIBUTE_DIRECTORY.0, "NovaEditor")
            .unwrap();

        // 3) 模拟真实磁盘上的 Archive、共享父目录、他人专属目录及精确黑名单路径
        let drive_prefix = root
            .path
            .components()
            .next()
            .unwrap()
            .as_os_str()
            .to_string_lossy()
            .trim_end_matches('\\')
            .to_owned();
        let vol_real = idx
            .add_volume(VolumeMftMeta {
                drive: drive_prefix,
                filesystem: "NTFS".to_owned(),
                root_frn: 5,
                ntfs_slot5_fallback: true,
            })
            .unwrap();
        let mut next_frn = 100u64;
        let mut insert_real_path = |target: &Path, is_dir: bool| {
            let mut parent = 5u64;
            let comps: Vec<String> = target
                .components()
                .skip(2) // 跳过 Prefix 和 RootDir
                .map(|c| c.as_os_str().to_string_lossy().to_string())
                .collect();
            for (i, comp) in comps.iter().enumerate() {
                let is_last = i + 1 == comps.len();
                let attrs = if !is_last || is_dir {
                    FILE_ATTRIBUTE_DIRECTORY.0
                } else {
                    0x20
                };
                let frn = next_frn;
                next_frn += 1;
                idx.push_entry_str(vol_real, frn, parent, attrs, comp)
                    .unwrap();
                parent = frn;
            }
        };
        insert_real_path(&exact_dir, true);
        insert_real_path(&weak_dir, true);
        insert_real_path(&shared_parent_nova, true);
        insert_real_path(&file_inside_other, false);
        insert_real_path(&protected_exact, true);
        idx.finalize();

        let target_app = InstalledApp {
            key_name: "NovaEditor".to_owned(),
            name: "NovaEditor".to_owned(),
            publisher: "Acme Studio".to_owned(),
            install_location: root
                .path
                .join("Apps")
                .join("NovaEditor")
                .display()
                .to_string(),
            uninstall_string: format!(
                r#"{}\nova.exe"#,
                root.path.join("Apps").join("NovaEditor").display()
            ),
            scope: Some(Scope::User),
            ..Default::default()
        };
        let other_suite_app = InstalledApp {
            key_name: "OtherSuiteTool".to_owned(),
            name: "OtherSuiteTool".to_owned(),
            publisher: "Suite Corp".to_owned(),
            install_location: shared_child_other.display().to_string(),
            ..Default::default()
        };
        let standalone_other_app = InstalledApp {
            key_name: "OtherTool".to_owned(),
            name: "OtherTool".to_owned(),
            publisher: "Other Corp".to_owned(),
            install_location: standalone_other.display().to_string(),
            ..Default::default()
        };

        let mut blacklist = KnownFoldersBlacklist::capture_current();
        blacklist.add_protected_exact_dir(&protected_exact, "测试受保护精确目录");
        let safety_ctx = SafetyContext::for_test(
            target_app.clone(),
            vec![other_suite_app, standalone_other_app],
            blacklist,
        );

        let evaluated = search_mft_leftovers_and_evaluate(&idx, &target_app, &safety_ctx);

        // 绝不允许有任何 MFT 独立命中变为 High 或 default_checked = true
        assert!(evaluated.high_program_residue.is_empty());
        assert!(
            evaluated
                .items
                .iter()
                .all(|e| !e.verdict.default_checked && e.item.confidence != Confidence::High)
        );

        // 精确名称匹配归入 MediumSuspected
        assert!(evaluated.medium_suspected.iter().any(|e| matches!(
            &e.item.location,
            LeftoverLocation::Path(p) if p == &exact_dir
        )));
        // 弱关键词/后缀匹配归入 LowConfidence
        assert!(evaluated.low_confidence.iter().any(|e| matches!(
            &e.item.location,
            LeftoverLocation::Path(p) if p == &weak_dir
        )));
        // 受 System32 黑名单、EdgeWebView 白名单、精确黑名单及 PathPrefixTrie (conflicts + ancestor_owner_conflict) 保护的路径全部被阻断
        assert!(evaluated.blocked.iter().any(|e| {
            e.group == SafetyGroup::Blocked
                && e.item
                    .location
                    .display_path()
                    .to_ascii_lowercase()
                    .contains("system32")
        }));
        assert!(evaluated.blocked.iter().any(|e| {
            e.item
                .location
                .display_path()
                .to_ascii_lowercase()
                .contains("edgewebview")
        }));
        assert!(evaluated.blocked.iter().any(|e| matches!(
            &e.item.location,
            LeftoverLocation::Path(p) if p == &protected_exact
        )));
        assert!(evaluated.blocked.iter().any(|e| matches!(
            &e.item.location,
            LeftoverLocation::Path(p) if p == &shared_parent_nova
        )));
        assert!(evaluated.blocked.iter().any(|e| matches!(
            &e.item.location,
            LeftoverLocation::Path(p) if p == &file_inside_other
        )));
        let _ = DataNature::ProgramResidue;
    }
}
