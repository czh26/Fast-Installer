//! NTFS USN 日志游标查询、增量读取、`USN_RECORD_V2`/`V3` 字节流解析与路径还原。
//!
//! # 设计要点
//! - 枚举本机全部固定驱动器（`DRIVE_FIXED`），对非 NTFS 卷（如 ReFS、FAT32、exFAT）或未启用 USN 的卷
//!   平稳标记为 [`UsnJournalState::Unsupported`]，绝不崩溃；
//! - 支持本地提权直接调用以及经 [`ElevatedClient`](crate::ipc::ElevatedClient) 委托 `--elevated-worker` 执行；
//! - 安装完成后从记录的 `NextUsn` 增量读取到当前尾部，检测 `UsnJournalID` 中途变更或游标越界截断并标记降级；
//! - 通过 `OpenFileById` + `GetFinalPathNameByHandleW` 结合父目录 ID 缓存与同窗口目录创建缓存还原完整路径；
//!   文件/目录均已被删除导致无法打开句柄时，保留原始文件名与父目录引用；
//! - 将 `parse_usn_records_buffer(&[u8])` 实现为无系统调用依赖的纯 Rust 函数，全面支持 V2（64 位 FRN）与
//!   V3（128 位 `FILE_ID_128`）原始字节流。

use std::collections::HashMap;
use std::ffi::c_void;
use std::mem::size_of;
use std::path::PathBuf;

use serde::{Deserialize, Serialize};
use windows::Win32::Foundation::{
    ERROR_ACCESS_DENIED, ERROR_HANDLE_EOF, ERROR_INVALID_FUNCTION, ERROR_INVALID_PARAMETER,
    ERROR_JOURNAL_DELETE_IN_PROGRESS, ERROR_JOURNAL_ENTRY_DELETED, ERROR_JOURNAL_NOT_ACTIVE,
    ERROR_NOT_SUPPORTED, GENERIC_READ, MAX_PATH,
};
use windows::Win32::Storage::FileSystem::{
    CreateFileW, ExtendedFileIdType, FILE_ATTRIBUTE_DIRECTORY, FILE_ATTRIBUTE_NORMAL,
    FILE_FLAG_BACKUP_SEMANTICS, FILE_ID_128, FILE_ID_DESCRIPTOR, FILE_ID_DESCRIPTOR_0,
    FILE_NAME_NORMALIZED, FILE_READ_ATTRIBUTES, FILE_SHARE_DELETE, FILE_SHARE_READ,
    FILE_SHARE_WRITE, FileIdType, GETFINALPATHNAMEBYHANDLE_FLAGS, GetDriveTypeW,
    GetFinalPathNameByHandleW, GetLogicalDriveStringsW, GetVolumeInformationW, OPEN_EXISTING,
    OpenFileById, VOLUME_NAME_DOS,
};
use windows::Win32::System::IO::DeviceIoControl;
use windows::Win32::System::Ioctl::{
    FSCTL_QUERY_USN_JOURNAL, FSCTL_READ_USN_JOURNAL, READ_USN_JOURNAL_DATA_V0,
    READ_USN_JOURNAL_DATA_V1, USN_JOURNAL_DATA_V0, USN_REASON_DATA_EXTEND,
    USN_REASON_DATA_OVERWRITE, USN_REASON_DATA_TRUNCATION, USN_REASON_FILE_CREATE,
    USN_REASON_FILE_DELETE, USN_REASON_RENAME_NEW_NAME, USN_REASON_RENAME_OLD_NAME,
};
use windows::core::{Error as WinError, HSTRING};

use crate::ipc::OwnedHandle;
use crate::ipc::protocol::{
    IpcUsnFileEvent, IpcUsnFileId, IpcVolumeUsnCursor, IpcVolumeUsnDelta, IpcVolumeUsnState,
    Response,
};

use super::TraceError;

/// `GetDriveTypeW` 返回的本地固定磁盘类型码（`DRIVE_FIXED`）。
const WIN32_DRIVE_FIXED: u32 = 3;

/// `USN_RECORD_V2` 固定头部字节数（`FileName` 之前）。
pub const USN_RECORD_V2_HEADER_SIZE: usize = 60;

/// `USN_RECORD_V3` 固定头部字节数（`FileName` 之前）。
pub const USN_RECORD_V3_HEADER_SIZE: usize = 76;

/// `FSCTL_READ_USN_JOURNAL` 单次 IOCTL 读取缓冲区大小（64 KiB）。
const USN_READ_BUFFER_BYTES: usize = 64 * 1024;

/// 默认单卷最大读取原始 USN 记录数上限，防止极端繁忙磁盘导致长时间阻塞。
pub const DEFAULT_USN_MAX_RECORDS_PER_VOLUME: u32 = 300_000;

/// 安装追踪关注的 `USN_REASON_*` 掩码（创建、删除、数据覆写/扩展/截断、重命名移入/移出）。
pub const TRACKED_USN_REASON_MASK: u32 = USN_REASON_FILE_CREATE
    | USN_REASON_FILE_DELETE
    | USN_REASON_DATA_OVERWRITE
    | USN_REASON_DATA_EXTEND
    | USN_REASON_DATA_TRUNCATION
    | USN_REASON_RENAME_OLD_NAME
    | USN_REASON_RENAME_NEW_NAME;

/// 卷级 USN 日志状态。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum UsnJournalState {
    /// NTFS 卷已启用 USN 日志，可完整采集增量游标与记录。
    Active,
    /// 非 NTFS 卷（如 ReFS/FAT32/exFAT）或未启用 USN 日志。
    Unsupported,
    /// 当前进程无权打开卷句柄读取 USN 日志（通常需要管理员提权）。
    AccessDenied,
    /// 安装期间 `UsnJournalID` 发生变化（日志被删除并重建），记录不完整。
    JournalReset,
    /// 安装前记录的 `NextUsn` 已被系统覆盖截断（`< FirstUsn`）。
    JournalTruncated,
    /// 读取过程中达到最大记录上限或发生 I/O 错误。
    ReadError,
}

impl From<UsnJournalState> for IpcVolumeUsnState {
    fn from(value: UsnJournalState) -> Self {
        match value {
            UsnJournalState::Active => Self::Active,
            UsnJournalState::Unsupported => Self::Unsupported,
            UsnJournalState::AccessDenied => Self::AccessDenied,
            UsnJournalState::JournalReset => Self::JournalReset,
            UsnJournalState::JournalTruncated => Self::JournalTruncated,
            UsnJournalState::ReadError => Self::ReadError,
        }
    }
}

impl From<IpcVolumeUsnState> for UsnJournalState {
    fn from(value: IpcVolumeUsnState) -> Self {
        match value {
            IpcVolumeUsnState::Active => Self::Active,
            IpcVolumeUsnState::Unsupported => Self::Unsupported,
            IpcVolumeUsnState::AccessDenied => Self::AccessDenied,
            IpcVolumeUsnState::JournalReset => Self::JournalReset,
            IpcVolumeUsnState::JournalTruncated => Self::JournalTruncated,
            IpcVolumeUsnState::ReadError => Self::ReadError,
        }
    }
}

/// USN 文件引用编号（统一表示 V2 的 64 位 ID 与 V3 的 128 位 `FILE_ID_128`）。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum UsnFileId {
    /// `USN_RECORD_V2` 中的 64 位 NTFS 文件引用编号。
    Id64(u64),
    /// `USN_RECORD_V3` 中的 128 位 `FILE_ID_128` 文件引用编号。
    Id128([u8; 16]),
}

impl From<UsnFileId> for IpcUsnFileId {
    fn from(value: UsnFileId) -> Self {
        match value {
            UsnFileId::Id64(id) => Self::Id64(id),
            UsnFileId::Id128(id) => Self::Id128(id),
        }
    }
}

impl From<IpcUsnFileId> for UsnFileId {
    fn from(value: IpcUsnFileId) -> Self {
        match value {
            IpcUsnFileId::Id64(id) => Self::Id64(id),
            IpcUsnFileId::Id128(id) => Self::Id128(id),
        }
    }
}

/// 枚举到的本地固定磁盘卷基础信息。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FixedVolumeInfo {
    /// 盘符（如 `"C:"`）。
    pub drive: String,
    /// 根路径（如 `"C:\\"`）。
    pub root_path: String,
    /// 设备路径（如 `"\\\\.\\C:"`）。
    pub device_path: String,
    /// 文件系统名称（如 `"NTFS"`、`"ReFS"`、`"FAT32"`，查询失败时为空）。
    pub filesystem: String,
}

/// 单个固定磁盘卷的 USN 日志游标快照。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VolumeUsnCursor {
    /// 盘符（如 `"C:"`）。
    pub drive: String,
    /// 文件系统名称。
    pub filesystem: String,
    /// 卷状态。
    pub state: UsnJournalState,
    /// USN 日志实例 ID。
    pub journal_id: u64,
    /// 最早有效 USN。
    pub first_usn: i64,
    /// 下一条即将写入的 USN 游标。
    pub next_usn: i64,
    /// 状态附注说明。
    pub note: String,
}

impl From<&VolumeUsnCursor> for IpcVolumeUsnCursor {
    fn from(c: &VolumeUsnCursor) -> Self {
        Self {
            drive: c.drive.clone(),
            filesystem: c.filesystem.clone(),
            state: c.state.into(),
            journal_id: c.journal_id,
            first_usn: c.first_usn,
            next_usn: c.next_usn,
            note: c.note.clone(),
        }
    }
}

impl From<IpcVolumeUsnCursor> for VolumeUsnCursor {
    fn from(c: IpcVolumeUsnCursor) -> Self {
        Self {
            drive: c.drive,
            filesystem: c.filesystem,
            state: c.state.into(),
            journal_id: c.journal_id,
            first_usn: c.first_usn,
            next_usn: c.next_usn,
            note: c.note,
        }
    }
}

/// 从 `USN_RECORD_V2` 或 `USN_RECORD_V3` 原始字节流解析出的单条记录。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RawUsnRecord {
    /// 记录主版本号（`2` 或 `3`）。
    pub major_version: u16,
    /// 记录次版本号。
    pub minor_version: u16,
    /// 文件引用编号（V2 为 64 位，V3 为 128 位 `FILE_ID_128`）。
    pub file_ref: UsnFileId,
    /// 父目录引用编号。
    pub parent_ref: UsnFileId,
    /// 本条记录自身的 USN 偏移。
    pub usn: i64,
    /// Windows `FILETIME` 时间戳（100ns 滴答数）。
    pub timestamp: i64,
    /// 变更原因掩码（`USN_REASON_*`）。
    pub reason: u32,
    /// 来源信息标志（`USN_SOURCE_*`）。
    pub source_info: u32,
    /// 安全描述符 ID。
    pub security_id: u32,
    /// 文件属性掩码（`FILE_ATTRIBUTE_*`）。
    pub file_attributes: u32,
    /// UTF-16LE 解码后的文件或目录名。
    pub file_name: String,
}

impl RawUsnRecord {
    /// 判断该记录是否表示目录。
    pub fn is_dir(&self) -> bool {
        (self.file_attributes & FILE_ATTRIBUTE_DIRECTORY.0) != 0
    }
}

/// 解析并折叠后的单个 USN 文件事件（可直接映射到安装文件变更清单）。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UsnResolvedEvent {
    /// 还原后的完整路径（若文件及父目录均已不存在且缓存未命中，则为 `None`）。
    pub path: Option<PathBuf>,
    /// USN 记录原始文件名。
    pub file_name: String,
    /// 文件引用 ID。
    pub file_ref: UsnFileId,
    /// 父目录引用 ID。
    pub parent_ref: UsnFileId,
    /// 是否为目录。
    pub is_dir: bool,
    /// 安装窗口期内是否发生创建或新名称移入。
    pub created: bool,
    /// 安装窗口期内是否发生内容覆写/扩展/截断。
    pub modified: bool,
    /// 安装窗口期内是否发生删除或旧名称移出。
    pub deleted: bool,
    /// 折叠后的原始 `USN_REASON_*` 掩码。
    pub reason_mask: u32,
}

impl From<&UsnResolvedEvent> for IpcUsnFileEvent {
    fn from(e: &UsnResolvedEvent) -> Self {
        Self {
            path: e.path.as_ref().map(|p| p.display().to_string()),
            file_name: e.file_name.clone(),
            file_ref: e.file_ref.into(),
            parent_ref: e.parent_ref.into(),
            is_dir: e.is_dir,
            created: e.created,
            modified: e.modified,
            deleted: e.deleted,
            reason_mask: e.reason_mask,
        }
    }
}

impl From<IpcUsnFileEvent> for UsnResolvedEvent {
    fn from(e: IpcUsnFileEvent) -> Self {
        Self {
            path: e.path.map(PathBuf::from),
            file_name: e.file_name,
            file_ref: e.file_ref.into(),
            parent_ref: e.parent_ref.into(),
            is_dir: e.is_dir,
            created: e.created,
            modified: e.modified,
            deleted: e.deleted,
            reason_mask: e.reason_mask,
        }
    }
}

/// 单卷 USN 增量读取与路径还原汇总结果。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VolumeUsnDelta {
    /// 盘符（如 `"C:"`）。
    pub drive: String,
    /// 文件系统名称。
    pub filesystem: String,
    /// 读取完成后的卷状态。
    pub state: UsnJournalState,
    /// 本次读取到的原始 USN 记录总条数。
    pub raw_records_read: u64,
    /// 本次读取推进到的末尾 USN 游标。
    pub end_usn: i64,
    /// 是否因达到最大记录上限被截断。
    pub truncated: bool,
    /// 折叠并尽量还原路径后的事件列表。
    pub events: Vec<UsnResolvedEvent>,
    /// 状态说明。
    pub note: String,
}

impl From<&VolumeUsnDelta> for IpcVolumeUsnDelta {
    fn from(d: &VolumeUsnDelta) -> Self {
        Self {
            drive: d.drive.clone(),
            filesystem: d.filesystem.clone(),
            state: d.state.into(),
            raw_records_read: d.raw_records_read,
            end_usn: d.end_usn,
            truncated: d.truncated,
            events: d.events.iter().map(IpcUsnFileEvent::from).collect(),
            note: d.note.clone(),
        }
    }
}

impl From<IpcVolumeUsnDelta> for VolumeUsnDelta {
    fn from(d: IpcVolumeUsnDelta) -> Self {
        Self {
            drive: d.drive,
            filesystem: d.filesystem,
            state: d.state.into(),
            raw_records_read: d.raw_records_read,
            end_usn: d.end_usn,
            truncated: d.truncated,
            events: d.events.into_iter().map(UsnResolvedEvent::from).collect(),
            note: d.note,
        }
    }
}

/// 纯 Rust 函数：解析包含连续 `USN_RECORD_V2` / `USN_RECORD_V3` 记录的原始字节缓冲区。
///
/// 本函数不执行任何 Win32 系统调用，可直接用于单元测试验证 V2（64 位引用）与 V3（128 位 `FILE_ID_128`）
/// 字节流的正确性与边界安全性。遇到更高版本（如 V4）且长度合法时跳过继续解析；若记录长度或文件名切片越界
/// 则返回 [`TraceError::InvalidUsnRecord`]。
pub fn parse_usn_records_buffer(records_bytes: &[u8]) -> Result<Vec<RawUsnRecord>, TraceError> {
    let mut records = Vec::new();
    let mut offset = 0usize;

    while offset < records_bytes.len() {
        let remaining = &records_bytes[offset..];
        if remaining.len() < 8 {
            return Err(TraceError::InvalidUsnRecord(format!(
                "偏移 {offset} 处剩余字节不足 8 字节（仅 {} 字节），无法读取记录头",
                remaining.len()
            )));
        }

        let record_len = read_u32_le(remaining, 0)? as usize;
        let major_version = read_u16_le(remaining, 4)?;
        let minor_version = read_u16_le(remaining, 6)?;

        if record_len < 8 {
            return Err(TraceError::InvalidUsnRecord(format!(
                "偏移 {offset} 处 RecordLength 非法：{record_len}"
            )));
        }
        if offset
            .checked_add(record_len)
            .is_none_or(|end| end > records_bytes.len())
        {
            return Err(TraceError::InvalidUsnRecord(format!(
                "偏移 {offset} 处记录长度 {record_len} 超出缓冲区末尾（总长 {}）",
                records_bytes.len()
            )));
        }

        let rec = &remaining[..record_len];
        match major_version {
            2 => {
                records.push(parse_usn_v2_record(
                    rec,
                    major_version,
                    minor_version,
                    offset,
                )?);
            }
            3 => {
                records.push(parse_usn_v3_record(
                    rec,
                    major_version,
                    minor_version,
                    offset,
                )?);
            }
            _ => {
                // 跳过未来/未知主版本记录，保持向前兼容而不崩溃。
            }
        }

        offset += record_len;
    }

    Ok(records)
}

/// 解析 `FSCTL_READ_USN_JOURNAL` 返回的完整输出缓冲区（前 8 字节 `NextUsn` + 后续记录流）。
pub fn parse_read_usn_journal_output(
    ioctl_output: &[u8],
) -> Result<(i64, Vec<RawUsnRecord>), TraceError> {
    if ioctl_output.len() < 8 {
        return Err(TraceError::InvalidUsnRecord(format!(
            "FSCTL_READ_USN_JOURNAL 输出长度不足 8 字节（实际 {} 字节）",
            ioctl_output.len()
        )));
    }
    let next_usn = read_i64_le(ioctl_output, 0)?;
    let records = parse_usn_records_buffer(&ioctl_output[8..])?;
    Ok((next_usn, records))
}

fn parse_usn_v2_record(
    rec: &[u8],
    major_version: u16,
    minor_version: u16,
    offset: usize,
) -> Result<RawUsnRecord, TraceError> {
    if rec.len() < USN_RECORD_V2_HEADER_SIZE {
        return Err(TraceError::InvalidUsnRecord(format!(
            "偏移 {offset} 处 USN_RECORD_V2 长度 {} 小于最小头部长度 {}",
            rec.len(),
            USN_RECORD_V2_HEADER_SIZE
        )));
    }

    let file_ref = UsnFileId::Id64(read_u64_le(rec, 8)?);
    let parent_ref = UsnFileId::Id64(read_u64_le(rec, 16)?);
    let usn = read_i64_le(rec, 24)?;
    let timestamp = read_i64_le(rec, 32)?;
    let reason = read_u32_le(rec, 40)?;
    let source_info = read_u32_le(rec, 44)?;
    let security_id = read_u32_le(rec, 48)?;
    let file_attributes = read_u32_le(rec, 52)?;
    let file_name_len = read_u16_le(rec, 56)? as usize;
    let file_name_offset = read_u16_le(rec, 58)? as usize;

    let file_name = decode_usn_filename(
        rec,
        USN_RECORD_V2_HEADER_SIZE,
        file_name_offset,
        file_name_len,
        offset,
    )?;

    Ok(RawUsnRecord {
        major_version,
        minor_version,
        file_ref,
        parent_ref,
        usn,
        timestamp,
        reason,
        source_info,
        security_id,
        file_attributes,
        file_name,
    })
}

fn parse_usn_v3_record(
    rec: &[u8],
    major_version: u16,
    minor_version: u16,
    offset: usize,
) -> Result<RawUsnRecord, TraceError> {
    if rec.len() < USN_RECORD_V3_HEADER_SIZE {
        return Err(TraceError::InvalidUsnRecord(format!(
            "偏移 {offset} 处 USN_RECORD_V3 长度 {} 小于最小头部长度 {}",
            rec.len(),
            USN_RECORD_V3_HEADER_SIZE
        )));
    }

    let file_id_bytes = read_bytes_16(rec, 8)?;
    let parent_id_bytes = read_bytes_16(rec, 24)?;
    let usn = read_i64_le(rec, 40)?;
    let timestamp = read_i64_le(rec, 48)?;
    let reason = read_u32_le(rec, 56)?;
    let source_info = read_u32_le(rec, 60)?;
    let security_id = read_u32_le(rec, 64)?;
    let file_attributes = read_u32_le(rec, 68)?;
    let file_name_len = read_u16_le(rec, 72)? as usize;
    let file_name_offset = read_u16_le(rec, 74)? as usize;

    let file_name = decode_usn_filename(
        rec,
        USN_RECORD_V3_HEADER_SIZE,
        file_name_offset,
        file_name_len,
        offset,
    )?;

    Ok(RawUsnRecord {
        major_version,
        minor_version,
        file_ref: UsnFileId::Id128(file_id_bytes),
        parent_ref: UsnFileId::Id128(parent_id_bytes),
        usn,
        timestamp,
        reason,
        source_info,
        security_id,
        file_attributes,
        file_name,
    })
}

fn decode_usn_filename(
    rec: &[u8],
    min_header_size: usize,
    name_offset: usize,
    name_len: usize,
    record_offset: usize,
) -> Result<String, TraceError> {
    if name_offset < min_header_size {
        return Err(TraceError::InvalidUsnRecord(format!(
            "偏移 {record_offset} 处 FileNameOffset={name_offset} 落入固定记录头内（<{min_header_size}）"
        )));
    }
    if !name_len.is_multiple_of(2) {
        return Err(TraceError::InvalidUsnRecord(format!(
            "偏移 {record_offset} 处 FileNameLength={name_len} 不是 2 的整数倍"
        )));
    }
    let Some(name_end) = name_offset.checked_add(name_len) else {
        return Err(TraceError::InvalidUsnRecord(format!(
            "偏移 {record_offset} 处 FileName 区间整数溢出"
        )));
    };
    if name_end > rec.len() {
        return Err(TraceError::InvalidUsnRecord(format!(
            "偏移 {record_offset} 处 FileName 区间 [{name_offset}..{name_end}) 超出记录长度 {}",
            rec.len()
        )));
    }
    let utf16_units: Vec<u16> = rec[name_offset..name_end]
        .as_chunks::<2>()
        .0
        .iter()
        .map(|c| u16::from_le_bytes([c[0], c[1]]))
        .collect();
    Ok(String::from_utf16_lossy(&utf16_units))
}

fn read_u16_le(buf: &[u8], offset: usize) -> Result<u16, TraceError> {
    let slice = buf
        .get(offset..offset + 2)
        .ok_or_else(|| TraceError::InvalidUsnRecord("读取 u16 越界".to_owned()))?;
    Ok(u16::from_le_bytes([slice[0], slice[1]]))
}

fn read_u32_le(buf: &[u8], offset: usize) -> Result<u32, TraceError> {
    let slice = buf
        .get(offset..offset + 4)
        .ok_or_else(|| TraceError::InvalidUsnRecord("读取 u32 越界".to_owned()))?;
    Ok(u32::from_le_bytes([slice[0], slice[1], slice[2], slice[3]]))
}

fn read_u64_le(buf: &[u8], offset: usize) -> Result<u64, TraceError> {
    let slice = buf
        .get(offset..offset + 8)
        .ok_or_else(|| TraceError::InvalidUsnRecord("读取 u64 越界".to_owned()))?;
    Ok(u64::from_le_bytes([
        slice[0], slice[1], slice[2], slice[3], slice[4], slice[5], slice[6], slice[7],
    ]))
}

fn read_i64_le(buf: &[u8], offset: usize) -> Result<i64, TraceError> {
    let slice = buf
        .get(offset..offset + 8)
        .ok_or_else(|| TraceError::InvalidUsnRecord("读取 i64 越界".to_owned()))?;
    Ok(i64::from_le_bytes([
        slice[0], slice[1], slice[2], slice[3], slice[4], slice[5], slice[6], slice[7],
    ]))
}

fn read_bytes_16(buf: &[u8], offset: usize) -> Result<[u8; 16], TraceError> {
    let slice = buf
        .get(offset..offset + 16)
        .ok_or_else(|| TraceError::InvalidUsnRecord("读取 128 位 FILE_ID 越界".to_owned()))?;
    let mut out = [0u8; 16];
    out.copy_from_slice(slice);
    Ok(out)
}

/// 枚举本机全部固定本地磁盘卷（`DRIVE_FIXED`）及其文件系统类型。
pub fn enumerate_fixed_volumes() -> Vec<FixedVolumeInfo> {
    // SAFETY: 首次传入空切片仅用于获取逻辑驱动器多字符串所需的字符数。
    let first = unsafe { GetLogicalDriveStringsW(None) };
    if first == 0 {
        return Vec::new();
    }
    let needed = first.saturating_add(1);
    let mut buf = vec![0u16; needed as usize];
    // SAFETY: `buf` 长度足够容纳全部驱动器字符串及双 `\0` 结尾。
    let written = unsafe { GetLogicalDriveStringsW(Some(&mut buf)) };
    if written == 0 {
        return Vec::new();
    }

    let valid = &buf[..written as usize];
    let mut volumes = Vec::new();
    for segment in valid.split(|&ch| ch == 0) {
        if segment.is_empty() {
            continue;
        }
        let root_path = String::from_utf16_lossy(segment);
        let root_h = HSTRING::from(root_path.as_str());
        // SAFETY: `root_h` 为以 `\0` 结尾的有效根路径字符串（例如 `C:\`）。
        let drive_type = unsafe { GetDriveTypeW(&root_h) };
        if drive_type != WIN32_DRIVE_FIXED {
            continue;
        }

        let drive = root_path.trim_end_matches('\\').to_owned();
        let device_path = format!(r"\\.\{drive}");
        let filesystem = query_volume_filesystem(&root_path);
        volumes.push(FixedVolumeInfo {
            drive,
            root_path,
            device_path,
            filesystem,
        });
    }

    volumes
}

fn query_volume_filesystem(root_path: &str) -> String {
    let root_h = HSTRING::from(root_path);
    let mut fs_buf = vec![0u16; 64];
    // SAFETY: `root_h` 为有效根目录字符串，`fs_buf` 为可写 UTF-16 缓冲区。
    let ok = unsafe { GetVolumeInformationW(&root_h, None, None, None, None, Some(&mut fs_buf)) }
        .is_ok();
    if !ok {
        return String::new();
    }
    let end = fs_buf.iter().position(|&c| c == 0).unwrap_or(fs_buf.len());
    String::from_utf16_lossy(&fs_buf[..end])
}

/// 查询当前系统全部固定卷的 USN 日志游标。
pub fn query_all_volume_usn_cursors() -> Vec<VolumeUsnCursor> {
    enumerate_fixed_volumes()
        .into_iter()
        .map(|vol| query_volume_usn_cursor(&vol))
        .collect()
}

/// 查询单个固定磁盘卷的 USN 日志游标；非 NTFS 或未启用 USN 时平稳返回 `Unsupported`。
pub fn query_volume_usn_cursor(vol: &FixedVolumeInfo) -> VolumeUsnCursor {
    if !vol.filesystem.eq_ignore_ascii_case("NTFS") {
        let fs_label = if vol.filesystem.is_empty() {
            "未知文件系统"
        } else {
            vol.filesystem.as_str()
        };
        return VolumeUsnCursor {
            drive: vol.drive.clone(),
            filesystem: vol.filesystem.clone(),
            state: UsnJournalState::Unsupported,
            journal_id: 0,
            first_usn: 0,
            next_usn: 0,
            note: format!(
                "卷 {} 文件系统为 {fs_label}，不支持 NTFS USN 日志",
                vol.drive
            ),
        };
    }

    let vol_handle = match open_volume_handle(&vol.device_path) {
        Ok(h) => h,
        Err(err) => {
            let (state, note) = classify_volume_open_error(&vol.drive, &err);
            return VolumeUsnCursor {
                drive: vol.drive.clone(),
                filesystem: vol.filesystem.clone(),
                state,
                journal_id: 0,
                first_usn: 0,
                next_usn: 0,
                note,
            };
        }
    };

    match query_journal_data_ioctl(vol_handle.raw()) {
        Ok(data) => VolumeUsnCursor {
            drive: vol.drive.clone(),
            filesystem: vol.filesystem.clone(),
            state: UsnJournalState::Active,
            journal_id: data.UsnJournalID,
            first_usn: data.FirstUsn,
            next_usn: data.NextUsn,
            note: format!(
                "USN 日志就绪（JournalID={:#x}, NextUsn={}）",
                data.UsnJournalID, data.NextUsn
            ),
        },
        Err(err) => {
            let (state, note) = classify_journal_ioctl_error(&vol.drive, &err);
            VolumeUsnCursor {
                drive: vol.drive.clone(),
                filesystem: vol.filesystem.clone(),
                state,
                journal_id: 0,
                first_usn: 0,
                next_usn: 0,
                note,
            }
        }
    }
}

/// 根据安装前采集的卷 USN 游标列表，读取全部活跃卷的安装期间增量记录并还原完整路径。
pub fn read_usn_deltas(
    cursors: &[VolumeUsnCursor],
    max_records_per_volume: usize,
) -> Vec<VolumeUsnDelta> {
    cursors
        .iter()
        .map(|cursor| read_volume_usn_delta(cursor, max_records_per_volume))
        .collect()
}

/// 读取单个卷从安装前游标 `cursor.next_usn` 到当前位置的增量 USN 记录并还原路径。
pub fn read_volume_usn_delta(cursor: &VolumeUsnCursor, max_records: usize) -> VolumeUsnDelta {
    if cursor.state != UsnJournalState::Active {
        return VolumeUsnDelta {
            drive: cursor.drive.clone(),
            filesystem: cursor.filesystem.clone(),
            state: cursor.state,
            raw_records_read: 0,
            end_usn: cursor.next_usn,
            truncated: false,
            events: Vec::new(),
            note: cursor.note.clone(),
        };
    }

    let device_path = format!(r"\\.\{}", cursor.drive.trim_end_matches('\\'));
    let vol_handle = match open_volume_handle(&device_path) {
        Ok(h) => h,
        Err(err) => {
            let (state, note) = classify_volume_open_error(&cursor.drive, &err);
            return VolumeUsnDelta {
                drive: cursor.drive.clone(),
                filesystem: cursor.filesystem.clone(),
                state,
                raw_records_read: 0,
                end_usn: cursor.next_usn,
                truncated: false,
                events: Vec::new(),
                note,
            };
        }
    };

    let current = match query_journal_data_ioctl(vol_handle.raw()) {
        Ok(data) => data,
        Err(err) => {
            let (state, note) = classify_journal_ioctl_error(&cursor.drive, &err);
            return VolumeUsnDelta {
                drive: cursor.drive.clone(),
                filesystem: cursor.filesystem.clone(),
                state,
                raw_records_read: 0,
                end_usn: cursor.next_usn,
                truncated: false,
                events: Vec::new(),
                note,
            };
        }
    };

    if current.UsnJournalID != cursor.journal_id {
        return VolumeUsnDelta {
            drive: cursor.drive.clone(),
            filesystem: cursor.filesystem.clone(),
            state: UsnJournalState::JournalReset,
            raw_records_read: 0,
            end_usn: current.NextUsn,
            truncated: false,
            events: Vec::new(),
            note: format!(
                "卷 {} 的 UsnJournalID 在安装期间发生变化（{:#x} -> {:#x}），日志可能被重置，已降级",
                cursor.drive, cursor.journal_id, current.UsnJournalID
            ),
        };
    }

    if cursor.next_usn < current.FirstUsn {
        return VolumeUsnDelta {
            drive: cursor.drive.clone(),
            filesystem: cursor.filesystem.clone(),
            state: UsnJournalState::JournalTruncated,
            raw_records_read: 0,
            end_usn: current.NextUsn,
            truncated: false,
            events: Vec::new(),
            note: format!(
                "卷 {} 安装前游标 {} 已低于当前最早有效记录 {}，存在日志覆盖截断，已降级",
                cursor.drive, cursor.next_usn, current.FirstUsn
            ),
        };
    }

    if cursor.next_usn >= current.NextUsn {
        return VolumeUsnDelta {
            drive: cursor.drive.clone(),
            filesystem: cursor.filesystem.clone(),
            state: UsnJournalState::Active,
            raw_records_read: 0,
            end_usn: current.NextUsn,
            truncated: false,
            events: Vec::new(),
            note: format!("卷 {} 安装期间无新增 USN 变更", cursor.drive),
        };
    }

    let mut raw_records = Vec::new();
    let mut start_usn = cursor.next_usn;
    let target_end_usn = current.NextUsn;
    let mut buf = vec![0u8; USN_READ_BUFFER_BYTES];
    let mut use_v0_fallback = false;
    let mut truncated = false;
    let max_limit = max_records.max(1);

    while start_usn < target_end_usn {
        let bytes_read = match read_journal_chunk_ioctl(
            vol_handle.raw(),
            cursor.journal_id,
            start_usn,
            &mut buf,
            &mut use_v0_fallback,
        ) {
            Ok(n) => n,
            Err(err) => {
                let code = err.code().0 as u32;
                if code == ERROR_JOURNAL_ENTRY_DELETED.0 {
                    return VolumeUsnDelta {
                        drive: cursor.drive.clone(),
                        filesystem: cursor.filesystem.clone(),
                        state: UsnJournalState::JournalTruncated,
                        raw_records_read: raw_records.len() as u64,
                        end_usn: start_usn,
                        truncated: false,
                        events: Vec::new(),
                        note: format!(
                            "卷 {} 读取期间发生 USN 条目覆盖（ERROR_JOURNAL_ENTRY_DELETED），已标记降级",
                            cursor.drive
                        ),
                    };
                }
                if code == ERROR_HANDLE_EOF.0 {
                    break;
                }
                let (state, note) = classify_journal_ioctl_error(&cursor.drive, &err);
                return VolumeUsnDelta {
                    drive: cursor.drive.clone(),
                    filesystem: cursor.filesystem.clone(),
                    state: if state == UsnJournalState::Active {
                        UsnJournalState::ReadError
                    } else {
                        state
                    },
                    raw_records_read: raw_records.len() as u64,
                    end_usn: start_usn,
                    truncated: false,
                    events: Vec::new(),
                    note,
                };
            }
        };

        if bytes_read <= 8 {
            break;
        }

        let (next_usn, chunk_records) = match parse_read_usn_journal_output(&buf[..bytes_read]) {
            Ok(parsed) => parsed,
            Err(err) => {
                return VolumeUsnDelta {
                    drive: cursor.drive.clone(),
                    filesystem: cursor.filesystem.clone(),
                    state: UsnJournalState::ReadError,
                    raw_records_read: raw_records.len() as u64,
                    end_usn: start_usn,
                    truncated: false,
                    events: Vec::new(),
                    note: format!("卷 {} USN 记录流解析失败：{err}", cursor.drive),
                };
            }
        };

        for rec in chunk_records {
            raw_records.push(rec);
            if raw_records.len() >= max_limit {
                truncated = true;
                break;
            }
        }

        if truncated || next_usn <= start_usn {
            start_usn = next_usn.max(start_usn);
            break;
        }
        start_usn = next_usn;
    }

    let raw_count = raw_records.len() as u64;
    let events = resolve_and_collapse_records(vol_handle.raw(), &raw_records);
    let resolved_count = events.len();

    VolumeUsnDelta {
        drive: cursor.drive.clone(),
        filesystem: cursor.filesystem.clone(),
        state: UsnJournalState::Active,
        raw_records_read: raw_count,
        end_usn: start_usn,
        truncated,
        events,
        note: if truncated {
            format!(
                "卷 {} USN 增量读取达到上限 {} 条，已截断（折叠后 {} 项）",
                cursor.drive, max_limit, resolved_count
            )
        } else {
            format!(
                "卷 {} USN 增量完整读取 {} 条原始记录（折叠后 {} 项）",
                cursor.drive, raw_count, resolved_count
            )
        },
    }
}

/// Worker IPC 处理函数：响应 `Request::QueryUsnCursors`。
pub fn worker_exec_query_usn_cursors() -> Response {
    let volumes = query_all_volume_usn_cursors()
        .iter()
        .map(IpcVolumeUsnCursor::from)
        .collect();
    Response::UsnCursorsResult { volumes }
}

/// Worker IPC 处理函数：响应 `Request::ReadUsnDelta`。
pub fn worker_exec_read_usn_delta(
    ipc_cursors: &[IpcVolumeUsnCursor],
    max_records_per_volume: u32,
) -> Response {
    let cursors: Vec<VolumeUsnCursor> = ipc_cursors
        .iter()
        .cloned()
        .map(VolumeUsnCursor::from)
        .collect();
    let max_recs = if max_records_per_volume == 0 {
        DEFAULT_USN_MAX_RECORDS_PER_VOLUME as usize
    } else {
        max_records_per_volume as usize
    };
    let deltas = read_usn_deltas(&cursors, max_recs);
    Response::UsnDeltaResult {
        volumes: deltas.iter().map(IpcVolumeUsnDelta::from).collect(),
    }
}

fn open_volume_handle(device_path: &str) -> Result<OwnedHandle, WinError> {
    let dev_h = HSTRING::from(device_path);
    // SAFETY: `dev_h` 为以 `\0` 结尾的卷设备路径（如 `\\.\C:`），请求只读与全共享模式打开，
    // 返回句柄交由 `OwnedHandle` RAII 管理释放。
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
    // SAFETY: `vol_handle` 为有效卷设备句柄，`data` 为可写栈结构体，输出尺寸严格匹配 `USN_JOURNAL_DATA_V0`。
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

fn read_journal_chunk_ioctl(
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
            ReasonMask: TRACKED_USN_REASON_MASK,
            ReturnOnlyOnClose: 0,
            Timeout: 0,
            BytesToWaitFor: 0,
            UsnJournalID: journal_id,
            MinMajorVersion: 2,
            MaxMajorVersion: 3,
        };
        // SAFETY: `vol_handle` 为有效卷句柄，`input_v1` 与 `buf` 在呼叫期间内存有效。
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
                // 部分旧卷或驱动仅接受 V0 请求结构，自动回退重试。
                *use_v0_fallback = true;
            }
            Err(err) => return Err(err),
        }
    }

    let mut input_v0 = READ_USN_JOURNAL_DATA_V0 {
        StartUsn: start_usn,
        ReasonMask: TRACKED_USN_REASON_MASK,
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

fn classify_volume_open_error(drive: &str, err: &WinError) -> (UsnJournalState, String) {
    let code = err.code().0 as u32;
    if code == ERROR_ACCESS_DENIED.0 || err.code() == ERROR_ACCESS_DENIED.to_hresult() {
        (
            UsnJournalState::AccessDenied,
            format!("打开卷 {drive} 被拒绝（需要管理员权限），将降级为目录快照"),
        )
    } else if code == ERROR_NOT_SUPPORTED.0 || code == ERROR_INVALID_FUNCTION.0 {
        (
            UsnJournalState::Unsupported,
            format!("卷 {drive} 不支持直接打开卷句柄（{}）", err.message()),
        )
    } else {
        (
            UsnJournalState::ReadError,
            format!("打开卷 {drive} 失败（{code:#010x}）：{}", err.message()),
        )
    }
}

fn classify_journal_ioctl_error(drive: &str, err: &WinError) -> (UsnJournalState, String) {
    let code = err.code().0 as u32;
    if code == ERROR_JOURNAL_NOT_ACTIVE.0
        || code == ERROR_JOURNAL_DELETE_IN_PROGRESS.0
        || code == ERROR_NOT_SUPPORTED.0
        || code == ERROR_INVALID_FUNCTION.0
        || err.code() == ERROR_JOURNAL_NOT_ACTIVE.to_hresult()
        || err.code() == ERROR_NOT_SUPPORTED.to_hresult()
        || err.code() == ERROR_INVALID_FUNCTION.to_hresult()
    {
        (
            UsnJournalState::Unsupported,
            format!("卷 {drive} 未启用 USN 日志或不支持该控制码（{code}）"),
        )
    } else if code == ERROR_ACCESS_DENIED.0 || err.code() == ERROR_ACCESS_DENIED.to_hresult() {
        (
            UsnJournalState::AccessDenied,
            format!("卷 {drive} 查询/读取 USN 日志权限不足"),
        )
    } else {
        (
            UsnJournalState::ReadError,
            format!(
                "卷 {drive} USN IOCTL 失败（{code:#010x}）：{}",
                err.message()
            ),
        )
    }
}

struct UsnPathResolveCtx {
    vol_handle: windows::Win32::Foundation::HANDLE,
    parent_cache: HashMap<UsnFileId, Option<PathBuf>>,
    ephemeral_dirs: HashMap<UsnFileId, PathBuf>,
}

/// 通过 `OpenFileById` + `GetFinalPathNameByHandleW` 结合父目录 ID 缓存解析记录完整路径，并折叠同目标连续事件。
fn resolve_and_collapse_records(
    vol_handle: windows::Win32::Foundation::HANDLE,
    raw_records: &[RawUsnRecord],
) -> Vec<UsnResolvedEvent> {
    let mut ctx = UsnPathResolveCtx {
        vol_handle,
        parent_cache: HashMap::new(),
        ephemeral_dirs: HashMap::new(),
    };
    collapse_records_with_resolver(
        raw_records,
        |file_id, parent_id, file_name, is_dir, reason| {
            resolve_record_path(&mut ctx, file_id, parent_id, file_name, is_dir, reason)
        },
    )
}

fn resolve_record_path(
    ctx: &mut UsnPathResolveCtx,
    file_id: UsnFileId,
    parent_id: UsnFileId,
    file_name: &str,
    is_dir: bool,
    reason: u32,
) -> Option<PathBuf> {
    let parent_opt = if let Some(cached) = ctx.parent_cache.get(&parent_id) {
        cached.clone()
    } else {
        let resolved = open_file_by_id_path(ctx.vol_handle, parent_id)
            .or_else(|| ctx.ephemeral_dirs.get(&parent_id).cloned());
        if resolved.is_some() {
            ctx.parent_cache.insert(parent_id, resolved.clone());
        } else {
            // 若当前无法通过句柄打开父目录（可能已被删），缓存 None 以免重复系统调用；
            // 后续若有新建目录记录命中 ephemeral_dirs 仍会刷新对应项。
            ctx.parent_cache.insert(parent_id, None);
        }
        resolved
    };

    let candidate_path = if let Some(parent_dir) = parent_opt {
        if file_name.is_empty() {
            Some(parent_dir)
        } else {
            Some(parent_dir.join(file_name))
        }
    } else if (reason & USN_REASON_FILE_DELETE) == 0 {
        // 父目录已不存在但当前文件可能已被移至别处，尝试直接打开文件 ID 获取最终路径
        open_file_by_id_path(ctx.vol_handle, file_id)
    } else {
        None
    };

    if is_dir
        && (reason & (USN_REASON_FILE_CREATE | USN_REASON_RENAME_NEW_NAME)) != 0
        && let Some(ref dir_path) = candidate_path
    {
        ctx.ephemeral_dirs.insert(file_id, dir_path.clone());
        ctx.parent_cache.insert(file_id, Some(dir_path.clone()));
    }

    candidate_path
}

fn open_file_by_id_path(
    vol_handle: windows::Win32::Foundation::HANDLE,
    file_id: UsnFileId,
) -> Option<PathBuf> {
    let desc = match file_id {
        UsnFileId::Id64(id) => FILE_ID_DESCRIPTOR {
            dwSize: size_of::<FILE_ID_DESCRIPTOR>() as u32,
            Type: FileIdType,
            Anonymous: FILE_ID_DESCRIPTOR_0 { FileId: id as i64 },
        },
        UsnFileId::Id128(bytes) => FILE_ID_DESCRIPTOR {
            dwSize: size_of::<FILE_ID_DESCRIPTOR>() as u32,
            Type: ExtendedFileIdType,
            Anonymous: FILE_ID_DESCRIPTOR_0 {
                ExtendedFileId: FILE_ID_128 { Identifier: bytes },
            },
        },
    };

    // SAFETY: `vol_handle` 为有效卷句柄，`desc` 的 `dwSize` 与联合体判别式 `Type` 严格对应；
    // 请求 `FILE_READ_ATTRIBUTES` 避免与目标进程占用冲突，传入 `FILE_FLAG_BACKUP_SEMANTICS` 以支持打开目录 ID；
    // 返回句柄立即交由 `OwnedHandle` 管理释放。
    let raw_handle = unsafe {
        OpenFileById(
            vol_handle,
            &desc,
            FILE_READ_ATTRIBUTES.0,
            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
            None,
            FILE_FLAG_BACKUP_SEMANTICS,
        )
    }
    .ok()?;
    let file_handle = OwnedHandle::from_raw(raw_handle)?;

    let flags = GETFINALPATHNAMEBYHANDLE_FLAGS(FILE_NAME_NORMALIZED.0 | VOLUME_NAME_DOS.0);
    let mut buf = vec![0u16; MAX_PATH as usize * 2];
    // SAFETY: `file_handle` 为有效文件/目录句柄，`buf` 为可写缓冲区。
    let len = unsafe { GetFinalPathNameByHandleW(file_handle.raw(), &mut buf, flags) };
    if len == 0 {
        return None;
    }

    let raw_str = if (len as usize) >= buf.len() {
        buf.resize(len as usize + 1, 0);
        // SAFETY: 按首次返回长度扩容后的缓冲区足以容纳完整路径。
        let len2 = unsafe { GetFinalPathNameByHandleW(file_handle.raw(), &mut buf, flags) };
        if len2 == 0 || (len2 as usize) >= buf.len() {
            return None;
        }
        String::from_utf16_lossy(&buf[..len2 as usize])
    } else {
        String::from_utf16_lossy(&buf[..len as usize])
    };

    Some(strip_verbatim_dos_prefix(&raw_str))
}

fn strip_verbatim_dos_prefix(raw: &str) -> PathBuf {
    let cleaned = if let Some(unc) = raw.strip_prefix(r"\\?\UNC\") {
        format!(r"\\{unc}")
    } else if let Some(local) = raw.strip_prefix(r"\\?\") {
        local.to_owned()
    } else {
        raw.to_owned()
    };
    PathBuf::from(cleaned)
}

/// 纯 Rust 事件折叠器（支持注入路径还原闭包用于单测）：
/// 将同一目标在安装窗口期内产生的多条连续 USN 记录（如 `FILE_CREATE` -> `DATA_EXTEND` -> `CLOSE`）
/// 合并为单个净变化事件，同时处理“先建后删”瞬态文件与重命名移入/移出。
pub(crate) fn collapse_records_with_resolver<F>(
    raw_records: &[RawUsnRecord],
    mut resolve_path: F,
) -> Vec<UsnResolvedEvent>
where
    F: FnMut(UsnFileId, UsnFileId, &str, bool, u32) -> Option<PathBuf>,
{
    let mut index_by_key: HashMap<String, usize> = HashMap::new();
    let mut out: Vec<UsnResolvedEvent> = Vec::new();

    for rec in raw_records {
        // 仅含 CLOSE 或未命中任何追踪原因位时忽略
        if (rec.reason & TRACKED_USN_REASON_MASK) == 0 {
            continue;
        }
        let is_dir = rec.is_dir();
        let resolved_path = resolve_path(
            rec.file_ref,
            rec.parent_ref,
            &rec.file_name,
            is_dir,
            rec.reason,
        );

        let is_create = (rec.reason & (USN_REASON_FILE_CREATE | USN_REASON_RENAME_NEW_NAME)) != 0;
        let is_modify = (rec.reason
            & (USN_REASON_DATA_OVERWRITE | USN_REASON_DATA_EXTEND | USN_REASON_DATA_TRUNCATION))
            != 0;
        let is_delete = (rec.reason & (USN_REASON_FILE_DELETE | USN_REASON_RENAME_OLD_NAME)) != 0;

        let dedup_key = match &resolved_path {
            Some(p) => format!("p:{}", p.to_string_lossy().to_lowercase()),
            None => format!(
                "id:{:?}:{:?}:{}",
                rec.file_ref,
                rec.parent_ref,
                rec.file_name.to_lowercase()
            ),
        };

        if let Some(&idx) = index_by_key.get(&dedup_key) {
            let entry = &mut out[idx];
            entry.is_dir = entry.is_dir || is_dir;
            entry.reason_mask |= rec.reason;

            if is_create {
                entry.created = true;
                entry.deleted = false;
            }
            if is_modify && !entry.deleted {
                entry.modified = true;
            }
            if is_delete {
                entry.deleted = true;
            }
        } else {
            let idx = out.len();
            index_by_key.insert(dedup_key, idx);
            out.push(UsnResolvedEvent {
                path: resolved_path,
                file_name: rec.file_name.clone(),
                file_ref: rec.file_ref,
                parent_ref: rec.parent_ref,
                is_dir,
                created: is_create,
                modified: is_modify && !is_delete,
                deleted: is_delete,
                reason_mask: rec.reason,
            });
        }
    }

    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use windows::Win32::System::Ioctl::USN_REASON_CLOSE;

    fn build_v2_record_bytes(
        file_ref: u64,
        parent_ref: u64,
        usn: i64,
        timestamp: i64,
        reason: u32,
        file_attributes: u32,
        name: &str,
    ) -> Vec<u8> {
        let name_utf16: Vec<u16> = name.encode_utf16().collect();
        let name_len = name_utf16.len() * 2;
        let name_offset = USN_RECORD_V2_HEADER_SIZE;
        let unaligned_len = name_offset + name_len;
        let record_len = (unaligned_len + 7) & !7;

        let mut buf = vec![0u8; record_len];
        buf[0..4].copy_from_slice(&(record_len as u32).to_le_bytes());
        buf[4..6].copy_from_slice(&2u16.to_le_bytes());
        buf[6..8].copy_from_slice(&0u16.to_le_bytes());
        buf[8..16].copy_from_slice(&file_ref.to_le_bytes());
        buf[16..24].copy_from_slice(&parent_ref.to_le_bytes());
        buf[24..32].copy_from_slice(&usn.to_le_bytes());
        buf[32..40].copy_from_slice(&timestamp.to_le_bytes());
        buf[40..44].copy_from_slice(&reason.to_le_bytes());
        buf[44..48].copy_from_slice(&0u32.to_le_bytes());
        buf[48..52].copy_from_slice(&12u32.to_le_bytes());
        buf[52..56].copy_from_slice(&file_attributes.to_le_bytes());
        buf[56..58].copy_from_slice(&(name_len as u16).to_le_bytes());
        buf[58..60].copy_from_slice(&(name_offset as u16).to_le_bytes());

        for (i, unit) in name_utf16.iter().enumerate() {
            let pos = name_offset + i * 2;
            buf[pos..pos + 2].copy_from_slice(&unit.to_le_bytes());
        }
        buf
    }

    fn build_v3_record_bytes(
        file_ref: [u8; 16],
        parent_ref: [u8; 16],
        usn: i64,
        timestamp: i64,
        reason: u32,
        file_attributes: u32,
        name: &str,
    ) -> Vec<u8> {
        let name_utf16: Vec<u16> = name.encode_utf16().collect();
        let name_len = name_utf16.len() * 2;
        let name_offset = USN_RECORD_V3_HEADER_SIZE;
        let unaligned_len = name_offset + name_len;
        let record_len = (unaligned_len + 7) & !7;

        let mut buf = vec![0u8; record_len];
        buf[0..4].copy_from_slice(&(record_len as u32).to_le_bytes());
        buf[4..6].copy_from_slice(&3u16.to_le_bytes());
        buf[6..8].copy_from_slice(&0u16.to_le_bytes());
        buf[8..24].copy_from_slice(&file_ref);
        buf[24..40].copy_from_slice(&parent_ref);
        buf[40..48].copy_from_slice(&usn.to_le_bytes());
        buf[48..56].copy_from_slice(&timestamp.to_le_bytes());
        buf[56..60].copy_from_slice(&reason.to_le_bytes());
        buf[60..64].copy_from_slice(&0u32.to_le_bytes());
        buf[64..68].copy_from_slice(&99u32.to_le_bytes());
        buf[68..72].copy_from_slice(&file_attributes.to_le_bytes());
        buf[72..74].copy_from_slice(&(name_len as u16).to_le_bytes());
        buf[74..76].copy_from_slice(&(name_offset as u16).to_le_bytes());

        for (i, unit) in name_utf16.iter().enumerate() {
            let pos = name_offset + i * 2;
            buf[pos..pos + 2].copy_from_slice(&unit.to_le_bytes());
        }
        buf
    }

    #[test]
    fn parse_usn_v2_and_v3_mixed_buffer_works_including_cjk_and_128bit_ids() {
        let v2_bytes = build_v2_record_bytes(
            0x0001_0000_0000_1234,
            0x0005_0000_0000_0005,
            4096,
            133_500_000_000_000_000,
            USN_REASON_FILE_CREATE | USN_REASON_CLOSE,
            0x20,
            "MyApp.exe",
        );

        let id128: [u8; 16] = [
            0x10, 0x20, 0x30, 0x40, 0x50, 0x60, 0x70, 0x80, 0x90, 0xA0, 0xB0, 0xC0, 0xD0, 0xE0,
            0xF0, 0x01,
        ];
        let parent128: [u8; 16] = [
            0x05, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x02,
        ];
        let v3_bytes = build_v3_record_bytes(
            id128,
            parent128,
            8192,
            133_500_000_100_000_000,
            USN_REASON_DATA_EXTEND | USN_REASON_RENAME_NEW_NAME,
            FILE_ATTRIBUTE_DIRECTORY.0,
            "安装插件组件",
        );

        let mut combined = Vec::new();
        combined.extend_from_slice(&v2_bytes);
        combined.extend_from_slice(&v3_bytes);

        let parsed = parse_usn_records_buffer(&combined).expect("混合 V2/V3 字节流应解析成功");
        assert_eq!(parsed.len(), 2);

        assert_eq!(parsed[0].major_version, 2);
        assert_eq!(parsed[0].file_ref, UsnFileId::Id64(0x0001_0000_0000_1234));
        assert_eq!(parsed[0].parent_ref, UsnFileId::Id64(0x0005_0000_0000_0005));
        assert_eq!(parsed[0].usn, 4096);
        assert_eq!(parsed[0].file_name, "MyApp.exe");
        assert!(!parsed[0].is_dir());

        assert_eq!(parsed[1].major_version, 3);
        assert_eq!(parsed[1].file_ref, UsnFileId::Id128(id128));
        assert_eq!(parsed[1].parent_ref, UsnFileId::Id128(parent128));
        assert_eq!(parsed[1].usn, 8192);
        assert_eq!(parsed[1].file_name, "安装插件组件");
        assert!(parsed[1].is_dir());

        // 测试带 8 字节 NextUsn 前导头的 IOCTL 缓冲解析
        let mut ioctl_buf = Vec::new();
        ioctl_buf.extend_from_slice(&16384i64.to_le_bytes());
        ioctl_buf.extend_from_slice(&combined);
        let (next_usn, ioctl_records) =
            parse_read_usn_journal_output(&ioctl_buf).expect("IOCTL 缓冲区解析应成功");
        assert_eq!(next_usn, 16384);
        assert_eq!(ioctl_records, parsed);
    }

    #[test]
    fn parse_usn_records_buffer_rejects_malformed_and_truncated_buffers() {
        // 截断小于 8 字节
        assert!(matches!(
            parse_usn_records_buffer(&[1, 2, 3]),
            Err(TraceError::InvalidUsnRecord(_))
        ));

        // RecordLength = 0（防死循环）
        let mut zero_len = vec![0u8; 64];
        zero_len[4..6].copy_from_slice(&2u16.to_le_bytes());
        assert!(matches!(
            parse_usn_records_buffer(&zero_len),
            Err(TraceError::InvalidUsnRecord(_))
        ));

        // FileName 越界
        let mut bad_name =
            build_v2_record_bytes(1, 2, 100, 100, USN_REASON_FILE_CREATE, 0, "ab.txt");
        bad_name[56..58].copy_from_slice(&500u16.to_le_bytes());
        assert!(matches!(
            parse_usn_records_buffer(&bad_name),
            Err(TraceError::InvalidUsnRecord(_))
        ));

        // 未知高版本（如 V4）且 RecordLength 合法时跳过而不崩溃
        let mut v4_skip = vec![0u8; 64];
        v4_skip[0..4].copy_from_slice(&64u32.to_le_bytes());
        v4_skip[4..6].copy_from_slice(&4u16.to_le_bytes());
        let v2_ok = build_v2_record_bytes(11, 22, 300, 100, USN_REASON_FILE_CREATE, 0, "ok.dll");
        let mut buf = v4_skip;
        buf.extend_from_slice(&v2_ok);
        let parsed = parse_usn_records_buffer(&buf).expect("V4 记录应安全跳过");
        assert_eq!(parsed.len(), 1);
        assert_eq!(parsed[0].file_name, "ok.dll");
    }

    #[test]
    fn collapse_records_handles_create_modify_transient_and_unresolvable_deleted_files() {
        let recs = vec![
            // app.exe: Create -> DataExtend -> Close => net created=true, deleted=false
            RawUsnRecord {
                major_version: 2,
                minor_version: 0,
                file_ref: UsnFileId::Id64(101),
                parent_ref: UsnFileId::Id64(10),
                usn: 100,
                timestamp: 1,
                reason: USN_REASON_FILE_CREATE,
                source_info: 0,
                security_id: 0,
                file_attributes: 0x20,
                file_name: "app.exe".to_owned(),
            },
            RawUsnRecord {
                major_version: 2,
                minor_version: 0,
                file_ref: UsnFileId::Id64(101),
                parent_ref: UsnFileId::Id64(10),
                usn: 108,
                timestamp: 2,
                reason: USN_REASON_DATA_EXTEND | USN_REASON_CLOSE,
                source_info: 0,
                security_id: 0,
                file_attributes: 0x20,
                file_name: "app.exe".to_owned(),
            },
            // temp.cab: Create -> Delete => created=true, deleted=true (安装期内先建后删)
            RawUsnRecord {
                major_version: 2,
                minor_version: 0,
                file_ref: UsnFileId::Id64(102),
                parent_ref: UsnFileId::Id64(20),
                usn: 116,
                timestamp: 3,
                reason: USN_REASON_FILE_CREATE,
                source_info: 0,
                security_id: 0,
                file_attributes: 0x20,
                file_name: "temp.cab".to_owned(),
            },
            RawUsnRecord {
                major_version: 2,
                minor_version: 0,
                file_ref: UsnFileId::Id64(102),
                parent_ref: UsnFileId::Id64(20),
                usn: 124,
                timestamp: 4,
                reason: USN_REASON_FILE_DELETE | USN_REASON_CLOSE,
                source_info: 0,
                security_id: 0,
                file_attributes: 0x20,
                file_name: "temp.cab".to_owned(),
            },
        ];

        let collapsed = collapse_records_with_resolver(&recs, |_fid, pid, name, _dir, _reason| {
            if pid == UsnFileId::Id64(10) {
                Some(PathBuf::from(format!(r"C:\Program Files\Demo\{name}")))
            } else {
                // 模拟父目录已删、OpenFileById 失败的场景：必须保留文件名与父引用
                None
            }
        });

        assert_eq!(collapsed.len(), 2);
        assert_eq!(
            collapsed[0].path,
            Some(PathBuf::from(r"C:\Program Files\Demo\app.exe"))
        );
        assert!(collapsed[0].created);
        assert!(collapsed[0].modified);
        assert!(!collapsed[0].deleted);

        assert_eq!(collapsed[1].path, None);
        assert_eq!(collapsed[1].file_name, "temp.cab");
        assert_eq!(collapsed[1].parent_ref, UsnFileId::Id64(20));
        assert!(collapsed[1].created);
        assert!(collapsed[1].deleted);
    }

    #[test]
    fn enumerate_fixed_volumes_returns_without_panic() {
        let vols = enumerate_fixed_volumes();
        assert!(!vols.is_empty(), "本机应至少存在一个固定磁盘卷");
    }
}
