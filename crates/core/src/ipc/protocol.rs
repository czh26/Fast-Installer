//! IPC 线协议与消息帧编解码。
//!
//! 采用「4 字节小端 `u32` 长度前缀 + `postcard` 二进制负载」帧格式，
//! 所有帧均受 [`MAX_FRAME_SIZE`] 上限约束，防止异常或恶意超长长度前缀导致内存溢出。

use std::io::{ErrorKind, Read, Write};
use std::mem::size_of;

use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use windows::Win32::Foundation::{ERROR_INSUFFICIENT_BUFFER, HANDLE, HLOCAL, LocalFree};
use windows::Win32::Security::Authorization::ConvertSidToStringSidW;
use windows::Win32::Security::{GetTokenInformation, TOKEN_QUERY, TOKEN_USER, TokenUser};
use windows::Win32::System::Com::CoTaskMemFree;
use windows::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};
use windows::Win32::UI::Shell::{
    FOLDERID_Desktop, FOLDERID_Documents, FOLDERID_Downloads, FOLDERID_LocalAppData,
    FOLDERID_LocalAppDataLow, FOLDERID_Music, FOLDERID_Pictures, FOLDERID_Profile,
    FOLDERID_RoamingAppData, FOLDERID_StartMenu, FOLDERID_Videos, KF_FLAG_DEFAULT,
    SHGetKnownFolderPath,
};
use windows::core::{GUID, PWSTR};

use super::{IpcError, OwnedHandle};

/// IPC 线协议版本号。
pub const PROTOCOL_VERSION: u32 = 1;

/// 单帧最大负载长度（16 MiB）。
pub const MAX_FRAME_SIZE: usize = 16 * 1024 * 1024;

/// 普通权限主进程采集到的当前桌面用户上下文。
///
/// # 为什么严禁提权 Worker 使用自身 `HKCU` 或环境变量推断用户目录
///
/// 在 Split-Account UAC（标准用户通过输入管理员账号凭据提权）场景下，提权工作进程
/// 持有的是管理员账户令牌，其 `HKCU` 注册表视图以及 `%AppData%`、`%LocalAppData%`、
/// `%UserProfile%` 等环境变量都会指向**管理员账户**而非当前桌面用户。
/// 若 Worker 自行读取自身 `HKCU` 或环境变量，将导致用户级应用目录与注册表残留定位错误
/// 甚至误删管理员数据。因此必须由普通权限主进程在启动阶段/调用前采集并显式传入 [`UserContext`]。
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct UserContext {
    /// 当前登录用户的字符串 SID（例如 `S-1-5-21-...`）
    pub user_sid: String,
    /// `%AppData%`（Roaming）展开路径
    pub appdata: String,
    /// `%LocalAppData%` 展开路径
    pub local_appdata: String,
    /// `%LocalAppData%Low` 展开路径
    pub local_appdata_low: String,
    /// `%UserProfile%` 用户主目录路径
    pub user_profile: String,
    /// 当前用户「文档」目录路径
    pub documents: String,
    /// 当前用户「桌面」目录路径
    pub desktop: String,
    /// 当前用户「开始菜单」目录路径
    pub start_menu: String,
    /// 当前用户「下载」目录路径
    #[serde(default)]
    pub downloads: String,
    /// 当前用户「图片」目录路径
    #[serde(default)]
    pub pictures: String,
    /// 当前用户「音乐」目录路径
    #[serde(default)]
    pub music: String,
    /// 当前用户「视频」目录路径
    #[serde(default)]
    pub videos: String,
}

impl UserContext {
    /// 在当前进程上下文中采集真实用户 SID 与 Known Folders 路径。
    ///
    /// 应当仅在普通权限的 UI 主进程（或单元测试）中调用，再通过 IPC 传递给提权 Worker。
    pub fn capture_current() -> Result<Self, IpcError> {
        let user_sid = capture_current_user_sid()?;
        Ok(Self {
            user_sid,
            appdata: known_folder_path(&FOLDERID_RoamingAppData, "RoamingAppData")?,
            local_appdata: known_folder_path(&FOLDERID_LocalAppData, "LocalAppData")?,
            local_appdata_low: known_folder_path(&FOLDERID_LocalAppDataLow, "LocalAppDataLow")?,
            user_profile: known_folder_path(&FOLDERID_Profile, "Profile")?,
            documents: known_folder_path(&FOLDERID_Documents, "Documents")?,
            desktop: known_folder_path(&FOLDERID_Desktop, "Desktop")?,
            start_menu: known_folder_path(&FOLDERID_StartMenu, "StartMenu")?,
            downloads: known_folder_path(&FOLDERID_Downloads, "Downloads").unwrap_or_default(),
            pictures: known_folder_path(&FOLDERID_Pictures, "Pictures").unwrap_or_default(),
            music: known_folder_path(&FOLDERID_Music, "Music").unwrap_or_default(),
            videos: known_folder_path(&FOLDERID_Videos, "Videos").unwrap_or_default(),
        })
    }
}

/// 注册表根键。
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub enum RegistryHive {
    /// `HKEY_LOCAL_MACHINE`
    #[default]
    Hklm,
    /// 对应当前桌面用户的 `HKEY_CURRENT_USER`（在 Worker 中映射到 `HKEY_USERS\<user_sid>`）
    Hkcu,
}

/// 注册表视图（64 位 / 32 位重定向视图 / 默认视图）。
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub enum RegistryView {
    /// 强制 64 位原生视图（`KEY_WOW64_64KEY`）
    Native64,
    /// 强制 32 位视图（`KEY_WOW64_32KEY`，即 `WOW6432Node`）
    Wow6432,
    /// 系统默认视图
    #[default]
    Default,
}

/// IPC 请求信封（带协议版本、请求 ID 与发起方用户上下文）。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RequestEnvelope {
    pub version: u32,
    pub id: u64,
    pub user_ctx: UserContext,
    pub payload: Request,
}

/// 隔离区提权注册表写入所需的单个值记录。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IpcRegValue {
    /// 值名称（空字符串表示 `(Default)` 默认值）。
    pub name: String,
    /// 原始 Win32 注册表类型码（`REG_SZ = 1`、`REG_EXPAND_SZ = 2`、`REG_BINARY = 3`、`REG_DWORD = 4`、`REG_MULTI_SZ = 7`、`REG_QWORD = 11` 等）。
    pub reg_type: u32,
    /// 原始字节数据。
    pub raw_bytes: Vec<u8>,
}

/// 隔离区提权注册表还原所需的单键及下属值列表。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IpcRegKeyEntry {
    /// 相对于目标还原根键的子键路径（根键本身为空字符串 `""`）。
    pub subkey_rel: String,
    /// 该键下的全部值列表。
    pub values: Vec<IpcRegValue>,
}

/// 提权文件/目录隔离与删除模式。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum IpcFileOpMode {
    /// 移动或跨卷复制校验后移入隔离区目标路径。
    MoveToQuarantine,
    /// 从隔离区还原到原路径（`overwrite = true` 时允许覆盖已存在目标）。
    RestoreFromQuarantine { overwrite: bool },
    /// 永久删除文件或目录树。
    PermanentDelete,
    /// 覆写后粉碎删除。
    Shred,
}

/// 固定磁盘卷 USN 日志状态。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum IpcVolumeUsnState {
    /// NTFS 卷已开启 USN 日志，可正常增量追踪。
    Active,
    /// 非 NTFS（如 ReFS/FAT32/exFAT）或未开启 USN 日志。
    Unsupported,
    /// 权限不足，无法打开卷或读取 USN 日志。
    AccessDenied,
    /// 安装期间 USN 日志被删除重建或 `UsnJournalID` 变更。
    JournalReset,
    /// 安装前记录的 `NextUsn` 已被系统覆盖截断（`< FirstUsn`）。
    JournalTruncated,
    /// 读取过程中达到单卷记录数上限或发生其他错误。
    ReadError,
}

/// 单个本地固定磁盘卷在某个时间点的 USN 游标信息。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IpcVolumeUsnCursor {
    /// 盘符（如 `"C:"`）。
    pub drive: String,
    /// 文件系统名称（如 `"NTFS"`、`"ReFS"`、`"FAT32"`）。
    pub filesystem: String,
    /// 卷状态。
    pub state: IpcVolumeUsnState,
    /// USN 日志实例 ID（`UsnJournalID`）。
    pub journal_id: u64,
    /// 当前日志中最早有效游标（`FirstUsn`）。
    pub first_usn: i64,
    /// 下次增量读取起始游标（`NextUsn`）。
    pub next_usn: i64,
    /// 不支持或降级时的简体中文说明。
    pub note: String,
}

/// USN 文件引用编号（兼容 V2 的 64 位与 V3 的 128 位 `FILE_ID_128`）。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum IpcUsnFileId {
    /// 64 位 NTFS 文件引用编号（`USN_RECORD_V2`）。
    Id64(u64),
    /// 128 位扩展文件引用编号（`USN_RECORD_V3` / `FILE_ID_128`）。
    Id128([u8; 16]),
}

/// 经提权 Worker 解析并折叠后的单个 USN 文件变动事件。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IpcUsnFileEvent {
    /// 完整还原后的规范路径（若文件及父目录均已删除无法打开，则为 `None`）。
    pub path: Option<String>,
    /// USN 记录中的原始文件名。
    pub file_name: String,
    /// 文件引用 ID。
    pub file_ref: IpcUsnFileId,
    /// 父目录引用 ID。
    pub parent_ref: IpcUsnFileId,
    /// 是否为目录（`FILE_ATTRIBUTE_DIRECTORY`）。
    pub is_dir: bool,
    /// 是否包含创建或新名称移入事件（`FILE_CREATE` 或 `RENAME_NEW_NAME`）。
    pub created: bool,
    /// 是否包含数据写入或扩展事件（`DATA_OVERWRITE` / `DATA_EXTEND` / `DATA_TRUNCATION`）。
    pub modified: bool,
    /// 是否包含删除或旧名移出事件（`FILE_DELETE` / `RENAME_OLD_NAME`）。
    pub deleted: bool,
    /// 汇总后的原始 `USN_REASON_*` 掩码。
    pub reason_mask: u32,
}

/// 单个固定磁盘卷的 USN 增量读取结果。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IpcVolumeUsnDelta {
    /// 盘符（如 `"C:"`）。
    pub drive: String,
    /// 文件系统名称（如 `"NTFS"`、`"ReFS"`）。
    pub filesystem: String,
    /// 读取后的卷状态。
    pub state: IpcVolumeUsnState,
    /// 本次读取到的原始记录条数。
    pub raw_records_read: u64,
    /// 本次增量读取终止游标。
    pub end_usn: i64,
    /// 是否因达到单卷记录数上限而被截断。
    pub truncated: bool,
    /// 解析并折叠后的文件事件列表。
    pub events: Vec<IpcUsnFileEvent>,
    /// 状态说明。
    pub note: String,
}

/// Tier 2 NTFS MFT 单卷索引状态与跳过原因（供 IPC 传输）。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IpcVolumeMftStatus {
    /// 盘符（如 `"C:"`）。
    pub drive: String,
    /// 文件系统名称（如 `"NTFS"`、`"ReFS"`、`"FAT32"`）。
    pub filesystem: String,
    /// 若被跳过（非 NTFS / 网络盘 / 权限不足），给出简体中文原因；就绪时为 `None`。
    pub skipped_reason: Option<String>,
    /// 本卷索引的有效条目数。
    pub indexed_count: u64,
    /// 本卷当前的 USN 游标（`NextUsn`）。
    pub next_usn: i64,
    /// 本卷 `UsnJournalID`。
    pub journal_id: u64,
}

/// Tier 2 MFT 检索命中的单条路径匹配结果（紧凑传输，仅返回命中的极少数路径）。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IpcMftSearchMatch {
    /// 完整路径文本。
    pub path: String,
    /// 是否为目录。
    pub is_dir: bool,
    /// 所属盘符。
    pub volume_drive: String,
    /// 命中的特征词。
    pub matched_term: String,
    /// 命中方式简体中文说明。
    pub match_reason: String,
    /// 是否精确匹配末端词。
    pub is_exact_match: bool,
    /// 是否仅命中发布者词。
    pub is_publisher_only: bool,
}

/// Tier 2 MFT Worker 会话摘要统计。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IpcMftSessionSummary {
    /// 总节点数。
    pub total_entries: u64,
    /// 活跃节点数。
    pub live_entries: u64,
    /// 估算堆内存字节数。
    pub estimated_heap_bytes: u64,
    /// 建库或最近一次增量刷新耗时（毫秒）。
    pub build_or_refresh_ms: u64,
    /// 是否刚经历了增量刷新。
    pub refreshed_incrementally: bool,
    /// 各卷状态报告。
    pub volumes: Vec<IpcVolumeMftStatus>,
}

/// 主进程发往提权 Worker（或握手阶段反向发送）的请求负载。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum Request {
    /// 连接建立后的首条身份校验消息，携带一次性 CSPRNG 随机令牌
    Handshake { token: String },
    /// 存活探针
    Ping,
    /// 删除指定注册表键（支持 `dry_run` 演练模式）
    DeleteRegistryKey {
        hive: RegistryHive,
        view: RegistryView,
        path: String,
        dry_run: bool,
    },
    /// 运行进程并等待进程树退出（由 Job Object 完成端口等待全进程树归零）
    RunProcessAndWait {
        file: String,
        params: String,
        working_dir: Option<String>,
        timeout_ms: Option<u64>,
        wait_msi_mutex: bool,
    },
    /// 启用 `SeBackupPrivilege` 后调用 `RegSaveKeyExW` 导出注册表二进制 `.hiv` 备份
    QuarantineBackupRegHive {
        hive: RegistryHive,
        view: RegistryView,
        path: String,
        output_hive_path: String,
        dry_run: bool,
    },
    /// 启用 `SeRestorePrivilege` 后调用 `RegRestoreKeyW` 从 `.hiv` 还原注册表键
    QuarantineRestoreRegHive {
        hive: RegistryHive,
        view: RegistryView,
        path: String,
        input_hive_path: String,
        force_overwrite: bool,
        dry_run: bool,
    },
    /// 提权删除单个注册表值（不删除所属键）
    PrivilegedRegDeleteValue {
        hive: RegistryHive,
        view: RegistryView,
        key_path: String,
        value_name: String,
        dry_run: bool,
    },
    /// 提权写回注册表键树或单个值（支持可选先清空已重建的目标键树）
    PrivilegedRegWrite {
        hive: RegistryHive,
        view: RegistryView,
        key_path: String,
        entries: Vec<IpcRegKeyEntry>,
        clear_existing_tree: bool,
        dry_run: bool,
    },
    /// 调用 `MoveFileExW(..., MOVEFILE_DELAY_UNTIL_REBOOT)` 标记重启后删除
    ScheduleDeleteOnReboot { path: String, dry_run: bool },
    /// 提权执行文件/目录隔离、还原、永久删除或粉碎
    QuarantineMoveOrDelete {
        source_path: String,
        dest_path: Option<String>,
        mode: IpcFileOpMode,
        dry_run: bool,
    },
    /// 备份系统服务注册表键（`HKLM\SYSTEM\CurrentControlSet\Services\<service_name>`）
    BackupServiceRegistry {
        service_name: String,
        output_hive_path: String,
        reg_text_path: String,
        tree_snapshot_path: String,
        dry_run: bool,
    },
    /// 停止并删除指定 Windows 服务或驱动
    DeleteService {
        service_name: String,
        stop_timeout_ms: u64,
        dry_run: bool,
    },
    /// 还原系统服务注册表键
    RestoreServiceRegistry {
        service_name: String,
        hive_path: Option<String>,
        entries: Vec<IpcRegKeyEntry>,
        overwrite: bool,
        dry_run: bool,
    },
    /// 备份计划任务 XML 并从 Task Scheduler 删除任务
    BackupAndDeleteTask { task_path: String, dry_run: bool },
    /// 按备份的完整 XML 重新注册计划任务
    RestoreTask {
        task_path: String,
        xml: String,
        overwrite: bool,
        dry_run: bool,
    },
    /// 备份并移除指定 Windows 防火墙规则
    BackupAndDeleteFirewallRule {
        rule_name: String,
        application_name: String,
        direction: String,
        protocol: Option<i32>,
        dry_run: bool,
    },
    /// 按快照重新添加 Windows 防火墙规则
    RestoreFirewallRule {
        snapshot_json: String,
        overwrite: bool,
        dry_run: bool,
    },
    /// 无损修改或还原系统/用户 PATH 环境变量注册表值
    ModifyEnvPath {
        hive: RegistryHive,
        key_path: String,
        value_name: String,
        remove_segment: Option<String>,
        insert_segment: Option<(String, usize)>,
        restore_raw: Option<(u32, Vec<u8>)>,
        broadcast: bool,
        dry_run: bool,
    },
    /// 查询本机全部固定磁盘卷的 NTFS USN 日志游标
    QueryUsnCursors,
    /// 根据安装前记录的 USN 游标读取安装期增量变更记录并还原完整路径
    ReadUsnDelta {
        cursors: Vec<IpcVolumeUsnCursor>,
        max_records_per_volume: u32,
    },
    /// 提权执行全局内核句柄（三级过滤）与已加载模块/内存映射（Channels B+C）深度占用探测
    UnlockDeepProbe {
        paths: Vec<String>,
        skip_pids: Vec<u32>,
    },
    /// 提权远程关闭指定进程的单个内核句柄（先强制核验关键系统进程禁区、进程创建时间与句柄目标路径）
    UnlockCloseHandle {
        pid: u32,
        creation_time: u64,
        handle_value: u64,
        expected_path: Option<String>,
        dry_run: bool,
    },
    /// 提权结束指定进程（先平滑关闭等待 3 秒，仅在 `force_kill=true` 时强杀，禁止触碰关键系统进程）
    UnlockEndProcess {
        pid: u32,
        creation_time: u64,
        app_type: crate::unlock::LockerAppType,
        service_short_name: Option<String>,
        force_kill: bool,
        dry_run: bool,
    },
    /// 提权登记重启后重命名或移动文件（`MoveFileExW(..., MOVEFILE_DELAY_UNTIL_REBOOT)`）
    UnlockRenameOnReboot {
        from_path: String,
        to_path: String,
        replace_existing: bool,
        dry_run: bool,
    },
    /// 提权执行解锁后的文件重命名或移动
    UnlockMoveOrRename {
        from_path: String,
        to_path: String,
        replace_existing: bool,
        dry_run: bool,
    },
    /// 提权通过 Restart Manager 重启资源管理器
    UnlockRestartExplorer { dry_run: bool },
    /// 提权设置 `StartupApproved` 12 字节启用/禁用标志（兼容任务管理器）
    StartupSetApproved {
        hive: RegistryHive,
        view: RegistryView,
        key_path: String,
        value_name: String,
        enabled: bool,
        dry_run: bool,
    },
    /// 提权启用或禁用计划任务（`IRegisteredTask::put_Enabled`）
    StartupSetTaskEnabled {
        task_path: String,
        enabled: bool,
        dry_run: bool,
    },
    /// 提权调整系统服务自启动类型（自动 <-> 手动）
    StartupSetServiceStartType {
        service_name: String,
        start_type: u32,
        delayed_auto_start: bool,
        dry_run: bool,
    },
    /// 提权写入或移除静态右键菜单项的 `LegacyDisable` 标记
    ContextMenuSetLegacyDisable {
        hive: RegistryHive,
        view: RegistryView,
        key_path: String,
        disabled: bool,
        dry_run: bool,
    },
    /// 提权写入或移除 `Shell Extensions\Blocked` 中的 COM 右键处理器 CLSID
    ContextMenuSetExtensionBlocked {
        clsid: String,
        blocked: bool,
        dry_run: bool,
    },
    /// Tier 2 NTFS MFT：构建或增量刷新提权 Worker 持有的会话级全盘 MFT 索引
    MftBuildOrRefreshSession { force_rebuild: bool },
    /// Tier 2 NTFS MFT：在提权 Worker 会话索引中按匹配词全盘检索残留候选路径
    MftQueryLeftovers {
        app_terms: Vec<String>,
        publisher_terms: Vec<String>,
        exe_names: Vec<String>,
        install_dir_names: Vec<String>,
        auto_refresh: bool,
    },
    /// Tier 2 NTFS MFT：在提权 Worker 会话索引中发现含 `.exe` 且未被现有安装列表覆盖的候选便携目录
    MftDiscoverPortableDirs {
        covered_dirs: Vec<String>,
        auto_refresh: bool,
    },
    /// Tier 2 NTFS MFT：显式释放提权 Worker 持有的会话级 MFT 内存索引
    MftReleaseSession,
    /// Debug 专用：创建或清理名为 `FastUninstallerTest_*` 的管理员手测系统对象
    #[cfg(debug_assertions)]
    DebugSetupTestObjects {
        install_dir: String,
        cleanup_only: bool,
    },
    /// 通知 Worker 优雅退出
    Shutdown,
}

/// IPC 响应信封。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ResponseEnvelope {
    pub version: u32,
    pub id: u64,
    pub payload: Response,
}

/// 提权 Worker 返回的响应负载（支持流式进度与最终结果）。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum Response {
    /// 流式进度回报
    Progress {
        done: u64,
        total: u64,
        message: String,
    },
    /// 对 [`Request::Ping`] 的响应
    Pong,
    /// 对 [`Request::DeleteRegistryKey`] 的执行结果
    DeleteRegistryKeyResult {
        deleted: bool,
        dry_run: bool,
        message: String,
    },
    /// 对 [`Request::RunProcessAndWait`] 的执行结果
    ProcessWaitResult {
        exit_code: u32,
        peak_processes: u32,
        total_processes_spawned: u32,
        elapsed_ms: u64,
        timed_out: bool,
        cancelled: bool,
        note: String,
    },
    /// 对 [`Request::QuarantineBackupRegHive`] 的执行结果
    QuarantineBackupRegHiveResult {
        saved: bool,
        dry_run: bool,
        message: String,
    },
    /// 对 [`Request::QuarantineRestoreRegHive`] 的执行结果
    QuarantineRestoreRegHiveResult {
        restored: bool,
        dry_run: bool,
        message: String,
    },
    /// 对 [`Request::PrivilegedRegDeleteValue`] 的执行结果
    PrivilegedRegDeleteValueResult {
        deleted: bool,
        dry_run: bool,
        message: String,
    },
    /// 对 [`Request::PrivilegedRegWrite`] 的执行结果
    PrivilegedRegWriteResult {
        keys_written: u64,
        values_written: u64,
        dry_run: bool,
        message: String,
    },
    /// 对 [`Request::ScheduleDeleteOnReboot`] 的执行结果
    ScheduleDeleteOnRebootResult {
        scheduled: bool,
        dry_run: bool,
        message: String,
    },
    /// 对 [`Request::QuarantineMoveOrDelete`] 的执行结果
    QuarantineMoveOrDeleteResult {
        succeeded: bool,
        bytes_affected: u64,
        used_cross_volume_copy: bool,
        sharing_violation: bool,
        access_denied: bool,
        dry_run: bool,
        message: String,
    },
    /// 对 [`Request::BackupServiceRegistry`] 的执行结果
    BackupServiceRegistryResult {
        saved_hive: bool,
        saved_reg_text: bool,
        dry_run: bool,
        message: String,
    },
    /// 对 [`Request::DeleteService`] / [`Request::RestoreServiceRegistry`] 的执行结果
    ServiceOpResult {
        succeeded: bool,
        marked_for_reboot: bool,
        message: String,
    },
    /// 对 [`Request::BackupAndDeleteTask`] / [`Request::RestoreTask`] 的执行结果
    TaskOpResult {
        succeeded: bool,
        task_xml: Option<String>,
        message: String,
    },
    /// 对 [`Request::BackupAndDeleteFirewallRule`] / [`Request::RestoreFirewallRule`] 的执行结果
    FirewallOpResult {
        succeeded: bool,
        snapshot_json: Option<String>,
        message: String,
    },
    /// 对 [`Request::ModifyEnvPath`] 的执行结果
    EnvPathOpResult {
        succeeded: bool,
        backup_reg_type: u32,
        backup_raw_bytes: Vec<u8>,
        backup_value_name: String,
        removed_index: Option<usize>,
        message: String,
    },
    /// 对 [`Request::QueryUsnCursors`] 的响应
    UsnCursorsResult { volumes: Vec<IpcVolumeUsnCursor> },
    /// 对 [`Request::ReadUsnDelta`] 的响应
    UsnDeltaResult { volumes: Vec<IpcVolumeUsnDelta> },
    /// 对 [`Request::UnlockDeepProbe`] 的执行结果
    UnlockDeepProbeResult {
        result: Box<crate::unlock::DeepProbeResult>,
    },
    /// 对 [`Request::UnlockCloseHandle`] / [`Request::UnlockRenameOnReboot`] / [`Request::UnlockRestartExplorer`] 的执行结果
    UnlockActionResult {
        succeeded: bool,
        dry_run: bool,
        message: String,
    },
    /// 对 [`Request::UnlockEndProcess`] 的执行结果
    UnlockEndProcessResult {
        exited: bool,
        closed_gracefully: bool,
        terminated_forcefully: bool,
        needs_force_confirmation: bool,
        dry_run: bool,
        message: String,
    },
    /// 对 [`Request::UnlockMoveOrRename`] 的执行结果
    UnlockMoveResult {
        succeeded: bool,
        sharing_violation: bool,
        access_denied: bool,
        dry_run: bool,
        message: String,
    },
    /// 对启动项及右键菜单管理相关提权请求的统一执行结果
    StartupOpResult { succeeded: bool, message: String },
    /// 对 [`Request::MftBuildOrRefreshSession`] 或 [`Request::MftReleaseSession`] 的结果
    MftSessionResult { summary: IpcMftSessionSummary },
    /// 对 [`Request::MftQueryLeftovers`] 的紧凑命中结果
    MftQueryLeftoversResult {
        matches: Vec<IpcMftSearchMatch>,
        summary: IpcMftSessionSummary,
        query_elapsed_ms: u64,
    },
    /// 对 [`Request::MftDiscoverPortableDirs`] 的绿色便携软件候选目录列表
    MftDiscoverPortableDirsResult {
        candidate_dirs: Vec<String>,
        summary: IpcMftSessionSummary,
        query_elapsed_ms: u64,
    },
    /// Debug 专用测试对象操作结果
    #[cfg(debug_assertions)]
    DebugTestObjectsResult {
        created: Vec<String>,
        cleaned: Vec<String>,
        message: String,
    },
    /// 通用确认响应（用于 `Handshake`、`Shutdown` 等）
    Ack,
    /// 远端执行或校验错误
    Error { code: u32, message: String },
}

/// 将任意可序列化消息编码为「4 字节小端长度 + postcard 负载」并写入 `writer`。
pub fn write_frame<W: Write, T: Serialize>(writer: &mut W, msg: &T) -> Result<(), IpcError> {
    let payload = postcard::to_stdvec(msg).map_err(|e| IpcError::Serialize(e.to_string()))?;
    if payload.len() > MAX_FRAME_SIZE {
        return Err(IpcError::FrameTooLarge {
            size: payload.len(),
            max: MAX_FRAME_SIZE,
        });
    }
    let len = u32::try_from(payload.len()).map_err(|_| IpcError::FrameTooLarge {
        size: payload.len(),
        max: MAX_FRAME_SIZE,
    })?;

    let mut frame = Vec::with_capacity(4 + payload.len());
    frame.extend_from_slice(&len.to_le_bytes());
    frame.extend_from_slice(&payload);
    writer.write_all(&frame)?;
    Ok(())
}

/// 从 `reader` 读取一帧「4 字节小端长度 + postcard 负载」并反序列化。
///
/// 在分配负载缓冲区前会先校验长度 `<= MAX_FRAME_SIZE`，超限直接拒绝并返回
/// [`IpcError::FrameTooLarge`]。
pub fn read_frame<R: Read, T: DeserializeOwned>(reader: &mut R) -> Result<T, IpcError> {
    let mut len_buf = [0u8; 4];
    reader.read_exact(&mut len_buf).map_err(map_read_error)?;
    let len = u32::from_le_bytes(len_buf) as usize;
    if len > MAX_FRAME_SIZE {
        return Err(IpcError::FrameTooLarge {
            size: len,
            max: MAX_FRAME_SIZE,
        });
    }
    if len == 0 {
        return Err(IpcError::Deserialize("收到长度为 0 的空消息帧".to_owned()));
    }

    let mut payload = vec![0u8; len];
    reader.read_exact(&mut payload).map_err(map_read_error)?;
    postcard::from_bytes(&payload).map_err(|e| IpcError::Deserialize(e.to_string()))
}

fn map_read_error(err: std::io::Error) -> IpcError {
    match err.kind() {
        ErrorKind::TimedOut => IpcError::IdleTimeout,
        ErrorKind::UnexpectedEof | ErrorKind::BrokenPipe => IpcError::Disconnected,
        _ => IpcError::Io(err),
    }
}

/// RAII 包装 `LocalAlloc` 分配的 `PWSTR`，离开作用域时自动 `LocalFree`。
struct LocalStringGuard(PWSTR);

impl Drop for LocalStringGuard {
    fn drop(&mut self) {
        if !self.0.is_null() {
            // SAFETY: `self.0` 由 `ConvertSidToStringSidW` 通过 `LocalAlloc` 分配且尚未释放。
            unsafe {
                let _ = LocalFree(Some(HLOCAL(self.0.0.cast())));
            }
        }
    }
}

/// RAII 包装 `CoTaskMemAlloc` 分配的 `PWSTR`，离开作用域时自动 `CoTaskMemFree`。
struct CoTaskStringGuard(PWSTR);

impl Drop for CoTaskStringGuard {
    fn drop(&mut self) {
        if !self.0.is_null() {
            // SAFETY: `self.0` 由 `SHGetKnownFolderPath` 分配，必须使用 `CoTaskMemFree` 释放。
            unsafe {
                CoTaskMemFree(Some(self.0.0.cast()));
            }
        }
    }
}

fn capture_current_user_sid() -> Result<String, IpcError> {
    let mut raw_token = HANDLE::default();
    // SAFETY: `GetCurrentProcess()` 返回伪句柄，无需关闭；`raw_token` 随后立即交由 `OwnedHandle` 管理。
    unsafe {
        OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut raw_token)
            .map_err(|e| IpcError::UserContextCapture(format!("打开进程令牌失败：{e}")))?;
    }
    let token = OwnedHandle::from_raw(raw_token)
        .ok_or_else(|| IpcError::UserContextCapture("进程令牌句柄无效".to_owned()))?;

    let mut needed = 0u32;
    // SAFETY: 首次调用仅查询所需缓冲区字节数。
    let first = unsafe { GetTokenInformation(token.raw(), TokenUser, None, 0, &mut needed) };
    if let Err(err) = first
        && err.code() != ERROR_INSUFFICIENT_BUFFER.to_hresult()
    {
        return Err(IpcError::UserContextCapture(format!(
            "查询 TokenUser 大小失败：{err}"
        )));
    }
    if (needed as usize) < size_of::<TOKEN_USER>() {
        return Err(IpcError::UserContextCapture(format!(
            "TokenUser 缓冲区长度异常：{needed}"
        )));
    }

    // 使用 usize 切片确保满足 TOKEN_USER 指针的对齐要求。
    let word_len = (needed as usize).div_ceil(size_of::<usize>());
    let mut buf = vec![0usize; word_len];
    // SAFETY: `buf` 字节容量至少为 `needed` 且满足 `TOKEN_USER` 对齐要求。
    unsafe {
        GetTokenInformation(
            token.raw(),
            TokenUser,
            Some(buf.as_mut_ptr().cast()),
            needed,
            &mut needed,
        )
        .map_err(|e| IpcError::UserContextCapture(format!("读取 TokenUser 失败：{e}")))?;
    }

    // SAFETY: `GetTokenInformation(TokenUser)` 成功返回后，缓冲区头部即为有效的 `TOKEN_USER`。
    let token_user = unsafe { &*(buf.as_ptr().cast::<TOKEN_USER>()) };

    let mut raw_sid_str = PWSTR::null();
    // SAFETY: `token_user.User.Sid` 指向 `buf` 内有效 SID；返回的缓冲区交由 `LocalStringGuard` 释放。
    unsafe {
        ConvertSidToStringSidW(token_user.User.Sid, &mut raw_sid_str)
            .map_err(|e| IpcError::UserContextCapture(format!("转换用户 SID 字符串失败：{e}")))?;
    }
    let sid_guard = LocalStringGuard(raw_sid_str);

    // SAFETY: `ConvertSidToStringSidW` 成功返回非空以 `\0` 结尾的 UTF-16 字符串，且在 `sid_guard` 存活期内有效。
    let sid = unsafe { sid_guard.0.to_string() }
        .map_err(|e| IpcError::UserContextCapture(format!("SID 字符串 UTF-16 解码失败：{e}")))?;
    Ok(sid)
}

fn known_folder_path(folder_id: &GUID, label: &str) -> Result<String, IpcError> {
    // SAFETY: `folder_id` 为静态有效 `GUID`，`SHGetKnownFolderPath` 返回的指针由 `CoTaskStringGuard` 释放。
    let raw_path =
        unsafe { SHGetKnownFolderPath(folder_id, KF_FLAG_DEFAULT, None) }.map_err(|e| {
            IpcError::UserContextCapture(format!("获取 KnownFolder({label}) 失败：{e}"))
        })?;
    let guard = CoTaskStringGuard(raw_path);
    // SAFETY: `SHGetKnownFolderPath` 成功返回以 `\0` 结尾的 UTF-16 字符串，且在 `guard` 存活期内有效。
    let path = unsafe { guard.0.to_string() }.map_err(|e| {
        IpcError::UserContextCapture(format!("KnownFolder({label}) UTF-16 解码失败：{e}"))
    })?;
    Ok(path)
}

#[cfg(test)]
mod tests {
    use std::io::Cursor;

    use super::*;

    fn sample_user_ctx() -> UserContext {
        UserContext {
            user_sid: "S-1-5-21-1000-2000-3000-1001".to_owned(),
            appdata: r"C:\Users\Test\AppData\Roaming".to_owned(),
            local_appdata: r"C:\Users\Test\AppData\Local".to_owned(),
            local_appdata_low: r"C:\Users\Test\AppData\LocalLow".to_owned(),
            user_profile: r"C:\Users\Test".to_owned(),
            documents: r"C:\Users\Test\Documents".to_owned(),
            desktop: r"C:\Users\Test\Desktop".to_owned(),
            start_menu: r"C:\Users\Test\AppData\Roaming\Microsoft\Windows\Start Menu".to_owned(),
            downloads: r"C:\Users\Test\Downloads".to_owned(),
            pictures: r"C:\Users\Test\Pictures".to_owned(),
            music: r"C:\Users\Test\Music".to_owned(),
            videos: r"C:\Users\Test\Videos".to_owned(),
        }
    }

    #[test]
    fn postcard_request_roundtrip_all_variants() {
        let user_ctx = sample_user_ctx();
        let requests = [
            Request::Handshake {
                token: "0123456789abcdef0123456789abcdef".to_owned(),
            },
            Request::Ping,
            Request::DeleteRegistryKey {
                hive: RegistryHive::Hklm,
                view: RegistryView::Wow6432,
                path: r"SOFTWARE\Example\SubKey".to_owned(),
                dry_run: true,
            },
            Request::RunProcessAndWait {
                file: r"C:\Program Files\Example\uninst.exe".to_owned(),
                params: "/S".to_owned(),
                working_dir: Some(r"C:\Program Files\Example".to_owned()),
                timeout_ms: Some(30_000),
                wait_msi_mutex: true,
            },
            Request::QuarantineBackupRegHive {
                hive: RegistryHive::Hklm,
                view: RegistryView::Native64,
                path: r"SOFTWARE\Example\SubKey".to_owned(),
                output_hive_path: r"C:\Temp\backup.hiv".to_owned(),
                dry_run: true,
            },
            Request::QuarantineRestoreRegHive {
                hive: RegistryHive::Hklm,
                view: RegistryView::Native64,
                path: r"SOFTWARE\Example\SubKey".to_owned(),
                input_hive_path: r"C:\Temp\backup.hiv".to_owned(),
                force_overwrite: true,
                dry_run: true,
            },
            Request::PrivilegedRegDeleteValue {
                hive: RegistryHive::Hklm,
                view: RegistryView::Native64,
                key_path: r"SOFTWARE\Microsoft\Windows\CurrentVersion\Run".to_owned(),
                value_name: "DemoApp".to_owned(),
                dry_run: true,
            },
            Request::PrivilegedRegWrite {
                hive: RegistryHive::Hkcu,
                view: RegistryView::Default,
                key_path: r"Software\FastUninstallerTest\Demo".to_owned(),
                entries: vec![IpcRegKeyEntry {
                    subkey_rel: String::new(),
                    values: vec![IpcRegValue {
                        name: "Test".to_owned(),
                        reg_type: 1,
                        raw_bytes: vec![b'a', 0, 0, 0],
                    }],
                }],
                clear_existing_tree: true,
                dry_run: true,
            },
            Request::ScheduleDeleteOnReboot {
                path: r"C:\Temp\locked.dll".to_owned(),
                dry_run: true,
            },
            Request::QuarantineMoveOrDelete {
                source_path: r"C:\Temp\src".to_owned(),
                dest_path: Some(r"C:\Temp\dst".to_owned()),
                mode: IpcFileOpMode::MoveToQuarantine,
                dry_run: true,
            },
            Request::DeleteService {
                service_name: "DemoSvc".to_owned(),
                stop_timeout_ms: 5000,
                dry_run: true,
            },
            Request::BackupServiceRegistry {
                service_name: "DemoSvc".to_owned(),
                output_hive_path: r"C:\Q\svc.hiv".to_owned(),
                reg_text_path: r"C:\Q\svc.reg".to_owned(),
                tree_snapshot_path: r"C:\Q\svc.json".to_owned(),
                dry_run: true,
            },
            Request::RestoreServiceRegistry {
                service_name: "DemoSvc".to_owned(),
                hive_path: Some(r"C:\Q\svc.hiv".to_owned()),
                entries: Vec::new(),
                overwrite: true,
                dry_run: true,
            },
            Request::BackupAndDeleteTask {
                task_path: r"\DemoTask".to_owned(),
                dry_run: true,
            },
            Request::RestoreTask {
                task_path: r"\DemoTask".to_owned(),
                xml: "<Task/>".to_owned(),
                overwrite: true,
                dry_run: true,
            },
            Request::BackupAndDeleteFirewallRule {
                rule_name: "DemoRule".to_owned(),
                application_name: r"C:\App\demo.exe".to_owned(),
                direction: "出站".to_owned(),
                protocol: Some(6),
                dry_run: true,
            },
            Request::RestoreFirewallRule {
                snapshot_json: "{}".to_owned(),
                overwrite: true,
                dry_run: true,
            },
            Request::ModifyEnvPath {
                hive: RegistryHive::Hklm,
                key_path: r"SYSTEM\CurrentControlSet\Control\Session Manager\Environment"
                    .to_owned(),
                value_name: "Path".to_owned(),
                remove_segment: Some(r"C:\App\bin".to_owned()),
                insert_segment: None,
                restore_raw: None,
                broadcast: true,
                dry_run: true,
            },
            Request::QueryUsnCursors,
            Request::ReadUsnDelta {
                cursors: vec![IpcVolumeUsnCursor {
                    drive: "C:".to_owned(),
                    filesystem: "NTFS".to_owned(),
                    state: IpcVolumeUsnState::Active,
                    journal_id: 12345,
                    first_usn: 0,
                    next_usn: 4096,
                    note: String::new(),
                }],
                max_records_per_volume: 100_000,
            },
            Request::UnlockDeepProbe {
                paths: vec![r"C:\Temp\locked.dll".to_owned()],
                skip_pids: vec![1234],
            },
            Request::UnlockCloseHandle {
                pid: 4321,
                creation_time: 123_456_789,
                handle_value: 0x44,
                expected_path: Some(r"C:\Temp\locked.dll".to_owned()),
                dry_run: true,
            },
            Request::UnlockEndProcess {
                pid: 4321,
                creation_time: 123_456_789,
                app_type: crate::unlock::LockerAppType::MainWindow,
                service_short_name: None,
                force_kill: false,
                dry_run: true,
            },
            Request::UnlockRenameOnReboot {
                from_path: r"C:\Temp\a.dll".to_owned(),
                to_path: r"C:\Temp\b.dll".to_owned(),
                replace_existing: true,
                dry_run: true,
            },
            Request::UnlockMoveOrRename {
                from_path: r"C:\Temp\a.dll".to_owned(),
                to_path: r"C:\Temp\b.dll".to_owned(),
                replace_existing: false,
                dry_run: true,
            },
            Request::UnlockRestartExplorer { dry_run: true },
            Request::StartupSetApproved {
                hive: RegistryHive::Hklm,
                view: RegistryView::Native64,
                key_path: r"SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\StartupApproved\Run"
                    .to_owned(),
                value_name: "DemoApp".to_owned(),
                enabled: false,
                dry_run: true,
            },
            Request::StartupSetTaskEnabled {
                task_path: r"\DemoVendor\DemoTask".to_owned(),
                enabled: true,
                dry_run: true,
            },
            Request::StartupSetServiceStartType {
                service_name: "DemoSvc".to_owned(),
                start_type: 3,
                delayed_auto_start: false,
                dry_run: true,
            },
            Request::ContextMenuSetLegacyDisable {
                hive: RegistryHive::Hklm,
                view: RegistryView::Native64,
                key_path: r"SOFTWARE\Classes\*\shell\DemoVerb".to_owned(),
                disabled: true,
                dry_run: true,
            },
            Request::ContextMenuSetExtensionBlocked {
                clsid: "{11111111-2222-3333-4444-555555555555}".to_owned(),
                blocked: true,
                dry_run: true,
            },
            Request::MftBuildOrRefreshSession {
                force_rebuild: true,
            },
            Request::MftQueryLeftovers {
                app_terms: vec!["7-Zip".to_owned()],
                publisher_terms: vec!["Igor Pavlov".to_owned()],
                exe_names: vec!["7zFM.exe".to_owned()],
                install_dir_names: vec!["7-Zip".to_owned()],
                auto_refresh: true,
            },
            Request::MftDiscoverPortableDirs {
                covered_dirs: vec![r"C:\Program Files\7-Zip".to_owned()],
                auto_refresh: false,
            },
            Request::MftReleaseSession,
            Request::Shutdown,
        ];

        let mut buf = Vec::new();
        for (idx, payload) in requests.iter().enumerate() {
            let env = RequestEnvelope {
                version: PROTOCOL_VERSION,
                id: idx as u64 + 1,
                user_ctx: user_ctx.clone(),
                payload: payload.clone(),
            };
            write_frame(&mut buf, &env).expect("写入请求帧失败");
        }

        let mut cursor = Cursor::new(buf);
        for (idx, payload) in requests.iter().enumerate() {
            let decoded: RequestEnvelope = read_frame(&mut cursor).expect("读取请求帧失败");
            assert_eq!(decoded.version, PROTOCOL_VERSION);
            assert_eq!(decoded.id, idx as u64 + 1);
            assert_eq!(decoded.user_ctx, user_ctx);
            assert_eq!(&decoded.payload, payload);
        }
    }

    #[test]
    fn postcard_response_roundtrip_all_variants() {
        let responses = [
            Response::Progress {
                done: 3,
                total: 10,
                message: "正在清理残留注册表".to_owned(),
            },
            Response::Pong,
            Response::DeleteRegistryKeyResult {
                deleted: true,
                dry_run: false,
                message: "已删除注册表键".to_owned(),
            },
            Response::ProcessWaitResult {
                exit_code: 0,
                peak_processes: 2,
                total_processes_spawned: 2,
                elapsed_ms: 1520,
                timed_out: false,
                cancelled: false,
                note: "正常退出".to_owned(),
            },
            Response::QuarantineBackupRegHiveResult {
                saved: true,
                dry_run: false,
                message: "已导出二进制 Hive".to_owned(),
            },
            Response::QuarantineRestoreRegHiveResult {
                restored: true,
                dry_run: false,
                message: "已恢复注册表 Hive".to_owned(),
            },
            Response::PrivilegedRegDeleteValueResult {
                deleted: true,
                dry_run: false,
                message: "已删除注册表值".to_owned(),
            },
            Response::PrivilegedRegWriteResult {
                keys_written: 2,
                values_written: 6,
                dry_run: false,
                message: "已还原注册表键值".to_owned(),
            },
            Response::ScheduleDeleteOnRebootResult {
                scheduled: true,
                dry_run: true,
                message: "演练：将标记重启后删除".to_owned(),
            },
            Response::QuarantineMoveOrDeleteResult {
                succeeded: true,
                bytes_affected: 4096,
                used_cross_volume_copy: false,
                sharing_violation: false,
                access_denied: false,
                dry_run: false,
                message: "已移动至隔离区".to_owned(),
            },
            Response::BackupServiceRegistryResult {
                saved_hive: true,
                saved_reg_text: true,
                dry_run: false,
                message: "已备份服务注册表".to_owned(),
            },
            Response::ServiceOpResult {
                succeeded: true,
                marked_for_reboot: false,
                message: "已停止并删除服务".to_owned(),
            },
            Response::TaskOpResult {
                succeeded: true,
                task_xml: Some("<Task/>".to_owned()),
                message: "已备份并删除任务".to_owned(),
            },
            Response::FirewallOpResult {
                succeeded: true,
                snapshot_json: Some("{}".to_owned()),
                message: "已删除防火墙规则".to_owned(),
            },
            Response::EnvPathOpResult {
                succeeded: true,
                backup_reg_type: 2,
                backup_raw_bytes: vec![0, 0],
                backup_value_name: "Path".to_owned(),
                removed_index: Some(1),
                message: "已更新 PATH".to_owned(),
            },
            Response::UsnCursorsResult {
                volumes: vec![IpcVolumeUsnCursor {
                    drive: "C:".to_owned(),
                    filesystem: "NTFS".to_owned(),
                    state: IpcVolumeUsnState::Active,
                    journal_id: 999,
                    first_usn: 100,
                    next_usn: 8192,
                    note: String::new(),
                }],
            },
            Response::UsnDeltaResult {
                volumes: vec![IpcUsnFileEvent {
                    path: Some(r"C:\Program Files\Demo\app.exe".to_owned()),
                    file_name: "app.exe".to_owned(),
                    file_ref: IpcUsnFileId::Id64(42),
                    parent_ref: IpcUsnFileId::Id64(5),
                    is_dir: false,
                    created: true,
                    modified: false,
                    deleted: false,
                    reason_mask: 0x100,
                }]
                .into_iter()
                .map(|ev| IpcVolumeUsnDelta {
                    drive: "C:".to_owned(),
                    filesystem: "NTFS".to_owned(),
                    state: IpcVolumeUsnState::Active,
                    raw_records_read: 1,
                    end_usn: 8256,
                    truncated: false,
                    events: vec![ev],
                    note: String::new(),
                })
                .collect(),
            },
            Response::UnlockDeepProbeResult {
                result: Box::default(),
            },
            Response::UnlockActionResult {
                succeeded: true,
                dry_run: false,
                message: "已关闭句柄".to_owned(),
            },
            Response::UnlockEndProcessResult {
                exited: true,
                closed_gracefully: true,
                terminated_forcefully: false,
                needs_force_confirmation: false,
                dry_run: false,
                message: "已平滑关闭进程".to_owned(),
            },
            Response::UnlockMoveResult {
                succeeded: true,
                sharing_violation: false,
                access_denied: false,
                dry_run: false,
                message: "已重命名".to_owned(),
            },
            Response::StartupOpResult {
                succeeded: true,
                message: "已更新启动项状态".to_owned(),
            },
            Response::MftSessionResult {
                summary: IpcMftSessionSummary {
                    total_entries: 1024,
                    live_entries: 1000,
                    estimated_heap_bytes: 65536,
                    build_or_refresh_ms: 42,
                    refreshed_incrementally: false,
                    volumes: vec![IpcVolumeMftStatus {
                        drive: "C:".to_owned(),
                        filesystem: "NTFS".to_owned(),
                        skipped_reason: None,
                        indexed_count: 1000,
                        next_usn: 8192,
                        journal_id: 1,
                    }],
                },
            },
            Response::MftQueryLeftoversResult {
                matches: vec![IpcMftSearchMatch {
                    path: r"C:\Users\Demo\AppData\Roaming\7-Zip".to_owned(),
                    is_dir: true,
                    volume_drive: "C:".to_owned(),
                    matched_term: "7-Zip".to_owned(),
                    match_reason: "Tier 2 MFT 索引命中目录名".to_owned(),
                    is_exact_match: true,
                    is_publisher_only: false,
                }],
                summary: IpcMftSessionSummary {
                    total_entries: 1024,
                    live_entries: 1000,
                    estimated_heap_bytes: 65536,
                    build_or_refresh_ms: 5,
                    refreshed_incrementally: true,
                    volumes: Vec::new(),
                },
                query_elapsed_ms: 12,
            },
            Response::MftDiscoverPortableDirsResult {
                candidate_dirs: vec![r"D:\Tools\Sysinternals".to_owned()],
                summary: IpcMftSessionSummary {
                    total_entries: 1024,
                    live_entries: 1000,
                    estimated_heap_bytes: 65536,
                    build_or_refresh_ms: 5,
                    refreshed_incrementally: true,
                    volumes: Vec::new(),
                },
                query_elapsed_ms: 18,
            },
            Response::Ack,
            Response::Error {
                code: 403,
                message: "禁止删除受保护键".to_owned(),
            },
        ];

        let mut buf = Vec::new();
        for (idx, payload) in responses.iter().enumerate() {
            let env = ResponseEnvelope {
                version: PROTOCOL_VERSION,
                id: idx as u64 + 100,
                payload: payload.clone(),
            };
            write_frame(&mut buf, &env).expect("写入响应帧失败");
        }

        let mut cursor = Cursor::new(buf);
        for (idx, payload) in responses.iter().enumerate() {
            let decoded: ResponseEnvelope = read_frame(&mut cursor).expect("读取响应帧失败");
            assert_eq!(decoded.version, PROTOCOL_VERSION);
            assert_eq!(decoded.id, idx as u64 + 100);
            assert_eq!(&decoded.payload, payload);
        }
    }

    #[test]
    fn reject_oversized_and_zero_frames() {
        let over_limit = (MAX_FRAME_SIZE as u32 + 1).to_le_bytes();
        let mut cursor = Cursor::new(over_limit);
        let err = read_frame::<_, RequestEnvelope>(&mut cursor).expect_err("应拒绝超限帧");
        assert!(matches!(
            err,
            IpcError::FrameTooLarge {
                size,
                max: MAX_FRAME_SIZE
            } if size == MAX_FRAME_SIZE + 1
        ));

        let u32_max = u32::MAX.to_le_bytes();
        let mut cursor_max = Cursor::new(u32_max);
        let err_max =
            read_frame::<_, ResponseEnvelope>(&mut cursor_max).expect_err("应拒绝 u32::MAX 帧");
        assert!(matches!(
            err_max,
            IpcError::FrameTooLarge {
                size,
                max: MAX_FRAME_SIZE
            } if size == u32::MAX as usize
        ));

        let zero_len = 0u32.to_le_bytes();
        let mut cursor_zero = Cursor::new(zero_len);
        let err_zero = read_frame::<_, RequestEnvelope>(&mut cursor_zero).expect_err("应拒绝空帧");
        assert!(matches!(err_zero, IpcError::Deserialize(_)));
    }

    #[test]
    fn capture_current_user_context_succeeds() {
        let ctx = UserContext::capture_current().expect("采集当前用户上下文失败");
        assert!(ctx.user_sid.starts_with("S-1-"), "{}", ctx.user_sid);
        assert!(!ctx.appdata.is_empty());
        assert!(!ctx.local_appdata.is_empty());
        assert!(!ctx.user_profile.is_empty());
        assert!(!ctx.desktop.is_empty());
        assert!(!ctx.start_menu.is_empty());
    }
}
