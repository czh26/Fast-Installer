//! uninstaller-core：与 UI 无关的核心逻辑。
//!
//! - [`cache`]：便携模式数据目录解析、图标像素、目录体积与数字签名磁盘缓存
//! - [`settings`]：应用全局设置（主题/语言/隔离区保留策略/批量还原点）持久化
//! - [`report`]：CSV / JSON / 单文件离线 HTML 报告导出引擎
//! - [`enrich`]：后台图标提取（RGBA）、目录真实体积、WinTrust 数字签名与最近使用时间
//! - [`registry`]：从注册表并行枚举已安装程序
//! - [`sources`]：多来源枚举与归并（注册表 + UWP/MSIX + Scoop + Winget + Chocolatey）
//! - [`trace`]：Install & Trace 混合式安装追踪（USN V2/V3 + 注册表/目录快照 + 噪音过滤）
//! - [`broken_entry`]：失效卸载条目的安全校验、备份导出、注册表定位与清理
//! - [`force_clean`]：按文件夹 / `.exe` 强制清理、PE VersionInfo 虚拟锚点构造与路径最长前缀反查
//! - [`uninstall`]：解析、启动并基于 Job Object 等待卸载进程树
//! - [`unlock`]：基于 Restart Manager 探测与安全解除文件占用
//! - [`leftovers`]：只读残留扫描引擎（文件、快捷方式与注册表）
//! - [`safety`]：零误删安全引擎（路径规范化、硬黑名单、跨软件前缀树、白名单与双维度分类）
//! - [`quarantine`]：自管事务隔离区、注册表二进制/文本双备份、异步还原点与撤销中心
//! - [`logger`]：按日滚动操作日志与 10MB×5 自动轮转
//! - [`workflow`]：卸载主流程状态机与前后端/CLI 共用编排器
//! - [`search`]：多音字拼音与 `nucleo` 模糊打分搜索引擎
//! - [`shell_reg`]：Win11 原生一级右键菜单（Sparse Package）注册与经典 HKCU 自动回退
//! - [`ipc`]：普通权限主进程与提权 Worker 之间的安全命名管道 IPC

pub mod broken_entry;
pub mod cache;
pub mod enrich;
pub mod force_clean;
pub mod ipc;
pub mod leftovers;
pub mod logger;
pub mod model;
pub mod quarantine;
pub mod registry;
pub mod report;
pub mod safety;
pub mod search;
pub mod settings;
pub mod shell_reg;
pub mod sources;
pub mod startup;
pub mod trace;
pub mod uninstall;
pub mod unlock;
pub mod workflow;

pub use broken_entry::{
    BrokenEntryError, BrokenEntryRemovalReport, check_broken_entry_eligible, default_backup_dir,
    default_data_dir, format_regedit_last_key, open_in_regedit, plan_backup_file_path,
    remove_broken_entry,
};
pub use cache::{
    AppDataLayout, CacheError, CachedSignature, DIR_SIZE_CACHE_HEADER, DirSizeCache,
    ICON_CACHE_HEADER, IconCache, IconPixels, PORTABLE_FLAG_FILE, SIGNATURE_CACHE_HEADER,
    SignatureCache, cache_dir, compute_dir_size_cache_key, compute_icon_cache_key,
    compute_signature_cache_key, data_dir, data_dir_with, data_dir_with_exe,
    default_signature_cache_path, dir_last_write_time, dir_size_cache_key_for_path,
    icon_cache_key_for_file, is_portable_mode, is_portable_mode_for_exe, is_portable_mode_in_dir,
    resolve_app_data_layout_with, resolve_data_dir_with_exe, resolve_data_dir_with_exe_and_local,
    signature_cache_key_for_file, traces_dir,
};
pub use enrich::{
    EnrichError, HALF_YEAR_UNUSED_DAYS, IconSource, LastUsedIndex, SignatureCheckResult,
    UserAssistRecord, collect_last_used_index, compute_dir_size_bytes, extract_icon_rgba,
    is_protected_dir_for_size, is_unused_over_days, parse_display_icon, parse_prefetch_exe_name,
    parse_userassist_record, resolve_app_icon_source, resolve_icon_file_path,
    resolve_msix_logo_path, resolve_signature_target_exe, rot13_decode, verify_app_signature,
    verify_file_signature,
};
pub use force_clean::{
    FORCE_CLEAN_KEY_PREFIX, ForceCleanBlockKind, ForceCleanBlockedReason, ForceCleanError,
    ForceCleanInspectResult, LocateMatch, LocateMatchSource, PeVersionInfo,
    build_virtual_app_for_target, extract_pe_version_info, extract_pe_version_info_from_bytes,
    infer_app_name_from_dir_name, inspect_force_clean_preview, is_force_clean_anchor,
    locate_installed_app_by_path, locate_installed_app_by_path_with_blacklist, prepare_force_clean,
    select_primary_exe_in_dir, validate_force_clean_target,
};

pub use leftovers::{
    CompactMftIndex, DEFAULT_MAX_PATH_DEPTH, EnvPathTarget, EverythingDiagnosticStatus,
    ExtendedRegistryOverride, LeftoverError, MatchTerms, MftEntry, MftError, MftIncrementalStats,
    MftLeftoverScanOutput, MftMemoryBreakdown, MftPathMatch, MftRefreshReport, MftSessionIndex,
    MftSessionSummary, ParsedServiceImage, RegistryRootOverride, ResolvedShortcutInfo, ScanContext,
    ScanReport, ShortcutSearchDir, VolumeMftMeta, VolumeMftStatus, check_everything_cli_available,
    classify_volume_for_mft, match_terms, mft_matches_to_leftover_items, packed_guid_to_standard,
    parse_service_image_path, resolve_lnk_info, resolve_lnk_target, scan_leftovers,
    search_mft_leftovers, search_mft_leftovers_and_evaluate,
    search_mft_leftovers_via_worker_or_local, search_mft_leftovers_with_terms,
    standard_guid_to_packed, worker_exec_mft_build_or_refresh,
    worker_exec_mft_discover_portable_dirs, worker_exec_mft_query_leftovers,
    worker_exec_mft_release,
};
#[cfg(debug_assertions)]
pub use leftovers::{
    DebugTestObjectsReport, cleanup_debug_test_objects, create_debug_test_objects,
    default_debug_fixture_dir,
};
pub use logger::{
    DEFAULT_MAX_LOG_BACKUPS, DEFAULT_MAX_LOG_FILE_BYTES, LOGS_DIR_NAME, LogEntry, LogOutcome,
    LogStep, LoggerError, OperationLogger, current_log_file_path, current_log_file_path_in,
    default_log_dir, global_logger, log_operation, log_operation_best_effort,
};
pub use model::{
    AppCategory, AppFlags, Confidence, DataNature, Evidence, InstalledApp, LeftoverItem,
    LeftoverKind, LeftoverLocation, Scope, SignatureStatus, SourceKind,
};
pub use quarantine::{
    CleanupOptions, CleanupPlan, ConflictPolicy, CrossVolumePolicy, DeleteMode,
    FileMetadataSnapshot, ItemExecStatus, ItemRestoreOutcome, PurgeReport, QuarantineError,
    QuarantinedItem, RebootDeleteOutcome, RegBackupArtifact, RegRestoreOutcome, RestoreConflict,
    RestoreOptions, RestorePointHandle, RestorePointOutcome, RestoreReport, RetentionPolicy,
    TxManifest, TxReport, TxStatus, backup_registry_key, backup_registry_value,
    create_restore_point_async, create_restore_point_sync, default_quarantine_root,
    execute_cleanup, find_pending_transactions, format_bytes_human, list_transactions, purge,
    purge_expired, restore_all, restore_items, resume_pending_transaction,
    schedule_delete_on_reboot, total_quarantine_size,
};
pub use registry::{RegistryError, ScanResult};
pub use report::{
    ExportFormat, JsonAppItem, JsonReport, REPORT_SCHEMA_VERSION, ReportEntry, ReportError,
    ReportMetadata, build_json_report, build_report_entries, build_report_entries_with_kinds,
    capture_local_datetime_string, category_zh_label, collect_report_icons,
    collect_report_installer_kinds, encode_base64, encode_icon_pixels_to_png_base64,
    escape_csv_field, escape_html, export_csv, export_html, export_json, icon_pixels_to_data_uri,
    write_report_to_file,
};
pub use safety::{
    BlacklistHit, ConflictInfo, CoreWhitelist, EvaluatedItem, EvaluatedLeftovers,
    KnownFoldersBlacklist, MIXED_UNRELATED_EXES_THRESHOLD, MIXED_UNRELATED_SUBDIRS_THRESHOLD,
    MixedDirReason, NormalizedPath, PathPrefixTrie, SafetyApproved, SafetyContext, SafetyError,
    SafetyGroup, Verdict, WhitelistMatch, WhitelistRuleKind, approve_user_selected_unlock_target,
    detect_mixed_install_dir, evaluate_and_approve, evaluate_and_partition, evaluate_item,
    evaluate_leftovers, normalize_for_compare, normalize_path, ordinal_eq,
    ordinal_starts_with_components,
};
pub use search::{
    SCORE_EXACT_PREFIX, SCORE_EXE_OR_KEY_MATCH, SCORE_NAME_FUZZY, SCORE_PINYIN_FULL,
    SCORE_PINYIN_INITIALS_FULL, SCORE_PUBLISHER_MATCH, SearchHit, SearchIndex,
};
pub use settings::{
    AppLanguage, AppSettings, AppTheme, DEFAULT_QUARANTINE_MAX_GB, MAX_QUARANTINE_MAX_GB,
    MAX_RETENTION_DAYS, MFT_PORTABLE_SETTINGS_FILE_NAME, MIN_QUARANTINE_MAX_GB, MIN_RETENTION_DAYS,
    MftPortableSettings, SETTINGS_FILE_NAME, SettingsError, default_mft_portable_settings_path,
    default_settings_path, mft_portable_settings_path_with, settings_path_with,
};
pub use shell_reg::{
    APPX_MANIFEST_TEMPLATE, CLSID_FAST_UNINSTALLER_MENU, CLSID_FAST_UNINSTALLER_MENU_STR,
    CLSID_LOCATE_SUBCOMMAND, CLSID_LOCATE_SUBCOMMAND_STR, CLSID_UNLOCK_SUBCOMMAND,
    CLSID_UNLOCK_SUBCOMMAND_STR, DEFAULT_APP_EXE_NAME, DEFAULT_DEV_PUBLISHER,
    DEFAULT_SHELL_DLL_NAME, DEFAULT_SHELL_PACKAGE_VERSION, DEFAULT_SPARSE_MSIX_NAME,
    DevCertAndPackageGuide, DevCertPackageScriptConfig, ManifestConfig, ManifestValidationReport,
    OsBuildInfo, SHELL_PACKAGE_NAME, ShellArtifacts, ShellMenuActiveMode,
    ShellMenuRegistrationOutcome, ShellRegError, SparsePackageDeployResult,
    SparsePackageRemoveResult, SparseRegisterOptions, WIN11_MIN_BUILD, Win11ContextMenuOptions,
    Win11MenuStatus, Win11ShellPrerequisites, build_dev_sparse_package_commands,
    detect_win11_shell_prerequisites, detect_windows_build, disable_win11_context_menu,
    enable_win11_context_menu_with_fallback, locate_shell_dll_and_exe, path_to_file_uri,
    query_win11_context_menu_status, register_win11_sparse_package,
    register_win11_sparse_package_with_progress, render_appx_manifest,
    unregister_win11_sparse_package, validate_appx_manifest_xml,
};
pub use sources::{
    AllSourcesScanResult, MAX_PORTABLE_SCAN_DEPTH, MergeExample, MergeOutput, MergeReason,
    PORTABLE_SOURCE_BADGE, PortableMftDiscoveryResult, PortableScanResult, SourceError,
    SourceStats, WingetEntry, WingetLocalDbInfo, annotate_with_winget,
    discover_portable_dirs_from_mft, discover_portable_dirs_via_worker_or_local,
    inspect_local_state_dbs, is_scoop_available, is_winget_available, read_pe_version_info,
    scan_all_sources, scan_portable_apps, scan_portable_directories, scan_portable_with_mft,
    scan_primary_sources, uninstall_uwp_package, uninstall_uwp_package_with_progress,
};
pub use startup::{
    CONTEXT_MENU_ALLOWED_CONTAINERS, ContextMenuDeleteReport, ContextMenuItem, ContextMenuKind,
    ContextMenuScanRoot, ContextMenuScope, ContextMenuToggleOutcome,
    DEFAULT_TRAY_MONITOR_EVENT_NAME, DEFAULT_TRAY_MONITOR_MUTEX_NAME, DetectionActionState,
    FolderStartupSnapshot, ProcessMemoryReport, RegistryRunSnapshot, StartupApprovedKey,
    StartupApprovedState, StartupDeleteReport, StartupDetection, StartupDisabledServiceRecord,
    StartupDisabledServicesStore, StartupError, StartupItem, StartupMonitorConfig,
    StartupMonitorHandle, StartupScanOptions, StartupSnapshot, StartupSnapshotDiff,
    StartupSourceKind, StartupToggleOutcome, TRAY_MONITOR_RUN_VALUE_NAME, TaskStartupSnapshot,
    capture_folder_snapshot, capture_registry_run_snapshot, capture_startup_baseline,
    delete_broken_context_menu_items, delete_broken_context_menu_items_with_options,
    delete_startup_items, delete_startup_items_with_options, diff_folder_snapshots,
    diff_registry_run_snapshots, diff_task_snapshots, encode_startup_approved_disabled,
    encode_startup_approved_enabled, is_tray_monitor_autostart_enabled,
    is_tray_monitor_autostart_enabled_at, parse_startup_approved_bytes, query_process_memory_info,
    query_startup_approved_at, resolve_indirect_string, scan_context_menu_items,
    scan_context_menu_items_at, scan_startup_items, set_context_menu_enabled,
    set_context_menu_enabled_at, set_startup_approved_at, set_startup_item_enabled,
    set_startup_item_enabled_with_store, set_tray_monitor_autostart, set_tray_monitor_autostart_at,
    start_startup_monitor, worker_exec_context_menu_set_extension_blocked,
    worker_exec_context_menu_set_legacy_disable, worker_exec_startup_set_approved,
    worker_exec_startup_set_service_start_type, worker_exec_startup_set_task_enabled,
};
pub use trace::{
    ActiveTraceSession, DEFAULT_MSI_IDLE_WAIT_MS, DEFAULT_USN_MAX_RECORDS_PER_VOLUME,
    DirFallbackEntry, DirSnapshot, DirSnapshotConfig, DirWatchReport, DirWatcherConfig,
    FixedVolumeInfo, NoiseCategory, NoiseFilterConfig, NoiseMatch, NoiseMatcher, NoiseRule,
    RawDirNotifyRecord, RawUsnRecord, RegHotspotNode, RegSnapshotDiff, RegTwoLevelRoot,
    RegValueDigest, RegistryChangeAction, RegistrySnapshot, RegistrySnapshotConfig,
    RegistryTestRootMapping, TRACKED_USN_REASON_MASK, TraceChangeSource, TraceError,
    TraceFileAction, TraceFileChange, TraceIntegrity, TraceLog, TraceOptions, TraceRegChange,
    TraceSummary, UserModeDirWatcher, UsnFileId, UsnJournalState, UsnResolvedEvent,
    VolumeTraceStatus, VolumeUsnCursor, VolumeUsnDelta, WatchedDirEvent, annotate_traced_apps,
    annotate_traced_apps_in, capture_dir_snapshot, capture_registry_snapshot,
    collapse_notify_records, compute_file_sha256, diff_dir_snapshots, diff_registry_snapshots,
    enumerate_fixed_volumes, finish_trace, is_app_traced, list_all_traces, list_all_traces_in,
    list_trace_summaries, list_trace_summaries_in, list_traced_app_ids, list_traced_app_ids_in,
    load_trace_for_app, load_trace_for_app_in, parse_file_notify_information,
    parse_read_usn_journal_output, parse_usn_records_buffer, query_all_volume_usn_cursors,
    query_volume_usn_cursor, read_usn_deltas, read_volume_usn_delta, run_install_and_trace,
    sanitize_app_id, save_trace_log, save_trace_log_in, start_trace, wait_for_msi_idle,
    worker_exec_query_usn_cursors, worker_exec_read_usn_delta,
};
pub use uninstall::{
    BatchAppCleanupOutcome, BatchAppCleanupSelection, BatchAppLeftovers, BatchBackend,
    BatchItemStatus, BatchLockerAction, BatchLockerPolicy, BatchLockerResolver, BatchQueueConfig,
    BatchQueueControl, BatchQueueEvent, BatchQueueItem, BatchQueueReport, BatchUninstallMode,
    CommandSpec, CompletionFallback, DirSignatures, INTERACTIVE_UNINSTALL_PROMPT, InstallerKind,
    PeFingerprint, RealBatchBackend, RunOptions, RunOutcome, UninstallCompletionStatus,
    UninstallError, detect, detect_from_signals, execute_batch_leftover_cleanups,
    extract_pe_fingerprint, extract_pe_fingerprint_from_bytes, inspect_dir_signatures,
    is_msi_installer_busy, is_product_code_guid, map_uninstall_outcome, run_and_wait_tree,
    run_batch_queue, run_batch_queue_with_backend, run_local_process_tree, silent_command,
    silent_command_with_pe,
};
pub use unlock::{
    CONTEXT_MENU_LABEL, CONTEXT_MENU_VERB, CRITICAL_PROCESS_UI_REASON, CloseHandleOutcome,
    ContextMenuStatus, DEFAULT_CLASSES_ROOT, DeepProbeResult, DevicePathMapper,
    END_PROCESS_GRACEFUL_TIMEOUT, EndProcessOutcome, HANDLE_QUERY_TIMEOUT, HandleCloseTarget,
    HandleMatch, HandleScanOptions, HandleScanResult, HandleScanStats, InaccessibleProcess,
    LockSourceKind, Locker, LockerAppType, MAX_PROBE_WORKER_REBUILDS, MULTI_SELECT_MERGE_WINDOW,
    MmapLockKind, MmapMatch, MmapScanResult, MmapScanStats, MultiSelectPipeListener,
    MultiSelectWireMessage, PostUnlockAction, PrimaryInstanceGuard, ProcessEndTarget,
    ProcessSafetyInfo, RebootRenameOutcome, RestartExplorerOutcome, ShutdownFailure,
    ShutdownReport, SingleInstanceRole, TimedOutHandleRecord, UnifiedLockEntry, UnifiedProbeReport,
    UnlockError, UnlockThenOutcome, UnlockThenRequest, acquire_single_instance_role, close_handle,
    close_handle_local, close_handle_local_verified, close_handle_verified, close_handle_with_hint,
    coordinate_or_forward, decode_paths_wire_message, default_multi_select_names, delete_on_reboot,
    detect_file_object_type_index, encode_paths_wire_message, end_process,
    ensure_process_action_allowed, find_file_handle_lockers, find_file_handle_lockers_with_options,
    find_lockers, find_mmap_lockers, format_unlock_shell_command, format_unlock_shell_icon,
    forward_paths_to_primary, is_critical_system_process, is_system_explorer_process,
    merge_probe_reports, merge_target_paths, normalize_target_path_buf, probe_deep_local,
    probe_deep_via_worker_or_local, probe_fast_rm_lockers, probe_file_object_type_index_uncached,
    query_explorer_context_menu_status, query_explorer_context_menu_status_at,
    register_explorer_context_menu, register_explorer_context_menu_at, remove_hkcu_test_subtree,
    rename_on_reboot, restart_explorer, shutdown_lockers, unlock_then, unlock_then_with_blacklist,
    unregister_explorer_context_menu, unregister_explorer_context_menu_at,
    worker_exec_unlock_close_handle, worker_exec_unlock_deep_probe, worker_exec_unlock_end_process,
    worker_exec_unlock_move_or_rename, worker_exec_unlock_rename_on_reboot,
    worker_exec_unlock_restart_explorer,
};
pub use workflow::{
    BrokenUninstallerPrompt, CleanupExecutionResult, FailedCleanupItem, LeftoverSession,
    RebootScheduleSummary, SelectionStats, UninstallPreflight, UninstallerAssessment,
    UninstallerStepDisposition, WorkflowError, assess_uninstaller_completion,
    collect_precheck_paths, current_operation_log_path, execute_checked_cleanup,
    is_lock_or_access_failure, prepare_uninstall, run_uninstaller_and_assess, scan_and_evaluate,
    scan_and_evaluate_current, schedule_reboot_deletes_for_tx,
};

/// 查询当前进程是否以管理员权限（Elevated Token）运行。
pub fn is_current_process_elevated() -> bool {
    quarantine::reg_hive::is_current_process_elevated()
}
