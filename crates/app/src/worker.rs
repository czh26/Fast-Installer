//! 提权后台工作守护进程（`--elevated-worker`）。
//!
//! 本模块仅在命令行命中 `--elevated-worker` 时运行，不初始化 Slint、不创建任何窗口。
//! 生命周期受双重保底约束：
//! 1. 后台监视线程通过 `OpenProcess(SYNCHRONIZE, ...)` 监听父进程退出，父进程结束即刻退出；
//! 2. 管道读取循环设置 600 秒（10 分钟）空闲超时，超时自动销毁，下次需要时由主进程透明重建。

use std::time::Duration;

use uninstaller_core::ipc::pipe::PipeStream;
use uninstaller_core::ipc::protocol::{read_frame, write_frame};
use uninstaller_core::ipc::{
    IpcError, PROTOCOL_VERSION, Request, RequestEnvelope, Response, ResponseEnvelope, UserContext,
    execute_delete_registry_key, query_process_user_sid, spawn_parent_watchdog,
    worker_exec_mft_build_or_refresh, worker_exec_mft_discover_portable_dirs,
    worker_exec_mft_query_leftovers, worker_exec_mft_release, worker_exec_unlock_close_handle,
    worker_exec_unlock_deep_probe, worker_exec_unlock_end_process,
    worker_exec_unlock_move_or_rename, worker_exec_unlock_rename_on_reboot,
    worker_exec_unlock_restart_explorer,
};
use uninstaller_core::leftovers::mft::MftSessionIndex;
#[cfg(debug_assertions)]
use uninstaller_core::quarantine::worker_exec_debug_setup_test_objects;
use uninstaller_core::quarantine::{
    worker_exec_backup_and_delete_firewall_rule, worker_exec_backup_and_delete_task,
    worker_exec_backup_reg_hive, worker_exec_backup_service_registry, worker_exec_delete_service,
    worker_exec_modify_env_path, worker_exec_quarantine_file_op, worker_exec_reg_delete_value,
    worker_exec_reg_write, worker_exec_restore_firewall_rule, worker_exec_restore_reg_hive,
    worker_exec_restore_service_registry, worker_exec_restore_task,
    worker_exec_schedule_delete_on_reboot,
};
use uninstaller_core::startup::{
    StartupError, worker_exec_context_menu_set_extension_blocked,
    worker_exec_context_menu_set_legacy_disable, worker_exec_startup_set_approved,
    worker_exec_startup_set_service_start_type, worker_exec_startup_set_task_enabled,
};
use uninstaller_core::trace::{worker_exec_query_usn_cursors, worker_exec_read_usn_delta};
use uninstaller_core::uninstall::runner::{
    CommandSpec, IPC_ERR_CODE_MSI_BUSY, RunOptions, UninstallError, is_msi_command,
    is_msi_installer_busy, run_local_process_tree,
};

const WORKER_IDLE_TIMEOUT: Duration = Duration::from_secs(600);
const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);

/// 解析后的 `--elevated-worker` 启动参数。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WorkerArgs {
    pub pipe_name: String,
    pub parent_pid: u32,
    pub parent_ctime: Option<u64>,
    pub token: String,
}

/// 若命令行包含 `--elevated-worker`，则解析参数并运行 Worker；
/// 若不包含 `--elevated-worker`，返回 `None` 以继续正常启动 GUI 主窗口。
pub fn maybe_run_from_args<I, S>(args: I) -> Option<Result<(), String>>
where
    I: IntoIterator<Item = S>,
    S: AsRef<str>,
{
    let raw_args: Vec<String> = args.into_iter().map(|s| s.as_ref().to_owned()).collect();
    #[cfg(debug_assertions)]
    if let Some(debug_res) = maybe_handle_debug_test_objects_cli(&raw_args) {
        return Some(debug_res);
    }
    let parsed = parse_worker_args(&raw_args)?;
    Some(match parsed {
        Ok(worker_args) => run_elevated_worker(worker_args).map_err(|e| e.to_string()),
        Err(err) => Err(err),
    })
}

#[cfg(debug_assertions)]
fn maybe_handle_debug_test_objects_cli(args: &[String]) -> Option<Result<(), String>> {
    let want_create = args.iter().any(|a| a == "--debug-create-test-objects");
    let want_cleanup = args.iter().any(|a| a == "--debug-cleanup-test-objects");
    if !want_create && !want_cleanup {
        return None;
    }

    let custom_dir = args
        .windows(2)
        .find(|w| w[0] == "--dir")
        .map(|w| std::path::PathBuf::from(&w[1]));
    let dir = custom_dir.unwrap_or_else(uninstaller_core::leftovers::default_debug_fixture_dir);

    let res = if want_cleanup {
        uninstaller_core::leftovers::cleanup_debug_test_objects(Some(&dir), None)
    } else {
        uninstaller_core::leftovers::create_debug_test_objects(&dir, None)
    };
    Some(match res {
        Ok(report) => {
            println!("{}", report.message);
            if !report.created.is_empty() {
                println!("created: {:?}", report.created);
            }
            if !report.cleaned.is_empty() {
                println!("cleaned: {:?}", report.cleaned);
            }
            Ok(())
        }
        Err(err) => Err(format!("Debug 测试对象命令失败：{err}")),
    })
}

/// 解析 Worker 参数；仅当参数列表中出现 `--elevated-worker` 时返回 `Some(...)`。
pub fn parse_worker_args(args: &[String]) -> Option<Result<WorkerArgs, String>> {
    if !args.iter().any(|a| a == "--elevated-worker") {
        return None;
    }

    let mut pipe_name: Option<String> = None;
    let mut parent_pid: Option<u32> = None;
    let mut parent_ctime: Option<u64> = None;
    let mut token: Option<String> = None;

    let mut i = 0;
    while i < args.len() {
        let arg = args[i].as_str();
        if arg == "--elevated-worker" {
            i += 1;
            continue;
        }
        if let Some(val) = arg.strip_prefix("--pipe=") {
            pipe_name = Some(strip_quotes(val));
        } else if arg == "--pipe" {
            i += 1;
            let Some(val) = args.get(i) else {
                return Some(Err("参数 --pipe 缺少管道名称".to_owned()));
            };
            pipe_name = Some(strip_quotes(val));
        } else if let Some(val) = arg.strip_prefix("--parent-pid=") {
            match strip_quotes(val).parse::<u32>() {
                Ok(pid) if pid > 0 => parent_pid = Some(pid),
                _ => return Some(Err(format!("非法的 --parent-pid 参数：{val}"))),
            }
        } else if arg == "--parent-pid" {
            i += 1;
            let Some(val) = args.get(i) else {
                return Some(Err("参数 --parent-pid 缺少进程 ID".to_owned()));
            };
            match strip_quotes(val).parse::<u32>() {
                Ok(pid) if pid > 0 => parent_pid = Some(pid),
                _ => return Some(Err(format!("非法的 --parent-pid 参数：{val}"))),
            }
        } else if let Some(val) = arg.strip_prefix("--parent-ctime=") {
            match strip_quotes(val).parse::<u64>() {
                Ok(ct) => parent_ctime = Some(ct),
                _ => return Some(Err(format!("非法的 --parent-ctime 参数：{val}"))),
            }
        } else if arg == "--parent-ctime" {
            i += 1;
            let Some(val) = args.get(i) else {
                return Some(Err("参数 --parent-ctime 缺少时间戳".to_owned()));
            };
            match strip_quotes(val).parse::<u64>() {
                Ok(ct) => parent_ctime = Some(ct),
                _ => return Some(Err(format!("非法的 --parent-ctime 参数：{val}"))),
            }
        } else if let Some(val) = arg.strip_prefix("--token=") {
            token = Some(strip_quotes(val));
        } else if arg == "--token" {
            i += 1;
            let Some(val) = args.get(i) else {
                return Some(Err("参数 --token 缺少校验令牌".to_owned()));
            };
            token = Some(strip_quotes(val));
        } else {
            return Some(Err(format!("未知的 --elevated-worker 参数：{arg}")));
        }
        i += 1;
    }

    let Some(pipe_name) = pipe_name.filter(|s| s.starts_with(r"\\.\pipe\")) else {
        return Some(Err("缺少有效的 --pipe=\\\\.\\pipe\\... 参数".to_owned()));
    };
    let Some(parent_pid) = parent_pid else {
        return Some(Err("缺少有效的 --parent-pid=<pid> 参数".to_owned()));
    };
    let Some(token) = token.filter(|s| !s.is_empty()) else {
        return Some(Err("缺少有效的 --token=<token> 参数".to_owned()));
    };

    Some(Ok(WorkerArgs {
        pipe_name,
        parent_pid,
        parent_ctime,
        token,
    }))
}

fn strip_quotes(s: &str) -> String {
    s.trim().trim_matches('"').to_owned()
}

/// 运行提权工作守护进程主循环（无窗口模式）。
///
/// 安全约束：
/// 1. 不在进程主令牌上常驻开启 `SeBackup` / `SeRestore` / `SeDebug`，所有特权均由各操作在线程级
///    `ScopedThreadPrivilege` 中瞬时启用并自动撤销，防止 `RunProcessAndWait` 拉起的第三方卸载器继承特权；
/// 2. 连入命名管道后、发送一次性握手令牌前，先通过 `GetNamedPipeServerProcessId` + `parent_ctime`
///    强核验对端确为预期父进程（且以 `SECURITY_ANONYMOUS` 连入防令牌模拟）；
/// 3. 从父进程令牌采集并锁定真实桌面用户 SID，后续请求若伪造不同 SID（如 `S-1-5-18`）一律拒绝。
pub fn run_elevated_worker(args: WorkerArgs) -> Result<(), IpcError> {
    let parent_pid = args.parent_pid;
    let verified_parent_sid = query_process_user_sid(parent_pid)?;
    let _watchdog = spawn_parent_watchdog(parent_pid, move || {
        eprintln!("[elevated-worker] 父进程（PID={parent_pid}）已退出，工作进程立即结束");
        std::process::exit(0);
    })?;

    let mut pipe = PipeStream::connect(&args.pipe_name, CONNECT_TIMEOUT)?;
    // 在发送 `--token` 之前先强制核验管道服务端进程身份，彻底阻断管道抢注窃密与接管。
    pipe.verify_server_process(parent_pid, args.parent_ctime)?;

    let handshake_id = 1u64;
    let handshake_req = RequestEnvelope {
        version: PROTOCOL_VERSION,
        id: handshake_id,
        // Worker 不采集/不使用自身 UserContext，后续请求由主进程随信封传入。
        user_ctx: UserContext::default(),
        payload: Request::Handshake { token: args.token },
    };
    write_frame(&mut pipe, &handshake_req)?;

    let ack_env: ResponseEnvelope = read_frame(&mut pipe)?;
    if ack_env.version != PROTOCOL_VERSION {
        return Err(IpcError::ProtocolVersionMismatch {
            expected: PROTOCOL_VERSION,
            actual: ack_env.version,
        });
    }
    if ack_env.id != handshake_id {
        return Err(IpcError::RequestIdMismatch {
            expected: handshake_id,
            actual: ack_env.id,
        });
    }
    match ack_env.payload {
        Response::Ack => {}
        Response::Error { code, message } => {
            return Err(IpcError::AuthenticationFailed(format!(
                "错误码 {code}：{message}"
            )));
        }
        other => {
            return Err(IpcError::AuthenticationFailed(format!(
                "握手阶段收到非预期响应：{other:?}"
            )));
        }
    }

    let mut mft_session: Option<MftSessionIndex> = None;
    loop {
        let req_env: RequestEnvelope = match pipe.read_frame_with_timeout(WORKER_IDLE_TIMEOUT) {
            Ok(env) => env,
            Err(IpcError::IdleTimeout) => {
                eprintln!(
                    "[elevated-worker] 空闲超过 {} 秒，自动退出",
                    WORKER_IDLE_TIMEOUT.as_secs()
                );
                break;
            }
            Err(IpcError::Disconnected) => {
                eprintln!("[elevated-worker] 控制端连接已断开，工作进程退出");
                break;
            }
            Err(err) => return Err(err),
        };

        if req_env.version != PROTOCOL_VERSION {
            let err_env = ResponseEnvelope {
                version: PROTOCOL_VERSION,
                id: req_env.id,
                payload: Response::Error {
                    code: 4000,
                    message: format!(
                        "协议版本不匹配：Worker 仅支持 v{PROTOCOL_VERSION}，收到 v{}",
                        req_env.version
                    ),
                },
            };
            write_frame(&mut pipe, &err_env)?;
            continue;
        }

        let is_shutdown = matches!(req_env.payload, Request::Shutdown);
        let resp_payload = if !is_shutdown
            && !req_env.user_ctx.user_sid.trim().is_empty()
            && !req_env
                .user_ctx
                .user_sid
                .trim()
                .eq_ignore_ascii_case(&verified_parent_sid)
        {
            Response::Error {
                code: 403,
                message: format!(
                    "安全策略拒绝跨用户 SID 请求：父进程 SID={verified_parent_sid}，请求自报 SID={}",
                    req_env.user_ctx.user_sid
                ),
            }
        } else {
            let mut safe_ctx = req_env.user_ctx;
            if safe_ctx.user_sid.trim().is_empty() {
                safe_ctx.user_sid = verified_parent_sid.clone();
            }
            dispatch_request(safe_ctx, req_env.payload, &mut mft_session)
        };
        let resp_env = ResponseEnvelope {
            version: PROTOCOL_VERSION,
            id: req_env.id,
            payload: resp_payload,
        };
        write_frame(&mut pipe, &resp_env)?;

        if is_shutdown {
            break;
        }
    }

    Ok(())
}

fn dispatch_request(
    user_ctx: UserContext,
    payload: Request,
    mft_session: &mut Option<MftSessionIndex>,
) -> Response {
    match payload {
        Request::Ping => Response::Pong,
        Request::Shutdown => {
            let _ = worker_exec_mft_release(mft_session);
            Response::Ack
        }
        Request::DeleteRegistryKey {
            hive,
            view,
            path,
            dry_run,
        } => match execute_delete_registry_key(&user_ctx, hive, view, &path, dry_run) {
            Ok(resp) => resp,
            Err(err) => Response::Error {
                code: ipc_error_code(&err),
                message: err.to_string(),
            },
        },
        Request::RunProcessAndWait {
            file,
            params,
            working_dir,
            timeout_ms,
            wait_msi_mutex,
        } => {
            let spec = CommandSpec {
                file,
                params,
                working_dir,
                ..Default::default()
            };
            if (wait_msi_mutex || is_msi_command(&spec)) && is_msi_installer_busy() {
                return Response::Error {
                    code: IPC_ERR_CODE_MSI_BUSY,
                    message: UninstallError::MsiBusy.to_string(),
                };
            }
            let opts = RunOptions {
                timeout: timeout_ms.map(Duration::from_millis),
                cancel: None,
                allow_elevation_via_worker: false,
                wait_msi_mutex,
                verify_quiet_period: false,
            };
            match run_local_process_tree(&spec, &opts) {
                Ok(outcome) => {
                    let note = if outcome.timed_out {
                        "等待卸载进程树超时".to_owned()
                    } else if outcome.cancelled {
                        "已取消等待卸载进程树".to_owned()
                    } else {
                        format!(
                            "进程树已退出（共 {} 个进程，峰值 {}，退出码 {}）",
                            outcome.total_processes_spawned,
                            outcome.peak_processes,
                            outcome.root_exit_code
                        )
                    };
                    Response::ProcessWaitResult {
                        exit_code: outcome.root_exit_code,
                        peak_processes: outcome.peak_processes,
                        total_processes_spawned: outcome.total_processes_spawned,
                        elapsed_ms: u64::try_from(outcome.elapsed.as_millis()).unwrap_or(u64::MAX),
                        timed_out: outcome.timed_out,
                        cancelled: outcome.cancelled,
                        note,
                    }
                }
                Err(err) => Response::Error {
                    code: uninstall_error_code(&err),
                    message: err.to_string(),
                },
            }
        }
        Request::QuarantineBackupRegHive {
            hive,
            view,
            path,
            output_hive_path,
            dry_run,
        } => map_worker_res(worker_exec_backup_reg_hive(
            &user_ctx,
            hive,
            view,
            &path,
            &output_hive_path,
            dry_run,
        )),
        Request::QuarantineRestoreRegHive {
            hive,
            view,
            path,
            input_hive_path,
            force_overwrite,
            dry_run,
        } => map_worker_res(worker_exec_restore_reg_hive(
            &user_ctx,
            hive,
            view,
            &path,
            &input_hive_path,
            force_overwrite,
            dry_run,
        )),
        Request::PrivilegedRegDeleteValue {
            hive,
            view,
            key_path,
            value_name,
            dry_run,
        } => map_worker_res(worker_exec_reg_delete_value(
            &user_ctx,
            hive,
            view,
            &key_path,
            &value_name,
            dry_run,
        )),
        Request::PrivilegedRegWrite {
            hive,
            view,
            key_path,
            entries,
            clear_existing_tree,
            dry_run,
        } => map_worker_res(worker_exec_reg_write(
            &user_ctx,
            hive,
            view,
            &key_path,
            &entries,
            clear_existing_tree,
            dry_run,
        )),
        Request::ScheduleDeleteOnReboot { path, dry_run } => map_worker_res(
            worker_exec_schedule_delete_on_reboot(&user_ctx, &path, dry_run),
        ),
        Request::QuarantineMoveOrDelete {
            source_path,
            dest_path,
            mode,
            dry_run,
        } => map_worker_res(worker_exec_quarantine_file_op(
            &user_ctx,
            &source_path,
            dest_path.as_deref(),
            mode,
            dry_run,
        )),
        Request::BackupServiceRegistry {
            service_name,
            output_hive_path,
            reg_text_path,
            tree_snapshot_path,
            dry_run,
        } => map_worker_res(worker_exec_backup_service_registry(
            &user_ctx,
            &service_name,
            &output_hive_path,
            &reg_text_path,
            &tree_snapshot_path,
            dry_run,
        )),
        Request::DeleteService {
            service_name,
            stop_timeout_ms,
            dry_run,
        } => map_worker_res(worker_exec_delete_service(
            &service_name,
            stop_timeout_ms,
            dry_run,
        )),
        Request::RestoreServiceRegistry {
            service_name,
            hive_path,
            entries,
            overwrite,
            dry_run,
        } => map_worker_res(worker_exec_restore_service_registry(
            &user_ctx,
            &service_name,
            hive_path.as_deref(),
            &entries,
            overwrite,
            dry_run,
        )),
        Request::BackupAndDeleteTask { task_path, dry_run } => {
            map_worker_res(worker_exec_backup_and_delete_task(&task_path, dry_run))
        }
        Request::RestoreTask {
            task_path,
            xml,
            overwrite,
            dry_run,
        } => map_worker_res(worker_exec_restore_task(
            &task_path, &xml, overwrite, dry_run,
        )),
        Request::BackupAndDeleteFirewallRule {
            rule_name,
            application_name,
            direction,
            protocol,
            dry_run,
        } => map_worker_res(worker_exec_backup_and_delete_firewall_rule(
            &rule_name,
            &application_name,
            &direction,
            protocol,
            dry_run,
        )),
        Request::RestoreFirewallRule {
            snapshot_json,
            overwrite,
            dry_run,
        } => map_worker_res(worker_exec_restore_firewall_rule(
            &snapshot_json,
            overwrite,
            dry_run,
        )),
        Request::ModifyEnvPath {
            hive,
            key_path,
            value_name,
            remove_segment,
            insert_segment,
            restore_raw,
            broadcast,
            dry_run,
        } => map_worker_res(worker_exec_modify_env_path(
            &user_ctx,
            hive,
            &key_path,
            &value_name,
            remove_segment.as_deref(),
            insert_segment.as_ref().map(|(s, idx)| (s.as_str(), *idx)),
            restore_raw.as_ref().map(|(ty, b)| (*ty, b.as_slice())),
            broadcast,
            dry_run,
        )),
        Request::QueryUsnCursors => worker_exec_query_usn_cursors(),
        Request::ReadUsnDelta {
            cursors,
            max_records_per_volume,
        } => worker_exec_read_usn_delta(&cursors, max_records_per_volume),
        Request::UnlockDeepProbe { paths, skip_pids } => {
            map_worker_res(worker_exec_unlock_deep_probe(&paths, &skip_pids))
        }
        Request::UnlockCloseHandle {
            pid,
            creation_time,
            handle_value,
            expected_path,
            dry_run,
        } => map_worker_res(worker_exec_unlock_close_handle(
            pid,
            creation_time,
            handle_value,
            expected_path.as_deref(),
            dry_run,
        )),
        Request::UnlockEndProcess {
            pid,
            creation_time,
            app_type,
            service_short_name,
            force_kill,
            dry_run,
        } => map_worker_res(worker_exec_unlock_end_process(
            pid,
            creation_time,
            app_type,
            service_short_name.as_deref(),
            force_kill,
            dry_run,
        )),
        Request::UnlockRenameOnReboot {
            from_path,
            to_path,
            replace_existing,
            dry_run,
        } => map_worker_res(worker_exec_unlock_rename_on_reboot(
            &user_ctx,
            &from_path,
            &to_path,
            replace_existing,
            dry_run,
        )),
        Request::UnlockMoveOrRename {
            from_path,
            to_path,
            replace_existing,
            dry_run,
        } => map_worker_res(worker_exec_unlock_move_or_rename(
            &user_ctx,
            &from_path,
            &to_path,
            replace_existing,
            dry_run,
        )),
        Request::UnlockRestartExplorer { dry_run } => {
            map_worker_res(worker_exec_unlock_restart_explorer(dry_run))
        }
        Request::StartupSetApproved {
            hive,
            view,
            key_path,
            value_name,
            enabled,
            dry_run,
        } => map_startup_worker_res(worker_exec_startup_set_approved(
            &user_ctx,
            hive,
            view,
            &key_path,
            &value_name,
            enabled,
            dry_run,
        )),
        Request::StartupSetTaskEnabled {
            task_path,
            enabled,
            dry_run,
        } => map_startup_worker_res(worker_exec_startup_set_task_enabled(
            &task_path, enabled, dry_run,
        )),
        Request::StartupSetServiceStartType {
            service_name,
            start_type,
            delayed_auto_start,
            dry_run,
        } => map_startup_worker_res(worker_exec_startup_set_service_start_type(
            &service_name,
            start_type,
            delayed_auto_start,
            dry_run,
        )),
        Request::ContextMenuSetLegacyDisable {
            hive,
            view,
            key_path,
            disabled,
            dry_run,
        } => map_startup_worker_res(worker_exec_context_menu_set_legacy_disable(
            &user_ctx, hive, view, &key_path, disabled, dry_run,
        )),
        Request::ContextMenuSetExtensionBlocked {
            clsid,
            blocked,
            dry_run,
        } => map_startup_worker_res(worker_exec_context_menu_set_extension_blocked(
            &user_ctx, &clsid, blocked, dry_run,
        )),
        #[cfg(debug_assertions)]
        Request::DebugSetupTestObjects {
            install_dir,
            cleanup_only,
        } => map_worker_res(worker_exec_debug_setup_test_objects(
            &install_dir,
            cleanup_only,
        )),
        Request::MftBuildOrRefreshSession { force_rebuild } => {
            worker_exec_mft_build_or_refresh(mft_session, force_rebuild)
        }
        Request::MftQueryLeftovers {
            app_terms,
            publisher_terms,
            exe_names,
            install_dir_names,
            auto_refresh,
        } => worker_exec_mft_query_leftovers(
            mft_session,
            &app_terms,
            &publisher_terms,
            &exe_names,
            &install_dir_names,
            auto_refresh,
        ),
        Request::MftDiscoverPortableDirs {
            covered_dirs,
            auto_refresh,
        } => worker_exec_mft_discover_portable_dirs(mft_session, &covered_dirs, auto_refresh),
        Request::MftReleaseSession => worker_exec_mft_release(mft_session),
        Request::Handshake { .. } => Response::Error {
            code: 4002,
            message: "连接已完成握手，禁止重复发送 Handshake".to_owned(),
        },
    }
}

fn map_worker_res(res: Result<Response, IpcError>) -> Response {
    match res {
        Ok(resp) => resp,
        Err(err) => Response::Error {
            code: ipc_error_code(&err),
            message: err.to_string(),
        },
    }
}

fn map_startup_worker_res(res: Result<Response, StartupError>) -> Response {
    match res {
        Ok(resp) => resp,
        Err(StartupError::ElevationRequired(msg)) => Response::Error {
            code: 740,
            message: msg,
        },
        Err(StartupError::InvalidArgument(msg)) => Response::Error {
            code: 400,
            message: msg,
        },
        Err(StartupError::Ipc(err)) => Response::Error {
            code: ipc_error_code(&err),
            message: err.to_string(),
        },
        Err(err) => Response::Error {
            code: 500,
            message: err.to_string(),
        },
    }
}

fn uninstall_error_code(err: &UninstallError) -> u32 {
    match err {
        UninstallError::MsiBusy => IPC_ERR_CODE_MSI_BUSY,
        UninstallError::ElevationRequired => 740,
        UninstallError::MissingCommand | UninstallError::InvalidArgument(_) => 400,
        UninstallError::Win32 { code, .. } => *code,
        UninstallError::Ipc(ipc_err) => ipc_error_code(ipc_err),
    }
}

fn ipc_error_code(err: &IpcError) -> u32 {
    match err {
        IpcError::Win32 { code, .. } => *code,
        IpcError::ProtectedTarget(_) => 403,
        IpcError::InvalidArgument(_) => 400,
        _ => 500,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn normal_mode_returns_none() {
        let args = vec!["--some-unrelated-flag".to_owned()];
        assert!(parse_worker_args(&args).is_none());
        assert!(parse_worker_args(&[]).is_none());
    }

    #[test]
    fn parses_valid_worker_args() {
        let args = vec![
            "--elevated-worker".to_owned(),
            r"--pipe=\\.\pipe\FastUninstaller_1_0123456789abcdef0123456789abcdef".to_owned(),
            "--parent-pid=4242".to_owned(),
            "--token=deadbeef".to_owned(),
        ];
        let parsed = parse_worker_args(&args)
            .expect("应识别 worker 模式")
            .expect("参数应当合法");
        assert_eq!(
            parsed,
            WorkerArgs {
                pipe_name: r"\\.\pipe\FastUninstaller_1_0123456789abcdef0123456789abcdef"
                    .to_owned(),
                parent_pid: 4242,
                parent_ctime: None,
                token: "deadbeef".to_owned(),
            }
        );
    }

    #[test]
    fn rejects_invalid_worker_args() {
        let args = vec![
            "--elevated-worker".to_owned(),
            "--pipe=invalid".to_owned(),
            "--parent-pid=4242".to_owned(),
            "--token=abc".to_owned(),
        ];
        assert!(parse_worker_args(&args).unwrap().is_err());
    }
}
