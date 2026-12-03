use std::process::{Command, Stdio};
use std::time::Duration;

use uninstaller_core::ipc::client::server_verify_handshake;
use uninstaller_core::ipc::pipe::{NamedPipeServer, random_hex_128};
use uninstaller_core::ipc::protocol::{
    PROTOCOL_VERSION, RegistryHive, RegistryView, Request, RequestEnvelope, Response,
    ResponseEnvelope, UserContext, read_frame, write_frame,
};

#[test]
fn elevated_worker_binary_smoke_test() {
    let user_ctx = UserContext::capture_current().expect("采集用户上下文失败");
    let rand = random_hex_128().expect("生成随机后缀失败");
    let pipe_name = format!(
        r"\\.\pipe\FastUninstallerTest_bin_{}_{}",
        std::process::id(),
        rand
    );
    let token = random_hex_128().expect("生成握手令牌失败");

    let mut server = NamedPipeServer::create(&pipe_name, &user_ctx.user_sid).expect("创建管道失败");

    let exe = env!("CARGO_BIN_EXE_uninstaller");
    let mut child = Command::new(exe)
        .arg("--elevated-worker")
        .arg(format!("--pipe={pipe_name}"))
        .arg(format!("--parent-pid={}", std::process::id()))
        .arg(format!("--token={token}"))
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .expect("启动 uninstaller.exe --elevated-worker 失败");

    let child_pid = child.id();
    let mut pipe = server
        .accept(Some(child_pid), Duration::from_secs(10))
        .expect("接收 Worker 命名管道连接失败");

    server_verify_handshake(&mut pipe, &token, Duration::from_secs(5))
        .expect("Worker 握手校验应当通过");

    // 1. Ping -> Pong
    write_frame(
        &mut pipe,
        &RequestEnvelope {
            version: PROTOCOL_VERSION,
            id: 1,
            user_ctx: user_ctx.clone(),
            payload: Request::Ping,
        },
    )
    .expect("发送 Ping 失败");
    let pong: ResponseEnvelope = read_frame(&mut pipe).expect("读取 Pong 失败");
    assert_eq!(pong.id, 1);
    assert_eq!(pong.payload, Response::Pong);

    // 2. DeleteRegistryKey dry_run
    write_frame(
        &mut pipe,
        &RequestEnvelope {
            version: PROTOCOL_VERSION,
            id: 2,
            user_ctx: user_ctx.clone(),
            payload: Request::DeleteRegistryKey {
                hive: RegistryHive::Hkcu,
                view: RegistryView::Default,
                path: format!(r"Software\FastUninstallerTest\smoke_{child_pid}"),
                dry_run: true,
            },
        },
    )
    .expect("发送 DeleteRegistryKey(dry_run) 失败");
    let del_res: ResponseEnvelope = read_frame(&mut pipe).expect("读取 DeleteRegistryKey 结果失败");
    assert_eq!(del_res.id, 2);
    assert!(matches!(
        del_res.payload,
        Response::DeleteRegistryKeyResult {
            deleted: false,
            dry_run: true,
            ..
        }
    ));

    // 3. RunProcessAndWait 占位返回
    write_frame(
        &mut pipe,
        &RequestEnvelope {
            version: PROTOCOL_VERSION,
            id: 3,
            user_ctx: user_ctx.clone(),
            payload: Request::RunProcessAndWait {
                file: "dummy.exe".to_owned(),
                params: "/S".to_owned(),
                working_dir: None,
                timeout_ms: Some(1000),
            },
        },
    )
    .expect("发送 RunProcessAndWait 失败");
    let proc_res: ResponseEnvelope =
        read_frame(&mut pipe).expect("读取 RunProcessAndWait 结果失败");
    assert_eq!(proc_res.id, 3);
    assert!(matches!(
        proc_res.payload,
        Response::ProcessWaitResult {
            exit_code: 0,
            timed_out: false,
            ..
        }
    ));

    // 4. Shutdown -> Ack
    write_frame(
        &mut pipe,
        &RequestEnvelope {
            version: PROTOCOL_VERSION,
            id: 4,
            user_ctx,
            payload: Request::Shutdown,
        },
    )
    .expect("发送 Shutdown 失败");
    let ack: ResponseEnvelope = read_frame(&mut pipe).expect("读取 Shutdown Ack 失败");
    assert_eq!(ack.id, 4);
    assert_eq!(ack.payload, Response::Ack);

    drop(pipe);
    let status = child.wait().expect("等待 Worker 退出失败");
    assert!(status.success(), "Worker 退出码异常：{status:?}");
}

#[test]
fn elevated_worker_invalid_args_exits_without_window() {
    let exe = env!("CARGO_BIN_EXE_uninstaller");
    let output = Command::new(exe)
        .arg("--elevated-worker")
        .arg("--pipe=bad")
        .output()
        .expect("运行带非法参数的 Worker 失败");
    assert!(!output.status.success());
}
