// SPDX-License-Identifier: AGPL-3.0-only
use super::support::{pair, WAIT};
use ornova::{Error, MediaSession};
use std::{
    fs, io,
    process::Command,
    thread,
    time::{Duration, Instant},
};

const LOSS_BUDGET: Duration = Duration::from_secs(75);
const EXIT_BUDGET: Duration = Duration::from_secs(5);

fn stop_server(pid: u32, started: Instant) -> &'static str {
    assert!(Command::new("kill")
        .args(["-TERM", &pid.to_string()])
        .status()
        .unwrap()
        .success());
    loop {
        // coturn 是 Python runner 的子进程；尚未被父进程回收的 Z 状态也已释放 socket。
        let state = match fs::read_to_string(format!("/proc/{pid}/stat")) {
            Ok(stat) => match stat.rsplit_once(')').unwrap().1.split_whitespace().next() {
                Some("Z") => "Z",
                Some("X") => "X",
                _ => "running",
            },
            Err(error) if error.kind() == io::ErrorKind::NotFound => "absent",
            Err(error) => panic!("读取 coturn 退出状态失败: {error}"),
        };
        if state != "running" {
            return state;
        }
        assert!(started.elapsed() < EXIT_BUDGET, "SIGTERM 后 coturn 未退出");
        thread::sleep(Duration::from_millis(10));
    }
}

fn loss_probe(session: &MediaSession) -> &'static str {
    match session.send_datagram(b"turn-loss-probe") {
        Ok(()) => "queued",
        Err(Error::Cancelled | Error::Closed) if session.cancel_handle().is_cancelled() => {
            "already_cancelled"
        }
        Err(error) => panic!("提交断线探测失败: {error:?}"),
    }
}

pub fn server_loss_closes_quic_and_bridge() {
    // 业务租约覆盖准备及断线观察阶段，避免靠租约到期掩盖网络关闭失败。
    let (mut h, mut c, _) = pair(180);
    let host = h.media().unwrap();
    let client = c.media().unwrap();
    let mut at_host = host.take_datagrams().unwrap();
    let mut at_client = client.take_datagrams().unwrap();
    client.send_datagram(b"before-loss-client").unwrap();
    assert_eq!(at_host.read_datagram(WAIT).unwrap(), b"before-loss-client");
    host.send_datagram(b"before-loss-host").unwrap();
    assert_eq!(at_client.read_datagram(WAIT).unwrap(), b"before-loss-host");
    assert!(!h.cancel_handle().is_cancelled() && !c.cancel_handle().is_cancelled());

    let pid: u32 = std::env::var("ORNOVA_TEST_TURN_PID")
        .unwrap()
        .parse()
        .unwrap();
    assert!(pid > 1);
    let started = Instant::now();
    let process_state = stop_server(pid, started);
    let exit_ms = started.elapsed().as_millis();
    println!("\nturn_loss_server_exit pid={pid} state={process_state} elapsed_ms={exit_ms}");

    // Quinn 允许接收后的首次 ack-eliciting 发送重置 idle 计时。立即提交双向
    // DATAGRAM，并每秒继续发送，覆盖退出时缓冲区最后一个 ACK 的交错。
    // 这样不必等第 15 秒 keepalive 才开始最后 60 秒等待；成功仅表示入队。
    // 整个场景仍使用原来的 75 秒预算，不重试场景或延长等待。
    let host_probe = loss_probe(&host);
    let client_probe = loss_probe(&client);
    let probes_ms = started.elapsed().as_millis();
    let mut host_cancel_ms = None;
    let mut client_cancel_ms = None;
    let mut next_probe = started.elapsed() + Duration::from_secs(1);
    let mut host_probes = 1;
    let mut client_probes = 1;
    loop {
        let elapsed = started.elapsed();
        if h.cancel_handle().is_cancelled() && host_cancel_ms.is_none() {
            host_cancel_ms = Some(elapsed.as_millis());
        }
        if c.cancel_handle().is_cancelled() && client_cancel_ms.is_none() {
            client_cancel_ms = Some(elapsed.as_millis());
        }
        if (host_cancel_ms.is_some() && client_cancel_ms.is_some()) || elapsed >= LOSS_BUDGET {
            break;
        }
        if elapsed >= next_probe {
            if host_cancel_ms.is_none() {
                loss_probe(&host);
                host_probes += 1;
            }
            if client_cancel_ms.is_none() {
                loss_probe(&client);
                client_probes += 1;
            }
            next_probe = started.elapsed() + Duration::from_secs(1);
        }
        thread::sleep(Duration::from_millis(20));
    }
    let host_closed = host.is_closed();
    let client_closed = client.is_closed();
    // 仅在已取消时检查后续拒绝，避免用 API 调用的副作用造成超时用例假通过。
    let host_rejected = host_cancel_ms.is_some()
        && matches!(host.send_datagram(b"after-loss"), Err(Error::Cancelled));
    let client_rejected = client_cancel_ms.is_some()
        && matches!(client.send_datagram(b"after-loss"), Err(Error::Cancelled));
    let passed = host_cancel_ms.is_some_and(|ms| ms < LOSS_BUDGET.as_millis())
        && client_cancel_ms.is_some_and(|ms| ms < LOSS_BUDGET.as_millis())
        && host_closed
        && client_closed
        && host_rejected
        && client_rejected;
    let evidence = serde_json::json!({
        "schema": "ornova-turn-loss-v1",
        "run_sha": std::env::var("GITHUB_SHA").unwrap(),
        "result": if passed { "passed" } else { "failed" },
        "pid": pid,
        "signal": "SIGTERM",
        "process_state_after_signal": process_state,
        "process_exit_ms": exit_ms,
        "budget_ms": LOSS_BUDGET.as_millis(),
        "probes_submitted_ms": probes_ms,
        "host_probe": host_probe,
        "client_probe": client_probe,
        "host_probe_submissions": host_probes,
        "client_probe_submissions": client_probes,
        "host_cancel_ms": host_cancel_ms,
        "client_cancel_ms": client_cancel_ms,
        "host_media_closed": host_closed,
        "client_media_closed": client_closed,
        "host_send_rejected": host_rejected,
        "client_send_rejected": client_rejected,
    });
    println!("\nturn_loss_evidence={evidence}");
    assert!(passed, "TURN 退出后的关闭状态不满足 75 秒预算: {evidence}");
    h.close().unwrap();
    c.close().unwrap();
}
