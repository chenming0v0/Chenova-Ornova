# SPDX-License-Identifier: AGPL-3.0-only
"""仅GitHub托管Linux：固定独立coturn与真实Ornova QUIC互通。"""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import secrets
import subprocess
import tempfile
import time

BOUNDARY_CASE = "turn_relay_socket_boundary_1452_1453_bidirectional"
LOSS_CASE = "turn_server_loss_closes_quic_and_bridge"
CASES = [
    "turn_two_mtls_identities_bidirectional_stream_and_1400_media",
    BOUNDARY_CASE,
    "turn_rejects_insufficient_peer_mtu_and_fragmenting_relay",
    "turn_credentials_and_business_deadlines_fail_closed",
    "turn_cancellation_and_drop_release_allocation",
    "turn_wrong_peer_cannot_enter_quic_even_with_same_identity",
    "turn_allocation_permission_channel_refresh_keeps_media_lease_independent",
    LOSS_CASE,
    "direct_media_regression_still_uses_native_udp",
]


def sha256_file(path):
    digest = hashlib.sha256()
    with Path(path).open("rb") as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


REDACTION_MARKER = b"[REDACTED]"


def _require_secret_absent(data, secret):
    if not secret:
        raise ValueError("redaction secret must be non-empty")
    if secret in data:
        raise ValueError("secret remains after log redaction")


def redact_log_file(source, destination, secret, log_kind, unavailable_message):
    source = Path(source)
    destination = Path(destination)
    if not secret:
        raise ValueError("redaction secret must be non-empty")
    source_present = source.is_file()
    original = source.read_bytes() if source_present else unavailable_message
    matches = original.count(secret)
    redacted = original.replace(secret, REDACTION_MARKER)
    _require_secret_absent(redacted, secret)

    staged = None
    try:
        with tempfile.NamedTemporaryFile(
            mode="wb", prefix=".redacted-", dir=destination.parent, delete=False
        ) as stream:
            staged = Path(stream.name)
            stream.write(redacted)
            stream.flush()
            os.fsync(stream.fileno())
        written = staged.read_bytes()
        _require_secret_absent(written, secret)
        if written != redacted:
            raise OSError("staged redacted log differs from verified content")
        os.replace(staged, destination)
        staged = None
        verified = destination.read_bytes()
        _require_secret_absent(verified, secret)
        if verified != redacted:
            raise OSError("stored redacted log differs from verified content")
        return {
            "schema": f"ornova-{log_kind}-log-redaction-v1",
            "status": "verified",
            "redacted": True,
            "source_present": source_present,
            "matches_before_redaction": matches,
            "replacement_count": matches,
            "secret_fingerprint_sha256": hashlib.sha256(secret).hexdigest(),
            "secret_absent_after_readback": True,
            "redacted_log_sha256": hashlib.sha256(verified).hexdigest(),
        }
    finally:
        if staged is not None:
            try:
                staged.unlink()
            except OSError:
                pass


def _failed_redaction_metadata(secret, log_kind):
    return {
        "schema": f"ornova-{log_kind}-log-redaction-v1",
        "status": "failed",
        "redacted": False,
        "source_present": False,
        "matches_before_redaction": None,
        "replacement_count": None,
        "secret_fingerprint_sha256": hashlib.sha256(secret).hexdigest(),
        "secret_absent_after_readback": False,
        "redacted_log_sha256": None,
        "failure": "redaction_or_readback_failed",
    }


def _json_evidence_line(text, prefix):
    lines = [line[len(prefix):] for line in text.splitlines() if line.startswith(prefix)]
    assert len(lines) == 1, f"{prefix} 必须恰好出现一次"
    return json.loads(lines[0])


def _valid_relay_address(value):
    match = re.fullmatch(r"127\.0\.0\.1:(\d{1,5})", value) if isinstance(value, str) else None
    return match is not None and 50000 <= int(match.group(1)) <= 50127


def parse_quic_session_evidence(text, run_sha):
    evidence = _json_evidence_line(text, "relay_quic_session_evidence=")
    assert evidence["schema"] == "ornova-relay-quic-session-v1"
    assert evidence["result"] == "passed"
    assert evidence["run_sha"] == run_sha
    maximum = evidence["max_application_datagram_bytes"]
    assert type(maximum) is int and maximum == 1414
    assert evidence["rejected_application_datagram_bytes"] == 1415
    assert len(evidence["directions"]) == 2
    directions = {item["name"]: item for item in evidence["directions"]}
    assert len(directions) == 2
    assert set(directions) == {"client_to_host", "host_to_client"}
    for name, item in directions.items():
        assert item["sender_identity"] != item["receiver_identity"], name
        assert re.fullmatch(r"[0-9a-f]{16}", item["sender_identity"]), name
        assert re.fullmatch(r"[0-9a-f]{16}", item["receiver_identity"]), name
        for field in ("sender_relay_address", "relay_peer_address", "receiver_relay_address"):
            assert _valid_relay_address(item[field]), (name, field)
        assert item["receiver_relay_address"] == item["relay_peer_address"], name
        assert item["sender_relay_address"] != item["relay_peer_address"], name
        assert item["accepted_application_bytes"] == maximum, name
        assert item["received_application_bytes"] == maximum, name
        assert item["rejected_application_bytes"] == maximum + 1, name
        assert item["rejection"] == "DatagramTooLarge", name
    return evidence


def parse_socket_boundary_evidence(text, run_sha):
    evidence = _json_evidence_line(text, "relay_socket_boundary_evidence=")
    assert evidence["schema"] == "ornova-relay-socket-boundary-v1"
    assert evidence["result"] == "passed"
    assert evidence["run_sha"] == run_sha
    assert evidence["observation_source"] == (
        "AsyncUdpSocket::try_send(Transmit.contents) and poll_recv(RecvMeta.len)"
    )
    assert evidence["probe_semantics"] == (
        "opaque UDP payload bytes at the relay adapter boundary; "
        "not a Quinn-encrypted packet capture"
    )
    assert evidence["outer_udp_payload_limit_bytes"] == 1452
    assert len(evidence["directions"]) == 2
    directions = {item["name"]: item for item in evidence["directions"]}
    assert len(directions) == 2
    assert set(directions) == {"a_to_b", "b_to_a"}
    markers = {"a_to_b": 0xA1, "b_to_a": 0xB2}
    for name, item in directions.items():
        for field in (
            "sender_relay_address", "relay_peer_address",
            "receiver_relay_address", "observed_peer_address",
        ):
            assert _valid_relay_address(item[field]), (name, field)
        assert item["receiver_relay_address"] == item["relay_peer_address"], name
        assert item["sender_relay_address"] != item["relay_peer_address"], name
        assert item["observed_peer_address"] == item["sender_relay_address"], name
        marker = markers[name]
        accepted_sha = hashlib.sha256(bytes([marker]) * 1452).hexdigest()
        rejected_sha = hashlib.sha256(bytes([marker + 1]) * 1453).hexdigest()
        assert item["transmit_contents_len_bytes"] == 1452, name
        assert item["recv_meta_len_bytes"] == 1452, name
        assert item["received_payload_sha256"] == accepted_sha, name
        assert item["received_payload_matches"] is True, name
        assert item["rejected_transmit_contents_len_bytes"] == 1453, name
        assert item["adapter_rejection_kind"] == "InvalidInput", name
        assert item["rejected_payload_sha256"] == rejected_sha, name
        assert item["rejected_datagram_received"] is False, name
        assert type(item["no_datagram_wait_ms"]) is int
        assert item["no_datagram_wait_ms"] >= 100, name
    return evidence


def parse_boundary_evidence(text, run_sha):
    quic = parse_quic_session_evidence(text, run_sha)
    socket = parse_socket_boundary_evidence(text, run_sha)
    return {
        "schema": "ornova-relay-boundary-v2",
        "run_sha": run_sha,
        "result": "passed",
        "outer_udp_payload_limit_bytes": 1452,
        "observed_outer_udp_payload_bytes_by_direction": {
            item["name"]: item["recv_meta_len_bytes"] for item in socket["directions"]
        },
        "rejected_adapter_input_bytes_by_direction": {
            item["name"]: item["rejected_transmit_contents_len_bytes"]
            for item in socket["directions"]
        },
        "observation_source": socket["observation_source"],
        "probe_semantics": socket["probe_semantics"],
        "socket_probe": socket,
        "quic_session": quic,
    }


def parse_loss_evidence(text, run_sha, pid):
    evidence = _json_evidence_line(text, "turn_loss_evidence=")
    assert evidence["schema"] == "ornova-turn-loss-v1"
    assert evidence["run_sha"] == run_sha
    assert evidence["result"] == "passed"
    assert evidence["pid"] == pid
    assert evidence["signal"] == "SIGTERM"
    assert evidence["process_state_after_signal"] in {"Z", "X", "absent"}
    assert evidence["budget_ms"] == 75_000
    exit_ms = evidence["process_exit_ms"]
    probes_ms = evidence["probes_submitted_ms"]
    assert type(exit_ms) is int and 0 <= exit_ms < 5_000
    assert type(probes_ms) is int and exit_ms <= probes_ms < 75_000
    for side in ("host", "client"):
        assert evidence[f"{side}_probe"] in {"queued", "already_cancelled"}
        submissions = evidence[f"{side}_probe_submissions"]
        assert type(submissions) is int and submissions >= 1
        cancelled_ms = evidence[f"{side}_cancel_ms"]
        assert type(cancelled_ms) is int and probes_ms <= cancelled_ms < 75_000
        assert evidence[f"{side}_media_closed"] is True
        assert evidence[f"{side}_send_rejected"] is True
    return evidence


def cleanup_coturn(process, scenario):
    # 先记录真实退出状态，再做兜底清理；不能把 cleanup 的 kill 当作场景已断线。
    state = {"pid": process.pid, "returncode_before_cleanup": process.poll(),
             "cleanup_sigterm_sent": False, "cleanup_sigkill_sent": False}
    scenario["coturn_process"] = state
    if state["returncode_before_cleanup"] is None:
        state["cleanup_sigterm_sent"] = True
        process.terminate()
        try:
            process.wait(timeout=5)
        except subprocess.TimeoutExpired:
            state["cleanup_sigkill_sent"] = True
            process.kill()
            process.wait(timeout=5)
    state["returncode_after_cleanup"] = process.returncode


def main():
    if (os.environ.get("GITHUB_ACTIONS") != "true"
            or os.environ.get("RUNNER_ENVIRONMENT") != "github-hosted"):
        raise SystemExit("仅允许GitHub托管runner运行")
    host_network_namespace = os.environ.get("ORNOVA_HOST_NETNS")
    network_namespace = os.readlink("/proc/self/ns/net")
    if (os.environ.get("ORNOVA_TEST_ISOLATED_NET") != "1"
            or not host_network_namespace
            or network_namespace == host_network_namespace):
        raise SystemExit("必须在与runner网络隔离的命名空间中运行")
    p = argparse.ArgumentParser()
    p.add_argument("--coturn", type=Path, required=True)
    p.add_argument("--output", type=Path, required=True)
    args = p.parse_args()
    args.coturn = args.coturn.resolve()
    root = Path(__file__).resolve().parents[3]
    args.output.mkdir(parents=True, exist_ok=True)
    report = {"result": "running", "scenarios": [], "media_presented": False,
              "run_id": os.environ["GITHUB_RUN_ID"],
              "run_attempt": int(os.environ["GITHUB_RUN_ATTEMPT"]),
              "sha": os.environ["GITHUB_SHA"], "isolated_network": True,
              "network_namespace": network_namespace,
              "host_network_namespace": host_network_namespace,
              "turn_test_sha256": sha256_file(root / "impl/tests/relay/turn.rs"),
              "turn_loss_source_sha256": sha256_file(root / "impl/tests/relay/loss.rs"),
              "relay_socket_source_sha256": sha256_file(
                  root / "impl/src/transport/relay/queue.rs"
              ),
              "cargo_lock_sha256": sha256_file(root / "Cargo.lock"),
              "runner_sha256": sha256_file(Path(__file__)),
              "coturn_source": {
                  "version": os.environ["ORNOVA_COTURN_SOURCE_VERSION"],
                  "commit": os.environ["ORNOVA_COTURN_SOURCE_COMMIT"],
                  "url": os.environ["ORNOVA_COTURN_SOURCE_URL"],
                  "archive_sha256": os.environ["ORNOVA_COTURN_SOURCE_ARCHIVE_SHA256"],
              },
              "coturn_sha256": hashlib.sha256(args.coturn.read_bytes()).hexdigest()}
    try:
        subprocess.run(["cargo", "test", "--locked", "-p", "ornova", "--test", "relay_turn", "--no-run"], cwd=root, check=True, timeout=900)
        for name in CASES:
            report["active"] = name
            scenario = {"name": name, "result": "running"}
            report["scenarios"].append(scenario)
            (args.output / "results.json").write_text(json.dumps(report, indent=2) + "\n")
            with tempfile.TemporaryDirectory(prefix="relay87-") as directory:
                directory = Path(directory)
                password = secrets.token_hex(32)
                refresh_case = name == "turn_allocation_permission_channel_refresh_keeps_media_lease_independent"
                lifetime_options = (
                    [
                        "max-allocate-lifetime=60",
                        "permission-lifetime=125",
                        "channel-lifetime=330",
                    ]
                    if refresh_case
                    else ["max-allocate-lifetime=600"]
                )
                config = directory / "turn.conf"
                config.write_text("\n".join([
                    "listening-ip=127.0.0.1", "relay-ip=127.0.0.1", "listening-port=34787",
                    "min-port=50000", "max-port=50127", "realm=ornova-test", "lt-cred-mech",
                    "user=relay87:" + password, "allow-loopback-peers", "no-multicast-peers",
                    "no-tls", "no-dtls", "no-tcp", "no-tcp-relay", "no-cli", "no-stdout-log",
                    "simple-log", "log-file=" + str(directory / "private-turn.log"),
                    "pidfile=" + str(directory / "turn.pid"),
                    *lifetime_options, "",
                ]))
                config.chmod(0o600)
                coturn_log = args.output / (name + ".coturn.log")
                scenario_log = args.output / (name + ".log")
                private_scenario_log = directory / "scenario.log"
                coturn_log.write_bytes(b"coturn did not produce a log before startup\n")
                scenario_log.write_bytes(b"scenario test did not produce a log before startup\n")
                process = None
                redaction_failed = False
                try:
                    process = subprocess.Popen(
                        [str(args.coturn), "-c", str(config)],
                        stdout=subprocess.DEVNULL,
                        stderr=subprocess.DEVNULL,
                    )
                    time.sleep(0.5)
                    assert process.poll() is None, "独立coturn启动失败"
                    env = os.environ.copy()
                    env.update(ORNOVA_TEST_TURN="127.0.0.1:34787", ORNOVA_TEST_TURN_PASSWORD=password, ORNOVA_TEST_TURN_PID=str(process.pid))
                    with private_scenario_log.open("w", encoding="utf-8") as stream:
                        subprocess.run(
                            [
                                "cargo", "test", "--locked", "-p", "ornova", "--test",
                                "relay_turn", name, "--", "--exact", "--nocapture",
                                "--test-threads=1",
                            ],
                            cwd=root,
                            env=env,
                            stdout=stream,
                            stderr=subprocess.STDOUT,
                            check=True,
                            timeout=390,
                        )
                        if name == BOUNDARY_CASE:
                            subprocess.run(
                                [
                                    "cargo", "test", "--locked", "-p", "ornova", "--lib",
                                    "transport::relay::queue::tests::hosted_turn_socket_boundary_probe",
                                    "--", "--exact", "--ignored", "--nocapture",
                                    "--test-threads=1",
                                ],
                                cwd=root,
                                env=env,
                                stdout=stream,
                                stderr=subprocess.STDOUT,
                                check=True,
                                timeout=390,
                            )
                    text = private_scenario_log.read_text(encoding="utf-8")
                    expected_passed_tests = 2 if name == BOUNDARY_CASE else 1
                    passed_tests = re.findall(
                        r"test result: ok\. 1 passed; 0 failed; 0 ignored;", text
                    )
                    assert len(passed_tests) == expected_passed_tests, (
                        "必须真实执行指定场景及其 adapter probe"
                    )
                    assert password not in text
                    if name == BOUNDARY_CASE:
                        scenario["boundary_evidence"] = parse_boundary_evidence(
                            text, report["sha"]
                        )
                    if name == LOSS_CASE:
                        scenario["loss_evidence"] = parse_loss_evidence(
                            text, report["sha"], process.pid
                        )
                        assert process.poll() == 0, "SIGTERM 场景结束前 coturn 必须正常退出"
                    scenario["result"] = "passed"
                except BaseException:
                    scenario["result"] = "failed"
                    raise
                finally:
                    try:
                        if process is not None:
                            cleanup_coturn(process, scenario)
                    finally:
                        private_log = directory / "private-turn.log"
                        for field, source, destination, log_kind, fallback in (
                            (
                                "coturn_log_redaction",
                                private_log,
                                coturn_log,
                                "coturn",
                                b"coturn log unavailable before redaction\n",
                            ),
                            (
                                "scenario_log_redaction",
                                private_scenario_log,
                                scenario_log,
                                "scenario",
                                b"scenario test log unavailable before redaction\n",
                            ),
                        ):
                            try:
                                scenario[field] = redact_log_file(
                                    source, destination, password.encode("ascii"),
                                    log_kind, fallback,
                                )
                            except Exception:
                                scenario[field] = _failed_redaction_metadata(
                                    password.encode("ascii"), log_kind
                                )
                                scenario["result"] = "failed"
                                redaction_failed = True
                if redaction_failed:
                    raise RuntimeError("scenario log redaction or read-back verification failed")
        report["result"] = "passed"
        report.pop("active", None)
    except BaseException:
        report["result"] = "failed"
        raise
    finally:
        (args.output / "results.json").write_text(json.dumps(report, indent=2) + "\n")


if __name__ == "__main__":
    main()
