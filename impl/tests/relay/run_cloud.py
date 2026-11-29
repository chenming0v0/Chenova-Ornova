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

CASES = [
    "turn_two_mtls_identities_bidirectional_stream_and_1400_media",
    "turn_rejects_insufficient_peer_mtu_and_fragmenting_relay",
    "turn_credentials_and_business_deadlines_fail_closed",
    "turn_cancellation_and_drop_release_allocation",
    "turn_wrong_peer_cannot_enter_quic_even_with_same_identity",
    "turn_refresh_survives_credential_window_without_extending_media",
    "turn_server_loss_closes_quic_and_bridge",
    "direct_media_regression_still_uses_native_udp",
]


def main():
    if (os.environ.get("GITHUB_ACTIONS") != "true"
            or os.environ.get("RUNNER_ENVIRONMENT") != "github-hosted"):
        raise SystemExit("仅允许GitHub托管runner运行")
    p = argparse.ArgumentParser()
    p.add_argument("--coturn", type=Path, required=True)
    p.add_argument("--output", type=Path, required=True)
    args = p.parse_args()
    args.coturn = args.coturn.resolve()
    root = Path(__file__).resolve().parents[3]
    args.output.mkdir(parents=True, exist_ok=True)
    report = {"result": "running", "scenarios": [], "media_presented": False,
              "run_id": os.environ["GITHUB_RUN_ID"], "sha": os.environ["GITHUB_SHA"],
              "coturn_sha256": hashlib.sha256(args.coturn.read_bytes()).hexdigest()}
    try:
        subprocess.run(["cargo", "test", "--locked", "-p", "ornova", "--test", "relay_turn", "--no-run"], cwd=root, check=True, timeout=900)
        for name in CASES:
            report["active"] = name
            (args.output / "results.json").write_text(json.dumps(report, indent=2) + "\n")
            with tempfile.TemporaryDirectory(prefix="relay87-") as directory:
                directory = Path(directory)
                password = secrets.token_hex(32)
                allocation_lifetime = 60 if name == "turn_refresh_survives_credential_window_without_extending_media" else 600
                config = directory / "turn.conf"
                config.write_text("\n".join([
                    "listening-ip=127.0.0.1", "relay-ip=127.0.0.1", "listening-port=34787",
                    "min-port=50000", "max-port=50127", "realm=ornova-test", "lt-cred-mech",
                    "user=relay87:" + password, "allow-loopback-peers", "no-multicast-peers",
                    "no-tls", "no-dtls", "no-tcp", "no-tcp-relay", "no-cli", "no-stdout-log",
                    "simple-log", "log-file=" + str(directory / "private-turn.log"),
                    "pidfile=" + str(directory / "turn.pid"),
                    "max-allocate-lifetime=" + str(allocation_lifetime), "",
                ]))
                config.chmod(0o600)
                process = subprocess.Popen([str(args.coturn), "-c", str(config)], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
                try:
                    time.sleep(0.5)
                    assert process.poll() is None, "独立coturn启动失败"
                    env = os.environ.copy()
                    env.update(ORNOVA_TEST_TURN="127.0.0.1:34787", ORNOVA_TEST_TURN_PASSWORD=password, ORNOVA_TEST_TURN_PID=str(process.pid))
                    log = args.output / (name + ".log")
                    with log.open("w") as stream:
                        subprocess.run(["cargo", "test", "--locked", "-p", "ornova", "--test", "relay_turn", name,
                                        "--", "--exact", "--nocapture", "--test-threads=1"], cwd=root, env=env,
                                       stdout=stream, stderr=subprocess.STDOUT, check=True, timeout=390)
                    text = log.read_text()
                    assert re.search(r"test result: ok\. 1 passed; 0 failed; 0 ignored;", text), "必须真实执行指定用例"
                    assert password not in text
                    report["scenarios"].append({"name": name, "result": "passed"})
                finally:
                    process.terminate()
                    try:
                        process.wait(timeout=5)
                    except subprocess.TimeoutExpired:
                        process.kill()
                        process.wait(timeout=5)
        report["result"] = "passed"
        report.pop("active", None)
    except BaseException:
        report["result"] = "failed"
        raise
    finally:
        (args.output / "results.json").write_text(json.dumps(report, indent=2) + "\n")


if __name__ == "__main__":
    main()
