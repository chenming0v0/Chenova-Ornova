# SPDX-License-Identifier: AGPL-3.0-only
"""云端启动两个独立 CLI 进程，验收真实 UDP 握手、消息与关闭。"""
import argparse
import json
import pathlib
import subprocess
import tempfile
import time


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--binary", required=True)
    arguments = parser.parse_args()
    binary = str(pathlib.Path(arguments.binary).resolve())
    with tempfile.TemporaryDirectory(prefix="ornova-smoke-") as directory:
        root = pathlib.Path(directory)
        host_key, client_key, invite = (root / name for name in ("host.pem", "client.pem", "peer.ornova-invite"))
        for key in (host_key, client_key):
            subprocess.run([binary, "identity", str(key)], check=True, capture_output=True, text=True, timeout=10)
        host = subprocess.Popen([binary, "listen", str(host_key), "127.0.0.1:0", str(invite)], stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, encoding="utf-8")
        try:
            limit = time.monotonic() + 10
            while not invite.exists() or invite.stat().st_size == 0:
                if host.poll() is not None or time.monotonic() >= limit:
                    raise RuntimeError("listener did not create invitation")
                time.sleep(0.05)
            message = "ornova-cloud-two-processes"
            client = subprocess.run([binary, "connect", str(client_key), str(invite), message], capture_output=True, text=True, encoding="utf-8", timeout=30)
            if client.returncode:
                raise RuntimeError(f"client failed: {client.stderr}")
            result = json.loads(client.stdout.strip())
            assert result["status"] == "echo" and result["message"] == message
            output, errors = host.communicate(timeout=10)
            if host.returncode:
                raise RuntimeError(f"listener failed: {errors}")
            events = [json.loads(line) for line in output.splitlines()]
            connected = next(item for item in events if item["status"] == "connected")
            assert connected["session_id"] == result["session_id"]
            assert any(item["status"] == "echo" and item["message"] == message for item in events)
            assert events[-1]["status"] == "closed"
            print(json.dumps({"case": "loopback-two-processes", "status": "passed", "authenticated_echoes": 1, "client_exit": client.returncode, "listener_exit": host.returncode}))
        finally:
            if host.poll() is None:
                host.terminate()
                try:
                    host.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    host.kill()
                    host.wait(timeout=5)


if __name__ == "__main__":
    main()
