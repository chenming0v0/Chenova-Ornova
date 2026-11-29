# SPDX-License-Identifier: AGPL-3.0-only
"""静态核对标准传输边界；--lock 用于云端验证准确依赖版本。"""
import ast
from pathlib import Path
import sys
import tomllib

ROOT = Path(__file__).resolve().parents[1]
DELETED = ["crypto", "handshake", "handshake_tests", "replay", "wire", "punch"]
VERSIONS = {"quinn": "0.11.12", "quinn-proto": "0.11.19", "quinn-udp": "0.5.16",
            "rustls": "0.23.46", "rustls-webpki": "0.103.17", "ring": "0.17.14",
            "rcgen": "0.14.10", "tokio": "1.54.1", "serde": "1.0.229", "serde_json": "1.0.154"}


def main():
    for name in DELETED:
        assert not (ROOT / "impl/src" / f"{name}.rs").exists(), name
    for directory in ["impl", "scripts"]:
        for path in (ROOT / directory).rglob("*"):
            if not path.is_file() or path.suffix not in {".rs", ".py", ".toml"}:
                continue
            data = path.read_bytes()
            assert b"\r" not in data, path
            source = data.decode("utf-8")
            if path.suffix == ".py":
                ast.parse(source, filename=str(path))
            if path.suffix == ".toml":
                tomllib.loads(source)
            if path.suffix == ".rs":
                for token in ["ornova/h1", "ornova/h2", "ornova/transcript", "CipherState", "SessionKeys",
                              "ReplayWindow", "FinishCache", "PROBE_ACK", "ServerCertVerified::assertion()",
                              "impl ServerCertVerifier", "impl ClientCertVerifier", "into_0rtt", "export_keying_material"]:
                    assert token not in source, (path, token)
    dependencies = tomllib.loads((ROOT / "impl/Cargo.toml").read_text())["dependencies"]
    for name in ["chacha20poly1305", "hkdf", "hmac", "x25519-dalek"]:
        assert name not in dependencies, name
    tls = (ROOT / "impl/src/transport/tls.rs").read_text(encoding="utf-8")
    for setting in ["enable_early_data = false", "Resumption::disabled()", "max_early_data_size = 0",
                    "send_tls13_tickets = 0", "with_protocol_versions(&[&rustls::version::TLS13])"]:
        assert setting in tls, setting
    if "--lock" in sys.argv:
        packages = tomllib.loads((ROOT / "Cargo.lock").read_text())["package"]
        for name, version in VERSIONS.items():
            assert [p["version"] for p in packages if p["name"] == name] == [version], name
    print("标准传输静态边界检查通过" + ("，云端 lock 版本一致" if "--lock" in sys.argv else ""))


if __name__ == "__main__":
    main()
