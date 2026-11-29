# SPDX-License-Identifier: AGPL-3.0-only
"""云端收集指定平台真实产物、源码和构建元信息，任何缺失立即失败。"""
import argparse
import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import tarfile
import time

VERSION = "0.1.0-control2.1"


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--target", required=True)
    args = parser.parse_args()
    root = Path(__file__).resolve().parents[1]
    output = root / "dist" / f"ornova-{VERSION}-{args.target}"
    output.mkdir(parents=True, exist_ok=False)
    release = root / "target" / args.target / "release"
    windows = "windows" in args.target
    files = [release / "libornova.rlib", release / ("ornova.lib" if windows else "libornova.a"), release / ("ornova.exe" if windows else "ornova")]
    # MSVC 的 rlib 文件仍使用 lib 前缀；静态库使用 ornova.lib。
    for source in files:
        if not source.is_file() or source.stat().st_size == 0:
            raise RuntimeError(f"missing artifact: {source}")
        shutil.copy2(source, output / source.name)
    for name in ("LICENSE", "NOTICE", "README.md", "CHANGELOG.md", "Cargo.lock"):
        shutil.copy2(root / name, output / name)
    tracked = subprocess.check_output(["git", "ls-files", "-z"], cwd=root).decode().split("\0")
    archive = output / f"ornova-{VERSION}-source.tar.gz"
    names = sorted(set(name for name in tracked if name) | {"Cargo.lock"})
    prefix = f"ornova-{VERSION}"
    with tarfile.open(archive, "w:gz") as tar:
        for name in names:
            path = root / name
            if path.is_file():
                tar.add(path, arcname=f"{prefix}/{name}", recursive=False)
        vendor = root / "vendor"
        config = root / "vendor-config.toml"
        if not vendor.is_dir() or not any(vendor.iterdir()) or not config.is_file():
            raise RuntimeError("missing vendored dependencies or configuration")
        tar.add(vendor, arcname=f"{prefix}/vendor")
        tar.add(config, arcname=f"{prefix}/.cargo/config.toml")
    metadata = {
        "version": VERSION,
        "protocol": "ornova/0.2",
        "transport": "quic-v1",
        "transport_profile": "quic-v1-x509/1",
        "target": args.target,
        "commit": os.environ["GITHUB_SHA"],
        "run_id": os.environ["GITHUB_RUN_ID"],
        "run_attempt": os.environ["GITHUB_RUN_ATTEMPT"],
        "rustc": subprocess.check_output(["rustc", "--version"], text=True).strip(),
        "cargo_lock_sha256": hashlib.sha256((root / "Cargo.lock").read_bytes()).hexdigest(),
        "built_at_unix": int(time.time()),
        "ndk": "28.2.13676358" if "android" in args.target else None,
    }
    (output / "build-info.json").write_text(json.dumps(metadata, ensure_ascii=False, indent=2) + "\n", encoding="utf-8", newline="\n")
    checksums = []
    for file in sorted(output.iterdir()):
        if file.is_file():
            checksums.append(f"{hashlib.sha256(file.read_bytes()).hexdigest()}  {file.name}\n")
    (output / "SHA256SUMS").write_text("".join(checksums), encoding="utf-8", newline="\n")
    print(f"Packaged {len(checksums)} files: {output}")


if __name__ == "__main__":
    main()
