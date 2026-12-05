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
from archive_files import digest, tar_gzip, zip_files, verify_members

VERSION = "0.1.0-control2.1"


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--target", required=True)
    parser.add_argument("--source-dir", type=Path, default=Path("build/source-input"))
    args = parser.parse_args()
    if os.environ.get("GITHUB_ACTIONS") != "true":
        raise SystemExit("正式发行包只在 GitHub Actions 生成。")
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
    source_info = json.loads((args.source_dir / "source-info.json").read_text(encoding="utf-8"))
    for field, env in (("commit", "GITHUB_SHA"), ("run_id", "GITHUB_RUN_ID"), ("run_attempt", "GITHUB_RUN_ATTEMPT")):
        if str(source_info[field]) != os.environ[env]:
            raise ValueError("源码包不属于当前提交或构建 attempt")
    source = args.source_dir / f"ornova-{VERSION}-source.tar.gz"
    if digest(source) != source_info["sha256"] or digest(root / "Cargo.lock") != source_info["cargo_lock_sha256"]:
        raise ValueError("源码包或依赖锁哈希不一致")
    archive = output / source.name
    shutil.copyfile(source, archive)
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
        "source_archive": source.name,
        "source_archive_sha256": source_info["sha256"],
        "ndk": "28.2.13676358" if "android" in args.target else None,
    }
    (output / "build-info.json").write_text(json.dumps(metadata, ensure_ascii=False, indent=2) + "\n", encoding="utf-8", newline="\n")
    checksums = []
    for file in sorted(output.iterdir()):
        if file.is_file():
            checksums.append(f"{hashlib.sha256(file.read_bytes()).hexdigest()}  {file.name}\n")
    (output / "SHA256SUMS").write_text("".join(checksums), encoding="utf-8", newline="\n")
    upload = root / "release-upload"
    upload.mkdir(exist_ok=False)
    platform = {"x86_64-unknown-linux-gnu": "linux", "x86_64-pc-windows-msvc": "windows", "aarch64-linux-android": "android"}[args.target]
    packed = upload / f"ornova-{platform}-dist.{"zip" if windows else "tar.gz"}"
    members = [(f"{output.name}/{p.name}", p) for p in output.iterdir() if p.is_file()]
    (zip_files if windows else tar_gzip)(packed, members)
    verify_members(packed, {name: digest(path) for name, path in members})
    shutil.copyfile(source, upload / source.name)
    assets = sorted(upload.iterdir())
    (upload / "SHA256SUMS").write_text("".join(f"{digest(p)}  {p.name}\n" for p in assets), encoding="utf-8", newline="\n")
    print(f"Packaged {len(checksums)} files and verified complete platform archive: {packed}")


if __name__ == "__main__":
    main()
