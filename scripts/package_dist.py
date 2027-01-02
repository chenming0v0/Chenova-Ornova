# SPDX-License-Identifier: AGPL-3.0-only
"""云端收集指定平台真实产物、源码和构建元信息，任何缺失立即失败。"""
import argparse
import json
import os
from pathlib import Path
import shutil
import subprocess
import time
from archive_files import tar_gzip, zip_files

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
    source = args.source_dir / f"ornova-{VERSION}-source.tar.gz"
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
        "cargo_lock_bytes": (root / "Cargo.lock").stat().st_size,
        "built_at_unix": int(time.time()),
        "source_archive": source.name,
        "source_archive_bytes": source.stat().st_size,
        "source_attempt": source_info["run_attempt"],
        "ndk": "28.2.13676358" if "android" in args.target else None,
    }
    (output / "build-info.json").write_text(json.dumps(metadata, ensure_ascii=False, indent=2) + "\n", encoding="utf-8", newline="\n")
    upload = root / "release-upload"
    upload.mkdir(exist_ok=False)
    platform = {"x86_64-unknown-linux-gnu": "linux", "x86_64-pc-windows-msvc": "windows", "aarch64-linux-android": "android"}[args.target]
    packed = upload / f"ornova-{platform}-dist.{'zip' if windows else 'tar.gz'}"
    members = [(f"{output.name}/{p.name}", p) for p in output.iterdir() if p.is_file()]
    (zip_files if windows else tar_gzip)(packed, members)
    print(f"已归档 {len(members)} 个文件：{packed}，共 {packed.stat().st_size} 字节")


if __name__ == "__main__":
    main()
