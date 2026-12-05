# SPDX-License-Identifier: AGPL-3.0-only
"""在唯一云端 job 生成对应源码，三个平台消费完全相同的字节。"""
import json
import os
from pathlib import Path
import subprocess
from archive_files import digest, tar_gzip, verify_members

VERSION = "0.1.0-control2.1"


def main():
    if os.environ.get("GITHUB_ACTIONS") != "true":
        raise SystemExit("正式源码包只在 GitHub Actions 生成。")
    root = Path(__file__).resolve().parents[1]
    vendor = root / "vendor"
    config = root / "vendor-config.toml"
    if not vendor.is_dir() or not any(vendor.iterdir()) or not config.is_file():
        raise ValueError("缺少固定依赖源码或离线配置")
    names = set(filter(None, subprocess.check_output(["git", "ls-files", "-z"], cwd=root).decode().split("\0"))) | {"Cargo.lock"}
    prefix = f"ornova-{VERSION}"
    members = [(f"{prefix}/{name}", root / name) for name in names if name != ".cargo/config.toml"]
    members += [(f"{prefix}/{p.relative_to(root).as_posix()}", p) for p in vendor.rglob("*") if p.is_file()]
    members.append((f"{prefix}/.cargo/config.toml", config))
    output = root / "source-dist"
    output.mkdir(exist_ok=False)
    archive = output / f"ornova-{VERSION}-source.tar.gz"
    tar_gzip(archive, members)
    verify_members(archive, {name: digest(path) for name, path in members})
    info = {"commit": os.environ["GITHUB_SHA"], "run_id": os.environ["GITHUB_RUN_ID"],
            "run_attempt": int(os.environ["GITHUB_RUN_ATTEMPT"]), "archive": archive.name,
            "sha256": digest(archive), "cargo_lock_sha256": digest(root / "Cargo.lock")}
    (output / "source-info.json").write_text(json.dumps(info, indent=2) + "\n", encoding="utf-8", newline="\n")
    (output / "SHA256SUMS").write_text("".join(f"{digest(p)}  {p.name}\n" for p in (archive, output / "source-info.json")), encoding="utf-8", newline="\n")
    print(f"已核验并归档 {len(members)} 个源码成员。")


if __name__ == "__main__":
    main()
