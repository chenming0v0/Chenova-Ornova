# SPDX-License-Identifier: AGPL-3.0-only
"""保留文件内容与执行位，按固定元信息生成可重复的源码归档。"""
import gzip
import hashlib
import io
from pathlib import PurePosixPath
import tarfile
import zipfile


def digest(path):
    with path.open("rb") as source:
        return hashlib.file_digest(source, "sha256").hexdigest()


def tar_gzip(destination, members):
    with destination.open("wb") as raw, gzip.GzipFile(filename="", mode="wb", fileobj=raw, mtime=0) as compressed:
        with tarfile.open(fileobj=compressed, mode="w", format=tarfile.PAX_FORMAT) as archive:
            for name, path in sorted(members):
                relative = PurePosixPath(name)
                if relative.is_absolute() or ".." in relative.parts or path.is_symlink() or not path.is_file():
                    raise ValueError(f"归档成员无效：{name}")
                data = path.read_bytes()
                entry = tarfile.TarInfo(relative.as_posix())
                entry.size = len(data)
                entry.mode = 0o755 if path.stat().st_mode & 0o111 else 0o644
                entry.mtime = 0
                archive.addfile(entry, io.BytesIO(data))


def zip_files(destination, members):
    with zipfile.ZipFile(destination, "w", zipfile.ZIP_DEFLATED) as archive:
        for name, path in sorted(members):
            entry = zipfile.ZipInfo(name, (1980, 1, 1, 0, 0, 0))
            entry.compress_type = zipfile.ZIP_DEFLATED
            entry.external_attr = (0o100755 if path.stat().st_mode & 0o111 else 0o100644) << 16
            archive.writestr(entry, path.read_bytes())


def verify_members(archive_path, expected):
    if archive_path.suffix == ".zip":
        with zipfile.ZipFile(archive_path) as archive:
            actual = {name: hashlib.sha256(archive.read(name)).hexdigest() for name in archive.namelist()}
            if len(actual) != len(archive.namelist()):
                raise ValueError("归档成员重复")
    else:
        with tarfile.open(archive_path) as archive:
            files = [member for member in archive.getmembers() if member.isfile()]
            actual = {member.name: hashlib.sha256(archive.extractfile(member).read()).hexdigest() for member in files}
            if len(actual) != len(files):
                raise ValueError("归档成员重复")
    if actual != expected:
        raise ValueError("归档成员或内容哈希不一致")
