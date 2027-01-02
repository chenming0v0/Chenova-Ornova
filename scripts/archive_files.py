# SPDX-License-Identifier: AGPL-3.0-only
"""保留文件内容与执行位，按固定元信息生成可重复的源码归档。"""
import gzip
import io
from pathlib import PurePosixPath
import tarfile
import zipfile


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
