"""Bounded local PostgreSQL history collection, without authority."""
import os
import stat
import sys

_MAX_BYTES = 65536


def _metadata(info: os.stat_result) -> tuple[int, ...]:
    return (
        info.st_dev, info.st_ino, info.st_mode, info.st_uid, info.st_gid,
        info.st_nlink, info.st_size, info.st_mtime_ns, info.st_ctime_ns,
    )


def _valid_file(info: os.stat_result, directory: os.stat_result, owner_uid: int) -> bool:
    return (
        stat.S_ISREG(info.st_mode) and info.st_uid == owner_uid
        and info.st_nlink == 1 and info.st_dev == directory.st_dev
        and not (info.st_mode & 0o022) and 0 < info.st_size <= _MAX_BYTES
    )


def _read_bounded(fd: int) -> bytes:
    data = bytearray()
    while len(data) <= _MAX_BYTES:
        chunk = os.read(fd, min(8192, _MAX_BYTES + 1 - len(data)))
        if not chunk:
            break
        data.extend(chunk)
    return bytes(data)


def read_timeline_history(directory_fd: int, *, child: int, owner_uid: int) -> bytes | None:
    """Read one fixed history filename beneath a trusted, caller-owned directory FD.

    Linux only. The deployment protects the directory provenance, owner,
    mount and same-UID writers. The caller keeps the descriptor open and
    must compare bytes with a separately protected history pin. This is
    collection, not authentication, durability proof or authorization.
    """
    if (sys.platform != "linux" or type(directory_fd) is not int or directory_fd < 0
            or type(child) is not int or not 2 <= child < 2**32
            or type(owner_uid) is not int or not 0 <= owner_uid < 2**32 - 1):
        return None
    name = f"{child:08X}.history"
    try:
        directory = os.fstat(directory_fd)
        if (not stat.S_ISDIR(directory.st_mode) or directory.st_uid != owner_uid
                or directory.st_mode & 0o022):
            return None
        prior = os.stat(name, dir_fd=directory_fd, follow_symlinks=False)
        if not _valid_file(prior, directory, owner_uid):
            return None
        fd = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=directory_fd)
        try:
            opened = os.fstat(fd)
            if _metadata(opened) != _metadata(prior):
                return None
            data = _read_bounded(fd)
            final = os.fstat(fd)
            named = os.stat(name, dir_fd=directory_fd, follow_symlinks=False)
            if (len(data) != opened.st_size or _metadata(final) != _metadata(opened)
                    or _metadata(named) != _metadata(opened)):
                return None
            return data
        finally:
            os.close(fd)
    except (OSError, ValueError, OverflowError):
        return None
