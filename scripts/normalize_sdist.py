"""Deterministic source distribution packaging for trusted build output.

Preserve regular file bytes and permission modes, canonicalize archive
timestamps, ownership and order. Never extract members onto disk.
"""
import argparse
import gzip
from pathlib import Path, PurePosixPath
import sys
import tarfile

MAX_ARCHIVE_BYTES = 64 * 1024 * 1024
MAX_MEMBERS = 10000


def _member_path(name: str) -> PurePosixPath:
    path = PurePosixPath(name)
    if (not name or path.is_absolute() or ".." in path.parts
            or str(path) != name or "\\" in name
            or any(ord(ch) < 32 for ch in name) or not path.parts):
        raise ValueError("Invalid source distribution member.")
    return path


def _validate_metadata(member: tarfile.TarInfo) -> None:
    if (member.type not in (tarfile.REGTYPE, tarfile.AREGTYPE, tarfile.DIRTYPE)
            or (member.isdir() and member.size != 0)
            or member.mode & ~0o777
            or set(member.pax_headers) - {"path", "mtime", "atime", "ctime", "uid", "gid",
                                         "uname", "gname", "size"}
            or member.size < 0):
        raise ValueError("Invalid source distribution member.")


def normalized_members(archive: tarfile.TarFile) -> list[tarfile.TarInfo]:
    members: list[tarfile.TarInfo] = []
    names: set[str] = set()
    roots: set[str] = set()
    total = 0
    for member in archive:
        path = _member_path(member.name)
        _validate_metadata(member)
        if member.name in names or len(members) >= MAX_MEMBERS:
            raise ValueError("Invalid source distribution member.")
        total += member.size
        if total > MAX_ARCHIVE_BYTES:
            raise ValueError("Source distribution exceeds size limit.")
        members.append(member)
        names.add(member.name)
        roots.add(path.parts[0])
    if len(roots) != 1 or not any(member.isreg() for member in members):
        raise ValueError("Expected one nonempty source distribution root.")
    return sorted(members, key=lambda member: member.name)


def write_member(source: tarfile.TarFile, target: tarfile.TarFile,
                 member: tarfile.TarInfo, epoch: int) -> None:
    info = tarfile.TarInfo(member.name)
    info.type = tarfile.DIRTYPE if member.isdir() else tarfile.REGTYPE
    info.size = member.size if member.isreg() else 0
    info.mode = member.mode & 0o777
    info.mtime = epoch
    info.uid = info.gid = 0
    info.uname = info.gname = ""
    if member.isdir():
        target.addfile(info)
        return
    stream = source.extractfile(member)
    if stream is None:
        raise ValueError("Source member data unavailable.")
    with stream:
        target.addfile(info, stream)


def _write_archive(archive: tarfile.TarFile, members: list[tarfile.TarInfo],
                   destination: Path, epoch: int) -> None:
    """Write validated members into a new deterministic gzip/tar."""
    with destination.open("xb") as output:
        with gzip.GzipFile(filename="", mode="wb", fileobj=output, mtime=epoch,
                           compresslevel=9) as compressed:
            with tarfile.open(fileobj=compressed, mode="w", format=tarfile.PAX_FORMAT) as target:
                for member in members:
                    write_member(archive, target, member, epoch)


def normalize(source: Path, destination: Path, epoch: int) -> None:
    """Create a new deterministic gzip/tar, preserving every file byte."""
    if type(epoch) is not int or not 0 <= epoch <= 4294967295:
        raise ValueError("Invalid source timestamp.")
    if source.is_symlink() or not source.is_file() or source.stat().st_size > MAX_ARCHIVE_BYTES:
        raise ValueError("Invalid source distribution.")
    with tarfile.open(source, "r:gz") as archive:
        members = normalized_members(archive)
        _write_archive(archive, members, destination, epoch)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("source", type=Path)
    parser.add_argument("destination", type=Path)
    parser.add_argument("--epoch", type=int, required=True)
    args = parser.parse_args()
    try:
        normalize(args.source, args.destination, args.epoch)
    except (OSError, ValueError, tarfile.TarError, EOFError):
        print("Deterministic source packaging failed.", file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
