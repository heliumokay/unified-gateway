from __future__ import annotations

import fcntl
import os
from pathlib import Path
import stat
from typing import IO


REMOTE_FILESYSTEMS = {
    "9p",
    "afs",
    "ceph",
    "cifs",
    "fuse.sshfs",
    "gcsfuse",
    "glusterfs",
    "lustre",
    "nfs",
    "nfs4",
    "smb3",
}


class SingleWriterViolation(RuntimeError):
    pass


def _unescape_mount_path(value: str) -> str:
    return value.replace("\\040", " ").replace("\\011", "\t").replace("\\012", "\n").replace("\\134", "\\")


def filesystem_type(path: Path, mountinfo: Path = Path("/proc/self/mountinfo")) -> str | None:
    resolved = path.resolve(strict=False)
    try:
        lines = mountinfo.read_text(encoding="utf-8").splitlines()
    except OSError:
        return None
    best: tuple[int, str] | None = None
    for line in lines:
        left, separator, right = line.partition(" - ")
        if not separator:
            continue
        fields = left.split()
        after = right.split()
        if len(fields) < 5 or not after:
            continue
        mount_point = Path(_unescape_mount_path(fields[4])).resolve(strict=False)
        try:
            resolved.relative_to(mount_point)
        except ValueError:
            continue
        candidate = (len(str(mount_point)), after[0].lower())
        if best is None or candidate[0] > best[0]:
            best = candidate
    return None if best is None else best[1]


def acquire_primary_writer(db_path: Path) -> IO[bytes]:
    """Validate local storage and hold the process-wide writer lease."""
    path = Path(db_path)
    if not path.is_absolute():
        raise SingleWriterViolation("Primary database path must be absolute")
    parent = path.parent
    parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    os.chmod(parent, 0o700)

    fs_type = filesystem_type(parent)
    if fs_type in REMOTE_FILESYSTEMS:
        raise SingleWriterViolation(f"Primary database must use local storage, got {fs_type}")

    owner = parent.stat().st_uid
    if owner != os.geteuid():
        raise SingleWriterViolation("Primary database directory is not owned by the Primary process user")
    if stat.S_IMODE(parent.stat().st_mode) & 0o077:
        raise SingleWriterViolation("Primary database directory must not grant group/other access")
    if path.exists():
        info = path.stat()
        if info.st_uid != os.geteuid() or stat.S_IMODE(info.st_mode) & 0o177:
            raise SingleWriterViolation("Primary database ownership or mode violates single-writer policy")

    lock_path = parent / ".primary-writer.lock"
    handle = lock_path.open("a+b")
    os.chmod(lock_path, 0o600)
    try:
        fcntl.flock(handle.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
    except BlockingIOError as exc:
        handle.close()
        raise SingleWriterViolation("another Primary writer already owns the database") from exc
    return handle
