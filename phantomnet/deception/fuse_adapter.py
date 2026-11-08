"""Optional, read-only FUSE adapter for PhantomNet's fictional filesystem.

Importing this module does not require fusepy. Mounting is explicit and must
only be performed inside an authorized, isolated lab.
"""

import errno
import os
import stat
import time

from phantomnet.deception.filesystem_honeypot import (
    DIRECTORIES,
    DYNAMIC_FILES,
    FILES,
    MAX_DYNAMIC_FILE_LENGTH,
)


class PhantomNetFuseOperations:
    """Expose only the existing in-memory decoy tree through FUSE callbacks."""

    def __init__(self, honeypot, *, target_is_configured):
        if not isinstance(target_is_configured, bool):
            raise ValueError("target_is_configured must be a boolean")
        self.honeypot = honeypot
        self.target_is_configured = target_is_configured

    def __call__(self, operation, *args):
        """Dispatch callbacks using the interface required by fusepy."""
        callbacks = {"getattr", "readdir", "open", "read"}
        if operation not in callbacks:
            self._error(errno.ENOSYS)
        return getattr(self, operation)(*args)

    @staticmethod
    def _error(error_number):
        try:
            from fuse import FuseOSError
        except ImportError:
            raise OSError(error_number, os.strerror(error_number))
        raise FuseOSError(error_number)

    def getattr(self, path, fh=None):
        if path in DIRECTORIES:
            mode = stat.S_IFDIR | 0o555
            size = 0
            links = 2
        elif path in FILES or path in DYNAMIC_FILES:
            mode = stat.S_IFREG | 0o444
            if path in FILES:
                content = FILES[path]
            else:
                cached = getattr(self.honeypot, "get_cached_file", lambda _: None)(path)
                if cached is None:
                    header = (
                        "PHANTOMNET SYNTHETIC DECOY ARTIFACT\n"
                        "FICTIONAL METADATA ONLY — NO REAL CREDENTIALS\n\n"
                    )
                    size = len(header.encode("utf-8")) + MAX_DYNAMIC_FILE_LENGTH + 1
                else:
                    size = len(cached.encode("utf-8") if isinstance(cached, str) else cached)
            if path in FILES:
                size = len(content.encode("utf-8") if isinstance(content, str) else content)
            links = 1
        else:
            self._error(errno.ENOENT)

        now = time.time()
        return {
            "st_mode": mode,
            "st_nlink": links,
            "st_size": size,
            "st_ctime": now,
            "st_mtime": now,
            "st_atime": now,
            "st_uid": os.getuid(),
            "st_gid": os.getgid(),
        }

    def readdir(self, path, fh):
        if path not in DIRECTORIES:
            self._error(errno.ENOENT)

        entries = self.honeypot.list_directory(
            path,
            target_is_configured=self.target_is_configured,
        )
        if entries is None:
            self._error(errno.EACCES)
        if not isinstance(entries, (list, tuple)):
            self._error(errno.EIO)

        fuse_entries = []
        for entry in entries:
            if not isinstance(entry, str) or not entry or entry in {".", ".."}:
                self._error(errno.EIO)

            # The honeypot marks directories with a trailing slash; FUSE
            # directory entries must contain only the child name.
            name = entry[:-1] if entry.endswith("/") else entry
            if not name or "/" in name or name in {".", ".."}:
                self._error(errno.EIO)
            fuse_entries.append(name)

        return [".", "..", *fuse_entries]

    def open(self, path, flags):
        if path not in FILES and path not in DYNAMIC_FILES:
            self._error(errno.ENOENT)
        if flags & os.O_ACCMODE != os.O_RDONLY:
            self._error(errno.EROFS)
        return 0

    def read(self, path, size, offset, fh):
        if path not in FILES and path not in DYNAMIC_FILES:
            self._error(errno.ENOENT)
        if size < 0 or offset < 0:
            self._error(errno.EINVAL)

        content = self.honeypot.read_file(
            path,
            target_is_configured=self.target_is_configured,
        )
        if content is None:
            self._error(errno.EACCES)
        if isinstance(content, str):
            content = content.encode("utf-8")
        if not isinstance(content, bytes):
            self._error(errno.EIO)

        return content[offset:offset + size]


def mount_virtual_filesystem(
    honeypot,
    mountpoint,
    *,
    target_is_configured,
    foreground=True,
):
    """Mount explicitly using fusepy in read-only mode."""
    try:
        from fuse import FUSE
    except ImportError as exc:
        raise RuntimeError(
            "FUSE support is optional; install PhantomNet with the fuse extra"
        ) from exc

    if not os.path.isdir(mountpoint):
        raise ValueError("mountpoint must be an existing directory")

    operations = PhantomNetFuseOperations(
        honeypot,
        target_is_configured=target_is_configured,
    )
    return FUSE(
        operations,
        mountpoint,
        foreground=foreground,
        ro=True,
        nothreads=True,
    )
