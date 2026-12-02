import argparse
import errno
import logging
import os
import stat
import time
from pathlib import Path

try:
    from fuse import FUSE, FuseOSError, Operations
except (ImportError, OSError):
    # Fallback definition for environments where libfuse is not present
    class Operations:
        pass

    class FuseOSError(OSError):
        def __init__(self, err):
            super().__init__(err, os.strerror(err))
            self.errno = err

    FUSE = None

from app.database import store
from app.filesystem.virtual_fs import (
    list_dir,
    read_file,
    seed_root,
    is_directory,
    is_regular_file,
)
from app.llm.generator import _normalize_virtual_path

logger = logging.getLogger("phantomnet.fuse")

# POSIX open flag mask (defined in Linux/POSIX fcntl.h; fallback for Windows)
O_ACCMODE = getattr(os, "O_ACCMODE", 3)


class PhantomNetFS(Operations):
    """
    Read-only FUSE filesystem adapter backed by PhantomNet's virtual filesystem and LLM engine.
    
    Provides POSIX-compliant read and navigation operations while strictly isolating the host
    system and disallowing write or mutation requests.
    """

    def __init__(self, db_path=None):
        self.db_path = db_path or store.DB_PATH
        self._handles = {}
        self._next_handle = 1
        self._started = time.time()
        seed_root(db_path=self.db_path)

    def _normalize(self, path: str) -> str:
        try:
            return _normalize_virtual_path(path)
        except (TypeError, ValueError):
            raise FuseOSError(errno.ENOENT)

    def _check_entry(self, path: str) -> tuple[str, bool]:
        """
        Validate path and determine if it represents a directory or regular file.
        Requires non-root entries to be part of their parent directory's listing.
        """
        safe_path = self._normalize(path)
        if safe_path == "/":
            return "/", True

        parent, name = safe_path.rsplit("/", 1)
        parent = parent or "/"

        try:
            parent_children = list_dir(parent, db_path=self.db_path)
        except NotADirectoryError:
            raise FuseOSError(errno.ENOTDIR)
        except Exception as exc:
            logger.error("Failed listing parent %s: %s", parent, exc)
            raise FuseOSError(errno.ENOENT)

        if name not in parent_children:
            raise FuseOSError(errno.ENOENT)

        # Check node type
        is_dir = is_directory(safe_path, db_path=self.db_path)
        return safe_path, is_dir

    def getattr(self, path: str, fh=None) -> dict:
        safe_path, is_dir = self._check_entry(path)
        now = time.time()

        uid = os.getuid() if hasattr(os, "getuid") else 1000
        gid = os.getgid() if hasattr(os, "getgid") else 1000

        if is_dir:
            mode = stat.S_IFDIR | 0o555
            size = 4096
            nlink = 2
        else:
            try:
                content = read_file(safe_path, db_path=self.db_path)
                size = len(content.encode("utf-8"))
            except Exception as exc:
                logger.error("Read failed during getattr for %s: %s", safe_path, exc)
                raise FuseOSError(errno.EIO)

            mode = stat.S_IFREG | 0o444
            nlink = 1

        return {
            "st_mode": mode,
            "st_nlink": nlink,
            "st_size": size,
            "st_ctime": self._started,
            "st_mtime": self._started,
            "st_atime": now,
            "st_uid": uid,
            "st_gid": gid,
        }

    def readdir(self, path: str, fh) -> list[str]:
        safe_path, is_dir = self._check_entry(path)
        if not is_dir:
            raise FuseOSError(errno.ENOTDIR)

        try:
            children = list_dir(safe_path, db_path=self.db_path)
            return [".", "..", *children]
        except Exception as exc:
            logger.error("Directory listing failed for %s: %s", safe_path, exc)
            raise FuseOSError(errno.EIO)

    def open(self, path: str, flags: int) -> int:
        safe_path, is_dir = self._check_entry(path)
        if is_dir:
            raise FuseOSError(errno.EISDIR)

        # Disallow non-read access
        access_mode = flags & O_ACCMODE
        if access_mode != os.O_RDONLY:
            raise FuseOSError(errno.EROFS)

        forbidden_flags = (
            getattr(os, "O_WRONLY", 0)
            | getattr(os, "O_RDWR", 0)
            | getattr(os, "O_APPEND", 0)
            | getattr(os, "O_CREAT", 0)
            | getattr(os, "O_TRUNC", 0)
        )
        if flags & forbidden_flags:
            raise FuseOSError(errno.EROFS)

        try:
            content_bytes = read_file(safe_path, db_path=self.db_path).encode("utf-8")
        except Exception as exc:
            logger.error("File open failed for %s: %s", safe_path, exc)
            raise FuseOSError(errno.EIO)

        handle = self._next_handle
        self._next_handle += 1
        self._handles[handle] = content_bytes
        return handle

    def read(self, path: str, size: int, offset: int, fh: int) -> bytes:
        content = self._handles.get(fh)
        if content is None:
            safe_path, is_dir = self._check_entry(path)
            if is_dir:
                raise FuseOSError(errno.EISDIR)
            content = read_file(safe_path, db_path=self.db_path).encode("utf-8")

        return content[offset : offset + size]

    def release(self, path: str, fh: int) -> int:
        self._handles.pop(fh, None)
        return 0

    def access(self, path: str, mode: int) -> int:
        self._check_entry(path)
        if mode & os.W_OK:
            raise FuseOSError(errno.EROFS)
        return 0

    def statfs(self, path: str) -> dict:
        return {
            "f_bsize": 4096,
            "f_frsize": 4096,
            "f_blocks": 1024,
            "f_bfree": 0,
            "f_bavail": 0,
            "f_files": 10000,
            "f_ffree": 0,
            "f_favail": 0,
            "f_namemax": 100,
        }

    # =========================================================================
    # Mutation & Containment Protections (Strictly Read-Only)
    # =========================================================================

    def write(self, path: str, data: bytes, offset: int, fh: int):
        raise FuseOSError(errno.EROFS)

    def create(self, path: str, mode: int, fi=None):
        raise FuseOSError(errno.EROFS)

    def mkdir(self, path: str, mode: int):
        raise FuseOSError(errno.EROFS)

    def unlink(self, path: str):
        raise FuseOSError(errno.EROFS)

    def rmdir(self, path: str):
        raise FuseOSError(errno.EROFS)

    def rename(self, old: str, new: str):
        raise FuseOSError(errno.EROFS)

    def symlink(self, target: str, source: str):
        raise FuseOSError(errno.EROFS)

    def link(self, target: str, source: str):
        raise FuseOSError(errno.EROFS)

    def chmod(self, path: str, mode: int):
        raise FuseOSError(errno.EROFS)

    def chown(self, path: str, uid: int, gid: int):
        raise FuseOSError(errno.EROFS)

    def truncate(self, path: str, length: int, fh=None):
        raise FuseOSError(errno.EROFS)

    def readlink(self, path: str):
        raise FuseOSError(errno.EINVAL)


def mount_phantomnet(mountpoint: str | Path, foreground: bool = True, db_path=None):
    if FUSE is None:
        raise RuntimeError("FUSE library (libfuse) is not available in the current environment.")

    mount_dir = Path(mountpoint).expanduser().resolve()
    mount_dir.mkdir(parents=True, exist_ok=True)

    print(f"[PhantomNet] Mounting synthetic FUSE filesystem at {mount_dir}")
    print("[PhantomNet] Press Ctrl+C or run 'fusermount -u <mountpoint>' to unmount.")

    FUSE(
        PhantomNetFS(db_path=db_path),
        str(mount_dir),
        foreground=foreground,
        ro=True,
        nothreads=True,
        allow_other=False,
    )


def main():
    parser = argparse.ArgumentParser(
        description="Mount PhantomNet's synthetic cyber-deception filesystem"
    )
    parser.add_argument(
        "mountpoint",
        nargs="?",
        default=str(Path.home() / "phantomnet-mount"),
        help="Path where the virtual filesystem will be mounted",
    )
    parser.add_argument(
        "--db-path",
        default=None,
        help="Path to SQLite database (defaults to PHANTOMNET_DB_PATH or ./data/phantomnet.db)",
    )
    parser.add_argument(
        "-f", "--foreground",
        action="store_true",
        help="Run in foreground (default)",
    )
    parser.add_argument(
        "-d", "--debug",
        action="store_true",
        help="Enable debug logging",
    )
    parser.add_argument(
        "--background",
        action="store_true",
        help="Run mount process in background",
    )
    args = parser.parse_args()

    if args.debug:
        logging.basicConfig(level=logging.DEBUG)

    foreground = not args.background if args.background else True
    mount_phantomnet(args.mountpoint, foreground=foreground, db_path=args.db_path)


if __name__ == "__main__":
    main()
