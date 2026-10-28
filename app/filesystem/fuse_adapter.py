
cat > app/filesystem/fuse_adapter.py <<'PY'
import errno
import os
import stat
import time
from pathlib import Path

from fuse import FUSE, FuseOSError, Operations

from app.database.store import DB_PATH
from app.filesystem.virtual_fs import list_dir, read_file, seed_root
from app.llm.generator import ALLOWED_EXTENSIONS, _normalize_virtual_path


class PhantomNetFS(Operations):
    """Read-only FUSE filesystem backed by PhantomNet's virtual node store."""

    def __init__(self):
        self._handles = {}
        self._next_handle = 1
        self._started = time.time()
        seed_root()

    @staticmethod
    def _normalize(path):
        try:
            return _normalize_virtual_path(path)
        except (TypeError, ValueError):
            raise FuseOSError(errno.EINVAL)

    @staticmethod
    def _is_file_name(name):
        return Path(name).suffix.lower() in ALLOWED_EXTENSIONS

    def _children(self, path):
        try:
            return list_dir(path)
        except Exception as exc:
            print(f"[PhantomNet] Listing failed for {path}: {exc}")
            raise FuseOSError(errno.EIO)

    def _check_entry(self, path):
        """Require every non-root entry to appear in its parent's listing."""
        path = self._normalize(path)

        if path == "/":
            return path, True

        parent, name = path.rsplit("/", 1)
        parent = parent or "/"

        if name not in self._children(parent):
            raise FuseOSError(errno.ENOENT)

        return path, not self._is_file_name(name)

    def getattr(self, path, fh=None):
        path, is_dir = self._check_entry(path)
        now = time.time()

        if is_dir:
            mode = stat.S_IFDIR | 0o555
            size = 0
            nlink = 2
        else:
            try:
                content = read_file(path)
            except Exception as exc:
                print(f"[PhantomNet] Read failed for {path}: {exc}")
                raise FuseOSError(errno.EIO)

            mode = stat.S_IFREG | 0o444
            size = len(content.encode("utf-8"))
            nlink = 1

        return {
            "st_mode": mode,
            "st_nlink": nlink,
            "st_size": size,
            "st_ctime": self._started,
            "st_mtime": self._started,
            "st_atime": now,
            "st_uid": os.getuid(),
            "st_gid": os.getgid(),
        }

    def readdir(self, path, fh):
        path, is_dir = self._check_entry(path)

        if not is_dir:
            raise FuseOSError(errno.ENOTDIR)

        return [".", "..", *self._children(path)]

    def open(self, path, flags):
        path, is_dir = self._check_entry(path)

        if is_dir:
            raise FuseOSError(errno.EISDIR)

        # Reject every write-capable open.
        access_mode = flags & os.O_ACCMODE
        if access_mode != os.O_RDONLY:
            raise FuseOSError(errno.EROFS)

        forbidden = (
            os.O_APPEND | os.O_CREAT | os.O_TRUNC
        )
        if flags & forbidden:
            raise FuseOSError(errno.EROFS)

        try:
            content = read_file(path).encode("utf-8")
        except Exception as exc:
            print(f"[PhantomNet] Open failed for {path}: {exc}")
            raise FuseOSError(errno.EIO)

        handle = self._next_handle
        self._next_handle += 1
        self._handles[handle] = content
        return handle

    def read(self, path, size, offset, fh):
        content = self._handles.get(fh)
        if content is None:
            raise FuseOSError(errno.EBADF)
        return content[offset:offset + size]

    def release(self, path, fh):
        self._handles.pop(fh, None)
        return 0

    def access(self, path, mode):
        path, is_dir = self._check_entry(path)

        if mode & os.W_OK:
            raise FuseOSError(errno.EROFS)

        return 0

    def statfs(self, path):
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


def main():
    import argparse

    parser = argparse.ArgumentParser(
        description="Mount PhantomNet's synthetic read-only filesystem"
    )
    parser.add_argument(
        "mountpoint",
        nargs="?",
        default=str(Path.home() / "phantomnet-mount"),
    )
    args = parser.parse_args()

    mountpoint = Path(args.mountpoint).expanduser().resolve()
    mountpoint.mkdir(parents=True, exist_ok=True)

    print(f"[PhantomNet] Mounting read-only filesystem at {mountpoint}")
    print("[PhantomNet] Press Ctrl+C to stop the foreground mount.")

    FUSE(
        PhantomNetFS(),
        str(mountpoint),
        foreground=True,
        ro=True,
        nothreads=True,
    )


if __name__ == "__main__":
    main()
PY
