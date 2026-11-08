"""Unit tests for the optional read-only FUSE adapter."""

import errno
import os
import stat

import pytest

from phantomnet.deception.filesystem_honeypot import DIRECTORIES, DYNAMIC_FILES, FILES
from phantomnet.deception.fuse_adapter import PhantomNetFuseOperations


class FakeHoneypot:
    def __init__(self, *, denied=False):
        self.denied = denied
        self.list_calls = []
        self.read_calls = []
        self.cached_files = {}

    def get_cached_file(self, path):
        return self.cached_files.get(path)

    def list_directory(self, path, *, target_is_configured):
        self.list_calls.append((path, target_is_configured))
        if self.denied:
            return None
        return ["README.txt"]

    def read_file(self, path, *, target_is_configured):
        self.read_calls.append((path, target_is_configured))
        if self.denied:
            return None
        return "fictional-content"


def make_operations(*, denied=False):
    fake = FakeHoneypot(denied=denied)
    return PhantomNetFuseOperations(
        fake, target_is_configured=True
    ), fake


def test_getattr_exposes_only_known_virtual_paths():
    operations, _ = make_operations()
    directory = operations.getattr("/")
    assert stat.S_ISDIR(directory["st_mode"])
    assert directory["st_mode"] & 0o777 == 0o555

    file_path = next(iter(FILES))
    file_info = operations.getattr(file_path)
    assert stat.S_ISREG(file_info["st_mode"])
    assert file_info["st_mode"] & 0o777 == 0o444

    with pytest.raises(OSError) as error:
        operations.getattr("/host/etc/passwd")
    assert error.value.errno == errno.ENOENT


def test_readdir_delegates_to_authorized_honeypot():
    operations, fake = make_operations()
    directory = next(iter(DIRECTORIES))
    result = operations.readdir(directory, 0)
    assert result[:2] == [".", ".."]
    assert "README.txt" in result
    assert fake.list_calls == [(directory, True)]


def test_readdir_normalizes_honeypot_directory_markers():
    operations, fake = make_operations()
    fake.list_directory = lambda path, *, target_is_configured: [
        "home/", "opt/", "README.txt"
    ]

    assert operations.readdir("/", 0) == [
        ".", "..", "home", "opt", "README.txt"
    ]


def test_read_returns_only_requested_byte_range():
    operations, fake = make_operations()
    file_path = next(iter(FILES))
    assert operations.open(file_path, os.O_RDONLY) == 0
    assert operations.read(file_path, 5, 2, 0) == b"ction"
    assert fake.read_calls == [(file_path, True)]


def test_write_open_is_rejected():
    operations, _ = make_operations()
    file_path = next(iter(FILES))
    with pytest.raises(OSError) as error:
        operations.open(file_path, os.O_WRONLY)
    assert error.value.errno == errno.EROFS


def test_authorization_denial_withholds_directory_and_file_content():
    operations, _ = make_operations(denied=True)
    directory = next(iter(DIRECTORIES))
    file_path = next(iter(FILES))

    with pytest.raises(OSError) as directory_error:
        operations.readdir(directory, 0)
    assert directory_error.value.errno == errno.EACCES

    with pytest.raises(OSError) as file_error:
        operations.read(file_path, 100, 0, 0)
    assert file_error.value.errno == errno.EACCES


def test_target_configuration_must_be_boolean():
    with pytest.raises(ValueError, match="must be a boolean"):
        PhantomNetFuseOperations(FakeHoneypot(), target_is_configured=1)


def test_callable_dispatch_invokes_supported_fuse_callbacks():
    operations, fake = make_operations()
    file_path = next(iter(FILES))

    attributes = operations("getattr", file_path, None)
    assert stat.S_ISREG(attributes["st_mode"])

    content = operations("read", file_path, 5, 2, 0)
    assert content == b"ction"
    assert fake.read_calls == [(file_path, True)]


def test_callable_dispatch_rejects_unknown_callbacks():
    operations, _ = make_operations()

    with pytest.raises(OSError) as error:
        operations("unknown_callback", "/")

    assert error.value.errno == errno.ENOSYS


def test_uncached_dynamic_file_reports_nonzero_fuse_size():
    operations, fake = make_operations()
    path = next(iter(DYNAMIC_FILES))

    attributes = operations.getattr(path)

    assert stat.S_ISREG(attributes["st_mode"])
    assert attributes["st_mode"] & 0o777 == 0o444
    assert attributes["st_size"] > 0
    assert fake.get_cached_file(path) is None


def test_cached_dynamic_file_reports_actual_fuse_size():
    operations, fake = make_operations()
    path = next(iter(DYNAMIC_FILES))
    fake.cached_files[path] = "fictional line one\nfictional line two\n"

    attributes = operations.getattr(path)

    assert attributes["st_size"] == len(
        fake.cached_files[path].encode("utf-8")
    )


def test_fuse_opens_and_reads_dynamic_file_read_only():
    operations, fake = make_operations()
    path = next(iter(DYNAMIC_FILES))

    assert operations.open(path, os.O_RDONLY) == 0
    assert operations.read(path, 10, 0, 0) == b"fictional-"
    assert fake.read_calls == [(path, True)]

    with pytest.raises(OSError) as error:
        operations.open(path, os.O_WRONLY)
    assert error.value.errno == errno.EROFS
