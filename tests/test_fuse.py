import errno
import json
import os
import stat
import sys
from pathlib import Path
import pytest

from app.database import store
from app.filesystem import virtual_fs
from app.filesystem.fuse_adapter import PhantomNetFS, FuseOSError
from app.llm import generator


@pytest.fixture(autouse=True)
def mock_ollama_for_fuse_tests(monkeypatch):
    """Ensure tests run deterministically without external network or Ollama dependency."""
    def safe_mock(prompt):
        if '{"files":["name.txt"]}' in prompt:
            return json.dumps({"files": ["q4_budget.txt", "payroll_audit.csv"]})
        if '{"content":"document text here"}' in prompt:
            return json.dumps({"content": "Confidential Asterion Systems generated test document."})
        return json.dumps({"response": "ok"})

    monkeypatch.setattr(generator, "_ask_ollama", safe_mock)


@pytest.fixture
def test_fs(tmp_path, monkeypatch):
    db_path = tmp_path / "test_fuse.db"
    monkeypatch.setattr(store, "DB_PATH", db_path)
    return PhantomNetFS(db_path=db_path)


# ===========================================================================
# 1. Directory Listing & Navigation Tests
# ===========================================================================

def test_fuse_readdir_root(test_fs):
    entries = test_fs.readdir("/", None)
    assert "." in entries
    assert ".." in entries
    assert "Finance" in entries
    assert "Engineering" in entries
    assert "HR" in entries
    assert "Security" in entries
    assert "Operations" in entries


def test_fuse_readdir_subdir(test_fs):
    entries = test_fs.readdir("/Finance", None)
    assert "." in entries
    assert ".." in entries
    assert "q4_budget.txt" in entries
    assert "payroll_audit.csv" in entries


def test_fuse_readdir_not_a_dir(test_fs):
    test_fs.readdir("/Finance", None)
    with pytest.raises(FuseOSError) as exc_info:
        test_fs.readdir("/Finance/q4_budget.txt", None)
    assert exc_info.value.errno == errno.ENOTDIR


def test_fuse_readdir_nonexistent(test_fs):
    with pytest.raises(FuseOSError) as exc_info:
        test_fs.readdir("/NonExistentDirectory", None)
    assert exc_info.value.errno == errno.ENOENT


# ===========================================================================
# 2. File Attributes (getattr) & Stat Tests
# ===========================================================================

def test_fuse_getattr_dir(test_fs):
    attrs = test_fs.getattr("/Finance")
    assert attrs["st_mode"] & stat.S_IFDIR
    assert attrs["st_nlink"] == 2
    assert attrs["st_size"] == 4096


def test_fuse_getattr_file(test_fs):
    test_fs.readdir("/Finance", None)
    attrs = test_fs.getattr("/Finance/q4_budget.txt")
    assert attrs["st_mode"] & stat.S_IFREG
    assert attrs["st_nlink"] == 1
    assert attrs["st_size"] > 0


def test_fuse_getattr_nonexistent(test_fs):
    with pytest.raises(FuseOSError) as exc_info:
        test_fs.getattr("/Finance/ghost_file.txt")
    assert exc_info.value.errno == errno.ENOENT


def test_fuse_statfs(test_fs):
    stats = test_fs.statfs("/")
    assert stats["f_bsize"] == 4096
    assert stats["f_bfree"] == 0
    assert stats["f_namemax"] == 100


# ===========================================================================
# 3. File Reading & Handle Management Tests
# ===========================================================================

def test_fuse_open_and_read(test_fs):
    test_fs.readdir("/Finance", None)
    fh = test_fs.open("/Finance/q4_budget.txt", os.O_RDONLY)
    assert isinstance(fh, int)

    chunk = test_fs.read("/Finance/q4_budget.txt", 12, 0, fh)
    assert chunk == b"Confidential"

    chunk2 = test_fs.read("/Finance/q4_budget.txt", 17, 13, fh)
    assert chunk2 == b"Asterion Systems "

    assert test_fs.release("/Finance/q4_budget.txt", fh) == 0


def test_fuse_open_directory_fails(test_fs):
    with pytest.raises(FuseOSError) as exc_info:
        test_fs.open("/Finance", os.O_RDONLY)
    assert exc_info.value.errno == errno.EISDIR


def test_fuse_consistency_between_reads(test_fs):
    test_fs.readdir("/Finance", None)
    fh1 = test_fs.open("/Finance/q4_budget.txt", os.O_RDONLY)
    data1 = test_fs.read("/Finance/q4_budget.txt", 4096, 0, fh1)
    test_fs.release("/Finance/q4_budget.txt", fh1)

    fh2 = test_fs.open("/Finance/q4_budget.txt", os.O_RDONLY)
    data2 = test_fs.read("/Finance/q4_budget.txt", 4096, 0, fh2)
    test_fs.release("/Finance/q4_budget.txt", fh2)

    assert data1 == data2
    assert len(data1) > 0


# ===========================================================================
# 4. Security & Mutation Containment Tests (Read-Only Enforcement)
# ===========================================================================

def test_fuse_open_write_flags_rejected(test_fs):
    test_fs.readdir("/Finance", None)

    for write_flag in [
        getattr(os, "O_WRONLY", 1),
        getattr(os, "O_RDWR", 2),
        getattr(os, "O_APPEND", 8),
    ]:
        with pytest.raises(FuseOSError) as exc_info:
            test_fs.open("/Finance/q4_budget.txt", write_flag)
        assert exc_info.value.errno == errno.EROFS


def test_fuse_mutation_operations_blocked(test_fs):
    test_fs.readdir("/Finance", None)

    with pytest.raises(FuseOSError) as e:
        test_fs.write("/Finance/q4_budget.txt", b"malicious", 0, 1)
    assert e.value.errno == errno.EROFS

    with pytest.raises(FuseOSError) as e:
        test_fs.create("/Finance/new_file.txt", 0o644)
    assert e.value.errno == errno.EROFS

    with pytest.raises(FuseOSError) as e:
        test_fs.mkdir("/NewDirectory", 0o755)
    assert e.value.errno == errno.EROFS

    with pytest.raises(FuseOSError) as e:
        test_fs.unlink("/Finance/q4_budget.txt")
    assert e.value.errno == errno.EROFS

    with pytest.raises(FuseOSError) as e:
        test_fs.rmdir("/Finance")
    assert e.value.errno == errno.EROFS

    with pytest.raises(FuseOSError) as e:
        test_fs.rename("/Finance", "/Pwned")
    assert e.value.errno == errno.EROFS

    with pytest.raises(FuseOSError) as e:
        test_fs.symlink("/etc/passwd", "/Finance/link")
    assert e.value.errno == errno.EROFS

    with pytest.raises(FuseOSError) as e:
        test_fs.chmod("/Finance/q4_budget.txt", 0o777)
    assert e.value.errno == errno.EROFS

    with pytest.raises(FuseOSError) as e:
        test_fs.truncate("/Finance/q4_budget.txt", 0)
    assert e.value.errno == errno.EROFS


def test_fuse_directory_traversal_attempts(test_fs):
    traversal_paths = [
        "../../etc/passwd",
        "/Finance/../secret.txt",
        "/..",
        "/Finance/..\\secret",
        "/Finance/\0nullbyte",
    ]
    for bad_path in traversal_paths:
        with pytest.raises(FuseOSError) as exc_info:
            test_fs.getattr(bad_path)
        assert exc_info.value.errno == errno.ENOENT


def test_fuse_access_permissions(test_fs):
    test_fs.readdir("/Finance", None)
    assert test_fs.access("/Finance", os.R_OK) == 0
    assert test_fs.access("/Finance/q4_budget.txt", os.R_OK) == 0

    with pytest.raises(FuseOSError) as exc_info:
        test_fs.access("/Finance/q4_budget.txt", os.W_OK)
    assert exc_info.value.errno == errno.EROFS
