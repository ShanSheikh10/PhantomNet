import pytest

from app.database.store import get_dir, get_node
from app.filesystem import virtual_fs
from app.llm.generator import _normalize_virtual_path


def test_path_normalization_and_traversal_rejection():
    assert _normalize_virtual_path("/Finance/./reports.txt") == "/Finance/reports.txt"
    with pytest.raises(ValueError):
        _normalize_virtual_path("/Finance/../secret.txt")
    with pytest.raises(ValueError):
        _normalize_virtual_path("../../etc/passwd")


def test_directory_listing_is_cached(monkeypatch, tmp_path):
    db_path = tmp_path / "test.db"
    calls = []

    def fake_generate(path):
        calls.append(path)
        return ["budget.txt", "forecast.csv"]

    monkeypatch.setattr(virtual_fs, "generate_directory", fake_generate)

    first = virtual_fs.list_dir("/Finance", db_path=db_path)
    second = virtual_fs.list_dir("/Finance", db_path=db_path)

    assert first == ["budget.txt", "forecast.csv"]
    assert second == first
    assert calls == ["/Finance"]
    assert get_dir("/Finance", db_path=db_path) == first


def test_file_content_is_cached(monkeypatch, tmp_path):
    db_path = tmp_path / "test.db"
    calls = []

    def fake_generate(path):
        calls.append(path)
        return "Synthetic quarterly budget report."

    monkeypatch.setattr(virtual_fs, "generate_file_content", fake_generate)

    first = virtual_fs.read_file("/Finance/budget.txt", db_path=db_path)
    second = virtual_fs.read_file("/Finance/budget.txt", db_path=db_path)

    assert first == "Synthetic quarterly budget report."
    assert second == first
    assert calls == ["/Finance/budget.txt"]
    assert get_node("/Finance/budget.txt", db_path=db_path) == {
        "type": "file",
        "content": first,
    }


def test_empty_directory_is_cached(monkeypatch, tmp_path):
    db_path = tmp_path / "test.db"
    monkeypatch.setattr(virtual_fs, "generate_directory", lambda path: [])

    assert virtual_fs.list_dir("/Empty", db_path=db_path) == []
    # An empty list is a valid cached result, not a cache miss.
    monkeypatch.setattr(
        virtual_fs, "generate_directory",
        lambda path: pytest.fail("Generator should not run for cached empty directory")
    )
    assert virtual_fs.list_dir("/Empty", db_path=db_path) == []


def test_invalid_path_does_not_call_generator(monkeypatch, tmp_path):
    db_path = tmp_path / "test.db"
    monkeypatch.setattr(
        virtual_fs, "generate_directory",
        lambda path: pytest.fail("Generator must not be called for an invalid path")
    )

    with pytest.raises(ValueError):
        virtual_fs.list_dir("/Finance/../secret", db_path=db_path)
