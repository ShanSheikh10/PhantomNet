from pathlib import Path
from app.database.store import DB_PATH, get_dir, save_dir, get_node, save_node
from app.llm.generator import generate_directory, generate_file_content, _normalize_virtual_path


def list_dir(path: str, db_path=DB_PATH) -> list[str]:
    path = _normalize_virtual_path(path)
    cached = get_dir(path, db_path=db_path)
    if cached is not None:
        return cached
    files = generate_directory(path)
    save_dir(path, files, db_path=db_path)
    return files


def read_file(path: str, db_path=DB_PATH) -> str:
    path = _normalize_virtual_path(path)
    node = get_node(path, db_path=db_path)
    if node and node["type"] == "file" and isinstance(node["content"], str):
        return node["content"]
    content = generate_file_content(path)
    save_node(path, "file", content, db_path=db_path)
    return content


def seed_root(db_path=DB_PATH):
    """Create a predictable root listing so the first CLI session is usable."""
    if get_dir("/", db_path=db_path) is None:
        save_dir("/", ["Finance", "Engineering", "HR", "Security", "Operations"], db_path=db_path)
