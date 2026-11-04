from pathlib import Path
from app.database import store
from app.llm.generator import generate_directory, generate_file_content, _normalize_virtual_path

INITIAL_DEPARTMENTS = ["Finance", "Engineering", "HR", "Security", "Operations"]


def list_dir(path: str, db_path=None) -> list[str]:
    db_target = db_path or store.DB_PATH
    path = _normalize_virtual_path(path)
    node = store.get_node(path, db_path=db_target)
    if node is not None:
        if node["type"] == "file":
            raise NotADirectoryError(f"{path} is a file, not a directory")
        if node["type"] == "dir" and isinstance(node["content"], list):
            return node["content"]

    files = generate_directory(path)
    store.save_dir(path, files, db_path=db_target)
    return files


def read_file(path: str, db_path=None) -> str:
    db_target = db_path or store.DB_PATH
    path = _normalize_virtual_path(path)
    node = store.get_node(path, db_path=db_target)
    if node is not None:
        if node["type"] == "dir":
            raise IsADirectoryError(f"{path} is a directory")
        if node["type"] == "file" and isinstance(node["content"], str):
            return node["content"]

    content = generate_file_content(path)
    store.save_node(path, "file", content, db_path=db_target)
    return content


def is_directory(path: str, db_path=None) -> bool:
    try:
        db_target = db_path or store.DB_PATH
        path = _normalize_virtual_path(path)
        if path == "/":
            return True
        node = store.get_node(path, db_path=db_target)
        if node is not None:
            return node["type"] == "dir"
        parent = path.rsplit("/", 1)[0] or "/"
        parent_dir = store.get_dir(parent, db_path=db_target)
        if parent_dir is not None:
            name = path.rsplit("/", 1)[-1]
            return name in parent_dir and "." not in name
        return False
    except Exception:
        return False


def is_regular_file(path: str, db_path=None) -> bool:
    try:
        db_target = db_path or store.DB_PATH
        path = _normalize_virtual_path(path)
        node = store.get_node(path, db_path=db_target)
        return node is not None and node["type"] == "file"
    except Exception:
        return False


def node_exists(path: str, db_path=None) -> bool:
    try:
        db_target = db_path or store.DB_PATH
        path = _normalize_virtual_path(path)
        if path == "/":
            return True
        node = store.get_node(path, db_path=db_target)
        if node is not None:
            return True
        parent = path.rsplit("/", 1)[0] or "/"
        parent_dir = store.get_dir(parent, db_path=db_target)
        if parent_dir is not None:
            name = path.rsplit("/", 1)[-1]
            return name in parent_dir
        return False
    except Exception:
        return False


def seed_root(db_path=None):
    """Create predictable root and department listings so the first CLI session is usable."""
    db_target = db_path or store.DB_PATH
    if store.get_dir("/", db_path=db_target) is None:
        store.save_dir("/", list(INITIAL_DEPARTMENTS), db_path=db_target)
        for dept in INITIAL_DEPARTMENTS:
            dept_path = f"/{dept}"
            if store.get_node(dept_path, db_path=db_target) is None:
                store.save_node(dept_path, "dir", None, db_path=db_target)
