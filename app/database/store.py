import json
import os
import sqlite3
import time
from pathlib import Path

DB_PATH = Path(os.getenv("PHANTOMNET_DB_PATH", Path(__file__).resolve().parents[2] / "data" / "phantomnet.db"))
_INITIALIZED_DBS: set[str] = set()


def _normalize_path(path: str) -> str:
    from app.llm.generator import _normalize_virtual_path
    try:
        return _normalize_virtual_path(path)
    except ValueError:
        parts = []
        for part in path.replace("\\", "/").split("/"):
            if part in ("", ".", ".."):
                continue
            parts.append(part)
        return "/" + "/".join(parts)


def init_db(db_path=None) -> None:
    db_target = Path(db_path or DB_PATH).resolve()
    key = str(db_target)
    if key in _INITIALIZED_DBS:
        return
    db_target.parent.mkdir(parents=True, exist_ok=True)
    with sqlite3.connect(db_target, timeout=10.0) as conn:
        conn.execute("""
            CREATE TABLE IF NOT EXISTS nodes (
                path TEXT PRIMARY KEY,
                type TEXT NOT NULL,
                content TEXT,
                created_at REAL NOT NULL
            )
        """)
        conn.execute("""
            CREATE TABLE IF NOT EXISTS events (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                session_id TEXT NOT NULL,
                timestamp REAL NOT NULL,
                command TEXT NOT NULL,
                cwd TEXT NOT NULL,
                output TEXT NOT NULL
            )
        """)
        conn.commit()
    _INITIALIZED_DBS.add(key)


def get_node(path: str, db_path=None):
    target = Path(db_path or DB_PATH).resolve()
    init_db(target)
    with sqlite3.connect(target, timeout=10.0) as conn:
        row = conn.execute(
            "SELECT type, content FROM nodes WHERE path = ?",
            (_normalize_path(path),)
        ).fetchone()
    if not row:
        return None
    kind, content = row
    try:
        content = json.loads(content) if content is not None else None
    except (json.JSONDecodeError, TypeError):
        pass
    return {"type": kind, "content": content}


def save_node(path: str, kind: str, content, db_path=None) -> None:
    target = Path(db_path or DB_PATH).resolve()
    init_db(target)
    serialized = json.dumps(content, ensure_ascii=False) if content is not None else None
    with sqlite3.connect(target, timeout=10.0) as conn:
        conn.execute("""
            INSERT OR REPLACE INTO nodes(path, type, content, created_at)
            VALUES (?, ?, ?, ?)
        """, (_normalize_path(path), kind, serialized, time.time()))
        conn.commit()


def get_dir(path: str, db_path=None):
    node = get_node(path, db_path)
    if node and node["type"] == "dir" and isinstance(node["content"], list):
        return node["content"]
    return None


def save_dir(path: str, names: list[str] | None, db_path=None) -> None:
    save_node(path, "dir", names, db_path)


def log_event(session_id: str, command: str, cwd: str, output: str, db_path=None):
    target = Path(db_path or DB_PATH).resolve()
    init_db(target)
    with sqlite3.connect(target, timeout=10.0) as conn:
        conn.execute(
            "INSERT INTO events(session_id, timestamp, command, cwd, output) VALUES (?, ?, ?, ?, ?)",
            (session_id, time.time(), str(command)[:500], str(cwd)[:500], str(output)[:5000])
        )
        conn.commit()


def list_events(limit: int = 200, db_path=None):
    target = Path(db_path or DB_PATH).resolve()
    init_db(target)
    limit = max(1, min(int(limit), 1000))
    with sqlite3.connect(target, timeout=10.0) as conn:
        conn.row_factory = sqlite3.Row
        rows = conn.execute(
            "SELECT id, session_id, timestamp, command, cwd, output FROM events ORDER BY id DESC LIMIT ?",
            (limit,)
        ).fetchall()
    return [dict(row) for row in rows]
