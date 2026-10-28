import json
import sqlite3
import time
from pathlib import Path

DB_PATH = Path(__file__).resolve().parents[2] / "data" / "phantomnet.db"


def _normalize_path(path: str) -> str:
    parts = []
    for part in path.replace("\\", "/").split("/"):
        if part in ("", "."):
            continue
        if part == "..":
            if parts:
                parts.pop()
            continue
        parts.append(part)
    return "/" + "/".join(parts)


def init_db(db_path=DB_PATH) -> None:
    db_path = Path(db_path)
    db_path.parent.mkdir(parents=True, exist_ok=True)
    with sqlite3.connect(db_path) as conn:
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


def get_node(path: str, db_path=DB_PATH):
    init_db(db_path)
    with sqlite3.connect(db_path) as conn:
        row = conn.execute(
            "SELECT type, content FROM nodes WHERE path = ?",
            (_normalize_path(path),)
        ).fetchone()
    if not row:
        return None
    kind, content = row
    try:
        content = json.loads(content) if content is not None else None
    except json.JSONDecodeError:
        pass
    return {"type": kind, "content": content}


def save_node(path: str, kind: str, content, db_path=DB_PATH) -> None:
    init_db(db_path)
    serialized = json.dumps(content, ensure_ascii=False)
    with sqlite3.connect(db_path) as conn:
        conn.execute("""
            INSERT OR REPLACE INTO nodes(path, type, content, created_at)
            VALUES (?, ?, ?, ?)
        """, (_normalize_path(path), kind, serialized, time.time()))
        conn.commit()


def get_dir(path: str, db_path=DB_PATH):
    node = get_node(path, db_path)
    if node and node["type"] == "dir" and isinstance(node["content"], list):
        return node["content"]
    return None


def save_dir(path: str, names: list[str], db_path=DB_PATH) -> None:
    save_node(path, "dir", names, db_path)


def log_event(session_id: str, command: str, cwd: str, output: str, db_path=DB_PATH):
    init_db(db_path)
    with sqlite3.connect(db_path) as conn:
        conn.execute(
            "INSERT INTO events(session_id, timestamp, command, cwd, output) VALUES (?, ?, ?, ?, ?)",
            (session_id, time.time(), command[:500], cwd[:500], output[:5000])
        )
        conn.commit()


def list_events(limit: int = 200, db_path=DB_PATH):
    init_db(db_path)
    limit = max(1, min(int(limit), 1000))
    with sqlite3.connect(db_path) as conn:
        conn.row_factory = sqlite3.Row
        rows = conn.execute(
            "SELECT id, session_id, timestamp, command, cwd, output FROM events ORDER BY id DESC LIMIT ?",
            (limit,)
        ).fetchall()
    return [dict(row) for row in rows]
