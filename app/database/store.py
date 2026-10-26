import json
import sqlite3
import time
from pathlib import Path

DB_PATH = Path(__file__).resolve().parents[2] / "data" / "phantomnet.db"


def _normalize_path(path: str) -> str:
    path = path.strip()
    if not path.startswith("/"):
        path = "/" + path
    if len(path) > 1:
        path = path.rstrip("/")
    return path


def init_db(db_path: Path | str = DB_PATH) -> None:
    if isinstance(db_path, Path):
        db_path.parent.mkdir(parents=True, exist_ok=True)
    with sqlite3.connect(db_path) as conn:
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS nodes (
                path TEXT PRIMARY KEY,
                type TEXT,
                content TEXT,
                created_at REAL
            )
            """
        )
        conn.commit()


def get_dir(path: str, db_path: Path | str = DB_PATH) -> list[str] | None:
    init_db(db_path)
    norm_path = _normalize_path(path)
    with sqlite3.connect(db_path) as conn:
        cursor = conn.cursor()
        cursor.execute(
            "SELECT content FROM nodes WHERE path = ? AND type = 'dir'",
            (norm_path,),
        )
        row = cursor.fetchone()
        if row is None:
            return None
        return json.loads(row[0])


def save_dir(path: str, names: list[str], db_path: Path | str = DB_PATH) -> None:
    init_db(db_path)
    norm_path = _normalize_path(path)
    with sqlite3.connect(db_path) as conn:
        conn.execute(
            """
            INSERT OR REPLACE INTO nodes (path, type, content, created_at)
            VALUES (?, 'dir', ?, ?)
            """,
            (norm_path, json.dumps(names), time.time()),
        )
        conn.commit()


if __name__ == "__main__":
    init_db()
    save_dir("/Finance", ["budget.xlsx", "q1_report.pdf"])
    print("Retrieved /Finance:", get_dir("/Finance"))
