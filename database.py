"""Optional SQLite scan history. Stores URL text, score and level only."""
import sqlite3
from contextlib import closing
from datetime import datetime, timezone


def init_db(path: str) -> None:
    with closing(sqlite3.connect(path)) as conn, conn:
        conn.execute(
            """CREATE TABLE IF NOT EXISTS scans (
                   id INTEGER PRIMARY KEY AUTOINCREMENT,
                   url TEXT NOT NULL,
                   score INTEGER NOT NULL,
                   level TEXT NOT NULL,
                   scanned_at TEXT NOT NULL
               )"""
        )


def save_scan(path: str, url: str, score: int, level: str) -> None:
    now = datetime.now(timezone.utc).isoformat(timespec="seconds")
    with closing(sqlite3.connect(path)) as conn, conn:
        conn.execute(
            "INSERT INTO scans (url, score, level, scanned_at) VALUES (?, ?, ?, ?)",
            (url, score, level, now),
        )


def recent_scans(path: str, limit: int = 10) -> list:
    with closing(sqlite3.connect(path)) as conn:
        rows = conn.execute(
            "SELECT url, score, level, scanned_at FROM scans ORDER BY id DESC LIMIT ?", (limit,)
        ).fetchall()
    return [{"url": r[0], "score": r[1], "level": r[2], "scanned_at": r[3]} for r in rows]


def clear_history(path: str) -> None:
    with closing(sqlite3.connect(path)) as conn, conn:
        conn.execute("DELETE FROM scans")
