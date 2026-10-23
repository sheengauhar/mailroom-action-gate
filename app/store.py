"""Durable key/value store. SQLite (default, needs a persistent disk) or Postgres (DATABASE_URL).

Nothing important lives in process memory: decisions, evaluations, commits and effects are
all rows here.
"""
import os
import sqlite3
import threading
from typing import Optional


class Store:
    def __init__(self, sqlite_path: Optional[str] = None, database_url: Optional[str] = None):
        self.database_url = database_url if database_url is not None else os.environ.get("DATABASE_URL")
        self.lock = threading.Lock()
        if self.database_url:
            import psycopg2  # type: ignore

            self._pg = psycopg2
            self._pg_exec(
                "CREATE TABLE IF NOT EXISTS kv (k TEXT PRIMARY KEY, v TEXT NOT NULL)", ()
            )
            self.kind = "pg"
        else:
            path = sqlite_path or os.environ.get("DB_PATH", "mailroom.db")
            d = os.path.dirname(os.path.abspath(path))
            os.makedirs(d, exist_ok=True)
            self.conn = sqlite3.connect(path, check_same_thread=False, isolation_level=None)
            self.conn.execute("PRAGMA journal_mode=WAL")
            self.conn.execute("PRAGMA synchronous=FULL")
            self.conn.execute("CREATE TABLE IF NOT EXISTS kv (k TEXT PRIMARY KEY, v TEXT NOT NULL)")
            self.kind = "sqlite"

    # -- postgres helper -------------------------------------------------
    def _pg_exec(self, sql, params, fetch=False):
        conn = self._pg.connect(self.database_url, connect_timeout=10)
        try:
            conn.autocommit = True
            with conn.cursor() as cur:
                cur.execute(sql, params)
                if fetch:
                    return cur.fetchall()
                return cur.rowcount
        finally:
            conn.close()

    # -- API ----------------------------------------------------------------
    def get(self, k: str) -> Optional[str]:
        if self.kind == "pg":
            rows = self._pg_exec("SELECT v FROM kv WHERE k=%s", (k,), fetch=True)
            return rows[0][0] if rows else None
        with self.lock:
            row = self.conn.execute("SELECT v FROM kv WHERE k=?", (k,)).fetchone()
        return row[0] if row else None

    def put_if_absent(self, k: str, v: str) -> bool:
        """True if this call inserted the row."""
        if self.kind == "pg":
            return self._pg_exec(
                "INSERT INTO kv (k, v) VALUES (%s, %s) ON CONFLICT (k) DO NOTHING", (k, v)
            ) == 1
        with self.lock:
            cur = self.conn.execute("INSERT OR IGNORE INTO kv (k, v) VALUES (?, ?)", (k, v))
            return cur.rowcount == 1

    def put(self, k: str, v: str) -> None:
        if self.kind == "pg":
            self._pg_exec(
                "INSERT INTO kv (k, v) VALUES (%s, %s) ON CONFLICT (k) DO UPDATE SET v=EXCLUDED.v",
                (k, v),
            )
            return
        with self.lock:
            self.conn.execute("INSERT OR REPLACE INTO kv (k, v) VALUES (?, ?)", (k, v))

    def prefix(self, p: str, limit: int = 500):
        like = p.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_") + "%"
        if self.kind == "pg":
            return self._pg_exec(
                "SELECT k, v FROM kv WHERE k LIKE %s ESCAPE '\\' LIMIT %s", (like, limit), fetch=True
            )
        with self.lock:
            return self.conn.execute(
                "SELECT k, v FROM kv WHERE k LIKE ? ESCAPE '\\' LIMIT ?", (like, limit)
            ).fetchall()
