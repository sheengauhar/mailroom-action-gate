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
        self.lock = threading.RLock()
        self._c = None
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

    # -- postgres helper (one reused connection, reconnect on failure) -----
    def _pg_exec(self, sql, params, fetch=False):
        with self.lock:
            for attempt in (0, 1):
                try:
                    if self._c is None or self._c.closed:
                        self._c = self._pg.connect(self.database_url, connect_timeout=10)
                        self._c.autocommit = True
                    with self._c.cursor() as cur:
                        cur.execute(sql, params)
                        return cur.fetchall() if fetch else cur.rowcount
                except (self._pg.OperationalError, self._pg.InterfaceError):
                    try:
                        if self._c is not None:
                            self._c.close()
                    except Exception:
                        pass
                    self._c = None
                    if attempt:
                        raise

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

    # -- batch helpers: one round trip instead of N -----------------------
    def get_many(self, keys):
        keys = list(dict.fromkeys(keys))
        out = {}
        if not keys:
            return out
        if self.kind == "pg":
            for k, v in self._pg_exec("SELECT k, v FROM kv WHERE k = ANY(%s)", (keys,), fetch=True):
                out[k] = v
            return out
        with self.lock:
            for i in range(0, len(keys), 500):
                part = keys[i : i + 500]
                q = "SELECT k, v FROM kv WHERE k IN (%s)" % ",".join("?" * len(part))
                for k, v in self.conn.execute(q, part).fetchall():
                    out[k] = v
        return out

    def put_many(self, items):
        """Insert-if-absent for many rows in one statement."""
        items = list(items.items())
        if not items:
            return
        if self.kind == "pg":
            vals = ",".join(["(%s,%s)"] * len(items))
            flat = [x for kv in items for x in kv]
            self._pg_exec(f"INSERT INTO kv (k, v) VALUES {vals} ON CONFLICT (k) DO NOTHING", tuple(flat))
            return
        with self.lock:
            self.conn.executemany("INSERT OR IGNORE INTO kv (k, v) VALUES (?, ?)", items)
