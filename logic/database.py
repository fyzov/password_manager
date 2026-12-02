import os
import sqlite3
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from flask import Flask, current_app, g
from flask_login import UserMixin


def _utcnow_iso() -> str:
    return datetime.now(UTC).isoformat()


def _tighten_perms(db_path: str) -> None:
    parent = Path(db_path).parent
    if parent != Path("/"):
        os.chmod(parent, 0o700)
    for path in (db_path, db_path + "-wal", db_path + "-shm"):
        if os.path.exists(path):
            os.chmod(path, 0o600)


@dataclass(slots=True)
class User(UserMixin):

    id: int
    username: str
    auth_key_hash: str
    salt: str
    created_at: str


def get_user_by_id(user_id: str) -> User | None:
    """Flask-Login user loader: look up a user by their session id."""
    try:
        uid = int(user_id)
    except (TypeError, ValueError):
        return None
    row = query_db(
        "SELECT id, username, auth_key_hash, salt, created_at FROM users WHERE id = ?",
        (uid,),
        one=True,
    )
    if row is None:
        return None
    return User(
        id=row["id"],
        username=row["username"],
        auth_key_hash=row["auth_key_hash"],
        salt=row["salt"],
        created_at=row["created_at"],
    )


def get_db() -> sqlite3.Connection:
    if "_database" not in g:
        db_path = current_app.config["DATABASE_PATH"]
        conn = sqlite3.connect(
            db_path,
            detect_types=sqlite3.PARSE_DECLTYPES,
            timeout=10.0,
        )
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA journal_mode = WAL;")
        conn.execute("PRAGMA foreign_keys = ON;")
        g._database = conn
        _tighten_perms(db_path)
    return g._database


def close_db(exception: BaseException | None = None) -> None:
    db = g.pop("_database", None)
    if db is not None:
        db.close()


def query_db(query: str, args: tuple = (), one: bool = False) -> Any:
    cur = get_db().execute(query, args)
    rv = cur.fetchall()
    cur.close()
    return (rv[0] if rv else None) if one else rv


def execute_db(query: str, args: tuple = (), commit: bool = True) -> int:
    db = get_db()
    cur = db.execute(query, args)
    if commit:
        db.commit()
    last_id = cur.lastrowid
    cur.close()
    return last_id or 0


def init_db(app: Flask) -> None:
    db_path = app.config["DATABASE_PATH"]
    Path(db_path).parent.mkdir(parents=True, exist_ok=True)

    with sqlite3.connect(db_path) as conn:
        conn.execute("PRAGMA foreign_keys = ON;")
        conn.executescript("""
            CREATE TABLE IF NOT EXISTS users (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                username TEXT UNIQUE NOT NULL,
                auth_key_hash TEXT NOT NULL,
                salt TEXT NOT NULL,
                created_at TEXT NOT NULL
            );

            CREATE INDEX IF NOT EXISTS idx_users_username ON users (username);

            CREATE TABLE IF NOT EXISTS vault_entries (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
                iv TEXT NOT NULL,
                encrypted_data TEXT NOT NULL,
                created_at TEXT NOT NULL,
                updated_at TEXT NOT NULL
            );

            CREATE INDEX IF NOT EXISTS idx_vault_entries_user_id ON vault_entries (user_id);
            CREATE INDEX IF NOT EXISTS idx_vault_entries_updated_at ON vault_entries (updated_at);
        """)

    _tighten_perms(db_path)
