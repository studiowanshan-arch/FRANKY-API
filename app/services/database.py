import sqlite3
from pathlib import Path
from datetime import datetime, timezone

BASE_DIR = Path(__file__).resolve().parents[2]
DB_PATH = BASE_DIR / "franky.db"


def get_connection():
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON")
    return conn


def init_db():
    with get_connection() as conn:
        conn.execute("""
            CREATE TABLE IF NOT EXISTS developers (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                name TEXT NOT NULL,
                email TEXT NOT NULL UNIQUE,
                api_key_hash TEXT NOT NULL UNIQUE,
                created_at TEXT NOT NULL,
                password_hash TEXT,
                salt TEXT
            )
        """)

        columns = {
            row["name"]
            for row in conn.execute(
                "PRAGMA table_info(developers)"
            ).fetchall()
        }

        if "password_hash" not in columns:
            conn.execute(
                "ALTER TABLE developers ADD COLUMN password_hash TEXT"
            )

        if "salt" not in columns:
            conn.execute(
                "ALTER TABLE developers ADD COLUMN salt TEXT"
            )

        conn.execute("""
            CREATE TABLE IF NOT EXISTS developer_social_accounts (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                developer_id INTEGER NOT NULL,
                provider TEXT NOT NULL,
                provider_user_id TEXT NOT NULL,
                email TEXT NOT NULL,
                created_at TEXT NOT NULL,
                UNIQUE(provider, provider_user_id),
                FOREIGN KEY (developer_id)
                    REFERENCES developers(id)
            )
        """)

        conn.execute("""
            CREATE TABLE IF NOT EXISTS revoked_tokens (
                token_hash TEXT PRIMARY KEY,
                expires_at TEXT NOT NULL
            )
        """)


        conn.execute("""
            CREATE TABLE IF NOT EXISTS revoked_tokens (
                token_hash TEXT PRIMARY KEY,
                expires_at TEXT NOT NULL
            )
        """)

        conn.execute("""
            CREATE TABLE IF NOT EXISTS api_keys (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                developer_id INTEGER NOT NULL,
                key_hash TEXT NOT NULL UNIQUE,
                label TEXT NOT NULL,
                created_at TEXT NOT NULL,
                revoked_at TEXT,
                FOREIGN KEY (developer_id)
                     REFERENCES developers(id)
            )
        """)

        conn.execute("""
            INSERT OR IGNORE INTO api_keys
            (developer_id, key_hash, label, created_at)
            SELECT id, api_key_hash, 'Legacy API key', created_at
            FROM developers
            WHERE api_key_hash NOT LIKE 'oauth_placeholder:%'
        """)


def cleanup_expired_tokens():
    now = datetime.now(timezone.utc).isoformat()

    with get_connection() as conn:
        cursor = conn.execute(
            "DELETE FROM revoked_tokens WHERE expires_at <= ?",
            (now,)
        )
        return cursor.rowcount


def save_developer(
    name,
    email,
    api_key_hash,
    password_hash=None,
    salt=None,
    create_api_key=True
):
    now = datetime.now(timezone.utc).isoformat()

    with get_connection() as conn:
        cursor = conn.execute("""
            INSERT INTO developers
            (name, email, api_key_hash, created_at, password_hash, salt)
            VALUES (?, ?, ?, ?, ?, ?)
        """, (
            name,
            email,
            api_key_hash,
            now,
            password_hash,
            salt
        ))

        developer_id = cursor.lastrowid

        if create_api_key:
            conn.execute("""
                INSERT INTO api_keys
                (developer_id, key_hash, label, created_at)
                VALUES (?, ?, ?, ?)
            """, (
                developer_id,
                api_key_hash,
                "Primary API key",
                now
            ))

        return developer_id
