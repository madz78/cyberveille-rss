import json
import sqlite3
import sys
import os

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))))
from config import DB_PATH

_PROJECT_ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
_SETTINGS_PATH = os.path.join(_PROJECT_ROOT, "settings.json")

_DEFAULT_FEEDS = [
    ("https://www.cert.ssi.gouv.fr/feed/", "cert.ssi.gouv.fr", 3),
    ("https://www.bleepingcomputer.com/feed/", "bleepingcomputer.com", 1),
    ("https://thehackernews.com/rss.xml", "thehackernews.com", 1),
    ("https://www.cnil.fr/fr/rss.xml", "cnil.fr", 3),
    ("https://www.infosecurity-magazine.com/rss/news/", "infosecurity-magazine.com", 1),
]


def get_db() -> sqlite3.Connection:
    conn = sqlite3.connect(DB_PATH, check_same_thread=False)
    conn.row_factory = sqlite3.Row
    return conn


def get_settings() -> dict:
    defaults = {"api_port": 8888, "dashboard_port": 8501, "admin_token": "change-me-before-use"}
    try:
        with open(_SETTINGS_PATH) as f:
            data = json.load(f)
        return {**defaults, **data}
    except Exception:
        return defaults


def save_settings(data: dict) -> None:
    current = get_settings()
    current.update(data)
    with open(_SETTINGS_PATH, "w") as f:
        json.dump(current, f, indent=2)
    f.close()


def run_migrations(conn: sqlite3.Connection) -> None:
    conn.execute("""
        CREATE TABLE IF NOT EXISTS rss_feeds (
            id          INTEGER PRIMARY KEY AUTOINCREMENT,
            url         TEXT    NOT NULL UNIQUE,
            source_name TEXT    NOT NULL,
            weight      INTEGER NOT NULL DEFAULT 1,
            enabled     INTEGER NOT NULL DEFAULT 1,
            added_at    TEXT    NOT NULL DEFAULT (datetime('now')),
            last_tested TEXT,
            last_test_ok INTEGER
        )
    """)
    conn.commit()
    for url, source_name, weight in _DEFAULT_FEEDS:
        conn.execute(
            "INSERT OR IGNORE INTO rss_feeds (url, source_name, weight) VALUES (?, ?, ?)",
            (url, source_name, weight),
        )
    conn.commit()
