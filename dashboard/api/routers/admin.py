import os
import secrets
import subprocess
import threading
from datetime import datetime, timezone
from typing import List, Optional

import feedparser
from fastapi import APIRouter, Depends, Header, HTTPException
from pydantic import BaseModel

from ..db import get_db, get_settings, save_settings, DB_PATH

router = APIRouter()

# ---------------------------------------------------------------------------
# Authentication
# ---------------------------------------------------------------------------

def verify_token(authorization: str = Header(...)):
    settings = get_settings()
    token = authorization.removeprefix("Bearer ").strip()
    if not secrets.compare_digest(token, settings["admin_token"]):
        raise HTTPException(status_code=403, detail="Forbidden")


# ---------------------------------------------------------------------------
# Settings
# ---------------------------------------------------------------------------

class SettingsPatch(BaseModel):
    api_port: Optional[int] = None
    dashboard_port: Optional[int] = None


@router.get("/settings")
def get_admin_settings(_=Depends(verify_token)):
    s = get_settings()
    return {"api_port": s["api_port"], "dashboard_port": s["dashboard_port"]}


@router.patch("/settings")
def patch_admin_settings(body: SettingsPatch, _=Depends(verify_token)):
    updates = {k: v for k, v in body.model_dump().items() if v is not None}
    if not updates:
        raise HTTPException(status_code=400, detail="No fields to update")
    save_settings(updates)
    return {"message": "Settings updated", "restart_required": True, **updates}


# ---------------------------------------------------------------------------
# RSS Feed Management
# ---------------------------------------------------------------------------

class FeedCreate(BaseModel):
    url: str
    source_name: str
    weight: int = 1


class FeedPatch(BaseModel):
    url: Optional[str] = None
    source_name: Optional[str] = None
    weight: Optional[int] = None
    enabled: Optional[int] = None


@router.get("/rss-feeds")
def list_feeds(_=Depends(verify_token)):
    db = get_db()
    rows = db.execute(
        "SELECT id, url, source_name, weight, enabled, added_at, last_tested, last_test_ok FROM rss_feeds ORDER BY id"
    ).fetchall()
    db.close()
    return [dict(r) for r in rows]


@router.post("/rss-feeds", status_code=201)
def add_feed(body: FeedCreate, _=Depends(verify_token)):
    db = get_db()
    try:
        cursor = db.execute(
            "INSERT INTO rss_feeds (url, source_name, weight) VALUES (?, ?, ?)",
            (body.url, body.source_name, body.weight),
        )
        db.commit()
        row = db.execute("SELECT * FROM rss_feeds WHERE id = ?", (cursor.lastrowid,)).fetchone()
        return dict(row)
    except Exception as e:
        raise HTTPException(status_code=409, detail=str(e))
    finally:
        db.close()


@router.patch("/rss-feeds/{feed_id}")
def edit_feed(feed_id: int, body: FeedPatch, _=Depends(verify_token)):
    updates = {k: v for k, v in body.model_dump().items() if v is not None}
    if not updates:
        raise HTTPException(status_code=400, detail="No fields to update")
    db = get_db()
    try:
        existing = db.execute("SELECT id FROM rss_feeds WHERE id = ?", (feed_id,)).fetchone()
        if not existing:
            raise HTTPException(status_code=404, detail="Feed not found")
        set_clause = ", ".join(f"{k} = ?" for k in updates)
        db.execute(
            f"UPDATE rss_feeds SET {set_clause} WHERE id = ?",
            (*updates.values(), feed_id),
        )
        db.commit()
        row = db.execute("SELECT * FROM rss_feeds WHERE id = ?", (feed_id,)).fetchone()
        return dict(row)
    finally:
        db.close()


@router.delete("/rss-feeds/{feed_id}", status_code=204)
def delete_feed(feed_id: int, _=Depends(verify_token)):
    db = get_db()
    try:
        existing = db.execute("SELECT id FROM rss_feeds WHERE id = ?", (feed_id,)).fetchone()
        if not existing:
            raise HTTPException(status_code=404, detail="Feed not found")
        db.execute("DELETE FROM rss_feeds WHERE id = ?", (feed_id,))
        db.commit()
    finally:
        db.close()


@router.post("/rss-feeds/{feed_id}/test")
def test_feed(feed_id: int, _=Depends(verify_token)):
    db = get_db()
    try:
        row = db.execute("SELECT url FROM rss_feeds WHERE id = ?", (feed_id,)).fetchone()
        if not row:
            raise HTTPException(status_code=404, detail="Feed not found")
        url = row["url"]
        try:
            parsed = feedparser.parse(url)
            ok = not parsed.get("bozo", True) or len(parsed.entries) > 0
            entries_found = len(parsed.entries)
            error = None
            if parsed.get("bozo") and entries_found == 0:
                ok = False
                error = str(parsed.get("bozo_exception", "Parse error"))
        except Exception as e:
            ok = False
            entries_found = 0
            error = str(e)

        now = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S")
        db.execute(
            "UPDATE rss_feeds SET last_tested = ?, last_test_ok = ? WHERE id = ?",
            (now, 1 if ok else 0, feed_id),
        )
        db.commit()
        return {"ok": ok, "entries_found": entries_found, "error": error}
    finally:
        db.close()


# ---------------------------------------------------------------------------
# Force Collection
# ---------------------------------------------------------------------------

_run_state: dict = {
    "status": "idle",
    "started_at": None,
    "finished_at": None,
    "returncode": None,
    "output": "",
}
_run_lock = threading.Lock()

_PROJECT_ROOT = os.path.dirname(
    os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
)


def _run_veille():
    venv_python = os.path.join(_PROJECT_ROOT, "venv", "bin", "python")
    python_bin = venv_python if os.path.exists(venv_python) else "python3"
    proc = subprocess.Popen(
        [python_bin, "veille.py"],
        cwd=_PROJECT_ROOT,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        text=True,
    )
    output, _ = proc.communicate()
    with _run_lock:
        _run_state.update(
            status="done" if proc.returncode == 0 else "error",
            finished_at=datetime.now(timezone.utc).isoformat(),
            returncode=proc.returncode,
            output=output[-4000:],
        )


@router.post("/collection/run")
def trigger_collection(_=Depends(verify_token)):
    with _run_lock:
        if _run_state["status"] == "running":
            raise HTTPException(status_code=409, detail="Collection already running")
        _run_state.update(
            status="running",
            started_at=datetime.now(timezone.utc).isoformat(),
            finished_at=None,
            returncode=None,
            output="",
        )
    t = threading.Thread(target=_run_veille, daemon=True)
    t.start()
    return {"message": "Collection started"}


@router.get("/collection/status")
def collection_status(_=Depends(verify_token)):
    with _run_lock:
        return dict(_run_state)


# ---------------------------------------------------------------------------
# Database Management
# ---------------------------------------------------------------------------

class CleanupBody(BaseModel):
    older_than_days: int
    tables: List[str]


@router.get("/db/stats")
def db_stats(_=Depends(verify_token)):
    db = get_db()
    try:
        tables = ["articles", "alert_articles", "vulnerabilities", "feed_stats", "rss_feeds"]
        counts = {}
        for table in tables:
            row = db.execute(f"SELECT COUNT(*) as cnt FROM {table}").fetchone()
            counts[table] = row["cnt"]
        db_size = os.path.getsize(DB_PATH) if os.path.exists(DB_PATH) else 0
        return {"table_counts": counts, "db_size_bytes": db_size}
    finally:
        db.close()


@router.delete("/db/cleanup")
def cleanup_db(body: CleanupBody, _=Depends(verify_token)):
    if body.older_than_days < 1:
        raise HTTPException(status_code=400, detail="older_than_days must be >= 1")
    allowed = {"alert_articles", "vulnerabilities", "feed_stats", "articles"}
    bad = set(body.tables) - allowed
    if bad:
        raise HTTPException(status_code=400, detail=f"Unknown tables: {bad}")

    db = get_db()
    deleted = {}
    try:
        cutoff = f"datetime('now', '-{body.older_than_days} days')"

        if "alert_articles" in body.tables:
            # Also clean up the articles deduplication table for the same URLs
            if "articles" in body.tables or True:
                old_urls = db.execute(
                    f"SELECT article_url FROM alert_articles WHERE collected < {cutoff}"
                ).fetchall()
                for row in old_urls:
                    db.execute("DELETE FROM articles WHERE id = ?", (row["article_url"],))

            cursor = db.execute(
                f"DELETE FROM alert_articles WHERE collected < {cutoff}"
            )
            deleted["alert_articles"] = cursor.rowcount

        if "vulnerabilities" in body.tables:
            cursor = db.execute(
                f"DELETE FROM vulnerabilities WHERE detected < {cutoff}"
            )
            deleted["vulnerabilities"] = cursor.rowcount

        if "feed_stats" in body.tables:
            cursor = db.execute(
                f"DELETE FROM feed_stats WHERE run_time < {cutoff}"
            )
            deleted["feed_stats"] = cursor.rowcount

        if "articles" in body.tables and "alert_articles" not in body.tables:
            # Standalone articles cleanup: remove orphaned dedup entries
            cursor = db.execute(
                "DELETE FROM articles WHERE id NOT IN (SELECT article_url FROM alert_articles)"
            )
            deleted["articles"] = cursor.rowcount

        db.commit()
        return {"deleted": deleted}
    finally:
        db.close()


@router.delete("/db/articles/{article_id}", status_code=204)
def delete_article(article_id: int, _=Depends(verify_token)):
    db = get_db()
    try:
        row = db.execute(
            "SELECT article_url FROM alert_articles WHERE id = ?", (article_id,)
        ).fetchone()
        if not row:
            raise HTTPException(status_code=404, detail="Article not found")
        url = row["article_url"]
        db.execute("DELETE FROM alert_articles WHERE id = ?", (article_id,))
        db.execute("DELETE FROM vulnerabilities WHERE article_url = ?", (url,))
        db.execute("DELETE FROM articles WHERE id = ?", (url,))
        db.commit()
    finally:
        db.close()
