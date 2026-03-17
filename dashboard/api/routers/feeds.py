from fastapi import APIRouter, Query
from typing import Optional
from ..db import get_db

router = APIRouter()


@router.get("")
def get_feeds(
    source: Optional[str] = None,
    category: Optional[str] = None,
    limit: int = Query(default=100, le=500),
    offset: int = 0,
):
    conn = get_db()

    conditions = []
    params: list = []

    if source:
        conditions.append("source LIKE ?")
        params.append(f"%{source}%")
    if category:
        conditions.append("category = ?")
        params.append(category)

    where = ("WHERE " + " AND ".join(conditions)) if conditions else ""

    total = conn.execute(
        f"SELECT COUNT(*) FROM alert_articles {where}", params
    ).fetchone()[0]

    rows = conn.execute(
        f"""
        SELECT id, article_url, title, category, source, score, published, collected
        FROM alert_articles {where}
        ORDER BY collected DESC
        LIMIT ? OFFSET ?
        """,
        params + [limit, offset],
    ).fetchall()
    conn.close()

    return {"total": total, "items": [dict(r) for r in rows]}


@router.get("/stats")
def get_feed_stats(days: int = 7):
    conn = get_db()
    rows = conn.execute(
        """
        SELECT
            source,
            COUNT(*)         AS total_runs,
            SUM(entries_seen)  AS total_seen,
            SUM(entries_new)   AS total_new,
            SUM(entries_sent)  AS total_sent,
            MAX(run_time)      AS last_run
        FROM feed_stats
        WHERE run_time >= datetime('now', '-' || ? || ' days')
        GROUP BY source
        ORDER BY total_sent DESC
        """,
        (days,),
    ).fetchall()
    conn.close()
    return [dict(r) for r in rows]
