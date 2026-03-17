from fastapi import APIRouter, Query
from typing import Optional
from ..db import get_db

router = APIRouter()


@router.get("")
def get_alerts(
    category: Optional[str] = None,
    source: Optional[str] = None,
    min_score: int = 0,
    date_from: Optional[str] = None,
    date_to: Optional[str] = None,
    limit: int = Query(default=50, le=500),
    offset: int = 0,
):
    conn = get_db()

    conditions = ["score >= ?"]
    params: list = [min_score]

    if category:
        conditions.append("category = ?")
        params.append(category)
    if source:
        conditions.append("source LIKE ?")
        params.append(f"%{source}%")
    if date_from:
        conditions.append("collected >= ?")
        params.append(date_from)
    if date_to:
        conditions.append("collected <= ?")
        params.append(date_to)

    where = " AND ".join(conditions)

    total = conn.execute(
        f"SELECT COUNT(*) FROM alert_articles WHERE {where}", params
    ).fetchone()[0]

    rows = conn.execute(
        f"SELECT id, article_url, title, category, source, score, summary, published, collected "
        f"FROM alert_articles WHERE {where} ORDER BY collected DESC LIMIT ? OFFSET ?",
        params + [limit, offset],
    ).fetchall()
    conn.close()

    return {"total": total, "items": [dict(r) for r in rows]}


@router.get("/sources")
def get_sources():
    conn = get_db()
    rows = conn.execute(
        "SELECT DISTINCT source FROM alert_articles ORDER BY source"
    ).fetchall()
    conn.close()
    return [r["source"] for r in rows]
