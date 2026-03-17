from fastapi import APIRouter, Query
from typing import Optional
from ..db import get_db

router = APIRouter()


@router.get("")
def get_vulns(
    exploited_only: bool = False,
    min_cvss: float = 0.0,
    cve_id: Optional[str] = None,
    limit: int = Query(default=50, le=500),
    offset: int = 0,
):
    conn = get_db()

    conditions = []
    params: list = []

    if exploited_only:
        conditions.append("v.exploited = 1")
    if min_cvss > 0:
        conditions.append("v.cvss_score >= ?")
        params.append(min_cvss)
    if cve_id:
        conditions.append("v.cve_id LIKE ?")
        params.append(f"%{cve_id.upper()}%")

    where = ("WHERE " + " AND ".join(conditions)) if conditions else ""

    total = conn.execute(
        f"SELECT COUNT(*) FROM vulnerabilities v {where}", params
    ).fetchone()[0]

    rows = conn.execute(
        f"""
        SELECT v.id, v.article_url, v.cve_id, v.cvss_score, v.exploited, v.detected,
               a.title, a.source, a.score
        FROM vulnerabilities v
        LEFT JOIN alert_articles a ON v.article_url = a.article_url
        {where}
        ORDER BY v.cvss_score DESC NULLS LAST, v.detected DESC
        LIMIT ? OFFSET ?
        """,
        params + [limit, offset],
    ).fetchall()
    conn.close()

    return {"total": total, "items": [dict(r) for r in rows]}
