from fastapi import APIRouter
from ..db import get_db

router = APIRouter()


@router.get("/kpis")
def get_kpis(days: int = 30):
    conn = get_db()
    row = conn.execute("""
        SELECT
            COUNT(*)                                                AS total_alerts,
            SUM(CASE WHEN v.cvss_score >= 9.0 THEN 1 ELSE 0 END)  AS critical_vulns,
            SUM(CASE WHEN v.exploited = 1     THEN 1 ELSE 0 END)   AS exploited_vulns,
            SUM(CASE WHEN a.category = 'news' THEN 1 ELSE 0 END)   AS total_incidents,
            SUM(CASE WHEN a.category = 'reg'  THEN 1 ELSE 0 END)   AS regulatory_updates,
            SUM(CASE WHEN a.category = 'vuln' THEN 1 ELSE 0 END)   AS total_vulns
        FROM alert_articles a
        LEFT JOIN vulnerabilities v ON a.article_url = v.article_url
        WHERE a.collected >= datetime('now', '-' || ? || ' days')
    """, (days,)).fetchone()
    conn.close()

    return {
        "total_alerts":       row["total_alerts"] or 0,
        "critical_vulns":     row["critical_vulns"] or 0,
        "exploited_vulns":    row["exploited_vulns"] or 0,
        "total_incidents":    row["total_incidents"] or 0,
        "regulatory_updates": row["regulatory_updates"] or 0,
        "total_vulns":        row["total_vulns"] or 0,
    }
