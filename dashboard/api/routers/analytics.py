from fastapi import APIRouter
from ..db import get_db

router = APIRouter()


@router.get("/alerts-over-time")
def alerts_over_time(days: int = 30, granularity: str = "day"):
    fmt = "%Y-%m-%d" if granularity == "day" else "%Y-%W"
    conn = get_db()
    rows = conn.execute(
        f"""
        SELECT strftime('{fmt}', collected) AS date,
               category,
               COUNT(*) AS count
        FROM alert_articles
        WHERE collected >= datetime('now', '-' || ? || ' days')
        GROUP BY date, category
        ORDER BY date
        """,
        (days,),
    ).fetchall()
    conn.close()
    return [dict(r) for r in rows]


@router.get("/by-category")
def by_category():
    conn = get_db()
    total_row = conn.execute("SELECT COUNT(*) AS n FROM alert_articles").fetchone()
    total = total_row["n"] or 1
    rows = conn.execute(
        "SELECT category, COUNT(*) AS count FROM alert_articles GROUP BY category ORDER BY count DESC"
    ).fetchall()
    conn.close()
    return [{"category": r["category"], "count": r["count"], "pct": round(r["count"] / total * 100, 1)} for r in rows]


@router.get("/vulns-by-severity")
def vulns_by_severity():
    conn = get_db()
    rows = conn.execute(
        """
        SELECT
            CASE
                WHEN cvss_score IS NULL       THEN 'Unknown'
                WHEN cvss_score >= 9.0        THEN 'Critical'
                WHEN cvss_score >= 7.0        THEN 'High'
                WHEN cvss_score >= 4.0        THEN 'Medium'
                ELSE                               'Low'
            END AS severity,
            COUNT(*) AS count
        FROM vulnerabilities
        GROUP BY severity
        ORDER BY
            CASE severity
                WHEN 'Critical' THEN 1
                WHEN 'High'     THEN 2
                WHEN 'Medium'   THEN 3
                WHEN 'Low'      THEN 4
                ELSE                 5
            END
        """
    ).fetchall()
    conn.close()
    return [dict(r) for r in rows]


@router.get("/by-source")
def by_source(days: int = 30):
    conn = get_db()
    rows = conn.execute(
        """
        SELECT source, COUNT(*) AS count
        FROM alert_articles
        WHERE collected >= datetime('now', '-' || ? || ' days')
        GROUP BY source
        ORDER BY count DESC
        """,
        (days,),
    ).fetchall()
    conn.close()
    return [dict(r) for r in rows]
