import requests
import streamlit as st

API_BASE = "http://localhost:8000"


def _get(path: str, params: dict = None):
    try:
        r = requests.get(f"{API_BASE}{path}", params=params, timeout=10)
        r.raise_for_status()
        return r.json()
    except Exception as e:
        st.error(f"API error: {e}")
        return None


@st.cache_data(ttl=300)
def get_kpis(days: int = 30):
    return _get("/overview/kpis", {"days": days})


@st.cache_data(ttl=300)
def get_sources():
    return _get("/alerts/sources") or []


@st.cache_data(ttl=300)
def get_alerts(category=None, source=None, min_score=0, date_from=None, date_to=None, limit=50, offset=0):
    params = {"min_score": min_score, "limit": limit, "offset": offset}
    if category:
        params["category"] = category
    if source:
        params["source"] = source
    if date_from:
        params["date_from"] = str(date_from)
    if date_to:
        params["date_to"] = str(date_to)
    return _get("/alerts", params)


@st.cache_data(ttl=300)
def get_vulns(exploited_only=False, min_cvss=0.0, cve_id=None, limit=50, offset=0):
    params = {"exploited_only": exploited_only, "min_cvss": min_cvss, "limit": limit, "offset": offset}
    if cve_id:
        params["cve_id"] = cve_id
    return _get("/vulns", params)


@st.cache_data(ttl=300)
def get_feeds(source=None, category=None, limit=100, offset=0):
    params = {"limit": limit, "offset": offset}
    if source:
        params["source"] = source
    if category:
        params["category"] = category
    return _get("/feeds", params)


@st.cache_data(ttl=300)
def get_feed_stats(days: int = 7):
    return _get("/feeds/stats", {"days": days}) or []


@st.cache_data(ttl=300)
def get_analytics_time(days: int = 30, granularity: str = "day"):
    return _get("/analytics/alerts-over-time", {"days": days, "granularity": granularity}) or []


@st.cache_data(ttl=300)
def get_analytics_category():
    return _get("/analytics/by-category") or []


@st.cache_data(ttl=300)
def get_analytics_severity():
    return _get("/analytics/vulns-by-severity") or []


@st.cache_data(ttl=300)
def get_analytics_source(days: int = 30):
    return _get("/analytics/by-source", {"days": days}) or []
