import requests
import streamlit as st

API_BASE = "http://localhost:8888"


def _get(path: str, params: dict = None):
    try:
        r = requests.get(f"{API_BASE}{path}", params=params, timeout=10)
        r.raise_for_status()
        return r.json()
    except Exception as e:
        st.error(f"API error: {e}")
        return None


def _post(path: str, json: dict = None, token: str = None):
    headers = {"Authorization": f"Bearer {token}"} if token else {}
    try:
        r = requests.post(f"{API_BASE}{path}", json=json, headers=headers, timeout=30)
        r.raise_for_status()
        return r.json() if r.content else {}
    except requests.HTTPError as e:
        st.error(f"API error {e.response.status_code}: {e.response.text}")
        return None
    except Exception as e:
        st.error(f"API error: {e}")
        return None


def _patch(path: str, json: dict = None, token: str = None):
    headers = {"Authorization": f"Bearer {token}"} if token else {}
    try:
        r = requests.patch(f"{API_BASE}{path}", json=json, headers=headers, timeout=10)
        r.raise_for_status()
        return r.json() if r.content else {}
    except requests.HTTPError as e:
        st.error(f"API error {e.response.status_code}: {e.response.text}")
        return None
    except Exception as e:
        st.error(f"API error: {e}")
        return None


def _delete(path: str, json: dict = None, token: str = None):
    headers = {"Authorization": f"Bearer {token}"} if token else {}
    try:
        r = requests.delete(f"{API_BASE}{path}", json=json, headers=headers, timeout=10)
        if r.status_code == 204:
            return {}
        r.raise_for_status()
        return r.json() if r.content else {}
    except requests.HTTPError as e:
        st.error(f"API error {e.response.status_code}: {e.response.text}")
        return None
    except Exception as e:
        st.error(f"API error: {e}")
        return None


# ---------------------------------------------------------------------------
# Admin — Settings
# ---------------------------------------------------------------------------

def admin_get_settings(token: str):
    headers = {"Authorization": f"Bearer {token}"}
    try:
        r = requests.get(f"{API_BASE}/admin/settings", headers=headers, timeout=5)
        r.raise_for_status()
        return r.json()
    except requests.HTTPError as e:
        return {"error": e.response.status_code}
    except Exception as e:
        return {"error": str(e)}


def admin_update_settings(api_port: int = None, dashboard_port: int = None, token: str = None):
    payload = {}
    if api_port is not None:
        payload["api_port"] = api_port
    if dashboard_port is not None:
        payload["dashboard_port"] = dashboard_port
    return _patch("/admin/settings", json=payload, token=token)


# ---------------------------------------------------------------------------
# Admin — RSS Feeds
# ---------------------------------------------------------------------------

def admin_list_feeds(token: str):
    headers = {"Authorization": f"Bearer {token}"}
    try:
        r = requests.get(f"{API_BASE}/admin/rss-feeds", headers=headers, timeout=10)
        r.raise_for_status()
        return r.json()
    except Exception as e:
        st.error(f"API error: {e}")
        return None


def admin_add_feed(url: str, source_name: str, weight: int, token: str):
    return _post("/admin/rss-feeds", json={"url": url, "source_name": source_name, "weight": weight}, token=token)


def admin_edit_feed(feed_id: int, payload: dict, token: str):
    return _patch(f"/admin/rss-feeds/{feed_id}", json=payload, token=token)


def admin_delete_feed(feed_id: int, token: str):
    return _delete(f"/admin/rss-feeds/{feed_id}", token=token)


def admin_test_feed(feed_id: int, token: str):
    return _post(f"/admin/rss-feeds/{feed_id}/test", token=token)


# ---------------------------------------------------------------------------
# Admin — Collection
# ---------------------------------------------------------------------------

def admin_run_collection(token: str):
    return _post("/admin/collection/run", token=token)


def admin_collection_status(token: str):
    headers = {"Authorization": f"Bearer {token}"}
    try:
        r = requests.get(f"{API_BASE}/admin/collection/status", headers=headers, timeout=5)
        r.raise_for_status()
        return r.json()
    except Exception as e:
        st.error(f"API error: {e}")
        return None


# ---------------------------------------------------------------------------
# Admin — Database
# ---------------------------------------------------------------------------

def admin_db_stats(token: str):
    headers = {"Authorization": f"Bearer {token}"}
    try:
        r = requests.get(f"{API_BASE}/admin/db/stats", headers=headers, timeout=10)
        r.raise_for_status()
        return r.json()
    except Exception as e:
        st.error(f"API error: {e}")
        return None


def admin_cleanup(older_than_days: int, tables: list, token: str):
    return _delete("/admin/db/cleanup", json={"older_than_days": older_than_days, "tables": tables}, token=token)


def admin_delete_article(article_id: int, token: str):
    return _delete(f"/admin/db/articles/{article_id}", token=token)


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
