import sys
import os
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import streamlit as st
from collections import defaultdict
from api_client import get_analytics_time, get_analytics_category, get_analytics_severity, get_analytics_source

st.set_page_config(page_title="Analytics", page_icon="📊", layout="wide")
st.title("Analytics")

days = st.sidebar.slider("Lookback window (days)", 7, 365, 30, step=7)

tab_time, tab_cat, tab_sev, tab_src = st.tabs(
    ["Alerts Over Time", "By Category", "By Severity", "By Source"]
)

# ── Alerts Over Time ──────────────────────────────────────────────────────────
with tab_time:
    st.subheader("Alerts Over Time")
    granularity = st.radio("Granularity", ["day", "week"], horizontal=True)
    rows = get_analytics_time(days=days, granularity=granularity)

    if not rows:
        st.info("No data available.")
    else:
        # Pivot: date → {category: count}
        dates = sorted({r["date"] for r in rows})
        categories = sorted({r["category"] for r in rows})

        pivot = {d: {c: 0 for c in categories} for d in dates}
        for r in rows:
            pivot[r["date"]][r["category"]] = r["count"]

        chart_data = {c: [pivot[d][c] for d in dates] for c in categories}
        chart_data["date"] = dates

        # Streamlit expects a dict with equal-length lists
        import streamlit as st
        st.bar_chart(
            {k: v for k, v in chart_data.items() if k != "date"},
            x_label="Date",
            y_label="Alerts",
        )
        st.caption("Note: dates are shown in index order.")

# ── By Category ───────────────────────────────────────────────────────────────
with tab_cat:
    st.subheader("Alerts by Category")
    rows = get_analytics_category()

    if not rows:
        st.info("No data available.")
    else:
        labels = {"vuln": "Vulnerabilities", "news": "Incidents", "reg": "Regulatory"}
        data = {labels.get(r["category"], r["category"]): r["count"] for r in rows}
        st.bar_chart(data, x_label="Category", y_label="Count")

        for r in rows:
            st.metric(labels.get(r["category"], r["category"]), r["count"], f"{r['pct']}%")

# ── By Severity ───────────────────────────────────────────────────────────────
with tab_sev:
    st.subheader("Vulnerabilities by CVSS Severity")
    rows = get_analytics_severity()

    if not rows:
        st.info("No vulnerability data available.")
    else:
        data = {r["severity"]: r["count"] for r in rows}
        st.bar_chart(data, x_label="Severity", y_label="Count")

        cols = st.columns(len(rows))
        for i, r in enumerate(rows):
            cols[i].metric(r["severity"], r["count"])

# ── By Source ─────────────────────────────────────────────────────────────────
with tab_src:
    st.subheader("Alerts by Source")
    rows = get_analytics_source(days=days)

    if not rows:
        st.info("No data available.")
    else:
        data = {r["source"]: r["count"] for r in rows}
        st.bar_chart(data, x_label="Source", y_label="Count")
