import sys
import os
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import streamlit as st
from collections import defaultdict
from api_client import get_alerts, get_sources

st.set_page_config(page_title="Alert History", page_icon="📅", layout="wide")
st.title("Alert History")

# Sidebar filters
st.sidebar.header("Filters")
sources = [""] + get_sources()
category = st.sidebar.selectbox("Category", ["", "vuln", "news", "reg"], format_func=lambda x: x or "All")
source = st.sidebar.selectbox("Source", sources, format_func=lambda x: x or "All")
min_score = st.sidebar.slider("Min score", 0, 20, 0)
date_from = st.sidebar.date_input("From date", value=None)
date_to = st.sidebar.date_input("To date", value=None)

data = get_alerts(
    category=category or None,
    source=source or None,
    min_score=min_score,
    date_from=date_from,
    date_to=date_to,
    limit=500,
)

if not data:
    st.warning("Could not load data. Make sure the API is running.")
    st.stop()

items = data["items"]
total = data["total"]

st.markdown(f"**{total}** alerts in history")

if not items:
    st.info("No alerts match the current filters.")
    st.stop()

# Group by day
by_day = defaultdict(list)
for item in items:
    day = (item.get("collected") or "")[:10]
    by_day[day].append(item)

category_icons = {"vuln": "🔴", "news": "🟡", "reg": "🔵"}

for day in sorted(by_day.keys(), reverse=True):
    day_items = by_day[day]
    with st.expander(f"**{day}** — {len(day_items)} alert(s)", expanded=(day == max(by_day.keys()))):
        for item in day_items:
            icon = category_icons.get(item.get("category", ""), "⚪")
            score = item.get("score", 0)
            title = item.get("title", "No title")
            source_name = item.get("source", "")
            url = item.get("article_url", "#")
            st.markdown(f"{icon} **[{title}]({url})** — `{source_name}` · Score: {score}")
