import sys
import os
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import streamlit as st
import io
import csv
from api_client import get_alerts, get_sources

st.set_page_config(page_title="Alerts Monitor", page_icon="🚨", layout="wide")
st.title("Alerts Monitor")

# Sidebar filters
st.sidebar.header("Filters")
sources = [""] + get_sources()
category = st.sidebar.selectbox("Category", ["", "vuln", "news", "reg"], format_func=lambda x: x or "All")
source = st.sidebar.selectbox("Source", sources, format_func=lambda x: x or "All")
min_score = st.sidebar.slider("Min score", 0, 20, 0)
date_from = st.sidebar.date_input("From date", value=None)
date_to = st.sidebar.date_input("To date", value=None)

# Pagination
page = st.sidebar.number_input("Page", min_value=1, value=1, step=1)
page_size = 50
offset = (page - 1) * page_size

data = get_alerts(
    category=category or None,
    source=source or None,
    min_score=min_score,
    date_from=date_from,
    date_to=date_to,
    limit=page_size,
    offset=offset,
)

if not data:
    st.warning("Could not load data. Make sure the API is running.")
    st.stop()

total = data["total"]
items = data["items"]

st.markdown(f"**{total}** alerts found")

if items:
    # Build display-friendly list
    display = []
    for item in items:
        display.append({
            "Date": item.get("collected", "")[:19],
            "Category": item.get("category", ""),
            "Source": item.get("source", ""),
            "Score": item.get("score", ""),
            "Title": item.get("title", ""),
            "URL": item.get("article_url", ""),
        })

    st.dataframe(display, use_container_width=True)

    # CSV export
    buf = io.StringIO()
    writer = csv.DictWriter(buf, fieldnames=display[0].keys())
    writer.writeheader()
    writer.writerows(display)
    st.download_button("Export CSV", buf.getvalue(), "alerts.csv", "text/csv")

    # Page info
    total_pages = max(1, (total + page_size - 1) // page_size)
    st.caption(f"Page {page} of {total_pages}")
else:
    st.info("No alerts match the current filters.")
