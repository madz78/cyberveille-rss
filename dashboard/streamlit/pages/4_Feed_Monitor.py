import sys
import os
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import streamlit as st
from api_client import get_feed_stats, get_feeds, get_sources

st.set_page_config(page_title="Feed Monitor", page_icon="📡", layout="wide")
st.title("Feed Monitor")

# Feed health stats
st.subheader("Feed Health")
stats_days = st.slider("Stats window (days)", 1, 30, 7)
stats = get_feed_stats(days=stats_days)

if stats:
    st.dataframe(stats, use_container_width=True)
else:
    st.info("No feed stats available yet. Run veille.py to collect data.")

st.divider()

# Recent articles
st.subheader("Collected Articles")
col1, col2 = st.columns(2)
sources = [""] + get_sources()
source_filter = col1.selectbox("Source", sources, format_func=lambda x: x or "All")
category_filter = col2.selectbox("Category", ["", "vuln", "news", "reg"], format_func=lambda x: x or "All")

data = get_feeds(source=source_filter or None, category=category_filter or None, limit=200)

if data:
    st.markdown(f"**{data['total']}** articles in database")
    display = []
    for item in data["items"]:
        display.append({
            "Title":      item.get("title", ""),
            "Source":     item.get("source", ""),
            "Category":   item.get("category", ""),
            "Score":      item.get("score", ""),
            "Published":  (item.get("published") or "")[:19],
            "Collected":  (item.get("collected") or "")[:19],
            "URL":        item.get("article_url", ""),
        })
    st.dataframe(display, use_container_width=True)
else:
    st.info("No articles found.")
