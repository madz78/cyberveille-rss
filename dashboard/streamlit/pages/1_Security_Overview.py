import sys
import os
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import streamlit as st
from api_client import get_kpis

st.set_page_config(page_title="Security Overview", page_icon="🛡️", layout="wide")
st.title("Security Overview")

days = st.sidebar.slider("Lookback window (days)", min_value=7, max_value=365, value=30, step=7)

data = get_kpis(days)

if not data:
    st.warning("Could not load data. Make sure the API is running.")
    st.stop()

col1, col2, col3, col4, col5 = st.columns(5)

col1.metric("Total Alerts", data["total_alerts"])
col2.metric("Vulnerabilities", data["total_vulns"])
col3.metric("Critical CVEs (CVSS ≥ 9)", data["critical_vulns"])
col4.metric("Actively Exploited (KEV)", data["exploited_vulns"])
col5.metric("Cyber Incidents", data["total_incidents"])

st.divider()

col_a, col_b = st.columns(2)
col_a.metric("Regulatory Updates", data["regulatory_updates"])

st.caption(f"Data from the last {days} days. Cached for 5 minutes.")
