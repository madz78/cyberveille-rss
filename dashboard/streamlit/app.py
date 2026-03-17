import streamlit as st

st.set_page_config(
    page_title="CyberVeille Dashboard",
    page_icon="🛡️",
    layout="wide",
    initial_sidebar_state="expanded",
)

st.sidebar.title("CyberVeille")
st.sidebar.caption("Cybersecurity Monitoring Dashboard")
st.sidebar.divider()

st.title("CyberVeille Dashboard")
st.markdown(
    "Welcome to the CyberVeille cybersecurity monitoring dashboard. "
    "Use the sidebar to navigate between pages."
)
st.info("Navigate using the sidebar to explore alerts, vulnerabilities, feeds, and analytics.")
