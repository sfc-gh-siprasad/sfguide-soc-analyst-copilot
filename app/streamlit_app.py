import streamlit as st

st.set_page_config(page_title="SOC Analyst Copilot", page_icon="app/assets/icon.svg", layout="wide")

with st.sidebar:
    st.caption("Synthetic data. Illustrative logic, not production, security, or compliance advice. "
               "Not an official Snowflake product.")

st.navigation([
    st.Page("app_pages/inbox.py", title="Alert inbox", icon=":material/inbox:", default=True),
    st.Page("app_pages/investigate.py", title="Investigate", icon=":material/travel_explore:"),
    st.Page("app_pages/copilot.py", title="Ask the SOC copilot", icon=":material/forum:"),
]).run()
