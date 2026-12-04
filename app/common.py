"""Shared state, the Sample / Live switch, and simulated-AI pacing."""

import os
import random
import time

import streamlit as st

import data_sources as ds
import priority

SAMPLE, LIVE = "Sample", "Live"
ASSETS = os.path.join(os.path.dirname(__file__), "assets")
# Sample-mode AI answers wait 4-8 seconds like real calls. Tests and screenshot capture set
# SOC_SAMPLE_DELAY=0 to skip the wait; readers never need to.
DELAY = float(os.environ.get("SOC_SAMPLE_DELAY", "1"))


@st.cache_data(ttl="1h", show_spinner="Loading sample data")
def _sample():
    f = priority.prepare(ds.sample_frames())
    return {"enriched": priority.enrich(f), "incidents": f["incidents"], "runbooks": f["runbooks"]}


@st.cache_data(ttl="10m", show_spinner="Reading ALERT_ENRICHED from Snowflake")
def _live():
    f = ds.live_frames()
    e = f["enriched"]
    for c in ("alert_ts", "acknowledged_ts", "closed_ts"):
        e[c] = __import__("pandas").to_datetime(e[c])
    for c in ("user_id", "user_name", "dest_indicator", "disposition", "threat_name", "ti_confidence"):
        e[c] = e[c].fillna("")
    e["is_open"] = e["status"].ne("Closed")
    e["privileged"] = e["privileged"].fillna(False).astype(bool)
    return {"enriched": e, "incidents": f["incidents"], "runbooks": f["runbooks"]}


def header(title: str, caption: str = "") -> dict:
    """Wordmark, page title and the Sample / Live switch. Returns the data context."""
    st.logo(os.path.join(ASSETS, "wordmark.svg"), icon_image=os.path.join(ASSETS, "icon.svg"), size="large")
    # Widget state is scoped to a page, so the choice lives in a plain session key and the
    # switch on each page is seeded from it.
    if "data_mode" not in st.session_state:
        st.session_state.data_mode = LIVE if ds.live_configured() else SAMPLE
    st.session_state.mode_switch = st.session_state.data_mode

    def _changed():
        st.session_state.data_mode = st.session_state.mode_switch or st.session_state.data_mode

    left, right = st.columns([5, 2], vertical_alignment="bottom")
    with left:
        st.title(title)
        if caption:
            st.caption(caption)
    with right:
        st.segmented_control("Data", [SAMPLE, LIVE], key="mode_switch", on_change=_changed, label_visibility="collapsed",
                             help="Sample runs on bundled synthetic data with no account. Live runs against Snowflake.")
    live = st.session_state.data_mode == LIVE
    data = None
    if live:
        if not ds.live_configured():
            with st.container(border=True):
                st.markdown("**Live mode needs a Snowflake connection.** Run `sql/setup.sql`, then restart with:")
                st.code("SNOWFLAKE_CONNECTION_NAME=<your_connection> streamlit run app/streamlit_app.py", language="bash")
                st.caption("See the README for details. Showing Sample data meanwhile.")
            live = False
        else:
            try:
                data = _live()
            except Exception as exc:
                st.error(f"Could not read from Snowflake: {exc}. Showing Sample data.", icon=":material/error:")
                live = False
    if data is None:
        data = _sample()
    e = data["enriched"]
    return {"live": live, "enriched": e, "queue": priority.queue(e), "incidents": data["incidents"],
            "runbooks": data["runbooks"]}


def staged(steps: list) -> None:
    """Simulated AI pacing for Sample mode: staged steps over 4-8 seconds."""
    total = random.uniform(4, 8) * DELAY
    with st.status("Working", expanded=True) as s:
        for step in steps:
            st.write(step)
            time.sleep(total / len(steps))
        s.update(label="Done", state="complete", expanded=False)


def mode_badge(live: bool, live_text: str):
    if live:
        st.badge(live_text, icon=":material/bolt:", color="green")
    else:
        st.badge("Sample data", icon=":material/science:", color="gray")
