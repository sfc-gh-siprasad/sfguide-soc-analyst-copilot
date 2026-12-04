"""Shared state, the Sample / Live switch, and simulated-AI pacing."""

import concurrent.futures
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
                # Don't silently swap in Sample data: say what failed and stop, so the reader knows.
                st.error(f"Could not read from Snowflake: {exc}", icon=":material/error:",
                         title="Live mode is unavailable")
                st.caption("Check that sql/setup.sql ran and the connection can use SOC_DEMO_ROLE, or switch to Sample.")
                st.stop()
    if data is None:
        data = _sample()
    e = data["enriched"]
    return {"live": live, "enriched": e, "queue": priority.queue(e), "incidents": data["incidents"],
            "runbooks": data["runbooks"]}


def staged(steps: list, call=None) -> dict:
    """Run an AI step behind the same staged progress in both modes.

    Sample mode (call is None): show the steps over 4-8 seconds with jitter.
    Live mode: run call() in a worker thread and advance the same steps until it returns,
    then report the measured latency. Returns {"value", "error", "seconds"}.
    """
    start = time.monotonic()
    future = None
    if call is not None:
        future = concurrent.futures.ThreadPoolExecutor(max_workers=1).submit(call)
    per_step = random.uniform(4, 8) * DELAY / len(steps) if call is None else 3.0
    with st.status(":shimmer[Working]", type="compact", expanded=True) as outer:
        for i, step in enumerate(steps):
            last = i == len(steps) - 1
            with st.status(step, type="step") as s:
                if future is None:
                    time.sleep(per_step)
                elif last:
                    while not future.done():
                        time.sleep(0.2)
                else:
                    # Advance on a schedule, but don't hold the last step if the call already finished.
                    deadline = time.monotonic() + per_step
                    while time.monotonic() < deadline and not future.done():
                        time.sleep(0.2)
                failed = future is not None and future.done() and future.exception() is not None
                s.update(state="error" if failed and last else "complete")
        seconds = time.monotonic() - start
        value, error = None, None
        if future is not None:
            error = future.exception()
            value = None if error else future.result()
        if error:
            outer.update(label=f"Cortex Agent call failed after {seconds:.1f} s", state="error", expanded=False)
        elif future is not None:
            outer.update(label=f"Cortex Agent responded in {seconds:.1f} s", state="complete", expanded=False)
        else:
            outer.update(label=f"Sample response in {seconds:.1f} s (simulated)", state="complete", expanded=False)
    return {"value": value, "error": str(error) if error else None, "seconds": seconds}


def mode_badge(live: bool, live_text: str):
    if live:
        st.badge(live_text, icon=":material/bolt:", color="green")
    else:
        st.badge("Sample data", icon=":material/science:", color="gray")
