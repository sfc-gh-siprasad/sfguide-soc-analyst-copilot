import pandas as pd
import streamlit as st

import common
import priority

ctx = common.header("Alert inbox", "Open alerts ranked by context-aware priority · data as of 1 November 2026, 09:00")
e, q = ctx["enriched"], ctx["queue"]
common.mode_badge(ctx["live"], "Priorities from the ALERT_ENRICHED view in Snowflake")

k = priority.kpis(e)
PRIORITY_COLORS = {"P1": "#C2410C", "P2": "#D98E04", "P3": "#0E7C66", "P4": "#7C8B85"}


def delta(cur, prev, fmt):
    return None if cur is None or prev is None else fmt(cur - prev)


with st.container(horizontal=True):
    st.metric("Open alerts", f"{k['open']:,}", border=True)
    st.metric("High priority open (P1–P2)", k["high_priority_open"], f"{k['p1_open']} are P1", delta_color="off",
              delta_arrow="off", border=True)
    st.metric("Mean time to acknowledge, 7 days", f"{k['mtta_7d']:.0f} min",
              delta(k["mtta_7d"], k["mtta_prev_7d"], lambda d: f"{d:+.0f} min vs prior 7 days"), delta_color="inverse",
              border=True)
    st.metric("True-positive rate, 7 days", f"{k['tpr_7d']:.0%}",
              delta(k["tpr_7d"], k["tpr_prev_7d"], lambda d: f"{d * 100:+.0f} pts vs prior 7 days"), border=True)

left, right = st.columns([3, 2])
with left:
    with st.container(border=True):
        st.subheader("Alert volume by source")
        daily = e.assign(day=e["alert_ts"].dt.floor("D")).groupby(["day", "source"]).size().rename("Alerts").reset_index()
        st.bar_chart(daily, x="day", y="Alerts", color="source", x_label="", y_label="Alerts per day",
                     alt="Daily alert volume stacked by detection source over the last 30 days")
with right:
    with st.container(border=True):
        st.subheader("Open alerts by priority")
        pr = q["priority"].value_counts().reindex(["P1", "P2", "P3", "P4"], fill_value=0).rename("Alerts").reset_index()
        pr["shade"] = pr["priority"].map(PRIORITY_COLORS)
        st.bar_chart(pr, x="priority", y="Alerts", x_label="", y_label="Open alerts", color="shade",
                     alt="Number of open alerts at each priority level")

with st.container(horizontal=True, vertical_alignment="bottom"):
    pri = st.pills("Priority", ["P1", "P2", "P3", "P4"], selection_mode="multi", default=["P1", "P2", "P3"], key="f_pri")
    src = st.pills("Source", sorted(e["source"].unique()), selection_mode="multi", key="f_src")
    team = st.selectbox("Owning team", ["All teams"] + sorted(e["owner_team"].unique()), key="f_team")
    intel = st.toggle("Threat-intel match only", key="f_intel")

view = q[q["priority"].isin(pri or [])]
if src:
    view = view[view["source"].isin(src)]
if team != "All teams":
    view = view[view["owner_team"] == team]
if intel:
    view = view[view["threat_name"].astype(str) != ""]
view = view.assign(why=view.apply(lambda r: " · ".join(priority.why(r)[:3]), axis=1))

with st.container(border=True):
    st.subheader("Triage queue")
    if view.empty:
        st.info("No open alerts match these filters. Clear a filter to see more.", icon=":material/filter_alt_off:")
    else:
        event = st.dataframe(
            view[["queue_rank", "priority", "priority_score", "alert_ts", "rule_name", "hostname", "user_name",
                  "owner_team", "status", "why"]],
            hide_index=True, on_select="rerun", selection_mode="single-row", key="queue_table", height=430,
            alt="Open alerts ranked by priority; select a row to investigate",
            column_config={
                "queue_rank": st.column_config.NumberColumn("#", width="small"), "priority": "Priority",
                "priority_score": st.column_config.ProgressColumn("Score", min_value=0, max_value=150, format="%d"),
                "alert_ts": st.column_config.DatetimeColumn("Time", format="MMM D HH:mm"), "rule_name": "Detection",
                "hostname": "Host", "user_name": "User", "owner_team": "Owner", "status": "Status",
                "why": st.column_config.TextColumn("Why this priority", width="large"),
            })
        st.caption(f"{len(view):,} of {len(q):,} open alerts. Select a row to investigate it.")
        if event.selection.rows:
            st.session_state.alert_id = view.iloc[event.selection.rows[0]]["alert_id"]
            st.page_link("app_pages/investigate.py", label=f"Investigate {st.session_state.alert_id}",
                         icon=":material/arrow_forward:")
