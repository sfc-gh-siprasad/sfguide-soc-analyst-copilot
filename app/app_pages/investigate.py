import pandas as pd
import streamlit as st

import common
import data_sources as ds
import knowledge
import priority

ctx = common.header("Investigate", "Everything an analyst gathers by hand, on one screen")
q, incidents, runbooks = ctx["queue"], ctx["incidents"], ctx["runbooks"]

ids = q["alert_id"].tolist()
default = st.session_state.get("alert_id", ids[0])
label = dict(zip(q["alert_id"], q["priority"] + " · " + q["alert_id"] + " · " + q["rule_name"] + " · " + q["hostname"]))
aid = st.selectbox("Alert", ids, index=ids.index(default) if default in ids else 0, format_func=label.get)
st.session_state.alert_id = aid
row = q[q["alert_id"] == aid].iloc[0]
why = priority.why(row)

with st.container(horizontal=True):
    st.metric("Priority", f"{row['priority']} · {int(row['priority_score'])}", border=True)
    st.metric("Detection", row["rule_name"], f"{row['source']} · {row['severity']}", delta_color="off",
              delta_arrow="off", border=True)
    st.metric("Host", row["hostname"], f"{row['asset_type']} · criticality {int(row['criticality'])}",
              delta_color="off", delta_arrow="off", border=True)
    st.metric("Raised", row["alert_ts"].strftime("%b %d, %H:%M"), row["status"], delta_color="off", delta_arrow="off",
              border=True)
st.caption(row["description"])

left, right = st.columns([1, 1])
with left:
    with st.container(border=True):
        st.subheader("Enrichment")
        common.mode_badge(ctx["live"], "Joined in the ALERT_ENRICHED view")
        user = row["user_name"] if isinstance(row["user_name"], str) and row["user_name"] else "No user on this alert"
        facts = pd.DataFrame({"": ["Business service", "Owner", "Internet-facing", "User", "Privileged",
                                   "Known-exploited vulnerabilities", "Threat intel", "Related alerts (24 h)",
                                   "Rule true-positive rate"],
                              "Value": [f"{row['business_service']} (Tier {int(row['service_tier'])})", row["owner_team"],
                                        "Yes" if row["internet_facing"] else "No", user,
                                        "Yes" if row["privileged"] else "No", str(int(row["kev_count"])),
                                        f"{row['dest_indicator']}: {row['threat_name']} ({row['ti_confidence']})"
                                        if isinstance(row["threat_name"], str) and row["threat_name"] else "No match",
                                        str(int(row["related_alerts"])),
                                        f"{row['rule_tp_rate']:.0%} of {int(row['rule_closed_alerts'])} closed"
                                        if pd.notna(row["rule_tp_rate"]) else "No closed alerts yet"]}).set_index("")
        st.table(facts)
    with st.container(border=True):
        st.subheader("Why this priority")
        parts = pd.DataFrame([{"Factor": priority.FACTORS[k], "Points": int(row[k])} for k in priority.FACTORS if row[k]])
        st.bar_chart(parts, x="Factor", y="Points", horizontal=True, sort="-Points", x_label="", y_label="Points",
                     color="#0E7C66", alt="Points each context factor adds to this alert's priority score")

with right:
    query_text = knowledge.search_query(row)
    rb = knowledge.runbook(row, runbooks)
    if ctx["live"]:
        try:
            sim = ds.search_incidents(query_text)
            sim_error = None
        except Exception as exc:
            sim, sim_error = pd.DataFrame(), str(exc)
    else:
        sim, sim_error = knowledge.similar_incidents(row, incidents), None
    with st.container(border=True):
        st.subheader("Triage note")
        key = f"note_{aid}_{ctx['live']}"
        if st.button("Draft triage note", icon=":material/edit_note:", type="primary", key=f"draft_{aid}"):
            steps = ["Enriching with asset and owner context", "Searching past incidents with Cortex Search",
                     "Matching the runbook", "Drafting the triage note with the Cortex Agent"]
            if ctx["live"]:
                prompt = (f"Draft a triage note for alert {aid}: {row['rule_name']} on host {row['hostname']} "
                          f"({row['asset_type']}, {row['business_service']}, Tier {int(row['service_tier'])}, "
                          f"criticality {int(row['criticality'])}). {row['description']}. User: {user}; privileged: "
                          f"{bool(row['privileged'])}. Threat intel: {row['threat_name'] or 'none'}. Known-exploited "
                          f"vulnerabilities on host: {int(row['kev_count'])}. Related alerts in 24 hours: "
                          f"{int(row['related_alerts'])}. Priority {row['priority']} ({int(row['priority_score'])}). "
                          "Search past incidents and runbooks for similar cases and next steps.")
                run = common.staged(steps, call=lambda: ds.ask_agent(prompt))
                if run["error"]:
                    st.session_state[key] = {"error": run["error"], "seconds": run["seconds"]}
                else:
                    st.session_state[key] = {**run["value"], "seconds": run["seconds"]}
            else:
                run = common.staged(steps)
                st.session_state[key] = {"answer": knowledge.triage_note(row, sim, rb, why), "mocked": True,
                                         "sources": [], "seconds": run["seconds"]}
        note = st.session_state.get(key)
        if note and not note.get("error") and st.session_state.get(f"note_seeded_{key}") is None:
            st.session_state[f"note_text_{aid}"] = note["answer"]  # start the analyst note from the draft
            st.session_state[f"note_seeded_{key}"] = True
        if note and note.get("error"):
            st.error(note["error"], icon=":material/error:",
                     title=f"The Cortex Agent call failed after {note['seconds']:.1f} s")
            st.caption("Nothing was copied into the analyst note. Try again, or write the note yourself.")
        elif note:
            if note["mocked"]:
                st.badge("Sample AI response", icon=":material/info:", color="orange")
            else:
                st.badge(f"Generated by the Cortex Agent in {note['seconds']:.1f} s", icon=":material/bolt:",
                         color="green")
            st.markdown(note["answer"])
            if note.get("sources"):
                st.caption("Sources: " + ", ".join(f"{s['id']} {s['title']}" for s in note["sources"]))
            st.caption("A draft for the analyst to review. It does not decide the alert.")
        else:
            st.caption("The copilot combines the enrichment, similar incidents and the runbook into a note you can edit.")

    with st.container(border=True):
        st.subheader("Similar past incidents")
        if ctx["live"]:
            st.badge("Cortex Search over past incidents", icon=":material/bolt:", color="green")
            if sim_error:
                st.caption(f"Cortex Search call failed: {sim_error}")
            for r in sim.itertuples():
                st.markdown(f"**{r.incident_id}** · {r.title}")
                st.caption(r.content[:220] + ("…" if len(r.content) > 220 else ""))
        else:
            st.badge("Sample: keyword match on bundled incidents", icon=":material/science:", color="gray")
            for r in sim.itertuples():
                st.markdown(f"**{r.incident_id}** · {r.title}")
                st.caption(f"Resolution: {r.resolution}")
        with st.expander(f"Runbook: {rb['title']}", icon=":material/menu_book:"):
            for i, s in enumerate(knowledge.steps(rb["content"]), 1):
                st.markdown(f"{i}. {s}")

with st.container(border=True):
    st.subheader("Decide")
    with st.form(f"decide_{aid}", border=False):
        action = st.segmented_control("Action", ["Escalate", "Contain", "Close as benign"], default="Escalate")
        text = st.text_area("Analyst note", key=f"note_text_{aid}", height=120, placeholder="Add what you checked and why")
        if st.form_submit_button("Record decision", icon=":material/task_alt:"):
            quoted = (text.strip().splitlines() or ["(no note)"])[0].replace("*", "")[:80]
            if ctx["live"]:
                try:
                    ds.save_decision(aid, action, text)
                    st.success(f"Recorded **{action}** for {aid} in TRIAGE_DECISIONS. Note: “{quoted}”", icon=":material/check_circle:")
                except Exception as exc:
                    st.error(f"Could not record the decision: {exc}")
            else:
                st.session_state.setdefault("decisions", []).append({"alert_id": aid, "action": action, "note": text})
                st.success(f"Recorded **{action}** for {aid} in this session (Sample mode keeps decisions in memory). "
                           f"Note: “{quoted}”",
                           icon=":material/check_circle:")
