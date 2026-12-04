import streamlit as st

import common
import data_sources as ds
import sample_chat

ctx = common.header("Ask the SOC copilot", "Questions about alerts, detection rules, past incidents and runbooks")
if ctx["live"]:
    st.badge("Powered by Cortex Agents, Cortex Analyst and Cortex Search", icon=":material/bolt:", color="green")
else:
    st.badge("Sample mode: scripted answers computed from the bundled data", icon=":material/science:", color="gray")

hist = f"chat_{ctx['live']}"
st.session_state.setdefault(hist, [])


def render(m):
    if m.get("error"):
        st.error(m["error"], icon=":material/error:", title=f"The Cortex Agent call failed after {m['seconds']:.1f} s")
        return
    st.markdown(m["content"])
    if m.get("mocked"):
        st.badge("Sample AI response", icon=":material/info:", color="orange")
    elif m.get("seconds") is not None:
        st.badge(f"Cortex Agent · {m['seconds']:.1f} s", icon=":material/bolt:", color="green")
    if m.get("table") is not None and len(m["table"]):
        st.dataframe(m["table"], hide_index=True, alt="Result table for the answer above")
    if m.get("sources"):
        st.caption("Sources: " + ", ".join(f"{s['id']} {s['title']}" for s in m["sources"]))
    if m.get("sql"):
        with st.expander("SQL from Cortex Analyst", icon=":material/code:"):
            st.code(m["sql"], language="sql")


def pick(q):
    st.session_state.pending = q


for m in st.session_state[hist]:
    with st.chat_message(m["role"], avatar=":material/person:" if m["role"] == "user" else common.ASSETS + "/icon.svg"):
        render(m)

slot = st.empty()
if not st.session_state[hist]:
    with slot.container():
        st.caption("Try one of these:")
        with st.container(horizontal=True):
            for q in sample_chat.QUESTIONS:
                st.button(q, on_click=pick, args=(q,), key=f"q_{q}", icon=":material/arrow_forward:")

prompt = st.chat_input("Ask about alerts, rules, incidents or runbooks") or st.session_state.pop("pending", None)
if prompt:
    slot.empty()
    st.session_state[hist].append({"role": "user", "content": prompt})
    with st.chat_message("user", avatar=":material/person:"):
        st.markdown(prompt)
    with st.chat_message("assistant", avatar=common.ASSETS + "/icon.svg"):
        steps = ["Planning with the Cortex Agent", "Querying the SOC_OPERATIONS semantic view with Cortex Analyst",
                 "Searching past incidents and runbooks with Cortex Search", "Writing the answer"]
        if ctx["live"]:
            run = common.staged(steps, call=lambda: ds.ask_agent(prompt))
            r = {"error": run["error"]} if run["error"] else run["value"]
        else:
            run = common.staged(steps)
            r = sample_chat.answer(prompt, ctx["enriched"], ctx["incidents"], ctx["runbooks"])
        msg = {"role": "assistant", "content": r.get("answer", ""), "seconds": run["seconds"], "error": r.get("error"),
               **{k: r.get(k) for k in ("table", "sources", "sql", "mocked")}}
        render(msg)
    st.session_state[hist].append(msg)
