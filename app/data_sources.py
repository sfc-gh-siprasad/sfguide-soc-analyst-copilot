"""One data interface, two sources: bundled CSVs (Sample) and Snowflake (Live).

Live locally:  SNOWFLAKE_CONNECTION_NAME=<connection> streamlit run app/streamlit_app.py
In Streamlit in Snowflake the active Snowpark session is used automatically.
Live mode reads the ALERT_ENRICHED view, so priorities come from SQL; it calls Cortex Search
for similar incidents and the Cortex Agent for triage notes and chat, and writes analyst
decisions to TRIAGE_DECISIONS.
"""

import json
import os
from pathlib import Path

import pandas as pd

DATA = Path(__file__).resolve().parents[1] / "data"
DB, SCHEMA = "SOC_COPILOT", "DATA"
ROLE, WAREHOUSE = "SOC_DEMO_ROLE", "SOC_DEMO_WH"
AGENT, SEARCH = "SOC_ANALYST_AGENT", "SOC_KNOWLEDGE"
TABLES = ("teams", "assets", "users", "vulnerabilities", "threat_intel", "alerts", "incidents", "runbooks")

_CONN = None


class LiveUnavailable(Exception):
    pass


def sample_frames() -> dict:
    return {n: pd.read_csv(DATA / f"{n}.csv", keep_default_na=False, na_values=[""]) for n in TABLES}


def live_configured() -> bool:
    if os.environ.get("SNOWFLAKE_CONNECTION_NAME"):
        return True
    try:
        from snowflake.snowpark.context import get_active_session
        get_active_session()
        return True
    except Exception:
        return False


def _session():
    global _CONN
    try:
        from snowflake.snowpark.context import get_active_session
        return "snowpark", get_active_session()
    except Exception:
        pass
    if _CONN is not None and not _CONN.is_closed():
        return "connector", _CONN
    try:
        import snowflake.connector
    except ImportError as exc:
        raise LiveUnavailable("Install snowflake-connector-python to use Live mode.") from exc
    name = os.environ.get("SNOWFLAKE_CONNECTION_NAME")
    if not name:
        raise LiveUnavailable("Set SNOWFLAKE_CONNECTION_NAME to a connection in your Snowflake config.")
    try:
        # qmark binding (?): Snowpark's Session.sql only supports ?, so one query text works on both paths.
        _CONN = snowflake.connector.connect(connection_name=name, role=ROLE, warehouse=WAREHOUSE, database=DB,
                                            paramstyle="qmark",
                                            schema=SCHEMA, enable_server_session_keep_alive_auto_detection=False)
    except Exception as exc:
        raise LiveUnavailable(f"Could not connect with '{name}': {exc}") from exc
    return "connector", _CONN


def query(sql: str, params: list | None = None) -> pd.DataFrame:
    kind, h = _session()
    if kind == "snowpark":
        df = h.sql(sql, params=params).to_pandas()
    else:
        cur = h.cursor()
        try:
            cur.execute(sql, params)
            df = cur.fetch_pandas_all() if cur.description else pd.DataFrame()
        finally:
            cur.close()
    df.columns = [c.lower() for c in df.columns]
    return df


def live_frames() -> dict:
    frames = {n: query(f"SELECT * FROM {DB}.{SCHEMA}.{n}") for n in ("incidents", "runbooks")}
    frames["enriched"] = query(f"SELECT * FROM {DB}.{SCHEMA}.ALERT_ENRICHED")
    return frames


def search_incidents(text: str, k: int = 3) -> pd.DataFrame:
    """Similar past incidents from the SOC_KNOWLEDGE Cortex Search service."""
    body = json.dumps({"query": text, "columns": ["doc_id", "title", "category", "content"],
                       "filter": {"@eq": {"doc_type": "Past incident"}}, "limit": k})
    df = query(f"SELECT SNOWFLAKE.CORTEX.SEARCH_PREVIEW('{DB}.{SCHEMA}.{SEARCH}', ?) AS r", [body])
    rows = json.loads(df.iloc[0]["r"]).get("results", [])
    return pd.DataFrame([{"incident_id": r["doc_id"], "title": r["title"], "content": r["content"]} for r in rows])


def save_decision(alert_id: str, action: str, note: str) -> None:
    query(f"INSERT INTO {DB}.{SCHEMA}.TRIAGE_DECISIONS (alert_id, action, note) VALUES (?, ?, ?)",
          [alert_id, action, note])


def decisions() -> pd.DataFrame:
    return query(f"SELECT alert_id, action, note, decided_at FROM {DB}.{SCHEMA}.TRIAGE_DECISIONS ORDER BY decided_at DESC")


def _agent_call(question: str):
    body = {"messages": [{"role": "user", "content": [{"type": "text", "text": question}]}], "stream": False}
    path = f"/api/v2/databases/{DB}/schemas/{SCHEMA}/agents/{AGENT}:run"
    kind, h = _session()
    if kind == "snowpark":
        import _snowflake
        resp = _snowflake.send_snow_api_request("POST", path, {}, {}, body, None, 200000)
        if resp.get("status", 200) >= 400:
            raise LiveUnavailable(f"Agent call failed: {resp.get('content')}")
        return resp.get("content")
    import requests
    r = requests.post(f"https://{h.host}{path}", data=json.dumps(body), timeout=210,
                      headers={"Authorization": f'Snowflake Token="{h.rest.token}"',
                               "Content-Type": "application/json", "Accept": "application/json"})
    if r.status_code >= 400:
        raise LiveUnavailable(f"Agent call failed ({r.status_code}): {r.text[:300]}")
    return r.text


def _parse(content) -> dict:
    """Pull answer text, generated SQL, a result table and cited documents from an agent response."""
    text, sql, table, sources = [], None, None, {}
    events = []
    if isinstance(content, str):
        try:
            events = [json.loads(content)]
        except json.JSONDecodeError:
            for line in content.splitlines():
                if line.startswith("data:") and "[DONE]" not in line:
                    try:
                        events.append(json.loads(line[5:].strip()))
                    except json.JSONDecodeError:
                        pass
    else:
        events = content if isinstance(content, list) else [content]

    def walk(node):
        nonlocal sql, table
        if isinstance(node, dict):
            if node.get("type") == "text" and isinstance(node.get("text"), str):
                text.append(node["text"])
            if isinstance(node.get("sql"), str):
                sql = node["sql"]
            rs = node.get("result_set")
            if isinstance(rs, dict) and rs.get("data") is not None:
                cols = [c["name"] for c in rs.get("resultSetMetaData", {}).get("rowType", [])]
                table = pd.DataFrame(rs["data"], columns=cols or None)
            for res in node.get("search_results", []) or []:
                if isinstance(res, dict) and res.get("doc_id"):
                    sources[res["doc_id"]] = res.get("doc_title") or res.get("title") or res["doc_id"]
            for k, v in node.items():
                if k != "result_set":
                    walk(v)
        elif isinstance(node, list):
            for v in node:
                walk(v)

    for ev in events:
        walk(ev.get("data", ev) if isinstance(ev, dict) else ev)
    return {"text": "".join(text).strip(), "sql": sql, "table": table,
            "sources": [{"id": k, "title": v} for k, v in sources.items()]}


def ask_agent(question: str) -> dict:
    p = _parse(_agent_call(question))
    return {"answer": p["text"] or "The agent returned no text.", "table": p["table"], "sql": p["sql"],
            "sources": p["sources"], "mocked": False}
