"""Sample-mode chat: scripted answers whose numbers are computed from the bundled data.

The wording is templated, not model output, and the app labels it "Sample AI response".
Live mode sends the same questions to the Cortex Agent.
"""

import pandas as pd

import knowledge
import priority

QUESTIONS = [
    "Which detection rules have the lowest true-positive rate this month?",
    "How many high-priority alerts are open by owning team?",
    "Which hosts have open alerts and a threat-intel match?",
    "What is our runbook for C2 beaconing?",
    "Have we seen phishing like the invoice-portal.test campaign before?",
]


def _ans(text, table=None, sources=None, sql=None):
    return {"answer": text, "table": table, "sources": sources or [], "sql": sql, "mocked": True}


def answer(question: str, e: pd.DataFrame, incidents: pd.DataFrame, runbooks: pd.DataFrame) -> dict:
    q = question.lower()
    if "true-positive" in q or "true positive" in q or "noisy" in q:
        t = priority.rule_stats(e)
        t = t[t["closed"] >= 20].head(5).rename(columns={"rule_name": "Rule", "source": "Source", "closed": "Closed",
                                                          "true_positives": "True positives",
                                                          "true_positive_rate": "True-positive rate"})
        top = t.iloc[0]
        t["True-positive rate"] = t["True-positive rate"].map("{:.0%}".format)
        return _ans(f"**{top['Rule']}** has the lowest true-positive rate: **{top['True-positive rate']:.0%}** of "
                    f"{top['Closed']} closed alerts. The five lowest rules with at least 20 closed alerts are below; "
                    "the runbook *Detection tuning for noisy rules* covers how to tune them.", t,
                    sql="SELECT rule_name, true_positive_rate FROM SEMANTIC_VIEW(SOC_OPERATIONS METRICS "
                        "alerts.true_positive_rate, alerts.total_alerts DIMENSIONS alerts.rule_name) ...")
    if "high-priority" in q or "high priority" in q:
        o = e[e["is_open"] & (e["priority_score"] >= priority.HIGH_PRIORITY)]
        t = o.groupby("owner_team").agg(**{"High priority open": ("alert_id", "count"),
                                           "P1": ("priority", lambda s: int((s == "P1").sum()))}) \
             .sort_values(["High priority open", "P1"], ascending=False).reset_index() \
             .rename(columns={"owner_team": "Owning team"})
        top = t.iloc[0]
        return _ans(f"**{len(o)}** high-priority (P1–P2) alerts are open. **{top['Owning team']}** owns the most "
                    f"({top['High priority open']}, of which {top['P1']} are P1).", t)
    if "threat-intel" in q or "threat intel" in q or "ioc" in q:
        o = e[e["is_open"] & (e["threat_name"].astype(str) != "")]
        t = o.groupby(["hostname", "business_service", "threat_name"]).agg(
            **{"Open alerts": ("alert_id", "count"), "Top priority": ("priority_score", "max")}) \
            .sort_values("Top priority", ascending=False).reset_index() \
            .rename(columns={"hostname": "Host", "business_service": "Service", "threat_name": "Threat"})
        return _ans(f"**{t['Host'].nunique()}** hosts have open alerts that match the threat-intel list. "
                    f"**{t.iloc[0]['Host']}** ({t.iloc[0]['Service']}) is the highest priority.", t.head(8))
    if "runbook" in q or "how do we" in q or "beacon" in q:
        rb = runbooks[runbooks["runbook_id"] == "RB-03"].iloc[0]
        steps = "\n".join(f"{i}. {s}" for i, s in enumerate(knowledge.steps(rb["content"]), 1))
        return _ans(f"Our runbook **{rb['title']}** says:\n\n{steps}", sources=[{"id": rb["runbook_id"], "title": rb["title"]}])
    if "phish" in q or "seen" in q or "before" in q:
        p = incidents[incidents["category"] == "Phishing"].sort_values("opened_date", ascending=False)
        t = p[["incident_id", "opened_date", "title", "resolution"]].head(4).rename(
            columns={"incident_id": "Incident", "opened_date": "Opened", "title": "Title", "resolution": "Resolution"})
        return _ans(f"Yes. There are **{len(p)}** past phishing incidents this year. The most recent were "
                    f"resolved by blocking the sender domain, purging the email and resetting credentials for users "
                    f"who clicked. Follow the runbook *Phishing response*.", t,
                    sources=[{"id": r, "title": "Past incident"} for r in t["Incident"]] + [{"id": "RB-01", "title": "Phishing response"}])
    return _ans("Sample mode answers the suggested questions. Switch to Live to ask the Cortex Agent anything about "
                "the alert data, past incidents and runbooks.")
