"""Knowledge lookups for Sample mode: similar past incidents, the matching runbook, and the
templated triage note. Live mode uses Cortex Search and the Cortex Agent instead (data_sources.py).
"""

import re

import pandas as pd

CATEGORY = {
    "Phishing email reported": "Phishing", "Malicious link clicked": "Phishing", "Suspicious attachment delivered": "Phishing",
    "Suspicious PowerShell encoded command": "Malware", "Malicious macro execution": "Malware",
    "Unsigned binary executed": "Malware", "Credential dumping tool detected": "Malware",
    "Beaconing to rare domain": "C2", "Connection to known C2 indicator": "C2", "Large outbound data transfer": "C2",
    "Port scan from internal host": "C2",
    "Impossible travel sign-in": "Account compromise", "Sign-in from new country": "Account compromise",
    "MFA push spam": "Account compromise", "New admin account created": "Account compromise",
    "Password spray detected": "Account compromise", "Access key used from new location": "Account compromise",
    "Mass file rename": "Ransomware precursor", "Shadow copy deletion": "Ransomware precursor",
    "Public storage bucket created": "Cloud misconfiguration", "Security group opened to internet": "Cloud misconfiguration",
    "PowerShell encoded command (developer tools)": "False positive",
}
RUNBOOK_FOR = {"Password spray detected": "RB-06"}
RUNBOOK_BY_CATEGORY = {"Phishing": "RB-01", "Malware": "RB-02", "C2": "RB-03", "Account compromise": "RB-04",
                       "Ransomware precursor": "RB-05", "Cloud misconfiguration": "RB-07", "False positive": "RB-08"}
STOP = {"the", "a", "an", "to", "of", "on", "in", "and", "from", "by", "with", "for", "was", "were", "is", "at"}


def search_query(row) -> str:
    """The text used to look up similar incidents (same text Live mode sends to Cortex Search)."""
    return f"{row['rule_name']}. {row['description']}. {row['asset_type']} in {row['business_service']}."


def _tokens(s: str) -> set:
    return {w for w in re.findall(r"[a-z0-9]{3,}", s.lower())} - STOP


def similar_incidents(row, incidents: pd.DataFrame, k: int = 3) -> pd.DataFrame:
    cat = CATEGORY.get(row["rule_name"], "")
    q = _tokens(search_query(row))
    df = incidents.copy()
    df["score"] = df.apply(lambda r: 3 * (r["category"] == cat) + len(q & _tokens(f"{r['title']} {r['summary']}")), axis=1)
    return df[df["score"] > 0].sort_values(["score", "opened_date", "incident_id"], ascending=[False, False, True]).head(k)


def runbook(row, runbooks: pd.DataFrame):
    rid = RUNBOOK_FOR.get(row["rule_name"]) or RUNBOOK_BY_CATEGORY.get(CATEGORY.get(row["rule_name"], ""), "RB-02")
    return runbooks[runbooks["runbook_id"] == rid].iloc[0]


def steps(text: str) -> list:
    return [s.strip() for s in re.split(r"\s*\d+\.\s+", text) if s.strip()]


def triage_note(row, similar: pd.DataFrame, rb, why: list) -> str:
    noisy = row["pts_noisy"] < 0
    if row["priority"] == "P1":
        assessment = "Likely malicious; treat as an active incident until disproved."
    elif noisy:
        assessment = (f"Likely benign. This rule's true-positive rate is {row['rule_tp_rate']:.0%} over "
                      f"{int(row['rule_closed_alerts'])} closed alerts; confirm the known benign pattern before closing.")
    elif row["priority"] == "P2":
        assessment = "Suspicious; investigate before the end of the shift."
    else:
        assessment = "Low risk on current context; review and close if nothing else links to it."
    user = f" by {row['user_name']}" if isinstance(row.get("user_name"), str) and row["user_name"] else ""
    ev = [f"{row['rule_name']} on {row['hostname']} ({row['asset_type']}, {row['business_service']}, "
          f"Tier {int(row['service_tier'])}, criticality {int(row['criticality'])}){user}."]
    if isinstance(row.get("threat_name"), str) and row["threat_name"]:
        ev.append(f"Destination {row['dest_indicator']} is on the threat-intel list as {row['threat_name']} "
                  f"({row['ti_confidence']} confidence).")
    if row["kev_count"]:
        ev.append(f"The host has {int(row['kev_count'])} open known-exploited vulnerabilit{'y' if row['kev_count'] == 1 else 'ies'}.")
    if row["privileged"]:
        ev.append("The user is a privileged administrator.")
    if row["related_alerts"]:
        ev.append(f"{int(row['related_alerts'])} related alerts on the same host or user within 24 hours.")
    cases = "; ".join(f"{r.incident_id} ({r.title}): {r.resolution.split(',')[0].split('.')[0].lower()}"
                      for r in similar.itertuples()) or "No close match in past incidents."
    nxt = " ".join(f"{i}. {s}" for i, s in enumerate(steps(rb["content"])[:3], 1))
    return (f"**Assessment.** {assessment}\n\n**Evidence.** " + " ".join(ev) + f" Priority {row['priority']} "
            f"({int(row['priority_score'])} points: {', '.join(why[:4])}).\n\n**Similar cases.** {cases}\n\n"
            f"**Next steps** (from the runbook *{rb['title']}*). {nxt}")
