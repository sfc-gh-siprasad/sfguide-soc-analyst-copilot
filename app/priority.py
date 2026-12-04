"""Alert enrichment and priority. The same logic is the ALERT_ENRICHED view in sql/setup.sql.

priority score = severity (Critical 40, High 25, Medium 12, Low 4)
               + 5 per asset-criticality level above 1
               + threat-intel match on the destination (High confidence 25, Medium 12)
               + 15 if the host has an open known-exploited vulnerability
               + 15 if the user is privileged
               + 5 if the host is internet-facing
               + 10 if 2 or more related alerts (same host or user within 24 hours)
               - 15 if the rule is noisy (20+ closed alerts, under 5% true positives)
Never below 0. P1 >= 70, P2 >= 50, P3 >= 30, else P4. Illustrative weights, not a standard.
"""

import numpy as np
import pandas as pd

AS_OF = pd.Timestamp("2026-11-01 09:00:00")
SEVERITY_PTS = {"Critical": 40, "High": 25, "Medium": 12, "Low": 4}
INTEL_PTS = {"High": 25, "Medium": 12}
FACTORS = {"pts_severity": "Severity", "pts_asset": "Asset criticality", "pts_intel": "Threat-intel match",
           "pts_vuln": "Known-exploited vulnerability", "pts_privileged": "Privileged user",
           "pts_exposure": "Internet-facing", "pts_related": "Related alerts", "pts_noisy": "Noisy rule"}
HIGH_PRIORITY = 50


def _bool(s):
    return s.astype(str).str.upper().eq("TRUE")


def prepare(frames: dict) -> dict:
    f = {k: v.copy() for k, v in frames.items()}
    a = f["alerts"]
    for c in ("alert_ts", "acknowledged_ts", "closed_ts"):
        a[c] = pd.to_datetime(a[c])
    for c in ("user_id", "dest_indicator", "disposition"):
        a[c] = a[c].fillna("").astype(str)
    f["assets"]["internet_facing"] = _bool(f["assets"]["internet_facing"])
    f["users"]["privileged"] = _bool(f["users"]["privileged"])
    f["vulnerabilities"]["known_exploited"] = _bool(f["vulnerabilities"]["known_exploited"])
    return f


def _related(a: pd.DataFrame) -> pd.Series:
    """Distinct other alerts on the same host, or for the same user, within 24 hours either side."""
    t = a["alert_ts"].values.astype("datetime64[s]").astype(np.int64)
    ids = a["alert_id"].values
    out = {i: set() for i in ids}
    for key in ("asset_id", "user_id"):
        for k, g in a.groupby(key, sort=False):
            if k == "" or len(g) < 2:
                continue
            idx = g.index.values
            order = idx[np.argsort(t[idx], kind="stable")]
            ts_sorted = t[order]
            for j, i in enumerate(order):
                lo = np.searchsorted(ts_sorted, ts_sorted[j] - 86400, side="left")
                hi = np.searchsorted(ts_sorted, ts_sorted[j] + 86400, side="right")
                out[ids[i]].update(ids[order[lo:hi]])
    return pd.Series({i: len(s - {i}) for i, s in out.items()})


def enrich(f: dict) -> pd.DataFrame:
    a = f["alerts"].reset_index(drop=True)
    closed = a["status"].eq("Closed")
    stats = a.assign(c=closed, tp=a["disposition"].eq("True positive")).groupby("rule_name").agg(
        rule_closed_alerts=("c", "sum"), tps=("tp", "sum"))
    stats["rule_tp_rate"] = stats["tps"] / stats["rule_closed_alerts"].replace(0, np.nan)
    kev = f["vulnerabilities"][f["vulnerabilities"]["known_exploited"] & f["vulnerabilities"]["status"].eq("Open")] \
        .groupby("asset_id").size().rename("kev_count")
    assets = f["assets"].merge(f["teams"].rename(columns={"team_id": "owner_team_id", "team_name": "owner_team"}),
                               on="owner_team_id", how="left")
    ti = f["threat_intel"].rename(columns={"indicator": "dest_indicator", "confidence": "ti_confidence"})
    df = (a.merge(assets, on="asset_id", how="left")
           .merge(f["users"][["user_id", "user_name", "privileged"]], on="user_id", how="left")
           .merge(ti[["dest_indicator", "threat_name", "ti_confidence"]], on="dest_indicator", how="left")
           .merge(kev, left_on="asset_id", right_index=True, how="left")
           .merge(stats[["rule_closed_alerts", "rule_tp_rate"]], left_on="rule_name", right_index=True, how="left"))
    df["kev_count"] = df["kev_count"].fillna(0).astype(int)
    df["privileged"] = df["privileged"].fillna(False).astype(bool)
    df["related_alerts"] = df["alert_id"].map(_related(a)).astype(int)
    df["pts_severity"] = df["severity"].map(SEVERITY_PTS)
    df["pts_asset"] = (df["criticality"] - 1) * 5
    df["pts_intel"] = df["ti_confidence"].map(INTEL_PTS).fillna(0).astype(int)
    df["pts_vuln"] = np.where(df["kev_count"] > 0, 15, 0)
    df["pts_privileged"] = np.where(df["privileged"], 15, 0)
    df["pts_exposure"] = np.where(df["internet_facing"], 5, 0)
    df["pts_related"] = np.where(df["related_alerts"] >= 2, 10, 0)
    df["pts_noisy"] = np.where((df["rule_closed_alerts"] >= 20) & (df["rule_tp_rate"] < 0.05), -15, 0)
    df["priority_score"] = df[list(FACTORS)].sum(axis=1).clip(lower=0).astype(int)
    df["priority"] = pd.cut(df["priority_score"], [-1, 29, 49, 69, 10_000], labels=["P4", "P3", "P2", "P1"]).astype(str)
    df["is_open"] = df["status"].ne("Closed")
    df["minutes_to_ack"] = (df["acknowledged_ts"] - df["alert_ts"]).dt.total_seconds() // 60
    return df


def queue(enriched: pd.DataFrame) -> pd.DataFrame:
    q = enriched[enriched["is_open"]].sort_values(["priority_score", "alert_ts", "alert_id"],
                                                  ascending=[False, False, True]).copy()
    q["queue_rank"] = range(1, len(q) + 1)
    return q.reset_index(drop=True)


def why(row) -> list:
    """Short chips explaining the score, largest factor first."""
    parts = [(row[k], FACTORS[k]) for k in FACTORS if row[k] != 0]
    parts.sort(key=lambda p: -abs(p[0]))
    return [f"{label} {'+' if v > 0 else ''}{int(v)}" for v, label in parts]


def kpis(enriched: pd.DataFrame) -> dict:
    """Headline numbers with a 7-day trend (last 7 days vs the 7 before)."""
    e = enriched
    cur = e["alert_ts"] >= AS_OF - pd.Timedelta(days=7)
    prev = (e["alert_ts"] >= AS_OF - pd.Timedelta(days=14)) & ~cur

    def mtta(m):
        x = e.loc[m, "minutes_to_ack"].dropna()
        return float(x.mean()) if len(x) else None

    def tpr(m):
        c = e[m & e["status"].eq("Closed")]
        return float(c["disposition"].eq("True positive").mean()) if len(c) else None

    open_ = e[e["is_open"]]
    return {"open": len(open_), "high_priority_open": int((open_["priority_score"] >= HIGH_PRIORITY).sum()),
            "p1_open": int((open_["priority"] == "P1").sum()),
            "alerts_7d": int(cur.sum()), "alerts_prev_7d": int(prev.sum()),
            "mtta_7d": mtta(cur), "mtta_prev_7d": mtta(prev), "tpr_7d": tpr(cur), "tpr_prev_7d": tpr(prev)}


def rule_stats(enriched: pd.DataFrame) -> pd.DataFrame:
    c = enriched[enriched["status"].eq("Closed")]
    g = c.groupby(["rule_name", "source"]).agg(closed=("alert_id", "count"),
                                                true_positives=("disposition", lambda s: int(s.eq("True positive").sum())))
    g["true_positive_rate"] = (g["true_positives"] / g["closed"]).round(2)
    return g.reset_index().sort_values(["true_positive_rate", "closed"], ascending=[True, False]).reset_index(drop=True)
