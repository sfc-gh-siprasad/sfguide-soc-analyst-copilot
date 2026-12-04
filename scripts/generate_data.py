"""Deterministic synthetic data for the SOC Analyst Copilot example.

Run: python3 scripts/generate_data.py
Writes data/*.csv and the data section of sql/setup.sql (between the GENERATED DATA markers).
Everything is invented. IP addresses use private (10.x) and documentation ranges
(192.0.2.x, 198.51.100.x, 203.0.113.x); domains use the reserved .example and .test names.
The same seed always yields the same data. See data/README.md for the planted stories.
"""

import csv
import random
from datetime import datetime, timedelta
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
DATA, SETUP = ROOT / "data", ROOT / "sql" / "setup.sql"
AS_OF = datetime(2026, 11, 1, 9, 0, 0)
WINDOW_START = datetime(2026, 10, 2)
rng = random.Random(20261201)

TEAMS = ["Payments Platform", "Retail Banking Apps", "Core Banking", "Wealth Technology", "Corporate Banking",
         "Cloud Infrastructure", "Identity and Access", "Data Platform", "Workplace Technology", "Treasury Systems"]
SERVICES = {  # service: (tier, team index)
    "Real-Time Payments": (1, 0), "Card Authorization": (1, 0), "Online Banking": (1, 1), "Mobile Banking API": (1, 1),
    "Core Ledger": (1, 2), "Branch Systems": (2, 2), "Advisor Portal": (2, 3), "Trade Order Router": (1, 3),
    "Commercial Lending": (2, 4), "Cash Management": (1, 4), "Kubernetes Platform": (2, 5), "Directory Services": (1, 6),
    "Data Warehouse Loaders": (2, 7), "Reporting": (3, 7), "Employee Laptops": (3, 8), "Treasury Workstation": (2, 9),
}
FIRST = ["Avery", "Jordan", "Riley", "Morgan", "Casey", "Quinn", "Taylor", "Jamie", "Rowan", "Skyler", "Harper",
         "Emerson", "Finley", "Reese", "Dakota", "Hayden", "Parker", "Sage", "Blake", "Cameron", "Drew", "Elliot"]
LAST = ["Alder", "Brook", "Calder", "Dunmore", "Ellery", "Fairbanks", "Garrow", "Hollis", "Ingram", "Juniper",
        "Kestrel", "Linwood", "Marlow", "Northam", "Oakes", "Penrose", "Quill", "Redfern", "Stroud", "Thorne"]
TITLES = ["Analyst", "Engineer", "Developer", "Manager", "Associate", "Specialist"]

# rule: (source, base severity, chance a closed alert was a true positive, relative volume)
RULES = {
    "Suspicious PowerShell encoded command": ("EDR", "High", 0.20, 6),
    "PowerShell encoded command (developer tools)": ("EDR", "Medium", 0.01, 0),  # the noisy rule, planted below
    "Malicious macro execution": ("EDR", "High", 0.45, 2),
    "Credential dumping tool detected": ("EDR", "Critical", 0.55, 1),
    "Unsigned binary executed": ("EDR", "Low", 0.04, 9),
    "Mass file rename": ("EDR", "High", 0.30, 1),
    "Shadow copy deletion": ("EDR", "Critical", 0.50, 1),
    "Impossible travel sign-in": ("Identity", "Medium", 0.12, 6),
    "Sign-in from new country": ("Identity", "Medium", 0.10, 7),
    "MFA push spam": ("Identity", "High", 0.35, 2),
    "New admin account created": ("Identity", "High", 0.15, 2),
    "Password spray detected": ("Identity", "High", 0.30, 2),
    "Beaconing to rare domain": ("Network", "Medium", 0.15, 5),
    "Connection to known C2 indicator": ("Network", "Critical", 0.70, 1),
    "Large outbound data transfer": ("Network", "High", 0.12, 3),
    "Port scan from internal host": ("Network", "Medium", 0.08, 4),
    "Phishing email reported": ("Email", "Medium", 0.25, 8),
    "Malicious link clicked": ("Email", "High", 0.40, 3),
    "Suspicious attachment delivered": ("Email", "Medium", 0.15, 5),
    "Public storage bucket created": ("Cloud", "High", 0.20, 2),
    "Access key used from new location": ("Cloud", "Medium", 0.12, 3),
    "Security group opened to internet": ("Cloud", "High", 0.18, 2),
}
VULNS = [("Remote code execution in web framework", 9.8), ("Privilege escalation in OS kernel", 7.8),
         ("Deserialization flaw in message library", 9.1), ("Outdated TLS configuration", 5.3),
         ("SMB remote code execution", 9.0), ("Authentication bypass in VPN appliance", 9.6),
         ("SQL injection in reporting query", 8.6), ("Missing security patch for database engine", 7.2),
         ("Cross-site scripting in portal", 6.1), ("Weak service account password policy", 5.0)]
BENIGN_DOMAINS = ["cdn-assets.example", "updates.vendor.example", "telemetry.app.example", "api.partner.example",
                  "files.share.example", "login.saas.example", "news.portal.example", "maps.service.example"]


def ts(t):
    return t.strftime("%Y-%m-%d %H:%M:%S")


def build():
    teams = [{"team_id": f"T{i + 1:02d}", "team_name": n} for i, n in enumerate(TEAMS)]

    assets, n = [], 0
    def add_asset(prefix, atype, crit_rng, service, internet=False):  # noqa: E306
        nonlocal n
        n += 1
        tier, team = SERVICES[service]
        a = {"asset_id": f"A{n:04d}", "hostname": f"{prefix}-{n:04d}", "asset_type": atype,
             "criticality": rng.randint(*crit_rng), "business_service": service, "service_tier": tier,
             "internet_facing": internet, "owner_team_id": teams[team]["team_id"],
             "ip_address": f"10.{40 + n // 250}.{n % 250}.{rng.randint(2, 250)}"}
        assets.append(a)
        return a
    for svc in SERVICES:
        if svc == "Employee Laptops":
            continue
        for _ in range(rng.randint(10, 18)):
            atype = rng.choice(["Server", "Server", "Cloud VM", "Database"])
            add_asset({"Server": "srv", "Cloud VM": "vm", "Database": "db"}[atype], atype,
                      (3, 5) if SERVICES[svc][0] == 1 else (2, 4), svc,
                      internet=atype != "Database" and rng.random() < 0.18)
    dcs = [add_asset("dc", "Domain Controller", (5, 5), "Directory Services") for _ in range(4)]
    fss = [add_asset("fs", "File Server", (3, 4), "Branch Systems") for _ in range(6)]
    servers = [a for a in assets if a["asset_type"] in ("Server", "Cloud VM", "Database")]

    users, laptops = [], {}
    for i in range(1, 901):
        team = teams[(i * 7) % 10]
        u = {"user_id": f"U{i:04d}", "user_name": f"{rng.choice(FIRST)} {rng.choice(LAST)}",
             "title": rng.choice(TITLES), "team_id": team["team_id"], "privileged": rng.random() < 0.05}
        if u["privileged"]:
            u["title"] = "Platform Administrator"
        users.append(u)
        laptops[u["user_id"]] = add_asset("lt", "Laptop", (1, 2), "Employee Laptops")

    vulns, v = [], 0
    for a in servers + dcs + fss:
        for _ in range(rng.choice([0, 0, 1, 1, 2, 3])):
            v += 1
            title, cvss = rng.choice(VULNS)
            vulns.append({"vuln_id": f"V{v:05d}", "asset_id": a["asset_id"], "title": title, "cvss_score": cvss,
                          "known_exploited": cvss >= 9 and rng.random() < 0.35, "status": "Open"})

    intel = []
    for i in range(1, 41):
        ip = rng.random() < 0.6
        intel.append({"indicator": f"203.0.113.{10 + i}" if ip else f"cdn{i}-sync.test",
                      "indicator_type": "IP" if ip else "Domain",
                      "threat_name": rng.choice(["Commodity loader C2", "Banking trojan C2", "Phishing kit host",
                                                 "Ransomware staging", "Credential harvester"]),
                      "confidence": "High" if rng.random() < 0.6 else "Medium",
                      "first_seen": (WINDOW_START - timedelta(days=rng.randint(5, 120))).strftime("%Y-%m-%d")})
    c2 = next(x for x in intel if x["indicator_type"] == "IP" and x["confidence"] == "High")
    c2["threat_name"] = "Banking trojan C2"

    alerts = []
    def alert(t, rule, asset, user=None, dest="", status=None, severity=None, desc=""):  # noqa: E306
        src, sev, tp, _ = RULES[rule]
        sev = severity or sev
        age_h = (AS_OF - t).total_seconds() / 3600
        if status is None:
            r = rng.random()
            status = ("New" if r < 0.55 else "Acknowledged" if r < 0.8 else "Closed") if age_h < 36 else (
                "Closed" if r < 0.96 else "Acknowledged")
        ack = close = disp = ""
        if status in ("Acknowledged", "Closed"):
            base = {"Critical": 12, "High": 35, "Medium": 70, "Low": 160}[sev]
            ack_t = t + timedelta(minutes=max(2, int(rng.lognormvariate(0, 0.6) * base)))
            ack = ts(min(ack_t, AS_OF - timedelta(minutes=5)))
        if status == "Closed":
            close = ts(min(datetime.strptime(ack, "%Y-%m-%d %H:%M:%S") + timedelta(hours=rng.uniform(0.3, 20)),
                           AS_OF - timedelta(minutes=2)))
            disp = "True positive" if rng.random() < tp else rng.choice(["False positive", "Benign"])
        alerts.append({"alert_id": f"AL{len(alerts) + 1:05d}", "alert_ts": ts(t), "source": src, "rule_name": rule,
                       "severity": sev, "asset_id": asset["asset_id"] if asset else "",
                       "user_id": user["user_id"] if user else "", "dest_indicator": dest,
                       "description": desc or rule, "status": status, "acknowledged_ts": ack, "closed_ts": close,
                       "disposition": disp})
        return alerts[-1]

    weighted = [r for r, (_, _, _, w) in RULES.items() for _ in range(w)]
    span = (AS_OF - WINDOW_START).total_seconds()
    for _ in range(1900):
        rule = rng.choice(weighted)
        src = RULES[rule][0]
        t = WINDOW_START + timedelta(seconds=rng.uniform(0, span))
        u = rng.choice(users)
        if src in ("EDR",) and rule not in ("Mass file rename", "Shadow copy deletion"):
            asset = laptops[u["user_id"]] if rng.random() < 0.7 else rng.choice(servers)
        elif rule in ("Mass file rename", "Shadow copy deletion"):
            asset = rng.choice(fss + servers[:20])
        elif src == "Identity":
            asset = rng.choice(dcs) if rng.random() < 0.3 else laptops[u["user_id"]]
        elif src == "Network":
            asset = rng.choice(servers) if rng.random() < 0.6 else laptops[u["user_id"]]
        elif src == "Email":
            asset = laptops[u["user_id"]]
        else:
            asset = rng.choice([a for a in servers if a["asset_type"] == "Cloud VM"] or servers)
        dest = ""
        if src in ("Network", "Email"):
            dest = rng.choice(intel)["indicator"] if rng.random() < 0.04 else (
                rng.choice(BENIGN_DOMAINS) if rng.random() < 0.6 else f"198.51.100.{rng.randint(2, 250)}")
        alert(t, rule, asset, u if src != "Network" or rng.random() < 0.5 else None, dest)

    # Story 4: a noisy detection rule from a developer tool, almost always closed as false positive.
    devs = [u for u in users if u["team_id"] in ("T02", "T08")][:40]
    for _ in range(300):
        u = rng.choice(devs)
        alert(WINDOW_START + timedelta(seconds=rng.uniform(0, span)), "PowerShell encoded command (developer tools)",
              laptops[u["user_id"]], u, desc="Encoded PowerShell launched by an IDE build task")

    # Story 1: phishing campaign, 14 users in one hour; one user clicked and a macro ran.
    t0 = datetime(2026, 10, 31, 14, 5)
    targets = rng.sample([u for u in users if u["team_id"] == "T01"], 14)
    for i, u in enumerate(targets):
        alert(t0 + timedelta(minutes=4 * i + rng.randint(0, 3)), "Phishing email reported", laptops[u["user_id"]], u,
              dest="invoice-portal.test", status="New",
              desc="Email 'Overdue vendor invoice - action required' from invoice-portal.test")
    clicker = targets[5]
    intel.append({"indicator": "invoice-portal.test", "indicator_type": "Domain", "threat_name": "Phishing kit host",
                  "confidence": "High", "first_seen": "2026-10-30"})
    alert(t0 + timedelta(minutes=31), "Malicious link clicked", laptops[clicker["user_id"]], clicker,
          dest="invoice-portal.test", status="New", desc="User opened invoice-portal.test link from the phishing email")
    alert(t0 + timedelta(minutes=36), "Malicious macro execution", laptops[clicker["user_id"]], clicker, status="New",
          desc="Office macro spawned PowerShell after the invoice attachment opened")

    # Story 2: beaconing to a known C2 IP from a Tier 1 server with a known-exploited vulnerability.
    srv = next(a for a in servers if a["service_tier"] == 1 and a["business_service"] == "Real-Time Payments"
               and a["asset_type"] == "Server")
    srv["criticality"], srv["internet_facing"] = 5, True
    vulns.append({"vuln_id": f"V{len(vulns) + 1:05d}", "asset_id": srv["asset_id"],
                  "title": "Authentication bypass in VPN appliance", "cvss_score": 9.6, "known_exploited": True,
                  "status": "Open"})
    alert(datetime(2026, 10, 31, 22, 40), "Beaconing to rare domain", srv, dest=c2["indicator"], status="Acknowledged",
          desc=f"Regular 60-second HTTPS callbacks to {c2['indicator']}")
    alert(datetime(2026, 11, 1, 2, 15), "Connection to known C2 indicator", srv, dest=c2["indicator"], status="New",
          desc=f"Outbound connection to {c2['indicator']} ({c2['threat_name']})")
    alert(datetime(2026, 11, 1, 3, 2), "Large outbound data transfer", srv, dest=c2["indicator"], status="New",
          desc=f"2.1 GB sent to {c2['indicator']} over 40 minutes")

    # Story 3: privileged account signs in from a new country, then creates a new admin account.
    admin = next(u for u in users if u["privileged"])
    alert(datetime(2026, 11, 1, 1, 12), "Sign-in from new country", rng.choice(dcs), admin, status="New",
          desc="Interactive sign-in from Bucharest, RO; the account has only signed in from the US before")
    alert(datetime(2026, 11, 1, 1, 30), "New admin account created", dcs[0], admin, status="New",
          desc="Account svc-backup2 added to Domain Admins")

    # Story 5: ransomware precursors on a file server.
    fs = fss[0]
    alert(datetime(2026, 11, 1, 3, 51), "Credential dumping tool detected", fs, status="New",
          desc="LSASS memory read by an unsigned binary in C:\\ProgramData")
    alert(datetime(2026, 11, 1, 4, 10), "Shadow copy deletion", fs, status="New",
          desc="vssadmin delete shadows /all /quiet run by a scheduled task")
    alert(datetime(2026, 11, 1, 4, 18), "Mass file rename", fs, status="New",
          desc="3,412 files renamed with a .lkd extension in 6 minutes")

    alerts.sort(key=lambda a: (a["alert_ts"], a["alert_id"]))
    for i, a in enumerate(alerts, 1):  # stable ids in time order
        a["alert_id"] = f"AL{i:05d}"
    return teams, assets, users, vulns, intel, alerts


INCIDENT_TEMPLATES = {
    "Phishing": [("Phishing campaign targeting {team} staff",
                  "{n} users received a fake '{lure}' email. {k} clicked the link before the sender domain was blocked.",
                  "Blocked the sender domain and URL at the mail gateway, purged the email from all mailboxes, reset "
                  "passwords and revoked sessions for the users who clicked, and checked their laptops with EDR.")],
    "Malware": [("Macro malware on a {team} laptop",
                 "An Office macro launched encoded PowerShell after a user opened an attachment named '{lure}'.",
                 "Isolated the laptop with EDR, collected the process tree, blocked the file hash, reimaged the "
                 "device and reset the user's credentials.")],
    "C2": [("{service} server beaconing to a known C2 address",
            "A server made regular outbound connections to an address on the threat-intel list. The host had an "
            "unpatched, known-exploited vulnerability.",
            "Blocked the address at the egress firewall, isolated the server, captured memory, patched the "
            "vulnerability, rotated credentials stored on the host and rebuilt it from a clean image.")],
    "Account compromise": [("Privileged account sign-in from an unusual country",
                            "An administrator account signed in from a country it had never used and changed "
                            "group memberships shortly after.",
                            "Disabled the account, removed unexpected group memberships, reviewed directory changes "
                            "for the previous 24 hours, re-enrolled MFA and confirmed with the account owner.")],
    "Ransomware precursor": [("Shadow copy deletion on a file server",
                              "Shadow copies were deleted and many files renamed on a {service} file server.",
                              "Isolated the server, stopped the scheduled task, restored files from backup, and "
                              "searched for the same task on other servers.")],
    "False positive": [("Developer build tool flagged as encoded PowerShell",
                        "An IDE build task launched encoded PowerShell. Investigation found the developer tool, not "
                        "malware.",
                        "Closed as false positive and proposed tuning the rule to exclude the signed build tool.")],
    "Cloud misconfiguration": [("Public storage bucket in the {service} cloud account",
                                "A storage bucket was created with public read access during a deployment.",
                                "Removed public access, checked access logs for downloads, and added a guardrail "
                                "policy that blocks public buckets.")],
}
LURES = ["Overdue vendor invoice", "Payroll update", "Shared document", "Delivery failed", "MFA re-enrollment"]


def incidents():
    rows, start = [], datetime(2026, 1, 5)
    cats = list(INCIDENT_TEMPLATES)
    weights = [30, 22, 10, 14, 6, 26, 12]
    for i in range(1, 121):
        cat = rng.choices(cats, weights)[0]
        title, summary, resolution = rng.choice(INCIDENT_TEMPLATES[cat])
        f = {"team": rng.choice(TEAMS), "service": rng.choice(list(SERVICES)), "lure": rng.choice(LURES),
             "n": rng.randint(5, 40), "k": rng.randint(1, 4)}
        opened = start + timedelta(days=rng.uniform(0, 260))
        rows.append({"incident_id": f"INC-{2600 + i}", "title": title.format(**f), "category": cat,
                     "opened_date": opened.strftime("%Y-%m-%d"),
                     "disposition": "False positive" if cat == "False positive" else "True positive",
                     "summary": summary.format(**f), "resolution": resolution})
    rows.sort(key=lambda r: r["opened_date"])
    return rows


RUNBOOKS = [
    ("RB-01", "Phishing response", "Phishing",
     "1. Confirm the email is malicious: check the sender domain, links and attachments against threat intel. "
     "2. Find every recipient with a message trace and purge the email from all mailboxes. "
     "3. Block the sender domain and URLs at the mail gateway and web proxy. "
     "4. For users who clicked or opened attachments: reset passwords, revoke sessions and run an EDR scan. "
     "5. If a macro or script ran, follow the Malware on endpoint runbook. "
     "6. Tell affected users what happened and record the campaign as one incident."),
    ("RB-02", "Malware on endpoint", "Malware",
     "1. Isolate the device with EDR network containment. "
     "2. Collect the process tree, file hashes and persistence entries. "
     "3. Block confirmed hashes and domains. "
     "4. Reset the user's credentials and review recent sign-ins. "
     "5. Reimage the device before returning it. Escalate to incident response if credentials or servers were touched."),
    ("RB-03", "C2 beaconing", "C2",
     "1. Confirm the destination against threat intel and check how long the host has been calling out. "
     "2. Block the indicator at the egress firewall and DNS. "
     "3. Isolate the host; for Tier 1 servers, coordinate with the service owner before isolating production. "
     "4. Capture memory and disk images for forensics. "
     "5. Check the host for known-exploited vulnerabilities and patch them before rebuild. "
     "6. Search for the same indicator across all hosts. Declare a major incident if data left the network."),
    ("RB-04", "Compromised privileged account", "Account compromise",
     "1. Disable the account and revoke all sessions and tokens. "
     "2. Review directory changes made by the account in the last 24 hours, especially new admin accounts and "
     "group membership changes, and reverse unexpected ones. "
     "3. Contact the account owner through a known channel to confirm the activity. "
     "4. Re-enrol MFA and rotate any credentials the account could read. "
     "5. Escalate to incident response; privileged compromise is always high priority."),
    ("RB-05", "Ransomware precursors", "Ransomware precursor",
     "1. Isolate the affected server immediately; shadow copy deletion and mass renames are strong ransomware signals. "
     "2. Disable the account or scheduled task that ran the commands. "
     "3. Check backups are intact and offline copies are safe. "
     "4. Search other servers for the same task, binary or file extension. "
     "5. Declare a major incident and follow the crisis communication plan."),
    ("RB-06", "Password spray", "Account compromise",
     "1. Identify the source addresses and targeted accounts. "
     "2. Block the source addresses and enforce lockout for targeted accounts. "
     "3. Check for any successful sign-ins from the same sources and treat those accounts as compromised."),
    ("RB-07", "Cloud misconfiguration", "Cloud misconfiguration",
     "1. Remove public access or open security group rules. "
     "2. Review access logs for reads or connections while it was exposed. "
     "3. Find who made the change and why, and add a guardrail policy to prevent it."),
    ("RB-08", "Detection tuning for noisy rules", "False positive",
     "1. Review the rule's true-positive rate over the last 30 days. "
     "2. If most alerts are closed as false positive, identify the common benign pattern, such as a signed developer tool. "
     "3. Propose an exclusion, test it against past true positives, and get approval before deploying."),
]


COLS = {
    "teams": [("team_id", "s"), ("team_name", "s")],
    "assets": [("asset_id", "s"), ("hostname", "s"), ("asset_type", "s"), ("criticality", "n"),
               ("business_service", "s"), ("service_tier", "n"), ("internet_facing", "b"), ("owner_team_id", "s"),
               ("ip_address", "s")],
    "users": [("user_id", "s"), ("user_name", "s"), ("title", "s"), ("team_id", "s"), ("privileged", "b")],
    "vulnerabilities": [("vuln_id", "s"), ("asset_id", "s"), ("title", "s"), ("cvss_score", "n"),
                        ("known_exploited", "b"), ("status", "s")],
    "threat_intel": [("indicator", "s"), ("indicator_type", "s"), ("threat_name", "s"), ("confidence", "s"),
                     ("first_seen", "d")],
    "alerts": [("alert_id", "s"), ("alert_ts", "t"), ("source", "s"), ("rule_name", "s"), ("severity", "s"),
               ("asset_id", "s"), ("user_id", "s"), ("dest_indicator", "s"), ("description", "s"), ("status", "s"),
               ("acknowledged_ts", "t"), ("closed_ts", "t"), ("disposition", "s")],
    "incidents": [("incident_id", "s"), ("title", "s"), ("category", "s"), ("opened_date", "d"),
                  ("disposition", "s"), ("summary", "s"), ("resolution", "s")],
    "runbooks": [("runbook_id", "s"), ("title", "s"), ("category", "s"), ("content", "s")],
}


def sval(v, k):
    if v == "" or v is None:
        return "NULL"
    if k == "b":
        return "TRUE" if v in (True, "TRUE") else "FALSE"
    if k == "n":
        return str(v)
    q = "'" + str(v).replace("'", "''") + "'"
    return {"t": f"{q}::TIMESTAMP_NTZ", "d": f"{q}::DATE"}.get(k, q)


def main():
    teams, assets, users, vulns, intel, alerts = build()
    tables = {"teams": teams, "assets": assets, "users": users, "vulnerabilities": vulns, "threat_intel": intel,
              "alerts": alerts, "incidents": incidents(),
              "runbooks": [dict(zip(("runbook_id", "title", "category", "content"), r)) for r in RUNBOOKS]}
    out = []
    for name, rows in tables.items():
        cols = [c for c, _ in COLS[name]]
        with open(DATA / f"{name}.csv", "w", newline="") as fh:
            w = csv.DictWriter(fh, fieldnames=cols, extrasaction="ignore")
            w.writeheader()
            for r in rows:
                w.writerow({c: ("TRUE" if r[c] is True else "FALSE" if r[c] is False else r[c]) for c in cols})
        for i in range(0, len(rows), 1000):
            vals = ["(" + ", ".join(sval(r[c], k) for c, k in COLS[name]) + ")" for r in rows[i:i + 1000]]
            out.append(f"INSERT INTO {name.upper()} ({', '.join(cols)}) VALUES\n" + ",\n".join(vals) + ";")
    s = SETUP.read_text()
    a, b = "-- BEGIN GENERATED DATA (scripts/generate_data.py)\n", "-- END GENERATED DATA\n"
    SETUP.write_text(s[:s.index(a) + len(a)] + "\n\n".join(out) + "\n" + s[s.index(b):])
    print({k: len(v) for k, v in tables.items()})


if __name__ == "__main__":
    main()
