# Synthetic data

`scripts/generate_data.py` creates every file here and the data section of `sql/setup.sql` with a fixed seed (`20261201`), so the numbers are the same on every run and match the screenshots.

```bash
python3 scripts/generate_data.py
python3 scripts/build_try_data.py   # refresh the hosted example afterwards
```

The data runs from **2 October to 1 November 2026, 09:00**. All names are invented. IP addresses use private (`10.x`) and documentation ranges (`198.51.100.x`, `203.0.113.x`), and domains use the reserved `.example` and `.test` names.

| File | Rows | What it holds |
| --- | --- | --- |
| `alerts.csv` | 2,224 | Detections with source, rule, severity, host, user, destination, status, acknowledge and close times, and disposition |
| `assets.csv` | 1,109 | Servers, cloud VMs, databases, domain controllers, file servers and 900 laptops, with criticality 1–5, business service, tier, owner and exposure |
| `users.csv` | 900 | Employees with team and a privileged flag (about 5%) |
| `vulnerabilities.csv` | 254 | Open vulnerabilities per host, with CVSS and a known-exploited flag |
| `threat_intel.csv` | 41 | Indicators (IPs and domains) with threat name and confidence |
| `incidents.csv` | 120 | Closed past incidents from 2026 with summary, resolution and disposition (indexed by Cortex Search) |
| `runbooks.csv` | 8 | Short SOC runbooks (indexed by Cortex Search) |
| `teams.csv` | 10 | Owning teams |

Background alerts are generated from 22 detection rules, each with its own volume and chance of being a true positive. Alerts older than 36 hours are mostly closed; recent ones are mostly New or Acknowledged.

## Planted stories

The rank is the alert's position in the open queue at the default weights.

| # | Story | Alerts | Where it shows |
| --- | --- | --- | --- |
| 1 | **Phishing campaign.** 14 Payments staff get an "Overdue vendor invoice" email from `invoice-portal.test` within an hour. One user clicks, and a macro runs on their laptop. | 16 | Inbox ranks 10 (link clicked) and 23–25; chat "Have we seen phishing like…" |
| 2 | **C2 beaconing.** A Tier 1 Real-Time Payments server (`srv-0001`), internet-facing and with a known-exploited vulnerability, beacons to a high-confidence C2 IP, then sends 2.1 GB to it. | 3 | Inbox ranks 1–3 (P1, scores 115, 100, 87); Investigate default |
| 3 | **Privileged account misuse.** An administrator signs in from Bucharest for the first time, then adds a new Domain Admin. | 2 | Inbox ranks 4 and 14 |
| 4 | **Noisy rule.** "PowerShell encoded command (developer tools)" fires 300 times from an IDE build task; 2% of closed alerts were true positives. | 300 | Chat "lowest true-positive rate"; the noisy-rule penalty keeps its 23 open alerts at P4 |
| 5 | **Ransomware precursors.** On file server `fs-0204`, credential dumping is followed by shadow-copy deletion and 3,412 renamed files. | 3 | Inbox ranks 8, 9 and 26 |
