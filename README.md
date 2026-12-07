# SOC Analyst Copilot

Helps SOC analysts triage alerts: a queue ranked by context-aware priority, similar past incidents found with Cortex Search, and a triage note drafted by a Cortex Agent.

**Landing page:** https://sfc-gh-siprasad.github.io/sfguide-soc-analyst-copilot/ · **Try it in your browser:** https://sfc-gh-siprasad.github.io/sfguide-soc-analyst-copilot/try/

![Alert inbox ranked by context-aware priority](docs/images/inbox.png)

> **Illustrative example.** All data is synthetic. The logic is illustrative and is not production, security, or compliance advice. This is not an official Snowflake product and is not supported by Snowflake Support. Provided as is under Apache 2.0.

## What's inside

| Screen | What the analyst does | Snowflake capability (Live mode) |
| --- | --- | --- |
| Alert inbox | Sees KPIs with 7-day trends, filters, and the queue ranked by priority with a "why" per alert | `ALERT_ENRICHED` view (enrichment and priority in SQL) |
| Investigate | Reviews enrichment, similar incidents and the runbook, drafts a triage note, and records a decision | Cortex Search (`SOC_KNOWLEDGE`), Cortex Agent (`SOC_ANALYST_AGENT`), `TRIAGE_DECISIONS` table |
| Ask the SOC copilot | Asks about alerts, rules, incidents and runbooks | Cortex Agent with Cortex Analyst over the `SOC_OPERATIONS` semantic view and Cortex Search |

The header has a **Sample / Live** switch. Sample runs on bundled synthetic data with no account; AI answers there are templated, take 4–8 seconds with staged steps, and are labelled **Sample AI response**. Live defaults on when a Snowflake connection is configured. In Live mode the same steps advance while the real agent call runs, and the result shows its measured latency. If a Live read or agent call fails, the app shows the error instead of falling back to Sample data. The hosted example's **Live** link opens [Live mode](#live-mode).

## Prerequisites

- **Sample mode:** Python 3 with `pip`.
- **Live mode:**
  - A Snowflake account with Cortex Analyst, Cortex Search and Cortex Agents available in its region, or through cross-region inference.
  - `ACCOUNTADMIN` for Part A of `sql/setup.sql`. It is hard-coded in `sql/setup.sql` and `sql/cleanup.sql`. To use another role that can create and grant a role, a warehouse and a database, change the `USE ROLE` line in Part A of both files. Everything after Part A runs as the least-privilege role `SOC_DEMO_ROLE`.
  - A Snowflake connection configured for the Snowflake connector or CLI.

## Quick start (Sample mode, no Snowflake account)

About 5 minutes.

```bash
git clone https://github.com/sfc-gh-siprasad/sfguide-soc-analyst-copilot.git
cd sfguide-soc-analyst-copilot
python3 -m venv .venv && source .venv/bin/activate
pip install -r app/requirements.txt
streamlit run app/streamlit_app.py
```

## Live mode

1. Run `sql/setup.sql` top to bottom in a worksheet or with `snow sql -f sql/setup.sql`. No find-and-replace is needed.
   It is safe to re-run: it reloads the data and re-creates the search service and agent, and it keeps the decisions already recorded in `TRIAGE_DECISIONS`.
2. `pip install "snowflake-connector-python[pandas]" requests`
3. Start the app:

   ```bash
   SNOWFLAKE_CONNECTION_NAME=<your_connection> streamlit run app/streamlit_app.py
   ```

   It opens in Live mode.
4. Optional, not yet tested: to run inside Snowflake, create a Streamlit in Snowflake app from `app/` with the `SOC_DEMO_WH` warehouse and the `SOC_DEMO_ROLE` role. The app's SQL uses `?` bind variables, which is what Snowpark's `Session.sql` supports, and its alert reads, Cortex Search lookups and decision writes were checked through a Snowpark session from a laptop. Inside Snowflake the agent is called through Snowflake's internal REST helper, which exists only there; that call and the deployed runtime have not been tested.

## Objects created

| Object | Name |
| --- | --- |
| Role | `SOC_DEMO_ROLE` |
| Warehouse | `SOC_DEMO_WH` (XSMALL, 60 second auto-suspend) |
| Database / schema | `SOC_COPILOT.DATA` |
| Tables | `ALERTS`, `ASSETS`, `USERS`, `TEAMS`, `VULNERABILITIES`, `THREAT_INTEL`, `INCIDENTS`, `RUNBOOKS`, `TRIAGE_DECISIONS` |
| Views | `ALERT_ENRICHED`, `TRIAGE_QUEUE`, `KNOWLEDGE_DOCS` |
| Semantic view | `SOC_OPERATIONS` |
| Cortex Search service | `SOC_KNOWLEDGE` (target lag 1 day) |
| Cortex Agent | `SOC_ANALYST_AGENT` |

**Cleanup:** run `sql/cleanup.sql`. It drops the database (and everything in it) as its owner role, then the warehouse and the role.

## Expected cost and time

- **Time:** setup takes about 5 minutes, about 4,700 rows.
- **Compute:**
  - One XSMALL warehouse that suspends after 60 seconds.
  - The Cortex Search service, which refreshes at most daily. Its serving cost accrues while it exists, so run cleanup when you're done.
  - Model use for each agent call.
- **Credits:** expect a small amount for an evaluation; the figure depends on your region and how many notes and questions you run.

## Known limitations

- **Testing:** tested in December 2026 on one AWS US East 2 account, using cross-region inference for the agent's model, with Snowflake CLI 3.31, Streamlit 1.67 and Python 3.15. The SQL `ALERT_ENRICHED` view and the app's `app/priority.py` gave identical scores and queue order for all alerts.
- **Priority formula:** illustrative weights, documented in [BUILD-GUIDE.md](BUILD-GUIDE.md#kpis-and-the-priority-score). Tune them to your detections.
- **Sample mode:** similar incidents use a keyword match, and notes and chat answers are templates. Only the suggested chat questions have sample answers.
- **Live mode:**
  - The app parses the agent's REST response generically. If the Cortex Agents response format changes, `app/data_sources.py` may need an update.
  - Agent notes vary between runs.
- **Hosted example:** decisions are kept only in the browser session.

## Customize with Cortex Code

- "Explain this pack's enrichment and priority formula, and map `ALERTS`, `ASSETS` and `USERS` to my SIEM, CMDB and identity tables without changing any objects."
- "Replace the synthetic data with my development tables. Propose least-privilege access and a validation plan first."
- "Tune the priority weights so known-exploited hosts and privileged users dominate, and show how the top 20 of the queue changes."

For the full walkthrough, see [BUILD-GUIDE.md](BUILD-GUIDE.md).

## How it works

- `ALERT_ENRICHED` joins each alert to asset, owner, user, vulnerability and threat-intel context, and scores it from named factors.
- The `SOC_OPERATIONS` semantic view defines volume, true-positive rate and time to acknowledge for Cortex Analyst.
- `SOC_KNOWLEDGE` (Cortex Search) indexes 120 past incidents and 8 runbooks.
- `SOC_ANALYST_AGENT` (Cortex Agent) combines Analyst and Search to draft triage notes and answer questions.
- Architecture, KPI formulas and data mapping: [BUILD-GUIDE.md](BUILD-GUIDE.md). Data and planted stories: [data/README.md](data/README.md).

## License and disclaimer

Apache 2.0 (see `LICENSE`). An illustrative example, not an official Snowflake product, and not supported by Snowflake Support.

Owner: Siddharth Prasad · Last reviewed: December 2026
