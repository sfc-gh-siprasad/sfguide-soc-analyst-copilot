# Build guide

What this pack is made of, how its numbers are defined, and how to make it your own with Cortex Code (CoCo). Commands, objects, cost and limitations are in the [README](README.md).

## Outcome and users

A bank's security operations center receives a few thousand alerts a month. Analysts spend the start of each one gathering context by hand. The pack does that gathering up front, so analysts can spend their time on the decision.

| User | Uses | Decision |
| --- | --- | --- |
| Tier 1 SOC analyst | Alert inbox, Investigate | Escalate, contain, or close as benign, with a note |
| SOC lead | Inbox KPIs, Ask the SOC copilot | Which rules to tune, where the backlog sits, whether response time is slipping |
| Detection engineer | Ask the SOC copilot (rule true-positive rates) | Which noisy rules to tune first |

## Architecture

```mermaid
flowchart LR
  subgraph Sources["Source tables (synthetic)"]
    A[ALERTS] --- S[ASSETS] --- U[USERS]
    V[VULNERABILITIES] --- T[THREAT_INTEL] --- TM[TEAMS]
    I[INCIDENTS] --- R[RUNBOOKS]
  end
  A & S & U & V & T & TM --> E[ALERT_ENRICHED view<br/>enrichment + priority]
  E --> Q[TRIAGE_QUEUE view]
  E --> SV[SOC_OPERATIONS<br/>semantic view]
  I & R --> K[KNOWLEDGE_DOCS view] --> CS[SOC_KNOWLEDGE<br/>Cortex Search]
  SV --> AG[SOC_ANALYST_AGENT<br/>Cortex Agent]
  CS --> AG
  E --> APP[Streamlit app]
  CS --> APP
  AG --> APP
  APP --> D[TRIAGE_DECISIONS]
```

| Capability | Object | Used for |
| --- | --- | --- |
| SQL views | `ALERT_ENRICHED`, `TRIAGE_QUEUE` | Joining context and scoring every alert, in one place the app and Analyst share |
| Semantic view | `SOC_OPERATIONS` | One definition of open alerts, true-positive rate and mean time to acknowledge |
| Cortex Analyst | Agent tool `soc_data` | Questions about alerts, rules, teams and response times |
| Cortex Search | `SOC_KNOWLEDGE` | Similar past incidents (Investigate) and runbook questions |
| Cortex Agents | `SOC_ANALYST_AGENT` | Triage notes and chat, choosing Analyst, Search or both |
| Streamlit | `app/` | The analyst workflow, run locally against Sample data or Snowflake (Streamlit in Snowflake not yet tested) |

**Governance.** Everything runs as `SOC_DEMO_ROLE`. It owns only the `SOC_COPILOT` database and can use only `SOC_DEMO_WH` and the `SNOWFLAKE.CORTEX_USER` database role. The agent can only reach the semantic view and the search service named in its specification. It cannot see the base tables any other way. The analyst records the decision; the agent only drafts.

## KPIs and the priority score

Values are for the synthetic data at its reporting time, 1 November 2026 09:00.

| KPI | Definition | Formula | Source | Screen | On the synthetic data |
| --- | --- | --- | --- | --- | --- |
| Open alerts | Alerts not yet closed | `SUM(is_open)` where `is_open = status <> 'Closed'` | `SOC_OPERATIONS.open_alerts` | Inbox | 220 |
| High priority open | Open alerts at P1 or P2 | `SUM(is_high_priority_open)` (open and `priority_score >= 50`) | `SOC_OPERATIONS.high_priority_open_alerts` | Inbox | 27, of which 7 are P1: story 2 (3 alerts), story 3 (1) and 3 background alerts. Story 5 is P2. |
| Mean time to acknowledge, 7 days | Average minutes from alert to acknowledgement, alerts in the last 7 days | `AVG(minutes_to_ack)`; `minutes_to_ack = DATEDIFF('minute', alert_ts, acknowledged_ts)` | `SOC_OPERATIONS.mean_minutes_to_ack` | Inbox | 80 min, 4 min faster than the prior 7 days |
| True-positive rate, 7 days | Share of closed alerts that were true positives | `SUM(is_true_positive) / SUM(is_closed)` | `SOC_OPERATIONS.true_positive_rate` | Inbox, chat | 23%, up 7 points |
| Rule true-positive rate | The same, per detection rule | as above, by `rule_name` | `SOC_OPERATIONS` | Chat, Investigate | Developer-tools PowerShell rule: 2% of 277 closed (story 4) |

**Priority score** (`ALERT_ENRICHED.priority_score`, the same as `app/priority.py`):

| Factor | Points |
| --- | --- |
| Severity | Critical 40, High 25, Medium 12, Low 4 |
| Asset criticality | 5 per level above 1 (0–20) |
| Threat-intel match on the destination | High confidence 25, Medium 12 |
| Open known-exploited vulnerability on the host | 15 |
| Privileged user | 15 |
| Internet-facing host | 5 |
| 2 or more related alerts (same host or user within 24 hours) | 10 |
| Noisy rule (20+ closed alerts, under 5% true positives) | −15 |

The score never goes below 0. P1 is 70 or more, P2 50 or more, P3 30 or more, and the rest are P4. The queue sorts by score, then newest first, then alert ID. On this data the C2 beaconing chain (story 2) ranks first to third with 115, 100 and 87 points. See [data/README.md](data/README.md) for every story.

## Build it with CoCo

| Phase | Prompt to try | Done when |
| --- | --- | --- |
| 1. Understand | "Walk me through `sql/setup.sql` and `app/priority.py`. Which factor moves the C2 alert to the top?" | You can explain any alert's score from its factors |
| 2. Deploy as-is | "Run `sql/setup.sql` in my account, start the app in Live mode, and check the top 10 of `TRIAGE_QUEUE` match the app." | The inbox shows "Priorities from the ALERT_ENRICHED view", and a triage note is badged "Generated by the Cortex Agent" |
| 3. Map your data | "Using the worksheet below, create views over my SIEM alerts, CMDB and identity tables with the column names `ALERT_ENRICHED` expects. Don't change my source tables." | `ALERT_ENRICHED` returns your alerts with no nulls in the factor columns |
| 4. Adapt scoring and screens | "Change the weights so privileged users score 25 and add a factor for alerts outside business hours. Update Python and SQL together and rerun the parity check." | Python and SQL still give the same order (see Validate) |
| 5. Tighten access | "Add a row access policy so each analyst team sees only alerts for assets their team supports, and show me how to test it." | A test role sees only its rows; the agent's answers respect it |
| 6. Production-shaped | "Replace the fixed reporting time with `CURRENT_TIMESTAMP()`, schedule the search refresh, and add a task that alerts when P1 alerts sit unacknowledged for 15 minutes." | The app works on live timestamps; cleanup still removes everything |

## Map your data

| Pack column | Meaning | Your source | Notes |
| --- | --- | --- | --- |
| `ALERTS.alert_ts`, `rule_name`, `severity`, `source` | When and what fired | SIEM or SOAR alert table | Map your severities to Critical, High, Medium, Low |
| `ALERTS.asset_id`, `user_id`, `dest_indicator` | Entities on the alert | SIEM entity fields | Normalise hostnames and user IDs to match the CMDB and directory |
| `ALERTS.status`, `acknowledged_ts`, `disposition` | Workflow state | SOAR or case system | Needed for time to acknowledge and true-positive rate |
| `ASSETS.criticality`, `service_tier`, `internet_facing`, `owner_team_id` | Business context | CMDB, attack-surface inventory | Criticality 1–5 drives up to 20 points |
| `USERS.privileged` | Administrator flag | Identity governance or PAM | Membership of admin groups |
| `VULNERABILITIES.known_exploited`, `status` | Exploitable exposure | Vulnerability scanner plus a known-exploited catalogue | Only open findings count |
| `THREAT_INTEL.indicator`, `confidence` | Known bad destinations | Threat-intel platform | Exact-match join; normalise case |
| `INCIDENTS.summary`, `resolution`; `RUNBOOKS.content` | Knowledge for search | Case system, wiki | Plain text works best for Cortex Search |

## Validate

1. **Parity.** Run the query below in Snowflake. Then, in Python, `priority.queue(priority.enrich(...))` on the same data must give the same `alert_id` order and scores. This pack was checked that way.

   ```sql
   SELECT alert_id, priority_score FROM SOC_COPILOT.DATA.TRIAGE_QUEUE ORDER BY queue_rank;
   ```

2. **Reconcile KPIs.** Compare open alerts, true-positive rate and time to acknowledge with your SOAR's own reports for the same period, before anyone relies on the inbox.
3. **Guardrails.**
   - Confirm the agent declines to invent hosts or users. Ask it about a host that doesn't exist.
   - Confirm that recording a decision writes one row to `TRIAGE_DECISIONS` with the analyst's user.
   - If you add row access policies, test them with a role that should see nothing.
