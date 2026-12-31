# BLUESHIFT — SOC Process Simulator

A Python app that simulates a Security Operations Center shift as a business process.
Alerts arrive, queue, get triaged, investigated, approved, contained, eradicated, recovered and reviewed —
and every process step is performed by **deepagents** role agents on a **LangGraph** state machine, with a
deterministic process layer owning the shift clock, SLA clocks, queueing, handoffs, approvals and metrics.

The result is a live "SOC war room" dashboard: playbook-driven process map, case board, crew utilization,
real-time agent feed, per-case dossier with MITRE ATT&CK mappings, human approval gate, persisted shift history
with A/B comparison, and an LLM-written after-action review.

![BLUESHIFT dashboard — human approval gate](shots/approval-banner-kb.png)

## Documentation diagrams

Open `docs/index.html` in a browser (or http://127.0.0.1:8137/docs/ while the server runs) for the diagram set
(built with the diagram-design toolchain and the BLUESHIFT dark profile pinned by `.diagram-design`):

- `docs/architecture.html` — system architecture: dashboard, FastAPI, process engine, config & ATT&CK, FIELD NOTES, run history, LLM endpoint.
- `docs/data-flow.html` — data sources and stores today vs roadmap: MITRE, scenarios, prompts/playbooks, LLM endpoint, FIELD NOTES, run history; the Neo4j coverage graph is live (ADR-0009); planned: second model, judge, vectors, telemetry.
- `docs/incident-lifecycle.html` — case lifecycle state machine: five primary phases, human approval wait, denied shortcut, terminal outcomes, FIELD NOTES ingestion.
- `docs/approval-sequence.html` — interrupt/resume sequence for the human approval handshake with prior decisions.
- `docs/roadmap.html` — Gantt-style roadmap: shipped, now, next (dual-model brute force + judge), later; the Neo4j coverage graph shipped in v2.2.

Each diagram is a self-contained HTML file with inline SVG (web fonts load from Google Fonts with system fallbacks).

Project docs: [`docs/ROADMAP.md`](docs/ROADMAP.md) tracks shipped/next/later work, and
[`docs/adr/`](docs/adr/README.md) records architecture decisions (ADR-0001 through ADR-0009; 0008 proposed for
the dual-model brute-force mode, 0009 accepted and shipped for the Neo4j coverage graph).

## Quick start

Requires Python 3.10+ (developed on Python 3.14); the launcher targets macOS/Linux.

```bash
git clone https://github.com/sw30labs/blueshift.git
cd blueshift
python3 -m venv .venv
.venv/bin/pip install -r requirements.txt
cp .env.example .env           # point BLUESHIFT_LLM_* at your OpenAI-compatible endpoint
./run.sh                       # starts server on 127.0.0.1:8137 and opens the dashboard
```

On macOS you can also double-click `BLUESHIFT.app` (an unsigned local wrapper — right-click → Open if Gatekeeper blocks it). Manual start:

```bash
.venv/bin/python -m uvicorn app.server:app --host 127.0.0.1 --port 8137
```

Open http://127.0.0.1:8137/, pick a scenario and press **RUN SHIFT**. A shift takes ~2–3 minutes of wall time
because real LLM calls drive every step; the simulated shift clock runs much faster. Shifts that need disruptive
containment pause at the **human approval banner** — approve or deny to resume.

## LLM endpoint

BLUESHIFT talks to any OpenAI-compatible chat endpoint. Configuration is read from the environment, and a
repo-root `.env` file is loaded automatically (see `.env.example`):

- `BLUESHIFT_LLM_URL` (default `http://localhost:8000/v1`)
- `BLUESHIFT_LLM_KEY` (default `dummy`)
- `BLUESHIFT_MODEL` (default `local-model`)

Example:

```bash
BLUESHIFT_LLM_URL=http://localhost:11434/v1 BLUESHIFT_LLM_KEY=ollama \
BLUESHIFT_MODEL=qwen3:14b ./run.sh
```

If the model fails or times out, each step falls back to a deterministic playbook decision so the shift never dies.

## Langfuse tracing (optional)

Set all three of these in the environment or in the repo-root `.env` to send traces to a Langfuse server:

- `LANGFUSE_PUBLIC_KEY` — project public key
- `LANGFUSE_SECRET_KEY` — project secret key
- `LANGFUSE_BASE_URL` — server URL, e.g. `http://localhost:3100` (`LANGFUSE_HOST` is accepted as an older alias)

If any of them is missing, tracing is off and the simulator runs as before. Set `LANGFUSE_TRACING_ENABLED=false`
to turn it off while keeping the other variables. Each case is traced with its LangGraph steps, role agents,
model calls and tools; the after-action review is traced separately. Traces from one shift share a session
(the run ID) and carry the run, scenario and case as metadata and tags. Traces include prompts and tool
results, so only point this at a Langfuse server you trust with that data.

## How it is built

### LangGraph process graph (per case)

`app/core/engine.py` compiles a `StateGraph` (with a `MemorySaver` checkpointer) that every alert runs through:

```
START → triage ─┬─ false_positive ──────────────────────────────→ END
                └─ investigation → containment ─┬─ auto ────────→ execute_containment
                                                └─ approval ─┬─ approved → execute_containment → eradication → recovery → review → END
                                                             └─ denied ─────────────────────→ review → END
```

- `containment` is the IR Lead's formal request gate (deterministic handoff from the L2 recommendation).
- **Human approval gate**: disruptive actions per the selected playbook (`isolate_host`, `disable_user`,
  `quarantine_email` on high/critical by default) pause the graph with LangGraph `interrupt()`. The SOC Manager
  agent only *advises* (`advise_on_containment`); the human approves or denies in the dashboard. The graph resumes
  with `Command(resume=decision)`. Non-disruptive actions are auto-approved by playbook policy.
- A denial routes to review and closes the case as `containment_denied`.
- `approval_mode="auto"` (used by the eval harness) replaces the human with the advisor recommendation.

### deepagents roles

| Agent | Role | Tools | deepagents features |
|---|---|---|---|
| Aisha Rahman | L1 Triage Analyst | `lookup_asset`, `lookup_user`, `threat_intel`, `search_siem`, `lookup_mitre`, `escalate_to_l2`, `close_as_false_positive` | `create_deep_agent` + `RunbookGuard` middleware |
| Marcus Chen | L2 Investigator | asset/user/intel/SIEM/MITRE tools, `recommend_containment` | `create_deep_agent` + `threat_intel` subagent via `task` |
| Priya Nair | IR Lead | asset/user/intel/SIEM/MITRE, `remove_persistence`, `reset_credentials`, `block_ip`, `rotate_access_key`, `restore_service`, `verify_health` | `create_deep_agent` + `RunbookGuard` |
| Dale Okafor | SOC Manager | `lookup_asset`, `lookup_mitre`, `advise_on_containment`, `close_case` | `create_deep_agent` + `RunbookGuard` |

Decision tools write into the case record; the graph's conditional edges route on those decisions. Tool calls are
streamed into the live feed and the case dossier. The L2 investigator has a `threat_intel` subagent it can delegate
IOC research to through deepagents' `task` tool.

### Hard enforcement (`RunbookGuard` middleware)

`RunbookGuard` is a LangChain `AgentMiddleware` passed to every deepagents agent. It intercepts `wrap_tool_call`
/ `awrap_tool_call` before execution and returns a `ToolMessage` error when:

- the role is not permitted to call that tool (`roles.<role>.allowed_tools`), or
- a containment action is not allowed by the selected playbook (`allowed_actions`).

The agent can retry with an allowed tool/action; rejected attempts are recorded as deviations and appear in the
feed (`Runbook Guard`), dossier and adherence metric.

### Deterministic process layer

- Simulated shift 08:00–16:00; process time advances per stage and per action (2–8 min), so queueing, SLA risk
  and breaches emerge from the workflow rather than being scripted.
- SLA targets: critical 45m, high 90m, medium 180m, low 300m. SLA state: `ok`, `at_risk` (≥75% elapsed),
  `breached`, `met`, `missed`.
- Priority queue dispatch: critical → high → medium → low, then arrival order (single-lane analyst floor, so a
  critical case blocks the queue — the source of realistic SLA misses).
- Metrics: open cases, backlog, queue peak, MTTA, MTTR, SLA attainment, SLA at risk, triage accuracy vs hidden
  ground truth, false-positive rate, handoffs, approvals/denials, human approvals, playbooks used, stage dwell
  averages, bottleneck stage, runbook adherence/deviations, per-agent utilization and handled steps.
- Ground truth is hidden from the API/UI until a case closes, then shown in the dossier and after-action review.

### Scenarios (`app/scenarios/scenarios.yaml`)

Current slate: **60 scenarios / 371 alerts** — 4 authored, 35 materialized from the ADR-0009 coverage
analysis ([report](docs/plans/0009-coverage-analysis-v1.md); drafts in `data/graph_proposals.json`), and 21
threat-intel gap scenarios promoted from the December 2026 standalone drafts.

Scenario content lives in `app/scenarios/scenarios.yaml`, validated by Pydantic (`ScenariosFile`). Edit the YAML to add or
change scenarios — company context, assets, users, IOCs, alerts, evidence, SLAs, threat level, ATT&CK mappings and
arrival offsets. The top-level `shift` block sets the simulated shift window and `sla_default` targets.
`BLUESHIFT_SCENARIOS_FILE` can point at a different YAML file.

1. **Ransomware staging on month-end** — Northwind Freight; 6 alerts, 3 TP / 3 FP; credential dumping, C2 beaconing, compromised service account.
2. **Business email compromise, Monday AP** — Halcyon Studio; 5 alerts, 3 TP / 2 FP; CEO impersonation, MFA fatigue, forwarding rule.
3. **Insider exfiltration before resignation** — Meridian Health; 5 alerts, 3 TP / 2 FP; Dropbox upload, USB copy, mail forwarding.
4. **Leaked AWS key in public repo** — Cinder Labs; 5 alerts, 4 TP / 1 FP; IAM escalation, cryptomining, S3 exposure.

Every alert and IOC carries `mitre` IDs validated against the local ATT&CK v20 catalog.

### MITRE ATT&CK v20 (Enterprise + Mobile)

`app/mitre/attack_v20.json` is a compact catalog built by `scripts/fetch_mitre.py` from the MITRE ATT&CK
STIX bundles (v20.1): **718 Enterprise** + **137 Mobile** techniques/subtechniques = **855 total**, with names,
tactics, parent technique, platform, description and URL. `app/mitre/__init__.py` provides lookup/search and validation.

- Alert `mitre` lists cover Enterprise and Mobile (e.g. BEC uses `T1660` Phishing and `T1635` Steal Application
  Access Token from Mobile alongside `T1566`, `T1585.002`, `T1621`, `T1114.003`).
- IOC entries carry `mitre` mappings too (e.g. `185.220.101.47 → T1071.001`, `AKIA...DEPLOY → T1552.001`,
  `pool.minexmr.com → T1496`).
- Agents get a `lookup_mitre` tool; the case brief lists suspected techniques; the dossier renders ATT&CK chips
  (Enterprise blue, Mobile amber) and a "Related IOCs & ATT&CK" section; reports reference technique IDs.

### Prompts (`app/prompts/prompts.yaml`)

All agent and task prompts live in `app/prompts/prompts.yaml`, validated by Pydantic (`PromptLibrary`) and loaded by
`app/prompts/__init__.py`:

- `roles` — system prompts for `L1`, `L2`, `IR`, `MGR`.
- `subagents` — the L2 `threat_intel` subagent prompt.
- `tasks` — per-stage task prompts (`triage`, `investigation`, `approval`, `eradication`, `recovery`, `review`),
  rendered with `string.Template` `$placeholders`.
- `report` — the after-action review prompt.

`BLUESHIFT_PROMPTS_FILE` can point at a different prompt YAML. No prompts are hardcoded in Python.

### Playbook runbook (`app/runbooks/runbook.yaml`, v2)

`app/runbooks/runbook.yaml` is validated by Pydantic (`RunbookFile`) and loaded by `app/runbooks/__init__.py`. It contains:

- `roles` — global tool allowlists per role.
- `defaults` — approval policy, allowed actions and base stage rules.
- `playbooks` — **ransomware**, **insider_exfil**, **cloud_key_leak**, **bec_phishing**, **default**. Each has
  `priority`, `match` criteria (keywords / sources / entity types), optional approval override, its own
  `allowed_actions`, and stage overrides. A playbook is selected automatically per alert (highest-priority match,
  or an explicit `playbook` field on the alert). `playbook_brief(case)` is injected into every agent prompt.
- Stage rules: required tools (`always` + `by_entity_type`), required decision tool(s), required action tools,
  required `close_case` fields, allowed-action + approval policy for containment execution, `max_dwell_min`.

Validation: every stage timeline entry is checked against the case's selected playbook; failures become deviations
on the case, in the feed (`DEVIATION · …`), the dossier (`RUNBOOK ⚠` + deviation list), the KPI tile and the report.
`runbook_adherence` counts checks plus guard rejections. `BLUESHIFT_RUNBOOK_FILE` can override the runbook path.

### Pydantic contracts (`app/core/schemas.py`)

All boundaries are validated:

- Configs: `ScenariosFile`, `Scenario`, `Alert`, `IOCInfo`, `RunbookFile`, `PlaybookSpec`, `StageRule`,
  `PromptLibrary` (strict, `extra="forbid"`).
- API inputs: `RunRequest`, `ResetRequest`, `ApprovalRequest`.
- LLM structured output: `LLMReportOutput`, `ApprovalAdvice`.
- Runtime/output: `Snapshot`, `CasePublic`, `TimelineEntry`, `RunbookVerdict`, `PendingApproval`, `Metrics`,
  `Report`, `RunbookRecord`/`RunRecord`.
- Persistence/eval: `RunRecord`, `EvalThresholds`, `EvalRunResult`, `EvalReport`.

`engine.snapshot()` returns `Snapshot.model_validate(...).model_dump(mode="json")`; reports are validated with
`LLMReportOutput`; saved runs are validated with `RunRecord`; eval reports with `EvalReport`.

### Persistence, history and comparison (`app/core/store.py`)

Every shift/eval run is saved to SQLite (`data/blueshift.db`, override with `BLUESHIFT_DB`) as a `RunRecord`:
metrics, report, public cases (timelines, runbook verdicts, deviations, playbooks, MITRE, approvals), feed,
model/runbook/MITRE versions, approval mode and wall time. The dashboard **HISTORY** button lists past runs,
shows a run detail view, and compares any two runs A/B (metric deltas, metadata, executive summaries).
API: `GET /api/runs`, `GET /api/runs/{run_id}`, `GET /api/compare?a=&b=`.

### Knowledge base — FIELD NOTES (`app/knowledge/`)

A searchable memory of past cases, fixes, lessons and what NOT to do (ADR-0006):

- `app/knowledge/knowledge.yaml` — 10 curated, verified FIELD NOTES (ransomware, BEC/mobile, insider, cloud,
  approvals, runbook actions, false positives, lesson quality), validated by Pydantic + MITRE checks.
- `app/knowledge/kb.py` — SQLite `kb_entries` + `kb_fts` FTS5 in `data/blueshift.db`. Closed cases are
  auto-ingested from every persisted run as `draft` entries (outcome, actions, deviations, approvals, SLA/MTTR,
  ATT&CK, IOCs, lessons, recommendations). Verified notes rank above drafts; deprecated entries are hidden.
- **Agents**: `search_knowledge(query, playbook?, technique?, entity_type?, outcome?)` on L1/L2/IR/MGR; the case
  brief injects the top 3 similar FIELD NOTES with IDs and anti-patterns; prompts require citing KB IDs. The
  runbook stays authoritative and KB entries are advisory evidence.
- **UI**: FIELD NOTES button opens a searchable modal with filters (all/verified/draft/notes/cases/deprecated) and
  verify/deprecate actions; the dossier shows similar past cases (`kb_refs`); the approval banner shows prior
  decisions on the action; the footer shows KB entry counts.
- **API**: `GET /api/kb/search`, `GET /api/kb/stats`, `GET /api/kb/{id}`, `POST /api/kb/{id}/status`,
  `POST /api/kb/ingest`. Server start runs `kb.bootstrap()` (seed notes + ingest existing runs).
- CLI: `.venv/bin/python -m app.knowledge.kb bootstrap|search "query"|stats|ingest`.

### Coverage graph — Neo4j (`app/graph/`, ADR-0009)

Optional Neo4j projection of every source of record (scenarios, playbooks, ATT&CK catalog, FIELD NOTES,
persisted runs) for coverage analytics:

- **Projection** — `app/graph/projection.py` builds MERGE statements in pure Python (no driver import):
  batch-stamped, idempotent rebuilds with DETACH cleanup and a sha1 `graph_version`. Composite keys use a
  single `uid` property (Neo4j Community has no NODE KEY constraints).
- **Analytics** — `app/graph/analytics.py`: hot spots (technique/tactic/playbook concentration, Jaccard
  scenario clusters), blind spots (zero/weak coverage split enterprise vs mobile, orphan KB notes, outcome
  skew), coverage vectors per scenario. `app/graph/fallback.py` serves identical JSON shapes from SQLite
  when Neo4j is down (`BLUESHIFT_GRAPH_ENABLED=0` forces it).
- **Surfaces** — `scripts/graph.py` CLI (rebuild/status/hotspots/blindspots/coverage/propose/export),
  `/api/graph/*` endpoints and the COVERAGE modal in the dashboard.
- **Provisioning** — `brew install neo4j && brew services start neo4j`; credentials via `BLUESHIFT_NEO4J_*`
  env (defaults `neo4j` / `blueshift` on `bolt://localhost:7687`). Simulator and FIELD NOTES run unaffected
  without it.
- **Slate loop** — `data/graph_proposals.json` holds the 35 scenario proposals (ADR-0009 §9 format);
  `scripts/coverage_analysis.py` regenerates the analysis; `scripts/materialize_proposals.py` turns accepted
  proposals into `scenarios.yaml` blocks.

### Evaluation harness (`scripts/eval.py`)

Runs scenarios with `approval_mode="auto"`, validates results with Pydantic, persists eval runs (`kind="eval"`)
and enforces regression thresholds:

```bash
.venv/bin/python scripts/eval.py --scenarios all --repeats 1 \
  --min-sla-attainment 20 --min-triage-accuracy 60 --min-runbook-adherence 85 \
  --max-deviations 4 --max-unapproved 0
.venv/bin/python scripts/eval.py --scenarios insider_exfil --max-deviations 3
```

Checks: all cases closed, report generated, SLA attainment, triage accuracy, runbook adherence, max runbook
deviations, and zero unapproved disruptive actions. Writes `eval_report.json`; exit code 0 = pass, 1 = fail.
Unit regression tests: `.venv/bin/python -m unittest discover -s tests -v` (27 tests).

## Threat Intel Analyst (Grok Bot)

BLUESHIFT is complemented by a Grok Bot called **Threat Intel Analyst** (agent id
`9a8b6f8e-1b19-49b0-acca-a9e5dcd8babf`). The bot sits outside the simulator process: it watches live
cybersecurity reporting, maps escalated incidents against the scenario slate, and proposes draft scenario
YAML for human review. It does not run shifts, call the dashboard API, or write
`app/scenarios/scenarios.yaml`.

- **Monitoring** — continuous coverage of trusted cybersecurity news sources: Reuters, Les Echos, OCCRP,
  The Block, Krebs on Security, BleepingComputer, BankInfoSecurity and ZachXBT, on a six-hourly cadence
  with a deeper daily sweep.
- **Triage** — autonomous filtering that escalates only large-scale incidents (eight figures or more),
  vendor/trusted-integration credential abuse, or novel attack mechanics. Routine ransomware and phishing
  are dropped.
- **Write-up** — each escalated incident gets a comprehensive sourced report: timeline, amounts, mechanics
  and investigation status.
- **Attack-chain diagram** — a Mermaid diagram of the incident chain, saved to `/workspace/diagrams/`.
- **Coverage appendix** — the bot reads `app/scenarios/scenarios.yaml` and appends a coverage appendix
  rating every scenario `full` / `partial` / `none`, with MITRE ATT&CK IDs.
- **Draft scenarios** — uncovered gaps become new draft scenario YAML files on a dated branch with a pull
  request. The bot never modifies `scenarios.yaml` directly.
- **Reporting** — Pedro is notified only when an escalated incident has its PR open. Routine sweeps stay
  quiet.

Processed incidents are recorded in `/workspace/threat-intel/state.json` so later sweeps skip duplicates.

## UI

Single-file dashboard (`app/static/index.html`), no external dependencies:

- **Header** — scenario picker, simulated clock, status, RUN SHIFT / RESET / HISTORY / FIELD NOTES / COVERAGE / AFTER-ACTION.
- **KPI strip** — open cases, backlog, SLA at risk, MTTR/MTTA, triage accuracy, SLA attainment, runbook adherence.
- **Left** — scenario brief, crew roster with live status/utilization, waiting queue.
- **Center** — 8-stage process map with live case chips and dwell averages; case board with SLA bars.
- **Right** — live agent feed and case dossier (playbook tag, ATT&CK chips, related IOCs, similar past cases,
  timeline, runbook adherence, approval gate + advisor advice, executed actions, evidence, ground-truth outcome, lessons).
- **Human approval banner** — case, action/target, IR rationale, prior decisions from FIELD NOTES, SOC Manager
  advice, rationale input and APPROVE CONTAINMENT / DENY buttons; scrolls for long advice.
- **History modal** — persisted runs with metrics, run detail view and A/B comparison table.
- **FIELD NOTES modal** — search/filter the knowledge base, read lessons and what-not-to-do, verify or deprecate entries.
- **COVERAGE modal** — live coverage graph (ADR-0009): hot spots, tactic concentration, playbook routing, scenario
  clusters, scope-split blind spots, orphan KB notes, outcome skew and the proposal slate, with a REBUILD button;
  degrades to SQLite-only mode when Neo4j is down.
- **After-action modal** — LLM summary, findings, recommendations, stage-dwell bars, outcomes table (with RUNBOOK column).

State streams over SSE (`/api/stream`); the browser renders full snapshots, so reconnecting or reloading mid-shift
resumes cleanly (including a pending approval).

## API

| Method | Path | Purpose |
|---|---|---|
| GET | `/` | Dashboard |
| GET | `/api/state` | Full validated snapshot (status, clock, cases, feed, metrics, report, pending approval) |
| GET | `/api/stream` | SSE snapshot stream |
| POST | `/api/run` | `{"scenario_id": "...", "approval_mode": "human"\|"auto"}` start a shift |
| POST | `/api/approval` | `{"case_id","decision":"approved"\|"denied","rationale","approver"}` resume the approval interrupt |
| POST | `/api/reset` | `{"scenario_id": "..."}` reset / switch scenario |
| GET | `/api/runs` | List persisted runs (`limit`, `kind`) |
| GET | `/api/runs/{run_id}` | Full persisted run |
| GET | `/api/compare?a=&b=` | Two runs for A/B comparison |
| GET | `/api/kb/search` | Search FIELD NOTES (`q`, `playbook`, `mitre`, `entity_type`, `outcome`, `status`, `kind`, `limit`) |
| GET | `/api/kb/stats` | KB counts by kind/status |
| GET | `/api/kb/{entry_id}` | One KB entry |
| POST | `/api/kb/{entry_id}/status` | `{"status":"verified"\|"draft"\|"deprecated"}` verify/deprecate an entry |
| POST | `/api/kb/ingest` | Re-scan persisted runs for un-ingested closed cases |
| GET | `/api/graph/status` | Coverage graph mode (neo4j/sqlite/off), version, node/edge counts |
| POST | `/api/graph/rebuild` | Re-project sources into Neo4j (503 when unavailable) |
| GET | `/api/graph/hotspots` | Over-represented techniques/tactics/playbooks + Jaccard clusters (`limit`) |
| GET | `/api/graph/blindspots` | Zero/weak coverage, orphan KB notes, outcome skew (`scope=all\|enterprise\|mobile`) |
| GET | `/api/graph/coverage` | Coverage vector for one scenario (`scenario_id`) |
| GET | `/api/graph/proposals` | Scenario proposals with review status |

## Files

```
blueshift/
  app/
    __init__.py          # loads repo-root .env
    server.py            # FastAPI + SSE + approval/history endpoints
    core/
      engine.py          # LangGraph graph + interrupts, deepagents roles, RunbookGuard, clock/SLA, report
      schemas.py         # Pydantic contracts (configs, API inputs, LLM outputs, snapshots, runs, eval)
      store.py           # SQLite run history/compare
    prompts/
      prompts.yaml       # role, subagent, task and report prompts (edit prompts here)
      __init__.py        # Pydantic loader + template renderer
    runbooks/
      runbook.yaml       # playbook library: match rules, role allowlists, required checks, approval, actions
      __init__.py        # playbook selection, merge, validator, execution authorization helpers
    scenarios/
      scenarios.yaml     # scenario definitions + ATT&CK mappings (edit scenarios here)
      __init__.py        # Pydantic/MITRE-validated scenario loader
    mitre/
      attack_v20.json    # 855 Enterprise+Mobile techniques/subtechniques (v20.1)
      __init__.py        # ATT&CK v20 catalog loader/lookup/search
    knowledge/
      knowledge.yaml     # curated FIELD NOTES (lessons + what NOT to do)
      __init__.py        # Pydantic/MITRE-validated note loader
      kb.py              # SQLite FTS5 case memory, seed/ingest/search/status/approval history
    graph/
      projection.py      # pure: sources -> Neo4j MERGE statements (idempotent, batch-stamped)
      analytics.py       # Cypher coverage analytics + shared JSON shaping
      fallback.py        # SQLite-only analytics with identical shapes
      client.py          # Neo4j driver wrapper + availability probe
    static/
      index.html
  scripts/
    fetch_mitre.py       # rebuild ATT&CK catalog from MITRE STIX
    eval.py              # evaluation harness / regression gate
    graph.py             # coverage graph CLI: rebuild/status/hotspots/blindspots/coverage/propose/export
    coverage_analysis.py # coverage ledger -> 100% analysis + proposals (ADR-0009)
    coverage_archetypes.py         # ORX-grounded + mobile scenario archetypes
    coverage_archetypes_internal.py # internal-knowledge scenario archetypes
    materialize_proposals.py       # accepted proposals -> scenarios.yaml blocks
  tests/
    test_core.py         # 21 core regression tests (no LLM calls)
    test_knowledge.py    # 6 knowledge base regression tests
    test_graph.py        # 15 coverage graph tests (live Neo4j opt-in via BLUESHIFT_GRAPH_TEST)
  docs/
    index.html           # documentation diagram hub
    architecture.html    # system architecture (diagram-design)
    data-flow.html       # current vs roadmap data sources (diagram-design)
    incident-lifecycle.html  # case lifecycle state machine (diagram-design)
    approval-sequence.html   # human approval handshake sequence (diagram-design)
    roadmap.html         # Gantt-style roadmap visualization (diagram-design)
    ROADMAP.md           # shipped / now / next / later roadmap
    plans/               # ultra plan + coverage analysis (ADR-0009)
    adr/                 # architecture decision records (0000 template, 0001-0009)
  .diagram-design        # binds the project to the blueshift diagram-design profile
  .env.example           # sample LLM endpoint configuration (copy to .env)
  .gitignore
  LICENSE
  data/
    blueshift.db         # persisted runs + KB (created at runtime, gitignored)
  eval_report.json       # latest eval report (written by scripts/eval.py, gitignored)
  run.sh / BLUESHIFT.app
  shots/                 # screenshots used in this README
```

## Verified

- Live human-approval shift on `ransomware_tuesday` via the browser UI: 2 approvals (CASE-7301, CASE-7304),
  6/6 closed, 67% SLA attainment, 100% triage accuracy, 100% runbook adherence, 0 deviations, playbooks
  `{ransomware: 4, bec_phishing: 1, default: 1}`; run persisted.
- Live human-approval shift on `insider_exfil` via the browser UI: first request **denied** by the human
  (CASE-9201 → `containment_denied`), second approved (CASE-9204); 100% SLA, 100% triage, 100% runbook adherence,
  0 deviations, 2 human approvals, 1 denial; report generated.
- Hard guard observed live: a cloud-playbook `reset_credentials` call was rejected before execution
  (`Runbook Guard`), recorded as a deviation; after aligning the playbook allowlist, the eval run passed.
- Eval harness: `cloud_key_leak` eval passed — SLA 40%, triage 100%, runbook 99%, 1 genuine deviation
  (missing eradication action on CASE-5303), 0 unapproved disruptive actions; `eval_report.json` written.
- Human interrupt/resume direct engine test: 3 pauses on `bec_monday`, 3 approvals, 0 deviations, report generated.
- Knowledge base: bootstrap produced 10 verified notes + 21 draft cases from existing runs; FIELD NOTES modal
  verified in browser (search, filters, draft → verified); live `cloud_key_leak` eval passed (SLA 40%, triage
  100%, runbook 100%, 0 deviations) with agents calling `search_knowledge` 5×/case, 5 new draft cases ingested,
  and `kb_refs` attached to closed cases. Live human shift `ransomware_tuesday`: IR rationale cited
  `NOTE-RANSOM-ISOLATE` / `NOTE-RANSOM-PERSISTENCE`; approval banner showed prior decisions (2 approved · 0 denied).
- KB quality gate verified live: a mis-triaged draft case from a prior run was cited by L1 and pushed a benign
  vendor invoice to escalate (triage 83%). Mis-triaged drafts are now excluded from agent retrieval, the two bad
  drafts were deprecated, and the invoice note was refined; re-running `ransomware_tuesday` eval restored
  100% triage accuracy, 100% runbook adherence, 0 deviations.
- Unit tests: 27/27 pass (MITRE v20 catalog, playbook selection, runbook validation, authorization, schemas,
  prompt rendering, SQLite store, snapshot validation, KB seed/search/ingest/status/approval history/engine integration).
- History/compare modal verified in browser: lists persisted eval/shift runs, compares two runs with metric deltas.
- Dossier verified with playbook tag, Enterprise + Mobile ATT&CK chips, related IOC/ATT&CK cards, similar past cases and approval trail.
- Documentation: architecture updated with FIELD NOTES; new `docs/data-flow.html` (current vs roadmap sources) and `docs/roadmap.html` (Gantt); all five diagrams were validated with the diagram-design geometry checks during authoring; ADR-0008 (dual-model brute force + judge) and ADR-0009 (Neo4j coverage graph) registered as Proposed.
- Coverage graph shipped (ADR-0009 Accepted): unattended Hermes coverage analysis reached 100% coverage
  (855/855 techniques, 18/18 tactics, 238/238 + 90/90 top-level), grounded in the ORX Event Type Taxonomy
  (Dec 2026) plus verified ORX News loss events; 35 proposals approved and materialized (39 scenarios /
  244 alerts); Neo4j projection live (2,729 edges, idempotent rebuilds); COVERAGE panel verified in browser;
  eval smoke on two new scenarios 2/2 PASS (runbook adherence 97% / 94%); unit suite 42/42 with live-Neo4j
  integration opt-in via `BLUESHIFT_GRAPH_TEST=1`.

## Attribution

MITRE ATT&CK® is a registered trademark of The MITRE Corporation. `app/mitre/attack_v20.json` is a compact derivative
of MITRE's ATT&CK STIX data (`mitre-attack/attack-stix-data`, Apache-2.0), built by `scripts/fetch_mitre.py`.

## License

MIT — see [LICENSE](LICENSE).

## Repository profile

- [View the repository profile](https://sw30labs.github.io/blueshift/profile/)
