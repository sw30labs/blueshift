# Ultra Plan — Neo4j Scenario Coverage Graph (ADR-0009)

- **Status:** SHIPPED — P0–P6 complete 2026-12-20 · Rev 3
- **Shipped notes:** Neo4j Community provisioned via brew (bolt :7687); `app/graph` projection + analytics + fallback, `/api/graph/*`, `scripts/graph.py`, COVERAGE UI panel live; 35 proposals approved and materialized (39 scenarios / 244 alerts); 42 tests green; community-edition `uid` constraints replace NODE KEY and outcomes are case-level `RESOLVED_AS` (see ADR-0009 Implementation section).
- **Analysis run (2026-12-20, Hermes unattended):** [0009-coverage-analysis-v1.md](0009-coverage-analysis-v1.md) — 100% coverage achieved (855/855 techniques, 18/18 tactics, 238/238 + 90/90 top-level); **35 draft proposals** in `data/graph_proposals.json` (PROP-0001…0035), ORX-grounded (orx.org taxonomy + verified 2025–2026 loss events) + internal archetypes; 0 residual
- **Date:** 2026-12-20
- **Roadmap:** Next — v2.2 · [ROADMAP.md](../ROADMAP.md) · [ADR-0009](../adr/0009-neo4j-scenario-coverage-graph.md)
- **Scope:** project scenarios, alerts, ATT&CK techniques/tactics, playbooks, outcomes, runs and FIELD NOTES cases into Neo4j; compute hot spots and blind spots via Cypher; propose gap-filling scenarios; keep the simulator running when Neo4j is down.

---

## 0. TL;DR

Add an optional `app/graph/` package that projects BLUESHIFT's existing data (YAML + SQLite + MITRE catalog) into a Neo4j property graph, runs coverage analytics as pure Cypher, and exposes the results via CLI (`scripts/graph.py`), REST (`/api/graph/*`) and a small UI panel. Neo4j is a **projection, not a store of record**: everything rebuilds idempotently from source files, and when Neo4j is unreachable a SQLite fallback answers the same endpoints with reduced fidelity. v1 needs **no Graph Data Science plugin** — all analytics are plain Cypher. GraphRAG (v3) later traverses the same graph.

Verified baseline numbers the implementation must reproduce (see §13):

| Fact | Value |
|---|---|
| Scenarios / alerts | 4 / 21 |
| Playbooks (incl. `default`) | 5 |
| Playbook selection over current alerts | bec_phishing 6, cloud_key_leak 5, insider_exfil 5, ransomware 4, default 1 |
| MITRE catalog | v20.1 — 855 techniques (718 enterprise, 137 mobile), 18 tactics |
| Techniques referenced by alerts+IOCs today | 23 (21 enterprise, 2 mobile) → **697 enterprise techniques uncovered** |
| Tactics covered / uncovered | 12 / 6 (see §8.3 for the source split) |
| Hot-spot leaders | T1078 Valid Accounts (all 4 scenarios, 4 alerts); T1204.002 (3 scenarios) |
| Scenario tactic-pair Jaccard | 0.50–0.70 → the corpus is one over-represented cluster |
| FIELD NOTES | 10 curated notes + 38 draft case entries from 7 runs → 48 `KBEntry` nodes projected; all curated-note techniques currently covered by some alert/IOC |
| Runs in SQLite | 7 (`data/blueshift.db`) — 4 shift + 3 eval, all `done`; `run()` now also persists `cancelled`/`error` runs |
| Neo4j on this machine | **not installed** (no docker binary; brew available; 7687/7474 closed; no Python driver yet) |

---

## 1. Goals, success criteria, non-goals

### Goals
1. One-command rebuild of a Neo4j coverage graph from existing sources; idempotent and versioned.
2. Hot spots and blind spots queryable via Cypher and surfaced through CLI/API/UI.
3. Deterministic scenario-gap proposals (which tactics/techniques to cover next), human-reviewed — never auto-applied (guardrail).
4. Graceful degradation: simulator and FIELD NOTES keep working with Neo4j off.
5. A structured backbone that v3 GraphRAG can traverse (alert → technique → tactic → playbook → case).

### Success criteria (all verifiable)
- `scripts/graph.py rebuild` twice in a row yields identical node/edge counts (idempotence).
- `scripts/graph.py hotspots --json` ranks T1078 first (4/4 scenarios) on today's data.
- `scripts/graph.py blindspots --json` lists the 6 uncovered tactics with the enterprise/mobile source split (§8.3) and the 697 uncovered enterprise techniques aggregated per tactic.
- `/api/graph/*` returns the same payloads as the CLI; with Neo4j stopped, endpoints still respond (fallback or explicit `503` with reason — see §7).
- `python -m unittest discover -s tests` green in CI **without** Neo4j (unit tests are pure-Python; integration test is opt-in).
- Proposal file lists ≥1 new scenario targeting an uncovered tactic; every proposal's tactic-set Jaccard against existing scenarios ≤ 0.6.

### Non-goals (v1)
- No GDS plugin, no embeddings, no vector search.
- No writes back into YAML (proposals are drafts; humans edit `scenarios.yaml`).
- No real-time sync; rebuild is batch (data is tiny; incremental hooks are a v3 stretch).
- No multi-database/multi-tenant graph; single `neo4j` database.

---

## 2. Current state (verified 2026-12-20)

### 2.1 Data sources
| Source | Location | What it provides |
|---|---|---|
| Scenarios | `app/scenarios/scenarios.yaml` (Pydantic `Scenario`/`Alert`/`IOCInfo`) | 4 scenarios, 21 alerts, IOCs with `mitre` lists, assets/users |
| Playbooks | `app/runbooks/runbook.yaml` (`select_playbook()`, `effective_playbook()`) | 5 playbooks, `match` criteria, `priority`, `allowed_actions`; selection is deterministic keyword/source/entity-type + priority |
| ATT&CK catalog | `app/mitre/attack_v20.json` (`app.mitre.TECHNIQUES`) | 855 techniques: `id, name, tactics, source, is_subtechnique, parent, platforms, url` |
| FIELD NOTES | `app/knowledge/knowledge.yaml` (10 curated `KnowledgeNote`) + SQLite `kb_entries` (auto-ingested drafts, `mitre_json`, `outcome`, `playbook_id`, status) | lessons, technique refs, outcomes |
| Runs | SQLite `runs` table (`data/blueshift.db`), `cases_json` (`CasePublic`) | per-case `outcome` (`true_positive` \| `false_positive` \| `containment_denied`, **or null for unclosed cases**), `triage_correct`, `playbook_id`, `mitre`, `deviations`, `approval`, `requested_action`/`requested_target` (new in `594e3a6`), `kb_refs`; run `metrics_json`; run `status` ∈ done/cancelled/error (cancelled runs persist since `594e3a6`) |

### 2.2 Existing conventions to follow
- Env config: `BLUESHIFT_*` vars in `.env` / `.env.example` (e.g. `BLUESHIFT_DB`, `BLUESHIFT_SCENARIOS_FILE`).
- CLIs: `scripts/eval.py` style — argparse, `sys.path.insert(0, ROOT)`, `--json` output.
- Tests: `tests/test_core.py`, `tests/test_knowledge.py` — **unittest** (CI runs `python -m unittest discover -s tests`, Python 3.14, no services).
- Server: FastAPI `app/server.py`, `/api/*` JSON, static UI `app/static/index.html`.
- Docs: ADR register + `docs/ROADMAP.md` (project-adr-and-roadmap skill); proposed ADRs stay honest until implemented.

### 2.3 What's missing
- Neo4j itself (brew install + service), Python `neo4j` driver (not in `requirements.txt`).
- `app/graph/` module, projection, analytics, proposals, API, CLI, UI panel, tests.

---

## 3. Architecture

```mermaid
flowchart LR
  subgraph sources [Sources of record]
    SY[scenarios.yaml]
    RB[runbook.yaml]
    AT[attack_v20.json]
    KN[knowledge.yaml]
    DB[(SQLite runs + kb_entries)]
  end
  subgraph proj [app/graph — pure Python]
    P[projection.py<br/>build_projection → MERGE statements]
    F[fallback.py<br/>SQLite-only analytics]
    R[recommend.py<br/>gap → scenario proposals]
  end
  subgraph neo [Neo4j bolt://localhost:7687]
    G[(coverage graph)]
  end
  subgraph out [Surfaces]
    C[scripts/graph.py CLI]
    A[/api/graph/* REST/]
    U[UI COVERAGE panel]
    PR[data/graph_proposals.json]
  end
  SY & RB & AT & KN & DB --> P -->|idempotent MERGE| G
  G --> C & A & U
  P --> R --> PR
  DB --> F -->|degraded mode| A & C
```

### 3.1 Module layout (new files)

```
app/graph/
  __init__.py      # public surface: GraphStore, build_projection, coverage_analytics, propose_scenarios
  client.py        # neo4j driver wrapper: connect(), availability probe, batched UNWIND execution
  projection.py    # PURE: sources -> (statements, params); imports NO neo4j driver
  analytics.py     # Cypher query strings + result shaping to JSON (pure; testable without a server)
  fallback.py      # SQLite-only analytics producing the SAME output shapes as analytics.py
  recommend.py     # deterministic gap ranking + proposal builder (+ optional LLM drafting)
scripts/graph.py   # CLI: rebuild | status | hotspots | blindspots | coverage | propose | export
tests/test_graph.py
docs/plans/0009-neo4j-coverage-graph-plan.md   (this file)
data/graph_proposals.json                      (generated)
```

Design rules:
- `projection.py` and `analytics.py` are **pure functions** (dicts/lists in, statements/strings out) so unit tests run without Neo4j — CI has no database.
- `client.py` is the only module importing `neo4j`; everything degrades through `client.GraphStore.available == False`.
- Playbook edges use the **engine's own `select_playbook()`** (single source of truth; no reimplementation).
- All analytics return the same JSON schema from Neo4j path and fallback path (`{"mode": "neo4j"|"sqlite", ...}`) so the UI never branches on the backend.

---

## 4. Configuration and dependencies

### 4.1 Env vars (`.env.example` additions)

```bash
# Optional Neo4j coverage graph (ADR-0009). Simulator runs fine without it.
# BLUESHIFT_GRAPH_ENABLED=1            # 1=on, 0=off; default: auto (probe URI once)
# BLUESHIFT_NEO4J_URI=bolt://localhost:7687
# BLUESHIFT_NEO4J_USER=neo4j
# BLUESHIFT_NEO4J_PASSWORD=***
# BLUESHIFT_GRAPH_DATABASE=neo4j
# BLUESHIFT_GRAPH_PROPOSALS_FILE=data/graph_proposals.json
```

Rules: password never committed (`.env` gitignored); defaults match ADR-0009 ("if Neo4j is unavailable, the simulator continues to run"); `BLUESHIFT_GRAPH_ENABLED=0` short-circuits all probes (keeps tests/CI fast).

### 4.2 Dependency
- Official Python driver `neo4j` (5.x line) — pin the exact version at install time in `requirements.txt` (project pins everything, e.g. `neo4j==5.28.x`; verify with `pip index versions neo4j`).
- No GDS, no APOC. Neo4j Community via Homebrew (no docker on this machine — verified).

### 4.3 Provisioning (P0, one-time)

```bash
brew install neo4j
neo4j-admin dbms set-initial-password blueshift    # before first start (Neo4j 5)
brew services start neo4j
nc -z localhost 7687 && echo bolt up
.venv/bin/python -c "from neo4j import GraphDatabase; d=GraphDatabase.driver('bolt://localhost:7687', auth=('neo4j','blueshift')); print(d.verify_connectivity())"
```

---

## 5. Graph schema (v1)

### 5.1 Constraints / indexes

```cypher
CREATE CONSTRAINT scenario_key  IF NOT EXISTS FOR (n:Scenario) REQUIRE n.id IS UNIQUE;
CREATE CONSTRAINT alert_key     IF NOT EXISTS FOR (n:Alert)    REQUIRE (n.id, n.scenario_id) IS NODE KEY;
CREATE CONSTRAINT entity_key    IF NOT EXISTS FOR (n:Entity)   REQUIRE (n.key, n.scenario_id) IS NODE KEY;
CREATE CONSTRAINT ioc_key       IF NOT EXISTS FOR (n:IOC)      REQUIRE (n.value, n.scenario_id) IS NODE KEY;
CREATE CONSTRAINT technique_key IF NOT EXISTS FOR (n:Technique) REQUIRE n.id IS UNIQUE;
CREATE CONSTRAINT tactic_key    IF NOT EXISTS FOR (n:Tactic)   REQUIRE n.name IS UNIQUE;
CREATE CONSTRAINT playbook_key  IF NOT EXISTS FOR (n:Playbook) REQUIRE n.id IS UNIQUE;
CREATE CONSTRAINT outcome_key   IF NOT EXISTS FOR (n:Outcome)  REQUIRE n.value IS UNIQUE;
CREATE CONSTRAINT run_key       IF NOT EXISTS FOR (n:Run)      REQUIRE n.run_id IS UNIQUE;
CREATE CONSTRAINT case_key      IF NOT EXISTS FOR (n:Case)     REQUIRE (n.run_id, n.id) IS NODE KEY;
CREATE CONSTRAINT kb_key        IF NOT EXISTS FOR (n:KBEntry)  REQUIRE n.id IS UNIQUE;
CREATE INDEX alert_scenario     IF NOT EXISTS FOR (n:Alert)    ON (n.scenario_id);
CREATE INDEX case_outcome       IF NOT EXISTS FOR (n:Case)     ON (n.outcome);
CREATE INDEX tech_source        IF NOT EXISTS FOR (n:Technique) ON (n.source);
```

### 5.2 Nodes

| Label | Key | Properties | Source |
|---|---|---|---|
| `Scenario` | `id` | name, company, threat_level, profile | scenarios.yaml |
| `Alert` | `(id, scenario_id)` | title, source, severity, entity, entity_type, signal, attack_type, ground_truth, arrival_min | scenarios.yaml |
| `Entity` | `(key, scenario_id)` | name, entity_type, dept, role, owner, criticality, os | scenario assets/users; alert `entity` |
| `IOC` | `(value, scenario_id)` | verdict, note | scenarios.yaml iocs |
| `Technique` | `id` | name, source (`enterprise`/`mobile`), is_subtechnique, parent, platforms, url | attack_v20.json (full catalog, so blind spots are computable) |
| `Tactic` | `name` | sources (list, e.g. `["enterprise","mobile"]`) | derived from catalog |
| `Playbook` | `id` | name, priority, allowed_actions, match_keywords | runbook.yaml |
| `Outcome` | `value` | — | `true_positive`, `false_positive`, `containment_denied` |
| `Run` | `run_id` | created_at, kind (`shift`/`eval`/`bruteforce`), status (`done`/`cancelled`/`error`), model, sla_attainment, triage_accuracy, runbook_adherence | runs table (compact metrics only) |
| `Case` | `(run_id, id)` | alert_id, title, severity, outcome (**nullable** — unclosed cases in cancelled/error runs get no `RESOLVED_AS` edge), triage_correct, playbook_id, ground_truth, sla_state, mttr_min, n_deviations, n_actions, approval_status, requested_action, requested_target | runs.cases_json |
| `KBEntry` | `id` | kind, title, status, scenario_id, playbook_id, severity, entity_type, outcome, summary (≤200 chars) | knowledge.yaml + kb_entries |
| `Meta` | `key` | graph_version, built_at, batch | projection bookkeeping |

Denormalization note: `Alert.scenario_id` and `Case.run_id` are stored on the nodes so coverage aggregation stays single-hop and cheap.

### 5.3 Relationships

| Edge | From → To | Built from |
|---|---|---|
| `CONTAINS` | Scenario → Alert | scenarios.yaml |
| `USES` | Alert → Technique | alert `mitre` lists (validated via `mitre.resolve`; unknown ids logged, not created) |
| `MAPS_TO` | Technique → Tactic | catalog `tactics` |
| `SELECTS` | Alert → Playbook | `select_playbook(alert)` at projection time |
| `ON_ENTITY` | Alert → Entity | alert `entity` matched against scenario assets/users (else Entity auto-created) |
| `HAS_IOC` / `MENTIONS` | Scenario → IOC → Technique | iocs + their `mitre` lists |
| `EXERCISES` / `HAS_CASE` | Run → Scenario / Run → Case | runs table |
| `ABOUT` | Case → Alert / Case → Technique | case `alert_id`, case `mitre` |
| `RESOLVED_AS` | Case → Outcome | case `outcome` (fact) — and Alert-level convenience edge for the **latest** outcome across runs (ADR-0009 lists `RESOLVED_AS (alert→outcome)`; case-level is the fact, alert-level is the denormalized latest — record this refinement when the ADR is accepted) |
| `EXERCISED` | Case → Playbook | case `playbook_id` |
| `ABOUT` / `FOR` / `FOR_SCENARIO` | KBEntry → Technique / Playbook / Scenario | note `mitre`, `playbook_id`, `scenario_id` |

### 5.4 Versioning and stale-node cleanup
- Every projected node carries `batch: <int>` (monotonic, stored on `Meta`).
- `graph_version = sha1(scenarios.yaml + runbook.yaml + knowledge.yaml + catalog version + run count)[:12]`, stored on `Meta`.
- Rebuild = `UNWIND`-batched MERGE of all statements, then `MATCH (n) WHERE (n:Scenario OR n:Alert OR … ) AND n.batch <> $batch DELETE n DETACH DELETE` for managed labels. `Meta` survives.
- Full rebuild is the sync strategy (data is tiny: ~950 nodes). Incremental hooks after `save_run`/`kb.set_status` are a **v3 stretch**, not v1.

---

## 6. Projection contract (`projection.py`)

```python
def build_projection() -> dict:
    """Pure. Returns:
    {
      "statements": [(cypher, params), ...],   # constraints, MERGEs, edges, batch stamp
      "stats": {"scenarios": 4, "alerts": 21, "techniques": 855, "tactics": 18,
                "playbooks": 5, "uses_edges": N, "selects_edges": 21,
                "cases": M, "kb_entries": K, ...},
      "warnings": ["unknown technique id: ...", ...],
    }
    """
```

- Inputs: `app.scenarios.SCENARIOS`, `app.runbooks.select_playbook`, `app.mitre.TECHNIQUES`, `app.knowledge.NOTES`, `store.list_runs()` + `kb` listing (SQLite reads allowed here — they are sources of record, not graph state).
- Execution: `client.py` batches statements via `UNWIND $rows` per relationship type (one round-trip per edge class, not per edge).
- `Client.execute(statements)` runs in one transaction; returns per-label counts for `status`.

---

## 7. Fallback and degradation

| Condition | Behavior |
|---|---|
| `BLUESHIFT_GRAPH_ENABLED=0` | all graph surfaces report `{"mode": "off"}`; server unaffected |
| URI set but unreachable | `/api/graph/status` → `{"ok": false, "reason": "neo4j_unavailable", "uri": ...}`; analytics endpoints serve **SQLite fallback** with `"mode": "sqlite"` |
| Neo4j up, graph empty | status reports `built: false`; endpoints suggest `POST /api/graph/rebuild` |
| Fallback fidelity | SQLite path computes: covered techniques/tactics per scenario (from YAML), playbook counts (from `select_playbook`), outcome counts (from `cases_json`). It **cannot** compute catalog-wide blind spots without loading the catalog — it does (catalog is a local JSON file), so blind-spot tactics/technique counts still work; only graph-native things (paths, clustering beyond Jaccard) degrade |

Fallback and Neo4j paths share the same result shaping functions in `analytics.py` (`shape_hotspots(rows)`, `shape_blindspots(...)`) — one JSON contract, two backends.

---

## 8. Analytics (the Cypher)

All queries live in `analytics.py` as named constants; results shaped to JSON. Thresholds are module constants (`HOTSPOT_TOP_N = 10`, `WEAK_SCENARIO_COUNT = 1`, `JACCARD_CLUSTER_MIN = 0.5`).

### 8.1 Coverage vector per scenario

```cypher
MATCH (s:Scenario {id: $sid})<-[:CONTAINS]-(a:Alert)
OPTIONAL MATCH (a)-[:USES]->(t:Technique)-[:MAPS_TO]->(tac:Tactic)
OPTIONAL MATCH (a)-[:SELECTS]->(p:Playbook)
RETURN s.id AS scenario, collect(DISTINCT tac.name) AS tactics,
       collect(DISTINCT t.id) AS techniques, collect(DISTINCT p.id) AS playbooks,
       count(DISTINCT a) AS alerts
```

### 8.2 Hot spots

**H1 — technique concentration** (degree, scenario-weighted):

```cypher
MATCH (a:Alert)-[:USES]->(t:Technique)
WITH t, count(a) AS alerts, count(DISTINCT a.scenario_id) AS scenarios
RETURN t.id AS id, t.name AS name, t.source AS source, scenarios, alerts
ORDER BY scenarios DESC, alerts DESC, id LIMIT $limit
```

**H2 — tactic concentration:** same shape over `(a)-[:USES]->(:Technique)-[:MAPS_TO]->(tac)`.

**H3 — playbook concentration:**

```cypher
MATCH (a:Alert)-[:SELECTS]->(p:Playbook)
RETURN p.id AS id, p.name AS name, count(a) AS alerts,
       count(DISTINCT a.scenario_id) AS scenarios
ORDER BY alerts DESC
```

**H4 — scenario co-occurrence clustering (tactic Jaccard, pure Cypher):**

```cypher
MATCH (s:Scenario)<-[:CONTAINS]-(:Alert)-[:USES]->(:Technique)-[:MAPS_TO]->(t:Tactic)
WITH s.id AS sid, collect(DISTINCT t.name) AS tactics
WITH collect({sid: sid, tactics: tactics}) AS sets
UNWIND sets AS a UNWIND sets AS b
WITH a, b WHERE a.sid < b.sid
WITH a.sid AS s1, b.sid AS s2, a.tactics AS t1, b.tactics AS t2,
     size([x IN t1 WHERE x IN t2]) AS shared
WITH s1, s2, shared, size(t1) + size(t2) - shared AS union
RETURN s1, s2, shared, union, toFloat(shared)/union AS jaccard
ORDER BY jaccard DESC
```

Clusters = pairs with `jaccard ≥ JACCARD_CLUSTER_MIN`. (Optional GDS upgrade later: node-similarity/KNN or Louvain on the scenario–tactic bipartite projection — explicitly out of v1 scope.)

**Expected v1 output (diff against this):** H1 top = `T1078` Valid Accounts (scenarios 4, alerts 4), then `T1204.002` (3 scenarios); H4 = all six scenario pairs at 0.50–0.70 → one mega-cluster; interpretation: identity/email/endpoint TTPs are over-represented corpus-wide.

### 8.3 Blind spots

**B1 — tactics with zero coverage, split by source** (this split matters: `Defense Evasion`, `Network Effects`, `Remote Service Effects` are **mobile-only** tactics in the v20.1 catalog; mixing them into enterprise gaps is noise):

```cypher
MATCH (tac:Tactic)
OPTIONAL MATCH (tac)<-[:MAPS_TO]-(:Technique)<-[:USES]-(:Alert)
WITH tac, count(*) AS n
WHERE n = 0
UNWIND tac.sources AS src
RETURN src AS scope, collect(tac.name) AS tactics
```

Expected v1: `enterprise → [Discovery, Lateral Movement, Reconnaissance]`; `mobile → [Defense Evasion, Network Effects, Remote Service Effects]`.

**B2 — zero/weak technique coverage (catalog-wide), aggregated per tactic:**

```cypher
MATCH (t:Technique)
OPTIONAL MATCH (a:Alert)-[:USES]->(t)
WITH t, count(DISTINCT a.scenario_id) AS scenarios, count(a) AS alerts
WHERE t.source = $source            // 'enterprise' by default; 'mobile' separately
RETURN t.id, t.name,
       CASE WHEN scenarios = 0 THEN 'zero' WHEN scenarios <= $weak THEN 'weak' ELSE 'ok' END AS level,
       scenarios
ORDER BY scenarios, t.id
```

Expected v1: 697 `zero` enterprise techniques, grouped per tactic in the response (`by_tactic: {tactic: [ids…]}` — 697 ids is a file, not a UI table; CLI `--full` writes JSON to `data/graph_blindspots.json`).

**B3 — playbooks with zero routed alerts** (exclude `default`):

```cypher
MATCH (p:Playbook) WHERE p.id <> 'default'
OPTIONAL MATCH (a:Alert)-[:SELECTS]->(p)
WITH p, count(a) AS n WHERE n = 0
RETURN p.id AS id, p.name AS name
```

**B4 — KB notes not anchored to any alert** (orphan FIELD NOTES):

```cypher
MATCH (k:KBEntry)
OPTIONAL MATCH (k)-[:ABOUT]->(:Technique)<-[:USES]-(:Alert)
WITH k, count(*) AS n WHERE n = 0 AND k.kind = 'note'
RETURN k.id AS id, k.title AS title, k.status AS status
```

Expected v1: empty (all 10 curated notes' techniques are covered) — the query still matters as scenarios/KB evolve.

**B5 — outcome skew per scenario** (weak coverage by results, not just volume):

```cypher
MATCH (c:Case)
WITH c.playbook_id AS pb, c.outcome AS outcome, count(*) AS n
RETURN pb, outcome, n ORDER BY pb, n DESC
```

Flag scenarios where `containment_denied` or `false_positive` dominates — over-representation that produces no learning.

### 8.4 Recommendation input
`coverage_gap_report` = B1 + B2(zero/weak) + B3 + H4 clusters, normalized into one structure consumed by `recommend.py`.

---

## 9. Scenario recommendations (`recommend.py`)

Deterministic first (v1), LLM drafting optional (P4b, flag-gated):

1. **Gap candidates:** uncovered/weak tactics from B1/B2 (enterprise scope prioritized; mobile reported separately).
2. **Technique seeding:** for each gap tactic, pick up to 3 uncovered techniques — ranked by (a) technique appears in ≥1 KB note lesson (proven relevance), then (b) platform overlap with existing scenario profiles (prefer techniques whose `platforms` intersect Windows/macOS/Linux/AWS already present), then (c) catalog order for determinism.
3. **Duplication penalty:** proposed tactic set Jaccard vs each existing scenario (H4 machinery); > 0.6 → down-rank (never propose a clone of a hot cluster).
4. **Proposal shape:**

```json
{
  "proposal_id": "PROP-0001",
  "status": "draft",
  "target_tactics": ["Lateral Movement"],
  "seed_techniques": ["T1021.001", "T1550.002"],
  "suggested_scenario": {
    "id": "lateral_movement_...", "name": "<draft>", "company": "<placeholder>",
    "threat_level": "GUARDED", "alerts": ["<alert skeleton per seed technique>"]
  },
  "rationale": "zero enterprise coverage; 2 KB notes reference related techniques",
  "jaccard_vs_existing": {"ransomware_tuesday": 0.2, "...": 0.0}
}
```

5. **Output:** `data/graph_proposals.json` (list, append-with-review: existing non-`accepted` proposals are replaced, `accepted` ones kept) + `GET /api/graph/proposals`. Optional `--llm` pass reuses the configured LLM endpoint (`BLUESHIFT_LLM_URL`) with a new `prompts.yaml` entry `graph_propose` to draft names/briefs/evidence text; LLM output only fills prose fields, never the tactic/technique selection.
6. **Human loop:** reviewer edits `scenarios.yaml`; next rebuild changes the graph; proposal flips to `accepted`/`rejected` via `scripts/graph.py propose --review PROP-0001 --status accepted` (writes the proposals file only).
7. **Current state (2026-12-20):** `data/graph_proposals.json` is populated — 35 drafts (PROP-0001…0035) from the Hermes coverage-analysis run ([report](0009-coverage-analysis-v1.md)); generator + claim-ledger logic in `scripts/coverage_analysis.py` (port to `projection.py` at P1). 100% coverage verified: 855/855 techniques, 18/18 tactics.

---

## 10. API surface (`app/server.py` additions)

| Endpoint | Method | Returns |
|---|---|---|
| `/api/graph/status` | GET | `{ok, mode: neo4j\|sqlite\|off, uri, built, graph_version, node_counts, edge_counts, last_rebuild}` |
| `/api/graph/rebuild` | POST | `{ok, stats, warnings, seconds}` (re-runs projection; 409 if a rebuild is in flight) |
| `/api/graph/hotspots?limit=10` | GET | `{mode, techniques: [...], tactics: [...], playbooks: [...], clusters: [...]}` |
| `/api/graph/blindspots?scope=enterprise` | GET | `{mode, tactics: {...}, techniques_summary: {by_tactic: {...}}, playbooks: [...], orphan_kb: [...], outcome_skew: [...]}` |
| `/api/graph/coverage?scenario_id=…` | GET | coverage vector (§8.1) |
| `/api/graph/proposals` | GET | proposals file content |

Conventions: `503` only when a rebuild/status is explicitly requested and Neo4j is down **and** fallback is off; analytics endpoints prefer fallback over 503 (ADR-0009: simulator continues). No engine coupling — graph routes never touch `Engine` state.

---

## 11. CLI (`scripts/graph.py`)

```
.venv/bin/python scripts/graph.py rebuild [--quiet]        # constraints + MERGE + stale cleanup; prints counts
.venv/bin/python scripts/graph.py status [--json]          # connectivity, version, counts
.venv/bin/python scripts/graph.py hotspots [--limit N] [--json]
.venv/bin/python scripts/graph.py blindspots [--scope enterprise|mobile|all] [--full] [--json]
.venv/bin/python scripts/graph.py coverage <scenario_id> [--json]
.venv/bin/python scripts/graph.py propose [--llm] [--review ID --status accepted|rejected] [--json]
.venv/bin/python scripts/graph.py export [--out data/graph_export.json]   # full graph dump for diff/backup
```

Exit codes: 0 ok, 1 neo4j unavailable (fallback marked), 2 bad args. Same `--json` contract as the API (shared shaping functions).

---

## 12. UI panel (P6, keep small)

New **COVERAGE** tab in `app/static/index.html` (same styling system as FIELD NOTES modal):
- Status strip: graph version, node/edge counts, rebuild button (POST `/api/graph/rebuild`).
- Hot spots table (technique/tactic/playbook concentration, Jaccard clusters).
- Blind spots table (uncovered tactics with scope badges, weak-technique counts per tactic, orphan KB, outcome skew).
- Coverage matrix: scenarios × tactics heat cells (from coverage vectors).
- Proposals list with accept/reject (calls CLI-backed endpoint or writes via API).
- Degraded mode banner when `mode != neo4j`.

No new frameworks; vanilla JS consistent with existing UI.

---

## 13. Worked example — expected outputs on today's data

Implementer's diff checklist after P2 (values verified against the repo on 2026-12-20):

```text
rebuild stats: scenarios=4 alerts=21 techniques=855 tactics=18 playbooks=5
               iocs≈24 entities≈30 kb_entries=48 (10 notes + 38 case drafts) runs=7 (4 shift + 3 eval, all done)
               cases: 38 projected (outcome nullable on unclosed ones); draft counts per run vary (5–6) —
               matches the "Dedupe / consolidate repeated cases" roadmap item, projection keeps them as-is
selects distribution: bec_phishing=6 cloud_key_leak=5 insider_exfil=5 ransomware=4 default=1
uses edges: 23 distinct technique ids referenced (21 ent + 2 mobile); alerts with mitre=[] keep no USES edge
hotspots H1: T1078 (4 scenarios/4 alerts) #1; T1204.002 (3 scenarios) #2
hotspots H4: all pairs 0.50–0.70 → one cluster ≥ 0.5
blindspots B1: enterprise=[Discovery, Lateral Movement, Reconnaissance]
               mobile=[Defense Evasion, Network Effects, Remote Service Effects]
blindspots B2: 697 zero-coverage enterprise techniques (aggregated per tactic in JSON)
blindspots B3: [] (all 4 named playbooks route ≥1 alert)
blindspots B4: [] (all curated notes anchored)
proposals: ≥1 targeting Lateral Movement / Discovery / Reconnaissance; max jaccard vs existing ≤ 0.6
```

---

## 14. Tests (`tests/test_graph.py`, unittest — CI has no Neo4j)

1. **Projection purity & counts:** `build_projection()` stats match §13 table (4/21/855/18/5); every statement references a constrained key; `SELECTS` distribution equals `select_playbook` over all alerts; unknown-technique warnings empty for current data.
2. **Idempotence (statement level):** running the projection twice yields the same stats and the same statement multiset (MERGE-keyed).
3. **Fallback analytics:** with `BLUESHIFT_GRAPH_ENABLED=0`, fallback blindspots return the 6 uncovered tactics with correct scope split; hotspots rank T1078 first.
4. **Recommendations:** deterministic (same input → same proposals); every proposal targets ≥1 uncovered tactic; Jaccard guard holds; `--review` status flip round-trips the JSON file.
5. **API shapes:** `fastapi.testclient` against `app.server` with graph off → `/api/graph/status` `{ok, mode: off|sqlite}`; with a `monkeypatched` fake store → hotspots/blindspots/coverage/proposals shapes match the contract (no Neo4j needed).
6. **Integration (opt-in, `BLUESHIFT_GRAPH_TEST=1`):** real Neo4j — rebuild ×2 (counts identical), B1 contains `Lateral Movement`, coverage vector equals the YAML-derived set, `export` round-trips. Skipped by default so CI stays green.

CI (`.github/workflows/tests.yml`) unchanged — unittest discovery picks the file up; integration job is a later option (neo4j service container on the runner).

---

## 15. Milestones

| # | Milestone | Deliverables | Acceptance / verification | Est. |
|---|---|---|---|---|
| P0 | Provisioning | Neo4j installed + running; `neo4j` driver pinned in `requirements.txt`; `.env.example` updated | `nc -z localhost 7687`; `verify_connectivity()` prints None-ok; `pip install -r requirements.txt` clean | 0.5 d |
| P1 | Schema + projection + CLI | `app/graph/{__init__,client,projection}.py`, constraints, `scripts/graph.py rebuild/status/export` | rebuild twice → identical counts (§13); `export` JSON parses | 1 d |
| P2 | Analytics + fallback | `analytics.py`, `fallback.py`, CLI hotspots/blindspots/coverage with `--json` | outputs match §13 checklist; fallback identical shapes with graph off | 1 d |
| P3 | API | `/api/graph/*` routes in `server.py` | curl parity with CLI for every endpoint | 0.5 d |
| P4 | Recommendations | `recommend.py`, proposals file + endpoint, `propose` CLI (+`--llm` flag) | ≥1 proposal, guards pass, review flip works | 1 d |
| P5 | Tests + CI | `tests/test_graph.py` (1–5), integration test (6) | `python -m unittest discover -s tests` green | 0.5 d |
| P6 | UI + docs | COVERAGE panel; ROADMAP tick + note; ADR-0009 → Accepted on ship (with §5.3 refinement noted); docs link | panel shows real hot/blind spots; roadmap/ADR updated per project-adr-and-roadmap skill | 1 d |

Total ≈ 5.5 dev-days; each milestone independently verifiable. Suggested order of execution: P0→P1→P2 in one session, P3–P5 next, P6 after a live rebuild against real run history.

---

## 16. Risks and mitigations

| Risk | Mitigation |
|---|---|
| Neo4j service burden on the Mac mini (brew service, password mgmt) | disabled-by-default probe; fallback path; document `brew services` lifecycle in README; password only in `.env` |
| Count metrics over-weight raw volume (ADR-0009 already warns) | scenario-weighted degree (not alert degree) for H1/H2; outcome skew B5; interpretation text in API responses |
| Mobile-only tactics pollute enterprise gaps | scope split everywhere (B1/B2 `source` property; `--scope` flag) |
| Schema drift when YAML changes | batch-stamped rebuild + `graph_version` hash; projection tests assert counts; `warnings` list surfaces unknown MITRE ids |
| `select_playbook` divergence between engine and graph | projection imports the engine function — single source of truth |
| 697 zero-coverage techniques drown the signal | aggregate per tactic in API; `--full` writes file; KB-relevance ranking in recommendations |
| Small corpus makes clustering trivially one blob | acceptable and *informative* for v1 (it IS the hot-spot finding); Jaccard threshold documented; GDS upgrade path noted |

## 17. Open questions (defaults chosen; flip only on objection)

1. **Docker vs brew for Neo4j?** → brew (no docker binary on this machine; verified).
2. **GDS plugin now?** → later; pure Cypher v1.
3. **LLM proposal drafting in v1?** → optional `--llm` flag, default off (deterministic heuristics first).
4. **Proposals location?** → `data/graph_proposals.json` (gitignored? no — small, reviewable, keep in git) vs `docs/proposals/`; default `data/`.
5. **Auto-rebuild after run persist?** → v1 no (manual/POST); v3 incremental hook.
6. **Alert-level `RESOLVED_AS` (ADR text) vs case-level?** → both: case-level fact + alert-level latest (see §5.3); record in ADR on acceptance.

## 18. Hand-off to GraphRAG (v3, Later)

The graph is built to be traversed: from any alert, `(:Alert)-[:USES]->(:Technique)-[:MAPS_TO]->(:Tactic)` and `(:Alert)-[:SELECTS]->(:Playbook)` reach candidate cases `(:Case)-[:ABOUT]->(:Alert)` and KB notes `(:KBEntry)-[:ABOUT]->(:Technique)`, with outcome/sla properties for ranking. v3 adds: path queries as a retrieval tool for agents (`traverse_coverage`), incremental sync, GDS community detection for scenario families, and embedding properties on `KBEntry.summary`. Nothing in v1 blocks that.

## 19. Definition of done

- [ ] P0–P6 acceptance criteria all pass (§15), verified by the listed commands, not by inspection.
- [ ] `scripts/graph.py rebuild && hotspots && blindspots` reproduce §13 numbers on current data.
- [ ] Simulator + FIELD NOTES unaffected with Neo4j stopped (`/api/state`, `/api/kb/search` still serve; graph endpoints show `mode: sqlite`).
- [ ] `python -m unittest discover -s tests` green (CI command).
- [ ] ROADMAP checkbox ticked with scope note; ADR-0009 status updated; `docs/adr/README.md` index consistent.
- [ ] This plan's §17 defaults recorded in the ADR (or superseded by a follow-up ADR if changed).