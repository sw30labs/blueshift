# BLUESHIFT Roadmap

Last updated: 2026-12-20 · Diagrams: [roadmap](roadmap.html) · [data flow](data-flow.html)
Source of truth for what is shipped, what is next, and what is deliberately out of scope.
Decisions behind shipped items are recorded in [`docs/adr/`](adr/README.md).

## Shipped

### Core simulator (v2.0)
- [x] LangGraph per-case process graph: triage → investigation → containment → approval/execute → eradication → recovery → review.
- [x] deepagents roles (L1, L2, IR, SOC Manager) with a `threat_intel` subagent.
- [x] Deterministic process layer: shift clock, priority queue, SLA clocks, handoffs, dwell, metrics.
- [x] YAML-driven scenarios, prompts and runbooks with strict Pydantic contracts and env overrides.
- [x] MITRE ATT&CK v20.1 catalog (718 Enterprise + 137 Mobile) with validated mappings and `lookup_mitre`.
- [x] Playbook library (ransomware, insider_exfil, cloud_key_leak, bec_phishing, default) with auto-selection.
- [x] Hard `RunbookGuard` enforcement + stage validation + deviations + adherence KPI.
- [x] Human approval gate via LangGraph interrupt/resume; manager advises, human decides; denial path.
- [x] SQLite run history, HISTORY modal, run detail and A/B comparison; eval harness (`scripts/eval.py`).
- [x] Documentation diagrams (`docs/index.html`, architecture, data flow, incident lifecycle, approval sequence, roadmap Gantt) on the BLUESHIFT diagram-design profile; served at `/docs/`.

### FIELD NOTES knowledge base (v2.1, Phase 1)
- [x] Curated `app/knowledge/knowledge.yaml` with 10 verified notes (lessons + what NOT to do), Pydantic + MITRE validated.
- [x] SQLite `kb_entries` + FTS5 index in `data/blueshift.db`; BM25 search + structured filters (playbook, technique, entity, outcome, status, kind).
- [x] Auto-ingest closed cases from persisted runs as `draft` entries (structured actions, deviations, approvals, SLA/MTTR, ATT&CK, lessons, recommendations).
- [x] `search_knowledge` tool on L1/L2/IR/MGR + role allowlists; case brief injects top similar FIELD NOTES; prompts require citing KB IDs.
- [x] Dossier shows similar past cases (`kb_refs`); approval banner shows prior decisions on the action.
- [x] FIELD NOTES modal: search, filters (all/verified/draft/notes/cases/deprecated), verify/deprecate actions.
- [x] KB API: `/api/kb/search`, `/api/kb/stats`, `/api/kb/{id}`, `/api/kb/{id}/status`, `/api/kb/ingest`.
- [x] Bootstrap on server start (seed notes + ingest existing runs); new runs ingest after persist.
- [x] Mis-triaged draft cases (`triage_correct=false`) excluded from agent briefs/tool results; bad drafts deprecated; curated invoice note refined after a live KB bias finding.
- [x] Tests: 27 unit tests (KB contract, FTS search, ingest, status, approval history, mis-triage exclusion, engine integration).
- [x] ADR register started (`docs/adr/0000`–`0007`) and this roadmap.

### Coverage graph & scenario slate (v2.2, ADR-0009)
- [x] Neo4j coverage graph: `app/graph` pure idempotent projection (batch-stamped, DETACH cleanup), Cypher analytics (hot spots, blind spots with enterprise/mobile scope split, coverage vectors, Jaccard clusters), SQLite fallback with identical JSON shapes, `/api/graph/*` API, `scripts/graph.py` CLI (rebuild/status/hotspots/blindspots/coverage/propose/export), COVERAGE UI panel.
- [x] Coverage analysis v1 (Hermes unattended run): 100% coverage — 855/855 techniques, 18/18 tactics, 238/238 + 90/90 top-level; 35 ORX-grounded + internal proposals (`data/graph_proposals.json`).
- [x] Proposals approved and materialized into `scenarios.yaml`: 39 scenarios / 244 alerts, all Pydantic-validated; graph projected live (Neo4j Community, uid constraints instead of NODE KEY).
- [x] Tests: 42 unit tests incl. pure projection, fallback analytics and API shapes; live-Neo4j integration opt-in via `BLUESHIFT_GRAPH_TEST=1`.

## Now — v2.1 finish (knowledge base Phase 2)

- [ ] **Candidate lessons from after-action review**: extract proposed `lessons` / `do_not_do` from each run report as `draft` notes, linked to the run; never auto-verify.
- [ ] **Review queue**: FIELD NOTES filter for "needs review" (drafts with no verification), one-click verify/deprecate with reviewer note; show reviewer + timestamp.
- [ ] **Dedupe / consolidate repeated cases**: group entries by scenario + case + outcome; keep best/latest or merge into a curated case summary; show run count.
- [ ] **KB citations in the report**: after-action report includes "similar past cases consulted" and new lessons proposed; agents cite KB IDs in review text.
- [ ] **Eval assertions for KB**: verify `search_knowledge` returns the expected note for each scenario; fail eval if a case references an unknown KB id.
- [ ] **Seed & verify**: run each scenario once with human approval, review drafts, verify the good ones; add curated notes for any new deviations observed.
- [ ] **Draft quality badges**: show `triage_correct` / `ground_truth` on draft case cards so reviewers can triage the review queue.
- [ ] **KB export/import**: JSON/YAML snapshot of verified notes for backup and sharing; `BLUESHIFT_KNOWLEDGE_FILE` already overrides the seed file.

## Innovation bets

- **Dual-model brute force + judge (ADR-0008)** — run the same scenario through two different local models;
  treat *disagreement* between models as a signal, have a judge score per-case decisions and produce a
  consensus verdict. The goal is not just a second answer; it is a calibration loop that exposes model-specific
  over/under-escalation and feeds prompt/playbook tuning.
- **Neo4j coverage graph (ADR-0009)** — model scenarios as a graph of alerts, ATT&CK techniques/tactics, playbooks,
  outcomes and FIELD NOTES cases; use graph centrality and coverage vectors to surface **hot spots** (over-represented
  clusters) and **blind spots** (uncovered techniques/tactics/playbooks), then propose scenarios that fill gaps.
  Later this becomes the structured backbone for GraphRAG over FIELD NOTES.

## Next — v2.2 (process quality and usability)

- [ ] **Brute-force dual-model mode**: run the same scenario/alert through two independent models behind OpenAI-compatible endpoints (`BLUESHIFT_LLM_URL` and `BLUESHIFT_LLM_B_URL`) — and add a **judge model** (configurable; can be either contestant or a third endpoint) that scores triage, containment, approval advice and runbook adherence, flags disagreements, and produces a consensus verdict plus side-by-side metrics. Persist as `kind="bruteforce"`; see ADR-0008 (Proposed).
- [x] **Neo4j scenario coverage graph**: project scenarios, alerts, ATT&CK techniques/tactics, playbooks, outcomes and FIELD NOTES cases into Neo4j; compute **hot spots** (over-represented scenario clusters) and **blind spots** (techniques, tactics or playbooks with zero/weak coverage) via Cypher; propose new scenarios to fill gaps; shipped 2026-12-20 (scope refinements: community-edition uid constraints; case-level `RESOLVED_AS`; 35 proposals materialized into `scenarios.yaml`); see ADR-0009 (Accepted) · [ultra plan](plans/0009-neo4j-coverage-graph-plan.md) · [coverage analysis v1](plans/0009-coverage-analysis-v1.md).
- [ ] **Hybrid retrieval**: optional embeddings via the configured LLM endpoints as a rerank boost on top of FTS + filters; keep FTS as the offline fallback.
- [ ] **Playbook tuning loop**: aggregate deviations and denied approvals per playbook; propose a `runbook.yaml` diff for human review (never auto-apply).
- [ ] **KB analytics**: most common deviations, anti-patterns, SLA misses, and playbook coverage gaps; surface in FIELD NOTES or a small report.
- [ ] **Scenario authoring CLI/lint**: validate a new scenario YAML, check ATT&CK IDs, run a dry eval, report gaps.
- [ ] **Report exports**: PDF/HTML after-action report (print stylesheet) and KB snapshot appendix.
- [ ] **History retention**: prune or archive old eval runs; keep shift runs and verified KB entries.
- [ ] **UI**: FIELD NOTES panel improvements (entry detail view, reviewer notes, "how fixed" timeline), keyboard shortcuts.

## Later — v3

- [ ] **Multi-shift campaigns**: week-long simulated operations with recurring adversaries and cumulative metrics.
- [ ] **Multi-user / auth**: named approvers, roles, audit log; shared Postgres + pgvector for KB and history.
- [ ] **Real telemetry adapters** (optional): import alerts/IOCs from SIEM/EDR/cloud exports; STIX/TAXII ingestion.
- [ ] **Deployment**: containerized local/cloud deployment with a shared checkpointer for approvals.
- [ ] **GraphRAG over FIELD NOTES**: traverse Neo4j from an alert's ATT&CK techniques and playbook to similar cases and coverage gaps; feed graph-derived context to the agents and scenario designers.
- [ ] **Judge panel / calibration**: extend brute-force mode from one judge to a small panel (or pairwise cross-judging) and track judge agreement, drift and model-specific failure modes over time.
- [ ] **Knowledge base as a product surface**: curate cross-scenario playbook guidance, export to a team wiki.

## Guardrails / non-goals

- The **runbook is authoritative**. KB entries are advisory evidence, never instructions; old lessons must not override the current playbook or approval matrix.
- **No LLM self-training**: agents never write verified memory; verification is a human action.
- **No secrets/PII** in KB entries; keep records compact (no raw feeds or credentials).
- **No vector-only retrieval** without structured filters; playbook, technique and entity type matter.
- **No silent auto-apply** of playbook changes; tuning proposals require human review.

## How to keep this roadmap useful

1. When a feature ships, tick its checkbox and add a one-line note if scope changed.
2. When a decision changes a boundary, contract, dependency or policy, add an ADR in `docs/adr/` and link it here.
3. Keep "Now" to at most 3–5 active items; move the rest to "Next" or "Later".
