# Addendum — ADR-0009 shipped (2026-12-20)

Post-approval execution of [0009-neo4j-coverage-graph-plan.md](0009-neo4j-coverage-graph-plan.md), unattended.

## What shipped

- **P0 provisioning:** Neo4j 2026.11.0 Community via Homebrew, initial password set, `brew services start`, bolt :7687 verified; Python driver `neo4j==6.4.1` pinned in `requirements.txt` (venv was pip-less; re-bootstrapped with `ensurepip`).
- **P1 projection:** `app/graph/projection.py` — pure `build_projection()` (statements + stats + warnings), batch-stamped MERGE idempotence, `DETACH DELETE` stale cleanup, `graph_version` sha1. Live projection: **39 scenarios / 244 alerts / 169 entities / 85 IOCs / 855 techniques / 18 tactics / 5 playbooks / 3 outcomes / 7 runs / 38 cases / 48 KB entries**; edges CONTAINS 244, USES 366, MAPS_TO 1061, SELECTS 244, ON_ENTITY 244, HAS_IOC/MENTIONS 85/85, EXERCISES 7, HAS_CASE 38, ABOUT 187, RESOLVED_AS 38, EXERCISED 38, FOR 48, FOR_SCENARIO 44.
- **P2 analytics + fallback:** `app/graph/analytics.py` (Cypher + shared shaping), `app/graph/fallback.py` (SQLite-only, identical JSON shapes, `mode: sqlite`), scope-split blind spots, Jaccard clusters ≥ 0.5.
- **P3 API:** `/api/graph/{status,rebuild,hotspots,blindspots,coverage,proposals}` in `app/server.py`; 422 on bad scope, 404 on unknown scenario, 503 when Neo4j down and rebuild requested.
- **P4 proposals:** `data/graph_proposals.json` review loop (`scripts/graph.py propose --review ID --status …`); all 35 flipped to `accepted` on approval and **materialized into `app/scenarios/scenarios.yaml`** (39 scenarios / 244 alerts, Pydantic-validated, alert IDs re-based to `ALT-2xxxx` to avoid shipped-ID collisions).
- **P5 tests:** `tests/test_graph.py` — pure projection stats/idempotence/constraints, fallback analytics, API shapes; live-Neo4j integration opt-in (`BLUESHIFT_GRAPH_TEST=1`). Suite: **42 tests green** (27 pre-existing + 15 graph).
- **P6 surfaces:** COVERAGE button + modal panel in `app/static/index.html` (status strip with REBUILD, hot spots, tactic concentration, playbook routing, clusters, blind spots, orphan KB, outcome skew, proposals); ROADMAP ticked + Shipped section; ADR-0009 → **Accepted** with an Implementation section; `docs/adr/README.md` index; plan header → SHIPPED Rev 3; `.env.example` graph vars.

## Refinements recorded in ADR-0009

1. Community edition has no NODE KEY constraints → composite keys carried in a single `uid` property with uniqueness constraints.
2. Outcomes projected case-level (`Case -[:RESOLVED_AS]-> Outcome`, nullable on unclosed cases).
3. Blind-spot scope split enterprise vs mobile (mobile-only tactics: Defense Evasion, Network Effects, Remote Service Effects).

## Findings worth keeping

- **Playbook routing:** 186 of 244 alerts route to `default` — the new TTP families (mobile, recon, stealth, discovery, defense impairment, AI) have zero keyword overlap with the four named playbooks. Per-alert overrides were attempted but are structurally no-ops when playbooks match on keywords only. The real fix is the roadmap's **playbook tuning loop** (new playbooks or keyword extensions, human-reviewed). Left as-is for now.
- **Hot spot after materialization:** T1078 Valid Accounts now appears in **7 scenarios** (was 4) — the slate's discovery/stealth/privesc scenarios reuse it heavily; tactic-pair Jaccard clusters now include `persistence_* ↔ privesc_escalation` and `discovery_* ↔ discovery_*` at 1.0 (same-family scenario pairs), plus the original four at 0.55–0.70.
- **Blind spots after materialization:** zero uncovered tactics in both scopes; 521 zero-coverage + 312 weak techniques remain (sub-technique depth), aggregated per tactic in the API.
- **Fallback parity verified:** `BLUESHIFT_GRAPH_ENABLED=0` → `mode: sqlite` on every endpoint with identical shapes; simulator and FIELD NOTES unaffected.

## Eval smoke (new scenarios, Splash/Qwen4-35B)

`scripts/eval.py --scenarios lateral_movement_chain,discovery_endpoint_sweep --repeats 1 --no-persist`
against `http://192.168.86.36:8110/v1` (sparkone endpoint was down at run time):

- `lateral_movement_chain`: PASS · SLA 38% · triage 88% · runbook 97% · deviations 6 · unapproved 0 · MTTR 152.0m
- `discovery_endpoint_sweep`: PASS · SLA 100% · triage 83% · runbook 94% · deviations 9 · unapproved 0 · MTTR 119.3m
- **EVAL PASSED 2/2** · avg SLA 69.0% · triage 85.5% · runbook 95.5% · deviations 15 · unapproved 0
- Notes: `lateral_movement_chain` SLA 38% is expected for a 7-alert chain scenario under auto-approval
  (tight per-case SLAs, long dwell); runbook adherence 97% / 94% confirms RunbookGuard enforces on the
  new scenarios; the 15 logged deviations feed the roadmap's playbook tuning loop.

## Reproduce

```bash
brew services start neo4j                      # one-time provisioning already done
.venv/bin/python scripts/graph.py rebuild
.venv/bin/python scripts/graph.py hotspots --limit 10 --json
.venv/bin/python scripts/graph.py blindspots --scope all --full
.venv/bin/python scripts/graph.py coverage lateral_movement_chain
.venv/bin/python scripts/graph.py export
BLUESHIFT_GRAPH_TEST=1 .venv/bin/python -m unittest tests.test_graph
```