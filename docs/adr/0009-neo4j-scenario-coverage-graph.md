# ADR-0009: Neo4j scenario coverage graph for hot spots and blind spots

- **Status:** Accepted
- **Date:** 2026-12-20
- **Deciders:** BLUESHIFT project

## Context

Scenario coverage is currently implicit in YAML: alerts reference ATT&CK techniques, playbooks match keywords,
and FIELD NOTES cases record outcomes. Answering questions such as "which tactics are over-represented?", "which
techniques or playbooks have zero coverage?", or "which scenarios cluster around the same TTPs?" requires
multi-hop joins that SQLite and keyword search do not express well.

## Decision (proposed)

Add an optional **Neo4j coverage graph** projected from existing data:

- **Nodes:** `Scenario`, `Alert`, `Entity`, `Playbook`, `Technique` (and `Tactic`), `Outcome`, `KBEntry`,
  `IOC`.
- **Edges:** `CONTAINS` (scenario→alert), `USES` (alert→technique), `MAPS_TO` (technique→tactic),
  `SELECTS` (alert→playbook), `RESOLVED_AS` (alert→outcome), `LEARNED` (case→KBEntry), `MENTIONS` (IOC→technique).
- **Analytics (Cypher):**
  - **Hot spots:** scenario/technique clusters with high concentration or duplicated playbook coverage
    (e.g. degree/centrality and co-occurrence counts).
  - **Blind spots:** techniques/tactics/playbooks with zero or weak scenario coverage, and KB notes without a
    matching alert or playbook.
  - **Coverage vector** per scenario (which tactics/techniques/playbooks it exercises) and a gap list.
  - **Scenario recommendations:** propose new scenarios that cover blind spots without duplicating hot spots.
- **Integration:** rebuild the graph from `scenarios.yaml`, `attack_v20.json`, `runbook.yaml`, `knowledge.yaml`
  and persisted runs; expose read-only coverage queries via API/CLI and later GraphRAG context for agents.
- **Fallback:** if Neo4j is unavailable, the simulator continues to run; coverage analytics are optional.

## Consequences

### Positive
- Makes over-representation (hot spots) and missing coverage (blind spots) explicit and queryable.
- Supports evidence-based scenario design and playbook tuning.
- Graph paths (alert → technique → tactic → playbook → case) give GraphRAG-style retrieval a structured backbone.

### Negative / trade-offs
- Adds a service/dependency (Neo4j) and a projection/sync step; schema changes must be reflected in the graph.
- Cypher expertise and graph modelling effort; small datasets may not need a graph until scenario count grows.
- Graph metrics can over-weight raw counts; coverage should be interpreted with outcome and difficulty context.
- No automatic scenario creation; recommendations require human review.

## Alternatives considered

- **SQL joins over SQLite** — possible for simple counts, poor for multi-hop paths and clustering.
- **Vector-only clustering** — groups by text similarity, not TTP/playbook coverage; misses structural gaps.
- **Manual spreadsheet** — brittle and quickly stale.

## Implementation (2026-12-20)

Shipped as planned, with three recorded refinements:

1. **Community-edition constraints** — NODE KEY constraints are Enterprise-only; the composite
   keys (Alert, Entity, IOC, Case) are carried in a single `uid` property
   (`"<scenario_id>|<id>"`, `"<run_id>|<case_id>"`, …) with a uniqueness constraint. Edges still
   match on component properties; MERGE idempotence and batch-stamped DETACH cleanup unchanged.
2. **Outcomes case-level** — `RESOLVED_AS` is projected from persisted runs
   (`Case -[:RESOLVED_AS]-> Outcome`; outcome nullable on unclosed cases of cancelled/error
   runs) plus the alert-level convenience edge, as refined above.
3. **Scope split** — blind-spot reporting splits tactic scope enterprise vs mobile; several
   previously uncovered tactics (Defense Evasion, Network Effects, Remote Service Effects) are
   mobile-only in the v20.1 catalog and must not pollute enterprise gap lists.

Live state at ship: 39 scenarios / 244 alerts / 855 techniques / 18 tactics / 5 playbooks /
38 cases / 48 KB entries projected; 35 approved proposals materialized into `scenarios.yaml`;
`/api/graph/*` + `scripts/graph.py` + COVERAGE UI panel live; SQLite fallback keeps the
simulator running when Neo4j is down; 42 unit tests green (live-Neo4j integration opt-in).

## References

- `docs/ROADMAP.md` (Next — v2.2; Later — GraphRAG), `app/scenarios/scenarios.yaml`, `app/mitre/attack_v20.json`,
  `app/runbooks/runbook.yaml`, `app/knowledge/knowledge.yaml`
- Implementation plan: [`docs/plans/0009-neo4j-coverage-graph-plan.md`](../plans/0009-neo4j-coverage-graph-plan.md)
  (graph schema, projection contract, Cypher analytics, fallback, milestones P0–P6, expected outputs on current data).
  Coverage analysis run 2026-12-20 (Hermes, unattended): [`docs/plans/0009-coverage-analysis-v1.md`](../plans/0009-coverage-analysis-v1.md) —
  100% coverage (855/855 techniques, 18/18 tactics) via 35 draft proposals in `data/graph_proposals.json`,
  grounded in the ORX Event Type Taxonomy (Dec 2026) + verified ORX News loss events and internal archetypes.
  Refinement over the decision sketch: outcomes are projected case-level (`Case -[:RESOLVED_AS]-> Outcome` from persisted
  runs) with an alert-level "latest outcome" convenience edge; blind-spot reporting splits tactic scope
  enterprise vs mobile (several uncovered tactics, e.g. Defense Evasion / Network Effects / Remote Service Effects,
  are mobile-only in the v20.1 catalog).
