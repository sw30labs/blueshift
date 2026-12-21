# Architecture Decision Records

BLUESHIFT records durable design decisions here so future sessions and contributors can see *why* the system is
shaped the way it is, not just what the code does.

- **Format:** one Markdown file per decision, numbered `NNNN-kebab-title.md`.
- **Lifecycle:** Proposed → Accepted → Superseded by ADR-XXXX / Deprecated. Do not rewrite an accepted ADR's
  decision; add a new ADR that supersedes it and link both.
- **When to write one:** a choice that changes a boundary, a contract, a dependency, or a policy — and that a
  future reader would otherwise have to reverse-engineer.
- **Template:** [`0000-template.md`](0000-template.md).

## Index

| ADR | Decision | Status | Date |
|---|---|---|---|
| [0001](0001-yaml-content-and-pydantic-contracts.md) | YAML-driven scenarios, prompts, runbooks and notes with Pydantic contracts | Accepted | 2026-12-20 |
| [0002](0002-mitre-attck-v20-local-catalog.md) | Local MITRE ATT&CK v20.1 catalog (Enterprise + Mobile) | Accepted | 2026-12-20 |
| [0003](0003-playbook-library-and-runbook-guard.md) | Playbook library and hard `RunbookGuard` execution enforcement | Accepted | 2026-12-20 |
| [0004](0004-human-approval-langgraph-interrupt.md) | Human approval via LangGraph interrupt/resume; manager advises only | Accepted | 2026-12-20 |
| [0005](0005-sqlite-persistence-history-and-eval.md) | SQLite run persistence, history/compare and eval harness | Accepted | 2026-12-20 |
| [0006](0006-knowledge-base-field-notes.md) | FIELD NOTES knowledge base with SQLite FTS5 and verification gate | Accepted | 2026-12-20 |
| [0007](0007-documentation-diagrams-diagram-design.md) | Documentation diagrams with diagram-design and a project profile | Accepted | 2026-12-20 |
| [0008](0008-dual-model-brute-force-and-judge.md) | Brute-force dual-model mode (two local models) with a judge model | Proposed | 2026-12-20 |
| [0009](0009-neo4j-scenario-coverage-graph.md) | Neo4j scenario coverage graph for hot spots and blind spots | Proposed | 2026-12-20 |

## Pending / proposed

- **ADR-0008** — dual-model brute-force evaluation and judge (Next — v2.2).
- **ADR-0009** — Neo4j coverage graph and blind-spot analysis (Next — v2.2).

Add a proposed ADR before implementing a decision that meets the criteria above.
