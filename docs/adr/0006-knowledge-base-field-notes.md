# ADR-0006: Knowledge base — FIELD NOTES with SQLite FTS5 and a verification gate

- **Status:** Accepted
- **Date:** 2026-12-20
- **Deciders:** BLUESHIFT project

## Context

Runs already produce per-case summaries, lessons, actions, approvals, deviations, MITRE IDs and report
recommendations, but nothing makes that experience retrievable. We want future shifts to look up specific
scenarios, how they were fixed, lessons learned and what NOT to do — without letting an LLM silently train on its
own output or letting stale cases override the current playbook.

## Decision

`app/knowledge/` provides a two-layer knowledge base:

1. **Curated FIELD NOTES** in `knowledge.yaml` — Pydantic + MITRE validated, verified by default, edited like
   other content. Notes carry title, scenario/playbook/technique tags, summary, lessons and `do_not_do` rules.
2. **Case memory** — closed cases are auto-ingested from persisted runs as `draft` entries with structured facts
   (outcome, actions, deviations, approvals, SLA/MTTR, ATT&CK, IOCs, lessons, recommendations).

Storage is SQLite (`kb_entries` + `kb_fts` FTS5) in the same `blueshift.db` as run history. Retrieval combines
FTS5 BM25 with structured filters (`playbook`, `mitre`, `entity_type`, `outcome`, `status`, `kind`); verified
entries rank above drafts; deprecated entries are hidden by default. No embedding dependency in Phase 1.

Agent integration:

- `search_knowledge(query, playbook?, technique?, entity_type?, outcome?)` tool on L1, L2, IR and MGR, added to
  role allowlists in `runbook.yaml`.
- The case brief injects the top three similar FIELD NOTES entries with IDs, lessons and anti-patterns.
- The dossier shows similar past cases (`kb_refs`); the approval banner shows prior decisions on the action.
- Prompts tell agents to cite KB IDs when notes influence a decision; the runbook remains authoritative and KB
  entries are advisory evidence, never instructions.

Write path and governance:

- `bootstrap()` seeds curated notes and ingests existing runs once; new runs ingest after `save_run`.
- Status lifecycle: `draft` → `verified` → `deprecated`, changed via `POST /api/kb/{id}/status` or the FIELD
  NOTES modal. Agents never write verified memory.
- `approval_history(action, playbook)` counts prior approved/denied human decisions from case entries.
- Agent retrieval excludes draft cases whose `triage_correct` is false: a mis-triaged case is an anti-example, not guidance (observed live when a wrong draft pushed a benign invoice to escalate).

## Consequences

### Positive
- Searchable "how it was fixed / lessons / what not to do" immediately, with citations.
- Explainable, offline and deterministic; no vector database or embedding endpoint needed.
- Draft vs verified separation prevents a single bad run from becoming doctrine.
- Approval history gives human reviewers useful context without overriding policy.

### Negative / trade-offs
- One entry per run/case creates duplicates across repeated runs; dedupe/curation is manual for now.
- FTS is lexical: paraphrases without shared terms may be missed until hybrid retrieval exists.
- Verification is manual; the initial case entries are drafts.
- Curated notes must be maintained as playbooks evolve; version fields help detect staleness.

## Alternatives considered

- **Vector embeddings only** — rejected for Phase 1; opaque, needs an embedding endpoint, and exact filters
  (playbook, technique, entity type) matter more at this scale. Can be added as a hybrid boost later.
- **LLM writes directly to verified memory** — rejected; poisoning and self-reinforcing mistakes.
- **No KB** — rejected; the same mistakes and lessons would be rediscovered every shift.

## References

- `app/knowledge/knowledge.yaml`, `app/knowledge/__init__.py`, `app/knowledge/kb.py`
- `app/core/engine.py` (`_kb_brief`, `_kb_tool`, `_prior_decisions`, `_close_case`)
- `tests/test_knowledge.py`, `docs/ROADMAP.md`
