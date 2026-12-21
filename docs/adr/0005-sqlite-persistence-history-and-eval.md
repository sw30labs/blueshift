# ADR-0005: SQLite persistence, history/compare and eval harness

- **Status:** Accepted
- **Date:** 2026-12-20
- **Deciders:** BLUESHIFT project

## Context

Each shift produces metrics, a report, cases, timelines and a feed. Comparing runs and detecting regressions
requires persistence; without it, every run disappears when the process restarts and prompt/model changes cannot
be measured.

## Decision

- `app/core/store.py` stores every completed/cancelled/error run in SQLite (`data/blueshift.db`, override
  `BLUESHIFT_DB`) as a validated `RunRecord`: metrics, report, public cases, feed, model/runbook/MITRE versions,
  approval mode, wall time.
- API: `GET /api/runs`, `GET /api/runs/{run_id}`, `GET /api/compare?a=&b=`.
- Dashboard HISTORY modal lists runs, shows a detail view and compares two runs A/B (metric deltas and summaries).
- `scripts/eval.py` runs scenarios with `approval_mode="auto"`, validates results with `EvalRunResult`, enforces
  thresholds (SLA, triage accuracy, runbook adherence, deviations, unapproved disruptive actions, all closed) and
  writes `eval_report.json`.
- SQLite connections use context-managed commit/rollback/close helpers.

## Consequences

### Positive
- Zero-ops local persistence; history and comparison work offline.
- Regressions are measurable; eval persists `kind="eval"` runs alongside shifts.
- One DB file backs both run history and the knowledge base (ADR-0006).

### Negative / trade-offs
- JSON columns for cases/feed are convenient but not queryable relationally.
- No schema migration framework; additive columns need a small migration step.
- Eval runs make real LLM calls and take minutes; it is not a unit-test substitute.
- No retention/pruning policy yet.

## Alternatives considered

- **JSON files per run** — rejected; listing, comparing and querying would be ad hoc.
- **Postgres** — rejected for a local single-user simulator; adds a service dependency.
- **No eval harness** — rejected; prompt/model changes would regress silently.

## References

- `app/core/store.py`, `scripts/eval.py`, `tests/test_core.py`
- `app/static/index.html` (history/compare modal)
