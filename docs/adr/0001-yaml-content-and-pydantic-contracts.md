# ADR-0001: YAML-driven content with Pydantic contracts

- **Status:** Accepted
- **Date:** 2026-12-20
- **Deciders:** BLUESHIFT project

## Context

Scenarios, agent prompts, and the runbook started as Python literals. Editing them required code changes and
risked silent breakage from typos, unknown keys, or invalid MITRE IDs. Operators should be able to edit the
simulation's content without touching engine code.

## Decision

All content lives in YAML files under the package that owns it:

- `app/scenarios/scenarios.yaml` — scenarios, assets, users, IOCs, alerts, SLAs, ATT&CK mappings.
- `app/prompts/prompts.yaml` — role, subagent, task and report prompts (string.Template placeholders).
- `app/runbooks/runbook.yaml` — roles, defaults, playbook library.
- `app/knowledge/knowledge.yaml` — curated FIELD NOTES (added in ADR-0006).

Each loader validates with a strict Pydantic model (`extra="forbid"`) from `app/core/schemas.py` and fails fast
with the file path on error. Environment overrides: `BLUESHIFT_SCENARIOS_FILE`, `BLUESHIFT_PROMPTS_FILE`,
`BLUESHIFT_RUNBOOK_FILE`, `BLUESHIFT_KNOWLEDGE_FILE`.

## Consequences

### Positive
- Content edits do not require Python changes; YAML is diffable and reviewable.
- Invalid content is rejected at load time with a precise error instead of failing mid-shift.
- Tests can validate the contract without running the LLM.

### Negative / trade-offs
- YAML is sensitive to quoting (a lesson bullet containing `: ` must be quoted).
- No runtime content editor in the UI yet; edits are file-based.
- Loaders run at import time, so a bad file prevents startup rather than degrading.

## Alternatives considered

- **Python literals** — fastest initially, rejected because editing requires code changes and validation is ad hoc.
- **Database-backed CMS** — rejected for now; adds admin UI and migration work before the content model stabilizes.
- **JSON only** — rejected; YAML is more readable for multi-line prompts and bullets.

## References

- `app/scenarios/__init__.py`, `app/prompts/__init__.py`, `app/runbooks/__init__.py`, `app/knowledge/__init__.py`
- `app/core/schemas.py`
