# ADR-0003: Playbook library and hard execution guard

- **Status:** Accepted
- **Date:** 2026-12-20
- **Deciders:** BLUESHIFT project

## Context

Prompts alone did not reliably keep agents inside the process: a role could call a tool it should not have, or
choose a containment action the selected playbook forbids. Different alert types need different allowed actions,
approval thresholds, and required checks. Post-hoc auditing alone lets the wrong action execute.

## Decision

`app/runbooks/runbook.yaml` v2 defines:

- global role tool allowlists (`roles`);
- `defaults` (approval policy, allowed actions, stage rules);
- a playbook library (`ransomware`, `insider_exfil`, `cloud_key_leak`, `bec_phishing`, `default`) with priority,
  keyword match criteria, per-playbook allowed actions, approval overrides and stage overrides.

A playbook is selected automatically per alert (`select_playbook`), and `playbook_brief` is injected into every
agent prompt. `RunbookGuard`, a LangChain `AgentMiddleware`, intercepts tool calls before execution and returns a
`ToolMessage` error when the role is not permitted or the action is not allowed by the selected playbook. Rejected
attempts are recorded as deviations. Every stage is validated after the fact; deviations appear in the feed,
dossier, KPI (`runbook_adherence`) and report.

## Consequences

### Positive
- The process is enforced, not just suggested; agents can retry with an allowed action.
- Playbooks are explicit, testable YAML; the same alert type gets consistent policy.
- Deviations are measurable; adherence counts guard rejections as well as validator failures.

### Negative / trade-offs
- Playbook allowlists must stay aligned with stage rules; a missing action causes a real deviation
  (we observed `reset_credentials` rejected under `cloud_key_leak` before aligning it).
- Keyword matching is simple and can misroute ambiguous alerts; priority and explicit `playbook` overrides help.
- No visual playbook editor yet.

## Alternatives considered

- **Prompt-only policy** — rejected; observed drift and no hard guarantee.
- **Fully hardcoded deterministic flow** — rejected; loses agent reasoning and adaptability.
- **Post-hoc audit only** — rejected; wrong actions would already have executed.

## References

- `app/runbooks/runbook.yaml`, `app/runbooks/__init__.py`
- `RunbookGuard` in `app/core/engine.py`
- ADR-0004 (human approval), ADR-0006 (knowledge base)
