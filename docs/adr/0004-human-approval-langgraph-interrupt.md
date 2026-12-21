# ADR-0004: Human approval via LangGraph interrupt/resume

- **Status:** Accepted
- **Date:** 2026-12-20
- **Deciders:** BLUESHIFT project

## Context

Disruptive containment (isolate host, disable user, quarantine email on high/critical cases) needs a human
decision. The workflow runs inside a web server, so it must pause without blocking a request, show the pending
request in the dashboard, and resume later with the human's decision. The SOC Manager agent should advise, not
approve.

## Decision

The per-case LangGraph graph is compiled with a `MemorySaver` checkpointer. The approval node:

1. runs the Manager agent with `advise_on_containment` and stores its recommendation;
2. calls `interrupt(payload)` with case, action, target, rationale, advice, SLA state and prior-decision history;
3. surfaces `status="awaiting_approval"` and `pending_approval` in the snapshot/SSE stream;
4. resumes when `POST /api/approval` calls `submit_approval`, via `Command(resume=decision)`.

A denial routes to review and closes the case as `containment_denied`. `approval_mode="auto"` substitutes the
advisor recommendation for the human in eval runs. The approval record (decision, approver, rationale, mode,
advisor) is stored on the case.

## Consequences

### Positive
- The shift pauses cleanly and survives page reloads while waiting.
- Manager advice and human decision are separate, auditable records.
- Denials are a first-class outcome with compensating controls documented in review.

### Negative / trade-offs
- Checkpoints live in process memory; a server restart loses in-flight approvals.
- Single-process assumption: not safe for multiple uvicorn workers without a shared checkpointer.
- Auto mode is a policy simulation, not a human control; eval results must be read with that in mind.

## Alternatives considered

- **Blocking approval inside the agent call** — rejected; no way to render the banner or accept a decision.
- **Auto-approve disruptive actions** — rejected; removes the control being simulated.
- **External workflow engine (Temporal etc.)** — rejected as too heavy for a local simulator.

## References

- `app/core/engine.py` (`_node_approval`, `submit_approval`, `_invoke_case`)
- `app/server.py` (`POST /api/approval`)
- `app/static/index.html` (approval banner, prior decisions)
