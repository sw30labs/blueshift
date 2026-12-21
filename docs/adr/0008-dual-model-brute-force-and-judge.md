# ADR-0008: Brute-force dual-model mode with a judge model

- **Status:** Proposed
- **Date:** 2026-12-20
- **Deciders:** BLUESHIFT project

## Context

A single model can be internally consistent but systematically wrong: triage thresholds, containment choices and
approval advice may reflect that model's biases, and one eval run cannot tell whether a result is model-specific
or robust. Two local OpenAI-compatible inference endpoints are available:

- **Endpoint A:** primary model (`BLUESHIFT_LLM_URL`).
- **Endpoint B:** second model (`BLUESHIFT_LLM_B_URL`).

Running the same scenario through both gives a second opinion; a judge model can compare decisions and flag
disagreements.

## Decision (proposed)

Add a **brute-force mode** (`kind="bruteforce"`) that runs the same scenario/alert twice with isolated engine
instances and different LLM endpoints, then compares the results:

- **Contestants:** the two models run the same scenario with `approval_mode="auto"` or
  human mode; each produces its own cases, metrics, report and KB drafts.
- **Judge:** a configurable judge endpoint (default: the other contestant, or a third local model) scores each
  side on triage accuracy, containment appropriateness, approval advice, runbook adherence and SLA/MTTR, and
  produces a per-case verdict (`agree`, `disagree`, `both wrong`, `both right`) with rationale.
- **Output:** side-by-side metrics and a judge report; disagreements are queued for human review. Judge scores
  never auto-modify playbooks or verified KB entries.
- **Config:** `BLUESHIFT_LLM_B_URL` / `BLUESHIFT_LLM_B_MODEL` for the second contestant, `BLUESHIFT_JUDGE_*`
  for the judge; defaults documented in README.
- **UI:** a brute-force comparison view in HISTORY or a dedicated modal (two columns + judge verdicts).

## Consequences

### Positive
- Exposes model-specific failure modes and over/under-escalation differences.
- Judge verdicts provide a calibration signal for prompts and playbooks.
- Reuses the existing eval/history/KB machinery; no new orchestration framework needed.

### Negative / trade-offs
- Roughly doubles LLM calls and wall time per scenario; the second endpoint must be running.
- Judge bias: a contestant judging its rival can favour itself; a third judge or pairwise cross-judging reduces
  but does not eliminate this.
- Two sets of draft KB entries per run increase review load; dedupe/curation is required.
- Auto mode remains a policy simulation; human review is still required for verified knowledge.

## Alternatives considered

- **Single-model eval** — current state; cheap but no second opinion.
- **Manual A/B by a human** — slow and not repeatable; can be layered on top of judge output.
- **Three or more contestants now** — more robust but too much wall time and review load for Phase 1.

## References

- `docs/ROADMAP.md` (Next — v2.2), `scripts/eval.py`, `app/core/engine.py`
