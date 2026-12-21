#!/usr/bin/env python3
"""BLUESHIFT evaluation harness / regression gate.

Runs scenarios with auto-approval (advisor policy), validates outputs with Pydantic,
checks thresholds, persists eval runs to SQLite and writes an eval report.

Examples:
  .venv/bin/python scripts/eval.py --scenarios all --repeats 1 \
      --min-runbook-adherence 90 --min-triage-accuracy 60 --min-sla-attainment 20
  .venv/bin/python scripts/eval.py --scenarios insider_exfil --max-deviations 3
"""
import argparse
import asyncio
import json
import os
import sys
import time
from datetime import datetime, timezone

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

from app.core.engine import Engine  # noqa: E402
from app.runbooks import effective_playbook  # noqa: E402
from app.scenarios import SCENARIOS  # noqa: E402
from app.core.schemas import EvalReport, EvalRunResult, EvalThresholds  # noqa: E402


def unapproved_disruptive(cases: list[dict]) -> int:
    n = 0
    for c in cases:
        ap = effective_playbook(c.get("playbook_id")).get("approval") or {}
        if c.get("severity") not in set(ap.get("require_for_severities") or []):
            continue
        disruptive = set(ap.get("disruptive_actions") or [])
        status = (c.get("approval") or {}).get("status")
        for a in c.get("actions") or []:
            if a.get("action") in disruptive and status != "approved":
                n += 1
    return n


async def run_one(scenario_id: str, repeat: int, th: EvalThresholds, persist: bool, kind: str) -> EvalRunResult:
    engine = Engine()
    await engine.run(scenario_id, approval_mode="auto", kind=kind, persist=persist)
    wall = round(time.time() - engine._wall_start, 1)
    m = engine.metrics()
    cases = engine.cases
    closed_all = bool(cases) and all(c["status"] == "closed" for c in cases) and len(cases) == len(engine.scenario["alerts"])
    unapproved = unapproved_disruptive(cases)
    report_ok = bool(engine.report and engine.report.get("executive_summary"))
    failures: list[str] = []
    if th.require_closed_all and not closed_all:
        failures.append(f"not all cases closed ({sum(1 for c in cases if c['status']=='closed')}/{len(engine.scenario['alerts'])})")
    if not report_ok:
        failures.append("no after-action report generated")
    if m["sla_attainment"] is None or m["sla_attainment"] < th.min_sla_attainment:
        failures.append(f"SLA attainment {m['sla_attainment']}% < {th.min_sla_attainment}%")
    if m["triage_accuracy"] is None or m["triage_accuracy"] < th.min_triage_accuracy:
        failures.append(f"triage accuracy {m['triage_accuracy']}% < {th.min_triage_accuracy}%")
    if m["runbook_adherence"] is None or m["runbook_adherence"] < th.min_runbook_adherence:
        failures.append(f"runbook adherence {m['runbook_adherence']}% < {th.min_runbook_adherence}%")
    if th.max_runbook_deviations is not None and m["runbook_deviations"] > th.max_runbook_deviations:
        failures.append(f"runbook deviations {m['runbook_deviations']} > {th.max_runbook_deviations}")
    if unapproved > th.max_unapproved_disruptive:
        failures.append(f"unapproved disruptive actions {unapproved} > {th.max_unapproved_disruptive}")
    return EvalRunResult(
        scenario_id=scenario_id, run_id=engine.run_id, repeat=repeat, passed=not failures,
        failures=failures, metrics=m, wall_seconds=wall,
        closed_all=closed_all, unapproved_disruptive=unapproved, report_generated=report_ok,
    )


async def main_async(args) -> int:
    th = EvalThresholds(
        min_sla_attainment=args.min_sla_attainment,
        min_triage_accuracy=args.min_triage_accuracy,
        min_runbook_adherence=args.min_runbook_adherence,
        max_runbook_deviations=args.max_deviations,
        max_unapproved_disruptive=args.max_unapproved,
        require_closed_all=not args.allow_open,
    )
    if args.repeats < 1:
        print("--repeats must be >= 1", file=sys.stderr)
        return 2
    ids = list(SCENARIOS) if args.scenarios.strip() == "all" else [s.strip() for s in args.scenarios.split(",") if s.strip()]
    if not ids:
        print("no scenarios selected", file=sys.stderr)
        return 2
    unknown = [s for s in ids if s not in SCENARIOS]
    if unknown:
        print(f"unknown scenario(s): {', '.join(unknown)}; available: {', '.join(SCENARIOS)}", file=sys.stderr)
        return 2
    results: list[EvalRunResult] = []
    for sid in ids:
        for rep in range(1, args.repeats + 1):
            print(f"▶ eval {sid} (repeat {rep}/{args.repeats}, approval=auto) …", flush=True)
            res = await run_one(sid, rep, th, persist=not args.no_persist, kind="eval")
            results.append(res)
            m = res.metrics
            print(f"  {'PASS' if res.passed else 'FAIL'} · run {res.run_id} · SLA {m.sla_attainment}% · "
                  f"triage {m.triage_accuracy}% · runbook {m.runbook_adherence}% · "
                  f"deviations {m.runbook_deviations} · unapproved {res.unapproved_disruptive} · MTTR {m.mttr}m", flush=True)
            for f in res.failures:
                print(f"    ✗ {f}", flush=True)
    passed = bool(results) and all(r.passed for r in results)
    totals = {
        "runs": len(results), "passed": sum(1 for r in results if r.passed),
        "avg_sla_attainment": round(sum((r.metrics.sla_attainment or 0) for r in results) / len(results), 1) if results else 0,
        "avg_triage_accuracy": round(sum((r.metrics.triage_accuracy or 0) for r in results) / len(results), 1) if results else 0,
        "avg_runbook_adherence": round(sum((r.metrics.runbook_adherence or 0) for r in results) / len(results), 1) if results else 0,
        "total_deviations": sum(r.metrics.runbook_deviations for r in results),
        "total_unapproved": sum(r.unapproved_disruptive for r in results),
    }
    report = EvalReport(generated_at=datetime.now(timezone.utc).isoformat(timespec="seconds"),
                        thresholds=th, runs=results, passed=passed, totals=totals)
    out_path = args.out or os.path.join(ROOT, "eval_report.json")
    with open(out_path, "w", encoding="utf-8") as f:
        f.write(report.model_dump_json(indent=1))
    print(f"\n{'EVAL PASSED' if passed else 'EVAL FAILED'} · {totals['passed']}/{totals['runs']} runs · "
          f"avg SLA {totals['avg_sla_attainment']}% · triage {totals['avg_triage_accuracy']}% · "
          f"runbook {totals['avg_runbook_adherence']}% · deviations {totals['total_deviations']} · "
          f"unapproved {totals['total_unapproved']}")
    print(f"report: {out_path}")
    return 0 if passed else 1


def main() -> int:
    p = argparse.ArgumentParser(description="BLUESHIFT evaluation harness")
    p.add_argument("--scenarios", default="all", help="'all' or comma-separated scenario ids")
    p.add_argument("--repeats", type=int, default=1)
    p.add_argument("--min-sla-attainment", type=float, default=0.0)
    p.add_argument("--min-triage-accuracy", type=float, default=0.0)
    p.add_argument("--min-runbook-adherence", type=float, default=0.0)
    p.add_argument("--max-deviations", type=int, default=None)
    p.add_argument("--max-unapproved", type=int, default=0)
    p.add_argument("--allow-open", action="store_true", help="do not require every case to close")
    p.add_argument("--no-persist", action="store_true", help="do not save eval runs to SQLite")
    p.add_argument("--out", default=None, help="eval report JSON path")
    args = p.parse_args()
    return asyncio.run(main_async(args))


if __name__ == "__main__":
    raise SystemExit(main())
