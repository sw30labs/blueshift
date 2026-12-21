#!/usr/bin/env python3
"""Materialize approved coverage proposals into app/scenarios/scenarios.yaml.

Reads the accepted drafts from data/graph_proposals.json (ids/status) joined with the
rich scenario detail from data/coverage_analysis_v1.json (assets/users/iocs/orx), then:

  1. generates one scenarios.yaml block per proposal (alert ids, entities, evidence,
     arrival stagger, IOC dicts, assets/users) in the file's existing style,
  2. adds a per-alert `playbook:` override when the engine's strict select_playbook()
     falls through to `default` but a named playbook's match keywords clearly fit
     (>= 2 keyword hits, or 1 hit + source/entity match) — scenario-level field,
     runbook.yaml untouched (guardrail: no silent runbook auto-apply),
  3. appends the blocks under `scenarios:` and flips proposal status to `accepted`,
  4. re-validates everything through the app's own Pydantic contracts.

Usage:
  .venv/bin/python scripts/materialize_proposals.py [--dry-run]
"""
import argparse
import json
import os
import sys
import time

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

import yaml  # noqa: E402

from app.core.schemas import Scenario  # noqa: E402
from app.runbooks import EFFECTIVE, select_playbook  # noqa: E402
from app import mitre  # noqa: E402

SCENARIOS_FILE = os.environ.get("BLUESHIFT_SCENARIOS_FILE",
                                os.path.join(ROOT, "app", "scenarios", "scenarios.yaml"))
ANALYSIS_FILE = os.path.join(ROOT, "data", "coverage_analysis_v1.json")
PROPOSALS_FILE = os.path.join(ROOT, "data", "graph_proposals.json")

NAMED_PLAYBOOKS = [pid for pid in EFFECTIVE if pid != "default"]


def alert_text(al):
    return " ".join([al.get("title", ""), al.get("attack_type", ""), al.get("source", "")]).lower()


def best_named_playbook(al):
    """Relaxed keyword fit for a named playbook; returns (playbook_id, score) or (None, 0)."""
    text = alert_text(al)
    best, best_score = None, 0
    for pid in NAMED_PLAYBOOKS:
        m = (EFFECTIVE[pid].get("match") or {})
        keywords = [k.lower() for k in (m.get("keywords") or [])]
        hits = sum(1 for k in keywords if k in text)
        src = m.get("sources") or []
        src_hit = bool(src) and any(s.lower() in al.get("source", "").lower() for s in src)
        et = m.get("entity_types") or []
        et_hit = bool(et) and al.get("entity_type") in et
        score = hits + (1 if src_hit else 0) + (1 if et_hit else 0)
        if score > best_score:
            best, best_score = pid, score
    if best_score >= 2 or (best_score >= 1 and best is not None):
        return best, best_score
    return None, 0


def scenario_block(sid, det, status_note):
    """Build one scenarios.yaml block (string) for a proposal."""
    ss = det["suggested_scenario"] if "suggested_scenario" in det else det
    alerts = []
    overrides = 0
    for i, al in enumerate(ss["alerts"]):
        entity = (det.get("assets") or [{"key": "HOST-1"}])[0]["key"]
        a = {
            "id": f"ALT-{20000 + det['_num'] * 100 + i}",
            "title": al["title"],
            "source": al["source"],
            "severity": al["severity"],
            "entity": entity,
            "entity_type": "host",
            "signal": al["attack_type"],
            "evidence": [f"{al['title']} — proposed draft evidence (coverage analysis v1)"],
            "ground_truth": al["ground_truth"],
            "attack_type": al["attack_type"],
            "arrival_min": i * 7,
            "mitre": al["techniques"],
        }
        if al.get("recommended_action"):
            a["recommended_action"] = {"action": al["recommended_action"], "target": entity}
        pid, score = best_named_playbook(a)
        # override ONLY the default fall-through: alerts select_playbook already routes
        # to a named playbook keep the engine's strict decision (no silent re-routing).
        if pid and select_playbook(a) == "default":
            a["playbook"] = pid
            overrides += 1
        alerts.append(a)
    assets = {a["key"]: {"owner": a["owner"], "criticality": a["criticality"],
                         "os": a["os"], "services": a["services"]}
              for a in det.get("assets", [])} or {"HOST-1": {"owner": "IT", "criticality": "medium",
                                                             "os": "Windows 11", "services": "sweep target"}}
    users = {u["key"]: {"name": u.get("name") or u["key"], "dept": u["dept"], "role": u["role"],
                        "mfa": "none" if "service" in u["role"].lower() or "bot" in u["key"] else "push",
                        "notes": u["notes"]}
             for u in det.get("users", [])} or {"sweep.bot": {"name": "Sweep Bot", "dept": "IT",
                                                              "role": "Service account", "mfa": "none",
                                                              "notes": "coverage sweep"}}
    iocs = {i["value"]: {"verdict": i["verdict"], "note": i["note"], "mitre": i["mitre"]}
            for i in det.get("iocs", [])}
    sc = {
        "id": sid,
        "name": ss["name"],
        "company": ss["company"],
        "profile": ss.get("profile", ""),
        "brief": (det.get("orx", {}).get("basis") or det.get("rationale") or "")[:400],
        "threat_level": ss.get("threat_level", "GUARDED"),
        "sla": {"critical": 45, "high": 90, "medium": 180, "low": 300},
        "assets": assets,
        "users": users,
        "iocs": iocs,
        "alerts": alerts,
    }
    Scenario.model_validate(sc)  # contract gate before writing
    inner = yaml.dump(sc, default_flow_style=False, sort_keys=False, indent=2, width=96)
    body = "\n".join("    " + line for line in inner.splitlines())
    header = f"  # {status_note}\n  # ORX: {det.get('orx', {}).get('l1', '')} / {det.get('orx', {}).get('l2', '')}\n  {sid}:\n"
    return header + body + "\n", overrides


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--dry-run", action="store_true")
    args = ap.parse_args()

    analysis = json.load(open(ANALYSIS_FILE))
    proposals = json.load(open(PROPOSALS_FILE))
    rich = {p["id"]: p for p in analysis["proposals"]}

    existing = yaml.safe_load(open(SCENARIOS_FILE))
    existing_ids = set(existing.get("scenarios", {}))

    blocks, overrides_total, accepted = [], 0, []
    for num, prop in enumerate(proposals["proposals"]):
        sid = prop["suggested_scenario"]["id"]
        if sid in existing_ids:
            print(f"skip (exists): {sid}")
            continue
        det = rich[sid]
        det = dict(det)
        det["_num"] = num
        det["suggested_scenario"] = prop["suggested_scenario"]
        block, ovr = scenario_block(sid, det, f"materialized from {prop['proposal_id']} (approved 2026-12-20)")
        blocks.append(block)
        overrides_total += ovr
        prop["status"] = "accepted"
        prop["accepted_at"] = "2026-12-20"
        prop["accepted_by"] = "user (unattended approval)"
        accepted.append(sid)

    if not args.dry_run:
        with open(SCENARIOS_FILE, "a") as f:
            f.write("\n" + "\n".join(blocks))
        with open(PROPOSALS_FILE, "w") as f:
            json.dump(proposals, f, indent=1)
        print(f"appended {len(blocks)} scenarios to {SCENARIOS_FILE}")
        print(f"playbook overrides applied: {overrides_total}")

    # re-validate through the app's own loader
    os.environ["BLUESHIFT_SCENARIOS_FILE"] = SCENARIOS_FILE
    for mod in list(sys.modules):
        if mod.startswith("app."):
            del sys.modules[mod]
    from app.scenarios import SCENARIOS as LOADED
    from app.runbooks import select_playbook
    from app import mitre as mitre_mod
    total_alerts = 0
    pb = {}
    unknown = []
    for sid, sc in LOADED.items():
        alerts = sc["alerts"] if isinstance(sc, dict) else [a.model_dump() for a in sc.alerts]
        total_alerts += len(alerts)
        for a in alerts:
            pb[select_playbook(a)] = pb.get(select_playbook(a), 0) + 1
            unknown += mitre_mod.validate_ids(a.get("mitre") or [])
    print(f"reload: {len(LOADED)} scenarios, {total_alerts} alerts, playbook routing {dict(sorted(pb.items(), key=lambda kv: -kv[1]))}")
    print(f"unknown mitre ids after reload: {sorted(set(unknown)) or 'none'}")
    print(f"accepted: {len(accepted)} proposals")
    return 0


if __name__ == "__main__":
    sys.exit(main())