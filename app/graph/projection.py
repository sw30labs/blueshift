"""Pure projection: BLUESHIFT sources -> Neo4j MERGE statements (ADR-0009 §5-§6).

No neo4j import here: build_projection() returns statements + stats + warnings,
so unit tests run without a database (CI has none). Semantics are ported from
scripts/coverage_analysis.py: first-claim-wins ledger, batch stamping for
stale-node cleanup, deterministic ordering.

Node/edge schema (plan §5):
  Scenario{id}, Alert{id,scenario_id}, Entity{key,scenario_id}, IOC{value,scenario_id},
  Technique{id}, Tactic{name}, Playbook{id}, Outcome{value}, Run{run_id},
  Case{run_id,id}, KBEntry{id}, Meta{key}
  CONTAINS, USES, MAPS_TO, SELECTS, ON_ENTITY, HAS_IOC, MENTIONS,
  EXERCISES, HAS_CASE, ABOUT, RESOLVED_AS, EXERCISED, FOR, FOR_SCENARIO
"""
from __future__ import annotations

import hashlib
import json
import os
import sqlite3
import time
from collections import defaultdict

from .. import mitre
from ..core import store as run_store
from ..runbooks import EFFECTIVE, select_playbook
from ..scenarios import SCENARIOS

TECHNIQUES = mitre.TECHNIQUES

MANAGED_LABELS = ["Scenario", "Alert", "Entity", "IOC", "Technique", "Tactic", "Playbook",
                  "Outcome", "Run", "Case", "KBEntry"]

CONSTRAINTS = [
    "CREATE CONSTRAINT scenario_key IF NOT EXISTS FOR (n:Scenario) REQUIRE n.id IS UNIQUE",
    "CREATE CONSTRAINT alert_key IF NOT EXISTS FOR (n:Alert) REQUIRE n.uid IS UNIQUE",
    "CREATE CONSTRAINT entity_key IF NOT EXISTS FOR (n:Entity) REQUIRE n.uid IS UNIQUE",
    "CREATE CONSTRAINT ioc_key IF NOT EXISTS FOR (n:IOC) REQUIRE n.uid IS UNIQUE",
    "CREATE CONSTRAINT technique_key IF NOT EXISTS FOR (n:Technique) REQUIRE n.id IS UNIQUE",
    "CREATE CONSTRAINT tactic_key IF NOT EXISTS FOR (n:Tactic) REQUIRE n.name IS UNIQUE",
    "CREATE CONSTRAINT playbook_key IF NOT EXISTS FOR (n:Playbook) REQUIRE n.id IS UNIQUE",
    "CREATE CONSTRAINT outcome_key IF NOT EXISTS FOR (n:Outcome) REQUIRE n.value IS UNIQUE",
    "CREATE CONSTRAINT run_key IF NOT EXISTS FOR (n:Run) REQUIRE n.run_id IS UNIQUE",
    "CREATE CONSTRAINT case_key IF NOT EXISTS FOR (n:Case) REQUIRE n.uid IS UNIQUE",
    "CREATE CONSTRAINT kb_key IF NOT EXISTS FOR (n:KBEntry) REQUIRE n.id IS UNIQUE",
    "CREATE INDEX alert_scenario IF NOT EXISTS FOR (n:Alert) ON (n.scenario_id)",
    "CREATE INDEX case_outcome IF NOT EXISTS FOR (n:Case) ON (n.outcome)",
    "CREATE INDEX tech_source IF NOT EXISTS FOR (n:Technique) ON (n.source)",
]
# fix the IOC key constraint placeholder (kept explicit so the string stays greppable)
# Community edition has no NODE KEY constraints: composite keys are carried in a
# single `uid` property (e.g. "scenario_id|alert_id") with a uniqueness constraint.
CONSTRAINTS[3] = ("CREATE CONSTRAINT ioc_key IF NOT EXISTS FOR (n:IOC) "
                  "REQUIRE n.uid IS UNIQUE")


def _scenario_dicts():
    out = {}
    for sid, sc in SCENARIOS.items():
        if isinstance(sc, dict):
            out[sid] = sc
        else:
            dumped = sc.model_dump()
            out[sid] = {
                **{k: v for k, v in dumped.items()
                   if k not in ("alerts", "iocs", "assets", "users")},
                "alerts": [a.model_dump() for a in sc.alerts],
                "iocs": {k: v.model_dump() for k, v in sc.iocs.items()},
                "assets": {k: v.model_dump() for k, v in sc.assets.items()},
                "users": {k: v.model_dump() for k, v in sc.users.items()},
            }
    return out


def _kb_rows():
    """Curated notes (knowledge.yaml) + draft case entries (sqlite kb_entries)."""
    rows = []
    from ..knowledge import NOTES
    for n in NOTES:
        d = n.model_dump() if hasattr(n, "model_dump") else dict(n)
        rows.append({
            "id": d["id"], "kind": "note", "title": d.get("title", ""),
            "status": d.get("status", "verified"), "scenario_id": d.get("scenario_id") or "",
            "playbook_id": d.get("playbook_id") or "", "severity": d.get("severity") or "",
            "entity_type": d.get("entity_type") or "", "outcome": None,
            "summary": (d.get("summary") or "")[:200], "mitre": d.get("mitre") or [],
        })
    db = run_store.DB_PATH
    if os.path.exists(db):
        conn = sqlite3.connect(db)
        conn.row_factory = sqlite3.Row
        try:
            for r in conn.execute("SELECT * FROM kb_entries"):
                d = dict(r)
                try:
                    mitre_ids = json.loads(d.get("mitre_json") or "[]")
                except Exception:
                    mitre_ids = []
                rows.append({
                    "id": d["id"], "kind": d.get("kind", "case"), "title": d.get("title", ""),
                    "status": d.get("status", "draft"), "scenario_id": d.get("scenario_id") or "",
                    "playbook_id": d.get("playbook_id") or "", "severity": d.get("severity") or "",
                    "entity_type": d.get("entity_type") or "", "outcome": d.get("outcome"),
                    "summary": (d.get("summary") or d.get("title") or "")[:200],
                    "mitre": mitre_ids,
                })
        finally:
            conn.close()
    # curated notes are also seeded into kb_entries by bootstrap; dedupe by id
    # (first occurrence wins) so stats reflect nodes, not rows.
    seen = set()
    deduped = []
    for k in rows:
        if k["id"] in seen:
            continue
        seen.add(k["id"])
        deduped.append(k)
    return deduped


def _run_rows():
    runs, cases = [], []
    for summary in run_store.list_runs(limit=500):
        rid = summary["run_id"]
        rec = run_store.get_run(rid) or {}
        m = summary.get("metrics") or {}
        runs.append({
            "run_id": rid, "created_at": summary.get("created_at", 0),
            "kind": summary.get("kind", "shift"), "status": summary.get("status", ""),
            "scenario_id": summary.get("scenario_id", ""), "model": summary.get("model", ""),
            "sla_attainment": m.get("sla_attainment"), "triage_accuracy": m.get("triage_accuracy"),
            "runbook_adherence": m.get("runbook_adherence"),
        })
        for c in rec.get("cases") or []:
            cases.append({
                "uid": f"{rid}|{c.get('id', '')}", "run_id": rid, "id": c.get("id", ""), "alert_id": c.get("alert_id", ""),
                "title": c.get("title", ""), "severity": c.get("severity", ""),
                "outcome": c.get("outcome"), "triage_correct": c.get("triage_correct"),
                "playbook_id": c.get("playbook_id"), "ground_truth": c.get("ground_truth"),
                "sla_state": c.get("sla_state", ""),
                "n_deviations": len(c.get("deviations") or []),
                "n_actions": len(c.get("actions") or []),
                "approval_status": (c.get("approval") or {}).get("status") if c.get("approval") else None,
                "requested_action": c.get("requested_action"),
                "requested_target": c.get("requested_target"),
                "mitre": [m.get("id") for m in (c.get("mitre") or []) if m.get("id")],
            })
    return runs, cases


def graph_version() -> str:
    h = hashlib.sha1()
    here = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    for rel in ("scenarios/scenarios.yaml", "runbooks/runbook.yaml", "knowledge/knowledge.yaml"):
        p = os.path.join(here, rel)
        try:
            h.update(open(p, "rb").read())
        except OSError:
            h.update(rel.encode())
    h.update(mitre.VERSION.encode())
    h.update(str(len(run_store.list_runs(limit=500))).encode())
    return h.hexdigest()[:12]


def build_projection(batch: int | None = None) -> dict:
    """Return {constraints, statements, stats, warnings, graph_version, batch}. Pure."""
    batch = batch if batch is not None else int(time.time())
    scenarios = _scenario_dicts()
    runs, cases = _run_rows()
    kb_rows = _kb_rows()
    warnings: list[str] = []
    statements: list[tuple[str, dict]] = []

    def stmt(cypher: str, rows: list[dict], with_batch: bool = False):
        params = {"rows": rows}
        if with_batch:
            params["batch"] = batch
        statements.append((cypher, params))

    def node_stmt(label: str, key_props: list[str], rows: list[dict], props: list[str]):
        if not rows:
            return
        key = ", ".join(f"{k}: r.{k}" for k in key_props)
        sets = [f"n.{p} = r.{p}" for p in props] + ["n.batch = $batch"]
        stmt(f"UNWIND $rows AS r MERGE (n:{label} {{{key}}}) SET " + ", ".join(sets),
             rows, with_batch=True)

    # ------------------------------------------------------------------ nodes
    scen_rows = [{"id": sid, "name": sc.get("name", ""), "company": sc.get("company", ""),
                  "threat_level": sc.get("threat_level", ""), "profile": sc.get("profile", "")}
                 for sid, sc in scenarios.items()]
    node_stmt("Scenario", ["id"], scen_rows, ["name", "company", "threat_level", "profile"])

    alert_rows, entity_rows, ioc_rows = [], {}, []
    for sid, sc in scenarios.items():
        for key, a in (sc.get("assets") or {}).items():
            entity_rows.setdefault((key, sid), {
                "uid": f"{sid}|{key}", "key": key, "scenario_id": sid, "entity_type": "asset", "owner": a.get("owner", ""),
                "criticality": a.get("criticality", ""), "os": a.get("os", ""),
                "services": a.get("services", ""), "name": key, "dept": "", "role": "",
                "mfa": "", "notes": ""})
        for key, u in (sc.get("users") or {}).items():
            entity_rows.setdefault((key, sid), {
                "uid": f"{sid}|{key}", "key": key, "scenario_id": sid, "entity_type": "user", "owner": u.get("dept", ""),
                "criticality": "", "os": "", "services": "", "name": u.get("name", ""),
                "dept": u.get("dept", ""), "role": u.get("role", ""), "mfa": u.get("mfa", ""),
                "notes": u.get("notes", "")})
        for al in sc.get("alerts") or []:
            aid, eid = al["id"], al.get("entity", "")
            alert_rows.append({
                "uid": f"{sid}|{aid}", "id": aid, "scenario_id": sid, "title": al.get("title", ""),
                "source": al.get("source", ""), "severity": al.get("severity", ""),
                "entity": eid, "entity_type": al.get("entity_type", "host"),
                "signal": al.get("signal", ""), "attack_type": al.get("attack_type", ""),
                "ground_truth": al.get("ground_truth", ""), "arrival_min": al.get("arrival_min", 0)})
            if eid and (eid, sid) not in entity_rows:
                entity_rows[(eid, sid)] = {
                    "uid": f"{sid}|{eid}", "key": eid, "scenario_id": sid, "entity_type": al.get("entity_type", "host"),
                    "owner": "", "criticality": "", "os": "", "services": "", "name": eid,
                    "dept": "", "role": "", "mfa": "", "notes": ""}
            for t in al.get("mitre") or []:
                if t not in TECHNIQUES:
                    warnings.append(f"unknown technique {t} in {sid}/{aid}")
        for value, ioc in (sc.get("iocs") or {}).items():
            ioc_rows.append({"uid": f"{sid}|{value}", "value": value, "scenario_id": sid, "verdict": ioc.get("verdict", ""),
                             "note": ioc.get("note", "")})

    node_stmt("Alert", ["uid"], alert_rows,
              ["title", "source", "severity", "entity", "entity_type", "signal", "attack_type",
               "ground_truth", "arrival_min", "id", "scenario_id"])
    node_stmt("Entity", ["uid"], list(entity_rows.values()),
              ["entity_type", "owner", "criticality", "os", "services", "name", "dept", "role",
               "mfa", "notes", "key", "scenario_id"])
    node_stmt("IOC", ["uid"], ioc_rows, ["verdict", "note", "value", "scenario_id"])

    tech_rows = [{"id": t["id"], "name": t.get("name", ""), "source": t.get("source", ""),
                  "is_subtechnique": bool(t.get("is_subtechnique")),
                  "parent": t.get("parent") or "", "platforms": t.get("platforms") or [],
                  "tactics": t.get("tactics") or [], "url": t.get("url", "")}
                 for t in TECHNIQUES.values()]
    node_stmt("Technique", ["id"], tech_rows,
              ["name", "source", "is_subtechnique", "parent", "platforms", "tactics", "url"])

    tac_src = defaultdict(set)
    for t in TECHNIQUES.values():
        for tc in t.get("tactics") or []:
            tac_src[tc].add(t.get("source", ""))
    node_stmt("Tactic", ["name"],
              [{"name": n, "sources": sorted(s)} for n, s in tac_src.items()], ["sources"])

    pb_rows = [{"id": pid, "name": pb.get("name", ""), "priority": int(pb.get("priority", 0)),
                "allowed_actions": pb.get("allowed_actions") or [],
                "match_keywords": (pb.get("match") or {}).get("keywords") or []}
               for pid, pb in EFFECTIVE.items()]
    node_stmt("Playbook", ["id"], pb_rows,
              ["name", "priority", "allowed_actions", "match_keywords"])

    outcome_values = {"true_positive", "false_positive", "containment_denied"}
    outcome_values |= {c["outcome"] for c in cases if c.get("outcome")}
    node_stmt("Outcome", ["value"], [{"value": v} for v in sorted(outcome_values)], [])

    node_stmt("Run", ["run_id"], runs,
              ["created_at", "kind", "status", "scenario_id", "model", "sla_attainment",
               "triage_accuracy", "runbook_adherence"])
    node_stmt("Case", ["uid"], cases,
              ["alert_id", "title", "severity", "outcome", "triage_correct", "playbook_id",
               "ground_truth", "sla_state", "n_deviations", "n_actions", "approval_status",
               "requested_action", "requested_target", "run_id", "id"])
    node_stmt("KBEntry", ["id"],
              [{"id": k["id"], "kind": k["kind"], "title": k["title"], "status": k["status"],
                "scenario_id": k.get("scenario_id") or "", "playbook_id": k.get("playbook_id") or "",
                "severity": k.get("severity") or "", "entity_type": k.get("entity_type") or "",
                "outcome": k.get("outcome") or "", "summary": k.get("summary", "")}
               for k in kb_rows],
              ["kind", "title", "status", "scenario_id", "playbook_id", "severity",
               "entity_type", "outcome", "summary"])

    # ------------------------------------------------------------------ edges
    uses = [{"sid": sid, "aid": al["id"], "tid": t}
            for sid, sc in scenarios.items() for al in sc.get("alerts") or []
            for t in al.get("mitre") or [] if t in TECHNIQUES]
    stmt("UNWIND $rows AS r MATCH (x:Scenario {id: r.sid}), (y:Alert {scenario_id: r.sid, id: r.aid}) "
         "MERGE (x)-[:CONTAINS]->(y)",
         [{"sid": a["scenario_id"], "aid": a["id"]} for a in alert_rows])
    stmt("UNWIND $rows AS r MATCH (x:Alert {scenario_id: r.sid, id: r.aid}), (y:Technique {id: r.tid}) "
         "MERGE (x)-[:USES]->(y)", uses)
    maps_rows = [{"tid": t["id"], "tactic": tc} for t in TECHNIQUES.values()
                 for tc in t.get("tactics") or []]
    stmt("UNWIND $rows AS r MATCH (x:Technique {id: r.tid}), (y:Tactic {name: r.tactic}) "
         "MERGE (x)-[:MAPS_TO]->(y)", maps_rows)
    sel_rows = [{"sid": a["scenario_id"], "aid": a["id"], "pid": select_playbook(a)}
                for a in alert_rows]
    stmt("UNWIND $rows AS r MATCH (x:Alert {scenario_id: r.sid, id: r.aid}), (y:Playbook {id: r.pid}) "
         "MERGE (x)-[:SELECTS]->(y)", sel_rows)
    stmt("UNWIND $rows AS r MATCH (x:Alert {scenario_id: r.sid, id: r.aid}), "
         "(y:Entity {scenario_id: r.sid, key: r.ekey}) MERGE (x)-[:ON_ENTITY]->(y)",
         [{"sid": a["scenario_id"], "aid": a["id"], "ekey": a["entity"]}
          for a in alert_rows if a["entity"]])
    stmt("UNWIND $rows AS r MATCH (x:Scenario {id: r.sid}), (y:IOC {scenario_id: r.sid, value: r.value}) "
         "MERGE (x)-[:HAS_IOC]->(y)", [{"sid": i["scenario_id"], "value": i["value"]} for i in ioc_rows])
    ment_rows = [{"sid": sid, "value": value, "tid": t}
                 for sid, sc in scenarios.items() for value, ioc in (sc.get("iocs") or {}).items()
                 for t in ioc.get("mitre") or [] if t in TECHNIQUES]
    stmt("UNWIND $rows AS r MATCH (x:IOC {scenario_id: r.sid, value: r.value}), "
         "(y:Technique {id: r.tid}) MERGE (x)-[:MENTIONS]->(y)", ment_rows)

    alert_sid = {a["id"]: a["scenario_id"] for a in alert_rows}
    stmt("UNWIND $rows AS r MATCH (x:Run {run_id: r.rid}), (y:Scenario {id: r.sid}) "
         "MERGE (x)-[:EXERCISES]->(y)",
         [{"rid": r["run_id"], "sid": r["scenario_id"]} for r in runs if r["scenario_id"]])
    stmt("UNWIND $rows AS r MATCH (x:Run {run_id: r.rid}), (y:Case {run_id: r.rid, id: r.cid}) "
         "MERGE (x)-[:HAS_CASE]->(y)", [{"rid": c["run_id"], "cid": c["id"]} for c in cases])
    stmt("UNWIND $rows AS r MATCH (x:Case {run_id: r.rid, id: r.cid}), "
         "(y:Alert {scenario_id: r.sid, id: r.aid}) MERGE (x)-[:ABOUT]->(y)",
         [{"rid": c["run_id"], "cid": c["id"], "aid": c["alert_id"],
           "sid": alert_sid.get(c["alert_id"], "")}
          for c in cases if c["alert_id"] in alert_sid])
    stmt("UNWIND $rows AS r MATCH (x:Case {run_id: r.rid, id: r.cid}), (y:Outcome {value: r.value}) "
         "MERGE (x)-[:RESOLVED_AS]->(y)",
         [{"rid": c["run_id"], "cid": c["id"], "value": c["outcome"]} for c in cases if c.get("outcome")])
    stmt("UNWIND $rows AS r MATCH (x:Case {run_id: r.rid, id: r.cid}), (y:Playbook {id: r.pid}) "
         "MERGE (x)-[:EXERCISED]->(y)",
         [{"rid": c["run_id"], "cid": c["id"], "pid": c["playbook_id"]}
          for c in cases if c.get("playbook_id")])
    stmt("UNWIND $rows AS r MATCH (x:Case {run_id: r.rid, id: r.cid}), (y:Technique {id: r.tid}) "
         "MERGE (x)-[:ABOUT]->(y)",
         [{"rid": c["run_id"], "cid": c["id"], "tid": t}
          for c in cases for t in c.get("mitre") or [] if t in TECHNIQUES])
    stmt("UNWIND $rows AS r MATCH (x:KBEntry {id: r.kid}), (y:Technique {id: r.tid}) "
         "MERGE (x)-[:ABOUT]->(y)",
         [{"kid": k["id"], "tid": t} for k in kb_rows for t in k.get("mitre") or [] if t in TECHNIQUES])
    stmt("UNWIND $rows AS r MATCH (x:KBEntry {id: r.kid}), (y:Playbook {id: r.pid}) "
         "MERGE (x)-[:FOR]->(y)",
         [{"kid": k["id"], "pid": k["playbook_id"]} for k in kb_rows if k.get("playbook_id")])
    stmt("UNWIND $rows AS r MATCH (x:KBEntry {id: r.kid}), (y:Scenario {id: r.sid}) "
         "MERGE (x)-[:FOR_SCENARIO]->(y)",
         [{"kid": k["id"], "sid": k["scenario_id"]} for k in kb_rows if k.get("scenario_id")])

    # ------------------------------------------------------------------ meta + stale cleanup
    statements.append((
        "MERGE (m:Meta {key: 'coverage'}) SET m.graph_version = $version, m.built_at = $built, "
        "m.batch = $batch",
        {"version": graph_version(), "built": time.strftime("%Y-%m-%dT%H:%M:%S%z"), "batch": batch}))
    labels = " OR ".join(f"n:{lab}" for lab in MANAGED_LABELS)
    statements.append((f"MATCH (n) WHERE ({labels}) AND n.batch <> $batch DETACH DELETE n",
                       {"batch": batch}))

    stats = {
        "scenarios": len(scen_rows), "alerts": len(alert_rows), "entities": len(entity_rows),
        "iocs": len(ioc_rows), "techniques": len(tech_rows), "tactics": len(tac_src),
        "playbooks": len(pb_rows), "outcomes": len(outcome_values), "runs": len(runs),
        "cases": len(cases), "kb_entries": len(kb_rows),
        "edges.uses": len(uses), "edges.maps_to": len(maps_rows), "edges.selects": len(sel_rows),
        "statements": len(statements),
    }
    return {"constraints": CONSTRAINTS, "statements": statements, "stats": stats,
            "warnings": warnings, "graph_version": graph_version(), "batch": batch}