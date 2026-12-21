"""SQLite/YAML-only coverage analytics with the SAME JSON shapes as the Neo4j path.

Used when Neo4j is unavailable or disabled (ADR-0009 fallback rule: the simulator
keeps running; coverage analytics degrade, they do not disappear). Reads only
sources of record: scenarios.yaml (via app.scenarios), the MITRE catalog,
runbook selection, and the SQLite runs/kb_entries tables.
"""
from __future__ import annotations

import json
import os
import sqlite3
from collections import defaultdict

from .. import mitre
from ..core import store as run_store
from ..runbooks import select_playbook
from ..scenarios import SCENARIOS
from .analytics import JACCARD_CLUSTER_MIN, WEAK_SCENARIO_COUNT, shape_blindspots, shape_coverage, shape_hotspots

TECHNIQUES = mitre.TECHNIQUES


def _covered():
    """tid -> set(scenario ids) and tactic -> set(scenario ids), alerts + IOCs."""
    tech, tac = defaultdict(set), defaultdict(set)
    for sid, sc in SCENARIOS.items():
        alerts = sc["alerts"] if isinstance(sc, dict) else [a.model_dump() for a in sc.alerts]
        iocs = sc["iocs"] if isinstance(sc, dict) else {k: v.model_dump() for k, v in sc.iocs.items()}
        for al in alerts:
            for t in al.get("mitre") or []:
                tech[t].add(sid)
                r = mitre.resolve(t)
                if r:
                    for tc in r["tactics"]:
                        tac[tc].add(sid)
        for ioc in iocs.values():
            for t in ioc.get("mitre") or []:
                tech[t].add(sid)
                r = mitre.resolve(t)
                if r:
                    for tc in r["tactics"]:
                        tac[tc].add(sid)
    return tech, tac


def _kb_rows():
    rows = []
    from ..knowledge import NOTES
    for n in NOTES:
        d = n.model_dump() if hasattr(n, "model_dump") else dict(n)
        rows.append({"id": d["id"], "kind": "note", "title": d.get("title", ""),
                     "status": d.get("status", ""), "mitre": d.get("mitre") or []})
    db = run_store.DB_PATH
    if os.path.exists(db):
        conn = sqlite3.connect(db)
        conn.row_factory = sqlite3.Row
        try:
            for r in conn.execute("SELECT id, kind, title, status, mitre_json FROM kb_entries"):
                try:
                    mt = json.loads(r["mitre_json"] or "[]")
                except Exception:
                    mt = []
                rows.append({"id": r["id"], "kind": r["kind"], "title": r["title"],
                             "status": r["status"], "mitre": mt})
        finally:
            conn.close()
    return rows


def _case_rows():
    out = []
    for summary in run_store.list_runs(limit=500):
        rec = run_store.get_run(summary["run_id"]) or {}
        for c in rec.get("cases") or []:
            out.append({"playbook_id": c.get("playbook_id"), "outcome": c.get("outcome")})
    return out


def coverage_vector(sid: str) -> dict:
    sc = SCENARIOS.get(sid)
    if sc is None:
        return {"scenario": sid, "error": "not found"}
    alerts = sc["alerts"] if isinstance(sc, dict) else [a.model_dump() for a in sc.alerts]
    techs, tacs, pbs = set(), set(), set()
    for al in alerts:
        pbs.add(select_playbook(al))
        for t in al.get("mitre") or []:
            techs.add(t)
            r = mitre.resolve(t)
            if r:
                tacs.update(r["tactics"])
    out = shape_coverage({"scenario": sid, "tactics": sorted(tacs), "techniques": sorted(techs),
                          "playbooks": sorted(pbs), "alerts": len(alerts)})
    out["mode"] = "sqlite"
    return out


def hotspots(limit: int = 10) -> dict:
    tech, tac = _covered()
    tech_rows = [{"id": t, "name": (mitre.resolve(t) or {}).get("name", t),
                  "source": (TECHNIQUES.get(t) or {}).get("source", ""),
                  "scenarios": len(s), "alerts": len(s)}
                 for t, s in tech.items()]
    tech_rows.sort(key=lambda r: (-r["scenarios"], -r["alerts"], r["id"]))
    tac_rows = [{"name": n, "scenarios": len(s), "alerts": len(s)} for n, s in tac.items()]
    tac_rows.sort(key=lambda r: (-r["scenarios"], -r["alerts"]))
    pb_count: dict[str, dict] = defaultdict(lambda: {"alerts": 0, "scenarios": set()})
    for sid, sc in SCENARIOS.items():
        alerts = sc["alerts"] if isinstance(sc, dict) else [a.model_dump() for a in sc.alerts]
        for al in alerts:
            p = select_playbook(al)
            pb_count[p]["alerts"] += 1
            pb_count[p]["scenarios"].add(sid)
    pb_rows: list[dict] = [{"id": p, "name": p, "alerts": v["alerts"],
                            "scenarios": len(v["scenarios"])}
                           for p, v in pb_count.items()]
    pb_rows.sort(key=lambda r: -r["alerts"])
    cluster_rows = []
    for a in sorted(SCENARIOS):
        for b in sorted(SCENARIOS):
            if a >= b:
                continue
            sa = {tc for t, s in tech.items() if a in s for tc in (mitre.resolve(t) or {}).get("tactics", [])}
            sb = {tc for t, s in tech.items() if b in s for tc in (mitre.resolve(t) or {}).get("tactics", [])}
            shared = len(sa & sb)
            union = len(sa | sb) or 1
            cluster_rows.append({"s1": a, "s2": b, "shared": shared, "union": union,
                                 "jaccard": shared / union})
    cluster_rows.sort(key=lambda r: -r["jaccard"])
    out = shape_hotspots(tech_rows[:limit], tac_rows, pb_rows, cluster_rows,
                         min_jaccard=0.0)  # clusters filtered below with threshold
    out["mode"] = "sqlite"
    return out


def hotspots_with_clusters(limit: int = 10) -> dict:
    out = hotspots(limit)
    out["clusters"] = [c for c in out["clusters"] if c["jaccard"] >= JACCARD_CLUSTER_MIN]
    return out


def blindspots(scope: str = "all") -> dict:
    tech, tac = _covered()
    all_tactics = sorted({tc for t in TECHNIQUES.values() for tc in t.get("tactics") or []})
    tac_rows = []
    for name in all_tactics:
        if name in tac:
            continue
        srcs = sorted({(TECHNIQUES[t].get("source") or "")
                       for t in TECHNIQUES.values() if name in (t.get("tactics") or [])})
        for src in srcs:
            if scope in ("all", src):
                tac_rows.append({"scope": src, "tactics": [name]})
    # merge per scope
    merged = defaultdict(list)
    for r in tac_rows:
        merged[r["scope"]].append(r["tactics"][0])
    tac_rows = [{"scope": s, "tactics": sorted(v)} for s, v in sorted(merged.items())]

    tech_rows = []
    for t, td in TECHNIQUES.items():
        if scope not in ("all", td.get("source")):
            continue
        n = len(tech.get(t, ()))
        level = "zero" if n == 0 else ("weak" if n <= WEAK_SCENARIO_COUNT else "ok")
        tech_rows.append({"id": t, "name": td.get("name", t),
                          "tactic": (td.get("tactics") or ["?"])[0],
                          "level": level, "scenarios": n})
    tech_rows.sort(key=lambda r: (r["scenarios"], r["id"]))

    pb_rows = []
    routed = set()
    for sid, sc in SCENARIOS.items():
        alerts = sc["alerts"] if isinstance(sc, dict) else [a.model_dump() for a in sc.alerts]
        for al in alerts:
            routed.add(select_playbook(al))
    from ..runbooks import EFFECTIVE
    for pid in EFFECTIVE:
        if pid != "default" and pid not in routed:
            pb_rows.append({"id": pid, "name": EFFECTIVE[pid].get("name", pid)})

    covered_techs = set(tech)
    orphan = [{"id": k["id"], "title": k["title"], "status": k["status"]}
              for k in _kb_rows() if k["kind"] == "note" and not (set(k["mitre"]) & covered_techs)]

    skew = defaultdict(int)
    for c in _case_rows():
        skew[(c["playbook_id"], c["outcome"])] += 1
    skew_rows = [{"pb": p, "outcome": o, "n": n} for (p, o), n in sorted(skew.items(), key=lambda kv: (kv[0][0] or "", -kv[1]))]

    out = shape_blindspots(tac_rows, tech_rows, pb_rows, orphan, skew_rows, scope=scope)
    out["mode"] = "sqlite"
    return out