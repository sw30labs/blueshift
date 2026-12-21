"""BLUESHIFT coverage graph (ADR-0009): optional Neo4j projection + analytics.

Public surface:
  GraphStore / store()   neo4j handle + availability probe
  build_projection()     pure statements builder (no neo4j import)
  rebuild()              constraints + statements against the live store
  status()               {ok, mode, uri, built, counts, reason}
  hotspots / blindspots / coverage    auto neo4j|sqlite backend, same JSON shapes
  proposals() / set_proposal_status() data/graph_proposals.json review loop
"""
from __future__ import annotations

import json
import os
import time

from .client import GraphStore, graph_enabled, store
from .projection import CONSTRAINTS, build_projection, graph_version
from . import analytics as _an
from . import fallback as _fb

PROPOSALS_FILE = os.path.join(
    os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))),
    "data", "graph_proposals.json")


def mode() -> str:
    if not graph_enabled():
        return "off"
    return "neo4j" if store().available else "sqlite"


def rebuild() -> dict:
    st = store()
    if not st.available:
        raise RuntimeError(f"neo4j unavailable: {st.reason}")
    started = time.time()
    proj = build_projection()
    stmts = [(c, {}) for c in proj["constraints"]] + proj["statements"]
    st.run_statements(stmts)
    return {"ok": True, "stats": proj["stats"], "warnings": proj["warnings"],
            "graph_version": proj["graph_version"], "batch": proj["batch"],
            "seconds": round(time.time() - started, 1)}


def status() -> dict:
    m = mode()
    out = {"ok": m != "off", "mode": m, "uri": store().uri,
           "reason": store().reason if m != "neo4j" else ""}
    if m == "neo4j":
        try:
            counts = store().counts()
            out["counts"] = counts
            out["built"] = bool(counts.get("meta"))
        except Exception as e:
            out["ok"] = False
            out["reason"] = str(e)[:200]
    return out


def hotspots(limit: int = 10) -> dict:
    if mode() == "neo4j":
        st = store()
        out = _an.shape_hotspots(
            st.query(_an.Q_HOT_TECHNIQUES, limit=limit),
            st.query(_an.Q_HOT_TACTICS),
            st.query(_an.Q_HOT_PLAYBOOKS),
            st.query(_an.Q_JACCARD))
        out["mode"] = "neo4j"
        return out
    out = _fb.hotspots_with_clusters(limit)
    out["mode"] = "sqlite"
    return out


def blindspots(scope: str = "all") -> dict:
    if mode() == "neo4j":
        st = store()
        srcs = ["enterprise", "mobile"] if scope == "all" else [scope]
        tech_rows = []
        for src in srcs:
            tech_rows += st.query(_an.Q_BLIND_TECHNIQUES, source=src, weak=_an.WEAK_SCENARIO_COUNT)
        out = _an.shape_blindspots(
            st.query(_an.Q_BLIND_TACTICS), tech_rows,
            st.query(_an.Q_BLIND_PLAYBOOKS), st.query(_an.Q_ORPHAN_KB),
            st.query(_an.Q_OUTCOME_SKEW), scope=scope)
        out["mode"] = "neo4j"
        return out
    out = _fb.blindspots(scope)
    out["mode"] = "sqlite"
    return out


def coverage(sid: str) -> dict:
    if mode() == "neo4j":
        rows = store().query(_an.Q_COVERAGE, sid=sid)
        if rows:
            out = _an.shape_coverage(rows[0])
            out["mode"] = "neo4j"
            return out
    out = _fb.coverage_vector(sid)
    out["mode"] = mode()
    return out


def proposals() -> list[dict]:
    if not os.path.exists(PROPOSALS_FILE):
        return []
    with open(PROPOSALS_FILE) as f:
        return json.load(f).get("proposals", [])


def set_proposal_status(pid: str, status: str) -> dict:
    with open(PROPOSALS_FILE) as f:
        data = json.load(f)
    for p in data.get("proposals", []):
        if p["proposal_id"] == pid:
            p["status"] = status
            p["reviewed_at"] = time.strftime("%Y-%m-%dT%H:%M:%S%z")
            with open(PROPOSALS_FILE, "w") as f:
                json.dump(data, f, indent=1)
            return {"ok": True, "proposal_id": pid, "status": status}
    return {"ok": False, "message": f"unknown proposal {pid}"}


__all__ = ["GraphStore", "store", "graph_enabled", "build_projection", "graph_version",
           "CONSTRAINTS", "rebuild", "status", "hotspots", "blindspots", "coverage",
           "proposals", "set_proposal_status", "mode", "PROPOSALS_FILE"]