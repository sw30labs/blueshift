#!/usr/bin/env python3
"""BLUESHIFT coverage graph CLI (ADR-0009).

Examples:
  .venv/bin/python scripts/graph.py rebuild
  .venv/bin/python scripts/graph.py status --json
  .venv/bin/python scripts/graph.py hotspots --limit 10 --json
  .venv/bin/python scripts/graph.py blindspots --scope enterprise
  .venv/bin/python scripts/graph.py coverage ransomware_tuesday
  .venv/bin/python scripts/graph.py propose --review PROP-0001 --status accepted
  .venv/bin/python scripts/graph.py propose --gaps
  .venv/bin/python scripts/graph.py export --out data/graph_export.json

Exit codes: 0 ok · 1 neo4j unavailable (fallback marked) · 2 bad args.
"""
import argparse
import json
import os
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

from app import graph  # noqa: E402


def _emit(payload, as_json, quiet=False):
    if quiet:
        return
    print(json.dumps(payload, indent=1) if as_json else json.dumps(payload))


def cmd_rebuild(args):
    res = graph.rebuild()
    if args.quiet:
        print(f"rebuild ok: {res['stats']} version={res['graph_version']}")
    else:
        _emit(res, args.json)
    return 0


def cmd_status(args):
    st = graph.status()
    _emit(st, args.json)
    return 0 if (st["ok"] or st["mode"] == "off") else 1


def cmd_hotspots(args):
    out = graph.hotspots(limit=args.limit)
    _emit(out, args.json)
    return 0


def cmd_blindspots(args):
    out = graph.blindspots(scope=args.scope)
    if args.full:
        path = os.path.join(ROOT, "data", "graph_blindspots.json")
        with open(path, "w") as f:
            json.dump(out, f, indent=1)
        out["full_path"] = path
    _emit(out, args.json)
    return 0


def cmd_coverage(args):
    out = graph.coverage(args.scenario_id)
    _emit(out, args.json)
    return 0 if "error" not in out else 2


def cmd_propose(args):
    if args.review and args.status:
        res = graph.set_proposal_status(args.review, args.status)
        _emit(res, args.json)
        return 0 if res["ok"] else 2
    if args.gaps:
        bs = graph.blindspots(scope="all")
        uncovered_tactics = {t for row in bs["tactics"] for t in row["tactics"]}
        props = graph.proposals()
        covered = {sid for p in props for sid in p.get("target_tactics", [])}
        _emit({
            "uncovered_tactics": sorted(uncovered_tactics),
            "proposals_covering_them": [p["proposal_id"] for p in props
                                        if set(p.get("target_tactics", [])) & uncovered_tactics],
            "still_uncovered_after_proposals": sorted(uncovered_tactics - covered),
            "mode": bs["mode"],
        }, args.json)
        return 0
    props = graph.proposals()
    _emit([{"id": p["proposal_id"], "status": p["status"],
            "name": p.get("suggested_scenario", {}).get("name", ""),
            "origin": p.get("origin", "")} for p in props], args.json)
    return 0


def cmd_export(args):
    st = graph.store()
    if not st.available:
        print(f"neo4j unavailable: {st.reason}", file=sys.stderr)
        return 1
    labels = ["Scenario", "Alert", "Entity", "IOC", "Technique", "Tactic", "Playbook",
              "Outcome", "Run", "Case", "KBEntry", "Meta"]
    nodes = {}
    for lab in labels:
        nodes[lab.lower()] = st.query(f"MATCH (n:{lab}) RETURN elementId(n) AS eid, properties(n) AS props")
    edges = st.query("MATCH (x)-[r]->(y) RETURN elementId(x) AS f, elementId(y) AS t, type(r) AS type")
    meta = st.query("MATCH (m:Meta {key: 'coverage'}) RETURN properties(m) AS m")
    out = {"nodes": nodes, "edges": edges, "meta": meta[0]["m"] if meta else None}
    os.makedirs(os.path.dirname(os.path.abspath(args.out)), exist_ok=True)
    with open(args.out, "w") as f:
        json.dump(out, f, indent=1)
    print(f"exported: {sum(len(v) for v in nodes.values())} nodes, {len(edges)} edges -> {args.out}")
    return 0


def main():
    ap = argparse.ArgumentParser(prog="graph.py", description=__doc__)
    sub = ap.add_subparsers(dest="cmd", required=True)

    p = sub.add_parser("rebuild", help="constraints + MERGE projection from sources")
    p.add_argument("--quiet", action="store_true")
    p.add_argument("--json", action="store_true")

    p = sub.add_parser("status", help="connectivity, version, counts")
    p.add_argument("--json", action="store_true")

    p = sub.add_parser("hotspots", help="over-represented techniques/tactics/playbooks/clusters")
    p.add_argument("--limit", type=int, default=10)
    p.add_argument("--json", action="store_true")

    p = sub.add_parser("blindspots", help="zero/weak coverage tactics/techniques/playbooks/KB")
    p.add_argument("--scope", default="all", choices=["all", "enterprise", "mobile"])
    p.add_argument("--full", action="store_true", help="write full payload to data/graph_blindspots.json")
    p.add_argument("--json", action="store_true")

    p = sub.add_parser("coverage", help="coverage vector for one scenario")
    p.add_argument("scenario_id")
    p.add_argument("--json", action="store_true")

    p = sub.add_parser("propose", help="list proposals, review one, or compute gaps")
    p.add_argument("--review", metavar="PROP-ID")
    p.add_argument("--status", choices=["accepted", "rejected", "draft"])
    p.add_argument("--gaps", action="store_true")
    p.add_argument("--json", action="store_true")

    p = sub.add_parser("export", help="full graph dump for diff/backup")
    p.add_argument("--out", default=os.path.join(ROOT, "data", "graph_export.json"))

    args = ap.parse_args()
    handlers = {"rebuild": cmd_rebuild, "status": cmd_status, "hotspots": cmd_hotspots,
                "blindspots": cmd_blindspots, "coverage": cmd_coverage,
                "propose": cmd_propose, "export": cmd_export}
    sys.exit(handlers[args.cmd](args))


if __name__ == "__main__":
    main()