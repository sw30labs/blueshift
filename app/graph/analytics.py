"""Coverage analytics: Cypher queries + JSON shaping (plan §8).

Query strings and result shaping live here; the SAME shaping functions are used by
app.graph.fallback (SQLite-only path) so the API/CLI contract never branches on
the backend. Pure Cypher — no GDS, no APOC.
"""
from __future__ import annotations

HOTSPOT_TOP_N = 10
WEAK_SCENARIO_COUNT = 1
JACCARD_CLUSTER_MIN = 0.5

Q_COVERAGE = """
MATCH (s:Scenario {id: $sid})-[:CONTAINS]->(a:Alert)
OPTIONAL MATCH (a)-[:USES]->(t:Technique)-[:MAPS_TO]->(tac:Tactic)
OPTIONAL MATCH (a)-[:SELECTS]->(p:Playbook)
RETURN s.id AS scenario, collect(DISTINCT tac.name) AS tactics,
       collect(DISTINCT t.id) AS techniques, collect(DISTINCT p.id) AS playbooks,
       count(DISTINCT a) AS alerts
"""

Q_HOT_TECHNIQUES = """
MATCH (a:Alert)-[:USES]->(t:Technique)
WITH t, count(a) AS alerts, count(DISTINCT a.scenario_id) AS scenarios
RETURN t.id AS id, t.name AS name, t.source AS source, scenarios, alerts
ORDER BY scenarios DESC, alerts DESC, id LIMIT $limit
"""

Q_HOT_TACTICS = """
MATCH (a:Alert)-[:USES]->(:Technique)-[:MAPS_TO]->(tac:Tactic)
WITH tac, count(a) AS alerts, count(DISTINCT a.scenario_id) AS scenarios
RETURN tac.name AS name, scenarios, alerts ORDER BY scenarios DESC, alerts DESC
"""

Q_HOT_PLAYBOOKS = """
MATCH (a:Alert)-[:SELECTS]->(p:Playbook)
RETURN p.id AS id, p.name AS name, count(a) AS alerts,
       count(DISTINCT a.scenario_id) AS scenarios
ORDER BY alerts DESC
"""

Q_JACCARD = """
MATCH (s:Scenario)-[:CONTAINS]->(a:Alert)-[:USES]->(:Technique)-[:MAPS_TO]->(t:Tactic)
WITH s.id AS sid, collect(DISTINCT t.name) AS tactics
WITH collect({sid: sid, tactics: tactics}) AS sets
UNWIND sets AS a UNWIND sets AS b
WITH a, b WHERE a.sid < b.sid
WITH a.sid AS s1, b.sid AS s2, a.tactics AS t1, b.tactics AS t2
WITH s1, s2, t1, t2, size([x IN t1 WHERE x IN t2]) AS shared
WITH s1, s2, shared, size(t1) + size(t2) - shared AS union
RETURN s1, s2, shared, union, toFloat(shared)/union AS jaccard
ORDER BY jaccard DESC
"""

Q_BLIND_TACTICS = """
MATCH (tac:Tactic)
OPTIONAL MATCH (tac)<-[:MAPS_TO]-(:Technique)<-[:USES]-(:Alert)
WITH tac, count(*) AS n
WHERE n = 0
UNWIND tac.sources AS src
RETURN src AS scope, collect(tac.name) AS tactics
"""

Q_BLIND_TECHNIQUES = """
MATCH (t:Technique)
OPTIONAL MATCH (a:Alert)-[:USES]->(t)
WITH t, count(DISTINCT a.scenario_id) AS scenarios, count(a) AS alerts
WHERE t.source = $source
RETURN t.id AS id, t.name AS name, t.tactics[0] AS tactic,
       CASE WHEN scenarios = 0 THEN 'zero' WHEN scenarios <= $weak THEN 'weak' ELSE 'ok' END AS level,
       scenarios
ORDER BY scenarios, t.id
"""

Q_BLIND_PLAYBOOKS = """
MATCH (p:Playbook) WHERE p.id <> 'default'
OPTIONAL MATCH (a:Alert)-[:SELECTS]->(p)
WITH p, count(a) AS n WHERE n = 0
RETURN p.id AS id, p.name AS name
"""

Q_ORPHAN_KB = """
MATCH (k:KBEntry)
OPTIONAL MATCH (k)-[:ABOUT]->(:Technique)<-[:USES]-(:Alert)
WITH k, count(*) AS n WHERE n = 0 AND k.kind = 'note'
RETURN k.id AS id, k.title AS title, k.status AS status
"""

Q_OUTCOME_SKEW = """
MATCH (c:Case)
WITH c.playbook_id AS pb, c.outcome AS outcome, count(*) AS n
RETURN pb, outcome, n ORDER BY pb, n DESC
"""


# ------------------------------------------------------------------ shaping (shared with fallback)
def shape_coverage(row: dict) -> dict:
    return {"scenario": row.get("scenario"), "tactics": sorted(row.get("tactics") or []),
            "techniques": sorted(row.get("techniques") or []),
            "playbooks": sorted(row.get("playbooks") or []),
            "alerts": row.get("alerts", 0)}


def shape_hotspots(tech_rows, tac_rows, pb_rows, cluster_rows, min_jaccard=JACCARD_CLUSTER_MIN) -> dict:
    clusters = [{"s1": r["s1"], "s2": r["s2"], "jaccard": round(r["jaccard"], 3),
                 "shared": r["shared"]}
                for r in cluster_rows if r["jaccard"] >= min_jaccard]
    return {
        "techniques": [{"id": r["id"], "name": r["name"], "source": r.get("source", ""),
                        "scenarios": r["scenarios"], "alerts": r["alerts"]} for r in tech_rows],
        "tactics": [{"name": r["name"], "scenarios": r["scenarios"], "alerts": r["alerts"]}
                    for r in tac_rows],
        "playbooks": [{"id": r["id"], "name": r.get("name", ""), "alerts": r["alerts"],
                       "scenarios": r["scenarios"]} for r in pb_rows],
        "clusters": clusters,
    }


def shape_blindspots(tac_rows, tech_rows, pb_rows, orphan_rows, skew_rows, scope="all") -> dict:
    by_tactic = {}
    for r in tech_rows:
        if r["level"] != "ok":
            by_tactic.setdefault(r.get("tactic", "?"), []).append(r["id"])
    return {
        "scope": scope,
        "tactics": [{"scope": r["scope"], "tactics": sorted(r["tactics"])} for r in tac_rows],
        "techniques": {"zero": sum(1 for r in tech_rows if r["level"] == "zero"),
                       "weak": sum(1 for r in tech_rows if r["level"] == "weak"),
                       "by_tactic": {k: sorted(v) for k, v in sorted(by_tactic.items())}},
        "playbooks": [{"id": r["id"], "name": r.get("name", "")} for r in pb_rows],
        "orphan_kb": [{"id": r["id"], "title": r.get("title", ""), "status": r.get("status", "")}
                      for r in orphan_rows],
        "outcome_skew": [{"playbook": r.get("pb"), "outcome": r.get("outcome"), "count": r["n"]}
                         for r in skew_rows],
    }