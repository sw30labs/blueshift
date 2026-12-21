"""Coverage graph tests (ADR-0009): pure projection, fallback analytics, API shapes.

Runs WITHOUT Neo4j (CI has none); the live-database integration test is opt-in via
BLUESHIFT_GRAPH_TEST=1.
"""
import os
import sys
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

from app import mitre  # noqa: E402
from app.graph import fallback, projection  # noqa: E402
from app.runbooks import EFFECTIVE  # noqa: E402
from app.scenarios import SCENARIOS  # noqa: E402

ALL_TACTICS = {tc for t in mitre.TECHNIQUES.values() for tc in t.get("tactics") or []}


def _alerts_of(sc):
    return sc["alerts"] if isinstance(sc, dict) else [a.model_dump() for a in sc.alerts]


class TestProjection(unittest.TestCase):
    def setUp(self):
        self.proj = projection.build_projection(batch=42)

    def test_stats_match_sources(self):
        s = self.proj["stats"]
        self.assertEqual(s["scenarios"], len(SCENARIOS))
        total_alerts = sum(len(_alerts_of(sc)) for sc in SCENARIOS.values())
        self.assertEqual(s["alerts"], total_alerts)
        self.assertEqual(s["techniques"], len(mitre.TECHNIQUES))
        self.assertEqual(s["tactics"], len(ALL_TACTICS))
        self.assertEqual(s["playbooks"], len(EFFECTIVE))
        self.assertEqual(s["edges.selects"], total_alerts)

    def test_no_unknown_technique_ids(self):
        self.assertEqual(self.proj["warnings"], [])

    def test_idempotent(self):
        p2 = projection.build_projection(batch=42)
        self.assertEqual(p2["stats"], self.proj["stats"])
        self.assertEqual(p2["graph_version"], self.proj["graph_version"])
        self.assertEqual(sorted(map(repr, p2["statements"])),
                         sorted(map(repr, self.proj["statements"])))

    def test_constraints_cover_every_label(self):
        joined = " ".join(self.proj["constraints"])
        for label in ("Scenario", "Alert", "Entity", "IOC", "Technique", "Tactic",
                      "Playbook", "Outcome", "Run", "Case", "KBEntry"):
            self.assertIn(f"(n:{label})", joined)

    def test_selects_uses_engine_selection(self):
        selects = [c for c, _ in self.proj["statements"] if "SELECTS" in c]
        self.assertEqual(len(selects), 1)
        # every alert contributes exactly one SELECTS row
        rows = [p for c, p in self.proj["statements"] if "SELECTS" in c][0]["rows"]
        self.assertEqual(len(rows), sum(len(_alerts_of(sc)) for sc in SCENARIOS.values()))
        self.assertTrue(all(r["pid"] in EFFECTIVE for r in rows))


class TestFallbackAnalytics(unittest.TestCase):
    def test_hotspots_top_is_valid_accounts(self):
        h = fallback.hotspots_with_clusters(5)
        self.assertEqual(h["mode"], "sqlite")
        self.assertEqual(h["techniques"][0]["id"], "T1078")
        self.assertGreaterEqual(h["techniques"][0]["scenarios"], 4)

    def test_blindspots_after_materialization(self):
        b = fallback.blindspots("enterprise")
        # all 18 tactics are covered once the proposed slate is materialized
        self.assertEqual(b["tactics"], [])
        self.assertGreater(b["techniques"]["zero"], 0)
        keys = set(b["techniques"]["by_tactic"])
        self.assertTrue(keys & ALL_TACTICS)

    def test_blindspots_scope_split_mobile(self):
        b = fallback.blindspots("mobile")
        self.assertTrue(all(r["scope"] == "mobile" for r in b["tactics"]))

    def test_coverage_vector(self):
        c = fallback.coverage_vector("ransomware_tuesday")
        self.assertIn("Credential Access", c["tactics"])
        self.assertGreater(c["alerts"], 0)
        self.assertIn("ransomware", c["playbooks"])


@unittest.skipUnless(os.environ.get("BLUESHIFT_GRAPH_TEST") == "1",
                     "set BLUESHIFT_GRAPH_TEST=1 to run the live Neo4j integration test")
class TestNeo4jIntegration(unittest.TestCase):
    def test_rebuild_idempotent_live(self):
        from app import graph
        st = graph.store()
        if not st.available:
            self.skipTest("neo4j down")
        r1 = graph.rebuild()
        r2 = graph.rebuild()
        self.assertEqual(r1["stats"], r2["stats"])
        self.assertEqual(r1["graph_version"], r2["graph_version"])
        c = st.counts()
        self.assertEqual(c["scenario"], len(SCENARIOS))
        self.assertEqual(c["technique"], len(mitre.TECHNIQUES))
        self.assertGreater(c["edges.contains"], 0)
        self.assertGreater(c["edges.uses"], 0)
        self.assertGreater(c["edges.maps_to"], 0)


class TestAPI(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        from fastapi.testclient import TestClient
        from app.server import app
        cls.client = TestClient(app)

    def test_status(self):
        d = self.client.get("/api/graph/status").json()
        self.assertIn(d["mode"], ("neo4j", "sqlite", "off"))
        self.assertIn("uri", d)

    def test_hotspots_shape(self):
        d = self.client.get("/api/graph/hotspots?limit=5").json()
        for key in ("techniques", "tactics", "playbooks", "clusters", "mode"):
            self.assertIn(key, d)
        self.assertTrue(d["techniques"])

    def test_blindspots_shape_and_scope_validation(self):
        d = self.client.get("/api/graph/blindspots?scope=enterprise").json()
        for key in ("tactics", "techniques", "playbooks", "orphan_kb", "outcome_skew", "mode"):
            self.assertIn(key, d)
        self.assertEqual(self.client.get("/api/graph/blindspots?scope=nope").status_code, 422)

    def test_coverage_and_404(self):
        d = self.client.get("/api/graph/coverage?scenario_id=ransomware_tuesday").json()
        self.assertEqual(d["scenario"], "ransomware_tuesday")
        self.assertEqual(self.client.get("/api/graph/coverage?scenario_id=nope").status_code, 404)

    def test_proposals_contract(self):
        d = self.client.get("/api/graph/proposals").json()
        props = d["proposals"]
        self.assertGreaterEqual(len(props), 35)
        ids = [p["proposal_id"] for p in props]
        self.assertEqual(len(set(ids)), len(ids))
        for p in props:
            self.assertIn(p["status"], ("draft", "accepted", "rejected"))
            self.assertTrue(p["target_tactics"])
            self.assertTrue(p["seed_techniques"])
            self.assertIn("orx", p)


if __name__ == "__main__":
    unittest.main()