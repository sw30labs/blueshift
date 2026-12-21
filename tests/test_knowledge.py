"""Knowledge base regression tests (no LLM calls)."""
import os
import sys
import tempfile
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

from app import mitre  # noqa: E402
from app.core.engine import Engine  # noqa: E402
from app.core.schemas import KnowledgeFile  # noqa: E402
from app.knowledge import NOTES, VERSION, kb  # noqa: E402


class KnowledgeBaseTests(unittest.TestCase):
    def setUp(self):
        fd, self.db = tempfile.mkstemp(suffix=".db")
        os.close(fd)
        os.remove(self.db)
        self.old_db = kb.DB_PATH
        kb.DB_PATH = self.db

    def tearDown(self):
        kb.DB_PATH = self.old_db
        for p in (self.db, self.db + "-wal", self.db + "-shm"):
            try:
                os.remove(p)
            except OSError:
                pass

    def test_notes_contract(self):
        self.assertEqual(len(NOTES), 10)
        ids = [n["id"] for n in NOTES]
        self.assertEqual(len(ids), len(set(ids)))
        for n in NOTES:
            self.assertEqual(mitre.validate_ids(n.get("mitre") or []), [], n["id"])
            self.assertTrue(n["summary"])
        with self.assertRaises(Exception):
            KnowledgeFile.model_validate({"version": "1.0", "notes": [{
                "id": "BAD", "title": "x", "summary": "too short"}]})

    def test_seed_and_search(self):
        kb.bootstrap(path=self.db)
        st = kb.stats(path=self.db)
        self.assertEqual(st["notes"], 10)
        self.assertEqual(st["verified"], 10)
        self.assertEqual(st["cases"], 0)
        top = kb.search("isolate host ransomware", path=self.db, limit=3)
        self.assertEqual(top[0]["id"], "NOTE-RANSOM-ISOLATE")
        self.assertEqual(top[0]["status"], "verified")
        cloud = kb.search("", playbook_id="cloud_key_leak", path=self.db, limit=10)
        self.assertTrue(cloud)
        self.assertTrue(all(e["playbook_id"] == "cloud_key_leak" for e in cloud))
        mitre_hits = kb.search("", mitre_id="T1486", path=self.db, limit=10)
        self.assertTrue(any(e["id"] == "NOTE-RANSOM-ISOLATE" for e in mitre_hits))
        empty = kb.search("zzzznotfound", path=self.db)
        self.assertEqual(empty, [])

    def test_ingest_case_status_and_approval_history(self):
        kb.bootstrap(path=self.db)
        record = {
            "run_id": "run-test-1", "scenario_id": "ransomware_tuesday", "scenario_name": "Ransomware staging",
            "company": "Northwind Freight", "runbook_version": "2.0", "mitre_version": mitre.VERSION,
            "report": {"recommendations": ["Page on-call for credential dumping on finance endpoints."]},
            "cases": [{
                "id": "CASE-9999", "title": "Credential dumping on finance workstation", "status": "closed",
                "severity": "critical", "entity_type": "host", "attack_type": "Credential dumping",
                "ground_truth": "true_positive", "outcome": "true_positive", "triage_correct": True,
                "arrival": 480, "closed": 520, "sla_state": "met", "playbook_id": "ransomware",
                "mitre": [{"id": "T1003.001", "name": "LSASS Memory"}],
                "related_iocs": [{"ioc": "185.220.101.47"}],
                "summary": "Attacker dumped LSASS and staged ransomware; host isolated and credentials reset.",
                "lessons": "Isolate first, then reset credentials and remove persistence.",
                "actions": [{"action": "isolate_host", "target": "FIN-WS-14", "result": "Host FIN-WS-14 isolated"}],
                "deviations": [], "approval": {"status": "approved", "by": "Human Reviewer", "rationale": "contain"},
            }],
        }
        self.assertEqual(kb.ingest_run(record, path=self.db), 1)
        self.assertEqual(kb.ingest_run(record, path=self.db), 0)  # idempotent
        entry = kb.get_entry("KB-run-test-1-CASE-9999", path=self.db)
        self.assertIsNotNone(entry)
        self.assertEqual(entry["status"], "draft")
        self.assertEqual(entry["mitre"], ["T1003.001"])
        self.assertEqual(entry["primary_action"], "isolate_host")
        hits = kb.search("credential dumping LSASS", path=self.db, limit=5)
        self.assertTrue(any(h["id"] == "KB-run-test-1-CASE-9999" for h in hits))
        # verified notes outrank draft cases
        self.assertEqual(hits[0]["status"], "verified")
        hist = kb.approval_history("isolate_host", "ransomware", path=self.db)
        self.assertEqual(hist["approved"], 1)
        self.assertEqual(hist["total"], 1)
        ok, _ = kb.set_status("KB-run-test-1-CASE-9999", "deprecated", path=self.db)
        self.assertTrue(ok)
        self.assertFalse(any(h["id"] == "KB-run-test-1-CASE-9999" for h in kb.search("credential dumping", path=self.db, limit=10)))
        self.assertTrue(any(h["id"] == "KB-run-test-1-CASE-9999" for h in kb.search("credential dumping", status="deprecated", path=self.db, limit=10)))
        ok, _ = kb.set_status("KB-run-test-1-CASE-9999", "verified", path=self.db)
        self.assertTrue(ok)

    def test_mis_triaged_draft_excluded_from_agent_retrieval(self):
        kb.bootstrap(path=self.db)
        record = {
            "run_id": "run-bad-1", "scenario_id": "bec_monday", "scenario_name": "BEC", "company": "Halcyon",
            "runbook_version": "2.0", "mitre_version": mitre.VERSION, "report": {},
            "cases": [{
                "id": "CASE-8114", "title": "HTML invoice flagged by sandbox", "status": "closed",
                "severity": "medium", "entity_type": "mailbox", "attack_type": "Lookalike invoice",
                "ground_truth": "false_positive", "outcome": "true_positive", "triage_correct": False,
                "arrival": 480, "closed": 500, "sla_state": "met", "playbook_id": "bec_phishing",
                "mitre": [{"id": "T1566"}], "related_iocs": [], "summary": "Wrongly treated allowlisted vendor as a lookalike.",
                "lessons": "Vendor domain was allowlisted.", "actions": [{"action": "quarantine_email", "target": "m.doyle", "result": "quarantined"}],
                "deviations": [], "approval": {"status": "auto", "by": "Runbook policy", "rationale": ""},
            }],
        }
        kb.ingest_run(record, path=self.db)
        bad_id = "KB-run-bad-1-CASE-8114"
        self.assertIsNotNone(kb.get_entry(bad_id, path=self.db))
        e = Engine()
        e.arrive_due()
        e.advance(20)
        e.arrive_due()
        c = next(x for x in e.cases if x["id"] == "CASE-7302")
        brief = e._case_brief(c)
        self.assertNotIn(bad_id, brief)
        self.assertIn("NOTE-BEC-QUARANTINE", brief)
        tool = next(t for t in e._triage_tools(c) if t.name == "search_knowledge")
        out = tool.invoke({"query": "invoice lookalike allowlist"})
        self.assertNotIn(bad_id, out)

    def test_denied_approval_history_and_auto_exclusion(self):
        kb.bootstrap(path=self.db)
        base = {"scenario_id": "bec_monday", "scenario_name": "BEC", "company": "Halcyon",
                "runbook_version": "2.0", "mitre_version": mitre.VERSION, "report": {}}
        case = {
            "id": "CASE-8112", "title": "Forwarding rule", "status": "closed", "severity": "critical",
            "entity_type": "mailbox", "attack_type": "BEC persistence", "ground_truth": "true_positive",
            "outcome": "containment_denied", "triage_correct": True, "arrival": 480, "closed": 500,
            "sla_state": "met", "playbook_id": "bec_phishing", "mitre": [{"id": "T1114.003"}],
            "related_iocs": [], "summary": "Denied.", "lessons": "Escalate.",
            "actions": [], "deviations": [], "requested_action": "quarantine_email",
            "approval": {"status": "denied", "by": "Human Reviewer", "rationale": "business owner needs it",
                         "mode": "human"},
        }
        kb.ingest_run({**base, "run_id": "run-denied-1", "approval_mode": "human", "cases": [case]}, path=self.db)
        entry = kb.get_entry("KB-run-denied-1-CASE-8112", path=self.db)
        self.assertEqual(entry["primary_action"], "quarantine_email")
        self.assertIn("quarantine_email", entry["do_not_do"][0])
        hist = kb.approval_history("quarantine_email", "bec_phishing", path=self.db)
        self.assertEqual(hist["denied"], 1)
        auto_case = {**case, "id": "CASE-8113",
                     "approval": {"status": "approved", "by": "Auto-approval (advisor policy)",
                                  "rationale": "ok", "mode": "auto"}}
        kb.ingest_run({**base, "run_id": "run-auto-1", "approval_mode": "auto", "cases": [auto_case]}, path=self.db)
        hist2 = kb.approval_history("quarantine_email", "bec_phishing", path=self.db)
        self.assertEqual(hist2["approved"], 0)
        self.assertEqual(hist2["denied"], 1)

    def test_engine_integration(self):
        kb.bootstrap(path=self.db)
        e = Engine()
        e.arrive_due()
        c = e.cases[0]
        brief = e._case_brief(c)
        self.assertIn("FIELD NOTES", brief)
        self.assertIn("NOTE-", brief)
        tools = e._triage_tools(c)
        self.assertIn("search_knowledge", [t.name for t in tools])
        tool = next(t for t in tools if t.name == "search_knowledge")
        out = tool.invoke({"query": "isolate host ransomware"})
        self.assertIn("NOTE-RANSOM-ISOLATE", out)
        intel = next(t for t in tools if t.name == "threat_intel")
        self.assertIn('"verdict": "unknown"', intel.invoke({"indicator": "   "}))
        for role in ("L1", "L2", "IR", "MGR"):
            self.assertTrue(e._authorize_tool(c, role, "search_knowledge", {})[0], role)
        self.assertIn("kb", e.snapshot())
        self.assertGreaterEqual(e.snapshot()["kb"]["total"], 10)
        e._close_case(c, "true_positive", "Test")
        self.assertTrue(c.get("kb_refs"))
        self.assertTrue(e.public_case(c)["kb_refs"])


if __name__ == "__main__":
    unittest.main()
