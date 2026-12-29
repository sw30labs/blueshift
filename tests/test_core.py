"""Regression tests for BLUESHIFT core contracts (stdlib unittest, no LLM calls)."""
import os
import sys
import tempfile
import time
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

from app import mitre  # noqa: E402
from app.core import store  # noqa: E402
from app.core.engine import Engine  # noqa: E402
from app.prompts import ROLE_PROMPTS, report_prompt, task_prompt  # noqa: E402
from app.runbooks import (  # noqa: E402
    EFFECTIVE, PLAYBOOKS, RUNBOOK, allowed_actions_for, approval_required,
    check_action_allowed, effective_playbook, playbook_brief, role_allows,
    select_playbook, validate_stage,
)
from app.scenarios import SCENARIOS  # noqa: E402
from app.core.schemas import (  # noqa: E402
    Alert, ApprovalRequest, EvalThresholds, LLMReportOutput, RunbookFile, ScenariosFile,
)


class TestMitre(unittest.TestCase):
    def test_catalog_v20(self):
        self.assertTrue(mitre.VERSION.startswith("20"), mitre.VERSION)
        self.assertGreater(len(mitre.TECHNIQUES), 700)
        self.assertEqual(mitre.SOURCES["enterprise"]["version"], mitre.VERSION)
        self.assertEqual(mitre.SOURCES["mobile"]["version"], mitre.VERSION)

    def test_enterprise_and_mobile_lookup(self):
        t = mitre.get("T1003.001")
        self.assertEqual(t["name"], "LSASS Memory")
        self.assertEqual(t["source"], "enterprise")
        self.assertTrue(t["is_subtechnique"])
        m = mitre.get("T1660")
        self.assertEqual(m["source"], "mobile")
        self.assertIn("Phishing", m["name"])
        self.assertEqual((mitre.get("mobile:T1660") or {}).get("id"), "T1660")
        self.assertEqual((mitre.get("enterprise:T1003.001") or {}).get("name"), "LSASS Memory")

    def test_scenarios_use_valid_mitre(self):
        ids = set()
        for sc in SCENARIOS.values():
            for a in sc["alerts"]:
                ids.update(a["mitre"])
                self.assertEqual(mitre.validate_ids(a["mitre"]), [], a["id"])
            for info in sc["iocs"].values():
                ids.update(info["mitre"])
                self.assertEqual(mitre.validate_ids(info["mitre"]), [])
        self.assertIn("T1003.001", ids)
        self.assertTrue(any(mitre.get(i)["source"] == "mobile" for i in ids))


# 4 authored + 35 ADR-0009 coverage proposals. These stay loaded after later promotions.
ORIGINAL_SCENARIO_IDS = (
    "ransomware_tuesday", "bec_monday", "insider_exfil", "cloud_key_leak",
    "third_party_vendor_breach", "ransomware_ot_pipeline", "ddos_blackfriday",
    "regulatory_enforcement_drift", "conduct_offchannel_comms", "data_breach_privacy",
    "supply_chain_build_pipeline", "wires_fraud_payment_run", "mobile_byod_app_fleet",
    "mobile_field_android", "mobile_field_ops_network", "mobile_residual_sweep",
    "collection_surveillance_week", "c2_proxy_tunnel", "c2_odd_channels",
    "kerberos_token_theft", "dumping_bruteforce", "defense_impairment_blindfold",
    "discovery_endpoint_sweep", "discovery_infra_cloud", "containers_serverless_exec",
    "scripting_services_exec", "agentic_ai_workspace", "exfil_channels",
    "impact_destruction_day", "front_door_week", "lateral_movement_chain",
    "persistence_autostart_boot", "persistence_services_accounts_cloud",
    "privesc_escalation", "recon_phase", "resource_dev_infrastructure",
    "stealth_proxy_execution", "stealth_hide_masquerade", "stealth_injection_tokens",
)
PROMOTED_SCENARIO_IDS = (
    "T-SHARED-APP-PLATFORM-CONSOLE-LOG-EXPOSURE",
    "T-MOBILE-APP-TOKEN-REPLAY-VENDOR-LOGS",
    "T-MSP-INTEGRATION-API-KEY-EXPOSURE",
    "T-MSP-ONPREM-AGENT-SQL-ABUSE",
    "T-DOC-PASSWORD-VAULT-BULK-REVEAL",
    "T-HELPDESK-VISHING-SSO-TAKEOVER",
    "T-SAAS-BULK-EXFIL-DATA-EXTORTION",
    "T-EXTORTION-BTC-CROSSCHAIN-LAUNDERING",
    "T-PSA-ANON-API-SQL-ADMINKEY",
    "T-PSA-TEMPLATE-RENDERER-TO-SYSTEM",
    "T-PSA-STORED-SECRET-DOWNSTREAM",
    "T-MDM-CLOUD-EOL-COMPONENT-TENANT-BACKUP-THEFT",
    "T-MDM-APPLE-ENROLLMENT-CERT-ROTATION-GAP",
    "T-MDM-DIRECTORY-WIFI-VPN-SECRET-EXPOSURE",
    "T-AUTOMATION-REGISTRY-IMPORT-WORKER-RCE",
    "T-AUTOMATION-REGISTRY-PUBLIC-LOG-DB-SECRETS",
    "T-AUTOMATION-REGISTRY-PINNED-RELEASE-MIRROR",
    "T-AUTOMATION-REGISTRY-GITHUB-OAUTH-REVOCATION",
    "T-CBS-SFMS-RTGS-SETTLEMENT-FRAUD",
    "T-MULE-HANDLER-ACCOUNT-ROTATION",
    "T-CASH-TO-CRYPTO-CROSSBORDER",
)


class TestScenariosAndPlaybooks(unittest.TestCase):
    def test_scenario_contract(self):
        # 4 authored + 35 coverage proposals + 21 promoted threat-intel drafts
        self.assertEqual(len(ORIGINAL_SCENARIO_IDS), 39)
        self.assertEqual(len(PROMOTED_SCENARIO_IDS), 21)
        self.assertEqual(len(SCENARIOS), 60)
        for sid in ORIGINAL_SCENARIO_IDS + PROMOTED_SCENARIO_IDS:
            self.assertIn(sid, SCENARIOS)
        for sc in SCENARIOS.values():
            self.assertGreater(len(sc["alerts"]), 0)
            self.assertIn("critical", sc["sla"])
        # CRITICAL is unused by the original slate; the engine keeps the label as authored
        critical = [sid for sid in PROMOTED_SCENARIO_IDS if SCENARIOS[sid]["threat_level"] == "CRITICAL"]
        self.assertGreaterEqual(len(critical), 1)
        engine = Engine()
        engine.reset(critical[0], emit=False)
        self.assertEqual(engine.scenario_id, critical[0])
        self.assertEqual(engine.scenario["threat_level"], "CRITICAL")
        self.assertEqual(len(engine._pending), len(SCENARIOS[critical[0]]["alerts"]))

    def test_playbook_selection(self):
        expected = {
            "ALT-7301": "ransomware", "ALT-7303": "ransomware", "ALT-7304": "ransomware",
            "ALT-7302": "bec_phishing",
            "ALT-8110": "bec_phishing", "ALT-8111": "bec_phishing", "ALT-8112": "bec_phishing",
            "ALT-9201": "insider_exfil", "ALT-9202": "insider_exfil", "ALT-9204": "insider_exfil",
            "ALT-5301": "cloud_key_leak", "ALT-5302": "cloud_key_leak", "ALT-5303": "cloud_key_leak",
            "ALT-5304": "cloud_key_leak",
        }
        by_id = {a["id"]: a for sc in SCENARIOS.values() for a in sc["alerts"]}
        for aid, pid in expected.items():
            self.assertEqual(select_playbook(by_id[aid]), pid, aid)
        # mobile ATT&CK used in the BEC scenario
        self.assertTrue(any(mitre.get(t)["source"] == "mobile" for t in by_id["ALT-8110"]["mitre"]))
        self.assertTrue(any(mitre.get(t)["source"] == "mobile" for t in by_id["ALT-8111"]["mitre"]))

    def test_playbook_allowed_actions_and_approval(self):
        self.assertEqual(set(allowed_actions_for("ransomware")), {"isolate_host", "block_ip", "disable_user", "reset_credentials"})
        self.assertIn("quarantine_email", allowed_actions_for("bec_phishing"))
        self.assertIn("rotate_access_key", allowed_actions_for("cloud_key_leak"))
        self.assertTrue(approval_required("critical", "isolate_host", "ransomware"))
        self.assertFalse(approval_required("high", "block_ip", "ransomware"))
        self.assertFalse(approval_required("low", "isolate_host", "ransomware"))
        self.assertTrue(approval_required("high", "quarantine_email", "bec_phishing"))

    def test_playbook_brief(self):
        alert = next(a for a in SCENARIOS["ransomware_tuesday"]["alerts"] if a["id"] == "ALT-7301")
        brief = playbook_brief(dict(alert, playbook_id="ransomware", entity_type="host"))
        self.assertIn("PLAYBOOK: Ransomware", brief)
        self.assertIn("search_siem", brief)
        self.assertIn("isolate_host", brief)


class TestRunbookValidation(unittest.TestCase):
    def _case(self, **kw):
        base = {"severity": "critical", "entity_type": "host", "approval": None,
                "_requested": {"action": "isolate_host"}, "playbook_id": "ransomware"}
        base.update(kw)
        return base

    def _entry(self, stage, phase, tools, start=480, end=485, role="L1"):
        return {"stage": stage, "phase": phase, "start": start, "end": end, "role": role,
                "tools": [{"name": n, "args": a} for n, a in tools]}

    def test_triage_pass_and_fail(self):
        ok = validate_stage(self._case(), "triage", None, self._entry("triage", None, [
            ("lookup_asset", {}), ("search_siem", {}), ("threat_intel", {}), ("escalate_to_l2", {})]))
        self.assertTrue(ok["passed"], ok["deviations"])
        bad = validate_stage(self._case(), "triage", None, self._entry("triage", None, [
            ("search_siem", {}), ("threat_intel", {}), ("escalate_to_l2", {})]))
        self.assertFalse(bad["passed"])
        self.assertIn("Missing required check: lookup_asset", bad["deviations"])
        rogue = validate_stage(self._case(), "triage", None, self._entry("triage", None, [
            ("lookup_asset", {}), ("search_siem", {}), ("threat_intel", {}),
            ("write_file", {}), ("escalate_to_l2", {})]))
        self.assertTrue(any("allowlist" in d for d in rogue["deviations"]))

    def test_approval_policy_and_actions(self):
        bad = validate_stage(self._case(approval=None), "containment", "execute",
                             self._entry("containment", "execute", [("isolate_host", {})], role="IR"))
        self.assertFalse(bad["passed"])
        self.assertTrue(any("without required approval" in d for d in bad["deviations"]))
        good = validate_stage(self._case(approval={"status": "approved"}), "containment", "execute",
                              self._entry("containment", "execute", [("isolate_host", {})], role="IR"))
        self.assertTrue(good["passed"], good["deviations"])
        wrong_action = validate_stage(self._case(approval={"status": "approved"}), "containment", "execute",
                                      self._entry("containment", "execute", [("quarantine_email", {})], role="IR"))
        self.assertFalse(wrong_action["passed"])
        self.assertTrue(any("not allowed by playbook" in d for d in wrong_action["deviations"]))

    def test_approval_stage_requires_advice(self):
        ok = validate_stage(self._case(), "containment", "approval",
                            self._entry("containment", "approval", [("advise_on_containment", {})], role="MGR"))
        self.assertTrue(ok["passed"], ok["deviations"])
        missing = validate_stage(self._case(), "containment", "approval",
                                 self._entry("containment", "approval", [], role="MGR"))
        self.assertFalse(missing["passed"])

    def test_recovery_and_review_fields(self):
        rec = validate_stage(self._case(), "recovery", None,
                             self._entry("recovery", None, [("restore_service", {}), ("verify_health", {})], role="IR"))
        self.assertTrue(rec["passed"], rec["deviations"])
        missing = validate_stage(self._case(), "recovery", None,
                                 self._entry("recovery", None, [("restore_service", {})], role="IR"))
        self.assertFalse(missing["passed"])
        review = validate_stage(self._case(), "review", None,
                                self._entry("review", None, [("close_case", {"summary": "s", "lessons": ""})], role="MGR"))
        self.assertFalse(review["passed"])
        self.assertTrue(any("lessons" in d for d in review["deviations"]))

    def test_authorization_helpers(self):
        case = self._case()
        self.assertTrue(role_allows("L1", "lookup_asset"))
        self.assertFalse(role_allows("L1", "write_file"))
        self.assertFalse(role_allows("L1", "recommend_containment"))
        ok, msg = check_action_allowed(case, "quarantine_email")
        self.assertFalse(ok)
        self.assertIn("not allowed", msg)
        ok, _ = check_action_allowed(case, "isolate_host")
        self.assertTrue(ok)

    def test_engine_guard_and_snapshot(self):
        e = Engine()
        e.arrive_due()
        c = e.cases[0]
        self.assertTrue(e._authorize_tool(c, "L1", "lookup_asset", {})[0])
        self.assertFalse(e._authorize_tool(c, "L1", "write_file", {})[0])
        self.assertFalse(e._authorize_tool(c, "L2", "recommend_containment", {"action": "quarantine_email"})[0])
        self.assertTrue(e._authorize_tool(c, "L2", "recommend_containment", {"action": "isolate_host"})[0])
        snap = e.snapshot()
        self.assertEqual(snap["runbook"]["version"], RUNBOOK["version"])
        self.assertEqual(snap["mitre"]["version"], mitre.VERSION)
        self.assertIn("playbooks", snap["runbook"])


class TestSchemas(unittest.TestCase):
    def test_invalid_scenario_rejected(self):
        raw = {"shift": {"start_min": 480, "end_min": 960, "sla_default": {"critical": 45}},
               "scenarios": {"x": {"id": "x", "name": "X", "company": "C", "sla": {"critical": 45, "high": 90, "medium": 180, "low": 300},
                                   "alerts": [{"id": "ALT-1", "title": "t", "source": "s", "severity": "bogus",
                                               "entity": "e", "signal": "sig", "ground_truth": "true_positive",
                                               "attack_type": "a"}]}}}
        with self.assertRaises(Exception):
            ScenariosFile.model_validate(raw)

    def test_approval_and_llm_output(self):
        a = ApprovalRequest(case_id="CASE-1", decision="denied", rationale="no", approver="Human")
        self.assertEqual(a.decision, "denied")
        with self.assertRaises(Exception):
            ApprovalRequest(case_id="CASE-1", decision="maybe")
        r = LLMReportOutput.model_validate({"executive_summary": "s", "findings": ["f"], "recommendations": ["r"]})
        self.assertEqual(r.findings, ["f"])
        with self.assertRaises(Exception):
            LLMReportOutput.model_validate({"executive_summary": "s"})

    def test_prompt_templates(self):
        self.assertIn("Aisha Rahman", ROLE_PROMPTS["L1"])
        self.assertIn("[TASK]", task_prompt("triage"))
        p = report_prompt(company="C", profile="P", scenario_name="S", brief="B", metrics_json="{}", cases_text="X")
        self.assertNotIn("$company", p)
        self.assertIn("Company: C", p)

    def test_eval_thresholds(self):
        t = EvalThresholds(min_sla_attainment=50, max_runbook_deviations=2)
        self.assertEqual(t.max_runbook_deviations, 2)
        with self.assertRaises(Exception):
            EvalThresholds(unknown_field=1)

    def test_alert_id_rejects_unsafe_chars(self):
        base = {"title": "t", "source": "s", "severity": "high", "entity": "e", "signal": "sig",
                "ground_truth": "true_positive", "attack_type": "a"}
        Alert(id="ALT-7301", **base)
        for bad in ("CASE-1", "ALT-1');alert(1);//", "ALT-1 2"):
            with self.assertRaises(Exception):
                Alert(id=bad, **base)

    def test_runbook_rejects_unknown_action(self):
        raw = {"name": "R", "version": "1",
               "roles": {"L1": {"title": "L1", "allowed_tools": ["lookup_asset"]}},
               "defaults": {"approval": {"approver": "L1", "disruptive_actions": [], "require_for_severities": []},
                            "allowed_actions": ["launch_missiles"],
                            "stages": {"triage": {"owner": "L1"}}},
               "default_playbook": "default",
               "playbooks": {"default": {"name": "Default"}}}
        with self.assertRaises(Exception):
            RunbookFile.model_validate(raw)


class TestStore(unittest.TestCase):
    def test_save_list_get_delete(self):
        fd, path = tempfile.mkstemp(suffix=".db")
        os.close(fd)
        try:
            e = Engine()
            rec = {"run_id": "t-1", "created_at": time.time(), "kind": "eval", "status": "done",
                   "scenario_id": "cloud_key_leak", "scenario_name": "Test scenario", "company": "Cinder Labs",
                   "model": "m", "runbook_version": "2.0", "mitre_version": mitre.VERSION,
                   "approval_mode": "auto", "clock_end": 600, "wall_seconds": 12.5,
                   "metrics": e.metrics(), "report": None, "cases": [], "feed": []}
            store.save_run(rec, path=path)
            runs = store.list_runs(limit=5, path=path)
            self.assertEqual(len(runs), 1)
            self.assertEqual(runs[0]["run_id"], "t-1")
            got = store.get_run("t-1", path=path)
            self.assertEqual(got["scenario_name"], "Test scenario")
            self.assertTrue(store.delete_run("t-1", path=path))
            self.assertIsNone(store.get_run("t-1", path=path))
        finally:
            try:
                os.remove(path)
            except OSError:
                pass

    def test_kb_uses_same_default_db(self):
        from app.knowledge import kb
        self.assertEqual(os.path.abspath(kb.DEFAULT_DB), os.path.abspath(store.DEFAULT_DB))


if __name__ == "__main__":
    unittest.main()
