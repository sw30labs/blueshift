"""Optional Langfuse tracing tests (no LLM or Langfuse server calls)."""
import os
import sys
import unittest
from unittest import mock

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

from app.core import tracing  # noqa: E402
from app.core.engine import Engine  # noqa: E402
from langchain_core.runnables.config import var_child_runnable_config  # noqa: E402

KEYS = ("LANGFUSE_PUBLIC_KEY", "LANGFUSE_SECRET_KEY", "LANGFUSE_BASE_URL",
        "LANGFUSE_HOST", "LANGFUSE_TRACING_ENABLED")
FULL = {
    "LANGFUSE_PUBLIC_KEY": "pk-lf-test",
    "LANGFUSE_SECRET_KEY": "sk-lf-test",
    "LANGFUSE_BASE_URL": "http://localhost:3100",
}


class FakeHandler:
    def __init__(self, public_key=None):
        self.public_key = public_key


class TestTracing(unittest.TestCase):
    def setUp(self):
        env = {k: v for k, v in os.environ.items() if k not in KEYS}
        patcher = mock.patch.dict(os.environ, env, clear=True)
        patcher.start()
        self.addCleanup(patcher.stop)
        self.engine = Engine()
        alert = self.engine.scenario["alerts"][0]
        self.case = self.engine._new_case(dict(alert, arrival=0))

    def enabled(self, values):
        os.environ.update(values)
        stack = [
            mock.patch.object(tracing, "_client", mock.Mock()),
            mock.patch.object(tracing, "_handler_cls", FakeHandler),
        ]
        for p in stack:
            p.start()
            self.addCleanup(p.stop)
        settings = tracing._settings()
        p = mock.patch.object(tracing, "_client_settings", settings)
        p.start()
        self.addCleanup(p.stop)

    def test_disabled_without_complete_configuration(self):
        expected = {"configurable": {"thread_id": f"run-0-{self.case['id']}"}, "recursion_limit": 80}
        self.assertEqual(self.engine._graph_config(self.case, 0), expected)
        for missing in FULL:
            partial = {k: v for k, v in FULL.items() if k != missing}
            with mock.patch.dict(os.environ, partial):
                self.assertIsNone(tracing._settings())
                self.assertEqual(self.engine._graph_config(self.case, 0), expected)

    def test_host_alias_and_explicit_disable(self):
        values = dict(FULL)
        values["LANGFUSE_HOST"] = values.pop("LANGFUSE_BASE_URL")
        os.environ.update(values)
        self.assertEqual(tracing._settings()[2], "http://localhost:3100")
        os.environ["LANGFUSE_TRACING_ENABLED"] = "false"
        self.assertIsNone(tracing._settings())

    def test_enabled_adds_handler_and_metadata(self):
        self.enabled(FULL)
        self.engine.run_id = "run-test"
        cfg = self.engine._graph_config(self.case, 0)
        self.assertEqual(len(cfg["callbacks"]), 1)
        meta = cfg["metadata"]
        self.assertEqual(meta["langfuse_session_id"], "run-test")
        self.assertEqual(meta["blueshift_run_id"], "run-test")
        self.assertEqual(meta["scenario_id"], self.engine.scenario_id)
        self.assertEqual(meta["case_id"], self.case["id"])
        self.assertIn(f"scenario:{self.engine.scenario_id}", meta["langfuse_tags"])

    def test_nested_agent_inherits_parent_trace(self):
        self.enabled(FULL)
        cfg = self.engine._graph_config(self.case, 0)
        token = var_child_runnable_config.set(cfg)
        try:
            nested = self.engine._traced({"recursion_limit": 30}, "blueshift-agent-L1", {"agent_role": "L1"})
        finally:
            var_child_runnable_config.reset(token)
        self.assertNotIn("callbacks", nested)
        self.assertEqual(nested["metadata"]["agent_role"], "L1")
        standalone = self.engine._traced({"recursion_limit": 30}, "blueshift-agent-L1", {})
        self.assertEqual(len(standalone["callbacks"]), 1)

    def test_non_persisted_run_gets_stable_session(self):
        self.enabled(FULL)
        first = self.engine._graph_config(self.case, 0)["metadata"]["langfuse_session_id"]
        second = self.engine._graph_config(self.case, 0)["metadata"]["langfuse_session_id"]
        self.assertTrue(first)
        self.assertEqual(first, second)
        self.assertIsNone(self.engine.run_id)

    def test_initialization_failure_is_a_noop(self):
        os.environ.update(FULL)
        with mock.patch.object(tracing, "_client", None),              mock.patch.dict(sys.modules, {"langfuse": None}),              mock.patch.object(tracing, "_warned", True):
            cfg = self.engine._graph_config(self.case, 0)
        self.assertNotIn("callbacks", cfg)
