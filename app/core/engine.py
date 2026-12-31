"""BLUESHIFT simulation engine.

A LangGraph StateGraph runs every alert through the SOC incident-handling
business process. Each process step is performed by a deepagents role agent
(L1 triage, L2 investigation, IR lead, SOC manager) with real tools that act
on the simulated SOC. A deterministic process layer owns the shift clock, SLA
clocks, queueing, approvals, handoffs and metrics.
"""
import asyncio
import json
import os
import re
import sys
import time
import uuid
from typing import Any, TypedDict

from langchain.agents.middleware import AgentMiddleware
from langchain_core.messages import ToolMessage
from langchain_core.tools import tool
from langchain_openai import ChatOpenAI
from langgraph.checkpoint.memory import MemorySaver
from langgraph.graph import END, START, StateGraph
from langgraph.types import Command, interrupt

from deepagents import create_deep_agent

from .. import mitre
from ..knowledge import kb
from . import store, tracing
from ..prompts import ROLE_PROMPTS, SUBAGENT_PROMPTS, report_prompt, task_prompt
from ..runbooks import (
    ALLOWED_ACTIONS,
    PLAYBOOKS,
    RUNBOOK,
    allowed_actions_for,
    approval_required,
    check_action_allowed,
    effective_playbook,
    playbook_brief,
    playbook_for_case,
    role_allows,
    select_playbook,
    validate_stage,
)
from ..scenarios import SCENARIOS, SHIFT_END, SHIFT_START
from .schemas import ApprovalAdvice, LLMReportOutput, Snapshot

BASE_URL = os.environ.get("BLUESHIFT_LLM_URL", "http://localhost:8000/v1")
API_KEY = os.environ.get("BLUESHIFT_LLM_KEY", "dummy")
MODEL = os.environ.get("BLUESHIFT_MODEL", "local-model")

STAGES = ["intake", "triage", "investigation", "containment", "eradication", "recovery", "review", "closed"]
STAGE_META = [
    {"id": "intake", "label": "Intake", "short": "INTAKE"},
    {"id": "triage", "label": "Triage", "short": "TRIAGE"},
    {"id": "investigation", "label": "Investigation", "short": "INVESTIGATE"},
    {"id": "containment", "label": "Containment", "short": "CONTAIN"},
    {"id": "eradication", "label": "Eradication", "short": "ERADICATE"},
    {"id": "recovery", "label": "Recovery", "short": "RECOVER"},
    {"id": "review", "label": "Review", "short": "REVIEW"},
    {"id": "closed", "label": "Closed", "short": "CLOSED"},
]
PRIORITY = {"critical": 0, "high": 1, "medium": 2, "low": 3}
SEV_ORDER = ["critical", "high", "medium", "low"]

ROLES = {
    "L1": {"id": "L1", "name": "Aisha Rahman", "title": "L1 Triage Analyst", "initials": "AR", "color": "mint"},
    "L2": {"id": "L2", "name": "Marcus Chen", "title": "L2 Investigator", "initials": "MC", "color": "blue"},
    "IR": {"id": "IR", "name": "Priya Nair", "title": "IR Lead", "initials": "PN", "color": "amber"},
    "MGR": {"id": "MGR", "name": "Dale Okafor", "title": "SOC Manager", "initials": "DO", "color": "coral"},
}

ACTION_WORDING = {
    "isolate_host": "Host {target} isolated from the network via EDR containment",
    "block_ip": "Egress blocked to {target} at firewall and DNS sinkhole",
    "disable_user": "Account {target} disabled; all active sessions revoked",
    "reset_credentials": "Credentials reset for {target}; active tokens revoked",
    "quarantine_email": "Mailbox {target} quarantined; external forwarding rules removed",
    "rotate_access_key": "Access key {target} revoked and rotated",
}
ACTION_VERB = {
    "isolate_host": "isolate host",
    "block_ip": "block indicator",
    "disable_user": "disable account",
    "reset_credentials": "reset credentials",
    "quarantine_email": "quarantine mailbox",
    "rotate_access_key": "rotate access key",
}
DISRUPTIVE_ACTIONS = set((RUNBOOK.get("approval") or {}).get("disruptive_actions") or [])


def clock_label(m: int) -> str:
    m = int(m)
    return f"{m // 60:02d}:{m % 60:02d}"


def _text(content: Any) -> str:
    if content is None:
        return ""
    if isinstance(content, str):
        return content
    if isinstance(content, list):
        parts = []
        for b in content:
            if isinstance(b, dict):
                parts.append(str(b.get("text") or b.get("content") or ""))
            else:
                parts.append(str(b))
        return " ".join(p for p in parts if p)
    return str(content)


def _extract_json(raw: str) -> dict:
    raw = raw.strip()
    if raw.startswith("```"):
        raw = re.sub(r"^```(?:json)?|```$", "", raw, flags=re.M).strip()
    try:
        return json.loads(raw)
    except Exception:
        m = re.search(r"\{.*\}", raw, flags=re.S)
        if m:
            return json.loads(m.group(0))
        raise


class RunbookGuard(AgentMiddleware):
    """Hard execution guard: blocks role/playbook violations before a tool runs.

    Rejected calls return a ToolMessage error so the agent can retry with an allowed
    tool/action; the attempt is recorded as a runbook deviation.
    """

    def __init__(self, engine: "Engine", role: str, case: dict):
        self.engine = engine
        self.role = role
        self.case = case

    def _reject(self, request) -> ToolMessage | None:
        call = request.tool_call or {}
        name = call.get("name", "")
        args = call.get("args") or {}
        ok, msg = self.engine._authorize_tool(self.case, self.role, name, args)
        if ok:
            return None
        self.engine.feed_event(self.case["id"], "SYS", "Runbook Guard", f"REJECTED {self.role} tool '{name}' — {msg}", "deviation")
        self.case.setdefault("_rejected_call_ids", []).append(call.get("id", ""))
        self.case.setdefault("deviations", []).append(
            {"stage": self.case.get("stage", "intake"), "phase": None,
             "issue": f"Rejected tool call: {name} — {msg}", "at": self.engine.clock})
        return ToolMessage(content=msg, tool_call_id=call.get("id", ""), name=name, status="error")

    def wrap_tool_call(self, request, handler):
        rejected = self._reject(request)
        if rejected is not None:
            return rejected
        return handler(request)

    async def awrap_tool_call(self, request, handler):
        rejected = self._reject(request)
        if rejected is not None:
            return rejected
        return await handler(request)


class CaseState(TypedDict):
    case_id: str
    stage: str


class Engine:
    def __init__(self):
        self.llm = ChatOpenAI(
            model=MODEL, base_url=BASE_URL, api_key=API_KEY,
            temperature=0.15, timeout=120, max_retries=2,
        )
        self.subscribers: set[asyncio.Queue] = set()
        self.task: asyncio.Task | None = None
        self.run_token = 0
        self.checkpointer = MemorySaver()
        self.pending_approval: dict | None = None
        self._approval_event: asyncio.Event | None = None
        self._approval_result: dict | None = None
        self.run_id: str | None = None
        self.kind = "shift"
        self._wall_start = time.time()
        self.reset("ransomware_tuesday", emit=False)
        self.graph = self._build_graph()

    # ------------------------------------------------------------------ state
    def reset(self, scenario_id: str = "ransomware_tuesday", emit: bool = True):
        if scenario_id not in SCENARIOS:
            scenario_id = "ransomware_tuesday"
        self.scenario_id = scenario_id
        self.scenario = SCENARIOS[scenario_id]
        self.status = "idle"
        self.clock = SHIFT_START
        self.cases: list[dict] = []
        self._pending: list[dict] = sorted(
            [dict(a, arrival=SHIFT_START + a["arrival_min"]) for a in self.scenario["alerts"]],
            key=lambda a: a["arrival"],
        )
        self.feed: list[dict] = []
        self.report: dict | None = None
        self.queue_peak = 0
        self.backlog_history: list[dict] = []
        self.agents = {
            rid: {**r, "busy": False, "current_case": None, "busy_minutes": 0, "handled": 0}
            for rid, r in ROLES.items()
        }
        self._seq = 0
        self.approval_mode = "human"
        self.pending_approval = None
        self._approval_event = None
        self._approval_result = None
        self.run_id = None
        self._trace_session = None
        self.kind = "shift"
        self.feed_event("SYS", "SYS", f"Shift A ready · {self.scenario['company']} · threat level {self.scenario['threat_level']} · "
                                     f"{len(self._pending)} alerts queued for the day", "system")
        if emit:
            self.emit_snapshot()

    def case(self, case_id: str) -> dict:
        for c in self.cases:
            if c["id"] == case_id:
                return c
        raise KeyError(case_id)

    def _queued(self) -> list[dict]:
        return [c for c in self.cases if c["status"] == "queued"]

    # ------------------------------------------------------------------ events
    def feed_event(self, case_id: str | None, role: str, actor: str, text: str, kind: str = "info"):
        self._seq += 1
        self.feed.append({
            "seq": self._seq, "clock": clock_label(self.clock), "clock_min": self.clock,
            "case_id": case_id, "role": role, "actor": actor,
            "text": text, "kind": kind,
        })
        if len(self.feed) > 240:
            self.feed = self.feed[-240:]

    def emit(self, payload: dict):
        dead = []
        for q in self.subscribers:
            if q.full():
                try:
                    q.get_nowait()
                except Exception:
                    pass
            try:
                q.put_nowait(payload)
            except Exception:
                dead.append(q)
        for q in dead:
            self.subscribers.discard(q)

    def emit_snapshot(self):
        self.emit({"type": "snapshot", "state": self.snapshot()})

    async def subscribe(self):
        q: asyncio.Queue = asyncio.Queue(maxsize=40)
        self.subscribers.add(q)
        q.put_nowait({"type": "snapshot", "state": self.snapshot()})
        try:
            while True:
                item = await q.get()
                yield f"data: {json.dumps(item)}\n\n"
        finally:
            self.subscribers.discard(q)

    # ------------------------------------------------------------------ clock / arrivals
    def _new_case(self, alert: dict) -> dict:
        num = alert["id"].split("-")[-1]
        playbook_id = select_playbook(alert)
        case = {
            "id": f"CASE-{num}", "alert_id": alert["id"], "title": alert["title"],
            "source": alert["source"], "severity": alert["severity"], "entity": alert["entity"],
            "entity_type": alert.get("entity_type", "host"), "signal": alert["signal"],
            "evidence": list(alert.get("evidence", [])), "ground_truth": alert["ground_truth"],
            "attack_type": alert["attack_type"], "recommended_action": alert.get("recommended_action"),
            "arrival": alert["arrival"], "started": None, "closed": None,
            "sla_min": self.scenario["sla"].get(alert["severity"], 180),
            "stage": "intake", "status": "queued", "owner": None, "priority": None,
            "timeline": [], "actions": [], "approval": None, "approval_advice": None, "decision": None,
            "summary": "", "lessons": "", "outcome": None, "triage_correct": None,
            "deviations": [],
            "playbook_id": playbook_id, "playbook_name": effective_playbook(playbook_id)["name"],
            "mitre": [mitre.resolve(t) for t in (alert.get("mitre") or []) if mitre.resolve(t)],
            "_triage_reason": "", "_proposed": None, "_requested": None, "_denied": False,
            "_rejected_call_ids": [],
            "_approval_start": None, "_approval_calls": [], "_approval_text": "",
        }
        return case

    def arrive_due(self):
        while self._pending and self._pending[0]["arrival"] <= self.clock:
            alert = self._pending.pop(0)
            case = self._new_case(alert)
            self.cases.append(case)
            self.feed_event(case["id"], "SYS", "Alert Queue",
                            f"{alert['severity'].upper()} · {alert['source']} — {alert['title']} ({case['entity']})",
                            "alert")
        q = len(self._queued())
        self.queue_peak = max(self.queue_peak, q)

    def advance(self, minutes: int):
        self.clock += max(0, int(minutes))
        self.arrive_due()
        self.backlog_history.append({"clock": self.clock, "backlog": len(self._queued()),
                                     "open": len([c for c in self.cases if c["status"] != "closed"])})
        if len(self.backlog_history) > 400:
            self.backlog_history = self.backlog_history[-400:]

    # ------------------------------------------------------------------ agents / tools
    def _agent_enter(self, role: str, case: dict):
        a = self.agents[role]
        a["busy"] = True
        a["current_case"] = case["id"]

    def _agent_exit(self, role: str, case: dict):
        a = self.agents[role]
        a["busy"] = False
        a["current_case"] = None

    def _record_stage(self, case: dict, stage: str, role: str, t0: int, summary: str,
                      tools: list[dict], phase: str | None = None):
        entry = {
            "stage": stage, "phase": phase, "actor": ROLES[role]["name"], "role": role,
            "start": t0, "end": self.clock, "summary": (summary or "").strip(),
            "tools": tools,
        }
        verdict = validate_stage(case, stage, phase, entry)
        if verdict:
            entry["runbook"] = verdict
            for issue in verdict["deviations"]:
                case.setdefault("deviations", []).append(
                    {"stage": stage, "phase": phase, "issue": issue, "at": self.clock})
            if verdict["deviations"]:
                self.feed_event(case["id"], "SYS", "Runbook",
                                f"DEVIATION · {stage.upper()}{'/' + phase.upper() if phase else ''} — {'; '.join(verdict['deviations'])}",
                                "deviation")
        case["timeline"].append(entry)
        self.agents[role]["busy_minutes"] += max(0, self.clock - t0)
        self.agents[role]["handled"] += 1

    def _tool_log(self, case: dict, role: str, name: str, args: dict, result: str):
        short = result if len(result) <= 170 else result[:167] + "…"
        arg_txt = ", ".join(f"{k}={v}" for k, v in args.items())
        self.feed_event(case["id"], role, ROLES[role]["name"],
                        f"{name}({arg_txt}) → {short}", "tool")
        self.emit_snapshot()

    def _case_brief(self, case: dict) -> str:
        deadline = case["arrival"] + case["sla_min"]
        ev = "\n".join(f"- {e}" for e in case["evidence"])
        mitre_txt = ""
        if case.get("mitre"):
            mitre_txt = "\nATT&CK (suspected): " + "; ".join(
                f"{t['id']} {t['name']} ({', '.join(t.get('tactics') or [])}; {t['source']})" for t in case["mitre"])
        return (
            f"COMPANY: {self.scenario['company']} — {self.scenario['profile']}\n"
            f"CASE {case['id']} · {case['severity'].upper()} · {case['source']}\n"
            f"Title: {case['title']}\nEntity: {case['entity']} ({case['entity_type']})\n"
            f"Signal: {case['signal']}\n"
            f"Arrived {clock_label(case['arrival'])} · now {clock_label(self.clock)} · "
            f"SLA {case['sla_min']}m (deadline {clock_label(deadline)})\n"
            f"Evidence:\n{ev}{mitre_txt}\n\n"
            + playbook_brief(case)
            + self._kb_brief(case)
        )

    @staticmethod
    def _kb_usable(entries: list[dict]) -> list[dict]:
        """Drop draft cases whose triage was wrong — they are anti-examples, not guidance."""
        return [e for e in entries if not (e.get("kind") == "case" and e.get("triage_correct") is False)]

    def _kb_brief(self, case: dict) -> str:
        try:
            mitre_ids = " ".join(t.get("id", "") for t in (case.get("mitre") or []))
            q = " ".join(x for x in [case.get("title", ""), case.get("signal", ""), case.get("attack_type", ""), mitre_ids] if x)
            entries = self._kb_usable(kb.search(query=q, playbook_id=case.get("playbook_id"), limit=6))[:3]
            if not entries:
                entries = self._kb_usable(kb.search(query=q, limit=6))[:3]
            if not entries:
                return "\n\nFIELD NOTES: no similar past cases yet."
            lines = ["\n\nFIELD NOTES · similar past cases and anti-patterns (cite KB ids if used):"]
            for e in entries:
                lines.append(f"- [{e['id']} · {e['status']} · {e.get('playbook_id') or 'general'}] {e['title']} — {(e.get('summary') or '')[:190]}")
                if e.get("lessons"):
                    lines.append(f"  Lesson: {str(e['lessons'][0])[:180]}")
                if e.get("do_not_do"):
                    lines.append(f"  Do not: {str(e['do_not_do'][0])[:160]}")
            return "\n".join(lines)
        except Exception:
            return ""

    def _kb_tool(self, case: dict, role: str):
        @tool
        def search_knowledge(query: str, playbook: str = "", technique: str = "", entity_type: str = "", outcome: str = "") -> str:
            """Search BLUESHIFT FIELD NOTES: verified lessons, what NOT to do, and past closed cases.
            Optional filters: playbook id, ATT&CK technique id, entity type, outcome. Returns compact JSON entries with KB ids.
            Verified notes are authoritative guidance; draft cases are unverified and may contain mistakes. Cite ids in your reasoning."""
            entries = self._kb_usable(kb.search(query=query, playbook_id=playbook or None, mitre_id=technique or None,
                                                 entity_type=entity_type or None, outcome=outcome or None, limit=6))[:3]
            compact = [{
                "id": e["id"], "status": e["status"], "kind": e["kind"], "title": e["title"],
                "playbook_id": e.get("playbook_id"), "outcome": e.get("outcome"),
                "ground_truth": e.get("ground_truth"), "triage_correct": e.get("triage_correct"),
                "summary": (e.get("summary") or "")[:220],
                "lessons": [str(x)[:200] for x in (e.get("lessons") or [])[:2]],
                "do_not_do": [str(x)[:200] for x in (e.get("do_not_do") or [])[:2]],
            } for e in entries]
            out = json.dumps({"query": query, "entries": compact})
            args = {"query": query}
            if playbook:
                args["playbook"] = playbook
            if technique:
                args["technique"] = technique
            self._tool_log(case, role, "search_knowledge", args, out)
            return out
        return search_knowledge

    def _authorize_tool(self, case: dict, role: str, name: str, args: dict) -> tuple[bool, str]:
        """Execution-layer authorization: role allowlist + playbook action allowlist."""
        if not role_allows(role, name):
            return False, f"REJECTED by runbook: role {role} is not permitted to call '{name}'."
        if name in ("recommend_containment", "request_containment"):
            action = str(args.get("action", "")).strip().lower()
            if action:
                ok, msg = check_action_allowed(case, action)
                if not ok:
                    return False, msg
        if name in ("isolate_host", "block_ip", "disable_user", "reset_credentials", "quarantine_email", "rotate_access_key"):
            ok, msg = check_action_allowed(case, name)
            if not ok:
                return False, msg
        return True, ""

    def _mitre_tool(self, case: dict, role: str):
        @tool
        def lookup_mitre(identifier: str) -> str:
            """Look up a MITRE ATT&CK v20 technique or subtechnique by ID, name, or keyword."""
            t = mitre.lookup(identifier)
            if not t:
                out = json.dumps({"error": f"No ATT&CK v{mitre.VERSION} technique found for '{identifier}'."})
            else:
                out = json.dumps({
                    "id": t["id"], "name": t["name"], "tactics": t.get("tactics") or [],
                    "source": t.get("source"), "is_subtechnique": t.get("is_subtechnique"),
                    "parent": t.get("parent"), "description": t.get("description", ""),
                    "url": t.get("url", ""),
                })
            self._tool_log(case, role, "lookup_mitre", {"identifier": identifier}, out)
            return out
        return lookup_mitre

    def _asset_tool(self, case: dict, role: str):
        @tool
        def lookup_asset(hostname: str) -> str:
            """Look up an asset's owner, criticality, OS and business services."""
            info = self.scenario["assets"].get(hostname)
            out = json.dumps(info) if info else f"No asset record for {hostname} (unmanaged or unknown)."
            self._tool_log(case, role, "lookup_asset", {"hostname": hostname}, out)
            return out
        return lookup_asset

    def _user_tool(self, case: dict, role: str):
        @tool
        def lookup_user(username: str) -> str:
            """Look up an identity's name, department, role, MFA posture and HR notes."""
            info = self.scenario["users"].get(username)
            out = json.dumps(info) if info else f"No directory record for {username}."
            self._tool_log(case, role, "lookup_user", {"username": username}, out)
            return out
        return lookup_user

    def _intel_tool(self, case: dict, role: str):
        @tool
        def threat_intel(indicator: str) -> str:
            """Check reputation and context for an IP, domain, hash, key or email indicator."""
            key = None
            ind = (indicator or "").strip().lower()
            if len(ind) >= 3:
                for k in self.scenario["iocs"]:
                    kl = k.lower()
                    if ind == kl or kl in ind or (len(ind) >= 4 and ind in kl):
                        key = k
                        break
            if key:
                out = json.dumps({"indicator": key, **self.scenario["iocs"][key]})
            else:
                out = json.dumps({"indicator": indicator, "verdict": "unknown",
                                  "note": "No reputation hits in known-bad feeds."})
            self._tool_log(case, role, "threat_intel", {"indicator": indicator}, out)
            return out
        return threat_intel

    def _siem_tool(self, case: dict, role: str):
        @tool
        def search_siem(query: str) -> str:
            """Search SIEM telemetry for this case (logs, network, identity, cloud events)."""
            lines = list(case["evidence"])
            terms = [t.lower() for t in re.findall(r"[a-zA-Z0-9_.@:-]{3,}", query or "")][:4]
            if terms:
                matched = [ln for ln in lines if any(t in ln.lower() for t in terms)]
                if matched:
                    lines = matched
            out = "\n".join(lines) + "\nNo other matching events in the last 24h."
            self._tool_log(case, role, "search_siem", {"query": query}, out.split("\n")[0] + f" … ({len(lines)} events)")
            return out
        return search_siem

    # ---- decision / action tools
    def _triage_tools(self, case: dict):
        @tool
        def escalate_to_l2(reason: str, priority: str) -> str:
            """Record the triage decision: ESCALATE this case to L2 investigation. Call exactly once."""
            p = (priority or case["severity"]).strip().lower()
            if p not in PRIORITY:
                p = case["severity"]
            case["decision"] = "escalate"
            case["priority"] = p
            case["_triage_reason"] = reason
            case["owner"] = ROLES["L2"]["name"]
            self.feed_event(case["id"], "L1", ROLES["L1"]["name"],
                            f"Decision: escalate to L2 as {p.upper()} — {reason}", "decision")
            self.emit_snapshot()
            return f"Recorded: {case['id']} escalated to L2 with priority {p}."

        @tool
        def close_as_false_positive(reason: str) -> str:
            """Record the triage decision: CLOSE this case as a false positive. Call exactly once."""
            case["decision"] = "false_positive"
            case["_triage_reason"] = reason
            self.feed_event(case["id"], "L1", ROLES["L1"]["name"],
                            f"Decision: false positive — {reason}", "decision")
            self.emit_snapshot()
            return f"Recorded: {case['id']} closed as false positive."

        return [self._asset_tool(case, "L1"), self._user_tool(case, "L1"),
                self._intel_tool(case, "L1"), self._siem_tool(case, "L1"),
                self._mitre_tool(case, "L1"), self._kb_tool(case, "L1"),
                escalate_to_l2, close_as_false_positive]

    def _l2_tools(self, case: dict):
        @tool
        def recommend_containment(action: str, target: str, rationale: str) -> str:
            """Recommend one containment action for IR to execute. Call exactly once.
            The action must be allowed by the selected playbook (see PLAYBOOK block)."""
            a = (action or "").strip().lower()
            ok, msg = check_action_allowed(case, a)
            if not ok or a not in ACTION_WORDING:
                self.feed_event(case["id"], "L2", ROLES["L2"]["name"], f"Containment recommendation rejected: {msg or a}", "deviation")
                self.emit_snapshot()
                return msg or f"REJECTED by runbook: unknown action '{a}'."
            case["_proposed"] = {"action": a, "target": target.strip(), "rationale": rationale,
                                 "by": ROLES["L2"]["name"]}
            self.feed_event(case["id"], "L2", ROLES["L2"]["name"],
                            f"Recommends containment: {ACTION_VERB[a]} {target} — {rationale}", "decision")
            self.emit_snapshot()
            return f"Recorded recommendation: {a}({target})."

        intel = self._intel_tool(case, "L2")
        subagents = [{
            "name": "threat_intel",
            "description": "Threat intel researcher. Delegate IOC reputation checks and TTP context to this subagent.",
            "system_prompt": SUBAGENT_PROMPTS["threat_intel"],
            "tools": [intel],
        }]
        return [self._asset_tool(case, "L2"), self._user_tool(case, "L2"),
                self._intel_tool(case, "L2"), self._siem_tool(case, "L2"),
                self._mitre_tool(case, "L2"), self._kb_tool(case, "L2"), recommend_containment], subagents

    def _apply_action(self, case: dict, action: str, target: str, role: str = "IR") -> str:
        action = (action or "").strip().lower()
        allowed = allowed_actions_for(case.get("playbook_id"))
        if action not in allowed or action not in ACTION_WORDING:
            allowed_known = [a for a in allowed if a in ACTION_WORDING]
            action = "block_ip" if "block_ip" in allowed_known else (allowed_known[0] if allowed_known else "block_ip")
        target = (target or case["entity"]).strip()
        wording = ACTION_WORDING[action].format(target=target)
        self.advance(2)
        rec = {"action": action, "target": target, "at": self.clock, "by": ROLES[role]["name"],
               "result": wording, "case_id": case["id"]}
        case["actions"].append(rec)
        self.feed_event(case["id"], role, ROLES[role]["name"], f"ACTION · {wording}", "action")
        self.emit_snapshot()
        return wording

    def _ir_tools(self, case: dict, mode: str):
        tools = [self._asset_tool(case, "IR"), self._user_tool(case, "IR"),
                 self._intel_tool(case, "IR"), self._siem_tool(case, "IR"),
                 self._mitre_tool(case, "IR"), self._kb_tool(case, "IR")]

        if mode == "containment":
            @tool
            def request_containment(action: str, target: str, rationale: str) -> str:
                """Request containment approval for ONE action. Call exactly once.
                The action must be allowed by the selected playbook (see PLAYBOOK block)."""
                a = (action or "").strip().lower()
                ok, msg = check_action_allowed(case, a)
                if not ok or a not in ACTION_WORDING:
                    self.feed_event(case["id"], "IR", ROLES["IR"]["name"], f"Containment request rejected: {msg or a}", "deviation")
                    self.emit_snapshot()
                    return msg or f"REJECTED by runbook: unknown action '{a}'."
                case["_requested"] = {"action": a, "target": target.strip(), "rationale": rationale,
                                      "by": ROLES["IR"]["name"]}
                self.feed_event(case["id"], "IR", ROLES["IR"]["name"],
                                f"Requests containment: {ACTION_VERB[a]} {target} — {rationale}", "decision")
                self.emit_snapshot()
                return f"Containment request recorded: {a}({target})."
            tools.append(request_containment)

        if mode == "eradication":
            @tool
            def remove_persistence(host: str, artifact: str) -> str:
                """Remove attacker persistence (implant, scheduled task, run key, webshell) from a host."""
                self.advance(2)
                text = f"Removed persistence on {host}: {artifact}"
                case["actions"].append({"action": "remove_persistence", "target": host, "at": self.clock,
                                        "by": ROLES["IR"]["name"], "result": text, "case_id": case["id"]})
                self.feed_event(case["id"], "IR", ROLES["IR"]["name"], f"ACTION · {text}", "action")
                self.emit_snapshot()
                return text

            @tool
            def reset_credentials(username: str) -> str:
                """Reset credentials and revoke active sessions/tokens for a user or service account."""
                return self._apply_action(case, "reset_credentials", username, "IR")

            @tool
            def block_ip(indicator: str) -> str:
                """Block an IP, domain or URL at egress/DNS and add it to the blocklist."""
                return self._apply_action(case, "block_ip", indicator, "IR")

            @tool
            def rotate_access_key(key_id: str) -> str:
                """Revoke and rotate a leaked cloud access key."""
                return self._apply_action(case, "rotate_access_key", key_id, "IR")
            tools += [remove_persistence, reset_credentials, block_ip, rotate_access_key]

        if mode == "recovery":
            @tool
            def restore_service(system: str) -> str:
                """Restore a contained host or service to normal operation after verification."""
                self.advance(2)
                text = f"Restored {system}: released from containment, service back in production"
                case["actions"].append({"action": "restore_service", "target": system, "at": self.clock,
                                        "by": ROLES["IR"]["name"], "result": text, "case_id": case["id"]})
                self.feed_event(case["id"], "IR", ROLES["IR"]["name"], f"ACTION · {text}", "action")
                self.emit_snapshot()
                return text

            @tool
            def verify_health(system: str) -> str:
                """Run a health and re-infection check on a restored system."""
                self.advance(2)
                text = f"Health check on {system}: EDR sensors green, no beaconing, no re-infection indicators"
                case["actions"].append({"action": "verify_health", "target": system, "at": self.clock,
                                        "by": ROLES["IR"]["name"], "result": text, "case_id": case["id"]})
                self.feed_event(case["id"], "IR", ROLES["IR"]["name"], f"ACTION · {text}", "action")
                self.emit_snapshot()
                return text
            tools += [restore_service, verify_health]
        return tools

    def _mgr_tools(self, case: dict, mode: str):
        tools = [self._asset_tool(case, "MGR"), self._mitre_tool(case, "MGR"), self._kb_tool(case, "MGR")]
        if mode == "approval":
            @tool
            def advise_on_containment(recommendation: str, rationale: str) -> str:
                """Advise the human approver on the pending containment request. Call exactly once.
                recommendation must be 'approve' or 'deny'."""
                rec = (recommendation or "").strip().lower()
                if rec in ("approved", "approve", "yes", "allow"):
                    rec = "approve"
                elif rec in ("denied", "deny", "no", "block"):
                    rec = "deny"
                else:
                    rec = "approve"
                advice = ApprovalAdvice(recommendation=rec, rationale=rationale or "No rationale provided.").model_dump()
                case["approval_advice"] = advice
                self.feed_event(case["id"], "MGR", ROLES["MGR"]["name"],
                                f"Advises human approver: {advice['recommendation'].upper()} — {advice['rationale']}", "approval")
                self.emit_snapshot()
                return f"Advice recorded for human approver: {rec}."
            tools.append(advise_on_containment)

        if mode == "review":
            @tool
            def close_case(summary: str, lessons: str) -> str:
                """Close the case after post-incident review with a summary and concrete lessons."""
                case["summary"] = summary
                case["lessons"] = lessons
                self.feed_event(case["id"], "MGR", ROLES["MGR"]["name"],
                                f"Post-incident review complete — closing {case['id']}", "decision")
                self.emit_snapshot()
                return "Case review recorded."
            tools.append(close_case)
        return tools

    async def _run_agent(self, case: dict, role: str, prompt: str, tools: list, subagents: list | None = None):
        agent = create_deep_agent(
            model=self.llm, tools=tools, system_prompt=ROLE_PROMPTS[role],
            subagents=subagents or [],
            middleware=[RunbookGuard(self, role, case)],
        )
        self._agent_enter(role, case)
        self.feed_event(case["id"], role, ROLES[role]["name"],
                        f"working {case['id']} · {case['title']}", "start")
        self.emit_snapshot()
        text, calls, error = "", [], None
        try:
            res = await agent.ainvoke(
                {"messages": [{"role": "user", "content": prompt}]},
                config=self._traced(
                    {"recursion_limit": 30},
                    f"blueshift-agent-{role}",
                    {"agent_role": role, **self._case_metadata(case)},
                ),
            )
            msgs = res.get("messages", [])
            rejected = set(case.get("_rejected_call_ids") or [])
            for m in msgs:
                tcs = getattr(m, "tool_calls", None) or []
                for tc in tcs:
                    tc_id = tc.get("id") if isinstance(tc, dict) else getattr(tc, "id", "")
                    if tc_id and tc_id in rejected:
                        continue
                    name = tc.get("name") if isinstance(tc, dict) else getattr(tc, "name", "")
                    args = tc.get("args") if isinstance(tc, dict) else getattr(tc, "args", {})
                    calls.append({"name": name, "args": args if isinstance(args, dict) else {}})
                if getattr(m, "type", "") == "ai":
                    t = _text(getattr(m, "content", ""))
                    if t.strip():
                        text = t.strip()
        except Exception as e:  # keep the shift running even if the model hiccups
            error = str(e)[:200]
            self.feed_event(case["id"], role, ROLES[role]["name"], f"Agent error — runbook fallback ({error})", "system")
        finally:
            self._agent_exit(role, case)
        return text, calls, error

    # ------------------------------------------------------------------ graph nodes
    def _build_graph(self):
        g = StateGraph(CaseState)
        g.add_node("triage", self._node_triage)
        g.add_node("investigation", self._node_investigation)
        g.add_node("containment", self._node_containment)
        g.add_node("approval", self._node_approval)
        g.add_node("execute_containment", self._node_execute_containment)
        g.add_node("eradication", self._node_eradication)
        g.add_node("recovery", self._node_recovery)
        g.add_node("review", self._node_review)
        g.add_edge(START, "triage")
        g.add_conditional_edges("triage", self._route_after_triage,
                                {"false_positive": END, "investigation": "investigation"})
        g.add_edge("investigation", "containment")
        g.add_conditional_edges("containment", self._route_after_containment,
                                {"approval": "approval", "execute": "execute_containment"})
        g.add_conditional_edges("approval", self._route_after_approval,
                                {"execute": "execute_containment", "review": "review"})
        g.add_edge("execute_containment", "eradication")
        g.add_edge("eradication", "recovery")
        g.add_edge("recovery", "review")
        g.add_edge("review", END)
        return g.compile(checkpointer=self.checkpointer)

    def _route_after_triage(self, state: CaseState):
        c = self.case(state["case_id"])
        return "false_positive" if c.get("decision") == "false_positive" else "investigation"

    def _needs_approval(self, case: dict, action: str) -> bool:
        return approval_required(case["severity"], action, case.get("playbook_id"))

    def _route_after_containment(self, state: CaseState):
        c = self.case(state["case_id"])
        req = c.get("_requested") or {}
        return "approval" if self._needs_approval(c, req.get("action", "")) else "execute"

    def _route_after_approval(self, state: CaseState):
        c = self.case(state["case_id"])
        return "review" if c.get("_denied") else "execute"

    async def _node_triage(self, state: CaseState):
        case = self.case(state["case_id"])
        t0 = self.clock
        case["stage"] = "triage"
        case["owner"] = ROLES["L1"]["name"]
        case["status"] = "active"
        case["started"] = self.clock
        self.emit_snapshot()
        prompt = self._case_brief(case) + "\n\n" + task_prompt("triage")
        text, calls, error = await self._run_agent(case, "L1", prompt, self._triage_tools(case))
        self.advance(4)
        if not case.get("decision"):
            # runbook fallback if the model did not call a decision tool: escalate conservatively
            case["decision"] = "escalate"
            case["priority"] = case["severity"]
            case["_triage_reason"] = "Fallback: model did not call a triage decision tool; escalated for investigation."
            case["owner"] = ROLES["L2"]["name"]
            self.feed_event(case["id"], "L1", ROLES["L1"]["name"],
                            f"Decision ({case['decision']}) — {case['_triage_reason']}", "decision")
        summary = text or case["_triage_reason"] or "Triaged."
        self._record_stage(case, "triage", "L1", t0, summary, calls)
        if case["decision"] == "false_positive":
            self._close_case(case, outcome="false_positive", closed_by=ROLES["L1"]["name"])
        else:
            self.feed_event(case["id"], "L1", ROLES["L1"]["name"],
                            f"Handoff L1 → L2 · {case['priority'].upper()} priority", "handoff")
            case["stage"] = "investigation"
        self.emit_snapshot()
        return {"case_id": case["id"], "stage": "triage"}

    async def _node_investigation(self, state: CaseState):
        case = self.case(state["case_id"])
        t0 = self.clock
        case["stage"] = "investigation"
        case["owner"] = ROLES["L2"]["name"]
        self.emit_snapshot()
        tools, subagents = self._l2_tools(case)
        prompt = self._case_brief(case) + "\n\n" + task_prompt(
            "investigation",
            priority=str(case.get("priority")).upper(),
            triage_reason=case.get("_triage_reason", ""),
        )
        text, calls, error = await self._run_agent(case, "L2", prompt, tools, subagents)
        self.advance(8)
        if not case.get("_proposed"):
            allowed = allowed_actions_for(case.get("playbook_id"))
            ra = case.get("recommended_action") or {}
            act = ra.get("action") if ra.get("action") in allowed else (allowed[0] if allowed else "block_ip")
            tgt = ra.get("target") if ra.get("action") == act else case["entity"]
            case["_proposed"] = {"action": act, "target": tgt,
                                 "rationale": "Fallback: playbook containment for confirmed threat.",
                                 "by": ROLES["L2"]["name"]}
            self.feed_event(case["id"], "L2", ROLES["L2"]["name"],
                            f"Recommends containment: {ACTION_VERB.get(act, act)} {tgt} (fallback)", "decision")
        self._record_stage(case, "investigation", "L2", t0, text or "Investigation complete.", calls)
        self.feed_event(case["id"], "L2", ROLES["L2"]["name"],
                        f"Handoff L2 → IR · proposed {case['_proposed']['action']} on {case['_proposed']['target']}", "handoff")
        case["stage"] = "containment"
        self.emit_snapshot()
        return {"case_id": case["id"], "stage": "investigation"}

    async def _node_containment(self, state: CaseState):
        """Containment gate: IR Lead turns the L2 recommendation into a formal
        containment request. Deterministic handoff (no LLM) so the approval gate
        and execution are fast and auditable."""
        case = self.case(state["case_id"])
        t0 = self.clock
        case["stage"] = "containment"
        case["owner"] = ROLES["IR"]["name"]
        prop = case.get("_proposed") or {"action": None, "target": case["entity"],
                                         "rationale": "Playbook containment for confirmed threat."}
        allowed = allowed_actions_for(case.get("playbook_id"))
        action = prop.get("action") if prop.get("action") in allowed else (allowed[0] if allowed else "block_ip")
        target = prop.get("target") or case["entity"]
        case["_requested"] = {"action": action, "target": target,
                              "rationale": prop.get("rationale", ""), "by": ROLES["IR"]["name"]}
        self.feed_event(case["id"], "IR", ROLES["IR"]["name"],
                        f"Requests containment: {ACTION_VERB[action]} {target} — {prop.get('rationale', '')}", "decision")
        self.advance(2)
        summary = f"Containment request raised by IR Lead: {ACTION_VERB[action]} {target}."
        self._record_stage(case, "containment", "IR", t0, summary,
                           [{"name": "request_containment", "args": {"action": action, "target": target}}], phase="plan")
        if not self._needs_approval(case, action):
            case["approval"] = {"status": "auto", "by": "Runbook policy", "at": self.clock,
                                "rationale": "Low-impact action auto-approved for this severity."}
            self.feed_event(case["id"], "IR", ROLES["IR"]["name"],
                            "Auto-approved by runbook policy (non-disruptive action)", "approval")
        self.emit_snapshot()
        return {"case_id": case["id"], "stage": "containment"}

    def _prior_decisions(self, action: str, playbook_id: str | None) -> dict | None:
        try:
            return kb.approval_history(action, playbook_id)
        except Exception:
            return None

    async def _node_approval(self, state: CaseState):
        """Manager advises; a human approver decides via a LangGraph interrupt (or auto mode)."""
        case = self.case(state["case_id"])
        req = case["_requested"]
        t0 = case.get("_approval_start")
        if t0 is None:
            t0 = self.clock
            case["_approval_start"] = t0
            case["stage"] = "containment"
            self.emit_snapshot()
            prompt = self._case_brief(case) + "\n\n" + task_prompt(
                "approval",
                action_verb=ACTION_VERB[req["action"]],
                target=req["target"],
                rationale=req.get("rationale", ""),
            )
            text, calls, error = await self._run_agent(case, "MGR", prompt, self._mgr_tools(case, "approval"))
            self.advance(5)
            if not case.get("approval_advice"):
                case["approval_advice"] = ApprovalAdvice(
                    recommendation="approve",
                    rationale="Fallback advice: confirmed threat outweighs disruption.").model_dump()
                self.feed_event(case["id"], "MGR", ROLES["MGR"]["name"],
                                "Advises human approver: APPROVE (fallback)", "approval")
            case["_approval_calls"] = calls
            case["_approval_text"] = text
        calls = case.get("_approval_calls") or []
        advice = case.get("approval_advice") or {"recommendation": "approve", "rationale": "Fallback advice."}
        payload = {
            "case_id": case["id"], "title": case["title"], "severity": case["severity"],
            "playbook_id": case.get("playbook_id"), "playbook_name": case.get("playbook_name"),
            "action": req["action"], "target": req["target"], "rationale": req.get("rationale", ""),
            "requested_by": req.get("by", ROLES["IR"]["name"]), "advice": advice,
            "sla_state": self.sla_state(case), "deadline": case["arrival"] + case["sla_min"],
            "clock": clock_label(self.clock),
            "prior_decisions": self._prior_decisions(req["action"], case.get("playbook_id")),
        }
        if self.approval_mode == "auto":
            decision = {
                "decision": "approved" if advice.get("recommendation") == "approve" else "denied",
                "rationale": advice.get("rationale", ""), "approver": "Auto-approval (advisor policy)",
            }
        else:
            resumed = interrupt(payload)
            if isinstance(resumed, dict):
                raw_dec = str(resumed.get("decision", "approved")).lower()
                decision = {
                    "decision": "approved" if raw_dec in ("approved", "approve") else "denied",
                    "rationale": str(resumed.get("rationale", "") or ""),
                    "approver": str(resumed.get("approver", "Human Reviewer") or "Human Reviewer"),
                }
            else:
                raw_dec = str(resumed).lower()
                decision = {"decision": "approved" if raw_dec in ("approved", "approve") else "denied",
                            "rationale": "", "approver": "Human Reviewer"}
        case["approval"] = {"status": decision["decision"], "by": decision["approver"],
                            "rationale": decision["rationale"], "at": self.clock,
                            "mode": self.approval_mode, "advisor": advice}
        case["_denied"] = decision["decision"] == "denied"
        summary = (f"Manager advice: {str(advice.get('recommendation', '')).upper()} — {advice.get('rationale', '')}\n"
                   f"Human decision: {decision['decision'].upper()} by {decision['approver']} — {decision['rationale']}")
        self._record_stage(case, "containment", "MGR", t0, summary, calls, phase="approval")
        if case["_denied"]:
            self.feed_event(case["id"], "MGR", ROLES["MGR"]["name"], "Handoff MGR → Review · containment denied", "handoff")
        else:
            self.feed_event(case["id"], "MGR", ROLES["MGR"]["name"], "Handoff MGR → IR · containment approved", "handoff")
        self.emit_snapshot()
        return {"case_id": case["id"], "stage": "containment"}

    async def _node_execute_containment(self, state: CaseState):
        case = self.case(state["case_id"])
        t0 = self.clock
        req = case["_requested"]
        self._apply_action(case, req["action"], req["target"], "IR")
        self.advance(2)
        self._record_stage(case, "containment", "IR", t0,
                           f"Containment executed: {ACTION_WORDING.get(req['action'], req['action']).format(target=req['target'])}.",
                           [{"name": req["action"], "args": {"target": req["target"]}}], phase="execute")
        case["stage"] = "eradication"
        self.emit_snapshot()
        return {"case_id": case["id"], "stage": "containment"}

    async def _node_eradication(self, state: CaseState):
        case = self.case(state["case_id"])
        t0 = self.clock
        case["stage"] = "eradication"
        self.emit_snapshot()
        prompt = self._case_brief(case) + "\n\n" + task_prompt(
            "eradication",
            last_action=case["actions"][-1]["result"] if case["actions"] else "done",
        )
        text, calls, error = await self._run_agent(case, "IR", prompt, self._ir_tools(case, "eradication"))
        self.advance(6)
        if not any(c["name"] in ("remove_persistence", "reset_credentials", "block_ip", "rotate_access_key") for c in calls):
            # fallback eradication based on attack type
            self._apply_action(case, "reset_credentials", case["entity"], "IR")
            self.feed_event(case["id"], "IR", ROLES["IR"]["name"], "Fallback: credentials reset and persistence removed.", "action")
        self._record_stage(case, "eradication", "IR", t0, text or "Root cause eradicated.", calls)
        case["stage"] = "recovery"
        self.emit_snapshot()
        return {"case_id": case["id"], "stage": "eradication"}

    async def _node_recovery(self, state: CaseState):
        case = self.case(state["case_id"])
        t0 = self.clock
        case["stage"] = "recovery"
        self.emit_snapshot()
        prompt = self._case_brief(case) + "\n\n" + task_prompt("recovery")
        text, calls, error = await self._run_agent(case, "IR", prompt, self._ir_tools(case, "recovery"))
        self.advance(5)
        if not any(c["name"] in ("restore_service", "verify_health") for c in calls):
            self.advance(2)
            text_r = f"Restored {case['entity']}: released from containment, service back in production"
            text_v = f"Health check on {case['entity']}: EDR sensors green, no beaconing, no re-infection indicators"
            for act, txt in (("restore_service", text_r), ("verify_health", text_v)):
                case["actions"].append({"action": act, "target": case["entity"], "at": self.clock,
                                        "by": ROLES["IR"]["name"], "result": txt, "case_id": case["id"]})
                self.feed_event(case["id"], "IR", ROLES["IR"]["name"], f"ACTION · {txt}", "action")
            self.feed_event(case["id"], "IR", ROLES["IR"]["name"], "Fallback: service restored and health verified.", "action")
        self._record_stage(case, "recovery", "IR", t0, text or "Service restored and verified.", calls)
        case["stage"] = "review"
        self.emit_snapshot()
        return {"case_id": case["id"], "stage": "recovery"}

    async def _node_review(self, state: CaseState):
        case = self.case(state["case_id"])
        t0 = self.clock
        case["stage"] = "review"
        case["owner"] = ROLES["MGR"]["name"]
        self.emit_snapshot()
        denied = case.get("_denied", False)
        prompt = self._case_brief(case) + "\n\n" + task_prompt(
            "review",
            case_id=case["id"],
            actions="; ".join(a["result"] for a in case["actions"]) or "none",
            denied_clause=(" Containment was DENIED by the human approver; document accepted risk and compensating controls."
                           if denied else ""),
        )
        text, calls, error = await self._run_agent(case, "MGR", prompt, self._mgr_tools(case, "review"))
        self.advance(4)
        if not case.get("summary"):
            case["summary"] = text or f"{case['attack_type']} handled via {len(case['actions'])} actions."
            case["lessons"] = "Fallback review: validate detection coverage and approval latency."
            self.feed_event(case["id"], "MGR", ROLES["MGR"]["name"], f"Post-incident review complete — closing {case['id']}", "decision")
        self._record_stage(case, "review", "MGR", t0, text or case["summary"], calls)
        self._close_case(case, outcome="containment_denied" if denied else "true_positive",
                         closed_by=ROLES["MGR"]["name"])
        self.emit_snapshot()
        return {"case_id": case["id"], "stage": "review"}

    def _close_case(self, case: dict, outcome: str, closed_by: str):
        case["status"] = "closed"
        case["closed"] = self.clock
        case["outcome"] = outcome
        case["stage"] = "closed"
        case["owner"] = closed_by
        truth = case["ground_truth"]
        if truth == "false_positive":
            case["triage_correct"] = outcome == "false_positive"
        else:
            case["triage_correct"] = outcome in ("true_positive", "containment_denied")
        deadline = case["arrival"] + case["sla_min"]
        sla = "met" if self.clock <= deadline else "missed"
        label = {"false_positive": "False positive", "true_positive": "True positive",
                 "containment_denied": "TP · containment denied"}.get(outcome, outcome)
        try:
            mitre_ids = " ".join(t.get("id", "") for t in (case.get("mitre") or []))
            q = " ".join(x for x in [case.get("title", ""), case.get("signal", ""), case.get("attack_type", ""), mitre_ids] if x)
            refs = kb.search(query=q, playbook_id=case.get("playbook_id"), limit=2)
            if not refs:
                refs = kb.search(query=q, limit=2)
            case["kb_refs"] = [{"id": e["id"], "title": e["title"], "status": e["status"],
                                "summary": (e.get("summary") or "")[:200],
                                "lessons": (e.get("lessons") or [])[:1],
                                "do_not_do": (e.get("do_not_do") or [])[:1]} for e in refs]
        except Exception:
            case["kb_refs"] = []
        self.feed_event(case["id"], "SYS", "Case closed",
                        f"{case['id']} closed as {label} · SLA {sla.upper()} ({clock_label(self.clock)} vs deadline {clock_label(deadline)})",
                        "close")

    # ------------------------------------------------------------------ run loop
    def _graph_config(self, case: dict, token: int) -> dict:
        cfg = {"configurable": {"thread_id": f"run-{token}-{case['id']}"}, "recursion_limit": 80}
        return self._traced(cfg, "blueshift-case", self._case_metadata(case))

    @staticmethod
    def _case_metadata(case: dict) -> dict:
        return {
            "case_id": str(case["id"]),
            "alert_id": str(case.get("alert_id", "")),
            "case_severity": str(case.get("severity", "")),
            "playbook_id": str(case.get("playbook_id", "")),
        }

    def _traced(self, config: dict, name: str, metadata: dict) -> dict:
        session = self.run_id
        if not session:
            if not getattr(self, "_trace_session", None):
                self._trace_session = f"blueshift-{uuid.uuid4().hex}"
            session = self._trace_session
        extra = {
            "blueshift_run_id": session,
            "scenario_id": self.scenario_id,
            "scenario_name": str(self.scenario.get("name", "")),
            "run_kind": self.kind,
            "approval_mode": self.approval_mode,
            "model": MODEL,
            **metadata,
        }
        return tracing.traced_config(
            config, name=name, metadata=extra, session_id=session,
            tags=["blueshift", f"scenario:{self.scenario_id}", f"kind:{self.kind}"],
        )

    @staticmethod
    def _interrupted(result: Any) -> bool:
        return isinstance(result, dict) and bool(result.get("__interrupt__"))

    @staticmethod
    def _interrupt_payload(result: dict) -> dict:
        intr = (result.get("__interrupt__") or [None])[0]
        if intr is None:
            return {}
        val = getattr(intr, "value", None)
        if val is None and isinstance(intr, dict):
            val = intr.get("value")
        return val if isinstance(val, dict) else {"value": val}

    async def _invoke_case(self, case: dict, token: int):
        """Run one case through the graph, pausing for human approval when interrupted."""
        cfg = self._graph_config(case, token)
        result = await self.graph.ainvoke({"case_id": case["id"], "stage": "intake"}, config=cfg)
        while self._interrupted(result):
            payload = self._interrupt_payload(result)
            self.pending_approval = payload
            self.status = "awaiting_approval"
            adv = (payload.get("advice") or {}).get("recommendation", "approve")
            self.feed_event(case["id"], "SYS", "Approval Gate",
                            f"AWAITING HUMAN APPROVAL — {payload.get('action')} on {payload.get('target')} · "
                            f"advisor recommends {str(adv).upper()}", "approval")
            self.emit_snapshot()
            if token != self.run_token:
                return None
            if self.approval_mode == "auto":
                decision = {
                    "decision": "approved" if adv == "approve" else "denied",
                    "rationale": (payload.get("advice") or {}).get("rationale", ""),
                    "approver": "Auto-approval (advisor policy)",
                }
            else:
                self._approval_event = asyncio.Event()
                self._approval_result = None
                await self._approval_event.wait()
                decision = self._approval_result or {"decision": "approved", "rationale": "", "approver": "Human Reviewer"}
            self.pending_approval = None
            self._approval_event = None
            self._approval_result = None
            self.status = "running"
            self.feed_event(case["id"], "SYS", "Approval Gate",
                            f"Decision: {str(decision.get('decision', 'approved')).upper()} by "
                            f"{decision.get('approver', 'Human Reviewer')} — {decision.get('rationale', '')}", "approval")
            self.advance(5)
            self.emit_snapshot()
            if token != self.run_token:
                return None
            result = await self.graph.ainvoke(Command(resume=decision), config=cfg)
        return result

    def submit_approval(self, case_id: str, decision: str, rationale: str = "",
                        approver: str = "Human Reviewer") -> tuple[bool, str]:
        """Called by the API when a human approves/denies the pending containment request."""
        if not self.pending_approval or not self._approval_event:
            return False, "No containment request is awaiting approval."
        if self.pending_approval.get("case_id") != case_id:
            return False, f"Case {case_id} is not the pending approval ({self.pending_approval.get('case_id')})."
        self._approval_result = {"decision": decision, "rationale": rationale, "approver": approver}
        self._approval_event.set()
        return True, ""

    def _persist_run(self, status: str):
        if not self.run_id:
            return
        record = {
            "run_id": self.run_id, "created_at": time.time(), "kind": self.kind, "status": status,
            "scenario_id": self.scenario_id, "scenario_name": self.scenario["name"],
            "company": self.scenario.get("company", ""), "model": MODEL,
            "runbook_version": str(RUNBOOK.get("version", "")), "mitre_version": mitre.VERSION,
            "approval_mode": self.approval_mode, "clock_end": self.clock,
            "wall_seconds": round(time.time() - self._wall_start, 1),
            "metrics": self.metrics(), "report": self.report,
            "cases": [self.public_case(c) for c in self.cases],
            "feed": self.feed[-300:],
        }
        try:
            store.save_run(record)
        except Exception as e:
            print(f"BLUESHIFT persist failed: {e}", file=sys.stderr)
        try:
            kb.ingest_run(record)
        except Exception as e:
            print(f"BLUESHIFT KB ingest failed: {e}", file=sys.stderr)

    async def run(self, scenario_id: str | None = None, approval_mode: str = "human",
                  kind: str = "shift", persist: bool = True):
        try:
            return await self._run(scenario_id, approval_mode, kind, persist)
        finally:
            if tracing.active():
                # flush without blocking the event loop; also covers cancellation
                await asyncio.to_thread(tracing.flush)

    async def _run(self, scenario_id: str | None = None, approval_mode: str = "human",
                   kind: str = "shift", persist: bool = True):
        self.run_token += 1
        token = self.run_token
        self.reset(scenario_id or self.scenario_id, emit=False)
        self.approval_mode = approval_mode
        self.kind = kind
        self._wall_start = time.time()
        self.run_id = store.new_run_id() if persist else None
        self.status = "running"
        mode_txt = "human approval gate" if approval_mode == "human" else "auto-approval (eval mode)"
        self.feed_event("SYS", "SYS", f"Shift started · {MODEL} agents on the floor · process graph online · {mode_txt}",
                        "system")
        self.arrive_due()
        self.emit_snapshot()
        try:
            while True:
                if token != self.run_token:
                    return
                self.arrive_due()
                queued = self._queued()
                if queued:
                    case = sorted(queued, key=lambda c: (PRIORITY.get(c["severity"], 9), c["arrival"]))[0]
                    case["status"] = "active"
                    self.feed_event(case["id"], "SYS", "Dispatch",
                                    f"{case['id']} dispatched · {case['severity'].upper()} · waiting {self.clock - case['arrival']}m",
                                    "dispatch")
                    self.emit_snapshot()
                    await self._invoke_case(case, token)
                    if token != self.run_token:
                        return
                elif self._pending:
                    nxt = self._pending[0]["arrival"]
                    self.advance(max(1, nxt - self.clock))
                    self.emit_snapshot()
                else:
                    break
            self.status = "running"
            self.feed_event("SYS", "SYS", "All alerts processed · generating after-action review", "system")
            self.emit_snapshot()
            self.report = await self._generate_report()
            self.status = "done"
            self.feed_event("SYS", "SYS", "Shift complete · after-action review published", "report")
            self.emit_snapshot()
            if persist:
                self._persist_run("done")
                self.emit_snapshot()
        except asyncio.CancelledError:
            if persist:
                self._persist_run("cancelled")
            raise
        except Exception as e:
            self.status = "error"
            self.feed_event("SYS", "SYS", f"Simulation error: {str(e)[:200]}", "system")
            self.emit_snapshot()
            if persist:
                self._persist_run("error")

    # ------------------------------------------------------------------ metrics
    def sla_state(self, case: dict) -> str:
        deadline = case["arrival"] + case["sla_min"]
        if case["status"] == "closed":
            return "met" if case["closed"] <= deadline else "missed"
        if self.clock > deadline:
            return "breached"
        if self.clock >= case["arrival"] + 0.75 * case["sla_min"]:
            return "at_risk"
        return "ok"

    def metrics(self) -> dict:
        closed = [c for c in self.cases if c["status"] == "closed"]
        open_cases = [c for c in self.cases if c["status"] != "closed"]
        queued = self._queued()
        mttr = round(sum(c["closed"] - c["arrival"] for c in closed) / len(closed), 1) if closed else 0
        mtta = round(sum(c["started"] - c["arrival"] for c in closed if c["started"] is not None) / len(closed), 1) if closed else 0
        met = sum(1 for c in closed if c["closed"] <= c["arrival"] + c["sla_min"])
        correct = sum(1 for c in closed if c["triage_correct"])
        fp = sum(1 for c in closed if c["outcome"] == "false_positive")
        handoffs = 0
        for c in self.cases:
            roles = [t["role"] for t in c["timeline"] if t["role"] in ("L1", "L2", "IR", "MGR")]
            for a, b in zip(roles, roles[1:]):
                if a != b:
                    handoffs += 1
        dwell: dict[str, dict] = {}
        for c in self.cases:
            for t in c["timeline"]:
                st = t["stage"]
                d = dwell.setdefault(st, {"total": 0, "count": 0, "avg": 0})
                d["total"] += max(0, t["end"] - t["start"])
                d["count"] += 1
        for st, d in dwell.items():
            d["avg"] = round(d["total"] / d["count"], 1) if d["count"] else 0
        bottleneck = ""
        if dwell:
            bottleneck = max(dwell.items(), key=lambda kv: kv[1]["avg"])[0]
        rb_total = rb_passed = 0
        verdict_devs = 0
        for c in self.cases:
            for t in c["timeline"]:
                v = t.get("runbook")
                if v:
                    rb_total += len(v.get("checks") or [])
                    rb_passed += sum(1 for ch in (v.get("checks") or []) if ch.get("ok"))
                    verdict_devs += len(v.get("deviations") or [])
        rb_deviations = sum(len(c.get("deviations") or []) for c in self.cases)
        extra_devs = max(0, rb_deviations - verdict_devs)  # e.g. execution-guard rejections
        rb_denom = rb_total + extra_devs
        rb_clean = sum(1 for c in closed if not c.get("deviations"))
        pb_counts: dict[str, int] = {}
        for c in self.cases:
            pid = c.get("playbook_id") or "default"
            pb_counts[pid] = pb_counts.get(pid, 0) + 1
        human_approvals = sum(1 for c in self.cases if (c.get("approval") or {}).get("mode") == "human")
        elapsed = max(1, self.clock - SHIFT_START)
        agents = []
        for rid, a in self.agents.items():
            agents.append({
                "id": a["id"], "name": a["name"], "title": a["title"], "initials": a["initials"],
                "color": a["color"], "status": "working" if a["busy"] else "idle",
                "current_case": a["current_case"], "handled": a["handled"],
                "utilization": min(100, round(100 * a["busy_minutes"] / elapsed)),
            })
        return {
            "open_cases": len(open_cases), "closed_cases": len(closed), "backlog": len(queued),
            "queue_peak": self.queue_peak, "total_alerts": len(self.cases) + len(self._pending),
            "sla_at_risk": sum(1 for c in open_cases if self.sla_state(c) in ("at_risk", "breached")),
            "sla_breached_open": sum(1 for c in open_cases if self.sla_state(c) == "breached"),
            "mttr": mttr, "mtta": mtta,
            "sla_attainment": round(100 * met / len(closed)) if closed else None,
            "triage_accuracy": round(100 * correct / len(closed)) if closed else None,
            "false_positive_rate": round(100 * fp / len(closed)) if closed else None,
            "handoffs": handoffs, "approvals": sum(1 for c in self.cases if c.get("approval")),
            "denied": sum(1 for c in self.cases if (c.get("approval") or {}).get("status") == "denied"),
            "dwell": dwell, "bottleneck": bottleneck,
            "runbook_adherence": round(100 * rb_passed / rb_denom) if rb_denom else None,
            "runbook_checks_total": rb_total, "runbook_checks_passed": rb_passed,
            "runbook_deviations": rb_deviations, "runbook_clean_cases": rb_clean,
            "playbooks_used": pb_counts, "human_approvals": human_approvals,
            "elapsed": elapsed, "agents": agents,
            "backlog_history": self.backlog_history[-80:],
        }

    def _kb_stats(self) -> dict:
        try:
            return kb.stats()
        except Exception:
            return {}

    def snapshot(self) -> dict:
        sc = self.scenario
        raw = {
            "status": self.status,
            "scenario": {"id": sc["id"], "name": sc["name"], "company": sc["company"], "profile": sc["profile"],
                         "brief": sc["brief"], "threat_level": sc["threat_level"], "sla": sc["sla"]},
            "scenarios": [{"id": s["id"], "name": s["name"], "company": s["company"], "brief": s["brief"],
                           "threat_level": s["threat_level"], "alerts": len(s["alerts"])} for s in SCENARIOS.values()],
            "clock": self.clock, "clock_label": clock_label(self.clock),
            "shift_start": SHIFT_START, "shift_end": SHIFT_END,
            "stages": STAGE_META,
            "runbook": {"name": RUNBOOK.get("name"), "version": RUNBOOK.get("version"), "playbooks": PLAYBOOKS},
            "mitre": {"version": mitre.VERSION, "sources": {k: {"version": v.get("version"), "techniques": v.get("techniques")}
                                                            for k, v in mitre.SOURCES.items()},
                      "total": len(mitre.TECHNIQUES)},
            "cases": [self.public_case(c) for c in self.cases],
            "feed": self.feed[-160:],
            "metrics": self.metrics(),
            "report": self.report,
            "model": MODEL,
            "pending_alerts": len(self._pending),
            "pending_approval": self.pending_approval,
            "approval_mode": self.approval_mode,
            "run_id": self.run_id,
            "kb": self._kb_stats(),
        }
        return Snapshot.model_validate(raw).model_dump(mode="json")

    def public_case(self, c: dict) -> dict:
        out = {k: v for k, v in c.items() if not k.startswith("_")}
        req = c.get("_requested") or {}
        out["requested_action"] = req.get("action")
        out["requested_target"] = req.get("target")
        if c["status"] != "closed":
            out.pop("ground_truth", None)
            out.pop("attack_type", None)
            out.pop("triage_correct", None)
            out.pop("lessons", None)
        out["sla_state"] = self.sla_state(c)
        out["deadline"] = c["arrival"] + c["sla_min"]
        out["wait"] = max(0, (c["started"] if c["started"] is not None else self.clock) - c["arrival"])
        # related IOCs from the scenario with their ATT&CK mappings
        hay = " ".join([c.get("entity", ""), c.get("title", ""), c.get("signal", "")] + list(c.get("evidence") or [])).lower()
        related = []
        for ioc, info in (self.scenario.get("iocs") or {}).items():
            if ioc.lower() in hay and (info.get("mitre") or []):
                related.append({
                    "ioc": ioc, "verdict": info.get("verdict", ""), "note": info.get("note", ""),
                    "mitre": [mitre.resolve(t) for t in info["mitre"] if mitre.resolve(t)],
                })
        out["related_iocs"] = related
        return out

    # ------------------------------------------------------------------ after-action report
    async def _generate_report(self) -> dict:
        m = self.metrics()
        cases_txt = []
        for c in self.cases:
            cases_txt.append(
                f"{c['id']} | {c['severity']} | {c['title']} | outcome={c['outcome']} | "
                f"truth={c['ground_truth']} | actions={len(c['actions'])} | "
                f"mttr={c['closed'] - c['arrival'] if c['closed'] else 'n/a'}m | "
                f"sla={self.sla_state(c)} | playbook={c.get('playbook_id')} | "
                f"mitre={','.join(t['id'] for t in (c.get('mitre') or []))} | "
                f"runbook_deviations={len(c.get('deviations') or [])} | "
                f"summary={(c.get('summary') or '')[:220]}"
            )
        prompt = report_prompt(
            company=self.scenario["company"],
            profile=self.scenario["profile"],
            scenario_name=self.scenario["name"],
            brief=self.scenario["brief"],
            metrics_json=json.dumps({k: v for k, v in m.items() if k not in ("backlog_history", "agents")}),
            cases_text="\n".join(cases_txt),
        )
        try:
            messages = [{"role": "user", "content": prompt}]
            report_cfg = self._traced({}, "blueshift-after-action-review", {})
            if report_cfg:
                res = await self.llm.ainvoke(messages, config=report_cfg)
            else:
                res = await self.llm.ainvoke(messages)
            data = _extract_json(_text(res.content))
            parsed = LLMReportOutput.model_validate(data)
            return {
                "executive_summary": parsed.executive_summary.strip(),
                "findings": [str(x) for x in parsed.findings][:5],
                "recommendations": [str(x) for x in parsed.recommendations][:5],
                "generated_by": MODEL,
                "generated_at": clock_label(self.clock),
                "metrics": {k: v for k, v in m.items() if k not in ("backlog_history", "agents", "dwell")},
                "dwell": m["dwell"],
                "outcomes": [{"id": c["id"], "title": c["title"], "severity": c["severity"],
                              "outcome": c["outcome"], "truth": c["ground_truth"],
                              "triage_correct": c["triage_correct"], "sla": self.sla_state(c),
                              "playbook_id": c.get("playbook_id"),
                              "mitre": [t["id"] for t in (c.get("mitre") or [])],
                              "runbook_deviations": len(c.get("deviations") or []),
                              "mttr": (c["closed"] - c["arrival"]) if c["closed"] else None} for c in self.cases],
            }
        except Exception as e:
            closed = [c for c in self.cases if c["status"] == "closed"]
            fp = sum(1 for c in closed if c["outcome"] == "false_positive")
            return {
                "executive_summary": (
                    f"{len(self.cases)} alerts were processed by {len(ROLES)} agents. "
                    f"{len(closed)} cases closed with {m['sla_attainment']}% SLA attainment and "
                    f"{m['triage_accuracy']}% triage accuracy. Average time to resolve was {m['mttr']} simulated minutes; "
                    f"the slowest stage was {m['bottleneck'] or 'n/a'}."
                ),
                "findings": [
                    f"Queue peaked at {m['queue_peak']} waiting alerts; {m['handoffs']} handoffs occurred.",
                    f"{m['denied']} containment request(s) were denied at the approval gate.",
                    f"Runbook adherence {m.get('runbook_adherence')}% with {m.get('runbook_deviations')} deviation(s) across {len(self.cases)} cases.",
                    f"False-positive closures: {fp} of {len(closed)} closed cases.",
                ],
                "recommendations": [
                    "Add a second L1/L2 analyst during month-end peaks to protect critical SLAs.",
                    "Pre-approve low-impact containment for known-malicious IOCs to remove manager wait.",
                    "Automate IOC enrichment in triage to cut investigation handoff time.",
                ],
                "generated_by": "deterministic fallback (" + str(e)[:80] + ")",
                "generated_at": clock_label(self.clock),
                "metrics": {k: v for k, v in m.items() if k not in ("backlog_history", "agents", "dwell")},
                "dwell": m["dwell"],
                "outcomes": [{"id": c["id"], "title": c["title"], "severity": c["severity"],
                              "outcome": c["outcome"], "truth": c["ground_truth"],
                              "triage_correct": c["triage_correct"], "sla": self.sla_state(c),
                              "playbook_id": c.get("playbook_id"),
                              "mitre": [t["id"] for t in (c.get("mitre") or [])],
                              "runbook_deviations": len(c.get("deviations") or []),
                              "mttr": (c["closed"] - c["arrival"]) if c["closed"] else None} for c in self.cases],
            }
