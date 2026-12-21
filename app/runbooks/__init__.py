"""Load the BLUESHIFT playbook runbook (runbook.yaml) and validate stages against it.

A playbook is selected automatically per alert (match criteria or an explicit alert
override). Playbooks override shared defaults for approval policy, allowed actions
and stage rules. Validation produces per-stage verdicts and case deviations.
"""
import copy
import os

import yaml

from ..core.schemas import RunbookFile

HERE = os.path.dirname(os.path.abspath(__file__))
RUNBOOK_FILE = os.environ.get("BLUESHIFT_RUNBOOK_FILE", os.path.join(HERE, "runbook.yaml"))


def _load_model(path: str | None = None) -> RunbookFile:
    path = path or RUNBOOK_FILE
    with open(path, "r", encoding="utf-8") as f:
        raw = yaml.safe_load(f) or {}
    try:
        return RunbookFile.model_validate(raw)
    except Exception as e:
        raise ValueError(f"{path}: invalid runbook: {e}") from e


def _deep_merge(base: dict, override: dict) -> dict:
    out = copy.deepcopy(base)
    for k, v in override.items():
        if isinstance(v, dict) and isinstance(out.get(k), dict):
            out[k] = _deep_merge(out[k], v)
        else:
            out[k] = copy.deepcopy(v)
    return out


def _build_effective(model: RunbookFile) -> dict:
    defaults = model.defaults
    default_stages = {k: v.model_dump(mode="python") for k, v in defaults.stages.items()}
    effective: dict[str, dict] = {}
    for pid, pb in model.playbooks.items():
        stages = copy.deepcopy(default_stages)
        for sk, ov in pb.stages.items():
            ovd = ov.model_dump(mode="python", exclude_unset=True)
            stages[sk] = _deep_merge(stages.get(sk, {}), ovd) if sk in stages else ovd
        approval = pb.approval.model_dump(mode="python") if pb.approval else defaults.approval.model_dump(mode="python")
        allowed = list(pb.allowed_actions) if pb.allowed_actions is not None else list(defaults.allowed_actions)
        effective[pid] = {
            "id": pid, "name": pb.name, "description": pb.description, "priority": pb.priority,
            "match": pb.match.model_dump(mode="python") if pb.match else None,
            "approval": approval, "allowed_actions": allowed, "stages": stages,
        }
    return effective


_MODEL = _load_model()
RUNBOOK = _MODEL.model_dump(mode="python")
ROLE_TOOLS = {rid: set(spec.allowed_tools) for rid, spec in _MODEL.roles.items()}
EFFECTIVE = _build_effective(_MODEL)
DEFAULT_PLAYBOOK = _MODEL.default_playbook
ALLOWED_ACTIONS = list(_MODEL.defaults.allowed_actions)
PLAYBOOKS = [
    {"id": pid, "name": pb["name"], "description": pb["description"], "priority": pb["priority"],
     "allowed_actions": pb["allowed_actions"], "approval": pb["approval"]}
    for pid, pb in EFFECTIVE.items()
]


def effective_playbook(playbook_id: str | None) -> dict:
    return EFFECTIVE.get(playbook_id or DEFAULT_PLAYBOOK) or EFFECTIVE[DEFAULT_PLAYBOOK]


def _alert_text(alert: dict) -> str:
    parts = [alert.get("title", ""), alert.get("signal", ""), alert.get("source", "")]
    parts += list(alert.get("evidence") or [])
    return " ".join(parts).lower()


def select_playbook(alert: dict) -> str:
    """Select the highest-priority playbook whose match criteria fit the alert."""
    override = alert.get("playbook")
    if override and override in EFFECTIVE:
        return override
    text = _alert_text(alert)
    candidates: list[tuple[int, str]] = []
    for pid, pb in EFFECTIVE.items():
        if pid == DEFAULT_PLAYBOOK:
            continue
        m = pb.get("match") or {}
        sources = m.get("sources") or []
        entity_types = m.get("entity_types") or []
        keywords = m.get("keywords") or []
        if not (sources or entity_types or keywords):
            continue
        if sources and not any(s.lower() in str(alert.get("source", "")).lower() for s in sources):
            continue
        if entity_types and alert.get("entity_type") not in entity_types:
            continue
        if keywords and not any(k.lower() in text for k in keywords):
            continue
        candidates.append((int(pb.get("priority", 0)), pid))
    if candidates:
        candidates.sort(key=lambda x: (x[0], x[1]), reverse=True)
        return candidates[0][1]
    return DEFAULT_PLAYBOOK


def playbook_for_case(case: dict) -> dict:
    return effective_playbook(case.get("playbook_id") or select_playbook(case))


def allowed_actions_for(playbook_id: str | None) -> list[str]:
    return list(effective_playbook(playbook_id).get("allowed_actions") or [])


def approval_required(severity: str, action: str, playbook_id: str | None = None) -> bool:
    ap = effective_playbook(playbook_id).get("approval") or {}
    return action in set(ap.get("disruptive_actions") or []) and severity in set(ap.get("require_for_severities") or [])


def role_allows(role: str, tool_name: str) -> bool:
    return tool_name in ROLE_TOOLS.get(role, set())


def check_action_allowed(case: dict, action: str) -> tuple[bool, str]:
    pb = playbook_for_case(case)
    allowed = pb.get("allowed_actions") or []
    if action in allowed:
        return True, ""
    return False, (f"REJECTED by runbook: action '{action}' is not allowed in playbook "
                   f"'{pb['name']}' ({pb['id']}). Allowed actions: {', '.join(allowed)}.")


def _required_names(rule: dict, entity_type: str) -> list[str]:
    rt = rule.get("required_tools") or []
    if isinstance(rt, dict):
        names = list(rt.get("always") or [])
        by_type = rt.get("by_entity_type") or {}
        names += list(by_type.get(entity_type, by_type.get("default", [])) or [])
    else:
        names = list(rt)
    out, seen = [], set()
    for n in names:
        if n not in seen:
            seen.add(n)
            out.append(n)
    return out


def playbook_brief(case: dict) -> str:
    """Prompt block describing the selected playbook and its requirements."""
    pb = playbook_for_case(case)
    et = case.get("entity_type", "")
    stages = pb.get("stages") or {}
    lines = [f"PLAYBOOK: {pb['name']} ({pb['id']})"]
    if pb.get("description"):
        lines.append("PLAYBOOK FOCUS: " + " ".join(pb["description"].split()))
    for stage in ("triage", "investigation", "eradication", "recovery", "review"):
        rule = stages.get(stage)
        if not rule:
            continue
        bits = []
        req = _required_names(rule, et)
        if req:
            bits.append("required checks: " + ", ".join(req))
        if rule.get("required_decision"):
            bits.append("decision: " + " | ".join(rule["required_decision"]))
        if rule.get("required_tools_any"):
            bits.append("action: at least one of " + ", ".join(rule["required_tools_any"]))
        if bits:
            lines.append(f"  {stage.upper()}: " + "; ".join(bits))
    lines.append("ALLOWED CONTAINMENT ACTIONS: " + ", ".join(pb.get("allowed_actions") or []))
    ap = pb.get("approval") or {}
    if ap:
        lines.append("APPROVAL POLICY: human approval required for " + ", ".join(ap.get("disruptive_actions") or [])
                     + " on " + ", ".join(ap.get("require_for_severities") or []) + " cases; SOC Manager advises.")
    return "\n".join(lines)


def _rule(stage: str, phase: str | None, pb: dict):
    rules = pb["stages"]
    if stage == "containment":
        key = {"plan": "containment_plan", "approval": "approval", "execute": "containment_execute"}.get(phase or "plan", "containment_plan")
    else:
        key = stage
    return key, rules.get(key)


def validate_stage(case: dict, stage: str, phase: str | None, entry: dict) -> dict | None:
    """Validate one timeline entry against the case's selected playbook."""
    pb = playbook_for_case(case)
    key, rule = _rule(stage, phase, pb)
    if not rule:
        return None
    owner = rule.get("owner") or entry.get("role") or ""
    calls = entry.get("tools") or []
    names = [c.get("name", "") for c in calls]
    checks: list[dict] = []
    deviations: list[str] = []

    def add(cid: str, label: str, ok: bool, detail: str, deviation: str):
        checks.append({"id": cid, "label": label, "ok": bool(ok), "detail": detail})
        if not ok:
            deviations.append(deviation)

    # 1. role tool allowlist
    if rule.get("enforce_role_tools") and owner in ROLE_TOOLS:
        allowed = ROLE_TOOLS[owner]
        unknown = sorted({n for n in names if n and n not in allowed})
        add("role_tools", f"{owner} tools within runbook allowlist", not unknown,
            "all calls allowed" if not unknown else f"outside allowlist: {', '.join(unknown)}",
            f"Tool(s) outside {owner} runbook allowlist: {', '.join(unknown)}")

    # 2. required tools
    required = _required_names(rule, case.get("entity_type", ""))
    for tool_name in required:
        present = tool_name in names
        add(f"tool:{tool_name}", f"Required check: {tool_name}", present,
            "called" if present else "not called",
            f"Missing required check: {tool_name}")

    # 3. any-of required tools
    any_tools = list(rule.get("required_tools_any") or [])
    if any_tools:
        present = [t for t in any_tools if t in names]
        add("any_tools", f"At least one of: {', '.join(any_tools)}", bool(present),
            f"called: {', '.join(present)}" if present else "none called",
            f"Missing required action: at least one of {', '.join(any_tools)}")

    # 4. required decision tool
    decisions = list(rule.get("required_decision") or [])
    if decisions:
        present = [t for t in decisions if t in names]
        add("decision", f"Decision tool: one of {', '.join(decisions)}", bool(present),
            f"called: {', '.join(present)}" if present else "none called",
            f"Missing required decision: one of {', '.join(decisions)}")

    # 5. required tool fields
    for tool_name, fields in (rule.get("required_fields") or {}).items():
        tool_calls = [c for c in calls if c.get("name") == tool_name]
        if not tool_calls:
            continue
        fields = list(fields or [])
        best_missing = None
        for c in tool_calls:
            args = c.get("args") or {}
            missing = [f for f in fields if not str(args.get(f, "") or "").strip()]
            if not missing:
                best_missing = []
                break
            if best_missing is None or len(missing) < len(best_missing):
                best_missing = missing
        missing = best_missing or []
        add(f"fields:{tool_name}", f"{tool_name} fields: {', '.join(fields)}", not missing,
            "all present" if not missing else f"missing: {', '.join(missing)}",
            f"{tool_name} missing required field(s): {', '.join(missing)}")

    # 6. containment action allowlist + approval policy
    if rule.get("allowed_actions_required"):
        action = names[0] if names else (case.get("_requested") or {}).get("action", "")
        allowed_actions = list(pb.get("allowed_actions") or [])
        ok = action in allowed_actions
        add("allowed_action", f"Containment action in '{pb['id']}' allowlist", ok,
            action or "none",
            f"Action '{action}' is not allowed by playbook '{pb['id']}' (allowed: {', '.join(allowed_actions)})")
        if rule.get("require_approval_for_disruptive") and action:
            needs = approval_required(case.get("severity", ""), action, pb["id"])
            status = (case.get("approval") or {}).get("status", "missing")
            ok_appr = (not needs) or status == "approved"
            add("approval_policy", "Disruptive action has required approval", ok_appr,
                f"approval status: {status}" + (" (required)" if needs else " (not required)"),
                f"Disruptive action '{action}' executed without required approval (status: {status})")

    # 7. dwell target
    max_dwell = rule.get("max_dwell_min")
    if max_dwell is not None:
        dwell = max(0, int(entry.get("end", 0)) - int(entry.get("start", 0)))
        ok = dwell <= max_dwell
        add("dwell", f"Stage dwell within {max_dwell}m target", ok,
            f"{dwell}m elapsed",
            f"Stage dwell {dwell}m exceeded runbook target {max_dwell}m")

    passed_count = sum(1 for c in checks if c["ok"])
    total = len(checks)
    return {
        "rule": key,
        "owner": owner,
        "playbook": pb["id"],
        "passed": not deviations,
        "score": round(passed_count / total, 3) if total else 1.0,
        "checks": checks,
        "deviations": deviations,
    }
