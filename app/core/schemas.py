"""Pydantic contracts for BLUESHIFT inputs and outputs.

Config models (scenarios, runbook, prompts) are strict (extra="forbid").
Runtime/output models validate API payloads, LLM JSON, persisted runs and snapshots.
"""
import re
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

Severity = Literal["critical", "high", "medium", "low"]
GroundTruth = Literal["true_positive", "false_positive"]
ApprovalMode = Literal["human", "auto"]
KNOWN_ACTIONS = {"isolate_host", "block_ip", "disable_user", "reset_credentials",
                 "quarantine_email", "rotate_access_key"}


class StrictModel(BaseModel):
    model_config = ConfigDict(extra="forbid")


# ----------------------------------------------------------------- config: scenarios
class AssetInfo(StrictModel):
    owner: str
    criticality: str
    os: str = ""
    services: str = ""


class UserInfo(StrictModel):
    name: str
    dept: str = ""
    role: str = ""
    mfa: str = ""
    notes: str = ""


class IOCInfo(StrictModel):
    verdict: str
    note: str = ""
    mitre: list[str] = Field(default_factory=list)


class RecommendedAction(StrictModel):
    action: str
    target: str


class Alert(StrictModel):
    id: str
    title: str
    source: str
    severity: Severity
    entity: str
    entity_type: str = "host"
    signal: str
    evidence: list[str] = Field(default_factory=list)
    ground_truth: GroundTruth
    attack_type: str
    arrival_min: int = Field(default=0, ge=0)
    recommended_action: RecommendedAction | None = None
    mitre: list[str] = Field(default_factory=list)
    playbook: str | None = None

    @field_validator("id")
    @classmethod
    def _alert_id(cls, v: str) -> str:
        if not v or not re.fullmatch(r"ALT-[A-Za-z0-9_-]+", v):
            raise ValueError("alert id must start with 'ALT-' and contain only letters, digits, '-' or '_'")
        return v


class Scenario(StrictModel):
    id: str
    name: str
    company: str
    profile: str = ""
    brief: str = ""
    threat_level: str = "GUARDED"
    sla: dict[str, int]
    assets: dict[str, AssetInfo] = Field(default_factory=dict)
    users: dict[str, UserInfo] = Field(default_factory=dict)
    iocs: dict[str, IOCInfo] = Field(default_factory=dict)
    alerts: list[Alert]

    @model_validator(mode="after")
    def _check(self):
        if not self.alerts:
            raise ValueError("scenario must contain at least one alert")
        ids = [a.id for a in self.alerts]
        if len(ids) != len(set(ids)):
            raise ValueError("duplicate alert ids in scenario")
        for sev in ("critical", "high", "medium", "low"):
            if sev not in self.sla or self.sla[sev] <= 0:
                raise ValueError(f"sla must define positive '{sev}' target")
        return self


class ShiftConfig(StrictModel):
    start_min: int = Field(ge=0, le=1439)
    end_min: int = Field(ge=1, le=1440)
    sla_default: dict[str, int] = Field(default_factory=dict)

    @model_validator(mode="after")
    def _window(self):
        if self.end_min <= self.start_min:
            raise ValueError("shift end_min must be after start_min")
        return self


class ScenariosFile(StrictModel):
    shift: ShiftConfig
    scenarios: dict[str, Scenario]

    @model_validator(mode="after")
    def _ids(self):
        if not self.scenarios:
            raise ValueError("scenarios mapping is empty")
        for key, sc in self.scenarios.items():
            if key != sc.id:
                raise ValueError(f"scenario key '{key}' must equal id '{sc.id}'")
        return self


# ----------------------------------------------------------------- config: runbook
class ApprovalPolicy(StrictModel):
    approver: str = "MGR"
    disruptive_actions: list[str] = Field(default_factory=list)
    require_for_severities: list[str] = Field(default_factory=list)


class RoleSpec(StrictModel):
    title: str
    allowed_tools: list[str]


class RequiredTools(StrictModel):
    always: list[str] = Field(default_factory=list)
    by_entity_type: dict[str, list[str]] = Field(default_factory=dict)


class StageRule(StrictModel):
    owner: str
    enforce_role_tools: bool = False
    max_dwell_min: int | None = Field(default=None, gt=0)
    required_tools: list[str] | RequiredTools | None = None
    required_tools_any: list[str] = Field(default_factory=list)
    required_decision: list[str] = Field(default_factory=list)
    required_fields: dict[str, list[str]] = Field(default_factory=dict)
    allowed_actions_required: bool = False
    require_approval_for_disruptive: bool = False


class PlaybookMatch(StrictModel):
    sources: list[str] = Field(default_factory=list)
    entity_types: list[str] = Field(default_factory=list)
    keywords: list[str] = Field(default_factory=list)
    # all provided criteria must match; keywords are OR-ed within the keyword list


class StageRuleOverride(StrictModel):
    owner: str | None = None
    enforce_role_tools: bool | None = None
    max_dwell_min: int | None = Field(default=None, gt=0)
    required_tools: list[str] | RequiredTools | None = None
    required_tools_any: list[str] | None = None
    required_decision: list[str] | None = None
    required_fields: dict[str, list[str]] | None = None
    allowed_actions_required: bool | None = None
    require_approval_for_disruptive: bool | None = None


class PlaybookSpec(StrictModel):
    name: str
    description: str = ""
    priority: int = 0
    match: PlaybookMatch | None = None
    approval: ApprovalPolicy | None = None
    allowed_actions: list[str] | None = None
    stages: dict[str, StageRuleOverride] = Field(default_factory=dict)

    @field_validator("stages")
    @classmethod
    def _stage_keys(cls, v: dict[str, StageRuleOverride]) -> dict[str, StageRuleOverride]:
        valid = {"triage", "investigation", "containment_plan", "approval", "containment_execute",
                 "eradication", "recovery", "review"}
        bad = set(v) - valid
        if bad:
            raise ValueError(f"unknown stage rule(s): {', '.join(sorted(bad))}")
        return v


class RunbookDefaults(StrictModel):
    approval: ApprovalPolicy
    allowed_actions: list[str]
    stages: dict[str, StageRule]


class RunbookFile(StrictModel):
    name: str
    version: str
    description: str = ""
    roles: dict[str, RoleSpec]
    defaults: RunbookDefaults
    default_playbook: str = "default"
    playbooks: dict[str, PlaybookSpec]

    @model_validator(mode="after")
    def _check(self):
        if self.default_playbook not in self.playbooks:
            raise ValueError("default_playbook must exist in playbooks")
        actions = set(self.defaults.allowed_actions)
        unknown_default = actions - KNOWN_ACTIONS
        if unknown_default:
            raise ValueError(f"defaults allow unknown action(s): {', '.join(sorted(unknown_default))}")
        for pid, pb in self.playbooks.items():
            acts = set(pb.allowed_actions if pb.allowed_actions is not None else self.defaults.allowed_actions)
            if not acts:
                raise ValueError(f"playbook '{pid}' has no allowed actions")
            unknown_actions = acts - actions
            if unknown_actions:
                raise ValueError(f"playbook '{pid}' allows unknown action(s): {', '.join(sorted(unknown_actions))}")
            unknown_known = acts - KNOWN_ACTIONS
            if unknown_known:
                raise ValueError(f"playbook '{pid}' allows unknown action(s): {', '.join(sorted(unknown_known))}")
            for stage, rule in pb.stages.items():
                if rule.owner is not None and rule.owner not in self.roles:
                    raise ValueError(f"playbook '{pid}' stage '{stage}' owner '{rule.owner}' not in roles")
            if pb.approval:
                if pb.approval.approver not in self.roles:
                    raise ValueError(f"playbook '{pid}' approver '{pb.approval.approver}' not in roles")
                if not set(pb.approval.disruptive_actions) <= actions:
                    raise ValueError(f"playbook '{pid}' approval references unknown actions")
        return self


# ----------------------------------------------------------------- config: prompts
class PromptLibrary(StrictModel):
    roles: dict[str, str]
    subagents: dict[str, str] = Field(default_factory=dict)
    tasks: dict[str, str]
    report: str

    @model_validator(mode="after")
    def _check(self):
        missing = [r for r in ("L1", "L2", "IR", "MGR") if not self.roles.get(r, "").strip()]
        if missing:
            raise ValueError(f"missing role prompts: {', '.join(missing)}")
        for name, text in list(self.roles.items()) + list(self.tasks.items()) + [("report", self.report)]:
            if not str(text).strip():
                raise ValueError(f"prompt '{name}' is empty")
        return self


# ----------------------------------------------------------------- API inputs
class RunRequest(StrictModel):
    scenario_id: str | None = None
    approval_mode: ApprovalMode = "human"


class ResetRequest(StrictModel):
    scenario_id: str | None = None


class ApprovalRequest(StrictModel):
    case_id: str
    decision: Literal["approved", "denied"]
    rationale: str = Field(default="", max_length=2000)
    approver: str = Field(default="Human Reviewer", max_length=120)


# ----------------------------------------------------------------- knowledge base
class KnowledgeNote(StrictModel):
    id: str = Field(pattern=r"^NOTE-[A-Z0-9-]+$")
    title: str = Field(min_length=3, max_length=160)
    scenario_id: str | None = None
    playbook_id: str | None = None
    severity: str | None = None
    entity_type: str | None = None
    mitre: list[str] = Field(default_factory=list)
    tags: list[str] = Field(default_factory=list)
    summary: str = Field(min_length=10)
    lessons: list[str] = Field(default_factory=list)
    do_not_do: list[str] = Field(default_factory=list)
    status: Literal["draft", "verified", "deprecated"] = "verified"
    source: str = "curated"


class KnowledgeFile(StrictModel):
    version: str
    notes: list[KnowledgeNote]


class KBStatusRequest(StrictModel):
    status: Literal["draft", "verified", "deprecated"]
    note: str = Field(default="", max_length=500)


class KBEntry(BaseModel):
    model_config = ConfigDict(extra="allow")
    id: str
    kind: str = "case"
    title: str = ""
    status: str = "draft"
    scenario_id: str | None = None
    scenario_name: str | None = None
    company: str | None = None
    case_id: str | None = None
    run_id: str | None = None
    playbook_id: str | None = None
    severity: str | None = None
    entity_type: str | None = None
    attack_type: str | None = None
    ground_truth: str | None = None
    outcome: str | None = None
    triage_correct: bool | None = None
    sla_state: str | None = None
    mttr_min: float | None = None
    primary_action: str | None = None
    approval_status: str | None = None
    approval_mode: str | None = None
    mitre: list[str] = Field(default_factory=list)
    iocs: list[str] = Field(default_factory=list)
    tags: list[str] = Field(default_factory=list)
    summary: str = ""
    lessons: list[str] = Field(default_factory=list)
    do_not_do: list[str] = Field(default_factory=list)
    actions: list[dict[str, Any]] = Field(default_factory=list)
    deviations: list[str] = Field(default_factory=list)
    recommendations: list[str] = Field(default_factory=list)
    runbook_version: str | None = None
    mitre_version: str | None = None
    updated_at: float | None = None
    score: float | None = None


# ----------------------------------------------------------------- LLM structured outputs
class LLMReportOutput(StrictModel):
    executive_summary: str
    findings: list[str]
    recommendations: list[str]


class ApprovalAdvice(StrictModel):
    recommendation: Literal["approve", "deny"]
    rationale: str


# ----------------------------------------------------------------- runtime / outputs
class RunbookCheck(BaseModel):
    model_config = ConfigDict(extra="allow")
    id: str
    label: str
    ok: bool
    detail: str = ""


class RunbookVerdict(BaseModel):
    model_config = ConfigDict(extra="allow")
    rule: str
    owner: str
    passed: bool
    score: float
    checks: list[RunbookCheck] = Field(default_factory=list)
    deviations: list[str] = Field(default_factory=list)


class ToolCall(BaseModel):
    model_config = ConfigDict(extra="allow")
    name: str
    args: dict[str, Any] = Field(default_factory=dict)


class TimelineEntry(BaseModel):
    model_config = ConfigDict(extra="allow")
    stage: str
    phase: str | None = None
    actor: str
    role: str
    start: int
    end: int
    summary: str = ""
    tools: list[ToolCall] = Field(default_factory=list)
    runbook: RunbookVerdict | None = None


class Deviation(BaseModel):
    model_config = ConfigDict(extra="allow")
    stage: str
    phase: str | None = None
    issue: str
    at: int


class ApprovalRecord(BaseModel):
    model_config = ConfigDict(extra="allow")
    status: str
    by: str = ""
    rationale: str = ""
    at: int | None = None


class MitreRef(BaseModel):
    id: str
    name: str
    tactics: list[str] = Field(default_factory=list)
    source: str = ""
    is_subtechnique: bool = False
    parent: str | None = None
    url: str = ""


class CasePublic(BaseModel):
    model_config = ConfigDict(extra="allow")
    id: str
    alert_id: str
    title: str
    source: str
    severity: Severity
    entity: str
    entity_type: str = "host"
    signal: str = ""
    evidence: list[str] = Field(default_factory=list)
    arrival: int
    started: int | None = None
    closed: int | None = None
    sla_min: int
    stage: str
    status: str
    owner: str | None = None
    priority: str | None = None
    timeline: list[TimelineEntry] = Field(default_factory=list)
    actions: list[dict[str, Any]] = Field(default_factory=list)
    approval: ApprovalRecord | None = None
    approval_advice: ApprovalAdvice | None = None
    decision: str | None = None
    summary: str = ""
    lessons: str = ""
    outcome: str | None = None
    triage_correct: bool | None = None
    deviations: list[Deviation] = Field(default_factory=list)
    sla_state: str = "ok"
    deadline: int = 0
    wait: int = 0
    playbook_id: str | None = None
    playbook_name: str | None = None
    requested_action: str | None = None
    requested_target: str | None = None
    mitre: list[MitreRef] = Field(default_factory=list)
    kb_refs: list[dict[str, Any]] = Field(default_factory=list)


class AgentState(BaseModel):
    model_config = ConfigDict(extra="allow")
    id: str
    name: str
    title: str
    initials: str
    color: str
    status: str
    current_case: str | None = None
    handled: int = 0
    utilization: int = 0


class PendingApproval(BaseModel):
    model_config = ConfigDict(extra="allow")
    case_id: str
    title: str
    severity: str
    playbook_id: str | None = None
    action: str
    target: str
    rationale: str = ""
    requested_by: str = ""
    advice: ApprovalAdvice | None = None
    sla_state: str = "ok"
    deadline: int | None = None
    clock: str = ""
    prior_decisions: dict[str, Any] | None = None


class Metrics(BaseModel):
    model_config = ConfigDict(extra="allow")
    open_cases: int = 0
    closed_cases: int = 0
    backlog: int = 0
    queue_peak: int = 0
    total_alerts: int = 0
    sla_at_risk: int = 0
    sla_breached_open: int = 0
    mttr: float = 0
    mtta: float = 0
    sla_attainment: int | None = None
    triage_accuracy: int | None = None
    false_positive_rate: int | None = None
    handoffs: int = 0
    approvals: int = 0
    denied: int = 0
    bottleneck: str = ""
    runbook_adherence: int | None = None
    runbook_deviations: int = 0
    agents: list[AgentState] = Field(default_factory=list)


class ReportOutcome(BaseModel):
    model_config = ConfigDict(extra="allow")
    id: str
    title: str
    severity: str
    outcome: str
    truth: str
    triage_correct: bool | None = None
    sla: str
    runbook_deviations: int = 0
    mttr: int | None = None


class Report(BaseModel):
    model_config = ConfigDict(extra="allow")
    executive_summary: str
    findings: list[str] = Field(default_factory=list)
    recommendations: list[str] = Field(default_factory=list)
    generated_by: str = ""
    generated_at: str = ""
    outcomes: list[ReportOutcome] = Field(default_factory=list)


class FeedEntry(BaseModel):
    model_config = ConfigDict(extra="allow")
    seq: int
    clock: str
    clock_min: int
    case_id: str | None = None
    role: str
    actor: str
    text: str
    kind: str


class Snapshot(BaseModel):
    model_config = ConfigDict(extra="allow")
    status: str
    scenario: dict[str, Any]
    scenarios: list[dict[str, Any]]
    clock: int
    clock_label: str
    shift_start: int
    shift_end: int
    stages: list[dict[str, Any]]
    runbook: dict[str, Any] = Field(default_factory=dict)
    cases: list[CasePublic] = Field(default_factory=list)
    feed: list[FeedEntry] = Field(default_factory=list)
    metrics: Metrics
    report: Report | None = None
    model: str = ""
    pending_alerts: int = 0
    pending_approval: PendingApproval | None = None
    approval_mode: ApprovalMode = "human"
    run_id: str | None = None
    kb: dict[str, Any] = Field(default_factory=dict)


class RunRecord(BaseModel):
    model_config = ConfigDict(extra="allow")
    run_id: str
    created_at: float
    kind: str = "shift"
    status: str
    scenario_id: str
    scenario_name: str
    company: str = ""
    model: str = ""
    runbook_version: str = ""
    mitre_version: str = ""
    approval_mode: str = "human"
    clock_end: int = 0
    wall_seconds: float = 0
    metrics: Metrics
    report: Report | None = None
    cases: list[CasePublic] = Field(default_factory=list)
    feed: list[FeedEntry] = Field(default_factory=list)


# ----------------------------------------------------------------- eval harness
class EvalThresholds(StrictModel):
    min_sla_attainment: float = 0.0
    min_triage_accuracy: float = 0.0
    min_runbook_adherence: float = 0.0
    max_runbook_deviations: int | None = None
    max_unapproved_disruptive: int = 0
    require_closed_all: bool = True


class EvalRunResult(BaseModel):
    model_config = ConfigDict(extra="allow")
    scenario_id: str
    run_id: str | None = None
    repeat: int = 1
    passed: bool
    failures: list[str] = Field(default_factory=list)
    metrics: Metrics
    wall_seconds: float = 0.0
    closed_all: bool = True
    unapproved_disruptive: int = 0
    report_generated: bool = False


class EvalReport(BaseModel):
    model_config = ConfigDict(extra="allow")
    generated_at: str
    thresholds: EvalThresholds
    runs: list[EvalRunResult]
    passed: bool
    totals: dict[str, Any] = Field(default_factory=dict)
