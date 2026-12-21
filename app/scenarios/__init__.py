"""Load BLUESHIFT scenarios from scenarios.yaml with Pydantic validation + MITRE checks."""
import os

import yaml

from .. import mitre
from ..core.schemas import ScenariosFile

HERE = os.path.dirname(os.path.abspath(__file__))
SCENARIOS_FILE = os.environ.get("BLUESHIFT_SCENARIOS_FILE", os.path.join(HERE, "scenarios.yaml"))


def load_scenarios(path: str | None = None) -> dict:
    path = path or SCENARIOS_FILE
    with open(path, "r", encoding="utf-8") as f:
        raw = yaml.safe_load(f) or {}
    doc = ScenariosFile.model_validate(raw)
    data = doc.model_dump(mode="python")
    # validate every ATT&CK reference against the local v20 catalog
    unknown: list[str] = []
    for sc in data["scenarios"].values():
        for alert in sc["alerts"]:
            unknown += [f"{alert['id']}:{t}" for t in mitre.validate_ids(alert.get("mitre") or [])]
        for ioc, info in sc["iocs"].items():
            unknown += [f"{ioc}:{t}" for t in mitre.validate_ids(info.get("mitre") or [])]
    if unknown:
        raise ValueError(f"{path}: unknown MITRE ATT&CK v{mitre.VERSION} technique(s): {', '.join(unknown)}")
    return {
        "scenarios": data["scenarios"],
        "shift_start": int(data["shift"]["start_min"]),
        "shift_end": int(data["shift"]["end_min"]),
        "sla_default": data["shift"]["sla_default"],
    }


_loaded = load_scenarios()
SCENARIOS = _loaded["scenarios"]
SHIFT_START = _loaded["shift_start"]
SHIFT_END = _loaded["shift_end"]
SLA_DEFAULT = _loaded["sla_default"]
