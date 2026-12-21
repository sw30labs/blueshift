"""Load BLUESHIFT FIELD NOTES (curated knowledge base) with Pydantic + MITRE validation."""
import os

import yaml

from .. import mitre
from ..core.schemas import KnowledgeFile
from ..scenarios import SCENARIOS

HERE = os.path.dirname(os.path.abspath(__file__))
KNOWLEDGE_FILE = os.environ.get("BLUESHIFT_KNOWLEDGE_FILE", os.path.join(HERE, "knowledge.yaml"))


def load_knowledge(path: str | None = None) -> dict:
    path = path or KNOWLEDGE_FILE
    with open(path, "r", encoding="utf-8") as f:
        raw = yaml.safe_load(f) or {}
    doc = KnowledgeFile.model_validate(raw)
    data = doc.model_dump(mode="python")
    ids = [n["id"] for n in data["notes"]]
    dupes = sorted({i for i in ids if ids.count(i) > 1})
    if dupes:
        raise ValueError(f"{path}: duplicate knowledge note id(s): {', '.join(dupes)}")
    unknown: list[str] = []
    for n in data["notes"]:
        unknown += [f"{n['id']}:{t}" for t in mitre.validate_ids(n.get("mitre") or [])]
        sid = n.get("scenario_id")
        if sid and sid not in SCENARIOS:
            raise ValueError(f"{path}: note '{n['id']}' references unknown scenario '{sid}'")
    if unknown:
        raise ValueError(f"{path}: unknown MITRE ATT&CK v{mitre.VERSION} technique(s): {', '.join(unknown)}")
    return data


_loaded = load_knowledge()
NOTES = _loaded["notes"]
VERSION = _loaded["version"]
