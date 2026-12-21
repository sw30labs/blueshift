"""Load BLUESHIFT prompts from prompts.yaml (Pydantic-validated)."""
import os
from string import Template

import yaml

from ..core.schemas import PromptLibrary

HERE = os.path.dirname(os.path.abspath(__file__))
PROMPTS_FILE = os.environ.get("BLUESHIFT_PROMPTS_FILE", os.path.join(HERE, "prompts.yaml"))


def _load(path: str | None = None) -> PromptLibrary:
    path = path or PROMPTS_FILE
    with open(path, "r", encoding="utf-8") as f:
        raw = yaml.safe_load(f) or {}
    try:
        return PromptLibrary.model_validate(raw)
    except Exception as e:
        raise ValueError(f"{path}: invalid prompt library: {e}") from e


_doc = _load()
ROLE_PROMPTS = {k: v.strip() for k, v in _doc.roles.items()}
SUBAGENT_PROMPTS = {k: v.strip() for k, v in _doc.subagents.items()}
TASK_PROMPTS = {k: v.strip() for k, v in _doc.tasks.items()}
REPORT_PROMPT = _doc.report.strip()


def task_prompt(name: str, **context) -> str:
    if name not in TASK_PROMPTS:
        raise KeyError(f"prompts.yaml: unknown task prompt '{name}'")
    return Template(TASK_PROMPTS[name]).safe_substitute(**context)


def report_prompt(**context) -> str:
    return Template(REPORT_PROMPT).safe_substitute(**context)
