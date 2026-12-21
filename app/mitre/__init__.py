"""MITRE ATT&CK v20 catalog (Enterprise + Mobile) helpers.

Catalog is built by scripts/fetch_mitre.py into app/mitre/attack_v20.json.
"""
import json
import os

HERE = os.path.dirname(os.path.abspath(__file__))
CATALOG_FILE = os.environ.get("BLUESHIFT_MITRE_FILE", os.path.join(HERE, "attack_v20.json"))


def _load() -> dict:
    with open(CATALOG_FILE, "r", encoding="utf-8") as f:
        doc = json.load(f)
    if not isinstance(doc.get("techniques"), dict) or not doc["techniques"]:
        raise ValueError(f"{CATALOG_FILE}: empty MITRE ATT&CK catalog")
    return doc


CATALOG = _load()
VERSION = CATALOG.get("version", "unknown")
TECHNIQUES: dict[str, dict] = CATALOG["techniques"]
SOURCES: dict[str, dict] = CATALOG.get("sources", {})


def get(tid: str) -> dict | None:
    """Look up a technique or subtechnique by ID (case-insensitive, accepts 'mobile:T...')."""
    if not tid:
        return None
    raw = tid.strip().upper()
    t = TECHNIQUES.get(raw)
    if t:
        return t
    if raw.startswith("MOBILE:"):
        rest = raw.split(":", 1)[1]
        return TECHNIQUES.get("mobile:" + rest) or TECHNIQUES.get(rest)
    if raw.startswith("ENTERPRISE:"):
        rest = raw.split(":", 1)[1]
        return TECHNIQUES.get("enterprise:" + rest) or TECHNIQUES.get(rest)
    return TECHNIQUES.get("mobile:" + raw) or TECHNIQUES.get("enterprise:" + raw)


def resolve(tid: str) -> dict | None:
    t = get(tid)
    if not t:
        return None
    return {k: t[k] for k in ("id", "name", "tactics", "source", "is_subtechnique", "parent", "url")}


def validate_ids(ids: list[str]) -> list[str]:
    """Return the IDs that are not present in the v20 catalog."""
    return [i for i in (ids or []) if get(i) is None]


def describe(tid: str) -> str:
    t = get(tid)
    if not t:
        return f"{tid} (not in ATT&CK v{VERSION})"
    tactics = ", ".join(t.get("tactics") or [])
    return f"{t['id']} {t['name']} ({tactics}; {t['source']}{' sub-technique' if t.get('is_subtechnique') else ''})"


def search(query: str, limit: int = 8) -> list[dict]:
    q = (query or "").strip().lower()
    if not q:
        return []
    hits = []
    for t in TECHNIQUES.values():
        score = 0
        if t["id"].lower() == q:
            score += 100
        elif t["id"].lower().startswith(q):
            score += 50
        if q in t["name"].lower():
            score += 20
            if t["name"].lower().startswith(q):
                score += 10
        if q in (t.get("description") or "").lower():
            score += 2
        if q in " ".join(t.get("tactics") or []).lower():
            score += 5
        if score:
            hits.append((score, t))
    hits.sort(key=lambda x: (-x[0], x[1]["id"]))
    return [resolve(t["id"]) for _, t in hits[:limit] if resolve(t["id"])]


def lookup(identifier: str) -> dict | None:
    """Resolve an ID, exact name, or best text match."""
    t = get(identifier)
    if t:
        return t
    hits = search(identifier, limit=1)
    return get(hits[0]["id"]) if hits else None


def catalog_summary() -> dict:
    return {"version": VERSION, "sources": {k: {"version": v.get("version"), "techniques": v.get("techniques")}
                                            for k, v in SOURCES.items()}, "total": len(TECHNIQUES)}
