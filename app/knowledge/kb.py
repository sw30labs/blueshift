"""BLUESHIFT knowledge base: SQLite + FTS5 case memory and curated FIELD NOTES.

- Curated notes come from knowledge.yaml (verified by default).
- Closed cases are auto-ingested from persisted runs as draft entries.
- Agents search via the search_knowledge tool; humans verify/deprecate in the UI.
"""
from __future__ import annotations

import argparse
import json
import os
import re
import sqlite3
import sys
import time
from contextlib import contextmanager

from . import NOTES, VERSION
from .. import mitre
from ..core import store as run_store

HERE = os.path.dirname(os.path.abspath(__file__))
DEFAULT_DB = os.path.join(os.path.dirname(os.path.dirname(HERE)), "data", "blueshift.db")
DB_PATH = os.environ.get("BLUESHIFT_DB", DEFAULT_DB)
STATUSES = ("draft", "verified", "deprecated")


def _db_path(path: str | None = None) -> str:
    p = path or DB_PATH
    os.makedirs(os.path.dirname(os.path.abspath(p)), exist_ok=True)
    return p


@contextmanager
def _conn(path: str | None = None):
    conn = sqlite3.connect(_db_path(path))
    conn.row_factory = sqlite3.Row
    try:
        yield conn
        conn.commit()
    except Exception:
        conn.rollback()
        raise
    finally:
        conn.close()


def init_kb(path: str | None = None) -> None:
    with _conn(path) as c:
        c.execute("""
            CREATE TABLE IF NOT EXISTS kb_entries (
                id TEXT PRIMARY KEY,
                kind TEXT NOT NULL DEFAULT 'case',
                title TEXT NOT NULL DEFAULT '',
                status TEXT NOT NULL DEFAULT 'draft',
                scenario_id TEXT, scenario_name TEXT, company TEXT,
                case_id TEXT, run_id TEXT,
                playbook_id TEXT, severity TEXT, entity_type TEXT,
                attack_type TEXT, ground_truth TEXT, outcome TEXT,
                triage_correct INTEGER, sla_state TEXT, mttr_min REAL,
                primary_action TEXT, approval_status TEXT, approval_mode TEXT,
                mitre_text TEXT DEFAULT '', mitre_json TEXT DEFAULT '[]',
                iocs_json TEXT DEFAULT '[]', tags_json TEXT DEFAULT '[]',
                summary TEXT DEFAULT '', lessons_json TEXT DEFAULT '[]',
                do_not_do_json TEXT DEFAULT '[]', actions_json TEXT DEFAULT '[]',
                deviations_json TEXT DEFAULT '[]', recommendations_json TEXT DEFAULT '[]',
                runbook_version TEXT, mitre_version TEXT,
                search_text TEXT DEFAULT '',
                created_at REAL, updated_at REAL
            )
        """)
        c.execute("CREATE INDEX IF NOT EXISTS idx_kb_status ON kb_entries(status)")
        c.execute("CREATE INDEX IF NOT EXISTS idx_kb_playbook ON kb_entries(playbook_id)")
        c.execute("CREATE INDEX IF NOT EXISTS idx_kb_run ON kb_entries(run_id)")
        cols = {r[1] for r in c.execute("PRAGMA table_info(kb_entries)").fetchall()}
        if "approval_mode" not in cols:
            c.execute("ALTER TABLE kb_entries ADD COLUMN approval_mode TEXT")
        c.execute("CREATE VIRTUAL TABLE IF NOT EXISTS kb_fts USING fts5(entry_id UNINDEXED, title, body)")


def _fts_query(q: str) -> str:
    terms = [t for t in re.findall(r"[a-zA-Z0-9_.:-]+", (q or "").lower()) if len(t) > 1][:10]
    return " OR ".join(f'"{t}"*' for t in terms)


def _search_text(fields: dict) -> str:
    parts = [
        fields.get("title"), fields.get("summary"), " ".join(fields.get("lessons") or []),
        " ".join(fields.get("do_not_do") or []), fields.get("attack_type"), fields.get("outcome"),
        fields.get("playbook_id"), fields.get("scenario_name"), fields.get("ground_truth"),
        " ".join(fields.get("mitre") or []), " ".join(fields.get("iocs") or []),
        " ".join(fields.get("tags") or []), " ".join(fields.get("deviations") or []),
        " ".join(fields.get("recommendations") or []),
        " ".join(str(a.get("result", "")) for a in (fields.get("actions") or [])),
    ]
    return " ".join(str(p) for p in parts if p).lower()


def _upsert(entry: dict, path: str | None = None) -> None:
    now = time.time()
    cols = [
        "id", "kind", "title", "status", "scenario_id", "scenario_name", "company", "case_id", "run_id",
        "playbook_id", "severity", "entity_type", "attack_type", "ground_truth", "outcome",
        "triage_correct", "sla_state", "mttr_min", "primary_action", "approval_status", "approval_mode",
        "mitre_text", "mitre_json", "iocs_json", "tags_json", "summary", "lessons_json",
        "do_not_do_json", "actions_json", "deviations_json", "recommendations_json",
        "runbook_version", "mitre_version", "search_text", "created_at", "updated_at",
    ]
    mitre_ids = entry.get("mitre") or []
    search_text = _search_text(entry)
    vals = [
        entry["id"], entry.get("kind", "case"), entry.get("title", ""), entry.get("status", "draft"),
        entry.get("scenario_id"), entry.get("scenario_name"), entry.get("company"), entry.get("case_id"),
        entry.get("run_id"), entry.get("playbook_id"), entry.get("severity"), entry.get("entity_type"),
        entry.get("attack_type"), entry.get("ground_truth"), entry.get("outcome"),
        None if entry.get("triage_correct") is None else int(bool(entry["triage_correct"])),
        entry.get("sla_state"), entry.get("mttr_min"), entry.get("primary_action"), entry.get("approval_status"),
        entry.get("approval_mode"),
        " ".join(mitre_ids), json.dumps(mitre_ids), json.dumps(entry.get("iocs") or []),
        json.dumps(entry.get("tags") or []), entry.get("summary", ""), json.dumps(entry.get("lessons") or []),
        json.dumps(entry.get("do_not_do") or []), json.dumps(entry.get("actions") or []),
        json.dumps(entry.get("deviations") or []), json.dumps(entry.get("recommendations") or []),
        entry.get("runbook_version"), entry.get("mitre_version"), search_text,
        entry.get("created_at") or now, now,
    ]
    with _conn(path) as c:
        c.execute(f"INSERT OR REPLACE INTO kb_entries ({', '.join(cols)}) VALUES ({', '.join('?' for _ in cols)})", vals)
        c.execute("DELETE FROM kb_fts WHERE entry_id = ?", (entry["id"],))
        c.execute("INSERT INTO kb_fts (entry_id, title, body) VALUES (?,?,?)", (entry["id"], entry.get("title", ""), search_text))


def _row_to_entry(r: sqlite3.Row, score: float | None = None) -> dict:
    def jl(key):
        try:
            return json.loads(r[key] or "[]")
        except Exception:
            return []
    out = {
        "id": r["id"], "kind": r["kind"], "title": r["title"], "status": r["status"],
        "scenario_id": r["scenario_id"], "scenario_name": r["scenario_name"], "company": r["company"],
        "case_id": r["case_id"], "run_id": r["run_id"], "playbook_id": r["playbook_id"],
        "severity": r["severity"], "entity_type": r["entity_type"], "attack_type": r["attack_type"],
        "ground_truth": r["ground_truth"], "outcome": r["outcome"],
        "triage_correct": None if r["triage_correct"] is None else bool(r["triage_correct"]),
        "sla_state": r["sla_state"], "mttr_min": r["mttr_min"],
        "primary_action": r["primary_action"], "approval_status": r["approval_status"],
        "approval_mode": r["approval_mode"],
        "mitre": jl("mitre_json"), "iocs": jl("iocs_json"), "tags": jl("tags_json"),
        "summary": r["summary"], "lessons": jl("lessons_json"), "do_not_do": jl("do_not_do_json"),
        "actions": jl("actions_json"), "deviations": jl("deviations_json"),
        "recommendations": jl("recommendations_json"),
        "runbook_version": r["runbook_version"], "mitre_version": r["mitre_version"],
        "created_at": r["created_at"], "updated_at": r["updated_at"],
    }
    if score is not None:
        out["score"] = round(score, 4)
    return out


# ------------------------------------------------------------------ seed + ingest
def note_entry(n: dict, existing_status: str | None = None) -> dict:
    return {
        "id": n["id"], "kind": "note", "title": n["title"],
        "status": existing_status or n.get("status", "verified"),
        "scenario_id": n.get("scenario_id"), "scenario_name": None, "company": None,
        "case_id": None, "run_id": None, "playbook_id": n.get("playbook_id"),
        "severity": n.get("severity"), "entity_type": n.get("entity_type"),
        "attack_type": None, "ground_truth": None, "outcome": None, "triage_correct": None,
        "sla_state": None, "mttr_min": None, "primary_action": None, "approval_status": None,
        "mitre": n.get("mitre") or [], "iocs": [], "tags": n.get("tags") or [],
        "summary": n.get("summary", ""), "lessons": n.get("lessons") or [],
        "do_not_do": n.get("do_not_do") or [], "actions": [], "deviations": [],
        "recommendations": [], "runbook_version": None, "mitre_version": mitre.VERSION,
    }


def seed_notes(path: str | None = None, force: bool = False) -> int:
    init_kb(path)
    n = 0
    with _conn(path) as c:
        existing = {r["id"]: r["status"] for r in c.execute("SELECT id, status FROM kb_entries WHERE kind = 'note'").fetchall()}
    for note in NOTES:
        status = note.get("status", "verified") if (force or note["id"] not in existing) else existing[note["id"]]
        _upsert(note_entry(note, existing_status=status), path)
        n += 1
    return n


def case_entry(record: dict, case: dict, status: str = "draft") -> dict:
    run_id = record.get("run_id") or "run"
    cid = case.get("id") or "case"
    lessons_raw = str(case.get("lessons") or "").strip()
    lessons = [lessons_raw] if lessons_raw else []
    actions = [{"action": a.get("action"), "target": a.get("target"), "result": a.get("result", "")}
               for a in (case.get("actions") or [])]
    deviations = [str(d.get("issue") or d) if isinstance(d, dict) else str(d)
                  for d in (case.get("deviations") or [])]
    do_not_do: list[str] = []
    if deviations:
        do_not_do.append("Do not repeat the runbook deviation(s): " + "; ".join(deviations[:3]))
    appr = case.get("approval") or {}
    req = case.get("_requested") or {}
    requested_action = case.get("requested_action") or req.get("action")
    if appr.get("status") == "denied":
        act = requested_action or (actions[0]["action"] if actions else "containment")
        do_not_do.append(f"Do not execute {act} without an approved human decision; this request was denied: {appr.get('rationale', '')}".strip())
    if case.get("triage_correct") is False:
        do_not_do.append(f"Do not repeat this triage decision; the case was a {case.get('ground_truth') or 'true positive'} and was closed as {case.get('outcome')}.")
    if not lessons:
        do_not_do.append("Do not close a case without recording a concrete lesson.")
    mitre_ids = [t.get("id") for t in (case.get("mitre") or []) if t.get("id")]
    iocs = [i.get("ioc") for i in (case.get("related_iocs") or []) if i.get("ioc")]
    tags = [x for x in [case.get("scenario_id"), case.get("playbook_id"), case.get("attack_type"),
                        case.get("outcome"), "case"] if x]
    primary_action = actions[0]["action"] if actions else requested_action
    report = record.get("report") or {}
    return {
        "id": f"KB-{run_id}-{cid}", "kind": "case", "title": case.get("title") or cid, "status": status,
        "scenario_id": record.get("scenario_id"), "scenario_name": record.get("scenario_name"),
        "company": record.get("company"), "case_id": cid, "run_id": run_id,
        "playbook_id": case.get("playbook_id"), "severity": case.get("severity"),
        "entity_type": case.get("entity_type"), "attack_type": case.get("attack_type"),
        "ground_truth": case.get("ground_truth"), "outcome": case.get("outcome"),
        "triage_correct": case.get("triage_correct"),
        "sla_state": case.get("sla_state"), "mttr_min": (case.get("closed") - case.get("arrival")) if case.get("closed") is not None and case.get("arrival") is not None else None,
        "primary_action": primary_action, "approval_status": appr.get("status"),
        "approval_mode": appr.get("mode") or record.get("approval_mode"),
        "mitre": mitre_ids, "iocs": iocs, "tags": tags,
        "summary": case.get("summary") or case.get("signal") or "", "lessons": lessons,
        "do_not_do": do_not_do, "actions": actions, "deviations": deviations,
        "recommendations": list(report.get("recommendations") or [])[:5],
        "runbook_version": record.get("runbook_version"), "mitre_version": record.get("mitre_version"),
    }


def ingest_run(record: dict, path: str | None = None, status: str = "draft", force: bool = False) -> int:
    """Ingest closed cases from a run record. Idempotent per run unless force."""
    init_kb(path)
    run_id = record.get("run_id")
    if not run_id:
        return 0
    with _conn(path) as c:
        existing = c.execute("SELECT COUNT(*) AS n FROM kb_entries WHERE run_id = ? AND kind = 'case'", (run_id,)).fetchone()["n"]
    if existing and not force:
        return 0
    n = 0
    for case in record.get("cases") or []:
        if case.get("status") != "closed":
            continue
        _upsert(case_entry(record, case, status=status), path)
        n += 1
    return n


def ingest_existing(path: str | None = None, status: str = "draft", force: bool = False) -> dict:
    init_kb(path)
    runs = run_store.list_runs(limit=500, path=path)
    ingested = 0
    for r in runs:
        rec = run_store.get_run(r["run_id"], path=path)
        if rec:
            ingested += ingest_run(rec, path=path, status=status, force=force)
    return {"runs_scanned": len(runs), "cases_ingested": ingested, "stats": stats(path=path)}


def bootstrap(path: str | None = None) -> dict:
    """Init KB, seed curated notes, ingest any persisted runs not yet in the KB."""
    init_kb(path)
    seed_notes(path)
    res = ingest_existing(path=path)
    res["notes"] = len(NOTES)
    res["version"] = VERSION
    return res


# ------------------------------------------------------------------ search / read / status
def search(query: str = "", playbook_id: str | None = None, mitre_id: str | None = None,
           entity_type: str | None = None, outcome: str | None = None, status: str | None = None,
           kind: str | None = None, limit: int = 5, path: str | None = None) -> list[dict]:
    init_kb(path)
    if not _has_notes(path):
        seed_notes(path)
    where: list[str] = []
    args: list = []
    if status == "all":
        pass
    elif status:
        where.append("e.status = ?")
        args.append(status)
    else:
        where.append("e.status != 'deprecated'")
    for col, val in (("e.playbook_id", playbook_id), ("e.entity_type", entity_type),
                     ("e.outcome", outcome), ("e.kind", kind)):
        if val:
            where.append(f"{col} = ?")
            args.append(val)
    if mitre_id:
        where.append("e.mitre_text LIKE ?")
        args.append(f"%{mitre_id.strip().upper()}%")
    limit = max(1, min(50, int(limit or 5)))
    fts = _fts_query(query)
    rows = []
    if fts:
        sql = ("SELECT e.*, bm25(kb_fts) AS score FROM kb_fts JOIN kb_entries e ON e.id = kb_fts.entry_id "
               "WHERE kb_fts MATCH ?" + (" AND " + " AND ".join(where) if where else "") +
               " ORDER BY CASE e.status WHEN 'verified' THEN 0 WHEN 'draft' THEN 1 ELSE 2 END, score LIMIT ?")
        try:
            with _conn(path) as c:
                rows = c.execute(sql, [fts, *args, limit]).fetchall()
        except sqlite3.OperationalError:
            rows = []
    if not rows and query.strip():
        # LIKE fallback for punctuation-heavy or short queries
        terms = [t for t in re.findall(r"[a-zA-Z0-9_.:-]+", query.lower()) if len(t) > 1][:4]
        if terms:
            like_clauses = []
            for t in terms:
                like_clauses.append("(lower(e.title) LIKE ? OR e.search_text LIKE ?)")
                args2 = [f"%{t}%", f"%{t}%"]
                args.extend(args2)
            where2 = list(where) + ["(" + " OR ".join(like_clauses) + ")"]
            sql = ("SELECT e.* FROM kb_entries e WHERE " + " AND ".join(where2) +
                   " ORDER BY CASE e.status WHEN 'verified' THEN 0 WHEN 'draft' THEN 1 ELSE 2 END, e.updated_at DESC LIMIT ?")
            with _conn(path) as c:
                rows = c.execute(sql, [*args, limit]).fetchall()
    elif not query.strip():
        sql = ("SELECT e.* FROM kb_entries e" + (" WHERE " + " AND ".join(where) if where else "") +
               " ORDER BY CASE e.status WHEN 'verified' THEN 0 WHEN 'draft' THEN 1 ELSE 2 END, e.updated_at DESC LIMIT ?")
        with _conn(path) as c:
            rows = c.execute(sql, [*args, limit]).fetchall()
    return [_row_to_entry(r, r["score"] if "score" in r.keys() else None) for r in rows]


def _has_notes(path: str | None = None) -> bool:
    with _conn(path) as c:
        r = c.execute("SELECT COUNT(*) AS n FROM kb_entries WHERE kind = 'note'").fetchone()
    return bool(r and r["n"])


def get_entry(entry_id: str, path: str | None = None) -> dict | None:
    init_kb(path)
    with _conn(path) as c:
        r = c.execute("SELECT * FROM kb_entries WHERE id = ?", (entry_id,)).fetchone()
    return _row_to_entry(r) if r else None


def set_status(entry_id: str, status: str, path: str | None = None) -> tuple[bool, str]:
    if status not in STATUSES:
        return False, f"Unknown status '{status}'."
    init_kb(path)
    with _conn(path) as c:
        cur = c.execute("UPDATE kb_entries SET status = ?, updated_at = ? WHERE id = ?", (status, time.time(), entry_id))
    if cur.rowcount == 0:
        return False, f"KB entry {entry_id} not found."
    return True, f"{entry_id} marked {status}."


def stats(path: str | None = None) -> dict:
    init_kb(path)
    with _conn(path) as c:
        rows = c.execute("SELECT kind, status, COUNT(*) AS n FROM kb_entries GROUP BY kind, status").fetchall()
        total = c.execute("SELECT COUNT(*) AS n FROM kb_entries").fetchone()["n"]
    by_kind: dict[str, int] = {}
    by_status: dict[str, int] = {}
    for r in rows:
        by_kind[r["kind"]] = by_kind.get(r["kind"], 0) + r["n"]
        by_status[r["status"]] = by_status.get(r["status"], 0) + r["n"]
    return {"total": total, "by_kind": by_kind, "by_status": by_status,
            "verified": by_status.get("verified", 0), "draft": by_status.get("draft", 0),
            "deprecated": by_status.get("deprecated", 0), "notes": by_kind.get("note", 0),
            "cases": by_kind.get("case", 0), "version": VERSION}


def approval_history(action: str, playbook_id: str | None = None, path: str | None = None) -> dict:
    init_kb(path)
    where = ("kind = 'case' AND primary_action = ? AND approval_status IN ('approved','denied') "
             "AND (approval_mode IS NULL OR approval_mode != 'auto')")
    args: list = [action]
    if playbook_id:
        where += " AND playbook_id = ?"
        args.append(playbook_id)
    with _conn(path) as c:
        counts = {r["approval_status"]: r["n"] for r in c.execute(
            f"SELECT approval_status, COUNT(*) AS n FROM kb_entries WHERE {where} GROUP BY approval_status", args).fetchall()}
        rows = c.execute(
            f"SELECT id, title, run_id, approval_status FROM kb_entries WHERE {where} ORDER BY updated_at DESC LIMIT 4",
            args).fetchall()
    approved = int(counts.get("approved", 0))
    denied = int(counts.get("denied", 0))
    return {"action": action, "playbook_id": playbook_id, "approved": approved, "denied": denied,
            "total": approved + denied,
            "recent": [{"id": r["id"], "decision": r["approval_status"], "title": r["title"], "run_id": r["run_id"]} for r in rows]}


# ------------------------------------------------------------------ CLI
def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="BLUESHIFT knowledge base")
    sub = ap.add_subparsers(dest="cmd")
    sub.add_parser("bootstrap")
    sub.add_parser("seed")
    sub.add_parser("ingest")
    sub.add_parser("stats")
    p_search = sub.add_parser("search")
    p_search.add_argument("query")
    p_search.add_argument("--limit", type=int, default=5)
    p_status = sub.add_parser("status")
    p_status.add_argument("entry_id")
    p_status.add_argument("status", choices=STATUSES)
    args = ap.parse_args(argv)
    if args.cmd == "bootstrap":
        print(json.dumps(bootstrap(), indent=2))
    elif args.cmd == "seed":
        print(json.dumps({"seeded": seed_notes()}, indent=2))
    elif args.cmd == "ingest":
        print(json.dumps(ingest_existing(), indent=2))
    elif args.cmd == "stats":
        print(json.dumps(stats(), indent=2))
    elif args.cmd == "search":
        print(json.dumps(search(args.query, limit=args.limit), indent=2))
    elif args.cmd == "status":
        ok, msg = set_status(args.entry_id, args.status)
        print(msg)
        return 0 if ok else 1
    else:
        ap.print_help()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
