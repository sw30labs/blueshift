"""SQLite persistence for BLUESHIFT runs (history, compare, eval results)."""
import json
import os
import sqlite3
import time
from contextlib import contextmanager

from .schemas import RunRecord

HERE = os.path.dirname(os.path.abspath(__file__))
DEFAULT_DB = os.path.join(os.path.dirname(os.path.dirname(HERE)), "data", "blueshift.db")
DB_PATH = os.environ.get("BLUESHIFT_DB", DEFAULT_DB)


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


def init_db(path: str | None = None) -> None:
    with _conn(path) as c:
        c.execute("""
            CREATE TABLE IF NOT EXISTS runs (
                run_id TEXT PRIMARY KEY,
                created_at REAL NOT NULL,
                kind TEXT NOT NULL DEFAULT 'shift',
                scenario_id TEXT NOT NULL,
                scenario_name TEXT NOT NULL,
                company TEXT DEFAULT '',
                status TEXT NOT NULL,
                model TEXT DEFAULT '',
                runbook_version TEXT DEFAULT '',
                mitre_version TEXT DEFAULT '',
                approval_mode TEXT DEFAULT 'human',
                clock_end INTEGER DEFAULT 0,
                wall_seconds REAL DEFAULT 0,
                metrics_json TEXT NOT NULL,
                report_json TEXT,
                cases_json TEXT NOT NULL,
                feed_json TEXT
            )
        """)
        c.execute("CREATE INDEX IF NOT EXISTS idx_runs_created ON runs(created_at DESC)")


def save_run(record: dict, path: str | None = None) -> str:
    """Validate and upsert a run record. Returns run_id."""
    rec = RunRecord.model_validate(record)
    init_db(path)
    with _conn(path) as c:
        c.execute("""
            INSERT INTO runs (run_id, created_at, kind, scenario_id, scenario_name, company, status, model,
                              runbook_version, mitre_version, approval_mode, clock_end, wall_seconds,
                              metrics_json, report_json, cases_json, feed_json)
            VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)
            ON CONFLICT(run_id) DO UPDATE SET
                created_at=excluded.created_at, kind=excluded.kind, scenario_id=excluded.scenario_id,
                scenario_name=excluded.scenario_name, company=excluded.company, status=excluded.status,
                model=excluded.model, runbook_version=excluded.runbook_version, mitre_version=excluded.mitre_version,
                approval_mode=excluded.approval_mode, clock_end=excluded.clock_end, wall_seconds=excluded.wall_seconds,
                metrics_json=excluded.metrics_json, report_json=excluded.report_json,
                cases_json=excluded.cases_json, feed_json=excluded.feed_json
        """, (
            rec.run_id, rec.created_at, rec.kind, rec.scenario_id, rec.scenario_name, rec.company, rec.status,
            rec.model, rec.runbook_version, rec.mitre_version, rec.approval_mode, rec.clock_end, rec.wall_seconds,
            json.dumps(rec.metrics.model_dump(mode="json")),
            json.dumps(rec.report.model_dump(mode="json")) if rec.report else None,
            json.dumps([c.model_dump(mode="json") for c in rec.cases]),
            json.dumps([f.model_dump(mode="json") for f in rec.feed]),
        ))
    return rec.run_id


def _row_to_summary(r: sqlite3.Row) -> dict:
    return {
        "run_id": r["run_id"], "created_at": r["created_at"], "kind": r["kind"],
        "scenario_id": r["scenario_id"], "scenario_name": r["scenario_name"], "company": r["company"],
        "status": r["status"], "model": r["model"], "runbook_version": r["runbook_version"],
        "mitre_version": r["mitre_version"], "approval_mode": r["approval_mode"],
        "clock_end": r["clock_end"], "wall_seconds": r["wall_seconds"],
        "metrics": json.loads(r["metrics_json"] or "{}"),
        "report": json.loads(r["report_json"]) if r["report_json"] else None,
    }


def list_runs(limit: int = 50, kind: str | None = None, path: str | None = None) -> list[dict]:
    init_db(path)
    q = "SELECT * FROM runs"
    args: list = []
    if kind:
        q += " WHERE kind = ?"
        args.append(kind)
    q += " ORDER BY created_at DESC LIMIT ?"
    args.append(max(1, min(500, int(limit))))
    with _conn(path) as c:
        rows = c.execute(q, args).fetchall()
    out = []
    for r in rows:
        s = _row_to_summary(r)
        s["case_count"] = len(json.loads(r["cases_json"] or "[]"))
        out.append(s)
    return out


def get_run(run_id: str, path: str | None = None) -> dict | None:
    init_db(path)
    with _conn(path) as c:
        r = c.execute("SELECT * FROM runs WHERE run_id = ?", (run_id,)).fetchone()
    if not r:
        return None
    return {
        **_row_to_summary(r),
        "cases": json.loads(r["cases_json"] or "[]"),
        "feed": json.loads(r["feed_json"] or "[]"),
    }


def delete_run(run_id: str, path: str | None = None) -> bool:
    init_db(path)
    with _conn(path) as c:
        cur = c.execute("DELETE FROM runs WHERE run_id = ?", (run_id,))
    return cur.rowcount > 0


def new_run_id() -> str:
    return f"{int(time.time())}-{os.urandom(3).hex()}"
