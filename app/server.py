"""BLUESHIFT FastAPI server: static UI, SSE state stream, run control, approvals and history."""
import asyncio
import contextlib
import os

from fastapi import FastAPI, HTTPException, Query
from fastapi.responses import FileResponse, StreamingResponse
from fastapi.staticfiles import StaticFiles

from .core import store
from .core.engine import BASE_URL, Engine, MODEL
from .knowledge import kb
from .scenarios import SCENARIOS
from .core.schemas import ApprovalRequest, KBStatusRequest, ResetRequest, RunRequest
from . import graph as coverage_graph

HERE = os.path.dirname(os.path.abspath(__file__))
STATIC = os.path.join(HERE, "static")
DOCS = os.path.join(os.path.dirname(HERE), "docs")

app = FastAPI(title="BLUESHIFT", version="2.0", docs_url=None, redoc_url=None)
engine = Engine()
store.init_db()
kb.bootstrap()

if os.path.isdir(DOCS):
    app.mount("/docs", StaticFiles(directory=DOCS, html=True), name="docs")


@app.get("/")
async def index():
    return FileResponse(os.path.join(STATIC, "index.html"))


@app.get("/README.md")
async def readme():
    return FileResponse(os.path.join(os.path.dirname(DOCS), "README.md"))


@app.get("/api/state")
async def state():
    return engine.snapshot()


@app.get("/api/stream")
async def stream():
    return StreamingResponse(
        engine.subscribe(),
        media_type="text/event-stream",
        headers={"Cache-Control": "no-cache", "X-Accel-Buffering": "no", "Connection": "keep-alive"},
    )


async def _cancel_task():
    """Cancel the running shift and wait for it to persist/finish before mutating engine state."""
    if engine.task and not engine.task.done():
        engine.task.cancel()
        with contextlib.suppress(asyncio.CancelledError):
            await engine.task


@app.post("/api/run")
async def run(req: RunRequest):
    if engine.status in ("running", "awaiting_approval"):
        raise HTTPException(status_code=409, detail="A shift is already running.")
    sid = req.scenario_id if req.scenario_id in SCENARIOS else engine.scenario_id
    await _cancel_task()
    engine.task = asyncio.create_task(engine.run(sid, approval_mode=req.approval_mode, kind="shift"))
    return {"ok": True, "scenario_id": sid, "approval_mode": req.approval_mode, "model": MODEL, "base_url": BASE_URL}


@app.post("/api/approval")
async def approval(req: ApprovalRequest):
    ok, msg = engine.submit_approval(req.case_id, req.decision, req.rationale, req.approver)
    if not ok:
        raise HTTPException(status_code=409, detail=msg)
    return {"ok": True, "case_id": req.case_id, "decision": req.decision, "approver": req.approver}


@app.post("/api/reset")
async def reset(req: ResetRequest | None = None):
    await _cancel_task()
    engine.run_token += 1
    sid = req.scenario_id if req and req.scenario_id in SCENARIOS else engine.scenario_id
    engine.reset(sid)
    return {"ok": True, "scenario_id": sid}


@app.get("/api/runs")
async def runs(limit: int = Query(default=50, ge=1, le=200), kind: str | None = None):
    return {"runs": store.list_runs(limit=limit, kind=kind)}


@app.get("/api/runs/{run_id}")
async def run_detail(run_id: str):
    rec = store.get_run(run_id)
    if not rec:
        raise HTTPException(status_code=404, detail="Run not found")
    return rec


@app.get("/api/compare")
async def compare(a: str, b: str):
    ra, rb = store.get_run(a), store.get_run(b)
    if not ra or not rb:
        raise HTTPException(status_code=404, detail="One or both runs not found")
    return {"a": ra, "b": rb}


# ------------------------------------------------------------------ knowledge base
@app.get("/api/kb/search")
async def kb_search(q: str = "", playbook: str = "", mitre: str = "", entity_type: str = "",
                    outcome: str = "", status: str = "", kind: str = "",
                    limit: int = Query(default=10, ge=1, le=50)):
    return {"entries": kb.search(query=q, playbook_id=playbook or None, mitre_id=mitre or None,
                                 entity_type=entity_type or None, outcome=outcome or None,
                                 status=status or None, kind=kind or None, limit=limit),
            "stats": kb.stats()}


@app.get("/api/kb/stats")
async def kb_stats():
    return kb.stats()


@app.post("/api/kb/ingest")
async def kb_ingest():
    return kb.ingest_existing()


@app.get("/api/kb/{entry_id}")
async def kb_entry(entry_id: str):
    e = kb.get_entry(entry_id)
    if not e:
        raise HTTPException(status_code=404, detail="KB entry not found")
    return e


@app.post("/api/kb/{entry_id}/status")
async def kb_set_status(entry_id: str, req: KBStatusRequest):
    ok, msg = kb.set_status(entry_id, req.status)
    if not ok:
        raise HTTPException(status_code=404, detail=msg)
    return {"ok": True, "message": msg, "entry": kb.get_entry(entry_id), "stats": kb.stats()}


# ------------------------------------------------------------------ coverage graph (ADR-0009)
@app.get("/api/graph/status")
async def graph_status():
    return coverage_graph.status()


@app.post("/api/graph/rebuild")
async def graph_rebuild():
    try:
        return coverage_graph.rebuild()
    except RuntimeError as e:
        raise HTTPException(status_code=503, detail=str(e))


@app.get("/api/graph/hotspots")
async def graph_hotspots(limit: int = Query(default=10, ge=1, le=50)):
    return coverage_graph.hotspots(limit=limit)


@app.get("/api/graph/blindspots")
async def graph_blindspots(scope: str = "all"):
    if scope not in ("all", "enterprise", "mobile"):
        raise HTTPException(status_code=422, detail="scope must be all|enterprise|mobile")
    return coverage_graph.blindspots(scope=scope)


@app.get("/api/graph/coverage")
async def graph_coverage(scenario_id: str):
    out = coverage_graph.coverage(scenario_id)
    if "error" in out:
        raise HTTPException(status_code=404, detail=out["error"])
    return out


@app.get("/api/graph/proposals")
async def graph_proposals():
    return {"proposals": coverage_graph.proposals()}
