"""Kavach API. Run from the backend folder:

    python -m uvicorn app.main:app --port 8000
"""

import json
import threading
from contextlib import asynccontextmanager
from typing import Literal, Optional

from fastapi import FastAPI, HTTPException, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import PlainTextResponse
from pydantic import BaseModel, Field

from . import config, evaluation, lab, ml, service
from . import database as db
from .collector import collector

MAX_UPLOAD_BYTES = 8 * 1024 * 1024


@asynccontextmanager
async def lifespan(app: FastAPI):
    db.init_db()
    ml.get_detector()
    collector.start()
    yield
    collector.stop()
    lab.stop_all()
    lab.stop_target()


app = FastAPI(title="Kavach API", version="2.0.0", lifespan=lifespan)
app.add_middleware(
    CORSMiddleware,
    allow_origins=["http://localhost:5173", "http://127.0.0.1:5173"],
    allow_methods=["*"],
    allow_headers=["*"],
)


class RunRequest(BaseModel):
    kind: Literal["normal", "brute_force", "dos", "scan"]
    intensity: Literal["stealth", "normal", "aggressive"] = "normal"
    duration: int = Field(30, ge=5, le=300)


class BaselineRequest(BaseModel):
    seconds: int = Field(90, ge=30, le=300)


class NoteRequest(BaseModel):
    text: str = Field(..., max_length=500)


class SettingsRequest(BaseModel):
    auto_contain: bool


class ReleaseRequest(BaseModel):
    ip: str


def _job_busy() -> bool:
    return bool(lab.JOB["running"])


# ---- general -----------------------------------------------------------------

@app.get("/api/health")
def health():
    detector = ml.get_detector()
    return {"status": "ok", "model_loaded": detector.available, "target_up": lab.target_up()}


@app.get("/api/stats")
def stats():
    return service.get_stats()


@app.get("/api/live")
def live():
    return service.live_view()


@app.get("/api/settings")
def get_settings():
    return service.SETTINGS


@app.post("/api/settings")
def set_settings(req: SettingsRequest):
    service.SETTINGS["auto_contain"] = req.auto_contain
    return service.SETTINGS


@app.post("/api/reset")
def reset():
    if _job_busy():
        raise HTTPException(409, "Wait for the running baseline or evaluation job to finish")
    service.reset_all()
    return {"status": "cleared"}


# ---- incidents -----------------------------------------------------------------

@app.get("/api/incidents")
def incidents():
    return service.list_incidents()


@app.get("/api/incidents/{incident_id}")
def incident_detail(incident_id: int):
    incident = service.get_incident(incident_id)
    if incident is None:
        raise HTTPException(404, "Incident not found")
    return incident


@app.post("/api/incidents/{incident_id}/notes")
def incident_note(incident_id: int, req: NoteRequest):
    try:
        incident = service.add_note(incident_id, req.text)
    except ValueError as exc:
        raise HTTPException(400, str(exc))
    if incident is None:
        raise HTTPException(404, "Incident not found")
    return incident


@app.get("/api/incidents/{incident_id}/report")
def incident_report(incident_id: int):
    text = service.report_markdown(incident_id)
    if text is None:
        raise HTTPException(404, "Incident not found")
    return PlainTextResponse(text, media_type="text/markdown; charset=utf-8", headers={
        "Content-Disposition": f'attachment; filename="kavach-incident-{incident_id}.md"'})


@app.post("/api/incidents/{incident_id}/{phase}")
def incident_step(incident_id: int, phase: Literal["investigate", "contain", "eradicate", "recover", "close"]):
    try:
        incident = service.advance(incident_id, phase)
    except ValueError as exc:
        raise HTTPException(409, str(exc))
    if incident is None:
        raise HTTPException(404, "Incident not found")
    return incident


@app.get("/api/blocked-ips")
def blocked_ips():
    return service.list_blocked_ips()


@app.post("/api/blocked-ips/release")
def release_ip(req: ReleaseRequest):
    return {"released": service.release_block(req.ip)}


# ---- attack lab ------------------------------------------------------------------

@app.get("/api/lab/status")
def lab_status():
    return lab.status()


@app.post("/api/lab/target/start")
def lab_target_start():
    return lab.start_target()


@app.post("/api/lab/target/stop")
def lab_target_stop():
    lab.stop_all()
    lab.stop_target()
    return {"up": lab.target_up()}


@app.post("/api/lab/run")
def lab_run(req: RunRequest):
    if not lab.target_up():
        raise HTTPException(409, "Start the demo site first")
    if _job_busy():
        raise HTTPException(409, "A baseline or evaluation job is running. Wait for it to finish")
    if sum(1 for r in lab.RUNS if r.active) >= 6:
        raise HTTPException(409, "Too many runs at once. Stop one first")
    return lab.start_run(req.kind, req.intensity, req.duration).to_dict()


@app.post("/api/lab/stop")
def lab_stop():
    lab.stop_all()
    return {"status": "stopping"}


@app.post("/api/lab/baseline")
def lab_baseline(req: BaselineRequest):
    if _job_busy():
        raise HTTPException(409, "Another job is already running")
    threading.Thread(target=lab.record_baseline, args=(req.seconds,), daemon=True).start()
    lab.set_job(kind="baseline", running=True, progress=0.0, error=None, message="Starting...")
    return lab.JOB


@app.post("/api/lab/evaluate")
def lab_evaluate():
    if _job_busy():
        raise HTTPException(409, "Another job is already running")
    threading.Thread(target=evaluation.run_evaluation, daemon=True).start()
    lab.set_job(kind="evaluation", running=True, progress=0.0, error=None, message="Starting...")
    return lab.JOB


@app.get("/api/evaluation")
def get_evaluation():
    if not config.EVAL_PATH.exists():
        return {"available": False}
    return {"available": True, **json.loads(config.EVAL_PATH.read_text())}


# ---- log upload ------------------------------------------------------------------

@app.post("/api/logs/upload")
async def upload_log(request: Request, name: str = "uploaded.log", ml_on: bool = True):
    body = await request.body()
    if len(body) > MAX_UPLOAD_BYTES:
        raise HTTPException(413, "File is larger than 8 MB. Upload a smaller slice of the log")
    text = body.decode("utf-8", "replace")
    result = service.analyze_log_text(text, name, use_ml=ml_on)
    if result["lines_parsed"] == 0:
        raise HTTPException(422, "No log lines could be read. Kavach reads Apache and Nginx access logs")
    return result
