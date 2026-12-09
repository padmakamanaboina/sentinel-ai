"""FastAPI app. Run from the project root:  uvicorn backend.app.api:app --reload"""
import os

from fastapi import FastAPI, HTTPException, Query
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel

from . import db, pipeline, queries, simulate
from .agent.analyzer import analyze_incident
from .agent.llm import OllamaClient

DB_PATH = os.getenv("SENTINEL_DB", "sentinel.db")

app = FastAPI(title="Sentinel AI API", version="0.2")
app.add_middleware(
    CORSMiddleware,
    allow_origins=["http://localhost:5173", "http://127.0.0.1:5173"],
    allow_methods=["*"],
    allow_headers=["*"],
)


def _run(fn):
    """Open a short-lived connection per request (sqlite connections are thread-bound)."""
    conn = db.connect(DB_PATH)
    try:
        return fn(conn)
    finally:
        conn.close()


class StatusUpdate(BaseModel):
    status: str


@app.get("/health")
def health():
    return {"status": "ok"}


@app.get("/stats")
def get_stats():
    return _run(queries.stats)


@app.get("/incidents")
def list_incidents(severity: str | None = None, status: str | None = None,
                   q: str | None = None, limit: int = Query(200, ge=1, le=1000)):
    return _run(lambda c: queries.list_incidents(c, severity, status, q, limit))


@app.get("/incidents/{incident_id}")
def get_incident(incident_id: int):
    incident = _run(lambda c: queries.get_incident(c, incident_id))
    if incident is None:
        raise HTTPException(404, "incident not found")
    return incident


@app.patch("/incidents/{incident_id}/status")
def set_status(incident_id: int, body: StatusUpdate):
    try:
        incident = _run(lambda c: queries.update_status(c, incident_id, body.status))
    except ValueError as exc:
        raise HTTPException(422, str(exc))
    if incident is None:
        raise HTTPException(404, "incident not found")
    return incident


@app.post("/simulate")
def run_simulation():
    """Replace any earlier demo data with a fresh demo attack scenario."""
    def work(conn):
        simulate.clear_simulated(conn)
        return pipeline.ingest(conn, simulate.demo_scenario())
    ids = _run(work)
    return {"incidents_touched": len(set(ids))}


@app.post("/incidents/{incident_id}/analyze")
def analyze(incident_id: int):
    """Run the AI agent on one incident (can take a while on a CPU)."""
    def work(conn):
        if queries.get_incident(conn, incident_id) is None:
            raise HTTPException(404, "incident not found")
        result = analyze_incident(conn, incident_id, OllamaClient())
        return {**result, "incident": queries.get_incident(conn, incident_id)}
    return _run(work)
