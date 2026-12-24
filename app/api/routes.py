"""Dashboard HTTP routes."""
from __future__ import annotations
import csv, io, json
from fastapi import APIRouter, HTTPException
from fastapi.responses import HTMLResponse, StreamingResponse
from fastapi.staticfiles import StaticFiles
from fastapi.responses import FileResponse
from app.database import Database

router = APIRouter()
db: Database | None = None
state = {"processes": [], "resources": {}, "open_files": [], "open_status": "Starting", "sysmon_status": "Starting", "started": None, "admin": False}

def bind(database: Database):
    global db; db = database

@router.get("/", response_class=HTMLResponse)
def index():
    return FileResponse("app/templates/index.html")

@router.get("/api/state")
def get_state():
    return {**state, "alerts": db.rows("alerts", 100) if db else [], "file_events": db.rows("file_events", 100) if db else [], "files": db.rows("files", 200) if db else []}

@router.get("/api/processes")
def processes(): return state["processes"]

@router.get("/api/processes/{pid}")
def process_detail(pid: int):
    for proc in state["processes"]:
        if proc["pid"] == pid: return proc
    raise HTTPException(404, "Process is no longer present")

@router.get("/api/open-files")
def open_files(): return {"status": state["open_status"], "items": state["open_files"]}

@router.post("/api/alerts/{alert_id}/acknowledge")
def acknowledge(alert_id: int, body: dict):
    if not db: raise HTTPException(503, "Database unavailable")
    with db.connect() as conn:
        cur = conn.execute("UPDATE alerts SET status='Acknowledged',notes=? WHERE id=?", (str(body.get("notes", ""))[:4000], alert_id))
        if cur.rowcount == 0: raise HTTPException(404, "Alert not found")
    return {"ok": True}

@router.get("/api/export/{format}")
def export_hashes(format: str):
    if not db: raise HTTPException(503, "Database unavailable")
    rows = db.export("files")
    if format == "json": return rows
    if format == "csv":
        stream = io.StringIO(); writer = csv.DictWriter(stream, fieldnames=list(rows[0]) if rows else ["path"]); writer.writeheader(); writer.writerows(rows)
        return StreamingResponse(iter([stream.getvalue()]), media_type="text/csv", headers={"Content-Disposition": "attachment; filename=sentinel-hashes.csv"})
    raise HTTPException(404, "Export format must be csv or json")
