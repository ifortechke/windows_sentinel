"""Windows Sentinel entry point. Binds to localhost only."""
from __future__ import annotations
import asyncio, logging, logging.handlers, threading
from datetime import datetime, timezone
from pathlib import Path
from contextlib import asynccontextmanager
from fastapi import FastAPI
from fastapi.staticfiles import StaticFiles
import uvicorn
from app.config import Config
from app.database import Database
from app.collectors.process_monitor import collect_processes, is_admin
from app.collectors.resource_monitor import collect_resources
from app.collectors.open_file_monitor import collect_open_files
from app.collectors.file_monitor import HashQueue, SentinelFileHandler, start_watchers
from app.collectors.sysmon_collector import collect_sysmon
from app.services.threat_detection import assess_process
from app.api import routes, websocket

config = Config.load(); database = Database(config.database); routes.bind(database)
Path("logs").mkdir(exist_ok=True)
logger = logging.getLogger("windows_sentinel"); logger.setLevel(logging.INFO)
handler = logging.handlers.RotatingFileHandler("logs/sentinel.log", maxBytes=2_000_000, backupCount=3, encoding="utf-8")
handler.setFormatter(logging.Formatter("%(asctime)s %(levelname)s %(name)s %(message)s")); logger.addHandler(handler)
observer = None; hash_queue = None

def save_file_event(event: dict):
    try:
        database.add_file_event(event)
    except Exception: logger.exception("Could not persist file event")

def monitor_loop():
    routes.state.update(started=datetime.now(timezone.utc).isoformat(), admin=is_admin())
    previous = {}
    while True:
        try:
            procs = collect_processes(previous)
            routes.state["processes"] = procs
            for proc in procs:
                assessment = assess_process(proc); proc.update(assessment)
                if assessment["score"] >= 25:
                    key = (proc["pid"], assessment["rule"])
                    if not getattr(monitor_loop, "seen", set()).__contains__(key):
                        seen = getattr(monitor_loop, "seen", set()); seen.add(key); monitor_loop.seen = seen
                        database.add_alert({"time": datetime.now(timezone.utc).isoformat(), "severity": assessment["severity"], "title": "Suspicious process behavior", "process": proc["name"], "pid": proc["pid"], "path": proc.get("exe"), "rule": assessment["rule"], "evidence": "; ".join(assessment["evidence"]), "score": assessment["score"], "recommendation": "Review parent process, command line, executable location, signature and related file activity."})
        except Exception: logger.exception("Process/resource collection iteration failed")
        import time; time.sleep(max(1, int(config.process_interval)))

def resource_loop():
    while True:
        try:
            resources = collect_resources(); routes.state["resources"] = resources
            history = routes.state.setdefault("history", []); history.append({"time": resources["time"], "cpu": resources["cpu"], "ram_percent": resources["ram_percent"]}); del history[:-60]
            with database.connect() as conn:
                conn.execute("INSERT INTO resource_samples(time,cpu,ram_percent,ram_used_mb,process_json) VALUES(?,?,?,?,?)", (resources["time"], resources["cpu"], resources["ram_percent"], resources["ram_used_mb"], __import__("json").dumps(resources["top_processes"])))
            for proc in resources["top_processes"]:
                seen = getattr(resource_loop, "ram_seen", set())
                if proc["ram_mb"] >= config.ram_alert_mb and proc["pid"] not in seen:
                    database.add_alert({"time": resources["time"], "severity": "Resource", "title": "High process memory usage", "process": proc["name"], "pid": proc["pid"], "path": "", "rule": "resource_threshold", "evidence": f"Process uses {proc['ram_mb']} MB; configured threshold is {config.ram_alert_mb} MB.", "score": 0, "recommendation": "Review resource usage separately from malware risk."})
                    seen.add(proc["pid"]); resource_loop.ram_seen = seen
        except Exception: logger.exception("Resource collection iteration failed")
        import time; time.sleep(max(1, int(config.resource_interval)))

def open_file_loop():
    while True:
        try:
            items, status = collect_open_files(config.handle_path); now = datetime.now(timezone.utc).isoformat()
            routes.state["open_files"] = [{**x, "last_seen": now, "status": "Currently open"} for x in items]; routes.state["open_status"] = status
            with database.connect() as conn:
                observed = {(x["path"], x["pid"]) for x in items}
                for x in items:
                    try: size = Path(x["path"]).stat().st_size
                    except OSError: size = None
                    conn.execute("INSERT INTO open_files(path,pid,process,exe,first_seen,last_seen,size,status) VALUES(?,?,?,?,?,?,?,'Currently open') ON CONFLICT(path,pid) DO UPDATE SET last_seen=excluded.last_seen,process=excluded.process,exe=excluded.exe,size=excluded.size,status='Currently open'", (x["path"], x["pid"], x.get("process"), x.get("exe"), now, now, size))
                for old in conn.execute("SELECT path,pid FROM open_files WHERE status='Currently open'").fetchall():
                    if (old["path"], old["pid"]) not in observed: conn.execute("UPDATE open_files SET status='No longer observed' WHERE path=? AND pid=?", (old["path"], old["pid"]))
        except Exception: logger.exception("Open-file collection iteration failed")
        import time; time.sleep(max(5, int(config.open_file_interval)))

@asynccontextmanager
async def lifespan(app: FastAPI):
    global observer, hash_queue
    hash_queue = HashQueue(save_file_event, int(config.hash_workers), int(config.hash_queue_size), int(config.max_hash_size_mb) * 1024 * 1024)
    watcher = SentinelFileHandler(hash_queue, config.excluded_folders)
    try: observer = start_watchers(config.watched_folders, watcher)
    except Exception: logger.exception("File watchers could not start")
    threading.Thread(target=monitor_loop, daemon=True, name="sentinel-process-monitor").start()
    threading.Thread(target=resource_loop, daemon=True, name="sentinel-resource-monitor").start()
    threading.Thread(target=open_file_loop, daemon=True, name="sentinel-open-file-monitor").start()
    _, routes.state["sysmon_status"] = collect_sysmon(config.sysmon_enabled)
    yield
    if observer: observer.stop(); observer.join(timeout=3)
    if hash_queue: hash_queue.stop()

app = FastAPI(title="Windows Sentinel", lifespan=lifespan)
app.mount("/static", StaticFiles(directory="app/static"), name="static")
app.include_router(routes.router); app.include_router(websocket.router)

def main():
    uvicorn.run("app.main:app", host=str(config.host), port=int(config.port), log_level="info")

if __name__ == "__main__": main()
