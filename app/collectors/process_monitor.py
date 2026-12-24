"""Safe psutil process enumeration."""
from __future__ import annotations
import os, re
from queue import Queue, Full
from threading import Thread, Lock
from datetime import datetime, timezone
from pathlib import Path
import psutil
from app.services.hash_service import sha256_file

SECRET = re.compile(r"(?i)(password|passwd|token|secret|api[_-]?key|authorization)(\s*[=:]\s*|\s+)([^\s]+)")
_hash_queue: Queue = Queue(maxsize=512)
_hash_lock = Lock()
_hash_cache: dict[tuple, str] = {}
_hash_pending: set[tuple] = set()

def _process_hash_worker() -> None:
    while True:
        key, path = _hash_queue.get()
        try:
            value = sha256_file(path, 256 * 1024 * 1024)
            with _hash_lock: _hash_cache[key] = value; _hash_pending.discard(key)
        except (OSError, ValueError):
            with _hash_lock: _hash_pending.discard(key)
        finally: _hash_queue.task_done()

Thread(target=_process_hash_worker, daemon=True, name="sentinel-process-hash").start()

def redact(text: str) -> str:
    return SECRET.sub(lambda m: m.group(1) + m.group(2) + "[REDACTED]", text)

def is_admin() -> bool:
    try:
        return bool(os.name == "nt" and __import__("ctypes").windll.shell32.IsUserAnAdmin())
    except Exception:
        return False

def collect_processes(previous_cpu: dict[int, float] | None = None) -> list[dict]:
    previous_cpu = previous_cpu if previous_cpu is not None else {}
    output: list[dict] = []
    attrs = ["pid", "ppid", "name", "exe", "cmdline", "username", "create_time", "status", "memory_info", "memory_percent"]
    for p in psutil.process_iter(attrs=attrs):
        try:
            info = p.info
            cpu = p.cpu_percent(interval=None)
            previous_cpu[p.pid] = cpu
            exe = info.get("exe")
            executable_hash = None
            hash_status = "Unavailable"
            if exe:
                try:
                    st = os.stat(exe); key = (exe.lower(), st.st_size, st.st_mtime_ns)
                    with _hash_lock:
                        executable_hash = _hash_cache.get(key)
                        if executable_hash: hash_status = "Complete"
                        elif key not in _hash_pending:
                            try: _hash_queue.put_nowait((key, exe)); _hash_pending.add(key)
                            except Full: hash_status = "Failed: process hash queue full"
                            else: hash_status = "Queued"
                        else: hash_status = "Queued"
                except (OSError, ValueError): executable_hash = None
            record = {"pid": info.get("pid"), "ppid": info.get("ppid"), "name": info.get("name") or "Unknown", "exe": exe, "cmdline": redact(" ".join(info.get("cmdline") or [])), "username": info.get("username"), "started": datetime.fromtimestamp(info["create_time"], timezone.utc).isoformat() if info.get("create_time") else None, "status": info.get("status"), "cpu": cpu, "ram_mb": round(info["memory_info"].rss / 1048576, 1) if info.get("memory_info") else None, "ram_percent": round(info.get("memory_percent") or 0, 2), "sha256": executable_hash, "hash_status": hash_status, "signature": "Not checked (Windows Authenticode unavailable)", "parent_name": None, "connections": []}
            try:
                record["parent_name"] = psutil.Process(record["ppid"]).name() if record["ppid"] else None
            except (psutil.Error, OSError): pass
            try:
                record["open_files"] = [x.path for x in p.open_files()]
            except (psutil.Error, OSError): record["open_files"] = []
            output.append(record)
        except (psutil.NoSuchProcess, psutil.ZombieProcess, psutil.AccessDenied, OSError):
            continue
    return output
