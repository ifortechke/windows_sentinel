"""System and top process resource snapshots."""
from __future__ import annotations
from datetime import datetime, timezone
import psutil

def collect_resources(limit: int = 20) -> dict:
    vm = psutil.virtual_memory()
    processes = []
    for proc in psutil.process_iter(attrs=["pid", "name", "memory_info", "memory_percent"]):
        try:
            cpu = proc.cpu_percent(interval=None); info = proc.info
            processes.append({"pid": info["pid"], "name": info.get("name"), "cpu": cpu, "ram_mb": round(info["memory_info"].rss / 1048576, 1) if info.get("memory_info") else 0, "ram_percent": round(info.get("memory_percent") or 0, 2)})
        except (psutil.Error, OSError): continue
    processes.sort(key=lambda x: x["ram_mb"], reverse=True)
    return {"time": datetime.now(timezone.utc).isoformat(), "cpu": psutil.cpu_percent(interval=None), "ram_percent": vm.percent, "ram_used_mb": round(vm.used / 1048576, 1), "ram_total_mb": round(vm.total / 1048576, 1), "ram_available_mb": round(vm.available / 1048576, 1), "top_processes": processes[:limit]}
