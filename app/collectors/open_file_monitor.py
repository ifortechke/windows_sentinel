"""Open-file collection with psutil plus optional Sysinternals Handle parsing."""
from __future__ import annotations
import os, re, subprocess
from pathlib import Path
import psutil

HANDLE_LINE = re.compile(r"^\s*(?P<handle>[0-9a-f]+):\s+File\s+\((?P<type>[^)]*)\)\s+(?P<path>.+?)\s*$", re.I)

def parse_handle_output(output: str) -> list[dict]:
    current_pid = None; current_name = None; result = []
    for line in output.splitlines():
        header = re.match(r"^(\S+)\s+pid:\s*(\d+)", line, re.I)
        if header:
            current_name, current_pid = header.group(1), int(header.group(2)); continue
        match = HANDLE_LINE.match(line)
        if match and current_pid is not None:
            result.append({"pid": current_pid, "process": current_name, "path": match.group("path")})
    return result

def collect_open_files(handle_path: str = "") -> tuple[list[dict], str]:
    result = []
    for proc in psutil.process_iter(attrs=["pid", "name", "exe"]):
        try:
            for item in proc.open_files():
                result.append({"path": item.path, "pid": proc.pid, "process": proc.info.get("name"), "exe": proc.info.get("exe"), "source": "psutil"})
        except (psutil.Error, OSError): continue
    status = "psutil visibility; limited by Windows permissions"
    if handle_path and Path(handle_path).is_file():
        try:
            completed = subprocess.run([str(handle_path), "-accepteula", "-nobanner"], capture_output=True, text=True, timeout=15, check=False, shell=False)
            if completed.returncode == 0:
                for item in parse_handle_output(completed.stdout):
                    try: exe = psutil.Process(item["pid"]).exe()
                    except psutil.Error: exe = None
                    result.append({**item, "exe": exe, "source": "Sysinternals Handle"})
                status = "psutil + Sysinternals Handle"
            else: status = f"Handle failed (exit {completed.returncode}); psutil visibility limited"
        except (OSError, subprocess.SubprocessError) as exc: status = f"Handle unavailable ({exc}); psutil visibility limited"
    elif os.name == "nt": status = "Handle not configured; open-file visibility is limited to psutil"
    unique = {(x["pid"], x["path"]): x for x in result}
    return list(unique.values()), status
