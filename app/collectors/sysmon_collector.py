"""Optional Sysmon status and read-only event retrieval on Windows."""
from __future__ import annotations
import os, subprocess

EVENT_IDS = {1, 3, 7, 8, 10, 11, 12, 13, 14, 22, 23, 25, 26}

def collect_sysmon(enabled: bool = False, limit: int = 50) -> tuple[list[dict], str]:
    if not enabled: return [], "Sysmon integration disabled"
    if os.name != "nt": return [], "Sysmon is available only on Windows"
    script = f"Get-WinEvent -FilterHashtable @{{LogName='Microsoft-Windows-Sysmon/Operational'}} -MaxEvents {max(1, min(limit, 200))} | ForEach-Object {{ [PSCustomObject]@{{Time=$_.TimeCreated.ToUniversalTime().ToString('o'); Id=$_.Id; Message=$_.Message}} }} | ConvertTo-Json -Compress"
    try:
        result = subprocess.run(["powershell.exe", "-NoProfile", "-NonInteractive", "-Command", script], capture_output=True, text=True, timeout=15, check=False, shell=False)
        if result.returncode: return [], "Sysmon log unavailable or access denied"
        import json
        raw = json.loads(result.stdout) if result.stdout.strip() else []
        if isinstance(raw, dict): raw = [raw]
        return [x for x in raw if int(x.get("Id", 0)) in EVENT_IDS], "Sysmon events available"
    except (OSError, ValueError, subprocess.SubprocessError): return [], "Sysmon log unavailable or access denied"
