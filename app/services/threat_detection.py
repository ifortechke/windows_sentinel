"""Explainable, conservative heuristic process risk scoring."""
from __future__ import annotations
from pathlib import Path
import re

SUSPICIOUS_CHILDREN = {"powershell.exe", "pwsh.exe", "wscript.exe", "cscript.exe", "mshta.exe", "rundll32.exe", "regsvr32.exe", "certutil.exe", "bitsadmin.exe"}
OFFICE = {"winword.exe", "excel.exe", "powerpnt.exe", "outlook.exe"}
SYSTEM_NAMES = {"svchost.exe", "lsass.exe", "csrss.exe", "services.exe", "winlogon.exe"}


def assess_process(proc: dict) -> dict:
    points: list[tuple[int, str]] = []
    path = (proc.get("exe") or "").lower()
    name = (proc.get("name") or "").lower()
    cmd = proc.get("cmdline") or ""
    parent = (proc.get("parent_name") or "").lower()
    if any(x in path for x in ("\\downloads\\", "\\temp\\", "\\appdata\\local\\temp\\")):
        points.append((30, "Executable is running from a user-writable Downloads or temporary location"))
    if proc.get("signature") == "Unsigned" and any(x in path for x in ("\\users\\", "\\programdata\\")):
        points.append((20, "Unsigned executable is in a user-writable location"))
    if name in SYSTEM_NAMES and path and "\\windows\\system32\\" not in path and "\\windows\\syswow64\\" not in path:
        points.append((45, "System process name is running outside a Windows system directory"))
    if parent in OFFICE and name in SUSPICIOUS_CHILDREN:
        points.append((45, f"Office application launched scripting or proxy tool ({parent} -> {name})"))
    if name in {"powershell.exe", "pwsh.exe"} and re.search(r"(?i)(-enc(?:odedcommand)?\s|frombase64string|downloadstring|invoke-webrequest|\biex\b)", cmd):
        points.append((35, "PowerShell command line contains an encoded or download/execute indicator"))
    score = min(100, sum(p for p, _ in points))
    severity = "Critical" if score >= 90 else "High" if score >= 75 else "Medium" if score >= 50 else "Low" if score >= 25 else "Informational"
    return {"score": score, "severity": severity, "evidence": [e for _, e in points], "rule": ", ".join(e for _, e in points) if points else "baseline", "label": "Suspicious" if score >= 25 else "Unknown"}
