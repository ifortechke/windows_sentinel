# Windows Sentinel

Windows Sentinel is a local, read only endpoint monitoring lab dashboard for Windows 10/11 and Python 3.11+. It combines process and resource snapshots, event driven file monitoring with bounded SHA-256 hashing, optional Sysinternals Handle collection, explainable heuristic alerts, and SQLite history. It does not upload telemetry or take response actions.

## Dashboard layout

The dark SOC style dashboard opens to summary cards, system utilization history and recent alerts. Sections below show searchable processes (click a row for collected detail), open files and their owning PID, file events, SHA-256 inventory with CSV/JSON exports, alert evidence/notes, top memory consumers and collector status. The layout is responsive and uses a local canvas chart with no remote script dependency.

## Architecture

`app/main.py` runs independent process/resource and open file worker threads, a watchdog observer, a bounded hash queue and FastAPI/WebSocket endpoints. `app/collectors` contains psutil, file, Handle and optional Sysmon collectors. `app/services` provides streaming hashing and conservative rule scoring. `app/database.py` stores file events/inventory, alerts, resource samples and open-file observations in indexed SQLite tables. The web interface is in `app/templates` and `app/static`.

## Prerequisites and install

Install 64-bit Python 3.11 or newer and enable its Python launcher (`py`) on PATH. From PowerShell in the project directory:

```powershell
py -3.11 -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install --upgrade pip
python -m pip install -r requirements.txt
Copy-Item config.example.yaml config.yaml
```

Or double-click `install.bat`. Edit `config.yaml` and replace the example user paths. Defaults watch existing Downloads/Desktop/Documents plus the current user temporary directory, not whole drives. Add only folders you intend to monitor.

## Start

```powershell
\.venv\Scripts\python.exe -m app.main
```

Or use `start.bat`, then browse to `http://127.0.0.1:8765`. The default bind is localhost only. `start_admin.bat` asks Windows UAC to run the app elevated using `Start-Process -Verb RunAs`; elevation can expose more process and handle metadata, and is not required for basic operation. Do not expose the port through a reverse proxy or firewall rule.

## Sysinternals Handle

Download Handle from Microsoft's Sysinternals site yourself, review its license, and configure the full local executable path in `handle_path`, for example `C:/Tools/Handle/handle64.exe`. Sentinel invokes it with a fixed argument list, no shell, a timeout and the `-accepteula -nobanner` flags. Its visibility can still depend on elevation. If it is missing or fails, the dashboard says visibility is limited and continues with psutil. Sentinel never closes handles.

## Optional Sysmon

Install and configure Sysmon separately using Microsoft's current official Sysmon distribution and an organization approved configuration. Set `sysmon_enabled: true` to attempt a read only query of `Microsoft-Windows-Sysmon/Operational`. Access denied, missing channel or missing Sysmon is reported as unavailable. Event collection is optional; this initial version reports recent raw event messages and does not yet correlate them into process or file timelines. Sysmon file creation events are not open-handle evidence.

## Configuration

`config.yaml` controls loop intervals, watched/excluded folders, the hashing size/queue limits, memory alert threshold, Handle path, Sysmon toggle, database path and retention setting. Poll loops use minimum bounds (open-file polling is at least 5 seconds). Hashing is one worker by default and rejects files above the configured cap with a visible status. Watchdog events use streaming SHA-256. Repeated process executable hashes are cached by path, size and modification time. The dashboard currently reads but does not provide an in-page editor for configuration; edit YAML and restart.

## Tests

```powershell
\.venv\Scripts\python.exe -m unittest discover -v
```

Tests use simulated file content and mock Handle text. They do not execute malware or require Handle/Sysmon. Coverage includes streaming hash limits, Handle parsing, rule scoring, resource snapshot shape and SQLite file/hash/alert persistence. Windows process enumeration and WebSocket behavior should also be smoke checked on the target host.

## Limitations and troubleshooting

- Process SHA-256 is cached and attempted for accessible executables up to 256 MiB. Windows Authenticode verification is not implemented yet; signature status is explicitly marked not checked.
- psutil's `open_files()` is incomplete on Windows. Handle is the optional broader source; neither method guarantees every kernel handle.
- CPU values are sampled using psutil's nonblocking sample and may initially read zero. Per process network connections, detailed CPU/RAM history per PID and Sysmon event correlation are not implemented in this first runnable version.
- Configured retention is reserved but automatic database pruning is not implemented. Resource samples are stored locally and the browser displays a rolling in-memory 60 sample chart.
- Hash failures, oversized files and full queues remain visible as failure statuses; locked files are not retried automatically yet. Files may change while being hashed; review timestamps and repeat collection if needed.
- If the UI fails to load, check the console for missing dependencies, confirm the process is listening on 127.0.0.1:8765, and check `logs/sentinel.log`. If a watched directory is absent or inaccessible, update the configured path. An administrator shell can improve visibility but should be used only when appropriate.

## Safety

All telemetry remains local. Sentinel does not execute process command lines, run monitored files, kill processes, modify or quarantine files, close handles, change Windows Defender settings, or disable controls. Command line values resembling passwords, tokens, secrets, or API keys are redacted before display. Heuristic alerts are investigation leads, not confirmed malware findings; high memory use is a separate resource alert.
