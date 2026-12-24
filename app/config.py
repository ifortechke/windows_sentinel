"""Application configuration loaded from YAML with conservative local defaults."""
from __future__ import annotations

import os
from pathlib import Path
from typing import Any

import yaml


def _default_watched() -> list[str]:
    home = Path.home()
    return [str(home / name) for name in ("Downloads", "Desktop", "Documents") if (home / name).exists()] + [os.getenv("TEMP", str(home / "AppData/Local/Temp"))]


DEFAULTS: dict[str, Any] = {
    "host": "127.0.0.1", "port": 8765, "database": "data/sentinel.db",
    "process_interval": 2, "open_file_interval": 10, "resource_interval": 2,
    "watched_folders": _default_watched(), "excluded_folders": [".git", "node_modules", ".venv", "venv", "AppData/Local/Google/Chrome/User Data"],
    "max_hash_size_mb": 512, "hash_workers": 1, "hash_queue_size": 256,
    "ram_alert_mb": 1024, "handle_path": "", "sysmon_enabled": False,
    "retention_days": 30,
}


class Config:
    def __init__(self, values: dict[str, Any] | None = None):
        self.values = {**DEFAULTS, **(values or {})}

    @classmethod
    def load(cls, path: str | Path = "config.yaml") -> "Config":
        p = Path(path)
        if not p.exists():
            return cls()
        with p.open("r", encoding="utf-8") as stream:
            data = yaml.safe_load(stream) or {}
        return cls(data)

    def __getattr__(self, name: str) -> Any:
        try:
            return self.values[name]
        except KeyError as exc:
            raise AttributeError(name) from exc
