"""Event-driven filesystem watcher with bounded background hashing."""
from __future__ import annotations
from datetime import datetime, timezone
from pathlib import Path
from queue import Queue, Full
from threading import Thread
import os
from watchdog.events import FileSystemEventHandler
from watchdog.observers import Observer
from app.services.hash_service import sha256_file

class HashQueue:
    def __init__(self, callback, workers: int = 1, maxsize: int = 256, max_bytes: int = 512 * 1024 * 1024):
        self.queue: Queue = Queue(maxsize=maxsize); self.callback = callback; self.max_bytes = max_bytes
        self.threads = [Thread(target=self._run, daemon=True, name=f"sentinel-hash-{i}") for i in range(max(1, workers))]
        for thread in self.threads: thread.start()
    def submit(self, event: dict) -> bool:
        try: self.queue.put_nowait(event); return True
        except Full: return False
    def _run(self):
        while True:
            event = self.queue.get()
            if event is None: self.queue.task_done(); break
            try: self._hash(event)
            finally: self.queue.task_done()
    def _hash(self, event):
        try:
            event["sha256"] = sha256_file(event["path"], self.max_bytes)
            event["hash_status"] = "Complete"
        except (OSError, ValueError) as exc:
            event["sha256"] = None; event["hash_status"] = f"Failed: {exc}"
        self.callback(event)
    def stop(self):
        for _ in self.threads: self.queue.put(None)
        for thread in self.threads: thread.join(timeout=2)

class SentinelFileHandler(FileSystemEventHandler):
    def __init__(self, hash_queue: HashQueue, excluded: list[str]): self.hash_queue, self.excluded = hash_queue, [x.lower() for x in excluded]
    def _event(self, path: str, kind: str):
        p = Path(path)
        if any(part.lower() in self.excluded for part in p.parts): return
        now = datetime.now(timezone.utc).isoformat(); data = {"time": now, "kind": kind, "path": str(p), "size": None, "mtime": None, "sha256": None, "hash_status": "Not applicable"}
        if kind != "deleted":
            try: stat = p.stat(); data.update(size=stat.st_size, mtime=stat.st_mtime, hash_status="Queued")
            except OSError as exc: data["hash_status"] = f"Failed: {exc}"
            if data["hash_status"] == "Queued":
                if not self.hash_queue.submit(data.copy()): data["hash_status"] = "Failed: hashing queue full"
        self.hash_queue.callback(data)
    def on_created(self, event):
        if not event.is_directory: self._event(event.src_path, "created")
    def on_modified(self, event):
        if not event.is_directory: self._event(event.src_path, "modified")
    def on_deleted(self, event):
        if not event.is_directory: self._event(event.src_path, "deleted")
    def on_moved(self, event):
        if not event.is_directory:
            self._event(event.src_path, "renamed_from"); self._event(event.dest_path, "renamed_to")

def start_watchers(paths: list[str], handler: SentinelFileHandler) -> Observer:
    observer = Observer()
    for path in paths:
        p = Path(path)
        if p.is_dir(): observer.schedule(handler, str(p), recursive=True)
    observer.start(); return observer
