from __future__ import annotations
import tempfile
import unittest
from pathlib import Path
from app.database import Database
from app.services.hash_service import sha256_file
from app.services.threat_detection import assess_process
from app.collectors.open_file_monitor import parse_handle_output
from app.collectors.resource_monitor import collect_resources

class CoreTests(unittest.TestCase):
    def test_sha256_streaming_and_limit(self):
        with tempfile.TemporaryDirectory() as d:
            path = Path(d) / "sample.bin"; path.write_bytes(b"sentinel")
            self.assertEqual(sha256_file(path), "2b7847b7b705781d7cf21a05e9c1bb37cbf078aea103bc3edcc6aca52ab65453")
            with self.assertRaises(ValueError): sha256_file(path, 2)

    def test_handle_parser(self):
        output = "notepad.exe pid: 4321\n  2: File  (RW-)   C:\\Users\\analyst\\notes.txt\n"
        parsed = parse_handle_output(output)
        self.assertEqual(parsed[0]["pid"], 4321); self.assertEqual(parsed[0]["path"], "C:\\Users\\analyst\\notes.txt")

    def test_risk_scoring_explains_context(self):
        result = assess_process({"name": "powershell.exe", "exe": "C:\\Users\\analyst\\Downloads\\powershell.exe", "cmdline": "powershell -EncodedCommand abc", "parent_name": "winword.exe"})
        self.assertGreaterEqual(result["score"], 75); self.assertTrue(result["evidence"])
        self.assertEqual(assess_process({"name": "notepad.exe", "exe": "C:\\Windows\\System32\\notepad.exe"})["score"], 0)

    def test_database_file_history_alerts_and_exports(self):
        with tempfile.TemporaryDirectory() as d:
            db = Database(Path(d) / "test.db")
            item = {"time": "2026-01-01T00:00:00Z", "kind": "created", "path": "C:/a.txt", "size": 3, "mtime": 1, "sha256": "a", "hash_status": "Complete"}
            db.add_file_event(item); item.update(time="2026-01-01T00:01:00Z", kind="modified", sha256="b"); db.add_file_event(item)
            self.assertEqual(db.rows("file_events")[0]["changed"], 1)
            self.assertEqual(db.export("files")[0]["sha256"], "b")
            alert = {"time": item["time"], "severity": "Low", "title": "Test", "process": "sample", "pid": 1, "path": "x", "rule": "unit", "evidence": "mock", "score": 25, "recommendation": "review"}
            self.assertGreater(db.add_alert(alert), 0)

    def test_resource_snapshot_shape(self):
        result = collect_resources(limit=3)
        self.assertIn("ram_percent", result); self.assertLessEqual(len(result["top_processes"]), 3)

if __name__ == "__main__": unittest.main()
