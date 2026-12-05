import hashlib
import json
import sys
import tempfile
import unittest
from importlib.machinery import SourceFileLoader
from pathlib import Path
from unittest.mock import patch

SRC = Path(__file__).resolve().parents[1] / "src"
sys.path[:0] = [str(SRC), str(SRC / "primary")]
import task_terminal


class VerifierLoadingTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.source = self.root / "verifier.py"
        self.manifest = self.root / "manifest.json"
        self.source.write_text(
            "def verify(_):\n"
            "    return (__file__, __spec__.origin, __name__ == __spec__.name)\n"
            "def register(registry):\n"
            "    registry.add('example', '1', verify)\n",
            encoding="utf-8",
        )
        self.admission = patch.object(task_terminal, "_ADMISSION", None)
        self.admission.start()
        self.addCleanup(self.admission.stop)

    def load(self, digest):
        manifest = {
            "schema": task_terminal.TEMPLATE_SCHEMA,
            "selected": "example",
            "implementations": [{
                "id": "example", "version": "1", "path": str(self.source), "sha256": digest,
            }],
        }
        self.manifest.write_text(json.dumps(manifest), encoding="utf-8")
        return task_terminal.admit_completion_template(str(self.manifest))

    def test_verified_bytes_run_with_module_metadata(self):
        digest = hashlib.sha256(self.source.read_bytes()).hexdigest()
        with patch.object(SourceFileLoader, "get_code", side_effect=AssertionError("unexpected module reload")):
            self.assertEqual(self.load(digest)["status"], "admitted")
        callback = task_terminal._ADMISSION["callbacks"][("example", "1")]
        self.assertEqual(callback({}), (str(self.source), str(self.source), True))

    def test_unmatched_source_is_never_executed(self):
        self.source.write_text("raise AssertionError('unexpected module execution')", encoding="utf-8")
        self.assertEqual(self.load("0" * 64)["status"], "error")
        self.assertFalse(task_terminal._ADMISSION["registry"].items)
