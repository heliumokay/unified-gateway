"""Check model selection and stale endpoint contracts without starting a backend."""
import importlib.util
import json
import stat
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

BIN = Path(__file__).resolve().parents[1] / "bin"
sys.path.insert(0, str(BIN))
import runtime_config

spec = importlib.util.spec_from_file_location("probe_endpoints", BIN / "probe-endpoints.py")
probe = importlib.util.module_from_spec(spec)
spec.loader.exec_module(probe)


class SiteConfigTest(unittest.TestCase):
    def test_refresh_preserves_only_existing_read_access(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            config = root / "gateway.env"
            config.write_text("".join(f"{key}=http://localhost\n" for key in probe.ROLES.values()))
            output = root / "contract.json"
            with patch.object(sys, "argv", ["probe", "--config", str(config), "--output", str(output)]), \
                 patch.object(probe, "get_json", return_value={"data": [{"id": "test"}]}):
                probe.main()
                self.assertEqual(stat.S_IMODE(output.stat().st_mode), 0o600)
                for original, expected in [(0o600, 0o600), (0o640, 0o640), (0o6777, 0o644)]:
                    output.chmod(original)
                    probe.main()
                    self.assertEqual(stat.S_IMODE(output.stat().st_mode), expected)
                other = root / "other-file"
                output.rename(other)
                output.symlink_to(other)
                probe.main()
                self.assertFalse(output.is_symlink())
                self.assertEqual(stat.S_IMODE(output.stat().st_mode), 0o600)
                self.assertEqual(stat.S_IMODE(other.stat().st_mode), 0o644)

    def test_explicit_selection_required_for_multiple_models(self):
        models = {"data": [{"id": "first"}, {"id": "selected"}]}
        with patch.object(probe, "get_json", return_value=models):
            with self.assertRaisesRegex(probe.ProbeError, "set PRIMARY_MODEL_ID"):
                probe.probe_role("primary", "http://localhost", 1)
            with self.assertRaisesRegex(probe.ProbeError, "absent"):
                probe.probe_role("primary", "http://localhost", 1, "missing")
            _, contract = probe.probe_role("primary", "http://localhost", 1, "selected")
            self.assertEqual(contract["model_id"], "selected")

    def test_changed_site_requires_new_probe(self):
        urls = {role: f"http://{role}.example" for role in probe.ROLES}
        config = "".join(f"{key}={urls[role]}\n" for role, key in probe.ROLES.items())
        roles = {role: {"url": url, "model_id": role} for role, url in urls.items()}
        with tempfile.TemporaryDirectory() as temp:
            site = Path(temp).resolve()
            (site / "endpoint-contracts.json").write_text(json.dumps({"roles": roles}))
            settings = site / "gateway.env"
            with patch.object(runtime_config, "CONFIG_DIR", site):
                settings.write_text(config)
                _, defaults, _ = runtime_config._load()
                self.assertEqual(Path(defaults["storage"]["primary_state_dir"]), site / "state/primary")
                settings.write_text(config + "PRIMARY_MODEL_ID=other\n")
                with self.assertRaisesRegex(RuntimeError, "primary model changed"):
                    runtime_config._load()
                settings.write_text(config.replace(urls["primary"], "http://other.example"))
                with self.assertRaisesRegex(RuntimeError, "primary endpoint changed"):
                    runtime_config._load()
