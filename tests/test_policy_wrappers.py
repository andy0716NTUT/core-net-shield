import json
import os
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]


@unittest.skipUnless(os.name == "posix" and shutil.which("sh"), "POSIX shell wrapper integration")
class WrapperTests(unittest.TestCase):
    def test_all_wrappers_share_detect_only_state_without_touching_legacy_files(self):
        with tempfile.TemporaryDirectory() as directory:
            base = Path(directory)
            config = base / "policy.json"
            config.write_text('{"mode":"detect_only"}')
            alerts = base / "alert.log"
            alerts.write_text(json.dumps({"event_id":"wrapper1", "source_ip":"198.51.100.1", "reason":"port_activity"}) + "\n")
            legacy = base / "violations.db"
            legacy.write_text("legacy must not be rewritten\n")
            env = dict(os.environ, NETGUARD_CONFIG=str(config), NETGUARD_STATE_DIR=str(base / "state"),
                       ALERT_LOG=str(alerts), VIOLATION_DB=str(legacy))
            for script, args in (("autoblock.sh", []), ("autoblock.sh", []), ("cleanup.sh", []),
                                 ("unban.sh", ["198.51.100.1"]), ("unban.sh", ["--all"]),
                                 ("netguardctl.sh", ["status"])):
                p = subprocess.run(["sh", str(ROOT / "scripts" / script), *args], env=env,
                                   capture_output=True, text=True, timeout=15)
                self.assertEqual(p.returncode, 0, p.stderr)
                result = json.loads(p.stdout)
            self.assertEqual(result["event_count"], 1)
            self.assertEqual(result["mode"], "detect_only")
            self.assertEqual(result["bans"][0]["applied"], 0)
            self.assertEqual(legacy.read_text(), "legacy must not be rewritten\n")
            for command in ("reset-logs", "install-cron", "load", "ban"):
                p = subprocess.run(["sh", str(ROOT / "scripts/netguardctl.sh"), command], env=env,
                                   capture_output=True, text=True, timeout=15)
                self.assertEqual(p.returncode, 2)
                self.assertIn("no action taken", p.stderr)


if __name__ == "__main__":
    unittest.main()
