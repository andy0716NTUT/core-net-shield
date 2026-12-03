"""Real subprocess contention and OS cleanup, without touching the project lock."""
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

TOOL = Path(__file__).resolve().parents[1] / "tools" / "engineering_lock.py"


class LockTests(unittest.TestCase):
    def test_contention_and_process_death_release(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "test.lock"
            command = [sys.executable, "-u", str(TOOL), "hold", "--owner", "test",
                       "--lock-path", str(path)]
            first = subprocess.Popen(command, stdout=subprocess.PIPE,
                                     stderr=subprocess.PIPE, text=True)
            try:
                self.assertEqual(json.loads(first.stdout.readline())["status"], "ACQUIRED")
                second = subprocess.run(command + ["--hold-seconds", "0"],
                                        capture_output=True, text=True, timeout=10)
                self.assertEqual(second.returncode, 0, second.stderr)
                self.assertIn("SKIPPED_ACTIVE_DEVELOPMENT", second.stdout)
                # Abrupt process death must release the OS lock without unlinking.
                first.kill()
                first.communicate(timeout=10)
                third = subprocess.run(command + ["--hold-seconds", "0"],
                                       capture_output=True, text=True, timeout=10)
                self.assertEqual(third.returncode, 0, third.stderr)
                self.assertIn("ACQUIRED", third.stdout)
                self.assertIn("RELEASED", third.stdout)
                self.assertTrue(path.exists())
            finally:
                if first.poll() is None:
                    first.kill()
                first.communicate(timeout=10)


if __name__ == "__main__":
    unittest.main()
