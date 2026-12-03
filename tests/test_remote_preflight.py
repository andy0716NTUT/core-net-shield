import contextlib
import importlib.util
import io
import json
from pathlib import Path
import subprocess
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location("preflight", ROOT / "tools/test_net_guard_windows.py")
preflight = importlib.util.module_from_spec(spec)
spec.loader.exec_module(preflight)


class PreflightTests(unittest.TestCase):
    def test_help_never_checks_or_calls_ssh(self):
        with patch.object(preflight.shutil, "which") as which, \
                patch.object(preflight.subprocess, "run") as run, \
                contextlib.redirect_stdout(io.StringIO()):
            with self.assertRaises(SystemExit) as exc:
                preflight.main(["--help"])
            self.assertEqual(exc.exception.code, 0)
            which.assert_not_called()
            run.assert_not_called()

    def test_shell_input_rejected_before_process(self):
        with patch.object(preflight.subprocess, "run") as run:
            for host in ("-oProxyCommand=bad", "netguard-server;id", "elsewhere"):
                with self.assertRaises(ValueError):
                    preflight.ssh_command(host)
            run.assert_not_called()

    def test_strict_noninteractive_fixed_command(self):
        with patch.object(preflight.subprocess, "run", return_value=subprocess.CompletedProcess(
                [], 0, json.dumps({"schema_version": 1}), "")) as run:
            self.assertEqual(preflight.collect("netguard-server")["status"], "PASS")
            args, kwargs = run.call_args
            self.assertIn("StrictHostKeyChecking=yes", args[0])
            self.assertIn("BatchMode=yes", args[0])
            self.assertEqual(args[0][-1], "python3 -")
            self.assertNotIn("shell", kwargs)
            self.assertEqual(kwargs["input"], preflight.REMOTE_INVENTORY)
            self.assertLessEqual(kwargs["timeout"], 60)

    def test_unknown_or_changed_keys_block(self):
        for error in ("Host key verification failed.", "REMOTE HOST IDENTIFICATION HAS CHANGED"):
            with patch.object(preflight.subprocess, "run", return_value=subprocess.CompletedProcess(
                    [], 255, "", error)):
                result = preflight.collect("netguard-client")
                self.assertEqual(result["status"], "BLOCKED")
                self.assertEqual(result["reason"], "HOST_KEY_UNVERIFIED")

    def test_timeout_and_invalid_output_do_not_pass(self):
        with patch.object(preflight.subprocess, "run", side_effect=subprocess.TimeoutExpired("ssh", 55)):
            self.assertEqual(preflight.collect("netguard-server")["reason"], "SSH_TIMEOUT")
        for data in ("not json", "[]", '{"schema_version": 2}'):
            with patch.object(preflight.subprocess, "run", return_value=subprocess.CompletedProcess(
                    [], 0, data, "")):
                self.assertEqual(preflight.collect("netguard-server")["status"], "FAIL")

    def test_password_parameter_and_publishable_output_refused(self):
        with patch.object(preflight.subprocess, "run") as run, \
                patch.object(preflight.shutil, "which", return_value="ssh"), \
                contextlib.redirect_stderr(io.StringIO()):
            for extra in (["--sudo-password", "secret"], ["--output-root", str(ROOT / "results")]):
                with self.assertRaises(SystemExit) as exc:
                    preflight.main(["--host", "netguard-server"] + extra)
                self.assertEqual(exc.exception.code, 2)
            run.assert_not_called()


if __name__ == "__main__":
    unittest.main()
