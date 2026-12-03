import contextlib
import io
import json
from pathlib import Path
import sys
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
from trusted_signing_inventory import PROBE


class SigningInventoryTests(unittest.TestCase):
    def test_kernel_config_tail_and_disabled_flags_are_not_silently_omitted(self):
        contents = {
            "/boot/config-test-kernel": "# padding\n" * 5000 +
                "CONFIG_SECONDARY_TRUSTED_KEYRING=y\n# CONFIG_MODULE_SIG_FORCE is not set\n",
            "/sys/kernel/security/lockdown": "none [integrity] confidentiality\n",
            "/sys/module/module/parameters/sig_enforce": "Y\n",
            "/proc/sys/kernel/modules_disabled": "0\n"}
        def opened(path, *args, **kwargs):
            name = str(path).replace("\\", "/")
            if name not in contents:
                raise AssertionError("unexpected file access: " + name)
            return io.StringIO(contents[name])
        stdout = io.StringIO()
        with patch("pathlib.Path.open", new=opened), \
                patch("pathlib.Path.is_dir", return_value=False), \
                patch("pathlib.Path.is_file", return_value=False), \
                patch("pathlib.Path.exists", return_value=False), \
                patch("platform.release", return_value="test-kernel"), \
                patch("platform.machine", return_value="x86_64"), \
                patch("shutil.which", return_value=None), \
                patch("subprocess.run", side_effect=AssertionError("no real command")), \
                contextlib.redirect_stdout(stdout):
            exec(compile(PROBE, "trusted-signing-probe", "exec"), {})
        data = json.loads(stdout.getvalue())
        self.assertIn("CONFIG_SECONDARY_TRUSTED_KEYRING=y", data["config"])
        self.assertIn("# CONFIG_MODULE_SIG_FORCE is not set", data["config"])
        self.assertEqual(data["sig_enforce"], "Y\n")
        self.assertEqual(data["mok_enrolled"]["status"], "UNAVAILABLE")


if __name__ == "__main__":
    unittest.main()
