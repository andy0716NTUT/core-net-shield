#!/usr/bin/env python3
"""Read-only UEFI/shim/MOK/keyring inventory. Never opens any private key."""
import argparse
from datetime import datetime, timezone
import hashlib
import json
from pathlib import Path
import subprocess
import uuid

from test_net_guard_windows import ROOT, HOSTS, ssh_command

PROBE = r'''
import glob, hashlib, json, os, platform, re, shutil, subprocess
from pathlib import Path

def command(args, privileged=False):
    if not shutil.which(args[0]):
        return {"status": "UNAVAILABLE"}
    if privileged:
        args = ["sudo", "-n", "--"] + args
    try:
        p = subprocess.run(args, capture_output=True, timeout=4)
        return {"returncode": p.returncode,
                "stdout_truncated": len(p.stdout) > 32768,
                "stdout": p.stdout.decode("utf-8", "replace")[:32768],
                "stderr": p.stderr.decode("utf-8", "replace")[:4096]}
    except (OSError, subprocess.TimeoutExpired) as exc:
        return {"status": "BLOCKED", "reason": type(exc).__name__}

def read(path):
    try:
        with Path(path).open() as handle:
            return handle.read(1048576)
    except OSError:
        return None

k = platform.release()
config = read("/boot/config-" + k)
prefixes = ("CONFIG_EFI", "CONFIG_MODULE_SIG", "CONFIG_SYSTEM_TRUSTED",
            "CONFIG_SECONDARY_TRUSTED", "CONFIG_INTEGRITY", "CONFIG_SECURITY_LOCKDOWN",
            "CONFIG_LOCK_DOWN", "CONFIG_SYSTEM_BLACKLIST", "CONFIG_LOAD_UEFI_KEYS",
            "CONFIG_ASYMMETRIC", "CONFIG_IMA")
result = {"schema_version": 1, "kernel": k, "architecture": platform.machine(),
          "uefi_boot": Path("/sys/firmware/efi").is_dir(),
          "efivars_present": Path("/sys/firmware/efi/efivars").is_dir(),
          "config": [line for line in (config or "").splitlines()
                     if line.startswith(prefixes) or line.removeprefix("# ").startswith(prefixes)],
          "lockdown": read("/sys/kernel/security/lockdown"),
          "sig_enforce": read("/sys/module/module/parameters/sig_enforce"),
          "modules_disabled": read("/proc/sys/kernel/modules_disabled"),
          "module_present": Path("/sys/module/net_guard").exists(),
          "secure_boot": command(["mokutil", "--sb-state"]),
          "mok_enrolled": command(["mokutil", "--list-enrolled"], True),
          "mok_pending_new": command(["mokutil", "--list-new"], True),
          "mok_pending_delete": command(["mokutil", "--list-delete"], True),
          "firmware_db": command(["mokutil", "--db"], True),
          "firmware_kek": command(["mokutil", "--kek"], True),
          "boot_order": command(["efibootmgr", "-v"], True),
          "packages": command(["dpkg-query", "-W", "-f=${binary:Package} ${Version}\n",
                               "shim-signed", "shim", "mokutil", "grub-efi-amd64-signed", "keyutils"]),
          "sign_file_available": Path("/lib/modules", k, "build/scripts/sign-file").is_file(),
          "openssl": command(["openssl", "version"]),
          "keyctl_available": bool(shutil.which("keyctl")),
          "keyring_listing": command(["cat", "/proc/keys"], True)}
result["keyrings"] = {name: command(["keyctl", "list", "%:" + name], True)
                      for name in (".builtin_trusted_keys", ".secondary_trusted_keys", ".machine", ".platform", ".blacklist")}
# File names of EFI PUBLIC boot binaries only; no recursive search for keys.
result["efi_public_boot_binaries"] = command(["find", "/boot/efi/EFI", "-maxdepth", "3",
                    "-type", "f", "-iname", "*.efi", "-printf", "%P\n"], True)
result["keyring_counts"] = {name: (int(m.group(1)) if (m := re.match(r"(\d+) keys? in keyring", item.get("stdout", ""))) else None)
                           for name, item in result["keyrings"].items()}
result["netguard_in_enrolled_output"] = "netguard" in result["mok_enrolled"].get("stdout", "").lower()
result["pending_new_empty"] = result["mok_pending_new"].get("returncode") == 0 and not result["mok_pending_new"].get("stdout", "").strip()
result["pending_delete_empty"] = result["mok_pending_delete"].get("returncode") == 0 and not result["mok_pending_delete"].get("stdout", "").strip()
result["boot_entry_uses_shim"] = "\\EFI\\ubuntu\\shimx64.efi" in result["boot_order"].get("stdout", "")
print(json.dumps(result))
'''


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--host", required=True, choices=HOSTS)
    args = parser.parse_args()
    run = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ-") + uuid.uuid4().hex[:12]
    directory = ROOT / ".netguard-local/results" / run
    directory.mkdir(parents=True, exist_ok=False)
    record = {"run_id": run, "host_alias": args.host, "scope": "read_only_trusted_signing_inventory",
              "started_at": datetime.now(timezone.utc).isoformat(),
              "probe_sha256": hashlib.sha256(PROBE.encode()).hexdigest()}
    try:
        p = subprocess.run(ssh_command(args.host), input=PROBE.encode(), capture_output=True, timeout=90)
        if p.returncode:
            raise RuntimeError(p.stderr.decode("utf-8", "replace"))
        data = json.loads(p.stdout)
        if data.get("schema_version") != 1:
            raise ValueError("unexpected inventory schema")
        record.update({"status": "PASS", "inventory": data})
    except (OSError, subprocess.TimeoutExpired, ValueError, RuntimeError) as exc:
        record.update({"status": "BLOCKED", "reason": type(exc).__name__, "error": str(exc)})
    record["finished_at"] = datetime.now(timezone.utc).isoformat()
    raw = directory / "trusted-signing.json"
    with raw.open("x", encoding="utf-8") as handle:
        json.dump(record, handle, indent=2)
    public = {key: record[key] for key in ("run_id", "host_alias", "scope", "started_at", "finished_at", "probe_sha256", "status")}
    public["raw_sha256"] = hashlib.sha256(raw.read_bytes()).hexdigest()
    if record["status"] == "PASS":
        # Public cert details, boot UUIDs and key serials stay in private raw.
        public["observed"] = {key: data[key] for key in ("kernel", "architecture", "uefi_boot",
            "efivars_present", "config", "lockdown", "sig_enforce", "modules_disabled",
            "module_present", "sign_file_available", "keyctl_available", "packages", "secure_boot",
            "keyring_counts", "netguard_in_enrolled_output", "pending_new_empty", "pending_delete_empty", "boot_entry_uses_shim")}
        public["probe_status"] = {key: {"returncode": value.get("returncode"), "status": value.get("status")}
                                  for key, value in data.items() if isinstance(value, dict) and key != "keyrings"}
    destination = ROOT / "results/processed" / run
    destination.mkdir(parents=True, exist_ok=False)
    with (destination / "summary.json").open("x", encoding="utf-8") as handle:
        json.dump(public, handle, indent=2)
    print(json.dumps(public))
    return 0 if record["status"] == "PASS" else 2


if __name__ == "__main__":
    raise SystemExit(main())
