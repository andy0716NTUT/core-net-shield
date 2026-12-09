#!/usr/bin/env python3
"""Stage bounded, unprivileged acceptance in a unique local-VM release.

Run from a reviewed source bundle after console-verified SSH transfer. This
does not install a service, load a module, or instantiate a live firewall.
"""
from __future__ import annotations

import argparse
from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path
import platform
import re
import shutil
import subprocess
import sys
import time

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from tools.linux_inventory import inventory


def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--role", choices=("server", "client"), required=True)
    parser.add_argument("--run-id", required=True)
    args = parser.parse_args()
    if not re.fullmatch(r"\d{8}T\d{6}Z-[a-f0-9]{12}", args.run_id):
        parser.error("an immutable UTC Run ID is required")
    if platform.system() != "Linux" or os.geteuid() == 0:
        parser.error("run acceptance as an existing ordinary Linux account")
    if Path("/sys/module/net_guard").exists():
        parser.error("NetGuard is already loaded; this runner requires an absent module")
    os.umask(0o077)
    source = json.loads((ROOT / "deployment-source.json").read_text())
    if source["run_id"] != args.run_id or source["role"] != args.role:
        parser.error("bundle identity does not match invocation")
    for name, expected in source["source_hashes"].items():
        path = ROOT / name
        if (Path(name).is_absolute() or ".." in Path(name).parts or
                path.is_symlink() or not path.is_file() or digest(path) != expected):
            parser.error("bundle source identity check failed")
    raw = ROOT / ".netguard-local/results" / args.run_id
    raw.mkdir(parents=True, exist_ok=False)
    environment = inventory()
    (raw / "inventory.json").write_text(json.dumps(environment, indent=2))
    record = {
        "run_id": args.run_id, "role": args.role,
        "scope": "local_vm_unprivileged_staging_build_and_synthetic_detect_only",
        "git_sha": source["git_sha"], "source_hashes": source["source_hashes"],
        "started_at": datetime.now(timezone.utc).isoformat(),
        "kernel": platform.release(), "architecture": platform.machine(),
        "python": platform.python_version(), "ordinary_account": True,
        "environment_raw_sha256": digest(raw / "inventory.json"),
        "signature_enforcement": (environment["module_signature_enforcement"] or "unknown").strip(),
        "lockdown": (environment["lockdown"] or "unreadable").strip(),
        "checks": [], "module_loaded": False, "live_firewall_apply": False,
        "runtime_detection": "NOT_TESTED", "packet_blocking": "NOT_TESTED",
        "service_or_cron_installation": False,
    }

    def execute(name, command, timeout=60):
        start = time.monotonic_ns()
        try:
            result = subprocess.run(command, cwd=ROOT, capture_output=True, timeout=timeout,
                                    env=dict(os.environ, PYTHONIOENCODING="utf-8"))
            code, output = result.returncode, result.stdout + result.stderr
        except subprocess.TimeoutExpired as error:
            code = -1
            output = (error.stdout or b"") + (error.stderr or b"") + b"\nTIMEOUT\n"
        except OSError as error:
            code, output = -1, type(error).__name__.encode()
        path = raw / (name + ".txt")
        path.write_bytes(output)
        check = {"name": name, "status": "PASS" if code == 0 else "FAIL",
                 "returncode": code, "elapsed_ns": time.monotonic_ns() - start,
                 "raw_sha256": digest(path)}
        if name == "python-regressions":
            text = output.decode("utf-8", "replace")
            count = re.search(r"Ran (\d+) tests?", text)
            check["tests_run"] = int(count[1]) if count else None
            check["tests_skipped"] = text.count("... skipped ")
        record["checks"].append(check)
        print(json.dumps({"check": name, "status": check["status"]}), flush=True)
        return code == 0

    execute("python-regressions", [sys.executable, "-W", "error::ResourceWarning", "-m",
                                   "unittest", "discover", "-s", "tests", "-v"])
    for script in sorted((ROOT / "scripts").glob("*.sh")):
        execute("shell-syntax-" + script.stem, ["sh", "-n", str(script)])

    command = [sys.executable, "tools/netguard_policy.py", "--config",
               "config/policy.example.json", "--state-dir", str(raw / "policy-state")]
    fixture_ok = execute("detect-only-ingest", command + ["ingest", "--alerts",
                         "tests/fixtures/policy-events.jsonl"])
    fixture_ok = execute("detect-only-replay", command + ["ingest", "--alerts",
                         "tests/fixtures/policy-events.jsonl"]) and fixture_ok
    fixture_ok = execute("detect-only-status", command + ["status"]) and fixture_ok
    if fixture_ok:
        status = json.loads((raw / "detect-only-status.txt").read_text())
        valid = (status["mode"] == "detect_only" and status["event_count"] == 3 and
                 len(status["bans"]) == 2 and all(
                     row["desired"] == 0 and row["applied"] == 0 for row in status["bans"]) and
                 (raw / "policy-state").stat().st_mode & 0o777 == 0o700)
        record["checks"].append({"name": "synthetic-dedup-state-invariants",
                                 "status": "PASS" if valid else "FAIL"})
        record["synthetic_fixture"] = {"event_count": status["event_count"],
                                        "observed_source_count": len(status["bans"]),
                                        "desired_and_applied_zero": valid}

    if args.role == "server":
        for unit in ("packet_decode", "detection_window", "event_queue"):
            binary = raw / (unit + "-test")
            if execute(unit + "-build", ["gcc", "-std=c11", "-Wall", "-Wextra", "-Werror",
                       "-g", "-fsanitize=address,undefined", "-fno-omit-frame-pointer",
                       "tests/test_" + unit + ".c", "-o", str(binary)]):
                execute(unit + "-sanitizers", [str(binary)])
        available = int(next(line.split()[1] for line in Path("/proc/meminfo").read_text().splitlines()
                             if line.startswith("MemAvailable:")))
        ready = (available >= 262144 and shutil.disk_usage(ROOT).free >= 536870912 and
                 Path("/lib/modules", platform.release(), "build/Makefile").is_file())
        if ready and execute("kernel-build", ["make", "-C", "kernel", "-j1", "W=1"], timeout=120):
            artifact = ROOT / "kernel/net_guard.ko"
            record["module_artifact_sha256"] = digest(artifact)
            execute("module-metadata", ["modinfo", str(artifact)])
        elif not ready:
            record["checks"].append({"name": "kernel-build", "status": "BLOCKED",
                                     "reason": "EXACT_HEADERS_OR_RESOURCE_GATE"})
    record["checks"].append({"name": "module-remains-absent", "status":
                             "FAIL" if Path("/sys/module/net_guard").exists() else "PASS"})
    record["finished_at"] = datetime.now(timezone.utc).isoformat()
    record["status"] = "PASS" if all(check["status"] == "PASS" for check in record["checks"]) else "FAIL"
    (raw / "manifest.json").write_text(json.dumps(record, indent=2))
    public = ROOT / "results/processed" / args.run_id
    public.mkdir(parents=True, exist_ok=False)
    (public / "summary.json").write_text(json.dumps(record, indent=2))
    print(json.dumps({"run_id": args.run_id, "status": record["status"], "role": args.role}), flush=True)
    return 0 if record["status"] == "PASS" else 1


if __name__ == "__main__":
    raise SystemExit(main())
