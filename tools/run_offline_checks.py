#!/usr/bin/env python3
"""Record bounded offline verification in immutable runs, with a public summary."""
from datetime import datetime, timezone
import hashlib
import json
from pathlib import Path
import platform
import shutil
import subprocess
import sys
import time
import uuid

ROOT = Path(__file__).resolve().parents[1]


def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def main():
    run_id = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ-") + uuid.uuid4().hex[:12]
    directory = ROOT / ".netguard-local" / "results" / run_id
    directory.mkdir(parents=True, exist_ok=False)
    files = subprocess.run(["git", "ls-files", "-co", "--exclude-standard"], cwd=ROOT,
                           capture_output=True, text=True, check=True, timeout=10).stdout.splitlines()
    hashes = {name: digest(ROOT / name) for name in sorted(set(files))
              if (ROOT / name).is_file() and not name.startswith("results/")}
    sha = subprocess.run(["git", "rev-parse", "HEAD"], cwd=ROOT, capture_output=True,
                         text=True, check=True, timeout=10).stdout.strip()
    manifest = {"run_id": run_id, "started_at": datetime.now(timezone.utc).isoformat(),
                "git_sha": sha, "working_tree_hashes": hashes,
                "platform": platform.system(), "kernel": platform.release(),
                "architecture": platform.machine(), "python": platform.python_version(),
                "scope": "offline_only_no_network_or_kernel_execution", "checks": []}

    def execute(name, command):
        start = time.monotonic_ns()
        try:
            result = subprocess.run(command, cwd=ROOT, capture_output=True, text=True, timeout=60)
            code, output = result.returncode, result.stdout + result.stderr
        except (OSError, subprocess.TimeoutExpired) as exc:
            code, output = -1, type(exc).__name__
        raw = directory / (name + ".txt")
        raw.write_text(output, encoding="utf-8")
        manifest["checks"].append({"name": name, "status": "PASS" if code == 0 else "FAIL",
                                   "returncode": code, "elapsed_ns": time.monotonic_ns() - start,
                                   "raw_sha256": digest(raw)})
        return code == 0

    execute("python-regressions", [sys.executable, "-m", "unittest", "discover", "-s", "tests", "-v"])
    cc = shutil.which("gcc") if platform.system() == "Linux" else None
    if cc:
        execute("compiler-version", [cc, "--version"])
        for unit in ("packet_decode", "detection_window", "event_queue"):
            binary = directory / (unit + "-test")
            if execute(unit + "-build", [cc, "-std=c11", "-Wall", "-Wextra", "-Werror",
                       "-g", "-fsanitize=address,undefined", "-fno-omit-frame-pointer",
                       "tests/test_" + unit + ".c", "-o", str(binary)]):
                execute(unit + "-sanitizers", [str(binary)])
            else:
                manifest["checks"].append({"name": unit + "-sanitizers", "status": "BLOCKED",
                                           "reason": "BUILD_FAILED"})
        execute("initialization-shell-syntax", ["sh", "-n", "scripts/initialize_host.sh"])
        execute("initialization-check-only", ["sh", "scripts/initialize_host.sh", "--role", "server"])
    else:
        manifest["checks"].append({"name": "c-sanitizers", "status": "DEFERRED",
                                   "reason": "LINUX_GCC_REQUIRED"})
    manifest["finished_at"] = datetime.now(timezone.utc).isoformat()
    manifest["status"] = "FAIL" if any(c["status"] in ("FAIL", "BLOCKED")
                                            for c in manifest["checks"]) else "PASS"
    with (directory / "manifest.json").open("x", encoding="utf-8") as handle:
        json.dump(manifest, handle, ensure_ascii=False, indent=2)
    public = ROOT / "results" / "processed" / run_id
    public.mkdir(parents=True, exist_ok=False)
    # Offline outputs contain no remote inventory. Hashes make local raw
    # evidence verifiable without publishing host identifiers or absolute paths.
    with (public / "summary.json").open("x", encoding="utf-8") as handle:
        json.dump(manifest, handle, ensure_ascii=False, indent=2)
    print(json.dumps({"run_id": run_id, "status": manifest["status"],
                      "checks": manifest["checks"]}))
    return 0 if manifest["status"] == "PASS" else 1


if __name__ == "__main__":
    raise SystemExit(main())
