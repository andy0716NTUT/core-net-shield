#!/usr/bin/env python3
"""Immutable Python policy/signing-probe regression evidence; no C reruns or network."""
from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path
import platform
import re
import subprocess
import sys
import time
import uuid

ROOT = Path(__file__).resolve().parents[1]


def main():
    run = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ-") + uuid.uuid4().hex[:12]
    directory = ROOT / ".netguard-local/results" / run
    directory.mkdir(parents=True, exist_ok=False)
    command = [sys.executable, "-W", "error::ResourceWarning", "-m", "unittest", "discover", "-s", "tests", "-v"]
    record = {"run_id": run, "scope": "offline_policy_mock_firewall_and_readonly_probe_regression",
              "started_at": datetime.now(timezone.utc).isoformat(), "platform": platform.system(),
              "python": platform.python_version(), "kernel": platform.release(), "command": command[1:]}
    files = subprocess.run(["git", "ls-files", "-co", "--exclude-standard", "-z"], cwd=ROOT,
                           capture_output=True, check=True, timeout=10).stdout.decode().split("\0")
    record["source_hashes"] = {name: hashlib.sha256((ROOT / name).read_bytes()).hexdigest()
        for name in sorted(set(files)) if name and (ROOT / name).is_file() and
        not (set(Path(name).parts) & {".ssh", ".aws", ".netguard-local", ".netguard-signing"}) and
        not (ROOT / name).is_symlink() and
        (Path(name).suffix in (".py", ".sh", ".jsonl") or name == "config/policy.example.json")}
    record["git_sha"] = subprocess.run(["git", "rev-parse", "HEAD"], cwd=ROOT,
        capture_output=True, text=True, check=True, timeout=10).stdout.strip()
    start = time.monotonic_ns()
    try:
        p = subprocess.run(command, cwd=ROOT, capture_output=True, timeout=60,
                           env=dict(os.environ, PYTHONIOENCODING="utf-8"))
        raw = p.stdout + p.stderr
        record["returncode"] = p.returncode
        record["status"] = "PASS" if p.returncode == 0 else "FAIL"
    except subprocess.TimeoutExpired as exc:
        raw = (exc.stdout or b"") + (exc.stderr or b"")
        record.update({"status": "FAIL", "reason": "timeout"})
    record["elapsed_ns"] = time.monotonic_ns() - start
    (directory / "regressions.txt").write_bytes(raw)
    record["raw_sha256"] = hashlib.sha256(raw).hexdigest()
    text = raw.decode("utf-8", "replace")
    count = re.search(r"Ran (\d+) tests?", text)
    record["tests_run"] = int(count[1]) if count else None
    record["tests_skipped"] = text.count("... skipped ")
    record["finished_at"] = datetime.now(timezone.utc).isoformat()
    with (directory / "manifest.json").open("x", encoding="utf-8") as handle:
        json.dump(record, handle, indent=2)
    public = ROOT / "results/processed" / run
    public.mkdir(parents=True, exist_ok=False)
    with (public / "summary.json").open("x", encoding="utf-8") as handle:
        json.dump(record, handle, indent=2)
    print(json.dumps({key: record[key] for key in ("run_id", "status", "tests_run", "tests_skipped", "scope")}))
    if record["status"] == "FAIL":
        print(text[-8000:])
    return 0 if record["status"] == "PASS" else 1


if __name__ == "__main__":
    raise SystemExit(main())
