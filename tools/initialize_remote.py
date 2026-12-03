#!/usr/bin/env python3
"""Check or initialize only the two authorized NetGuard SSH aliases."""
import argparse
from datetime import datetime, timezone
import hashlib
import json
from pathlib import Path
import subprocess
import uuid

from test_net_guard_windows import ROOT, HOSTS, ssh_command


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--host", choices=HOSTS, required=True)
    parser.add_argument("--apply", action="store_true", help="Install missing prerequisites only")
    args = parser.parse_args()
    role = "server" if args.host == "netguard-server" else "client"
    script = (ROOT / "scripts/initialize_host.sh").read_text(encoding="utf-8")
    command = ssh_command(args.host)
    command[-1] = "sh -s -- --role " + role + (" --apply" if args.apply else "")
    run_id = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ-") + uuid.uuid4().hex[:12]
    directory = ROOT / ".netguard-local/results" / run_id
    directory.mkdir(parents=True, exist_ok=False)
    record = {"run_id": run_id, "host_alias": args.host, "role": role,
              "git_sha": subprocess.run(["git", "rev-parse", "HEAD"], cwd=ROOT,
                  capture_output=True, text=True, check=True, timeout=10).stdout.strip(),
              "apply": args.apply, "script_sha256": hashlib.sha256(script.encode()).hexdigest(),
              "started_at": datetime.now(timezone.utc).isoformat()}
    try:
        # Binary stdin preserves LF on Windows; text mode would translate to
        # CRLF and make POSIX sh reject even 'set -eu'.
        p = subprocess.run(command, input=script.encode("utf-8"), capture_output=True,
                           timeout=480 if args.apply else 50)
        record.update({"returncode": p.returncode, "stdout": p.stdout.decode("utf-8", "replace"),
                       "stderr": p.stderr.decode("utf-8", "replace"),
                       "status": "PASS" if p.returncode == 0 else "FAIL"})
    except subprocess.TimeoutExpired as exc:
        record.update({"status": "BLOCKED", "reason": "LOCAL_SSH_TIMEOUT",
                       "stdout": str(exc.stdout), "stderr": str(exc.stderr)})
    except OSError as exc:
        record.update({"status": "BLOCKED", "reason": type(exc).__name__})
    record["finished_at"] = datetime.now(timezone.utc).isoformat()
    with (directory / "initialization.json").open("x", encoding="utf-8") as handle:
        json.dump(record, handle, ensure_ascii=False, indent=2)
    print(json.dumps({"run_id": run_id, "host_alias": args.host,
                      "apply": args.apply, "status": record["status"]}))
    # Package logs stay local; no credentials, host addresses or account names
    # are copied into the public evidence summary.
    print(record.get("stdout", "")[-2000:])
    if record["status"] != "PASS":
        print(record.get("stderr", "")[-2000:])
    return 0 if record["status"] == "PASS" else 2


if __name__ == "__main__":
    raise SystemExit(main())
