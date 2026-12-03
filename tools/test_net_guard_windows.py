#!/usr/bin/env python3
"""Read-only Linux inventory through trusted Windows OpenSSH aliases.

Replaces the unsafe legacy harness which cleared live logs and took passwords
in argv. This tool never loads modules, runs sudo, or changes firewall rules.
"""
from __future__ import annotations

import argparse
from datetime import datetime, timezone
import json
from pathlib import Path
import shutil
import subprocess
import uuid

ROOT = Path(__file__).resolve().parents[1]
HOSTS = ("netguard-server", "netguard-client")
REMOTE_INVENTORY = (ROOT / "tools" / "linux_inventory.py").read_text(encoding="utf-8")


def ssh_command(host: str) -> list[str]:
    if host not in HOSTS:
        raise ValueError("Only configured NetGuard aliases are permitted")
    return ["ssh", "-T", "-o", "StrictHostKeyChecking=yes", "-o", "BatchMode=yes",
            "-o", "IdentitiesOnly=yes", "-o", "ConnectTimeout=10",
            "-o", "ServerAliveInterval=5", "-o", "ServerAliveCountMax=2",
            host, "python3 -"]


def collect(host: str) -> dict:
    try:
        completed = subprocess.run(ssh_command(host), input=REMOTE_INVENTORY,
                                   capture_output=True, text=True, timeout=55)
    except subprocess.TimeoutExpired:
        return {"status": "BLOCKED", "reason": "SSH_TIMEOUT"}
    except OSError as exc:
        return {"status": "BLOCKED", "reason": "SSH_UNAVAILABLE",
                "error_type": type(exc).__name__}
    if completed.returncode:
        reason = ("HOST_KEY_UNVERIFIED" if "Host key verification failed" in completed.stderr
                  or "REMOTE HOST IDENTIFICATION HAS CHANGED" in completed.stderr
                  else "SSH_OR_REMOTE_INVENTORY_FAILED")
        return {"status": "BLOCKED", "reason": reason,
                "returncode": completed.returncode, "stderr": completed.stderr[:8192]}
    try:
        inventory = json.loads(completed.stdout)
        if not isinstance(inventory, dict) or inventory.get("schema_version") != 1:
            raise ValueError("invalid schema")
    except (ValueError, TypeError):
        return {"status": "FAIL", "reason": "INVALID_REMOTE_INVENTORY"}
    return {"status": "PASS", "scope": "read_only_inventory", "inventory": inventory}


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--host", required=True, choices=HOSTS)
    parser.add_argument("--output-root", type=Path,
                        default=ROOT / ".netguard-local" / "results")
    args = parser.parse_args(argv)
    if shutil.which("ssh") is None:
        parser.error("Windows OpenSSH is required")
    output = args.output_root.resolve()
    private = (ROOT / ".netguard-local").resolve()
    if not output.is_relative_to(private):
        parser.error("output must remain inside the ignored .netguard-local directory")
    started = datetime.now(timezone.utc).isoformat()
    run_id = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ-") + uuid.uuid4().hex[:12]
    directory = output / run_id
    directory.mkdir(parents=True, exist_ok=False)
    result = collect(args.host)
    result.update({"host_alias": args.host, "run_id": run_id, "started_at": started,
                   "finished_at": datetime.now(timezone.utc).isoformat()})
    with (directory / "inventory.json").open("x", encoding="utf-8") as handle:
        json.dump(result, handle, ensure_ascii=False, indent=2)
    print(json.dumps({"run_id": run_id, "status": result["status"],
                      "reason": result.get("reason"), "scope": "read_only_inventory"}))
    return 0 if result["status"] == "PASS" else 2


if __name__ == "__main__":
    raise SystemExit(main())
