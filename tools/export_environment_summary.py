#!/usr/bin/env python3
"""Whitelist environment fields from local management inventory for publication."""
import argparse
import hashlib
import json
from pathlib import Path
import re

ROOT = Path(__file__).resolve().parents[1]


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("run_id")
    args = parser.parse_args()
    if not re.fullmatch(r"[0-9]{8}T[0-9]{6}Z-[0-9a-f]{12}", args.run_id):
        parser.error("invalid immutable run id")
    source = ROOT / ".netguard-local/results" / args.run_id / "inventory.json"
    data = json.loads(source.read_text(encoding="utf-8"))
    if data["status"] != "PASS":
        parser.error("inventory was not successful")
    env = data["inventory"]
    summary = {"run_id": args.run_id, "status": "PASS", "scope": "read_only_inventory",
               "host_alias": data["host_alias"], "started_at": data["started_at"],
               "finished_at": data["finished_at"],
               "raw_sha256": hashlib.sha256(source.read_bytes()).hexdigest()}
    for name in ("kernel", "architecture", "logical_cpu_count", "disk_total_bytes",
                 "disk_available_bytes", "kernel_build_path_exists", "module_present",
                 "module_signature_enforcement", "lockdown"):
        summary[name] = env[name]
    summary["memory_total_kib"] = int(next(line.split()[1] for line in env["memory"].splitlines()
                                          if line.startswith("MemTotal:")))
    summary["os_release"] = env["os_release"]
    for name in ("gcc", "make", "iptables", "nft", "secure_boot"):
        tool = env[name]
        summary[name] = {"status": tool.get("status", "PASS" if tool.get("returncode") == 0 else "FAIL"),
                         "version_or_state": tool.get("stdout", "").splitlines()[:1]}
    destination = ROOT / "results/processed" / args.run_id
    destination.mkdir(parents=True, exist_ok=False)
    with (destination / "summary.json").open("x", encoding="utf-8") as handle:
        json.dump(summary, handle, indent=2)
    print(json.dumps({"run_id": args.run_id, "status": "EXPORTED", "host_alias": data["host_alias"]}))


if __name__ == "__main__":
    main()
