#!/usr/bin/env python3
"""Five ordinary SSH banner connections; no load generation or firewall changes."""
import argparse
from datetime import datetime, timezone
import hashlib
import ipaddress
import json
from pathlib import Path
import subprocess
import statistics
import uuid

from test_net_guard_windows import ROOT, HOSTS, ssh_command

PILOT = '''
import json, platform, socket, time
samples = []
for index in range(5):
    item = {"index": index}
    started = time.monotonic_ns()
    try:
        with socket.create_connection((TARGET, 22), timeout=3) as connection:
            item["connect_ns"] = time.monotonic_ns() - started
            item["ssh_banner_valid"] = connection.recv(256).startswith(b"SSH-2.0-")
            item["status"] = "PASS" if item["ssh_banner_valid"] else "FAIL"
    except OSError as exc:
        item.update({"status": "FAIL", "error_type": type(exc).__name__})
    item["elapsed_ns"] = time.monotonic_ns() - started
    samples.append(item)
    if index < 4:
        time.sleep(2)
print(json.dumps({"schema_version": 1, "kernel": platform.release(),
                  "samples": samples, "module_present": __import__("os").path.isdir("/sys/module/net_guard")}))
'''


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--source", required=True, choices=HOSTS)
    args = parser.parse_args()
    target = "netguard-server" if args.source == "netguard-client" else "netguard-client"
    config = subprocess.run(["ssh", "-G", target], capture_output=True, text=True, check=True, timeout=10)
    hostname = next(line.split(maxsplit=1)[1] for line in config.stdout.splitlines()
                    if line.startswith("hostname "))
    address = str(ipaddress.IPv4Address(hostname))
    script = "TARGET = " + repr(address) + "\n" + PILOT
    run_id = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ-") + uuid.uuid4().hex[:12]
    directory = ROOT / ".netguard-local/results" / run_id
    directory.mkdir(parents=True, exist_ok=False)
    record = {"run_id": run_id, "source_alias": args.source, "target_alias": target,
              "git_sha": subprocess.run(["git", "rev-parse", "HEAD"], cwd=ROOT,
                  capture_output=True, text=True, check=True, timeout=10).stdout.strip(),
              "tool_sha256": hashlib.sha256(Path(__file__).read_bytes()).hexdigest(),
              "started_at": datetime.now(timezone.utc).isoformat(),
              "workload": {"connections": 5, "interval_seconds": 2, "port": 22,
                           "socket_timeout_seconds": 3, "max_banner_bytes": 256},
              "scope": "normal_tcp_ssh_banner_baseline_without_netguard",
              "clock": "source_host_monotonic_ns; no cross_host_timestamp_subtraction"}
    try:
        p = subprocess.run(ssh_command(args.source), input=script.encode(), capture_output=True, timeout=50)
        if p.returncode:
            raise RuntimeError(p.stderr.decode("utf-8", "replace"))
        data = json.loads(p.stdout)
        record["data"] = data
        record["status"] = "PASS" if not data["module_present"] and len(data["samples"]) == 5 and all(
            sample["status"] == "PASS" for sample in data["samples"]) else "FAIL"
        times = [s["connect_ns"] / 1000000 for s in data["samples"] if s["status"] == "PASS"]
        if times:
            record["connect_ms"] = {"n": len(times), "mean": statistics.mean(times),
                "median": statistics.median(times), "sample_stdev": statistics.stdev(times) if len(times) > 1 else None,
                "min": min(times), "max": max(times), "tail_percentiles": "not reported: pilot sample too small"}
    except (OSError, subprocess.TimeoutExpired, ValueError, RuntimeError, KeyError) as exc:
        record.update({"status": "FAIL", "error_type": type(exc).__name__})
        (directory / "error.txt").write_text(str(exc), encoding="utf-8")
    record["finished_at"] = datetime.now(timezone.utc).isoformat()
    with (directory / "pilot.json").open("x", encoding="utf-8") as handle:
        json.dump(record, handle, indent=2)
    # Only aliases and numeric samples; never publish IPs or SSH banners.
    public = ROOT / "results/processed" / run_id
    public.mkdir(parents=True, exist_ok=False)
    summary = dict(record)
    summary["raw_sha256"] = hashlib.sha256((directory / "pilot.json").read_bytes()).hexdigest()
    with (public / "summary.json").open("x", encoding="utf-8") as handle:
        json.dump(summary, handle, indent=2)
    print(json.dumps(summary))
    return 0 if record["status"] == "PASS" else 1


if __name__ == "__main__":
    raise SystemExit(main())
