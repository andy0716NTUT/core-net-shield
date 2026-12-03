#!/usr/bin/env python3
"""Upload source into a unique user directory and compile without loading."""
import argparse
from datetime import datetime, timezone
import hashlib
import io
import json
from pathlib import Path
import subprocess
import tarfile
import uuid

from test_net_guard_windows import ROOT, ssh_command

BASELINE = "d83a4c40c473fae69cd194656924f22a20237440"


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--source", choices=["baseline", "working-tree"], required=True)
    args = parser.parse_args()
    run_id = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ-") + uuid.uuid4().hex[:12]
    directory = ROOT / ".netguard-local/results" / run_id
    directory.mkdir(parents=True, exist_ok=False)
    archive = directory / "source.tar"
    if args.source == "baseline":
        with archive.open("xb") as output:
            subprocess.run(["git", "archive", "--format=tar", BASELINE, "kernel"],
                           cwd=ROOT, stdout=output, check=True, timeout=15)
    else:
        with tarfile.open(archive, "x") as bundle:
            for path in sorted((ROOT / "kernel").iterdir()):
                if path.is_file() and (path.suffix in (".c", ".h") or path.name == "Makefile"):
                    data = path.read_bytes()
                    entry = tarfile.TarInfo("kernel/" + path.name)
                    entry.size = len(data)
                    entry.mode = 0o600
                    bundle.addfile(entry, io.BytesIO(data))
    hashes = {}
    with tarfile.open(archive) as bundle:
        for entry in bundle:
            if entry.isfile():
                hashes[entry.name] = hashlib.sha256(bundle.extractfile(entry).read()).hexdigest()
    record = {"run_id": run_id, "source": args.source, "baseline_sha": BASELINE,
              "git_sha": subprocess.run(["git", "rev-parse", "HEAD"], cwd=ROOT,
                  capture_output=True, text=True, check=True, timeout=10).stdout.strip(),
              "tool_sha256": hashlib.sha256(Path(__file__).read_bytes()).hexdigest(),
              "working_tree_hashes": hashes,
              "source_archive_sha256": hashlib.sha256(archive.read_bytes()).hexdigest(),
              "started_at": datetime.now(timezone.utc).isoformat(),
              "scope": "single_job_kernel_build_only_no_module_load_no_rule_changes",
              "steps": []}

    def call(name, command, *, script=None, timeout=30):
        try:
            p = subprocess.run(command, input=script.encode() if script else None,
                               capture_output=True, timeout=timeout)
            output = p.stdout.decode("utf-8", "replace") + p.stderr.decode("utf-8", "replace")
            code = p.returncode
        except (OSError, subprocess.TimeoutExpired) as exc:
            output, code = type(exc).__name__, -1
        raw = directory / (name + ".txt")
        raw.write_text(output, encoding="utf-8")
        record["steps"].append({"name": name, "returncode": code,
                                "status": "PASS" if code == 0 else "FAIL",
                                "raw_sha256": hashlib.sha256(raw.read_bytes()).hexdigest()})
        return code == 0

    command = ssh_command("netguard-server")
    command[-1] = "sh -s"
    remote = "netguard-work/releases/" + run_id
    prepared = call("prepare", command, script=(
        'set -eu\n[ "$(id -u)" -ne 0 ]\n'
        '[ -d "$HOME/netguard-work/releases" ]\n'
        '[ ! -L "$HOME/netguard-work" ]\n'
        'umask 077\nmkdir "$HOME/' + remote + '"\n'))
    uploaded = prepared and call("upload", ["scp", "-q", "-o", "StrictHostKeyChecking=yes",
        "-o", "BatchMode=yes", "-o", "ConnectTimeout=10", str(archive),
        "netguard-server:" + remote + "/source.tar"], timeout=30)
    if uploaded:
        call("kernel-build", command, timeout=150, script=(
            'set -eu\ncd "$HOME/' + remote + '"\n'
            'test "$(awk \'/MemAvailable/ {print $2}\' /proc/meminfo)" -ge 262144\n'
            'printf "' + record["source_archive_sha256"] + '  source.tar\\n" | sha256sum -c -\n'
            'uname -srmo\nx86_64-linux-gnu-gcc-13 --version | head -1\n'
            'tar -xf source.tar\n'
            'timeout 120s make -C kernel -j1 W=1 CC=x86_64-linux-gnu-gcc-13\n'
            'sha256sum kernel/net_guard.ko\n'
            'if command -v modinfo >/dev/null; then modinfo -F vermagic kernel/net_guard.ko; fi\n'
            'printf "SIGNATURE_ENFORCEMENT="; cat /sys/module/module/parameters/sig_enforce\n'
            'test ! -d /sys/module/net_guard\n'
            'echo BUILD_ONLY_MODULE_NOT_LOADED\n'))
    record["status"] = "PASS" if len(record["steps"]) == 3 and all(
        step["status"] == "PASS" for step in record["steps"]) else "FAIL"
    record["finished_at"] = datetime.now(timezone.utc).isoformat()
    with (directory / "manifest.json").open("x", encoding="utf-8") as handle:
        json.dump(record, handle, indent=2)
    public = ROOT / "results/processed" / run_id
    public.mkdir(parents=True, exist_ok=False)
    with (public / "summary.json").open("x", encoding="utf-8") as handle:
        json.dump(record, handle, indent=2)
    print(json.dumps({"run_id": run_id, "status": record["status"], "source": args.source}))
    build_log = directory / "kernel-build.txt"
    if build_log.exists():
        print(build_log.read_text(encoding="utf-8")[-6000:])
    return 0 if record["status"] == "PASS" else 1


if __name__ == "__main__":
    raise SystemExit(main())
