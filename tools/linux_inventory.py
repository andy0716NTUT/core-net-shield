#!/usr/bin/env python3
"""Unprivileged, read-only Linux inventory. Output contains local management data."""
import json
import os
import platform
from pathlib import Path
import shutil
import subprocess


def probe(argv):
    if not shutil.which(argv[0]):
        return {"status": "UNAVAILABLE"}
    try:
        p = subprocess.run(argv, capture_output=True, text=True, timeout=3)
        return {"returncode": p.returncode, "stdout": p.stdout[:16384],
                "stderr": p.stderr[:4096]}
    except (OSError, subprocess.TimeoutExpired) as exc:
        return {"status": "ERROR", "error": type(exc).__name__}


def read(path):
    try:
        return Path(path).read_text()[:16384]
    except OSError:
        return None


def inventory():
    kernel = platform.release()
    disk = os.statvfs(".")
    return {"schema_version": 1, "os_release": read("/etc/os-release"),
            "kernel": kernel, "architecture": platform.machine(),
            "logical_cpu_count": os.cpu_count(), "uid": os.getuid(),
            "memory": read("/proc/meminfo"),
            "disk_total_bytes": disk.f_blocks * disk.f_frsize,
            "disk_available_bytes": disk.f_bavail * disk.f_frsize,
            "kernel_build_path_exists": Path("/lib/modules", kernel, "build").exists(),
            "module_present": Path("/sys/module/net_guard").exists(),
            "proc_status": read("/proc/net_guard"),
            "module_signature_enforcement": read("/sys/module/module/parameters/sig_enforce"),
            "lockdown": read("/sys/kernel/security/lockdown"),
            "gcc": probe(["gcc", "--version"]), "make": probe(["make", "--version"]),
            "iptables": probe(["iptables", "--version"]), "nft": probe(["nft", "--version"]),
            "interfaces": probe(["ip", "-j", "address", "show"]),
            "routes": probe(["ip", "-j", "route", "show"]),
            "secure_boot": probe(["mokutil", "--sb-state"])}


if __name__ == "__main__":
    print(json.dumps(inventory()))
