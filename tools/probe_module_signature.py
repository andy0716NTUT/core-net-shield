#!/usr/bin/env python3
"""Read signature metadata of a previously built NetGuard artifact, never load it."""
import argparse
from datetime import datetime, timezone
import hashlib
import json
from pathlib import Path
import re
import subprocess
import uuid

from test_net_guard_windows import ROOT, ssh_command

PROBE = '''
import hashlib, json, subprocess
from pathlib import Path
p = Path.home() / "netguard-work/releases" / RELEASE / "kernel/net_guard.ko"
if p.is_symlink() or not p.is_file():
    raise SystemExit("artifact missing or symlink")
data = p.read_bytes()
metadata = {}
for field in ("signer", "sig_key", "sig_hashalgo", "vermagic"):
    result = subprocess.run(["modinfo", "-F", field, str(p)], capture_output=True, text=True, timeout=3)
    if result.returncode:
        raise SystemExit("modinfo failed")
    metadata[field] = result.stdout.strip()
print(json.dumps({"module_sha256": hashlib.sha256(data).hexdigest(), "metadata": metadata,
    "signature_trailer_present": data.endswith(b"~Module signature appended~\\n"),
    "module_loaded": Path("/sys/module/net_guard").exists()}))
'''


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--release", required=True)
    args = parser.parse_args()
    if not re.fullmatch(r"[0-9]{8}T[0-9]{6}Z-[0-9a-f]{12}", args.release):
        parser.error("invalid release id")
    run = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ-") + uuid.uuid4().hex[:12]
    directory = ROOT / ".netguard-local/results" / run
    directory.mkdir(parents=True, exist_ok=False)
    result = {"run_id": run, "release_run_id": args.release, "scope": "read_only_signature_metadata_not_trust_verification",
              "started_at": datetime.now(timezone.utc).isoformat()}
    try:
        p = subprocess.run(ssh_command("netguard-server"), input=("RELEASE=" + repr(args.release) + "\n" + PROBE).encode(),
                           capture_output=True, timeout=30)
        if p.returncode:
            raise RuntimeError(p.stderr.decode("utf-8", "replace"))
        result.update({"status": "PASS", "data": json.loads(p.stdout)})
    except (OSError, subprocess.TimeoutExpired, ValueError, RuntimeError) as exc:
        result.update({"status": "BLOCKED", "reason_type": type(exc).__name__, "reason": str(exc)})
    result["finished_at"] = datetime.now(timezone.utc).isoformat()
    with (directory / "signature.json").open("x", encoding="utf-8") as handle:
        json.dump(result, handle, indent=2)
    public = ROOT / "results/processed" / run
    public.mkdir(parents=True, exist_ok=False)
    summary = dict(result)
    summary.pop("reason", None)  # SSH errors may contain host addresses; keep only in local raw.
    summary["raw_sha256"] = hashlib.sha256((directory / "signature.json").read_bytes()).hexdigest()
    with (public / "summary.json").open("x", encoding="utf-8") as handle:
        json.dump(summary, handle, indent=2)
    print(json.dumps(summary))
    return 0 if result["status"] == "PASS" else 2


if __name__ == "__main__":
    raise SystemExit(main())
