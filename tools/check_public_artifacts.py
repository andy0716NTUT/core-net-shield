#!/usr/bin/env python3
"""Publication checks; never open key files or local private evidence."""
from pathlib import Path
import re
import subprocess

ROOT = Path(__file__).resolve().parents[1]
PATTERNS = [re.compile(rb"-----BEGIN (?:OPENSSH|RSA|EC|DSA|ENCRYPTED) PRIVATE KEY-----"),
            re.compile(rb"gh[pousr]_[A-Za-z0-9]{20,}"),
            re.compile(rb"github_pat_[A-Za-z0-9_]{20,}"),
            re.compile(rb"sk-(?:proj-)?[A-Za-z0-9_-]{30,}")]


def main():
    p = subprocess.run(["git", "ls-files", "-co", "--exclude-standard", "-z"],
                       cwd=ROOT, capture_output=True, check=True, timeout=10)
    failures = []
    paths = set(p.stdout.decode("utf-8").split("\0")) - {""}
    checked = 0
    for name in sorted(paths):
        path = ROOT / name
        if (set(Path(name).parts) & {".ssh", ".netguard-local", ".aws"}) or path.suffix.lower() in (
                ".pem", ".key", ".priv", ".pfx", ".p12"):
            failures.append((name, "private path; contents not read"))
            continue
        if path.is_file() and not path.is_symlink():
            data = path.read_bytes()
            checked += 1
            if any(pattern.search(data) for pattern in PATTERNS):
                failures.append((name, "possible credential; contents not printed"))
    for name, reason in failures:
        print("FAIL:", name, reason)
    print(f"{'FAIL' if failures else 'PASS'}: {checked} publishable files checked; heuristic scan, not a security guarantee")
    return 1 if failures else 0


if __name__ == "__main__":
    raise SystemExit(main())
