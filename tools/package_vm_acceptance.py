#!/usr/bin/env python3
"""Create a source-only VM acceptance bundle; no SSH, keys, or passwords."""
import argparse
from datetime import datetime, timezone
import hashlib
import io
import json
from pathlib import Path
import subprocess
import tarfile
import uuid

ROOT = Path(__file__).resolve().parents[1]


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--role', choices=('server', 'client', 'isolated_adapter'), required=True)
    args = parser.parse_args()
    files = []
    for directory in ('kernel', 'netguard', 'scripts', 'tools', 'tests', 'config'):
        for path in sorted((ROOT / directory).rglob('*')):
            name = path.relative_to(ROOT).as_posix()
            if (path.is_file() and not path.is_symlink() and '__pycache__' not in path.parts and
                    (path.suffix in ('.c', '.h', '.py', '.sh') or path.name == 'Makefile' or
                     name == 'config/policy.example.json' or
                     name == 'tests/fixtures/policy-events.jsonl')):
                files.append(path)
    run = datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%SZ-') + uuid.uuid4().hex[:12]
    output = ROOT / '.netguard-local/results' / run
    output.mkdir(parents=True, exist_ok=False)
    record = {'run_id': run, 'role': args.role,
              'git_sha': subprocess.check_output(['git', 'rev-parse', 'HEAD'], cwd=ROOT, text=True).strip(),
              'source_hashes': {p.relative_to(ROOT).as_posix(): hashlib.sha256(p.read_bytes()).hexdigest()
                                for p in files}}
    archive = output / 'source.tar'
    with tarfile.open(archive, 'x') as bundle:
        for path in files:
            data = path.read_bytes()
            entry = tarfile.TarInfo(path.relative_to(ROOT).as_posix())
            entry.size, entry.mode = len(data), 0o600
            bundle.addfile(entry, io.BytesIO(data))
        data = json.dumps(record, indent=2).encode()
        entry = tarfile.TarInfo('deployment-source.json')
        entry.size, entry.mode = len(data), 0o600
        bundle.addfile(entry, io.BytesIO(data))
    record['source_archive_sha256'] = hashlib.sha256(archive.read_bytes()).hexdigest()
    (output / 'source-manifest.json').write_text(json.dumps(record, indent=2), encoding='utf-8')
    print(json.dumps({'run_id': run, 'role': args.role, 'files': len(files),
                      'archive': str(archive), 'source_archive_sha256': record['source_archive_sha256']}))
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
