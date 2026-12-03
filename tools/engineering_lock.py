#!/usr/bin/env python3
"""Process-owned, nonblocking project lock; never delete the lock file."""
from __future__ import annotations

import argparse
import contextlib
import json
import os
from pathlib import Path
import signal
import time

DEFAULT_LOCK = Path(__file__).resolve().parents[1] / ".netguard-local" / "engineering.lock"


class BusyError(Exception):
    pass


@contextlib.contextmanager
def acquire(path: Path):
    path.parent.mkdir(parents=True, exist_ok=True)
    # Do not truncate, replace, or unlink: all contenders must lock one inode.
    with path.open("a+b") as handle:
        handle.seek(0, os.SEEK_END)
        if handle.tell() == 0:
            handle.write(b"\0")
            handle.flush()
        handle.seek(0)
        try:
            if os.name == "nt":
                import msvcrt
                msvcrt.locking(handle.fileno(), msvcrt.LK_NBLCK, 1)
            else:
                import fcntl
                fcntl.flock(handle.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
        except OSError as exc:
            import errno
            if exc.errno in (errno.EACCES, errno.EAGAIN, errno.EDEADLK):
                raise BusyError from exc
            raise
        try:
            yield
        finally:
            handle.seek(0)
            if os.name == "nt":
                import msvcrt
                msvcrt.locking(handle.fileno(), msvcrt.LK_UNLCK, 1)
            else:
                import fcntl
                fcntl.flock(handle.fileno(), fcntl.LOCK_UN)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("action", choices=["hold"])
    parser.add_argument("--owner", required=True)
    parser.add_argument("--lock-path", type=Path, default=DEFAULT_LOCK)
    parser.add_argument("--hold-seconds", type=float, default=None,
                        help="Bounded hold for subprocess verification only.")
    args = parser.parse_args()
    if args.hold_seconds is not None and args.hold_seconds < 0:
        parser.error("hold duration must be nonnegative")
    stopped = False

    def stop(signum, frame):
        nonlocal stopped
        stopped = True

    signal.signal(signal.SIGINT, stop)
    signal.signal(signal.SIGTERM, stop)
    try:
        with acquire(args.lock_path):
            print(json.dumps({"status": "ACQUIRED", "pid": os.getpid(),
                              "owner": args.owner}), flush=True)
            deadline = (time.monotonic() + args.hold_seconds
                        if args.hold_seconds is not None else None)
            while not stopped and (deadline is None or time.monotonic() < deadline):
                time.sleep(0.1)
            print("RELEASED", flush=True)
    except BusyError:
        print("SKIPPED_ACTIVE_DEVELOPMENT", flush=True)
        return 0
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
