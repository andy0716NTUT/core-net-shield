#!/usr/bin/env python3
"""Transactional policy CLI. Defaults to detect-only; live apply is opt-in."""
from __future__ import annotations
import argparse
from contextlib import closing
import json
import os
from pathlib import Path
import sqlite3
import stat
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from netguard.policy import (Engine, Policy, PolicyError, ipv4, readonly_status,
                             open_regular_file, strict_json)
from netguard.firewall import Iptables
from tools.engineering_lock import acquire, BusyError


def trusted_path(path, *, directory=False, private=False):
    if path.is_symlink() or not path.exists():
        raise PolicyError("live path missing or symbolic link")
    value = path.stat()
    if value.st_uid != 0 or value.st_mode & (stat.S_IWGRP | stat.S_IWOTH):
        raise PolicyError("live paths must be root-owned and not group/world writable")
    if private and value.st_mode & 0o077:
        raise PolicyError("live configuration/state must have owner-only permissions")
    if directory != path.is_dir():
        raise PolicyError("incorrect live path type")
    for parent in set(path.absolute().parents) | set(path.resolve().parents):
        if parent.is_symlink():
            raise PolicyError("live parent symlink refused")
        value = parent.stat()
        if value.st_uid != 0 or value.st_mode & (stat.S_IWGRP | stat.S_IWOTH):
            raise PolicyError("unsafe live parent directory")


def readonly_state_path(path):
    """Refuse link traversal and special files before a read-only SQLite open."""
    absolute = path.absolute()
    # Checking only ``path.is_symlink()`` is insufficient: ``link/state`` is
    # not itself a link, but still redirects the operator-selected state root.
    for parent in (absolute, *absolute.parents):
        if parent.is_symlink():
            raise PolicyError("state directory symlink refused")
    if path.exists() and not path.is_dir():
        raise PolicyError("state directory is not a directory")


def load_policy_config(path):
    """Read only a regular, directly selected configuration file.

    Policy controls durable-state and (when explicitly selected) live-rule
    decisions.  Refuse a link or special file before opening it, then verify
    the acquired descriptor as well so a replacement cannot make the CLI
    consume a FIFO, device, or directory.
    """
    with open_regular_file(path, "policy configuration") as handle:
        try:
            return Policy.parse(strict_json(handle.read().decode("utf-8", "strict")))
        except UnicodeError as exc:
            raise PolicyError("policy configuration is not valid UTF-8") from exc


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--config", type=Path, required=True)
    parser.add_argument("--state-dir", type=Path, required=True)
    parser.add_argument("--apply", action="store_true", help="Explicit live enforcement; requires root-owned installation")
    commands = parser.add_subparsers(dest="command", required=True)
    commands.add_parser("status")
    ingest = commands.add_parser("ingest")
    ingest.add_argument("--alerts", type=Path, required=True)
    ingest.add_argument("--drain-from", type=Path,
                        help="explicit rotated predecessor; must match the saved inode before processing the new stream")
    commands.add_parser("reconcile")
    commands.add_parser("expire")
    unban = commands.add_parser("unban")
    unban.add_argument("source_ip")
    rollback = commands.add_parser("rollback", help="Remove owned blocks, including orphans; leaves guarded chain")
    rollback.add_argument("--confirm", action="store_true", help="Required for live project-wide rollback")
    for command in ("detach", "uninstall"):
        removal = commands.add_parser(command, help="Rollback blocks, then remove the owned entry" +
                                      (" and owned chain" if command == "uninstall" else ""))
        removal.add_argument("--confirm", action="store_true", help="Required for explicit live removal")
    args = parser.parse_args(argv)
    engine = None
    try:
        policy = load_policy_config(args.config)
        if args.command == "status":
            # This is a trust boundary even though status only opens SQLite in
            # read-only mode.  Do not let a caller silently redirect the
            # requested state location through a direct or ancestor directory
            # link, or make SQLite inspect a special file.
            readonly_state_path(args.state_dir)
            database = args.state_dir / "policy.sqlite3"
            if not database.exists():
                print(json.dumps({"status": "NOT_INITIALIZED", "mode": policy.mode}))
            else:
                if database.is_symlink():
                    raise PolicyError("database symlink refused")
                if not stat.S_ISREG(database.stat().st_mode):
                    raise PolicyError("policy database is not a regular file")
                with closing(sqlite3.connect(database.resolve().as_uri() + "?mode=ro", uri=True)) as db:
                    db.row_factory = sqlite3.Row
                    print(json.dumps(readonly_status(db, policy)))
            return 0
        if (policy.mode == "enforce") != args.apply:
            raise PolicyError("mode=enforce and --apply must both be explicit; use separate detect-only state")
        if args.command in ("detach", "uninstall") and not args.apply:
            raise PolicyError("detach/uninstall require explicit live mode=enforce and --apply")
        if args.apply and args.command in ("rollback", "detach", "uninstall") and not args.confirm:
            raise PolicyError("live " + args.command + " requires --confirm")
        # Detect-only is still a durable-state writer.  Validate the requested
        # state path before ``mkdir`` or creating policy.lock, otherwise a
        # linked ancestor (``linked-parent/state``) can receive a lock before
        # Engine gets a chance to reject the database path.
        readonly_state_path(args.state_dir)
        if args.apply:
            if os.name != "posix" or os.geteuid() != 0:
                raise PolicyError("live enforcement requires a controlled Linux root installation")
            trusted_path(args.config, private=True)
            trusted_path(args.state_dir, directory=True, private=True)
            for state_file in (args.state_dir / "policy.sqlite3", args.state_dir / "policy.lock"):
                if state_file.exists() or state_file.is_symlink():
                    trusted_path(state_file, private=True)
            for path in (Path(__file__), ROOT / "netguard/__init__.py", ROOT / "netguard/policy.py",
                         ROOT / "netguard/firewall.py", ROOT / "tools/__init__.py", ROOT / "tools/engineering_lock.py"):
                trusted_path(path)
            if args.command == "ingest":
                trusted_path(args.alerts)
            if "SSH_CONNECTION" in os.environ:
                connection = os.environ["SSH_CONNECTION"].split()
                if len(connection) != 4 or not connection[3].isdigit() or int(connection[3]) not in policy.ssh_ports:
                    raise PolicyError("current SSH server port missing from ssh_ports")
                source = ipv4(connection[0])
                if not policy.protected(source):
                    raise PolicyError("current SSH management source missing from protected_sources")
        else:
            # The state directory itself is durable policy evidence.  Set the
            # restrictive mask before creating it; setting it only before the
            # lock/database open would leave a newly-created directory with
            # the caller's potentially permissive umask.
            os.umask(0o077)
            args.state_dir.mkdir(parents=True, exist_ok=True, mode=0o700)
        if args.apply:
            os.umask(0o077)
        lock = args.state_dir / "policy.lock"
        if lock.is_symlink():
            raise PolicyError("state lock symlink refused")
        # A durable policy lock must be a regular file.  Do not hand a FIFO,
        # device, or other special path to ``open``: it may block or have
        # platform-specific side effects before the process lock is acquired.
        if lock.exists() and not stat.S_ISREG(lock.lstat().st_mode):
            raise PolicyError("state lock must be a regular file")
        with acquire(lock):
            engine = Engine(args.state_dir / "policy.sqlite3", policy, Iptables(policy) if args.apply else None)
            outcome = {}
            if args.command == "ingest":
                outcome["ingestion"] = engine.ingest(args.alerts, drain_from=args.drain_from)
            elif args.command == "expire":
                engine.expire()
            elif args.command == "unban":
                engine.unban(args.source_ip)
            elif args.command == "rollback":
                engine.rollback()
            elif args.command in ("detach", "uninstall"):
                engine.rollback()
                reconciliation = engine.reconcile()
                if reconciliation["errors"]:
                    raise PolicyError("owned block rollback failed; entry and chain removal stopped")
                operation = getattr(engine.backend, args.command)
                outcome[args.command] = operation()
                with engine.db:
                    engine.audit(args.command, None, "verified", json.dumps(outcome[args.command]))
            outcome["reconciliation"] = engine.reconcile()
            outcome["mode"] = policy.mode
            print(json.dumps(outcome))
            return 1 if outcome["reconciliation"]["errors"] else 0
    except BusyError:
        print(json.dumps({"status": "SKIPPED_ACTIVE_POLICY_PROCESS"}))
        return 3
    except (PolicyError, ValueError, OSError, sqlite3.Error) as exc:
        print(json.dumps({"status": "ERROR", "reason": str(exc)}), file=sys.stderr)
        return 2
    finally:
        if engine:
            engine.close()


if __name__ == "__main__":
    raise SystemExit(main())
