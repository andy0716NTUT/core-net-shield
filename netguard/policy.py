"""Durable event ledger and desired-state outbox; firewall success is verified."""
from __future__ import annotations

from dataclasses import dataclass, asdict
from contextlib import contextmanager
import hashlib
import ipaddress
import json
from pathlib import Path
import re
import sqlite3
import stat as statmod
import time
import uuid

REASONS = {"port_activity", "high_packet_count"}
MAX_BATCH = 256 * 1024
MAX_LINE = 8192
MAX_BANS = 1024
MAX_AUDIT = 4096
STATE_TABLES = frozenset({"meta", "events", "bans", "audit", "cursors"})
STATE_COLUMNS = {
    "meta": ("key", "value"),
    "events": ("id", "payload", "at", "decision"),
    "bans": ("ip", "count", "desired", "applied", "status", "expires", "permanent", "reason", "error"),
    "audit": ("id", "at", "action", "ip", "outcome", "detail"),
    "cursors": ("stream", "identity", "offset", "generation", "anchor_length", "anchor_hash"),
}


class PolicyError(Exception):
    pass


def state_capacity_error(exc):
    """Map SQLite's hard quota signal without concealing other database faults."""
    if "database or disk is full" in str(exc).lower():
        return PolicyError("policy state capacity reached; input checkpoint not advanced")
    return None


def require_regular_file(path, label):
    """Refuse directories/devices before opening an alert or rotation tail."""
    mode = path.lstat().st_mode
    if not statmod.S_ISREG(mode):
        raise PolicyError(label + " must be a regular file")


def require_unlinked_file_path(path, label):
    """Refuse a caller-selected file path reached through a directory link.

    Checking the file itself and binding its device/inode to the opened
    descriptor prevents a final-component substitution, but it does not say
    where ``linked-parent/file`` came from. Policy configuration and alert
    streams influence durable state, so preserve the operator-selected parent
    path identity before opening either one.
    """
    for parent in path.absolute().parents:
        if parent.is_symlink():
            raise PolicyError(label + " parent symlink refused")


@contextmanager
def open_regular_file(path, label):
    """Bind a direct regular-file check to the descriptor actually consumed."""
    require_unlinked_file_path(path, label)
    try:
        expected = path.lstat()
    except OSError as exc:
        raise PolicyError(label + " cannot be inspected") from exc
    if statmod.S_ISLNK(expected.st_mode):
        raise PolicyError(label + " symlink refused")
    if not statmod.S_ISREG(expected.st_mode):
        raise PolicyError(label + " must be a regular file")
    try:
        handle = path.open("rb")
    except OSError as exc:
        raise PolicyError(label + " cannot be opened") from exc
    try:
        opened = __import__("os").fstat(handle.fileno())
        if not statmod.S_ISREG(opened.st_mode):
            raise PolicyError(label + " must be a regular file")
        if (opened.st_dev, opened.st_ino) != (expected.st_dev, expected.st_ino):
            raise PolicyError(label + " changed while opening")
        yield handle
    finally:
        handle.close()


def require_unlinked_database_path(path):
    """Keep the selected policy state from being redirected through a parent link."""
    # ``path.is_symlink()`` alone misses ``linked-parent/policy.sqlite3``.
    # Preserve the caller-selected path identity before SQLite can create or
    # open durable policy evidence through a redirected directory.
    for parent in path.absolute().parents:
        if parent.is_symlink():
            raise PolicyError("policy database parent symlink refused")


def validate_v2_schema(db):
    """Reject a state lookalike before either writer or status reader trusts it."""
    tables = {row[0] for row in db.execute(
        "SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%'"
    )}
    if tables != STATE_TABLES:
        raise PolicyError("existing policy database has an unreviewed schema; state migration required")
    for table, expected in STATE_COLUMNS.items():
        columns = tuple(row[1] for row in db.execute("PRAGMA table_info(" + table + ")"))
        if columns != expected:
            raise PolicyError("existing policy database has an unreviewed schema; state migration required")


def readonly_status(db, policy):
    """Return a deliberately local SQLite view, never a live-firewall claim."""
    validate_v2_schema(db)
    meta = dict(db.execute("SELECT key,value FROM meta"))
    if meta.get("policy") != policy.fingerprint() or meta.get("mode") != policy.mode:
        raise PolicyError("policy state does not match the requested configuration; state migration required")
    pruned = meta.get("audit_pruned_count", "0")
    try:
        pruned_count = int(pruned)
    except ValueError as exc:
        raise PolicyError("policy state audit metadata is invalid") from exc
    if pruned_count < 0:
        raise PolicyError("policy state audit metadata is invalid")
    return {"mode": policy.mode, "status": "READ_ONLY_STATE_NOT_LIVE_FIREWALL",
            "state_schema": "COMPLETE_V2_SCHEMA_MATCHES_CONFIG",
            "event_count": db.execute("SELECT count(*) FROM events").fetchone()[0],
            "bans": [dict(row) for row in db.execute("SELECT * FROM bans ORDER BY ip")],
            "audit_count": db.execute("SELECT count(*) FROM audit").fetchone()[0],
            "audit_retention": {"retained_limit": MAX_AUDIT, "pruned_count": pruned_count,
                                "pruned_hash": meta.get("audit_pruned_hash")}}


def strict_json(text):
    def unique(pairs):
        result = {}
        for key, value in pairs:
            if key in result:
                raise PolicyError("duplicate JSON field")
            result[key] = value
        return result
    return json.loads(text, object_pairs_hook=unique)


def ipv4(text):
    if not isinstance(text, str):
        raise PolicyError("source_ip must be an IPv4 string")
    try:
        value = ipaddress.IPv4Address(text)
    except (ValueError, TypeError) as exc:
        raise PolicyError("invalid IPv4 address") from exc
    if value.is_unspecified or value.is_multicast or value.is_loopback or value.is_link_local or int(value) == 0xffffffff:
        raise PolicyError("non-unicast or local source cannot be blocked")
    return str(value)


@dataclass(frozen=True)
class Policy:
    mode: str = "detect_only"
    protected_sources: tuple = ()
    ssh_ports: tuple = (22,)
    block_seconds: int = 1800
    permanent_after: int | None = None
    enforce_reasons: tuple = ("port_activity",)

    @classmethod
    def parse(cls, data):
        if not isinstance(data, dict) or set(data) - set(cls.__dataclass_fields__):
            raise PolicyError("unknown policy configuration fields")
        try:
            if any(not isinstance(n, str) for n in data.get("protected_sources", [])):
                raise PolicyError("protected_sources must contain CIDR strings")
            item = cls(**{**data,
                "protected_sources": tuple(str(ipaddress.IPv4Network(n, strict=True)) for n in data.get("protected_sources", [])),
                "ssh_ports": tuple(data.get("ssh_ports", [22])),
                "enforce_reasons": tuple(data.get("enforce_reasons", ["port_activity"]))})
        except (TypeError, ValueError) as exc:
            raise PolicyError("invalid configuration types or networks") from exc
        if item.mode not in ("detect_only", "enforce") or type(item.block_seconds) is not int or not 1 <= item.block_seconds <= 86400:
            raise PolicyError("invalid mode or block_seconds")
        if (not item.ssh_ports or 22 not in item.ssh_ports or len(item.ssh_ports) > 16 or
                any(type(p) is not int or not 1 <= p <= 65535 for p in item.ssh_ports)):
            raise PolicyError("ssh_ports must include 22 and valid bounded port numbers")
        if len(item.protected_sources) > 64 or any(n == "0.0.0.0/0" for n in item.protected_sources):
            raise PolicyError("invalid protected source configuration")
        if item.mode == "enforce" and not item.protected_sources:
            raise PolicyError("enforcement requires explicit management source protection")
        if item.permanent_after is not None and (type(item.permanent_after) is not int or not 1 <= item.permanent_after <= 1000):
            raise PolicyError("permanent_after must be null or 1..1000")
        if any(not isinstance(reason, str) for reason in item.enforce_reasons) or not set(item.enforce_reasons) <= REASONS:
            raise PolicyError("unknown enforcement reason")
        return item

    def protected(self, address):
        return any(ipaddress.IPv4Address(address) in ipaddress.IPv4Network(n) for n in self.protected_sources)

    def fingerprint(self):
        return hashlib.sha256(json.dumps(asdict(self), sort_keys=True).encode()).hexdigest()


def event(event_id, address, reason):
    if not isinstance(event_id, str) or not re.fullmatch(r"[A-Za-z0-9_.:-]{1,128}", event_id):
        raise PolicyError("invalid event_id")
    if not isinstance(reason, str) or reason not in REASONS:
        raise PolicyError("unknown event reason")
    return {"event_id": event_id, "source_ip": ipv4(address), "reason": reason}


def parse_line(line, legacy_id):
    try:
        text = line.decode("utf-8", "strict").rstrip("\r\n")
        if text.startswith("{"):
            data = strict_json(text)
            if not isinstance(data, dict) or set(data) != {"event_id", "source_ip", "reason"}:
                raise PolicyError("invalid structured event schema")
            return event(data["event_id"], data["source_ip"], data["reason"])
        match = re.fullmatch(r"\[\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}\] \[ALERT\] "
            r"(?:(PORT SCAN) src=([0-9.]+) port_count=\d{1,3} ports=[0-9,]*|(HIGH TRAFFIC) src=([0-9.]+))"
            r"(?: event_id=([A-Za-z0-9_.:-]{1,128}))?", text)
        if not match:
            raise PolicyError("unrecognized alert format")
        return event(match[5] or legacy_id, match[2] or match[4], "port_activity" if match[1] else "high_packet_count")
    except (ValueError, UnicodeError, TypeError, RecursionError) as exc:
        raise PolicyError("invalid event data") from exc


class Engine:
    def __init__(self, database: Path, policy: Policy, backend=None, *, now=None):
        policy = Policy.parse(asdict(policy))
        if (policy.mode == "enforce") != (backend is not None):
            raise PolicyError("enforce requires an explicit backend; detect_only forbids one")
        require_unlinked_database_path(database)
        if database.is_symlink():
            raise PolicyError("database symlink refused")
        # Do not let SQLite decide how to handle an existing directory, device,
        # or other special file.  A policy database is durable evidence; reject
        # an unexpected existing object before SQLite can open or alter it.
        if database.exists():
            require_regular_file(database, "policy database")
        self.policy, self.backend = policy, backend
        self.now = now or (lambda: int(time.time()))
        self.db = sqlite3.connect(database, timeout=5)
        try:
            self._initialize(policy)
        except BaseException:
            self.db.close()
            raise

    def _initialize(self, policy):
        self.db.row_factory = sqlite3.Row
        self.db.execute("PRAGMA synchronous=FULL")
        self.db.execute("PRAGMA journal_mode=DELETE")
        self.db.execute("PRAGMA max_page_count=8192")  # Bounded local state; fail rather than lose dedup history.
        tables = {row[0] for row in self.db.execute(
            "SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%'"
        )}
        # A pre-existing database is evidence, not an invitation to infer a
        # migration.  In particular, old violations/state databases must not
        # acquire partial V2 tables merely because their path was selected.
        if tables:
            validate_v2_schema(self.db)
        self.db.executescript('''
          CREATE TABLE IF NOT EXISTS meta (key TEXT PRIMARY KEY, value TEXT NOT NULL);
          CREATE TABLE IF NOT EXISTS events (id TEXT PRIMARY KEY, payload TEXT NOT NULL, at INTEGER NOT NULL, decision TEXT NOT NULL);
          CREATE TABLE IF NOT EXISTS bans (ip TEXT PRIMARY KEY, count INTEGER NOT NULL, desired INTEGER NOT NULL,
              applied INTEGER NOT NULL, status TEXT NOT NULL, expires INTEGER, permanent INTEGER NOT NULL,
              reason TEXT NOT NULL, error TEXT);
          CREATE TABLE IF NOT EXISTS audit (id INTEGER PRIMARY KEY, at INTEGER NOT NULL, action TEXT NOT NULL,
              ip TEXT, outcome TEXT NOT NULL, detail TEXT NOT NULL);
          CREATE TABLE IF NOT EXISTS cursors (stream TEXT PRIMARY KEY, identity TEXT NOT NULL, offset INTEGER NOT NULL,
              generation TEXT NOT NULL, anchor_length INTEGER NOT NULL, anchor_hash TEXT NOT NULL);
        ''')
        with self.db:
            previous = self.db.execute("SELECT value FROM meta WHERE key='policy'").fetchone()
            if previous and previous[0] != policy.fingerprint():
                raise PolicyError("policy change requires reviewed state migration; do not reuse a DB across modes")
            self.db.execute("INSERT OR IGNORE INTO meta VALUES ('policy', ?)", (policy.fingerprint(),))
            self.db.execute("INSERT OR IGNORE INTO meta VALUES ('mode', ?)", (policy.mode,))

    def close(self):
        self.db.close()

    def audit(self, action, address, outcome, detail=""):
        # Audit evidence has a bounded window so it cannot consume the finite
        # SQLite budget reserved for event IDs and durable desired state.
        # This never prunes events, cursors, or bans.
        overflow = self.db.execute("SELECT count(*) FROM audit").fetchone()[0] - MAX_AUDIT + 1
        if overflow > 0:
            rows = self.db.execute(
                "SELECT id,at,action,ip,outcome,detail FROM audit ORDER BY id LIMIT ?", (overflow,)
            ).fetchall()
            previous = self.db.execute("SELECT value FROM meta WHERE key='audit_pruned_hash'").fetchone()
            digest = previous[0] if previous else "0" * 64
            for row in rows:
                digest = hashlib.sha256((digest + json.dumps(list(row), separators=(",", ":"), ensure_ascii=True)).encode()).hexdigest()
            self.db.executemany("DELETE FROM audit WHERE id=?", ((row["id"],) for row in rows))
            total = self.db.execute("SELECT value FROM meta WHERE key='audit_pruned_count'").fetchone()
            self.db.execute("INSERT OR REPLACE INTO meta VALUES ('audit_pruned_count', ?)",
                            (str((int(total[0]) if total else 0) + len(rows)),))
            self.db.execute("INSERT OR REPLACE INTO meta VALUES ('audit_pruned_hash', ?)", (digest,))
        self.db.execute("INSERT INTO audit(at,action,ip,outcome,detail) VALUES(?,?,?,?,?)",
                        (self.now(), action, address, outcome, detail[:1024]))

    def _accept(self, item):
        payload = json.dumps(item, sort_keys=True)
        previous = self.db.execute("SELECT payload FROM events WHERE id=?", (item["event_id"],)).fetchone()
        if previous:
            if previous[0] != payload:
                raise PolicyError("event_id collision with different payload")
            return False
        address, reason = item["source_ip"], item["reason"]
        decision = ("protected" if self.policy.protected(address) else
                    "enforce" if self.backend is not None and reason in self.policy.enforce_reasons else "observe")
        # A wall-clock correction may occur between calls.  One accepted event
        # must use one timestamp for both its ledger evidence and its relative
        # temporary-ban deadline, never a deadline predating the event itself.
        occurred_at = self.now()
        self.db.execute("INSERT INTO events VALUES(?,?,?,?)", (item["event_id"], payload, occurred_at, decision))
        if decision != "protected":
            old = self.db.execute("SELECT * FROM bans WHERE ip=?", (address,)).fetchone()
            if old is None and self.db.execute("SELECT count(*) FROM bans").fetchone()[0] >= MAX_BANS:
                raise PolicyError("source capacity reached; input checkpoint not advanced")
            eligible = reason in self.policy.enforce_reasons
            count = (old["count"] if old else 0) + int(eligible)
            desired = decision == "enforce" or bool(old and old["desired"])
            permanent = bool((old and old["permanent"] and desired) or (decision == "enforce" and
                self.policy.permanent_after and count >= self.policy.permanent_after))
            # Observe-only reasons cannot extend an already-active ban.  A
            # wall-clock correction between accepted events must also never
            # shorten a previously committed temporary deadline: preserve the
            # later valid deadline when the clock moves backwards.
            candidate_expiry = occurred_at + self.policy.block_seconds
            previous_expiry = old["expires"] if old else None
            expires = (None if permanent else max(previous_expiry or candidate_expiry, candidate_expiry)) if decision == "enforce" else previous_expiry
            self.db.execute("INSERT OR REPLACE INTO bans VALUES(?,?,?,?,?,?,?,?,?)", (
                address, count, int(desired), old["applied"] if old else 0,
                "pending_add" if desired else ("pending_delete" if old and (old["applied"] or old["status"] == "pending_delete")
                                               else "observed"), expires, int(permanent), reason, None))
        self.audit("event", address, decision, item["event_id"])
        return True

    def accept(self, item):
        if not isinstance(item, dict) or set(item) != {"event_id", "source_ip", "reason"}:
            raise PolicyError("invalid event schema")
        validated = event(item["event_id"], item["source_ip"], item["reason"])
        try:
            with self.db:
                return self._accept(validated)
        except sqlite3.DatabaseError as exc:
            capacity = state_capacity_error(exc)
            if capacity:
                raise capacity from exc
            raise

    def ingest(self, source: Path, *, drain_from: Path | None = None):
        if source.is_symlink():
            raise PolicyError("alert symlink refused")
        require_regular_file(source, "alert source")
        stream = str(source.resolve())
        with open_regular_file(source, "alert source") as handle:
            source_stat = __import__("os").fstat(handle.fileno())
            identity = str(source_stat.st_dev) + ":" + str(source_stat.st_ino)
            old = self.db.execute("SELECT * FROM cursors WHERE stream=?", (stream,)).fetchone()
            offset, generation = (old["offset"], old["generation"]) if old else (0, uuid.uuid4().hex)
            changed = bool(old and (old["identity"] != identity or source_stat.st_size < offset))
            if old and not changed:
                anchor = handle.read(old["anchor_length"])
                changed = hashlib.sha256(anchor).hexdigest() != old["anchor_hash"]
            drained = False
            drain_block = b""
            if drain_from is not None:
                if drain_from.is_symlink() or drain_from.resolve() == source.resolve():
                    raise PolicyError("rotation drain source must be a distinct regular file")
                require_regular_file(drain_from, "rotation drain source")
                if not old or not changed:
                    raise PolicyError("rotation drain requires a changed stream with a saved cursor")
                with open_regular_file(drain_from, "rotation drain source") as prior:
                    prior_stat = __import__("os").fstat(prior.fileno())
                    prior_identity = str(prior_stat.st_dev) + ":" + str(prior_stat.st_ino)
                    if prior_identity != old["identity"]:
                        raise PolicyError("rotation drain inode does not match saved cursor")
                    if prior_stat.st_size < old["offset"]:
                        raise PolicyError("rotation drain file is shorter than saved cursor")
                    prior.seek(old["offset"])
                    drain_block = prior.read(MAX_BATCH)
                    if prior.read(1):
                        raise PolicyError("rotation drain tail exceeds bounded batch")
                if drain_block and not drain_block.endswith(b"\n"):
                    raise PolicyError("rotation drain has unterminated alert; checkpoint retained")
                drained = True
            if changed:
                offset, generation = 0, uuid.uuid4().hex
            handle.seek(offset)
            block = handle.read(MAX_BATCH)
            complete = block.rfind(b"\n") + 1
            # Never checkpoint a partial event. An overlong unterminated line
            # stops the stream for review instead of silently skipping bytes.
            if not complete and len(block) >= MAX_LINE:
                raise PolicyError("overlong unterminated alert; checkpoint retained")
            accepted = rejected = 0
            try:
                with self.db:
                    if changed:
                        self.audit("rotation", None, "DRAINED_OLD_INODE" if drained else "GAP_POSSIBLE",
                                   "saved inode tail drained before new stream" if drained else
                                   "prior inode/truncated tail not claimed drained")

                    def accept_lines(data, start, line_generation):
                        nonlocal accepted, rejected
                        cursor = start
                        for line in data.splitlines(keepends=True):
                            legacy_id = "legacy:" + line_generation + ":" + str(cursor)
                            try:
                                if len(line) > MAX_LINE:
                                    raise PolicyError("event exceeds line limit")
                                item = parse_line(line, legacy_id)
                            except PolicyError as exc:
                                rejected += 1
                                self.audit("reject", None, "INVALID", str(exc))
                            else:
                                accepted += int(self._accept(item))
                            cursor += len(line)

                    if drained and drain_block:
                        accept_lines(drain_block, old["offset"], old["generation"])
                    accept_lines(block[:complete], offset, generation)
                    new_offset = offset + complete
                    handle.seek(0)
                    anchor_length = min(new_offset, 256)
                    anchor_hash = hashlib.sha256(handle.read(anchor_length)).hexdigest()
                    self.db.execute("INSERT OR REPLACE INTO cursors VALUES(?,?,?,?,?,?)",
                        (stream, identity, new_offset, generation, anchor_length, anchor_hash))
            except sqlite3.DatabaseError as exc:
                capacity = state_capacity_error(exc)
                if capacity:
                    raise capacity from exc
                raise
            # Cursor and desired actions commit atomically before external I/O.
            return {"accepted": accepted, "rejected": rejected, "offset": new_offset,
                    "rotation_gap_possible": changed and not drained,
                    "rotation_tail_drained": drained}

    def expire(self):
        with self.db:
            for row in self.db.execute("SELECT ip FROM bans WHERE desired=1 AND permanent=0 AND expires<=?", (self.now(),)).fetchall():
                self.db.execute("UPDATE bans SET desired=0,status='pending_delete' WHERE ip=?", (row[0],))
                self.audit("expire", row[0], "pending_delete")

    def unban(self, address):
        address = ipv4(address)
        status = "pending_delete" if self.backend else "observed"
        owned = self.backend.owned_sources() if self.backend else set()
        with self.db:
            if address in owned:
                self.db.execute("INSERT OR IGNORE INTO bans VALUES(?,0,0,1,'pending_delete',NULL,0,'unban',NULL)", (address,))
            self.db.execute("UPDATE bans SET desired=0,count=0,permanent=0,status=? WHERE ip=?", (status, address))
            self.audit("unban", address, status)

    def rollback(self):
        owned = self.backend.owned_sources() if self.backend else set()
        status = "pending_delete" if self.backend else "observed"
        with self.db:
            for address in owned:
                self.db.execute("INSERT OR IGNORE INTO bans VALUES(?,0,0,1,'pending_delete',NULL,0,'rollback',NULL)", (ipv4(address),))
            for row in self.db.execute("SELECT ip FROM bans").fetchall():
                self.db.execute("UPDATE bans SET desired=0,count=0,permanent=0,status=? WHERE ip=?", (status, row[0]))
                self.audit("rollback", row[0], status)

    def reconcile(self, *, after_apply=None):
        if self.backend is None:
            return {"scope": "detect_only", "verified_sources": 0, "errors": 0}
        errors = applied = 0
        for row in self.db.execute("SELECT * FROM bans ORDER BY ip").fetchall():
            wanted = bool(row["desired"])
            try:
                if wanted and self.policy.protected(row["ip"]):
                    raise PolicyError("protected source cannot be enforced")
                started = time.monotonic_ns()
                self.backend.set_block(row["ip"], wanted)
                if self.backend.contains(row["ip"]) != wanted:
                    raise PolicyError("firewall verification mismatch")
                if after_apply:
                    after_apply(row["ip"])
                with self.db:
                    self.db.execute("UPDATE bans SET applied=?,status=?,error=NULL WHERE ip=?",
                        (int(wanted), "active" if wanted else "inactive", row["ip"]))
                    if row["status"] != ("active" if wanted else "inactive") or row["error"]:
                        self.audit("reconcile", row["ip"], "verified_present" if wanted else "verified_absent",
                                   "application_ns=" + str(time.monotonic_ns() - started))
                applied += 1
            except Exception as exc:
                with self.db:
                    self.db.execute("UPDATE bans SET status=?,error=? WHERE ip=?", (
                        "pending_add" if wanted else "pending_delete", type(exc).__name__ + ": " + str(exc)[:512], row["ip"]))
                    self.audit("reconcile", row["ip"], "ERROR", type(exc).__name__)
                errors += 1
        try:
            tracked = {row[0] for row in self.db.execute("SELECT ip FROM bans")}
            orphans = sorted(self.backend.owned_sources() - tracked)
        except Exception:
            orphans = []
            errors += 1
        return {"scope": "rule_presence_verified_only", "verified_sources": applied,
                "errors": errors + len(orphans), "orphaned_owned_rules": orphans}

    def status(self):
        pruned = self.db.execute("SELECT value FROM meta WHERE key='audit_pruned_count'").fetchone()
        digest = self.db.execute("SELECT value FROM meta WHERE key='audit_pruned_hash'").fetchone()
        return {"mode": self.policy.mode,
                "event_count": self.db.execute("SELECT count(*) FROM events").fetchone()[0],
                "bans": [dict(row) for row in self.db.execute("SELECT * FROM bans ORDER BY ip")],
                "cursors": [dict(row) for row in self.db.execute("SELECT * FROM cursors")],
                "audit_count": self.db.execute("SELECT count(*) FROM audit").fetchone()[0],
                "audit_retention": {"retained_limit": MAX_AUDIT,
                                    "pruned_count": int(pruned[0]) if pruned else 0,
                                    "pruned_hash": digest[0] if digest else None}}
