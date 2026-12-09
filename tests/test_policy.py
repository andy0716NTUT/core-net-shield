import contextlib
from dataclasses import asdict
import io
import json
import os
from pathlib import Path
import subprocess
import sqlite3
import sys
import tempfile
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from netguard.policy import Engine, Policy, PolicyError, event, strict_json
from tools.engineering_lock import acquire
from tools.netguard_policy import main


class FakeFirewall:
    def __init__(self):
        self.rules = set()
        self.fail_add = self.fail_delete = self.fail_query = False
        self.changes = []

    def set_block(self, address, desired):
        if (desired and self.fail_add) or (not desired and self.fail_delete):
            raise OSError("injected firewall failure")
        if (address in self.rules) != desired:
            self.changes.append((address, desired))
        (self.rules.add if desired else self.rules.discard)(address)

    def contains(self, address):
        if self.fail_query:
            raise OSError("injected query failure")
        return address in self.rules

    def owned_sources(self):
        if self.fail_query:
            raise OSError("injected query failure")
        return set(self.rules)


class PolicyTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)
        self.clock = [100]
        self.policy = Policy.parse({"mode": "enforce", "protected_sources": ["192.0.2.10/32"], "block_seconds": 30})
        self.backend = FakeFirewall()
        self.engine = Engine(self.root / "state.sqlite3", self.policy, self.backend, now=lambda: self.clock[0])
        self.alerts = self.root / "alerts.jsonl"

    def tearDown(self):
        self.engine.close()
        self.tmp.cleanup()

    def sample(self, key="event1", address="198.51.100.1", reason="port_activity"):
        return event(key, address, reason)

    def write(self, *items):
        self.alerts.write_text("".join(json.dumps(item) + "\n" for item in items), encoding="utf-8")

    def restart(self):
        self.engine.close()
        self.engine = Engine(self.root / "state.sqlite3", self.policy, self.backend, now=lambda: self.clock[0])

    def row(self):
        return self.engine.status()["bans"][0]

    def test_duplicate_and_conflicting_event_id(self):
        self.assertTrue(self.engine.accept(self.sample()))
        self.assertFalse(self.engine.accept(self.sample()))
        with self.assertRaises(PolicyError):
            self.engine.accept(self.sample(address="198.51.100.2"))
        self.assertEqual(self.engine.status()["event_count"], 1)
        self.assertEqual(self.row()["count"], 1)

    def test_durable_cursor_and_retry_after_add_failure(self):
        self.write(self.sample())
        self.backend.fail_add = True
        result = self.engine.ingest(self.alerts)
        self.assertGreater(result["offset"], 0)
        self.assertEqual(self.engine.reconcile()["errors"], 1)
        self.assertEqual(self.row()["status"], "pending_add")
        self.assertEqual(self.row()["applied"], 0)
        self.restart()
        self.backend.fail_add = False
        self.assertEqual(self.engine.ingest(self.alerts)["accepted"], 0)
        self.assertEqual(self.engine.reconcile()["errors"], 0)
        self.assertEqual(self.row()["count"], 1)
        self.assertEqual(self.row()["status"], "active")

    def test_delete_failure_never_marks_unblocked(self):
        self.engine.accept(self.sample())
        self.engine.reconcile()
        self.engine.unban("198.51.100.1")
        self.backend.fail_delete = True
        self.assertEqual(self.engine.reconcile()["errors"], 1)
        self.assertEqual(self.row()["status"], "pending_delete")
        self.assertEqual(self.row()["applied"], 1)
        self.restart()
        self.backend.fail_delete = False
        self.assertEqual(self.engine.reconcile()["errors"], 0)
        self.assertEqual(self.row()["status"], "inactive")
        self.assertEqual(self.row()["count"], 0)
        self.assertFalse(self.engine.accept(self.sample()))  # old event cannot reactivate a manual unban

    def test_process_interruption_after_add_before_state_commit(self):
        class Crash(BaseException):
            pass
        self.engine.accept(self.sample())
        with self.assertRaises(Crash):
            self.engine.reconcile(after_apply=lambda ip: (_ for _ in ()).throw(Crash()))
        self.assertIn("198.51.100.1", self.backend.rules)
        self.assertEqual(self.row()["status"], "pending_add")
        self.restart()
        self.engine.reconcile()
        self.assertEqual(self.row()["status"], "active")
        self.assertEqual(len(self.backend.changes), 1)

    def test_process_interruption_after_delete_before_state_commit(self):
        class Crash(BaseException):
            pass
        self.engine.accept(self.sample())
        self.engine.reconcile()
        self.engine.unban("198.51.100.1")
        with self.assertRaises(Crash):
            self.engine.reconcile(after_apply=lambda ip: (_ for _ in ()).throw(Crash()))
        self.assertNotIn("198.51.100.1", self.backend.rules)
        self.assertEqual(self.row()["status"], "pending_delete")
        self.restart()
        self.engine.reconcile()
        self.assertEqual(self.row()["status"], "inactive")

    def test_verification_failure_stays_pending(self):
        self.engine.accept(self.sample())
        self.backend.fail_query = True
        self.assertGreater(self.engine.reconcile()["errors"], 0)
        self.assertEqual(self.row()["status"], "pending_add")
        self.backend.fail_query = False
        self.engine.reconcile()
        self.assertEqual(self.row()["status"], "active")

    def test_missing_rule_after_restart_is_reconciled(self):
        self.engine.accept(self.sample())
        self.engine.reconcile()
        self.backend.rules.clear()
        self.restart()
        self.engine.reconcile()
        self.assertTrue(self.backend.contains("198.51.100.1"))

    def test_protected_sources_and_non_enforcing_reasons(self):
        self.engine.accept(self.sample(address="192.0.2.10"))
        self.assertEqual(self.engine.status()["bans"], [])
        self.engine.accept(self.sample("rate1", reason="high_packet_count"))
        self.engine.reconcile()
        self.assertEqual(self.backend.changes, [])
        self.assertEqual(self.row()["count"], 0)
        self.assertEqual(self.row()["desired"], 0)

    def test_expiry_boundary(self):
        self.engine.accept(self.sample())
        self.engine.reconcile()
        self.clock[0] = 129
        self.engine.expire()
        self.assertEqual(self.row()["desired"], 1)
        self.clock[0] = 130
        self.engine.expire()
        self.assertEqual(self.row()["status"], "pending_delete")
        self.engine.reconcile()
        self.assertEqual(self.row()["status"], "inactive")

    def test_event_deadline_uses_its_ledger_timestamp_when_clock_moves_back(self):
        readings = iter((100, 50))
        self.engine.now = lambda: next(readings)
        self.engine.accept(self.sample())
        row = self.row()
        recorded_at = self.engine.db.execute("SELECT at FROM events WHERE id=?", ("event1",)).fetchone()[0]
        self.assertEqual(recorded_at, 100)
        self.assertEqual(row["expires"], 130)

    def test_backward_clock_event_never_shortens_existing_temporary_deadline(self):
        self.engine.accept(self.sample())
        self.clock[0] = 50
        self.engine.accept(self.sample("event2"))
        row = self.row()
        recorded_at = self.engine.db.execute("SELECT at FROM events WHERE id=?", ("event2",)).fetchone()[0]
        self.assertEqual(recorded_at, 50)
        self.assertEqual(row["expires"], 130)

    def test_partial_line_and_repeat_ingestion(self):
        self.alerts.write_bytes(json.dumps(self.sample()).encode())
        self.assertEqual(self.engine.ingest(self.alerts)["offset"], 0)
        with self.alerts.open("ab") as handle:
            handle.write(b"\n")
        self.assertEqual(self.engine.ingest(self.alerts)["accepted"], 1)
        self.assertEqual(self.engine.ingest(self.alerts)["accepted"], 0)

    def test_ingest_refuses_non_regular_alert_source_without_creating_cursor(self):
        self.alerts.mkdir()
        with self.assertRaisesRegex(PolicyError, "alert source must be a regular file"):
            self.engine.ingest(self.alerts)
        self.assertEqual(self.engine.status()["event_count"], 0)
        self.assertEqual(self.engine.db.execute("SELECT count(*) FROM cursors").fetchone()[0], 0)

    def test_ingest_refuses_alert_replacement_between_check_and_open(self):
        self.write(self.sample())
        replacement = self.root / "replacement.jsonl"
        replacement.write_text(json.dumps(self.sample("replacement")) + "\n")
        original_open = Path.open

        def replace_alert(path, *args, **kwargs):
            return original_open(replacement if path == self.alerts else path, *args, **kwargs)

        with patch.object(Path, "open", replace_alert), self.assertRaisesRegex(PolicyError, "alert source changed while opening"):
            self.engine.ingest(self.alerts)
        self.assertEqual(self.engine.status()["event_count"], 0)
        self.assertEqual(self.engine.db.execute("SELECT count(*) FROM cursors").fetchone()[0], 0)

    def test_existing_non_regular_policy_database_is_refused_before_sqlite_open(self):
        self.engine.close()
        database = self.root / "state.sqlite3"
        database.unlink()
        database.mkdir()
        with self.assertRaisesRegex(PolicyError, "policy database must be a regular file"):
            Engine(database, self.policy, self.backend)
        self.assertTrue(database.is_dir())
        self.assertEqual(list(database.iterdir()), [])
        self.engine = Engine(self.root / "replacement.sqlite3", self.policy, self.backend)

    def test_policy_database_symlinked_parent_is_refused_before_sqlite_open(self):
        target = self.root / "target-state"
        target.mkdir()
        target_database = target / "policy.sqlite3"
        with contextlib.closing(sqlite3.connect(target_database)) as target_db:
            target_db.execute("CREATE TABLE sentinel (value TEXT)")
            target_db.execute("INSERT INTO sentinel VALUES ('preserve')")
            target_db.commit()
        before = target_database.read_bytes()
        linked = self.root / "linked-state"
        try:
            linked.symlink_to(target, target_is_directory=True)
        except OSError as exc:
            self.skipTest("directory symlinks unavailable: " + str(exc))
        with self.assertRaisesRegex(PolicyError, "database parent symlink refused"):
            Engine(linked / "policy.sqlite3", self.policy, self.backend)
        self.assertEqual(target_database.read_bytes(), before)

    def test_rotation_deduplicates_structured_events_and_records_gap(self):
        self.write(self.sample())
        self.engine.ingest(self.alerts)
        self.alerts.rename(self.root / "rotated.jsonl")
        self.write(self.sample())
        outcome = self.engine.ingest(self.alerts)
        self.assertTrue(outcome["rotation_gap_possible"])
        self.assertEqual(outcome["accepted"], 0)
        self.assertEqual(self.row()["count"], 1)

    def test_rotation_drains_matching_old_inode_before_new_stream(self):
        old_line = '[2026-12-03 12:00:00] [ALERT] PORT SCAN src=198.51.100.1 port_count=20 ports=1,2,3\n'
        tail_line = '[2026-12-03 12:00:01] [ALERT] PORT SCAN src=198.51.100.2 port_count=20 ports=1,2,3\n'
        self.alerts.write_text(old_line, encoding="utf-8")
        self.assertEqual(self.engine.ingest(self.alerts)["accepted"], 1)
        rotated = self.root / "alerts.jsonl.1"
        self.alerts.rename(rotated)
        with rotated.open("a", encoding="utf-8") as handle:
            handle.write(tail_line)
        self.alerts.write_text('[2026-12-03 12:00:02] [ALERT] PORT SCAN src=198.51.100.3 port_count=20 ports=1,2,3\n', encoding="utf-8")
        result = self.engine.ingest(self.alerts, drain_from=rotated)
        self.assertTrue(result["rotation_tail_drained"])
        self.assertFalse(result["rotation_gap_possible"])
        self.assertEqual(result["accepted"], 2)
        self.assertEqual(self.engine.status()["event_count"], 3)

    def test_rotation_drain_rejects_a_substituted_inode_without_advancing_cursor(self):
        self.write(self.sample())
        self.engine.ingest(self.alerts)
        self.alerts.rename(self.root / "alerts.jsonl.1")
        self.alerts.write_text(json.dumps(self.sample("new")) + "\n", encoding="utf-8")
        substitute = self.root / "not-the-old-inode.jsonl"
        substitute.write_text(json.dumps(self.sample("substitute")) + "\n", encoding="utf-8")
        with self.assertRaisesRegex(PolicyError, "inode does not match"):
            self.engine.ingest(self.alerts, drain_from=substitute)
        self.assertEqual(self.engine.status()["event_count"], 1)

    def test_rotation_drain_refuses_non_regular_predecessor_without_advancing_cursor(self):
        self.write(self.sample())
        self.engine.ingest(self.alerts)
        rotated = self.root / "alerts.jsonl.1"
        self.alerts.rename(rotated)
        self.write(self.sample("new"))
        rotated.unlink()
        rotated.mkdir()
        with self.assertRaisesRegex(PolicyError, "rotation drain source must be a regular file"):
            self.engine.ingest(self.alerts, drain_from=rotated)
        self.assertEqual(self.engine.status()["event_count"], 1)
        cursor = self.engine.db.execute("SELECT offset FROM cursors").fetchone()[0]
        self.assertGreater(cursor, 0)

    def test_copytruncate_detected_by_anchor(self):
        self.write(self.sample())
        self.engine.ingest(self.alerts)
        self.write(self.sample("other1"))
        result = self.engine.ingest(self.alerts)
        self.assertTrue(result["rotation_gap_possible"])
        self.assertEqual(self.engine.status()["event_count"], 2)

    def test_batch_rollback_keeps_cursor_and_events_together(self):
        self.write(self.sample(), self.sample("event2", "198.51.100.2"))
        original = self.engine._accept
        calls = []
        def fail_second(item):
            calls.append(item)
            if len(calls) == 2:
                raise RuntimeError("injected database-phase interruption")
            return original(item)
        with patch.object(self.engine, "_accept", side_effect=fail_second):
            with self.assertRaises(RuntimeError):
                self.engine.ingest(self.alerts)
        self.assertEqual(self.engine.status()["event_count"], 0)
        self.assertEqual(self.engine.status()["cursors"], [])
        self.assertEqual(self.engine.ingest(self.alerts)["accepted"], 2)

    def test_invalid_event_is_audited_without_shell_execution(self):
        self.alerts.write_bytes(b'{"source_ip":"$(id)"}\nnot an alert\n')
        result = self.engine.ingest(self.alerts)
        self.assertEqual(result["rejected"], 2)
        self.assertEqual(self.engine.status()["event_count"], 0)
        self.assertEqual(self.engine.status()["audit_count"], 2)

    def test_legacy_format_and_offset_replay(self):
        self.alerts.write_text('[2026-12-03 12:00:00] [ALERT] PORT SCAN src=198.51.100.1 port_count=20 ports=1,2,3\n', encoding="utf-8")
        self.assertEqual(self.engine.ingest(self.alerts)["accepted"], 1)
        self.assertEqual(self.engine.ingest(self.alerts)["accepted"], 0)

    def test_kernel_event_id_deduplicates_rotated_and_repeated_lines(self):
        line = '[2026-12-03 12:00:00] [ALERT] PORT SCAN src=198.51.100.1 port_count=20 ports=1,2,3 event_id=12345678-1234-4234-8234-123456789abc:1\n'
        self.alerts.write_text(line + line, encoding="utf-8")
        self.assertEqual(self.engine.ingest(self.alerts)["accepted"], 1)
        self.alerts.rename(self.root / "old-alert.log")
        self.alerts.write_text(line, encoding="utf-8")
        self.assertEqual(self.engine.ingest(self.alerts)["accepted"], 0)
        self.assertEqual(self.row()["count"], 1)

    def test_high_traffic_kernel_event_id_remains_observe_only(self):
        self.alerts.write_text('[2026-12-03 12:00:00] [ALERT] HIGH TRAFFIC src=198.51.100.1 event_id=session:2\n', encoding="utf-8")
        self.assertEqual(self.engine.ingest(self.alerts)["accepted"], 1)
        self.engine.reconcile()
        self.assertEqual(self.backend.rules, set())
        self.assertEqual(self.row()["count"], 0)

    def test_exact_unban_removes_orphan_owned_rule_without_other_rules(self):
        self.backend.rules.update({"198.51.100.1", "198.51.100.2"})
        self.engine.unban("198.51.100.1")
        self.engine.reconcile()
        self.assertEqual(self.backend.rules, {"198.51.100.2"})

    def test_unterminated_oversize_retains_checkpoint(self):
        self.alerts.write_bytes(b"x" * 9000)
        with self.assertRaises(PolicyError):
            self.engine.ingest(self.alerts)
        self.assertEqual(self.engine.status()["cursors"], [])

    def test_capacity_failure_retains_dedup_history(self):
        with patch("netguard.policy.MAX_BANS", 1):
            self.engine.accept(self.sample())
            with self.assertRaises(PolicyError):
                self.engine.accept(self.sample("event2", "198.51.100.2"))
        self.assertEqual(self.engine.status()["event_count"], 1)

    def test_sqlite_page_quota_failure_keeps_committed_event_history(self):
        # Exercise SQLite's actual SQLITE_FULL path, not a mocked exception.
        # The cap is lowered only after the schema is initialized so a later
        # event transaction must either commit in full or leave no partial ID.
        pages = self.engine.db.execute("PRAGMA page_count").fetchone()[0]
        self.engine.db.execute("PRAGMA max_page_count = " + str(pages))
        self.assertEqual(self.engine.db.execute("PRAGMA max_page_count").fetchone()[0], pages)
        committed = []
        for number in range(4096):
            item = self.sample("quota-" + str(number), "198.51.100." + str(number % 250 + 1))
            try:
                self.engine.accept(item)
            except PolicyError as exc:
                self.assertEqual(str(exc), "policy state capacity reached; input checkpoint not advanced")
                self.assertNotIn(item["event_id"], [row[0] for row in self.engine.db.execute("SELECT id FROM events")])
                break
            committed.append(item)
        else:
            self.fail("SQLite page quota did not trigger")
        self.restart()
        self.assertEqual(self.engine.status()["event_count"], len(committed))
        self.assertFalse(self.engine.accept(committed[-1]))

    def test_audit_retention_preserves_event_ledger_and_prune_checkpoint(self):
        with patch("netguard.policy.MAX_AUDIT", 2):
            for number in range(3):
                self.engine.accept(self.sample("audit-" + str(number)))
            state = self.engine.status()
            self.assertEqual(state["event_count"], 3)
            self.assertEqual(state["audit_count"], 2)
            self.assertEqual(state["audit_retention"]["pruned_count"], 1)
            self.assertRegex(state["audit_retention"]["pruned_hash"], r"^[0-9a-f]{64}$")
            self.restart()
            self.engine.accept(self.sample("audit-3"))
            state = self.engine.status()
            self.assertEqual(state["event_count"], 4)
            self.assertEqual(state["audit_count"], 2)
            self.assertEqual(state["audit_retention"]["pruned_count"], 2)

    def test_orphan_owned_rule_is_reported_and_project_rollback_clears_it(self):
        self.backend.rules.add("198.51.100.99")
        self.assertEqual(self.engine.reconcile()["orphaned_owned_rules"], ["198.51.100.99"])
        self.engine.rollback()
        self.engine.reconcile()
        self.assertEqual(self.backend.rules, set())
        self.assertEqual(self.row()["status"], "inactive")

    def test_mode_or_policy_change_requires_migration(self):
        with self.assertRaises(PolicyError):
            Engine(self.root / "state.sqlite3", Policy())
        with self.assertRaises(PolicyError):
            Engine(self.root / "other.sqlite3", self.policy)  # no backend cannot silently enforce

    def test_legacy_sqlite_state_is_refused_without_schema_mutation(self):
        path = self.root / "violations.db"
        with contextlib.closing(sqlite3.connect(path)) as legacy:
            legacy.execute("CREATE TABLE violations (source TEXT PRIMARY KEY, count INTEGER NOT NULL)")
            legacy.execute("INSERT INTO violations VALUES ('198.51.100.1', 7)")
            legacy.commit()
        with self.assertRaisesRegex(PolicyError, "unreviewed schema"):
            Engine(path, Policy())
        with contextlib.closing(sqlite3.connect(path)) as legacy:
            tables = {row[0] for row in legacy.execute(
                "SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%'"
            )}
            self.assertEqual(tables, {"violations"})
            self.assertEqual(legacy.execute("SELECT source,count FROM violations").fetchone(),
                             ("198.51.100.1", 7))

    def test_partial_v2_schema_is_refused_without_completing_it(self):
        path = self.root / "partial.sqlite3"
        with contextlib.closing(sqlite3.connect(path)) as partial:
            partial.execute("CREATE TABLE meta (key TEXT PRIMARY KEY, value TEXT NOT NULL)")
            partial.execute("INSERT INTO meta VALUES ('policy', 'old-fingerprint')")
            partial.commit()
        with self.assertRaisesRegex(PolicyError, "unreviewed schema"):
            Engine(path, Policy())
        with contextlib.closing(sqlite3.connect(path)) as partial:
            tables = {row[0] for row in partial.execute(
                "SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%'"
            )}
            self.assertEqual(tables, {"meta"})
            self.assertEqual(partial.execute("SELECT value FROM meta WHERE key='policy'").fetchone()[0],
                             "old-fingerprint")

    def test_complete_table_name_lookalike_is_refused_without_schema_repair(self):
        path = self.root / "lookalike.sqlite3"
        with contextlib.closing(sqlite3.connect(path)) as db:
            db.executescript("""
                CREATE TABLE meta (key TEXT PRIMARY KEY, value TEXT NOT NULL);
                CREATE TABLE events (id TEXT PRIMARY KEY, payload TEXT NOT NULL, at INTEGER NOT NULL, decision TEXT NOT NULL);
                CREATE TABLE bans (ip TEXT PRIMARY KEY, count INTEGER NOT NULL, desired INTEGER NOT NULL, applied INTEGER NOT NULL,
                    status TEXT NOT NULL, expires INTEGER, permanent INTEGER NOT NULL, reason TEXT NOT NULL, error TEXT);
                CREATE TABLE audit (id INTEGER PRIMARY KEY, at INTEGER NOT NULL, action TEXT NOT NULL, ip TEXT, outcome TEXT NOT NULL, detail TEXT NOT NULL);
                CREATE TABLE cursors (stream TEXT PRIMARY KEY, identity TEXT NOT NULL, offset INTEGER NOT NULL, generation TEXT NOT NULL,
                    anchor_length INTEGER NOT NULL);
            """)
            db.execute("INSERT INTO meta VALUES ('sentinel', 'preserve')")
            db.commit()
        before = path.read_bytes()
        with self.assertRaisesRegex(PolicyError, "unreviewed schema"):
            Engine(path, Policy())
        self.assertEqual(path.read_bytes(), before)

    def test_default_permanent_ban_is_disabled(self):
        for i in range(7):
            self.engine.accept(self.sample("e" + str(i)))
        self.assertEqual(self.row()["permanent"], 0)

    def test_real_process_death_after_external_effect_is_recovered(self):
        self.engine.close()
        effects = self.root / "simulated-firewall.json"
        program = '''
import json, os, sys
from pathlib import Path
from netguard.policy import Engine, Policy, event
class Backend:
    def set_block(self, address, desired):
        Path(sys.argv[3]).write_text(json.dumps([address] if desired else []))
        os._exit(91)
    def contains(self, address): return False
    def owned_sources(self): return set()
engine = Engine(Path(sys.argv[1]), Policy.parse(json.loads(sys.argv[2])), Backend())
engine.accept(event("hard-crash-event", "198.51.100.1", "port_activity"))
engine.reconcile()
'''
        child = subprocess.run([sys.executable, "-c", program, str(self.root / "state.sqlite3"),
            json.dumps(asdict(self.policy)), str(effects)], cwd=ROOT, capture_output=True, text=True, timeout=15)
        self.assertEqual(child.returncode, 91, child.stderr)
        self.backend.rules = set(json.loads(effects.read_text()))
        self.restart()
        self.assertEqual(self.row()["status"], "pending_add")
        self.engine.reconcile()
        self.assertEqual(self.row()["status"], "active")
        self.assertEqual(self.row()["count"], 1)
        self.assertEqual(self.backend.changes, [])
        self.assertFalse(self.engine.accept(self.sample("hard-crash-event")))

    def test_corrupt_state_is_not_replaced_or_left_open(self):
        path = self.root / "corrupt.sqlite3"
        path.write_bytes(b"not a SQLite database")
        with self.assertRaises(sqlite3.DatabaseError):
            Engine(path, Policy())
        self.assertEqual(path.read_bytes(), b"not a SQLite database")
        path.unlink()  # Windows also proves the failed connection was closed.

    def test_explicit_permanent_threshold_only_counts_eligible_events(self):
        policy = Policy.parse({"mode": "enforce", "protected_sources": ["192.0.2.10/32"], "permanent_after": 2})
        other = Engine(self.root / "permanent.sqlite3", policy, self.backend, now=lambda: self.clock[0])
        try:
            other.accept(self.sample())
            other.accept(self.sample("rate1", reason="high_packet_count"))
            self.assertEqual(other.status()["bans"][0]["permanent"], 0)
            other.accept(self.sample("event2"))
            self.clock[0] = 999999
            other.expire()
            self.assertEqual(other.status()["bans"][0]["permanent"], 1)
            self.assertEqual(other.status()["bans"][0]["desired"], 1)
        finally:
            other.close()


class ConfigurationAndCLITests(unittest.TestCase):
    def test_live_removal_requires_apply_and_confirmation_before_state_creation(self):
        with tempfile.TemporaryDirectory() as temp:
            base = Path(temp)
            config = base / "policy.json"
            for command in ("detach", "uninstall"):
                for policy, options in (({"mode": "detect_only"}, []),
                                        ({"mode": "enforce", "protected_sources": ["192.0.2.10/32"]}, ["--apply"])):
                    config.write_text(json.dumps(policy))
                    state = base / "state"
                    with patch("tools.netguard_policy.Iptables") as backend, contextlib.redirect_stderr(io.StringIO()):
                        self.assertEqual(main(["--config", str(config), "--state-dir", str(state),
                                               *options, command]), 2)
                    backend.assert_not_called()
                    self.assertFalse(state.exists())

    def test_documented_fixture_ingestion_is_detect_only_and_deduplicated(self):
        with tempfile.TemporaryDirectory() as temp:
            args = ["--config", str(ROOT / "config/policy.example.json"), "--state-dir", temp]
            output = io.StringIO()
            with contextlib.redirect_stdout(output):
                self.assertEqual(main(args + ["ingest", "--alerts", str(ROOT / "tests/fixtures/policy-events.jsonl")]), 0)
                self.assertEqual(main(args + ["status"]), 0)
            ingested, state = [json.loads(line) for line in output.getvalue().splitlines()]
            self.assertEqual(ingested["ingestion"]["accepted"], 3)
            self.assertEqual(ingested["reconciliation"]["verified_sources"], 0)
            self.assertEqual(state["event_count"], 3)
            self.assertEqual(len(state["bans"]), 2)
            self.assertTrue(all(row["desired"] == row["applied"] == 0 for row in state["bans"]))

    def test_invalid_policy_types_and_sources(self):
        for value in ({"mode":"bad"}, {"block_seconds":True}, {"mode":"enforce"},
                      {"ssh_ports":[2222]}, {"enforce_reasons":[[]]}, {"extra":"bad"},
                      {"protected_sources":["1.2.3.4;id"]}, {"protected_sources":[3232235777]}, {"permanent_after":0}):
            with self.subTest(value=value), self.assertRaises(PolicyError):
                Policy.parse(value)
        for address in ("127.0.0.1", "0.0.0.0", "224.0.0.1", "::1", "1.2.3.4;id", 3232235777, True):
            with self.assertRaises(PolicyError):
                event("e", address, "port_activity")
        with self.assertRaises(PolicyError):
            strict_json('{"mode":"detect_only","mode":"enforce"}')

    def test_cli_refuses_special_policy_config_before_state_mutation(self):
        with tempfile.TemporaryDirectory() as temp:
            base = Path(temp)
            config = base / "config-directory"
            config.mkdir()
            state = base / "state"
            stderr = io.StringIO()
            with contextlib.redirect_stderr(stderr):
                self.assertEqual(main(["--config", str(config), "--state-dir", str(state), "reconcile"]), 2)
            self.assertIn("policy configuration must be a regular file", stderr.getvalue())
            self.assertFalse(state.exists())

    def test_cli_refuses_policy_config_symlink_before_state_mutation(self):
        with tempfile.TemporaryDirectory() as temp:
            base = Path(temp)
            target = base / "config.json"
            target.write_text('{"mode":"detect_only"}')
            config = base / "linked-config.json"
            try:
                config.symlink_to(target)
            except OSError as exc:
                self.skipTest("file symlinks unavailable: " + str(exc))
            state = base / "state"
            stderr = io.StringIO()
            with contextlib.redirect_stderr(stderr):
                self.assertEqual(main(["--config", str(config), "--state-dir", str(state), "reconcile"]), 2)
            self.assertIn("policy configuration symlink refused", stderr.getvalue())
            self.assertFalse(state.exists())

    def test_cli_refuses_policy_config_symlinked_parent_before_state_mutation(self):
        with tempfile.TemporaryDirectory() as temp:
            base = Path(temp)
            target_parent = base / "target-config"
            target_parent.mkdir()
            (target_parent / "config.json").write_text('{"mode":"detect_only"}')
            linked_parent = base / "linked-config"
            try:
                linked_parent.symlink_to(target_parent, target_is_directory=True)
            except OSError as exc:
                self.skipTest("directory symlinks unavailable: " + str(exc))
            state = base / "state"
            stderr = io.StringIO()
            with contextlib.redirect_stderr(stderr):
                self.assertEqual(main(["--config", str(linked_parent / "config.json"),
                                       "--state-dir", str(state), "reconcile"]), 2)
            self.assertIn("policy configuration parent symlink refused", stderr.getvalue())
            self.assertFalse(state.exists())

    def test_cli_refuses_config_replacement_between_check_and_open_before_state_mutation(self):
        with tempfile.TemporaryDirectory() as temp:
            base = Path(temp)
            config = base / "config.json"
            config.write_text('{"mode":"detect_only"}')
            replacement = base / "replacement.json"
            replacement.write_text('{"mode":"detect_only","block_seconds":60}')
            state = base / "state"
            original_open = Path.open

            def replace_config(path, *args, **kwargs):
                return original_open(replacement if path == config else path, *args, **kwargs)

            stderr = io.StringIO()
            with patch.object(Path, "open", replace_config), contextlib.redirect_stderr(stderr):
                self.assertEqual(main(["--config", str(config), "--state-dir", str(state), "reconcile"]), 2)
            self.assertIn("policy configuration changed while opening", stderr.getvalue())
            self.assertFalse(state.exists())

    def test_detect_only_cli_and_readonly_status(self):
        with tempfile.TemporaryDirectory() as temp:
            base = Path(temp)
            config = base / "config.json"
            config.write_text('{"mode":"detect_only"}')
            directory = base / "state"
            common = ["--config", str(config), "--state-dir", str(directory)]
            with contextlib.redirect_stdout(io.StringIO()):
                self.assertEqual(main(common + ["status"]), 0)
            self.assertFalse(directory.exists())
            alerts = base / "alerts.jsonl"
            alerts.write_text(json.dumps(event("e", "198.51.100.1", "port_activity")) + "\n")
            with patch("tools.netguard_policy.Iptables", side_effect=AssertionError("no live backend")), contextlib.redirect_stdout(io.StringIO()):
                self.assertEqual(main(common + ["ingest", "--alerts", str(alerts)]), 0)
                self.assertEqual(main(common + ["status"]), 0)
            with contextlib.redirect_stderr(io.StringIO()):
                self.assertEqual(main(common + ["--apply", "reconcile"]), 2)

    def test_readonly_status_rejects_policy_mismatch_without_mutation(self):
        with tempfile.TemporaryDirectory() as temp:
            base = Path(temp)
            config = base / "config.json"
            config.write_text('{"mode":"detect_only"}')
            directory = base / "state"
            alerts = base / "alerts.jsonl"
            alerts.write_text(json.dumps(event("e", "198.51.100.1", "port_activity")) + "\n")
            common = ["--config", str(config), "--state-dir", str(directory)]
            with contextlib.redirect_stdout(io.StringIO()):
                self.assertEqual(main(common + ["ingest", "--alerts", str(alerts)]), 0)
            database = directory / "policy.sqlite3"
            before = database.read_bytes()
            config.write_text('{"mode":"detect_only","block_seconds":60}')
            stderr = io.StringIO()
            with contextlib.redirect_stderr(stderr):
                self.assertEqual(main(common + ["status"]), 2)
            self.assertIn("does not match", stderr.getvalue())
            self.assertEqual(database.read_bytes(), before)

    def test_readonly_status_refuses_state_directory_symlink_without_opening_target(self):
        with tempfile.TemporaryDirectory() as temp:
            base = Path(temp)
            config = base / "config.json"
            config.write_text('{"mode":"detect_only"}')
            target = base / "target-state"
            alerts = base / "alerts.jsonl"
            alerts.write_text(json.dumps(event("e", "198.51.100.1", "port_activity")) + "\n")
            common = ["--config", str(config), "--state-dir", str(target)]
            with contextlib.redirect_stdout(io.StringIO()):
                self.assertEqual(main(common + ["ingest", "--alerts", str(alerts)]), 0)
            database = target / "policy.sqlite3"
            before = database.read_bytes()
            linked = base / "linked-state"
            try:
                linked.symlink_to(target, target_is_directory=True)
            except OSError as exc:
                self.skipTest("directory symlinks unavailable: " + str(exc))
            stderr = io.StringIO()
            with contextlib.redirect_stderr(stderr):
                self.assertEqual(main(["--config", str(config), "--state-dir", str(linked), "status"]), 2)
            self.assertIn("state directory symlink refused", stderr.getvalue())
            self.assertEqual(database.read_bytes(), before)

    def test_readonly_status_refuses_symlinked_state_parent_without_opening_target(self):
        with tempfile.TemporaryDirectory() as temp:
            base = Path(temp)
            config = base / "config.json"
            config.write_text('{"mode":"detect_only"}')
            target_parent = base / "target-parent"
            target = target_parent / "state"
            alerts = base / "alerts.jsonl"
            alerts.write_text(json.dumps(event("e", "198.51.100.1", "port_activity")) + "\n")
            common = ["--config", str(config), "--state-dir", str(target)]
            with contextlib.redirect_stdout(io.StringIO()):
                self.assertEqual(main(common + ["ingest", "--alerts", str(alerts)]), 0)
            database = target / "policy.sqlite3"
            before = database.read_bytes()
            linked_parent = base / "linked-parent"
            try:
                linked_parent.symlink_to(target_parent, target_is_directory=True)
            except OSError as exc:
                self.skipTest("directory symlinks unavailable: " + str(exc))
            stderr = io.StringIO()
            with contextlib.redirect_stderr(stderr):
                self.assertEqual(main(["--config", str(config), "--state-dir", str(linked_parent / "state"), "status"]), 2)
            self.assertIn("state directory symlink refused", stderr.getvalue())
            self.assertEqual(database.read_bytes(), before)

    def test_detect_only_cli_refuses_symlinked_state_parent_before_lock_creation(self):
        with tempfile.TemporaryDirectory() as temp:
            base = Path(temp)
            config = base / "config.json"
            config.write_text('{"mode":"detect_only"}')
            alerts = base / "alerts.jsonl"
            alerts.write_text(json.dumps(event("e", "198.51.100.1", "port_activity")) + "\n")
            target_parent = base / "target-parent"
            target_parent.mkdir()
            linked_parent = base / "linked-parent"
            try:
                linked_parent.symlink_to(target_parent, target_is_directory=True)
            except OSError as exc:
                self.skipTest("directory symlinks unavailable: " + str(exc))
            stderr = io.StringIO()
            with contextlib.redirect_stderr(stderr):
                self.assertEqual(main(["--config", str(config), "--state-dir", str(linked_parent / "state"),
                                       "ingest", "--alerts", str(alerts)]), 2)
            self.assertIn("state directory symlink refused", stderr.getvalue())
            self.assertEqual(list(target_parent.iterdir()), [])

    def test_readonly_status_refuses_non_directory_state_path(self):
        with tempfile.TemporaryDirectory() as temp:
            base = Path(temp)
            config = base / "config.json"
            config.write_text('{"mode":"detect_only"}')
            state_file = base / "not-a-directory"
            state_file.write_text("not a state directory")
            stderr = io.StringIO()
            with contextlib.redirect_stderr(stderr):
                self.assertEqual(main(["--config", str(config), "--state-dir", str(state_file), "status"]), 2)
            self.assertIn("state directory is not a directory", stderr.getvalue())
            self.assertEqual(state_file.read_text(), "not a state directory")

    def test_detect_only_cli_refuses_non_regular_lock_before_opening_database(self):
        with tempfile.TemporaryDirectory() as temp:
            base = Path(temp)
            config = base / "config.json"
            config.write_text('{"mode":"detect_only"}')
            alerts = base / "alerts.jsonl"
            alerts.write_text(json.dumps(event("e", "198.51.100.1", "port_activity")) + "\n")
            state = base / "state"
            state.mkdir()
            lock = state / "policy.lock"
            lock.mkdir()
            stderr = io.StringIO()
            with contextlib.redirect_stderr(stderr):
                self.assertEqual(main(["--config", str(config), "--state-dir", str(state),
                                       "ingest", "--alerts", str(alerts)]), 2)
            self.assertIn("state lock must be a regular file", stderr.getvalue())
            self.assertTrue(lock.is_dir())
            self.assertFalse((state / "policy.sqlite3").exists())

    @unittest.skipUnless(os.name == "posix", "POSIX permission bits required")
    def test_detect_only_cli_creates_private_state_directory_under_permissive_umask(self):
        with tempfile.TemporaryDirectory() as temp:
            base = Path(temp)
            config = base / "config.json"
            config.write_text('{"mode":"detect_only"}')
            state = base / "new-state"
            previous_umask = os.umask(0)
            try:
                self.assertEqual(main(["--config", str(config), "--state-dir", str(state), "reconcile"]), 0)
            finally:
                os.umask(previous_umask)
            self.assertEqual(state.stat().st_mode & 0o777, 0o700)

    def test_real_process_policy_lock_skips_without_creating_db(self):
        with tempfile.TemporaryDirectory() as temp:
            base = Path(temp)
            config = base / "config.json"
            config.write_text('{"mode":"detect_only"}')
            with acquire(base / "policy.lock"):
                result = subprocess.run([sys.executable, str(ROOT / "tools/netguard_policy.py"),
                    "--config", str(config), "--state-dir", str(base), "reconcile"], capture_output=True, text=True, timeout=15)
                self.assertEqual(result.returncode, 3, result.stderr)
                self.assertIn("SKIPPED_ACTIVE_POLICY_PROCESS", result.stdout)
                self.assertFalse((base / "policy.sqlite3").exists())


if __name__ == "__main__":
    unittest.main()
