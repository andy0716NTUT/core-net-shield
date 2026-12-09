import shlex
import subprocess
import unittest

from netguard.firewall import Iptables, CHAIN, ENTRY, OWNER
from netguard.policy import Policy, PolicyError


class FakeIptablesProcess:
    """Command-level model; never executes any real firewall command."""
    def __init__(self):
        self.exists = False
        self.rules = []
        self.input = [["-s", "198.51.100.1/32", "-j", "DROP"]]  # foreign rule, same source
        self.calls = []
        self.fail = None

    def __call__(self, argv, **options):
        self.calls.append(argv)
        args = argv[5:]
        assert options["timeout"] == 10 and not options.get("shell")
        if self.fail and self.fail(args):
            return subprocess.CompletedProcess(argv, 4, "", "injected error")
        if args == ["-S"]:
            lines = ["-P INPUT ACCEPT"]
            if self.exists:
                lines += ["-N " + CHAIN] + [shlex.join(["-A", CHAIN, *r]) for r in self.rules]
            lines += [shlex.join(["-A", "INPUT", *r]) for r in self.input]
            return subprocess.CompletedProcess(argv, 0, "\n".join(lines) + "\n", "")
        op, chain = args[:2]
        target = self.input if chain == "INPUT" else self.rules
        if op == "-N":
            assert not self.exists
            self.exists = True
        elif op == "-A":
            target.append(args[2:])
        elif op == "-I":
            target.insert(int(args[2]) - 1, args[3:])
        elif op == "-D":
            target.remove(args[2:])
        elif op == "-X":
            assert chain == CHAIN and self.exists and not self.rules
            assert not any(CHAIN in rule for rule in self.input)
            self.exists = False
        else:
            raise AssertionError("Unexpected mutation " + str(args))
        return subprocess.CompletedProcess(argv, 0, "", "")


class FirewallTests(unittest.TestCase):
    def setUp(self):
        self.policy = Policy.parse({"mode":"enforce", "protected_sources":["192.0.2.10/32"]})
        self.process = FakeIptablesProcess()
        self.backend = Iptables(self.policy, runner=self.process)

    def test_owned_chain_and_guards_precede_drop_and_foreign_rules_survive(self):
        foreign = list(self.process.input[0])
        self.backend.set_block("198.51.100.1", True)
        self.backend.set_block("198.51.100.1", True)
        self.assertEqual(self.backend.owned_sources(), {"198.51.100.1"})
        self.assertEqual(self.process.rules[-1], OWNER)
        self.assertIn(foreign, self.process.input)
        self.assertEqual(self.process.input.count(ENTRY), 1)
        self.assertEqual(self.process.rules[:len(self.backend.guards)], list(reversed(self.backend.guards)))
        self.backend.set_block("198.51.100.1", False)
        self.assertFalse(self.backend.contains("198.51.100.1"))
        self.assertIn(foreign, self.process.input)  # never deletes a matching direct INPUT rule
        self.assertTrue(all("-F" not in call and "-X" not in call for call in self.process.calls))

    def test_protected_source_refused_before_any_command(self):
        with self.assertRaises(PolicyError):
            self.backend.set_block("192.0.2.10", True)
        self.assertEqual(self.process.calls, [])

    def test_detach_and_uninstall_preserve_foreign_rules_and_are_idempotent(self):
        foreign = list(self.process.input[0])
        self.backend.prepare()
        self.assertTrue(self.backend.detach()["owned_entry_absent"])
        self.assertTrue(self.backend.detach()["guarded_chain_retained"])
        self.assertEqual(self.process.input, [foreign])
        self.assertTrue(self.backend.uninstall()["owned_chain_absent"])
        self.assertTrue(self.backend.uninstall()["owned_chain_absent"])
        self.assertEqual(self.process.input, [foreign])
        self.assertNotIn("-F", [arg for call in self.process.calls for arg in call])
        self.assertEqual([call[5:] for call in self.process.calls if "-X" in call], [["-X", CHAIN]])

    def test_removal_refuses_active_blocks_without_mutation(self):
        self.backend.set_block("198.51.100.2", True)
        for operation in (self.backend.detach, self.backend.uninstall):
            self.process.calls.clear()
            with self.assertRaises(PolicyError):
                operation()
            self.assertTrue(all(call[5:] == ["-S"] for call in self.process.calls))

    def test_uninstall_refuses_foreign_references_before_any_mutation(self):
        self.backend.prepare()
        self.process.input.append(["-p", "udp", "-j", CHAIN])
        self.process.calls.clear()
        with self.assertRaisesRegex(PolicyError, "foreign chain references"):
            self.backend.uninstall()
        self.assertTrue(all(call[5:] == ["-S"] for call in self.process.calls))
        self.assertIn(ENTRY, self.process.input)

    def test_failed_entry_delete_does_not_report_detachment(self):
        self.backend.prepare()
        self.process.fail = lambda args: args[:2] == ["-D", "INPUT"]
        with self.assertRaises(PolicyError):
            self.backend.detach()
        self.assertEqual(self.backend.snapshot()["entries"], 1)

    def test_interrupted_final_chain_delete_requires_manual_inspection(self):
        self.backend.prepare()
        self.process.fail = lambda args: args[0] == "-X"
        with self.assertRaises(PolicyError):
            self.backend.uninstall()
        self.assertNotIn(ENTRY, self.process.input)
        self.assertTrue(self.process.exists)
        self.assertEqual(self.process.rules, [])
        self.process.calls.clear()
        with self.assertRaisesRegex(PolicyError, "ownership marker missing"):
            self.backend.uninstall()
        self.assertTrue(all(call[5:] == ["-S"] for call in self.process.calls))

    def test_unowned_or_foreign_chain_is_never_adopted_or_modified(self):
        for rules in ([], [["-j", "ACCEPT"]], [["-j", "ACCEPT"], OWNER]):
            self.process.exists, self.process.rules = True, list(rules)
            self.process.calls.clear()
            with self.assertRaises(PolicyError):
                self.backend.set_block("198.51.100.1", True)
            self.assertTrue(all(call[5:] == ["-S"] for call in self.process.calls))

    def test_failed_query_is_not_absence(self):
        self.process.fail = lambda args: args == ["-S"]
        with self.assertRaises(PolicyError):
            self.backend.set_block("198.51.100.1", False)

    def test_failed_delete_rule_remains(self):
        self.backend.set_block("198.51.100.1", True)
        self.process.fail = lambda args: args[0] == "-D"
        with self.assertRaises(PolicyError):
            self.backend.set_block("198.51.100.1", False)
        self.assertTrue(self.backend.contains("198.51.100.1"))

    def test_timeout_after_actual_add_does_not_duplicate_on_retry(self):
        process = self.process
        timed_out = []
        def uncertain(argv, **options):
            result = process(argv, **options)
            if "DROP" in argv and argv[5] == "-I" and not timed_out:
                timed_out.append(True)
                raise subprocess.TimeoutExpired(argv, 10)
            return result
        backend = Iptables(self.policy, runner=uncertain)
        with self.assertRaises(subprocess.TimeoutExpired):
            backend.set_block("198.51.100.1", True)
        backend.set_block("198.51.100.1", True)
        self.assertEqual(process.rules.count(backend.block_rule("198.51.100.1")), 1)

    def test_partial_initialization_fails_closed_without_ownership_marker(self):
        self.process.fail = lambda args: args[0] == "-A"
        with self.assertRaises(PolicyError):
            self.backend.set_block("198.51.100.1", True)
        self.assertTrue(self.process.exists)
        self.assertEqual(self.process.rules, [])
        self.process.fail = None
        with self.assertRaises(PolicyError):
            self.backend.set_block("198.51.100.1", True)
        self.assertNotIn(ENTRY, self.process.input)

    def test_duplicate_owned_jump_or_guard_after_drop_blocks_mutation(self):
        self.backend.set_block("198.51.100.1", True)
        self.process.input.append(list(ENTRY))
        with self.assertRaises(PolicyError):
            self.backend.set_block("198.51.100.2", True)
        self.process.input.pop()
        self.process.rules[0], self.process.rules[-2] = self.process.rules[-2], self.process.rules[0]
        with self.assertRaises(PolicyError):
            self.backend.contains("198.51.100.1")


if __name__ == "__main__":
    unittest.main()
