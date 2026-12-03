"""iptables adapter: exact owned rules, guarded chain, verified state only."""
from __future__ import annotations
import ipaddress
import shlex
import subprocess

from .policy import MAX_BANS, PolicyError, ipv4

CHAIN = "NETGUARD_V2"
OWNER = ["-m", "comment", "--comment", "netguard-v2:owner", "-j", "RETURN"]
ENTRY = ["-m", "comment", "--comment", "netguard-v2:entry", "-j", CHAIN]


class Iptables:
    def __init__(self, policy, *, runner=None):
        self.policy = policy
        self.runner = runner or subprocess.run
        self.guards = [["-s", network, "-m", "comment", "--comment", "netguard-v2:protect:" + network, "-j", "RETURN"]
                       for network in sorted(set(policy.protected_sources))]
        self.guards += [["-p", "tcp", "-m", "tcp", "--dport", str(port), "-m", "comment",
                         "--comment", "netguard-v2:ssh:" + str(port), "-j", "RETURN"]
                        for port in sorted(set(policy.ssh_ports))]

    def _run(self, args):
        p = self.runner(["/usr/sbin/iptables", "-w", "5", "-t", "filter", *args],
                        capture_output=True, text=True, timeout=10, check=False)
        if p.returncode:
            raise PolicyError("iptables failed (exit " + str(p.returncode) + ")")
        if len(p.stdout) > 1048576:
            raise PolicyError("firewall snapshot exceeds bound")
        return p.stdout

    @staticmethod
    def block_rule(address):
        address = ipv4(address)
        return ["-s", address + "/32", "-m", "comment", "--comment", "netguard-v2:block:" + address, "-j", "DROP"]

    def snapshot(self):
        # A failed query is NEVER treated as an absent rule/chain.
        text = self._run(["-S"])
        exists = False
        rules, entries = [], 0
        for line in text.splitlines():
            fields = shlex.split(line)
            if fields == ["-N", CHAIN]:
                exists = True
            if fields[:2] == ["-A", CHAIN]:
                rules.append(fields[2:])
            if fields[:2] == ["-A", "INPUT"] and fields[2:] == ENTRY:
                entries += 1
        if len(rules) > MAX_BANS + len(self.guards) + 1 or entries > 1:
            raise PolicyError("unexpected owned rule capacity or duplicate entry jump")
        if not exists:
            if rules or entries:
                raise PolicyError("inconsistent firewall snapshot")
            return {"exists": False, "entries": 0, "rules": [], "blocks": set(), "guards": []}
        if not rules or rules[-1] != OWNER or rules.count(OWNER) != 1:
            raise PolicyError("chain ownership marker missing; manual inspection required")
        seen_block = False
        blocks, guards = set(), []
        for rule in rules[:-1]:
            if rule in self.guards:
                if seen_block or rule in guards:
                    raise PolicyError("management guard ordering/duplication invalid")
                guards.append(rule)
                continue
            if len(rule) == 8 and rule[:1] == ["-s"]:
                try:
                    address = str(ipaddress.IPv4Network(rule[1], strict=True).network_address)
                    valid = rule == self.block_rule(address) and rule[1].endswith("/32")
                except (ValueError, PolicyError):
                    valid = False
                if valid and address not in blocks:
                    blocks.add(address)
                    seen_block = True
                    continue
            raise PolicyError("foreign or malformed rule in owned chain; refusing mutation")
        return {"exists": True, "entries": entries, "rules": rules, "blocks": blocks, "guards": guards}

    def prepare(self):
        state = self.snapshot()
        if not state["exists"]:
            self._run(["-N", CHAIN])
            self._run(["-A", CHAIN, *OWNER])
        # Ownership is rechecked after every possible interruption. If creation
        # died before adding OWNER, refuse to adopt the unmarked chain.
        for guard in self.guards:
            state = self.snapshot()
            if guard not in state["guards"]:
                self._run(["-I", CHAIN, "1", *guard])
        state = self.snapshot()
        if len(state["guards"]) != len(self.guards):
            raise PolicyError("management protection incomplete")
        if not state["entries"]:
            self._run(["-I", "INPUT", "1", *ENTRY])
        state = self.snapshot()
        if state["entries"] != 1:
            raise PolicyError("owned INPUT entry not verified")
        return state

    def contains(self, address):
        state = self.snapshot()
        present = ipv4(address) in state["blocks"]
        if present and (state["entries"] != 1 or len(state["guards"]) != len(self.guards)):
            raise PolicyError("DROP exists without verified entry/management guards")
        return present

    def owned_sources(self):
        return self.snapshot()["blocks"]

    def set_block(self, address, desired):
        address = ipv4(address)
        if desired and self.policy.protected(address):
            raise PolicyError("protected management source")
        state = self.prepare() if desired else self.snapshot()
        if desired and address not in state["blocks"]:
            if len(state["blocks"]) >= MAX_BANS:
                raise PolicyError("owned chain capacity reached")
            # All RETURN guards precede every DROP; OWNER stays at the end.
            self._run(["-I", CHAIN, str(len(state["guards"]) + 1), *self.block_rule(address)])
        if not desired and address in state["blocks"]:
            self._run(["-D", CHAIN, *self.block_rule(address)])
        if self.contains(address) != bool(desired):
            raise PolicyError("post-operation firewall verification failed")
