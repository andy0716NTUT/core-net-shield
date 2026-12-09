"""Refusal boundaries before the privileged real-adapter test can create state."""
import json
import unittest
from unittest.mock import patch

from tools import isolated_iptables_acceptance as acceptance


class IsolationGateTests(unittest.TestCase):
    def test_initial_namespace_refused_before_state_or_subprocess(self):
        with patch.object(acceptance.os, 'geteuid', return_value=0, create=True), \
                patch.object(acceptance.os, 'readlink', return_value='net:[same]'), \
                patch.object(acceptance.subprocess, 'check_output') as command, \
                patch.object(acceptance.Path, 'mkdir') as mkdir:
            with self.assertRaisesRegex(RuntimeError, 'separate root network namespace'):
                acceptance.main(['--run-id', '20261209T000000Z-123456abcdef'])
            command.assert_not_called()
            mkdir.assert_not_called()

    def test_unprivileged_caller_refused_before_network_queries(self):
        with patch.object(acceptance.os, 'geteuid', return_value=1000, create=True), \
                patch.object(acceptance.subprocess, 'check_output') as command:
            with self.assertRaises(RuntimeError):
                acceptance.no_egress()
            command.assert_not_called()

    def probe(self, links, addresses, routes=None, routes6=None):
        values = [links, addresses, routes or [], routes6 or []]
        with patch.object(acceptance.os, 'geteuid', return_value=0, create=True), \
                patch.object(acceptance.os, 'readlink', side_effect=['net:[child]', 'net:[host]']), \
                patch.object(acceptance.subprocess, 'check_output',
                             side_effect=[json.dumps(v).encode() for v in values]):
            return acceptance.no_egress()

    def test_any_connected_interface_address_route_or_up_loopback_refused(self):
        lo = {'ifname': 'lo', 'flags': ['LOOPBACK']}
        address = {'ifname': 'lo', 'addr_info': []}
        cases = [([lo, {'ifname': 'eth0', 'flags': ['UP']}], [address], [], []),
                 ([dict(lo, flags=['LOOPBACK', 'UP'])], [address], [], []),
                 ([lo], [dict(address, addr_info=[{'local': '127.0.0.1'}])], [], []),
                 ([lo], [address], [{'dst': 'default', 'dev': 'eth0'}], []),
                 ([lo], [address], [], [{'dst': 'default', 'dev': 'eth0'}])]
        for values in cases:
            with self.subTest(values=values), self.assertRaisesRegex(RuntimeError, 'not empty'):
                self.probe(*values)

    def test_only_addressless_down_loopback_and_no_routes_accepted(self):
        result = self.probe([{'ifname': 'lo', 'flags': ['LOOPBACK']}],
                            [{'ifname': 'lo', 'addr_info': []}])
        self.assertEqual(result['ipv4_routes'], [])
        self.assertEqual(result['ipv6_routes'], [])


if __name__ == '__main__':
    unittest.main()
