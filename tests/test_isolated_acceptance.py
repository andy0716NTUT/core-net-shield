"""Refusal boundaries before the privileged real-adapter test can create state."""
import json
import unittest
from unittest.mock import patch

from tools import isolated_iptables_acceptance as acceptance
from tools import isolated_packet_acceptance as packet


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


class ClosedPairGateTests(unittest.TestCase):
    def test_peer_teardown_waits_for_verified_empty_namespace(self):
        with patch.object(packet, 'no_egress', side_effect=[RuntimeError('veth pending'), {}]) as probe, \
                patch.object(packet.time, 'sleep') as sleep:
            self.assertEqual(packet.wait_empty_namespace(), {})
            self.assertEqual(probe.call_count, 2)
            sleep.assert_called_once()

    def test_peer_teardown_timeout_does_not_claim_cleanup(self):
        with patch.object(packet, 'no_egress', side_effect=RuntimeError('not empty')), \
                patch.object(packet.time, 'monotonic', side_effect=[0, 1]):
            with self.assertRaisesRegex(RuntimeError, 'not empty'):
                packet.wait_empty_namespace(timeout=0.5)

    def endpoint(self):
        return [[{'ifname': 'lo', 'flags': ['LOOPBACK']},
                 {'ifname': 'ngsrv', 'flags': ['UP'], 'linkinfo': {'info_kind': 'veth'}}],
                [{'ifname': 'lo', 'addr_info': []},
                 {'ifname': 'ngsrv', 'addr_info': [
                     {'family': 'inet', 'local': packet.SERVER, 'prefixlen': 30}]}],
                [{'dst': '198.18.0.0/30', 'dev': 'ngsrv'}], []]

    def test_only_closed_pair_prefix_and_veth_are_accepted(self):
        result = packet.validate_endpoint(self.endpoint(), 'ngsrv', packet.SERVER)
        self.assertEqual(result['ifname'], 'ngsrv')

    def test_kernel_link_local_and_multicast_ipv6_routes_are_isolated(self):
        values = self.endpoint()
        values[3] = [{'dst': 'fe80::/64', 'dev': 'ngsrv'}, {'dst': 'ff00::/8', 'dev': 'ngsrv'}]
        packet.validate_endpoint(values, 'ngsrv', packet.SERVER)
        values[2].append({'dst': 'fe80::/64', 'dev': 'ngsrv'})
        with self.assertRaisesRegex(RuntimeError, 'IPv4 route escapes'):
            packet.validate_endpoint(values, 'ngsrv', packet.SERVER)

    def test_external_interface_default_route_and_global_address_are_refused(self):
        for kind in ('interface', 'default', 'gateway', 'outside', 'global_ipv6', 'ipv6_route'):
            values = self.endpoint()
            if kind == 'interface':
                values[0].append({'ifname': 'eth0', 'flags': ['UP']})
            elif kind == 'global_ipv6':
                values[1][1]['addr_info'].append({'family': 'inet6', 'scope': 'global'})
            elif kind == 'ipv6_route':
                values[3].append({'dst': '2001:db8::/64', 'dev': 'ngsrv'})
            else:
                values[2].append({'dst': 'default' if kind == 'default' else '203.0.113.0/24',
                                  'dev': 'ngsrv', **({'gateway': packet.CLIENT} if kind == 'gateway' else {})})
            with self.subTest(kind=kind), self.assertRaises(RuntimeError):
                packet.validate_endpoint(values, 'ngsrv', packet.SERVER)

    def test_initial_namespace_refusal_precedes_peer_process_or_state_creation(self):
        with patch.object(packet, 'no_egress', side_effect=RuntimeError('initial namespace')), \
                patch.object(packet.subprocess, 'Popen') as spawn, \
                patch.object(packet.Path, 'mkdir') as mkdir:
            with self.assertRaisesRegex(RuntimeError, 'initial namespace'):
                packet.main(['--run-id', '20261209T000000Z-123456abcdef', '--backend', 'nft'])
            spawn.assert_not_called()
            mkdir.assert_not_called()


if __name__ == '__main__':
    unittest.main()
