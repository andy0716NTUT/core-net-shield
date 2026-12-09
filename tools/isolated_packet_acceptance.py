#!/usr/bin/env python3
"""Three bounded TCP connects between two isolated namespaces; no host routing.

Tests real iptables-nft/legacy through the production policy CLI, then explicit
detach and uninstall. Never loads NetGuard or changes system alternatives.
"""
from __future__ import annotations

import argparse
import contextlib
from datetime import datetime, timezone
import hashlib
import io
import ipaddress
import json
import os
from pathlib import Path
import re
import select
import subprocess
import sys
import time

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from netguard.firewall import Iptables
from netguard.policy import Policy
from tools import netguard_policy as cli
from tools.isolated_iptables_acceptance import no_egress

NETWORK = ipaddress.ip_network('198.18.0.0/30')
SERVER, CLIENT, PORT = '198.18.0.1', '198.18.0.2', 18080


def validate_endpoint(values, device, address):
    links, addresses, routes4, routes6 = values
    if {link['ifname'] for link in links} != {'lo', device} or len(links) != 2:
        raise RuntimeError('unexpected interface in closed topology')
    nic = next(link for link in links if link['ifname'] == device)
    lo = next(link for link in links if link['ifname'] == 'lo')
    if nic.get('linkinfo', {}).get('info_kind') != 'veth' or 'UP' not in nic['flags'] or 'UP' in lo['flags']:
        raise RuntimeError('only the controlled veth may be up')
    if len(addresses) != 2 or {row['ifname'] for row in addresses} != {'lo', device}:
        raise RuntimeError('unexpected addressed interface')
    ipv4 = []
    for row in addresses:
        for item in row['addr_info']:
            if row['ifname'] != device:
                raise RuntimeError('unexpected loopback address')
            if item['family'] == 'inet':
                ipv4.append((item['local'], item['prefixlen']))
            elif item['family'] != 'inet6' or item['scope'] != 'link':
                raise RuntimeError('unexpected global address')
    if ipv4 != [(address, 30)]:
        raise RuntimeError('unexpected IPv4 address or prefix')
    for route in routes4 + routes6:
        if (route.get('dst') == 'default' or route.get('gateway') or route.get('nexthops') or
                route.get('dev') != device):
            raise RuntimeError('external route or device in closed topology')
    for route in routes4:
        network = ipaddress.ip_network(route['dst'], strict=False)
        if network.version != 4 or not network.subnet_of(NETWORK):
            raise RuntimeError('IPv4 route escapes the test pair')
    for route in routes6:
        network = ipaddress.ip_network(route['dst'], strict=False)
        if network.version != 6 or not any(network.subnet_of(allowed) for allowed in (
                ipaddress.ip_network('fe80::/10'), ipaddress.ip_network('ff00::/8'))):
            raise RuntimeError('unexpected IPv6 route in test pair')
    return nic


def wait_empty_namespace(timeout=3):
    """Network namespace teardown may remove the peer veth asynchronously."""
    deadline = time.monotonic() + timeout
    while True:
        try:
            return no_egress()
        except RuntimeError:
            if time.monotonic() >= deadline:
                raise
            time.sleep(0.02)


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--run-id', required=True)
    parser.add_argument('--backend', choices=('nft', 'legacy'), required=True)
    parser.add_argument('--test-uid', type=int, default=1000, help='Existing ordinary account for TCP endpoints')
    args = parser.parse_args(argv)
    if not re.fullmatch(r'\d{8}T\d{6}Z-[a-f0-9]{12}', args.run_id):
        parser.error('immutable UTC Run ID required')
    no_egress()  # Must be a fresh empty namespace before creating a test link.
    import pwd
    if args.test_uid <= 0:
        parser.error('TCP endpoints require an existing non-root account')
    test_user = pwd.getpwuid(args.test_uid).pw_name
    if Path('/sys/module/net_guard').exists():
        parser.error('NetGuard module must remain absent')
    for name in ('tools/isolated_packet_acceptance.py', 'tools/isolated_iptables_acceptance.py',
                 'tools/netguard_policy.py', 'netguard/firewall.py', 'netguard/policy.py',
                 'netguard/__init__.py', 'tools/__init__.py', 'tools/engineering_lock.py'):
        cli.trusted_path(ROOT / name)
    source = json.loads((ROOT / 'deployment-source.json').read_text())
    for name, expected in source['source_hashes'].items():
        path = ROOT / name
        if (Path(name).is_absolute() or '..' in Path(name).parts or path.is_symlink() or
                hashlib.sha256(path.read_bytes()).hexdigest() != expected):
            parser.error('source identity mismatch')
    executable = '/usr/sbin/iptables-' + args.backend
    if not Path(executable).is_file():
        parser.error('requested backend unavailable; do not change system alternatives')
    os.umask(0o077)
    raw = ROOT / '.netguard-local/results' / args.run_id
    raw.mkdir(parents=True, exist_ok=False)
    record = {'run_id': args.run_id, 'backend': args.backend, 'git_sha': source['git_sha'],
              'source_hashes': source['source_hashes'], 'started_at': datetime.now(timezone.utc).isoformat(),
              'scope': 'closed_veth_pair_three_tcp_connects_policy_detach_and_uninstall',
              'module_loaded': False, 'host_firewall_mutation': False,
              'management_outside_namespace': True, 'tcp_attempt_limit': 3}
    peer = listener = None

    def call(name, command, timeout=8):
        result = subprocess.run(command, capture_output=True, timeout=timeout)
        (raw / (name + '.txt')).write_bytes(result.stdout + result.stderr)
        if result.returncode:
            raise RuntimeError(name + ' exit ' + str(result.returncode))
        return result.stdout.decode('utf-8', 'strict')

    def adapter_runner(command, **options):
        if command[0] != '/usr/sbin/iptables':
            raise RuntimeError('unexpected adapter executable')
        actual = [executable, *command[1:]]
        result = subprocess.run(actual, **options)
        with (raw / 'adapter-commands.jsonl').open('a') as output:
            output.write(json.dumps({'argv': actual, 'returncode': result.returncode,
                                      'stdout': result.stdout, 'stderr': result.stderr}) + '\n')
        return result

    # Only route the executable in this harness; all CLI, ownership, SQLite,
    # management-source and explicit-apply checks remain the production code.
    cli.Iptables = lambda policy: Iptables(policy, runner=adapter_runner)

    def policy_call(name, arguments):
        stdout, stderr = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(stderr):
            code = cli.main(arguments)
        (raw / (name + '.txt')).write_text(stdout.getvalue() + stderr.getvalue())
        if code:
            raise RuntimeError(name + ' policy exit ' + str(code))
        return json.loads(stdout.getvalue())

    def topology():
        values = []
        devices = []
        for label, prefix, device, address in (
                ('server', [], 'ngsrv', SERVER),
                ('client', ['nsenter', '-t', str(peer.pid), '-n', '--'], 'ngcli', CLIENT)):
            endpoint = [json.loads(call(label + '-' + name, prefix + command)) for name, command in (
                ('links', ['ip', '-j', '-d', 'link', 'show']),
                ('addresses', ['ip', '-j', 'address', 'show']),
                ('routes4', ['ip', '-j', '-4', 'route', 'show', 'table', 'all']),
                ('routes6', ['ip', '-j', '-6', 'route', 'show', 'table', 'all']))]
            devices.append(validate_endpoint(endpoint, device, address))
            values.append(endpoint)
        if (devices[0].get('link_index') != devices[1]['ifindex'] or
                devices[1].get('link_index') != devices[0]['ifindex']):
            raise RuntimeError('veth peers do not point to each other')
        current = os.readlink('/proc/self/ns/net')
        child = os.readlink('/proc/' + str(peer.pid) + '/ns/net')
        host = os.readlink('/proc/1/ns/net')
        if len({current, child, host}) != 3:
            raise RuntimeError('test endpoints and management must have distinct namespaces')
        (raw / 'closed-topology.json').write_text(json.dumps(values, indent=2))

    def connection(name):
        topology()
        client_code = '''import json,socket
try:
    with socket.create_connection(("198.18.0.1",18080),timeout=0.6) as sock:
        print(json.dumps({"connected":True,"reply":sock.recv(64).decode()}))
except OSError as error:
    print(json.dumps({"connected":False,"error":type(error).__name__}))
'''
        return json.loads(call(name, ['nsenter', '-t', str(peer.pid), '-n', '--',
                                     'runuser', '-u', test_user, '--', 'python3', '-c', client_code]))

    try:
        record['backend_version'] = call('version', [executable, '-V']).strip()
        initial = call('filter-before', [executable, '-t', 'filter', '-S'])
        if set(initial.splitlines()) != {'-P INPUT ACCEPT', '-P FORWARD ACCEPT', '-P OUTPUT ACCEPT'}:
            raise RuntimeError('fresh namespace firewall is not empty')
        peer = subprocess.Popen(['unshare', '--net', '--', 'sleep', '60'],
                                stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        deadline = time.monotonic() + 3
        while time.monotonic() < deadline:
            if peer.poll() is not None:
                raise RuntimeError('client namespace exited before setup')
            if os.readlink('/proc/' + str(peer.pid) + '/ns/net') != os.readlink('/proc/self/ns/net'):
                break
            time.sleep(0.02)
        else:
            raise RuntimeError('client namespace creation timeout')
        for number, command in enumerate((
                ['ip', 'link', 'add', 'ngsrv', 'type', 'veth', 'peer', 'name', 'ngcli'],
                ['ip', 'link', 'set', 'ngcli', 'netns', str(peer.pid)],
                ['ip', 'addr', 'add', SERVER + '/30', 'dev', 'ngsrv'],
                ['ip', 'link', 'set', 'ngsrv', 'up'],
                ['nsenter', '-t', str(peer.pid), '-n', '--', 'ip', 'addr', 'add', CLIENT + '/30', 'dev', 'ngcli'],
                ['nsenter', '-t', str(peer.pid), '-n', '--', 'ip', 'link', 'set', 'ngcli', 'up'])):
            call('setup-' + str(number), command)
        topology()
        server_code = '''import socket
with socket.socket() as server:
    server.setsockopt(socket.SOL_SOCKET,socket.SO_REUSEADDR,1)
    server.bind(("198.18.0.1",18080));server.listen(2);server.settimeout(25)
    print("READY",flush=True)
    for _ in range(2):
        connection,_=server.accept()
        with connection: connection.sendall(b"netguard-isolated-ok")
    print("TWO_ACCEPTED",flush=True)
'''
        listener = subprocess.Popen(['runuser', '-u', test_user, '--', 'python3', '-u', '-c', server_code],
                                    stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
        if not select.select([listener.stdout], [], [], 5)[0] or listener.stdout.readline().strip() != 'READY':
            raise RuntimeError('ordinary-account listener was not ready')
        baseline = connection('tcp-before')
        if baseline != {'connected': True, 'reply': 'netguard-isolated-ok'}:
            raise RuntimeError('baseline TCP failed')
        data = {'mode': 'enforce', 'protected_sources': ['192.0.2.10/32'], 'ssh_ports': [22],
                'block_seconds': 60, 'permanent_after': None, 'enforce_reasons': ['port_activity']}
        management = os.environ.get('SSH_CONNECTION', '').split()
        if management:
            if len(management) != 4 or management[3] != '22':
                raise RuntimeError('unexpected management connection')
            data['protected_sources'].append(str(ipaddress.IPv4Address(management[0])) + '/32')
        config = raw / 'policy.json'
        config.write_text(json.dumps(data))
        state = raw / 'state'
        state.mkdir(mode=0o700)
        alerts = raw / 'alerts.jsonl'
        alerts.write_text(json.dumps({'event_id': args.run_id + ':one', 'source_ip': CLIENT,
                                      'reason': 'port_activity'}) + '\n')
        base = ['--config', str(config), '--state-dir', str(state), '--apply']
        policy_call('ingest', base + ['ingest', '--alerts', str(alerts)])
        active = policy_call('active-state', base + ['status'])
        if active['event_count'] != 1 or active['bans'][0]['applied'] != 1:
            raise RuntimeError('policy did not confirm the real DROP')
        blocked = connection('tcp-blocked')
        counters = call('drop-counters', [executable, '-t', 'filter', '-nvx', '-L', 'NETGUARD_V2'])
        dropped = sum(int(row.split()[0]) for row in counters.splitlines()
                      if len(row.split()) > 3 and row.split()[2] == 'DROP' and CLIENT in row.split())
        if blocked.get('connected') or blocked.get('error') != 'TimeoutError' or dropped < 1:
            raise RuntimeError('TCP timeout and owned DROP counter did not agree')
        detached = policy_call('detach', base + ['detach', '--confirm'])
        if not detached['detach']['owned_entry_absent'] or not detached['detach']['guarded_chain_retained']:
            raise RuntimeError('detachment was not verified')
        restored = connection('tcp-restored')
        if restored != baseline:
            raise RuntimeError('TCP did not recover after detachment')
        uninstalled = policy_call('uninstall', base + ['uninstall', '--confirm'])
        if not uninstalled['uninstall']['owned_chain_absent']:
            raise RuntimeError('owned chain was not removed')
        policy_call('uninstall-again', base + ['uninstall', '--confirm'])
        final = call('filter-after', [executable, '-t', 'filter', '-S'])
        if final != initial:
            raise RuntimeError('filter rules did not return to initial snapshot')
        topology()
        stdout, stderr = listener.communicate(timeout=3)
        (raw / 'listener.txt').write_text(stdout + stderr)
        if listener.returncode != 0 or 'TWO_ACCEPTED' not in stdout:
            raise RuntimeError('listener did not verify exactly two accepted connects')
        record.update(status='PASS', no_egress_pair_verified=True,
                      baseline_connected=True, blocked_timeout=True, owned_drop_packets=dropped,
                      recovery_connected=True, detach_verified=True, uninstall_verified=True,
                      repeated_uninstall_verified=True, initial_filter_rules_restored=True,
                      config_sha256=hashlib.sha256(config.read_bytes()).hexdigest(),
                      kernel_detection='NOT_TESTED', traffic='three ordinary TCP connects only')
    except Exception as error:
        record.update(status='FAIL', reason=type(error).__name__)
        (raw / 'failure.txt').write_text(str(error))
    finally:
        for process in (listener, peer):
            if process:
                if process.poll() is None:
                    process.terminate()
                try:
                    process.communicate(timeout=3)
                except subprocess.TimeoutExpired:
                    process.kill()
                    process.communicate(timeout=3)
        try:
            wait_empty_namespace()
            record['peer_exited_and_veth_removed'] = True
        except Exception:
            record.update(status='FAIL', peer_exited_and_veth_removed=False,
                          reason='NAMESPACE_CLEANUP_NOT_VERIFIED')
    record['finished_at'] = datetime.now(timezone.utc).isoformat()
    record['raw_sha256'] = {p.name: hashlib.sha256(p.read_bytes()).hexdigest()
                            for p in raw.iterdir() if p.is_file()}
    (raw / 'manifest.json').write_text(json.dumps(record, indent=2))
    public = ROOT / 'results/processed' / args.run_id
    public.mkdir(parents=True, exist_ok=False)
    (public / 'summary.json').write_text(json.dumps(record, indent=2))
    print(json.dumps({key: record[key] for key in ('run_id', 'backend', 'status')}), flush=True)
    return 0 if record['status'] == 'PASS' else 1


if __name__ == '__main__':
    raise SystemExit(main())
