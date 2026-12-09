#!/usr/bin/env python3
"""Real iptables A-D acceptance, only in an empty no-egress network namespace.

No packet generator, host rules, module loading, service, or cron operations.
The caller must enter a fresh network namespace under a bounded timeout.
"""
from __future__ import annotations

import argparse
from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import time
import uuid

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from netguard.firewall import Iptables, OWNER
from netguard.policy import Policy, PolicyError
from tools.netguard_policy import trusted_path


def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def no_egress():
    if os.geteuid() != 0 or os.readlink('/proc/self/ns/net') == os.readlink('/proc/1/ns/net'):
        raise RuntimeError('a separate root network namespace is required')
    commands = (["ip", "-j", "link", "show"], ["ip", "-j", "address", "show"],
                ["ip", "-j", "route", "show", "table", "all"],
                ["ip", "-j", "-6", "route", "show", "table", "all"])
    values = [json.loads(subprocess.check_output(command, timeout=5)) for command in commands]
    links, addresses, ipv4_routes, ipv6_routes = values
    if (len(links) != 1 or links[0]['ifname'] != 'lo' or 'UP' in links[0]['flags'] or
            len(addresses) != 1 or addresses[0]['ifname'] != 'lo' or addresses[0]['addr_info'] or
            ipv4_routes or ipv6_routes):
        raise RuntimeError('namespace is not empty, loopback-down, and without routes/addresses')
    return dict(zip(('links', 'addresses', 'ipv4_routes', 'ipv6_routes'), values))


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--run-id', required=True)
    args = parser.parse_args(argv)
    if not re.fullmatch(r'\d{8}T\d{6}Z-[a-f0-9]{12}', args.run_id):
        parser.error('immutable UTC Run ID required')
    topology = no_egress()  # Refuse before creating state or making any rule mutation.
    if Path('/sys/module/net_guard').exists():
        parser.error('this acceptance requires NetGuard module absent')
    for name in ('tools/isolated_iptables_acceptance.py', 'tools/netguard_policy.py',
                 'netguard/policy.py', 'netguard/firewall.py', 'netguard/__init__.py',
                 'tools/engineering_lock.py', 'tools/__init__.py'):
        trusted_path(ROOT / name)
    source = json.loads((ROOT / 'deployment-source.json').read_text())
    for name, expected in source['source_hashes'].items():
        path = ROOT / name
        if Path(name).is_absolute() or '..' in Path(name).parts or path.is_symlink() or digest(path) != expected:
            parser.error('source bundle identity mismatch')
    os.umask(0o077)
    policy_data = {'mode': 'detect_only', 'protected_sources': ['192.0.2.10/32'],
                   'ssh_ports': [22], 'block_seconds': 1, 'permanent_after': None,
                   'enforce_reasons': ['port_activity']}
    connection = os.environ.get('SSH_CONNECTION', '').split()
    if connection:
        if len(connection) != 4 or connection[3] != '22':
            parser.error('unexpected management connection; do not guess its protection')
        from ipaddress import IPv4Address
        policy_data['protected_sources'].append(str(IPv4Address(connection[0])) + '/32')
    policy = Policy.parse(policy_data)
    group = ROOT / '.netguard-local/results' / args.run_id
    group.mkdir(parents=True, exist_ok=False)
    (group / 'topology.json').write_text(json.dumps(topology, indent=2))
    stages = []
    current_raw = None

    def trace_runner(argv, **options):
        result = subprocess.run(argv, **options)
        with (current_raw / 'adapter-commands.jsonl').open('a') as output:
            output.write(json.dumps({'argv': argv, 'returncode': result.returncode,
                                      'stdout': result.stdout, 'stderr': result.stderr}) + '\n')
        return result

    backend = Iptables(policy, runner=trace_runner)

    def call(name, command):
        result = subprocess.run(command, capture_output=True, timeout=15)
        raw = current_raw / (name + '.txt')
        raw.write_bytes(result.stdout + result.stderr)
        if result.returncode != 0:
            raise RuntimeError(name + ' exit ' + str(result.returncode))
        return result.stdout.decode('utf-8', 'strict')

    def snapshot(name):
        return call(name, ['/usr/sbin/iptables', '-w', '5', '-t', 'filter', '-S'])

    def stage(name, action):
        nonlocal current_raw
        run = datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%SZ-') + uuid.uuid4().hex[:12]
        current_raw = ROOT / '.netguard-local/results' / run
        current_raw.mkdir(parents=True, exist_ok=False)
        record = {'run_id': run, 'parent_run_id': args.run_id, 'stage': name,
                  'scope': 'isolated_real_iptables_lifecycle_no_packets_no_host_mutation',
                  'git_sha': source['git_sha'], 'source_hashes': source['source_hashes'],
                  'started_at': datetime.now(timezone.utc).isoformat(),
                  'no_egress_verified': True, 'management_outside_namespace': True,
                  'module_loaded': False, 'packet_behavior': 'NOT_TESTED'}
        try:
            no_egress()
            record.update(action())
            no_egress()
            record['status'] = 'PASS'
        except Exception as error:
            record.update(status='FAIL', reason=str(error))
        record['finished_at'] = datetime.now(timezone.utc).isoformat()
        record['raw_sha256'] = {p.name: digest(p) for p in current_raw.iterdir() if p.is_file()}
        (current_raw / 'manifest.json').write_text(json.dumps(record, indent=2))
        public = ROOT / 'results/processed' / run
        public.mkdir(parents=True, exist_ok=False)
        (public / 'summary.json').write_text(json.dumps(record, indent=2))
        stages.append({'stage': name, 'run_id': run, 'status': record['status']})
        print(json.dumps(stages[-1]), flush=True)
        return record['status'] == 'PASS'

    def read_compatibility():
        version = call('iptables-version', ['/usr/sbin/iptables', '-V']).strip()
        before = snapshot('namespace-initial-filter')
        nft = call('namespace-initial-nft', ['/usr/sbin/nft', 'list', 'ruleset'])
        expected = {'-P INPUT ACCEPT', '-P FORWARD ACCEPT', '-P OUTPUT ACCEPT'}
        if set(before.splitlines()) != expected or nft.strip():
            raise RuntimeError('fresh namespace firewall is not empty; refuse adoption')
        return {'backend': version, 'initial_filter_empty': True}

    def empty_chain():
        state = backend.prepare()
        snapshot('namespace-empty-owned-chain')
        if state['entries'] != 1 or state['blocks'] or state['rules'][-1] != OWNER:
            raise RuntimeError('empty owned chain identity failed')
        return {'owned_entry_count': state['entries'], 'owned_drop_count': 0}

    def guards():
        state = backend.snapshot()
        snapshot('namespace-management-guards')
        if len(state['guards']) != len(backend.guards) or state['blocks']:
            raise RuntimeError('management guard set mismatch')
        try:
            backend.set_block('192.0.2.10', True)
        except PolicyError:
            pass
        else:
            raise RuntimeError('protected-source block was not refused')
        return {'guard_count': len(state['guards']), 'protected_source_refused': True}

    def controlled_intent():
        enforce = dict(policy_data, mode='enforce')
        config = current_raw / 'policy.json'
        config.write_text(json.dumps(enforce))
        alerts = current_raw / 'alerts.jsonl'
        alerts.write_text(json.dumps({'event_id': args.run_id + ':one',
                          'source_ip': '198.51.100.2', 'reason': 'port_activity'}) + '\n')
        state_dir = current_raw / 'state'
        state_dir.mkdir(mode=0o700)
        base = [sys.executable, str(ROOT / 'tools/netguard_policy.py'), '--config', str(config),
                '--state-dir', str(state_dir), '--apply']
        call('ingest', base + ['ingest', '--alerts', str(alerts)])
        active = json.loads(call('active-status', base + ['status']))
        rules = snapshot('namespace-one-drop')
        if (active['event_count'] != 1 or len(active['bans']) != 1 or
                active['bans'][0]['desired'] != 1 or active['bans'][0]['applied'] != 1 or
                active['bans'][0]['status'] != 'active' or not backend.contains('198.51.100.2')):
            raise RuntimeError('one intent was not verified active')
        call('reconcile-again', base + ['reconcile'])
        call('replay', base + ['ingest', '--alerts', str(alerts)])
        if snapshot('namespace-idempotent-drop') != rules:
            raise RuntimeError('idempotent reconcile changed snapshot')
        time.sleep(1.2)
        call('expire', base + ['expire'])
        inactive = json.loads(call('inactive-status', base + ['status']))
        if (inactive['event_count'] != 1 or inactive['bans'][0]['desired'] != 0 or
                inactive['bans'][0]['applied'] != 0 or backend.contains('198.51.100.2')):
            raise RuntimeError('expiry did not verify absent')
        call('owned-rollback', base + ['rollback', '--confirm'])
        final = backend.snapshot()
        snapshot('namespace-final-guarded-chain')
        if final['blocks'] or final['entries'] != 1 or len(final['guards']) != len(backend.guards):
            raise RuntimeError('rollback did not retain only the guarded chain and entry')
        return {'config_sha256': digest(config), 'event_count': 1,
                'active_and_expired_state_verified': True, 'idempotent_snapshot': True,
                'remaining_owned_drops': 0, 'remaining_owned_entry_in_namespace': 1,
                'rollback_scope': 'drops removed; guarded chain AND entry remain until namespace exits',
                'packet_behavior': 'NOT_TESTED'}

    for name, action in (('A_readonly_backend', read_compatibility),
                         ('B_empty_owned_chain', empty_chain),
                         ('C_management_guards', guards),
                         ('D_single_expiring_intent', controlled_intent)):
        if not stage(name, action):
            break
    result = {'run_id': args.run_id, 'stages': stages,
              'status': 'PASS' if len(stages) == 4 and all(s['status'] == 'PASS' for s in stages) else 'FAIL',
              'namespace_cleanup': 'caller must wait for process exit; no namespace handles are retained',
              'topology_raw_sha256': digest(group / 'topology.json')}
    (group / 'manifest.json').write_text(json.dumps(result, indent=2))
    print(json.dumps(result), flush=True)
    return 0 if result['status'] == 'PASS' else 1


if __name__ == '__main__':
    raise SystemExit(main())
