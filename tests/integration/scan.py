"""Root-only kernel smoke for the scan detector table (ADR-067), observe and enforce.

Runs inside an empty private network namespace (refuses the host namespace):
a bridge named like the sensor bridge, two veth pairs, raw Ethernet frames sent
into one port and captured on the other. Checks that observe never changes
forwarding, that enforce drops only the initial inbound SYN from a blocked source
to a protected target, element timeouts, renewal and the set size, replacement
(version 1 table, size, mode), release of an address, a foreign table, the IP
intelligence DROP table (-250 runs first) and withdrawal. A real Service run
turns synthetic EVE flows into decisions, events and kernel elements.
Exit 77 = prerequisites unavailable (not a pass).

Usage: sudo unshare --net python3 -B tests/integration/scan.py
       (on a sensor: systemd-run --wait --pipe --property=PrivateNetwork=yes ...)
"""
import ipaddress
import json
import os
from pathlib import Path
import shutil
import socket
import struct
import subprocess
import sys
import tempfile
import time

HERE = Path(__file__).resolve()
sys.path.insert(0, str(HERE.parents[2] / 'runtime'))
import scan_detector as sd  # noqa: E402
import ip_intelligence as ipi  # noqa: E402

PROTECTED = '203.0.113.0/24'
TARGET = '203.0.113.10'
LISTED = '198.51.100.2'
RECORDED = '198.51.100.3'
CLEAN = '198.51.100.1'
IOC_LISTED = '198.51.100.4'
FIXTURE = b'public0-scan-isolated-fixture'


def run(*args):
    r = subprocess.run(args, capture_output=True, text=True, timeout=30)
    if r.returncode:
        raise RuntimeError(' '.join(args[:4]) + ': ' + r.stderr[:500])
    return r.stdout


def checksum(raw):
    if len(raw) % 2:
        raw += b'\0'
    total = sum(struct.unpack('!' + str(len(raw) // 2) + 'H', raw))
    while total >> 16:
        total = (total & 65535) + (total >> 16)
    return (~total) & 65535


def frame(source, destination, port, mac, flags=2):
    src, dst = ipaddress.IPv4Address(source).packed, ipaddress.IPv4Address(destination).packed
    transport = struct.pack('!HHIIBBHHH', 40000, port, 1, 1 if flags & 16 else 0, 0x50, flags, 8192, 0, 0) + FIXTURE
    value = checksum(src + dst + struct.pack('!BBH', 0, 6, len(transport)) + transport)
    transport = transport[:16] + struct.pack('!H', value) + transport[18:]
    header = struct.pack('!BBHHHBBH4s4s', 0x45, 0, 20 + len(transport), 1, 0, 64, 6, 0, src, dst)
    header = header[:10] + struct.pack('!H', checksum(header)) + header[12:]
    return bytes.fromhex(mac.replace(':', '')) + bytes.fromhex('020000000001') + b'\x08\x00' + header + transport


def forwarded(source, destination, port=22, flags=2):
    """Send one frame into scan_a1 and report whether it left the bridge on scan_b1."""
    mac = json.loads(run('ip', '-j', 'link', 'show', 'scan_b1'))[0]['address']
    expected = ipaddress.IPv4Address(source).packed + ipaddress.IPv4Address(destination).packed
    with socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(0x0800)) as receiver, \
            socket.socket(socket.AF_PACKET, socket.SOCK_RAW) as sender:
        receiver.bind(('scan_b1', 0))
        sender.bind(('scan_a1', 0))
        sender.send(frame(source, destination, port, mac, flags))
        deadline = time.monotonic() + 0.5
        while time.monotonic() < deadline:
            receiver.settimeout(max(0.001, deadline - time.monotonic()))
            try:
                data = receiver.recv(4096)
            except TimeoutError:
                return False
            if data[26:34] == expected and data.endswith(FIXTURE):
                return True
    return False


def counters(kernel):
    state = kernel.state((ipaddress.ip_network(PROTECTED),), 4096)
    return state['packets']['scan_block'], state['packets']['scan_record']


def version_1_table():
    """The observe table of the first release: other sets, other owner, no verdicts."""
    rules = ''.join(f'add rule bridge {sd.TABLE} {sd.CHAIN} meta ibrname "public0" meta obrname "public0" ether type ip '
                    f'ip daddr @protected ip saddr @{name} tcp flags & (fin | syn | rst | ack) == syn '
                    f'counter name {counter}\n'
                    for name, counter in (('scan_behavior', 'observed_behavior'), ('scan_block', 'observed_block')))
    return (f'table bridge {sd.TABLE} {{ comment "{sd.LEGACY_OWNERS[0]}"; }}\n'
            f'add set bridge {sd.TABLE} protected {{ type ipv4_addr; flags interval; auto-merge; }}\n'
            f'add set bridge {sd.TABLE} scan_behavior {{ type ipv4_addr; flags timeout; size 4096; }}\n'
            f'add set bridge {sd.TABLE} scan_block {{ type ipv4_addr; flags timeout; size 4096; }}\n'
            f'add counter bridge {sd.TABLE} observed_behavior\nadd counter bridge {sd.TABLE} observed_block\n'
            f'add chain bridge {sd.TABLE} {sd.CHAIN} {{ type filter hook forward priority -245; policy accept; }}\n'
            f'{rules}add element bridge {sd.TABLE} protected {{ {PROTECTED} }}\n'
            f'add element bridge {sd.TABLE} scan_block {{ {LISTED} timeout 900s }}\n').encode()


def require(condition, message, **details):
    if not condition:
        raise RuntimeError(message + (' ' + json.dumps(details, default=str) if details else ''))


def main():
    if os.geteuid() != 0 or Path('/proc/self/ns/net').stat().st_ino == Path('/proc/1/ns/net').stat().st_ino:
        print('root in a separate network namespace required', file=sys.stderr)
        return 77
    if not shutil.which('nft') or not shutil.which('ip'):
        print('nft and ip are required', file=sys.stderr)
        return 77
    if {x['ifname'] for x in json.loads(run('ip', '-j', 'link', 'show'))} != {'lo'}:
        print('the namespace must be empty', file=sys.stderr)
        return 77
    probe = subprocess.run(['nft', '--check', 'add', 'table', 'bridge', 'cs_public0_scan_probe'],
                           capture_output=True, text=True, timeout=30)
    if probe.returncode:
        # Some kernels (WSL2) lack the nf_tables bridge family.
        print('nf_tables bridge family unavailable: ' + probe.stderr.strip()[:200], file=sys.stderr)
        return 77
    tests = []
    run('ip', 'link', 'add', 'public0', 'type', 'bridge')
    run('ip', 'link', 'set', 'public0', 'up')
    for name in ('a', 'b'):
        run('ip', 'link', 'add', f'scan_{name}0', 'type', 'veth', 'peer', 'name', f'scan_{name}1')
        run('ip', 'link', 'set', f'scan_{name}0', 'master', 'public0')
        for suffix in '01':
            run('ip', 'link', 'set', f'scan_{name}{suffix}', 'up')
    require(forwarded(CLEAN, TARGET), 'baseline forwarding')
    tests.append('BASELINE_FORWARD')

    protected = (ipaddress.ip_network(PROTECTED),)
    observe, kernel = sd.Kernel('public0'), sd.Kernel('public0', enforce=True)
    require(observe.ensure(protected, 4096) == 'created', 'create')
    require(observe.conforms(observe.table(), protected, 4096) == [], 'exact readback', rows=observe.table())
    require(observe.ensure(protected, 4096) == 'kept', 'idempotent ensure')
    tests += ['TABLE_CREATED_EXACT', 'ENSURE_IDEMPOTENT']

    require(forwarded(LISTED, TARGET), 'unlisted SYN forwarded')
    require(counters(observe) == (0, 0), 'no count before listing')
    require(observe.set('scan_block', LISTED, 60) and observe.set('scan_record', RECORDED, 60), 'set elements')
    require(forwarded(LISTED, TARGET) and forwarded(RECORDED, TARGET), 'observe never drops')
    require(counters(observe) == (1, 1), 'listed SYN counted once', counters=counters(observe))
    tests.append('OBSERVE_FORWARDS_AND_COUNTS')

    # The kernel merges adjacent networks; the readback must still match the configuration.
    split = tuple(ipaddress.ip_network(PROTECTED).subnets(prefixlen_diff=1)) + (ipaddress.ip_network('192.0.2.64/26'),
                                                                               ipaddress.ip_network('192.0.2.128/25'))
    observe.ensure(split, 4096)
    require(observe.conforms(observe.table(), split, 4096) == [] and observe.ensure(split, 4096) == 'kept',
            'merged networks', rows=observe.table())
    require(observe.ensure(protected, 4096).startswith('replaced:'), 'back to one network')
    tests.append('MERGED_NETWORKS_CONFORM')

    # observe -> enforce: exact rules, one drop, no element carried into a blocking set.
    require(observe.conforms(kernel.table(), protected, 4096) == [] != kernel.conforms(kernel.table(), protected, 4096),
            'mode is part of the contract')
    require(kernel.ensure(protected, 4096) == 'replaced:rules', 'mode change replaces the table')
    require(kernel.conforms(kernel.table(), protected, 4096) == [], 'enforce readback', rows=kernel.table())
    require(kernel.elements('scan_block') == {} and forwarded(LISTED, TARGET), 'enforce starts empty')
    tests.append('MODE_CHANGE_STARTS_EMPTY')

    require(kernel.set('scan_record', LISTED, 60) and forwarded(LISTED, TARGET), 'a recorded source is forwarded')
    require(kernel.set('scan_block', LISTED, 60), 'escalate to a block')
    require(kernel.elements('scan_record') == {}, 'one set per address')
    before = counters(kernel)
    require(not forwarded(LISTED, TARGET), 'blocked source: initial SYN dropped')
    require(not forwarded(LISTED, TARGET, port=443), 'every port')
    require(counters(kernel) == (before[0] + 2, before[1]), 'dropped SYN counted', counters=counters(kernel))
    tests += ['RECORD_NEVER_DROPS', 'ENFORCE_DROPS_INITIAL_SYN']
    for flags, label in ((18, 'SYNACK'), (16, 'ACK'), (24, 'DATA'), (4, 'RST'), (17, 'FINACK')):
        require(forwarded(LISTED, TARGET, flags=flags), label + ' of an existing connection forwarded')
    require(forwarded(LISTED, '192.0.2.50'), 'unprotected destination forwarded')
    require(forwarded(CLEAN, TARGET) and forwarded(TARGET, LISTED), 'other sources and outbound SYN forwarded')
    require(counters(kernel) == (before[0] + 2, before[1]), 'only initial SYN to protected counted')
    tests += ['ESTABLISHED_TRAFFIC_FORWARDED', 'UNPROTECTED_AND_OUTBOUND_FORWARDED']

    require(kernel.set('scan_block', LISTED, 900), 'renew')
    require(850 < kernel.elements('scan_block')[LISTED] <= 900, 'renewal extends the timeout',
            elements=kernel.elements('scan_block'))
    require(kernel.remove(LISTED) and kernel.remove(LISTED), 'release is idempotent')
    require(forwarded(LISTED, TARGET), 'released source forwarded')
    tests += ['TIMEOUT_RENEWAL', 'RELEASE']
    run('nft', 'add', 'element', 'bridge', sd.TABLE, 'scan_block', '{ 198.51.100.9 timeout 2s }')
    require(not forwarded('198.51.100.9', TARGET), 'short block')
    time.sleep(3.2)
    require(forwarded('198.51.100.9', TARGET) and '198.51.100.9' not in kernel.elements('scan_block'),
            'block expired in the kernel')
    tests.append('KERNEL_EXPIRY_WITHOUT_CONTROLLER')

    # Atomic replacement within one mode keeps the running blocks.
    require(kernel.set('scan_block', LISTED, 600), 'block before replacement')
    result = kernel.ensure(protected, 64)
    require(result.startswith('replaced:'), 'replacement', result=result)
    require(500 < kernel.elements('scan_block').get(LISTED, 0) <= 600, 'remaining time carried over')
    require(not forwarded(LISTED, TARGET) and forwarded(CLEAN, TARGET), 'block survives the replacement')
    added = sum(kernel.set('scan_block', f'198.18.0.{n}', 60) for n in range(1, 66))
    require(added == 63, 'set size bound enforced by the kernel', added=added)
    require(forwarded(CLEAN, TARGET), 'full set does not affect forwarding')
    tests += ['REPLACEMENT_KEEPS_BLOCKS', 'SET_SIZE_BOUND']

    # Upgrade from version 1: its observe decisions never become blocks.
    require(kernel.withdraw() == 'deleted', 'withdraw before the upgrade test')
    kernel.nft('-f', '-', payload=version_1_table())
    require(kernel.conforms(kernel.table(), protected, 4096) == ['legacy'], 'version 1 recognised')
    require(kernel.ensure(protected, 4096) == 'replaced:legacy', 'upgrade')
    require(kernel.conforms(kernel.table(), protected, 4096) == [] and forwarded(LISTED, TARGET), 'upgraded table')
    tests.append('UPGRADE_FROM_VERSION_1')

    # Coexistence: IP intelligence (-250) drops first, the scan table never sees the packet.
    batch = ipi.nft_batch({'incoming': [IOC_LISTED + '/32'], 'outgoing': [], 'c2_ports': []},
                          create=True, ttl=3600, protected=[PROTECTED])
    ipi.nft('--file', '-', payload=batch)
    kernel.set('scan_block', IOC_LISTED, 60)
    before = counters(kernel)
    require(not forwarded(IOC_LISTED, TARGET), 'IP intelligence still drops')
    require(counters(kernel) == before, 'scan table after the -250 DROP sees nothing', counters=counters(kernel))
    run('nft', 'delete', 'table', 'bridge', ipi.TABLE)
    tests.append('COEXISTS_WITH_IP_INTELLIGENCE')

    # Service end to end with the real kernel. The detector treats documentation ranges
    # as special sources; the ones used here are released for this run only.
    sd.SPECIAL = tuple(net for net in sd.SPECIAL if str(net) != '198.51.100.0/24')
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        eve = root / 'eve.json'
        eve.write_bytes(b'')
        config = sd.load_config({
            'schema': sd.SCHEMA, 'mode': 'enforce', 'bridge': 'public0', 'sensor_id': 'lab',
            'protected_networks': [PROTECTED], 'own_networks': [],
            'eve_file': str(eve), 'ioc_file': str(root / 'ioc.json'), 'state_directory': str(root),
            'metrics_file': str(root / 'cs_public0_scan.prom'), 'decision_log': str(root / 'events.jsonl'),
            'window_seconds': 600, 'min_pairs': 50, 'min_ports': 20, 'block_pairs': 120, 'block_techniques': 3,
            'ttl_seconds': [900, 3600, 21600], 'repeat_window_seconds': 86400, 'set_size': 4096,
            'max_decisions_per_minute': 60, 'whitelist': []})
        service = sd.Service(config, kernel=kernel)
        service.prepare()
        service.run(iterations=1)
        now = time.time()
        scanner, simple = '198.51.100.10', '198.51.100.11'
        rows = []
        for source, count in ((scanner, 150), (simple, 60)):
            for i in range(count):
                start = sd.iso(now - 60 + i * 0.1).replace('Z', '+0000')
                rows.append(json.dumps({'event_type': 'flow', 'proto': 'TCP', 'src_ip': source, 'src_port': 40000,
                                        'dest_ip': '203.0.113.%d' % (10 + i % 5), 'dest_port': 1000 + i,
                                        'flow': {'start': start}, 'tcp': {'tcp_flags_ts': '02', 'tcp_flags_tc': '14'}}))
        with open(eve, 'a', encoding='ascii') as f:
            f.write('\n'.join(rows) + '\n')
        service.run(iterations=2)
        service.follower.close()
        events = [json.loads(x) for x in (root / 'events.jsonl').read_text().splitlines()]
        require([(e['remote_ip'], e['action'], e['enforcement'], e['kernel']) for e in events]
                == [(scanner, 'record', 'none', 'added'), (scanner, 'block', 'drop_syn', 'added'),
                    (simple, 'record', 'none', 'added')], 'decision events', events=events)
        require(not forwarded(scanner, TARGET) and forwarded(simple, TARGET), 'only the intense scan is blocked')
        metrics = (root / 'cs_public0_scan.prom').read_text()
        require('198.51.100.' not in metrics and 'cs_public0_scan_kernel_table_conforms 1' in metrics
                and 'cs_public0_scan_enforcing 1' in metrics, 'metrics')
        restarted = sd.Service(config, kernel=kernel)
        require(restarted.prepare() == 'kept' and set(restarted.det.active) == {IOC_LISTED, scanner},
                'restart restores blocks from the kernel')
        require(not forwarded(scanner, TARGET), 'block survives a restart')
        path = root / 'config.json'
        path.write_text(json.dumps(config))
        os.chmod(path, 0o600)
        require(sd.main(['verify', '--config', str(path)]) == 0, 'verify accepts the enforcing table')
        require(sd.main(['unblock', '--config', str(path), '--address', scanner]) == 0, 'unblock')
        require(forwarded(scanner, TARGET), 'unblocked source forwarded')
        path.write_text(json.dumps({**config, 'mode': 'observe'}))
        require(sd.main(['verify', '--config', str(path)]) == 1, 'verify reports a mode mismatch')
    tests += ['SERVICE_BLOCKS_INTENSE_SCAN_ONLY', 'SERVICE_RESTART_RECOVERY', 'CLI_VERIFY_UNBLOCK']

    # Foreign table refused; withdraw removes only the own table.
    require(kernel.withdraw() == 'deleted' and kernel.table() is None, 'withdraw')
    require(forwarded(LISTED, TARGET) and forwarded(IOC_LISTED, TARGET), 'forwarding after withdraw')
    run('nft', 'add', 'table', 'bridge', sd.TABLE, '{ comment "foreign-owner"; }')
    for action in (lambda: kernel.ensure(protected, 4096), kernel.withdraw):
        try:
            action()
        except ValueError:
            continue
        raise RuntimeError('foreign table accepted')
    run('nft', 'delete', 'table', 'bridge', sd.TABLE)
    tests += ['WITHDRAW', 'FOREIGN_TABLE_REFUSED']

    print(json.dumps({'status': 'PASS_ISOLATED_ONLY', 'kernel': os.uname().release,
                      'nft': run('nft', '--version').strip(), 'tests': tests}))
    return 0


if __name__ == '__main__':
    sys.exit(main())
