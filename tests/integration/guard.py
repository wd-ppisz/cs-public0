"""Root-only kernel lab for the traffic guard (ADR-054), observe and enforce.

Runs inside an empty private network namespace (refuses the host namespace): a
bridge named like the sensor bridge and four hosts with a real TCP stack in their
own namespaces (attacker, client, attacked address, neighbour). The attacker sends
raw frames with spoofed sources. Checks that observe never changes forwarding,
that enforce limits only the attacked address, that the neighbour and existing
connections keep working, the limit per source, an exempt address and port, UDP,
ICMP and fragments, frames copied to every port, a full source set, a foreign table, a changed
table and the withdrawal. This is a test of behaviour, not of performance.
Exit 77 = prerequisites unavailable (not a pass).

Usage: sudo unshare --net python3 -B tests/integration/guard.py
       (on a sensor: systemd-run --wait --pipe --property=PrivateNetwork=yes ...)
"""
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
import traffic_guard as tg  # noqa: E402

NETWORK = '203.0.113.0/24'
VICTIM, NEIGHBOUR, CLIENT = '203.0.113.10', '203.0.113.11', '198.51.100.20'
HOSTS = {'attacker': '198.51.100.66', 'client': CLIENT, 'victim': VICTIM, 'neighbour': NEIGHBOUR}

SERVER = '''
import socket, threading
s = socket.create_server(("0.0.0.0", 443), backlog=4096)
def serve(c):
    with c:
        while (d := c.recv(4096)):
            c.sendall(d)
print("ready", flush=True)
while True:
    threading.Thread(target=serve, args=(s.accept()[0],), daemon=True).start()
'''
# One long connection to the victim and new connections to both addresses during the flood.
CLIENT_CODE = '''
import json, socket, sys, time
victim, neighbour, seconds = sys.argv[1], sys.argv[2], float(sys.argv[3])
long = socket.create_connection((victim, 443), 5); long.settimeout(5)
print("ready", flush=True); sys.stdin.readline()
ok = {victim: [0, 0], neighbour: [0, 0]}; echoes = 0; end = time.time() + seconds
while time.time() < end:
    long.sendall(b"x" * 1000); got = 0
    while got < 1000:
        got += len(long.recv(4096))
    echoes += 1
    for a in ok:
        ok[a][1] += 1
        try:
            with socket.create_connection((a, 443), 0.2):
                ok[a][0] += 1
        except OSError:
            pass
    time.sleep(0.02)
print(json.dumps({"long": echoes, "victim": ok[victim], "neighbour": ok[neighbour]}))
'''


def run(*args):
    r = subprocess.run(args, capture_output=True, text=True, timeout=30)
    if r.returncode:
        raise RuntimeError(' '.join(args[:6]) + ': ' + r.stderr[:500])
    return r.stdout


def require(condition, message, **details):
    if not condition:
        raise RuntimeError(message + (' ' + json.dumps(details, default=str) if details else ''))


def checksum(raw):
    total = sum(struct.unpack(f'!{len(raw) // 2}H', raw))
    while total >> 16:
        total = (total & 65535) + (total >> 16)
    return ~total & 65535


def packet(source, destination, protocol=6, flags=2, fragment=0, port=443):
    src, dst = socket.inet_aton(source), socket.inet_aton(destination)
    if protocol == 6:
        body = struct.pack('!HHIIBBHHH', 40000, port, 1, 0, 0x50, flags, 8192, 0, 0)
        value = checksum(src + dst + struct.pack('!BBH', 0, 6, len(body)) + body)
        body = body[:16] + struct.pack('!H', value) + body[18:]
    else:
        body = struct.pack('!HHHH', 40000, 9, 28, 0) + b'x' * 20
    header = struct.pack('!BBHHHBBH4s4s', 0x45, 0, 20 + len(body), 1, fragment, 64, protocol, 0, src, dst)
    return header[:10] + struct.pack('!H', checksum(header)) + header[12:] + body


class Lab:
    def __init__(self):
        self.processes = []
        self.pid = {}
        self.elapsed = 0
        run('ip', 'link', 'add', 'public0', 'type', 'bridge')
        run('ip', 'link', 'set', 'public0', 'up')
        for n, (name, address) in enumerate(HOSTS.items()):
            holder = subprocess.Popen(['unshare', '--net', 'sleep', '600'])
            self.processes.append(holder)
            own = Path('/proc/self/ns/net').stat().st_ino
            for _ in range(100):
                if Path(f'/proc/{holder.pid}/ns/net').stat().st_ino != own:
                    break
                time.sleep(0.02)
            self.pid[name] = holder.pid
            run('ip', 'link', 'add', f'lab{n}', 'type', 'veth', 'peer', 'name', f'peer{n}')
            run('ip', 'link', 'set', f'lab{n}', 'master', 'public0', 'up')
            run('ip', 'link', 'set', f'peer{n}', 'netns', str(holder.pid))
            self.inside(name, 'ip', 'link', 'set', f'peer{n}', 'name', 'eth0', 'up')
            self.inside(name, 'ip', 'link', 'set', 'lo', 'up')
            self.inside(name, 'ip', 'address', 'add', address + '/32', 'dev', 'eth0')
            self.inside(name, 'ip', 'route', 'add', 'default', 'dev', 'eth0')
        self.mac = json.loads(self.inside('victim', 'ip', '-j', 'link', 'show', 'eth0'))[0]['address']
        for name in ('victim', 'neighbour'):
            self.python(name, SERVER).stdout.readline()

    def inside(self, name, *args):
        return run('nsenter', f'--net=/proc/{self.pid[name]}/ns/net', *args)

    def python(self, name, code, *args):
        p = subprocess.Popen(['nsenter', f'--net=/proc/{self.pid[name]}/ns/net', sys.executable, '-c', code, *args],
                             stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True)
        self.processes.append(p)
        return p

    def send(self, packets, rate, count, mac=None):
        """Paced raw frames from the attacker; `elapsed` keeps the real sending time."""
        head = bytes.fromhex((mac or self.mac).replace(':', '')) + bytes.fromhex('020000000001') + b'\x08\x00'
        frames = [head + x for x in packets]
        with open('/proc/self/ns/net') as home, open(f'/proc/{self.pid["attacker"]}/ns/net') as there:
            libc_setns(there.fileno())
            try:
                sender = socket.socket(socket.AF_PACKET, socket.SOCK_RAW)
                sender.bind(('eth0', 0))
            finally:
                libc_setns(home.fileno())
        begin = time.monotonic()
        with sender:
            for n in range(count):
                sender.send(frames[n % len(frames)])
                if n % 50 == 49:
                    time.sleep(max(0.0, begin + (n + 1) / rate - time.monotonic()))
        self.elapsed = time.monotonic() - begin

    def traffic(self, packets, rate, seconds):
        """Flood the victim while a real client works; returns the client result."""
        client = self.python('client', CLIENT_CODE, VICTIM, NEIGHBOUR, str(seconds - 0.5))
        require(client.stdout.readline().strip() == 'ready', 'client did not connect')
        client.stdin.write('go\n')
        client.stdin.flush()
        self.send(packets, rate, int(rate * seconds))
        return json.loads(client.communicate(timeout=30)[0])

    def close(self):
        for p in self.processes:
            p.kill()
            p.wait()


def libc_setns(fd):
    import ctypes
    if ctypes.CDLL(None, use_errno=True).setns(fd, 0x40000000):
        raise OSError(ctypes.get_errno(), 'setns failed')


def main():
    if os.geteuid() != 0 or Path('/proc/self/ns/net').stat().st_ino == Path('/proc/1/ns/net').stat().st_ino:
        print('root in a separate network namespace required', file=sys.stderr)
        return 77
    if not all(shutil.which(x) for x in ('nft', 'ip', 'unshare', 'nsenter')):
        print('nft, ip, unshare and nsenter are required', file=sys.stderr)
        return 77
    if {x['ifname'] for x in json.loads(run('ip', '-j', 'link', 'show'))} != {'lo'}:
        print('the namespace must be empty', file=sys.stderr)
        return 77
    if subprocess.run(['nft', '--check', 'add', 'table', 'bridge', 'cs_public0_guard_probe'],
                      capture_output=True).returncode:
        print('nf_tables bridge family unavailable', file=sys.stderr)
        return 77
    lab = Lab()
    try:
        with tempfile.TemporaryDirectory() as tmp:
            tests = scenario(lab, Path(tmp))
    finally:
        lab.close()
    print(json.dumps({'status': 'PASS_ISOLATED_ONLY', 'kernel': os.uname().release,
                      'nft': run('nft', '--version').strip(), 'tests': tests}))
    return 0


def scenario(lab, root):
    tests = []
    rates = {'tcp_source': 300, 'tcp_new': 1000, 'udp': 500, 'icmp': 100, 'fragment': 100}
    raw = {'schema': tg.SCHEMA, 'mode': 'observe', 'bridge': 'public0', 'sensor_id': 'lab',
           'protected_networks': [NETWORK], 'state_directory': str(root),
           'metrics_file': str(root / 'cs_public0_guard.prom'), 'event_log': str(root / 'events.jsonl'),
           'sample_seconds': 1, 'quiet_seconds': 30, 'source_set_size': 65536,
           'limits': {k: {'rate': v, 'burst': v} for k, v in rates.items()}}
    observe = tg.Kernel(tg.load_config(raw))
    enforce = tg.Kernel(tg.load_config({**raw, 'mode': 'enforce'}))
    # As many sources as packets: no source comes near its own limit.
    spoofed = [packet(f'100.{64 + n // 65536}.{n // 256 % 256}.{n % 256}', VICTIM) for n in range(20000)]

    require(observe.ensure() == 'created' and observe.conforms(), 'create')
    require(observe.ensure() == 'kept', 'idempotent ensure')
    require(not enforce.conforms(), 'the mode is part of the contract')
    tests.append('TABLE_CREATED_EXACT')

    result = lab.traffic(spoofed, 4000, 4)
    seen, over = counted(observe, 'seen_tcp_new'), counted(observe, 'over_tcp_new')
    require(seen[VICTIM][0] >= 16000, 'observe counts every packet', seen=seen)
    # The bucket refills while the sender works, so the real sending time counts.
    expected = 16000 - 1000 - 1000 * lab.elapsed
    require(abs(over[VICTIM][0] - expected) <= 1000 and NEIGHBOUR not in over, 'observe counts the excess', over=over,
            expected=expected)
    require(observe.excess()['tcp_source'] == 0, 'no single source above its limit')
    require(result['neighbour'][0] == result['neighbour'][1] > 20 and result['long'] > 20, 'observe', result=result)
    got = delivered(lab, spoofed[:3000], 3000)
    require(got == 3000, 'observe never drops', delivered=got)
    tests += ['OBSERVE_COUNTS_EXCESS', 'OBSERVE_NEVER_DROPS']

    require(enforce.ensure() == 'replaced' and enforce.conforms() and not observe.conforms(), 'mode change')
    tests.append('MODE_CHANGE_ATOMIC')
    result = lab.traffic(spoofed, 4000, 4)
    print(json.dumps({'enforce_flood': result}), file=sys.stderr)
    require(result['neighbour'][0] == result['neighbour'][1] > 20, 'the neighbour must not notice', result=result)
    require(result['long'] > 20, 'the existing connection must work', result=result)
    require(counted(enforce, 'over_tcp_new').keys() == {VICTIM}, 'only the attacked address is limited')
    tests += ['NEIGHBOUR_UNAFFECTED', 'EXISTING_CONNECTION_UNAFFECTED']

    time.sleep(2.5)
    got = delivered(lab, spoofed[:6000], 3000)
    expected = min(6000, 1000 + 1000 * lab.elapsed)
    require(abs(got - expected) <= 300, 'enforce passes the rate and the burst', delivered=got, expected=expected)
    tests.append('ENFORCE_DROPS_EXCESS_ONLY')

    # One loud source: its excess is cut before it uses up the budget of the address.
    time.sleep(2.5)
    before = counted(enforce, 'over_tcp_new')[VICTIM][0]
    result = lab.traffic([packet('198.51.100.66', VICTIM)], 1200, 4)
    require(enforce.excess()['tcp_source'] >= 2500, 'limit per source', excess=enforce.excess())
    require(counted(enforce, 'over_tcp_new')[VICTIM][0] == before, 'budget of the address left for others')
    require(result['victim'][0] == result['victim'][1] > 20, 'clients still reach the attacked address', result=result)
    require(enforce.sources('tcp_source', VICTIM) == {'sources': 1, 'examples': ['198.51.100.66']}, 'offender named')
    tests += ['SOURCE_LIMIT_KEEPS_ADDRESS_REACHABLE', 'OFFENDER_NAMED']

    for name, sample in (('udp', packet(CLIENT, VICTIM, 17)), ('icmp', packet(CLIENT, VICTIM, 1)),
                         ('fragment', packet(CLIENT, VICTIM, 17, fragment=0x2000))):
        count = rates[name] * 4
        got = delivered(lab, [sample] * count, count)  # one second at four times the rate
        expected = min(count, rates[name] * (1 + lab.elapsed))
        require(abs(got - expected) <= rates[name] * 0.4, name + ' limit', delivered=got, expected=expected)
        require(counted(enforce, 'seen_' + name)[VICTIM][0] == count, name + ' counted')
    tests.append('UDP_ICMP_FRAGMENT_LIMITS')
    others = [packet(CLIENT, VICTIM, flags=x) for x in (16, 18, 24, 4, 17)]
    got = delivered(lab, others * 600, 3000)
    require(got == 3000, 'other TCP packets are never limited', delivered=got)
    got = delivered(lab, [packet(VICTIM, CLIENT)] * 3000, 3000)
    require(got == 3000, 'outbound traffic is never limited', delivered=got)
    tests += ['OTHER_TCP_UNLIMITED', 'OUTBOUND_UNLIMITED']

    # An exempt address and port: above both limits nothing is excess, and the limits still work
    # for another port of that address and for another address.
    exempt = {'tcp_limit_exempt': [{'address': VICTIM, 'port': 443}]}
    loud = [packet('198.51.100.99', VICTIM)] * 4000  # nobody has this source, as below
    for mode in ('observe', 'enforce'):
        kernel = tg.Kernel(tg.load_config({**raw, **exempt, 'mode': mode}))
        require(kernel.ensure() == 'replaced' and kernel.conforms() and kernel.ensure() == 'kept', 'exempt table')
        for sample in (loud, spoofed[:6000]):
            got = delivered(lab, sample, 4000)
            require(got == len(sample), 'exempt connections are never dropped', mode=mode, delivered=got)
        require(not any(kernel.excess().values()) and not kernel.pairs('limit_tcp_source'), 'exempt: no excess',
                excess=kernel.excess())
        require(counted(kernel, 'seen_tcp_new')[VICTIM][0] == 10000, 'exempt connections are still counted')
        delivered(lab, [packet('198.51.100.99', VICTIM, port=22)] * 2000, 4000)
        require(kernel.excess()['tcp_source'] >= 1000, 'another port keeps the limit per source')
        delivered(lab, [packet('198.51.100.99', NEIGHBOUR)] * 2000, 4000)
        many = [packet(f'100.{64 + n // 65536}.{n // 256 % 256}.{n % 256}', NEIGHBOUR) for n in range(6000)]
        delivered(lab, many, 4000)
        for limit in ('tcp_source', 'tcp_new'):
            require(counted(kernel, 'over_' + limit)[NEIGHBOUR][0] >= 1000, 'another address keeps ' + limit)
    tests += ['EXEMPT_NEVER_LIMITED', 'EXEMPT_IS_ONLY_THE_ADDRESS_AND_PORT']

    # Nobody has this MAC, so the bridge copies every frame to the three other ports. One source stays
    # below its limit and many sources below the limit of the address, although the copies do not.
    unknown, copies = '02:00:00:00:ff:ff', len(HOSTS) - 1
    single = [packet('198.51.100.99', VICTIM)]
    for mode in ('observe', 'enforce'):
        kernel = tg.Kernel(tg.load_config({**raw, 'mode': mode}))
        kernel.ensure()
        service = tg.Service(tg.load_config({**raw, 'mode': mode}), kernel=kernel)
        service.step()
        for sample, rate in ((single * 600, 200), (spoofed[:1500], 500)):
            got = delivered(lab, sample, rate, unknown)
            require(got == copies * len(sample), 'copies below the limit pass', mode=mode, delivered=got)
        service.step()
        service.write()
        require(not any(kernel.excess().values()), 'copies are not an excess', mode=mode, excess=kernel.excess())
        line = f'cs_public0_guard_packets_total{{class="tcp_new",dst="{VICTIM}"}} 2100\n'
        require(line in (root / 'cs_public0_guard.prom').read_text(), 'every packet is counted once')
        # A real excess is still found, and measured once.
        got = delivered(lab, single * 2400, 1200, unknown)
        passed = 300 * (1 + lab.elapsed)
        over = counted(kernel, 'over_tcp_source')[VICTIM][0]
        require(abs(over - (2400 - passed)) <= 120, 'excess of a copied flood', mode=mode, over=over, passed=passed)
        expected = copies * (2400 if mode == 'observe' else passed)
        require(abs(got - expected) <= (0 if mode == 'observe' else copies * 120), 'copied flood', mode=mode,
                delivered=got, expected=expected)
    tests += ['COPIED_FRAMES_COUNT_ONCE', 'COPIED_FLOOD_LIMITED']

    # A full source set must not stop anything by itself.
    small = tg.Kernel(tg.load_config({**raw, 'mode': 'enforce', 'source_set_size': 1024}))
    require(small.ensure() == 'replaced', 'smaller source set')
    got = delivered(lab, spoofed[:1900], 3000)
    require(1500 <= got <= 1900 and small.excess()['tcp_source'] == 0, 'full source set', delivered=got)
    require(len(small.pairs('limit_tcp_source')) <= 1024, 'source set bound')
    tests.append('FULL_SOURCE_SET_FAILS_OPEN')

    # A full set of named offenders is only lost evidence: the limit per source still drops.
    enforce.ensure()
    elements = ', '.join(f'100.127.{n // 256}.{n % 256} . {NEIGHBOUR}' for n in range(tg.OFFENDER_SIZE))
    run('nft', 'add', 'element', 'bridge', tg.TABLE, 'offenders', '{ ' + elements + ' }')
    # Nobody has this source: a real host would answer the SYN-ACK and its RST would be counted.
    got = delivered(lab, [packet('198.51.100.99', VICTIM)] * 900, 3000)
    expected = 300 * (1 + lab.elapsed)
    require(abs(got - expected) <= 60 and len(enforce.pairs('offenders')) == tg.OFFENDER_SIZE, 'full offender set',
            delivered=got, expected=expected)
    tests.append('FULL_OFFENDER_SET_STILL_LIMITS')

    # The service: one start event with sources, metrics, reading stays cheap with a full source set.
    enforce.ensure()
    service = tg.Service(tg.load_config({**raw, 'mode': 'enforce'}), kernel=enforce)
    service.run(iterations=1)
    lab.send(spoofed, 5000, 20000)
    begin = time.monotonic()
    service.step()  # reads the counters and the sources of the new excess, writes the event
    elapsed = time.monotonic() - begin
    service.write()
    events = [json.loads(x) for x in (root / 'events.jsonl').read_text().splitlines()]
    require([(e['event'], e['limit'], e['dst_ip']) for e in events] == [('start', 'tcp_new', VICTIM)], 'event',
            events=events)
    require(events[0]['sources'] > 15000 and len(events[0]['examples']) == tg.MAX_EXAMPLES, 'sources', events=events)
    metrics = (root / 'cs_public0_guard.prom').read_text()
    for text in ('cs_public0_guard_kernel_table_conforms 1', 'cs_public0_guard_enforcing 1',
                 'cs_public0_guard_kernel_errors_total 0', f'last_excess_timestamp_seconds{{limit="tcp_new",dst="{VICTIM}"}}'):
        require(text in metrics, 'metric ' + text)
    require('100.64.' not in metrics, 'no foreign address in the metrics')
    print(json.dumps({'step_seconds': round(elapsed, 3), 'event': events[0]}), file=sys.stderr)
    tests += ['SERVICE_EVENT_WITH_SOURCES', 'SERVICE_METRICS']

    # Drift is reported and repaired; a foreign table is refused.
    run('nft', 'insert', 'rule', 'bridge', tg.TABLE, 'class_udp', 'drop')
    require(not enforce.conforms() and enforce.ensure() == 'replaced' and enforce.conforms(), 'changed table')
    require(enforce.withdraw() == 'deleted' and enforce.table() is None, 'withdraw')
    require(tg.TABLE not in run('nft', 'list', 'ruleset'), 'nothing left')
    got = delivered(lab, spoofed[:6000], 3000)
    require(got == 6000, 'full forwarding after the withdrawal', delivered=got)
    tests += ['DRIFT_REPAIRED', 'WITHDRAW_REMOVES_EVERYTHING']
    run('nft', 'add', 'table', 'bridge', tg.TABLE, '{ comment "foreign-owner"; }')
    for action in (enforce.ensure, enforce.withdraw):
        try:
            action()
        except ValueError:
            continue
        raise RuntimeError('foreign table accepted')
    run('nft', 'delete', 'table', 'bridge', tg.TABLE)
    tests.append('FOREIGN_TABLE_REFUSED')
    return tests


def counted(kernel, name):
    """{address: (packets, bytes)} at the busiest output port."""
    rows = {}
    for (dst, _), row in kernel.counted(name).items():
        rows[dst] = max(row, rows.get(dst, (0, 0)))
    return rows


def delivered(lab, packets, rate, mac=None):
    """How many of the packets leave the bridge, by a counter in a separate later table."""
    run('nft', 'add', 'table', 'bridge', 'lab_after')
    try:
        run('nft', 'add', 'chain', 'bridge', 'lab_after', 'c', '{ type filter hook forward priority -200; }')
        # Only the test packets: the attacker's kernel sends IPv6 discovery on its own.
        run('nft', 'add', 'rule', 'bridge', 'lab_after', 'c', 'iifname', 'lab0', 'ether', 'type', 'ip', 'counter')
        run('nft', 'add', 'rule', 'bridge', 'lab_after', 'c', 'iifname', 'lab0', 'ether', 'type', '!=', 'ip', 'counter')
        lab.send(packets, rate, len(packets), mac)
        time.sleep(0.1)
        rows = json.loads(run('nft', '-j', 'list', 'table', 'bridge', 'lab_after'))['nftables']
        count, other = (e['counter']['packets'] for x in rows if 'rule' in x for e in x['rule']['expr'] if 'counter' in e)
        if other:
            print(json.dumps({'other_frames': other}), file=sys.stderr)
        return count
    finally:
        run('nft', 'delete', 'table', 'bridge', 'lab_after')


if __name__ == '__main__':
    sys.exit(main())
