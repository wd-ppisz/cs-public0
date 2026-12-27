#!/usr/bin/env python3
"""Per-destination traffic guard for the public bridge (ADR-054).

An own nft table counts inbound IPv4 traffic per protected address and applies
rate limits (token buckets) per address: new TCP connections, UDP, ICMP and
fragments, plus new TCP connections from one source to one address. The kernel
does the limiting; this service only reads the counters, writes metrics and one
event at the start and the end of every excess.

mode=observe has no verdict other than accept. mode=enforce drops only the
packets above a limit: sources are never banned and TCP packets of existing
connections are never limited. A limit set to null is measured, not applied. New TCP
connections to an address and port in tcp_limit_exempt are measured, never limited.

The bridge copies a frame with an unknown destination MAC to every port and each copy
passes the chain. Counters and buckets are therefore kept per address and output port:
every copy meets its own bucket, and the busiest port gives the number of packets.

Bounded by construction: state per destination is limited by the size of the
protected networks and PORTS, state per source by a fixed set size with a timeout. When
the source set is full, the limit of the destination still works.
"""
import argparse
import hashlib
import ipaddress
import json
import os
import pathlib
import re
import signal
import subprocess
import sys
import time

SCHEMA = 'cs-public0-guard-v1'
EVENT_SCHEMA = 'cs-public0-guard-event-v1'
VERSION = '3'
TABLE = 'cs_public0_guard'
OWNER = 'cs-public0-guard-v1'
CHAIN = 'public0_forward'
# After the drops of the IP lists (-250) and of the scan detector (-245), so already
# rejected packets do not use the budget of the attacked address; before the queue (-240).
PRIORITY = -242
CLASSES = ('all', 'tcp_new', 'udp', 'icmp', 'fragment')
# Every limit applies to the packets of one class; tcp_source is checked before tcp_new.
LIMITS = {'tcp_source': 'tcp_new', 'tcp_new': 'tcp_new', 'udp': 'udp', 'icmp': 'icmp', 'fragment': 'fragment'}
SOURCE_TIMEOUT = 10
# Output ports per address that fit in a set; an idle counter of a removed port expires.
PORTS = 64
SEEN_TIMEOUT = 3600
OFFENDER_TIMEOUT = 60
OFFENDER_SIZE = 1024
MAX_ADDRESSES = 4096
MAX_EXEMPT = 64
MAX_EVENT_LOG = 8 * 1024 * 1024
MAX_EXAMPLES = 10
PEAK_WINDOW = 60
METRICS_SECONDS = 15
VERIFY_SECONDS = 60
# Reading the source set can take a second during a spoofed flood.
SOURCES_SECONDS = 60
NAME = re.compile(r'[A-Za-z0-9_.-]{1,15}\Z')
CONFIG_KEYS = {'schema', 'mode', 'bridge', 'sensor_id', 'protected_networks', 'state_directory', 'metrics_file',
               'event_log', 'sample_seconds', 'quiet_seconds', 'source_set_size', 'limits'}
OPTIONAL_KEYS = {'tcp_limit_exempt'}


def require(value, message):
    if not value:
        raise ValueError(message)


def integer(value, low, high):
    return type(value) is int and low <= value <= high


def absolute(value):
    return isinstance(value, str) and value.startswith('/') and '..' not in value.split('/') and value.isprintable()


def load_config(raw):
    require(isinstance(raw, dict) and set(raw) - OPTIONAL_KEYS == CONFIG_KEYS,
            'configuration keys do not match the contract')
    require(raw['schema'] == SCHEMA, 'unsupported schema')
    require(raw['mode'] in ('observe', 'enforce'), 'mode must be observe or enforce')
    for key in ('bridge', 'sensor_id'):
        require(isinstance(raw[key], str) and NAME.match(raw[key]), key + ' is invalid')
    values = raw['protected_networks']
    require(isinstance(values, list) and 1 <= len(values) <= 64, 'protected_networks must be a list of 1-64 networks')
    networks = [ipaddress.ip_network(x) for x in values]  # strict: host bits are an error
    require(all(x.version == 4 for x in networks), 'only IPv4 networks are supported')
    networks = tuple(ipaddress.collapse_addresses(networks))
    require(sum(x.num_addresses for x in networks) <= MAX_ADDRESSES, 'too many protected addresses')
    for key in ('state_directory', 'metrics_file', 'event_log'):
        require(absolute(raw[key]), key + ' must be an absolute path')
    require(integer(raw['sample_seconds'], 1, 10), 'sample_seconds out of range')
    require(integer(raw['quiet_seconds'], 30, 3600), 'quiet_seconds out of range')
    require(integer(raw['source_set_size'], 1024, 262144), 'source_set_size out of range')
    limits = raw['limits']
    require(isinstance(limits, dict) and set(limits) == set(LIMITS), 'limits must name every limit')
    for name, limit in limits.items():
        if limit is None:
            continue
        require(isinstance(limit, dict) and set(limit) == {'rate', 'burst'}, name + ': rate and burst are required')
        require(integer(limit['rate'], 10, 10000000) and integer(limit['burst'], 1, 10000000), name + ' out of range')
        # A smaller burst would cut ordinary traffic that arrives in clumps.
        require(limit['burst'] >= limit['rate'], name + ': burst must be at least one second of the rate')
    exempt = raw.get('tcp_limit_exempt', [])
    require(isinstance(exempt, list) and len(exempt) <= MAX_EXEMPT, 'tcp_limit_exempt must be a list')
    pairs = set()
    for row in exempt:
        require(isinstance(row, dict) and set(row) == {'address', 'port'},
                'tcp_limit_exempt: address and port are required')
        require(isinstance(row['address'], str) and integer(row['port'], 1, 65535), 'tcp_limit_exempt is invalid')
        address = ipaddress.ip_address(row['address'])
        # An address outside the protected networks is a mistake: it has no limit to be exempt from.
        require(any(address in x for x in networks), 'tcp_limit_exempt: the address is not protected')
        pairs.add((address, row['port']))
    require(len(pairs) == len(exempt), 'tcp_limit_exempt has duplicates')
    return {**raw, 'protected_networks': networks, 'tcp_limit_exempt': sorted(pairs)}


def ruleset(config):
    """The whole table as one nft batch body (without the replacement prologue)."""
    size = sum(x.num_addresses for x in config['protected_networks']) * PORTS
    key = 'type ipv4_addr . ifname'
    verdict = 'drop' if config['mode'] == 'enforce' else 'accept'
    limits = {k: v for k, v in config['limits'].items() if v}
    lines = [f'table bridge {TABLE} {{', f'  comment "{OWNER}"']
    for name in CLASSES:
        lines.append(f'  set seen_{name} {{ {key}; size {size}; flags dynamic,timeout; timeout {SEEN_TIMEOUT}s; '
                     f'counter; }}')
    for name in LIMITS:
        lines.append(f'  counter excess_{name} {{ }}')
        # No timeout: this set is read only after a change, so an expired counter would go unnoticed.
        lines.append(f'  set over_{name} {{ {key}; size {size}; flags dynamic; counter; }}')
        if name != 'tcp_source':
            # A bucket may expire only after it had the time to refill.
            refill = -(-limits[name]['burst'] // limits[name]['rate']) if name in limits else 0
            lines.append(f'  set limit_{name} {{ {key}; size {size}; flags dynamic,timeout; '
                         f'timeout {max(SOURCE_TIMEOUT, refill)}s; }}')
    # No counter per source: counters are per CPU and would cost far more memory than the bucket.
    lines += [f'  set limit_tcp_source {{ type ipv4_addr . ipv4_addr . ifname; size {config["source_set_size"]}; '
              f'flags dynamic,timeout; timeout {SOURCE_TIMEOUT}s; }}',
              f'  set offenders {{ type ipv4_addr . ipv4_addr; size {OFFENDER_SIZE}; flags dynamic,timeout; '
              f'timeout {OFFENDER_TIMEOUT}s; }}']
    # A set that cannot take another element ends its rule: the verdict stands on its own, so
    # evidence that no longer fits never turns a limit off.
    for limit in limits:
        lines += [f'  chain excess_of_{limit} {{', f'    counter name excess_{limit}',
                  f'    add @over_{limit} {{ ip daddr . oifname counter }}']
        if limit == 'tcp_source':
            lines.append('    update @offenders { ip saddr . ip daddr }')
        # accept ends only this chain: later tables still see the packet. In observe it keeps
        # the order of enforce, where a dropped packet never reaches the next limit.
        lines += [f'    {verdict}', '  }']
    for name in CLASSES[1:]:
        lines += [f'  chain class_{name} {{', f'    update @seen_{name} {{ ip daddr . oifname counter }}']
        if name == 'tcp_new' and config['tcp_limit_exempt']:
            # Before both TCP limits, so exempt connections neither use a budget nor fill the source set.
            pairs = ', '.join(f'{address} . {port}' for address, port in config['tcp_limit_exempt'])
            lines.append(f'    ip daddr . tcp dport {{ {pairs} }} accept')
        for limit in (x for x in LIMITS if LIMITS[x] == name and x in limits):
            bucket = f'limit rate over {limits[limit]["rate"]}/second burst {limits[limit]["burst"]} packets'
            if limit == 'tcp_source':
                match = f'update @limit_tcp_source {{ ip saddr . ip daddr . oifname {bucket} }}'
            else:
                match = f'update @limit_{limit} {{ ip daddr . oifname {bucket} }}'
            lines.append(f'    {match} goto excess_of_{limit}')
        lines.append('  }')
    networks = ', '.join(str(x) for x in config['protected_networks'])
    lines += [f'  chain {CHAIN} {{', f'    type filter hook forward priority {PRIORITY}; policy accept;',
              f'    meta ibrname != "{config["bridge"]}" accept', f'    meta obrname != "{config["bridge"]}" accept',
              '    ether type != ip accept', f'    ip daddr != {{ {networks} }} accept',
              '    update @seen_all { ip daddr . oifname counter }',
              '    ip frag-off & 0x3fff != 0 goto class_fragment',
              '    ip protocol vmap { 1 : goto class_icmp, 17 : goto class_udp }',
              '    tcp flags & (fin | syn | rst | ack) == syn goto class_tcp_new', '  }', '}']
    return '\n'.join(lines) + '\n'


def normalized(rows):
    """Structure of a listed table without handles, counter values and elements."""
    def clean(value):
        if isinstance(value, dict):
            return {k: clean(v) for k, v in value.items() if k not in ('handle', 'packets', 'bytes', 'elem_count')}
        return [clean(x) for x in value] if isinstance(value, list) else value

    kept = [clean(x) for x in rows if 'metainfo' not in x]
    return hashlib.sha256(json.dumps(kept, sort_keys=True).encode()).hexdigest()


class Kernel:
    """The own nft table. Never touches a table with another owner."""

    def __init__(self, config, runner=None):
        self.config = config
        self.rules = ruleset(config)
        self.digest = hashlib.sha256(self.rules.encode()).hexdigest()
        self.record = pathlib.Path(config['state_directory']) / 'table.json'
        self.runner = runner or self._run

    @staticmethod
    def _run(args, payload=None):
        return subprocess.run(['nft', *args], input=payload, capture_output=True, timeout=30)

    def nft(self, *args, payload=None):
        result = self.runner(args, payload)
        require(result.returncode == 0, 'nft operation failed: ' + result.stderr.decode(errors='replace')[:300])
        return result.stdout

    def table(self):
        """Rows of the own table without elements, or None when it is absent."""
        tables = json.loads(self.nft('-j', 'list', 'tables'))['nftables']
        if not any(x.get('table', {}).get('family') == 'bridge' and x['table'].get('name') == TABLE for x in tables):
            return None
        rows = json.loads(self.nft('-j', '--terse', 'list', 'table', 'bridge', TABLE))['nftables']
        require([x['table'].get('comment') for x in rows if 'table' in x] == [OWNER],
                TABLE + ' exists with a foreign owner')
        return rows

    def conforms(self, rows=None):
        """The table is the one loaded from this configuration and nobody changed it."""
        rows = self.table() if rows is None else rows
        if rows is None:
            return False
        try:
            saved = json.loads(self.record.read_text(encoding='ascii'))
        except (OSError, ValueError):
            return False
        return isinstance(saved, dict) and saved == {'rules': self.digest, 'table': normalized(rows)}

    def ensure(self):
        rows = self.table()
        if rows is not None and self.conforms(rows):
            return 'kept'
        batch = (f'add table bridge {TABLE}\ndelete table bridge {TABLE}\n' + self.rules).encode()
        self.nft('--check', '-f', '-', payload=batch)
        self.nft('-f', '-', payload=batch)
        atomic(self.record, json.dumps({'rules': self.digest, 'table': normalized(self.table())}).encode(), 0o600)
        return 'created' if rows is None else 'replaced'

    def withdraw(self):
        if self.table() is None:
            return 'absent'
        self.nft('delete', 'table', 'bridge', TABLE)
        return 'deleted'

    def _set(self, name):
        for row in json.loads(self.nft('-j', 'list', 'set', 'bridge', TABLE, name))['nftables']:
            if 'set' in row:
                return row['set'].get('elem', [])
        raise ValueError('set is missing: ' + name)

    def counted(self, name):
        """{(address, output port): (packets, bytes)} of a per-destination set."""
        return {tuple(x['elem']['val']['concat']): (x['elem']['counter']['packets'], x['elem']['counter']['bytes'])
                for x in self._set(name)}

    def pairs(self, name):
        """[(source, destination)] of a per-source set."""
        return [tuple((x['elem']['val'] if 'elem' in x else x)['concat'][:2]) for x in self._set(name)]

    def excess(self):
        rows = json.loads(self.nft('-j', 'list', 'counters', 'table', 'bridge', TABLE))['nftables']
        return {x['counter']['name'].removeprefix('excess_'): x['counter']['packets'] for x in rows if 'counter' in x}

    def sources(self, limit, dst):
        """Who sends the excess: only sources over their own limit, or all recent ones."""
        if not self.config['limits']['tcp_source']:
            return {}  # without the limit per source nobody records sources
        found = sorted({s for s, d in self.pairs('offenders' if limit == 'tcp_source' else 'limit_tcp_source')
                        if d == dst})
        return {'sources': len(found), 'examples': found[:MAX_EXAMPLES]}


def atomic(path, raw, mode=0o644):
    path = pathlib.Path(path)
    temporary = path.with_name(f'.{path.name}.{os.getpid()}.tmp')
    try:
        with open(os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, mode), 'wb') as f:
            f.write(raw)
            os.fchmod(f.fileno(), mode)
        os.replace(temporary, path)
    finally:
        temporary.unlink(missing_ok=True)


def iso(value):
    return time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime(value))


def append_event(path, row):
    path = pathlib.Path(path)
    try:
        if path.stat().st_size >= MAX_EVENT_LOG:
            os.replace(path, path.with_name(path.name + '.1'))
    except FileNotFoundError:
        pass
    with open(os.open(path, os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o640), 'ab') as f:
        f.write(json.dumps(row, sort_keys=True).encode() + b'\n')


def delta(new, old):
    return new - old if new >= old else new  # a replaced table or an expired counter starts from zero


class Totals:
    """Packets and bytes per address since the first read, from counters per address and port.

    Copies of one packet are counted at different ports, so between two reads the busiest port
    has seen every packet once. A sum would count the copies.
    """

    def __init__(self):
        self.before = None
        self.rows = {}

    def add(self, counters):
        grown = {}
        for key, new in counters.items():
            old = new if self.before is None else self.before.get(key, (0, 0))
            now, best = [delta(n, o) for n, o in zip(new, old)], grown.get(key[0], (0, 0))
            grown[key[0]] = (max(now[0], best[0]), max(now[1], best[1]))
        for dst, (packets, size) in grown.items():
            total = self.rows.get(dst, (0, 0))
            self.rows[dst] = (total[0] + packets, total[1] + size)
        self.before = counters
        return dict(self.rows)


class Meter:
    """Turns cumulative kernel counters into rates, peaks and excess episodes.

    `now` is the wall clock and only labels events and metrics; `tick` is monotonic and
    measures every interval, so a corrected clock does not change rates or episodes.
    """

    def __init__(self, quiet):
        self.quiet = quiet
        self.at = self.tick = None
        self.seen = {}
        self.over = {}
        self.peaks = {}
        self.last_excess = {}
        self.last_tick = {}
        self.active = {}
        self.episodes = dict.fromkeys(LIMITS, 0)

    def sample(self, seen, over, now, tick):
        """Returns [(kind, limit, address, episode)] for episodes that start or end."""
        # The first sample is only a baseline: older packets have no known time.
        first, elapsed = self.tick is None, 0 if self.tick is None else tick - self.tick
        changes = []
        if not first and elapsed > 0:
            for name, rows in seen.items():
                before = self.seen.get(name, {})
                for dst, (packets, _) in rows.items():
                    rate = delta(packets, before.get(dst, (0, 0))[0]) / elapsed
                    history = [x for x in self.peaks.get((name, dst), ()) if x[0] > tick - PEAK_WINDOW and x[1] > rate]
                    self.peaks[(name, dst)] = history + [(tick, rate)]
            for limit, rows in over.items():
                before = self.over.get(limit, {})
                for dst, (packets, _) in rows.items():
                    extra = delta(packets, before.get(dst, (0, 0))[0])
                    if not extra:
                        continue
                    key = (limit, dst)
                    self.last_excess[key], self.last_tick[key] = now, tick
                    rate = self.peaks[(LIMITS[limit], dst)][-1][1] if (LIMITS[limit], dst) in self.peaks else 0
                    if key not in self.active:
                        self.active[key] = {'started': now, 'excess': 0, 'peak': 0}
                        self.episodes[limit] += 1
                        changes.append(('start', limit, dst, self.active[key]))
                    self.active[key]['excess'] += extra
                    self.active[key]['peak'] = max(self.active[key]['peak'], round(rate))
        for key in [k for k in self.active if tick - self.last_tick[k] >= self.quiet]:
            changes.append(self.end(key))
        self.at, self.tick, self.seen, self.over = now, tick, seen, over
        return changes

    def end(self, key):
        return ('end', *key, {**self.active.pop(key), 'ended': self.last_excess[key]})

    def peak(self, name, dst):
        rows = [r for t, r in self.peaks.get((name, dst), ()) if t > self.tick - PEAK_WINDOW]
        return max(rows, default=0)


def metrics_text(service, now, *, up=True):
    p, meter, config = 'cs_public0_guard_', service.meter, service.config
    lines = []

    def out(name, kind, text, rows):
        lines.extend((f'# HELP {p}{name} {text}', f'# TYPE {p}{name} {kind}'))
        lines.extend(f'{p}{name}{labels} {value}' for labels, value in rows)

    def one(name, kind, text, value):
        out(name, kind, text, [('', value)])

    one('up', 'gauge', '1 while the service runs', int(up))
    out('info', 'gauge', 'Installed version', [(f'{{version="{VERSION}"}}', 1)])
    one('enforcing', 'gauge', '1 when packets above a limit are dropped', int(config['mode'] == 'enforce'))
    one('start_timestamp_seconds', 'gauge', 'Start of the process', round(service.started, 3))
    one('last_write_timestamp_seconds', 'gauge', 'Last write of this file', round(now, 3))
    one('last_sample_timestamp_seconds', 'gauge', 'Last complete read of the kernel counters', round(meter.at or 0, 3))
    one('kernel_table_conforms', 'gauge', '1 when the table is exactly the configured one', int(service.conforms))
    one('kernel_errors_total', 'counter', 'Failed reads of the kernel table', service.kernel_errors)
    one('event_errors_total', 'counter', 'Events that could not be written', service.event_errors)
    limits = [(k, v) for k, v in config['limits'].items() if v]
    out('limit_packets_per_second', 'gauge', 'Configured rate of an applied limit',
        [(f'{{limit="{k}"}}', v['rate']) for k, v in limits])
    out('episodes_total', 'counter', 'Excess episodes since the start of the process',
        [(f'{{limit="{k}"}}', meter.episodes[k]) for k, _ in limits])
    rows = [(name, dst, value) for name in CLASSES for dst, value in sorted(meter.seen.get(name, {}).items())]
    out('packets_total', 'counter', 'Inbound packets per protected address, before the limits',
        [(f'{{class="{n}",dst="{d}"}}', v[0]) for n, d, v in rows])
    out('bytes_total', 'counter', 'Inbound bytes per protected address, before the limits',
        [(f'{{class="{n}",dst="{d}"}}', v[1]) for n, d, v in rows])
    out('peak_packets_per_second', 'gauge', 'Highest rate between two samples in the last minute',
        [(f'{{class="{n}",dst="{d}"}}', round(meter.peak(n, d), 1)) for n, d, _ in rows])
    # Zero for every address with traffic: a series born with its first excess hides it from increase().
    out('excess_packets_total', 'counter', 'Packets above a limit (dropped only in enforce)',
        [(f'{{limit="{k}",dst="{d}"}}', meter.over.get(k, {}).get(d, (0, 0))[0])
         for k, _ in limits for d in sorted(meter.seen.get(LIMITS[k], {}))])
    out('last_excess_timestamp_seconds', 'gauge', 'Last packet above a limit seen by this process',
        [(f'{{limit="{k}",dst="{d}"}}', round(t, 3)) for (k, d), t in sorted(meter.last_excess.items())])
    return '\n'.join(lines) + '\n'


class Service:
    def __init__(self, config, *, kernel=None, clock=time.time, tick=time.monotonic):
        self.config = config
        self.kernel = kernel or Kernel(config)
        self.clock, self.tick = clock, tick
        self.meter = Meter(config['quiet_seconds'])
        self.started = clock()
        self.conforms = False
        self.kernel_errors = self.event_errors = 0
        self.totals = {}
        self.over = {}
        self.counts = {}
        self.sources_at = None
        self.stopping = False

    def count(self, name):
        return self.counts.setdefault(name, Totals()).add(self.kernel.counted(name))

    def read(self):
        """One consistent-enough read: the excess sets only when a total has changed."""
        seen = {name: self.count('seen_' + name) for name in CLASSES}
        totals = self.kernel.excess()
        for name in LIMITS:
            if name not in self.over or totals[name] != self.totals.get(name):
                self.over[name] = self.count('over_' + name)
        self.totals = totals
        return seen, dict(self.over)

    def report(self, change, now, tick, *, interrupted=False):
        kind, limit, dst, episode = change
        row = {'schema': EVENT_SCHEMA, 'event': kind, 'sensor_id': self.config['sensor_id'],
               'mode': self.config['mode'], 'limit': limit, 'class': LIMITS[limit], 'dst_ip': dst,
               'limit_pps': self.config['limits'][limit]['rate'], 'peak_pps': episode['peak'],
               'excess_packets': episode['excess'], 'started': iso(episode['started']), 'observed': iso(now)}
        if kind == 'end':
            row['ended'] = iso(episode['ended'])
            if interrupted:
                row['interrupted'] = True  # the service stopped; the excess may go on
        elif LIMITS[limit] == 'tcp_new' and (self.sources_at is None or tick - self.sources_at >= SOURCES_SECONDS):
            self.sources_at = tick
            try:
                row.update(self.kernel.sources(limit, dst))
            except (ValueError, KeyError, OSError, subprocess.TimeoutExpired):
                self.kernel_errors += 1
        try:
            append_event(self.config['event_log'], row)
        except OSError:
            self.event_errors += 1

    def verify(self):
        try:
            self.conforms = self.kernel.conforms()
        except (ValueError, KeyError, OSError, subprocess.TimeoutExpired):
            self.conforms = False
            self.kernel_errors += 1

    def step(self):
        try:
            seen, over = self.read()
        except (ValueError, KeyError, OSError, subprocess.TimeoutExpired):
            self.kernel_errors += 1
            return
        now, tick = self.clock(), self.tick()
        for change in self.meter.sample(seen, over, now, tick):
            self.report(change, now, tick)

    def stop(self):
        for key in list(self.meter.active):
            self.report(self.meter.end(key), self.clock(), self.tick(), interrupted=True)
        self.write(up=False)

    def write(self, *, up=True):
        atomic(self.config['metrics_file'], metrics_text(self, self.clock(), up=up).encode())

    def run(self, *, iterations=None):
        verified = written = None
        while not self.stopping:
            begin = time.monotonic()
            self.step()
            if verified is None or begin - verified >= VERIFY_SECONDS:
                self.verify()
                verified = begin
            if written is None or begin - written >= METRICS_SECONDS:
                self.write()
                written = begin
            if iterations is not None:
                iterations -= 1
                if iterations <= 0:
                    break
            time.sleep(max(0.05, self.config['sample_seconds'] - (time.monotonic() - begin)))
        self.stop()


def read_config(path):
    path = pathlib.Path(path)
    require(path.stat().st_size <= 65536, 'configuration is too large')
    return load_config(json.loads(path.read_text(encoding='utf-8')))


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__.split('\n')[0])
    parser.add_argument('command', choices=('check', 'prepare', 'run', 'verify', 'withdraw'))
    parser.add_argument('--config', required=True)
    args = parser.parse_args(argv)
    config = read_config(args.config)
    if args.command == 'check':
        print(json.dumps({'mode': config['mode'], 'limits': config['limits'],
                          'tcp_limit_exempt': [f'{a}:{p}' for a, p in config['tcp_limit_exempt']]}))
        return 0
    kernel = Kernel(config)
    if args.command == 'verify':
        ok = kernel.conforms()
        print(json.dumps({'conforms': ok, 'mode': config['mode']}))
        return 0 if ok else 1
    if args.command in ('prepare', 'withdraw'):
        print(json.dumps({'table': kernel.ensure() if args.command == 'prepare' else kernel.withdraw()}))
        return 0
    service = Service(config, kernel=kernel)

    def stop(_signum, _frame):
        service.stopping = True

    signal.signal(signal.SIGTERM, stop)
    signal.signal(signal.SIGINT, stop)
    service.run()
    return 0


if __name__ == '__main__':
    sys.exit(main())
