"""Local inbound scan detector for the public0 bridge (ADR-067).

Reads Suricata EVE: `flow` records give distinct failed (target, port) pairs per
external source in a sliding window, `alert` records give the kinds of scanning
techniques a source uses. When a source crosses a threshold the detector takes
one decision: a kernel set element with a TTL in an own nft table and one JSON
line for the SIEM.

Two actions:
  record -- a plain scan from an address on no IOC list, seen for the first time
            in the repeat window. Never dropped.
  block  -- the address is on an IOC list of the IP updater and scans, or it is on
            no list and scans again, probes very many pairs, or combines several
            kinds of techniques. Its further initial inbound SYNs are dropped
            until the TTL ends.

Three modes: `off`; `observe` takes the same decisions but the table has no
verdict and only counts; `enforce` adds one drop rule for the block set. Only the
initial inbound TCP SYN to a protected network is ever dropped: established
connections, other protocols and outbound traffic are never touched.
"""
from __future__ import annotations

import argparse
import collections
import datetime
import gzip
import hashlib
import ipaddress
import json
import os
import pathlib
import re
import signal
import stat
import subprocess
import sys
import tempfile
import time
import zlib

_HERE = str(pathlib.Path(__file__).resolve().parent)
if _HERE not in sys.path:
    # Run as `python3 -I`: the script directory is not on sys.path.
    sys.path.insert(0, _HERE)

from egress_model import IOC, MAX_RECORD, strict_json, timestamp  # noqa: E402

SCHEMA = 'cs-public0-scan-v2'
EVENT_SCHEMA = 'cs-public0-scan-decision-v2'
# Unchanged on purpose: the history of version 1 stays readable after an upgrade.
STATE_SCHEMA = 'cs-public0-scan-state-v1'
VERSION = '2'
TABLE = 'cs_public0_scan'
OWNER = 'cs-public0-scan-v2'
# Tables of older versions are ours: replaced on upgrade, removed by withdraw.
LEGACY_OWNERS = ('cs-public0-scan-v1-observe',)
CHAIN = 'public0_forward'
# Between IP intelligence (-250, IPsum/Spamhaus DROP) and the NFQUEUE (-240).
PRIORITY = -245
# Set -> counter, in rule order. scan_block holds sources with a block decision (its
# rule drops in enforce), scan_record sources that were only recorded.
SETS = {'scan_block': 'block_syn', 'scan_record': 'record_syn'}
ACTIONS = ('record', 'block')
REPUTATION = ('match', 'none', 'unavailable')
REASONS = ('reputation', 'repeat', 'volume', 'techniques')
TECHNIQUES = ('port_probe', 'packet_anomaly', 'protocol_probe', 'application_probe')
SPECIAL = tuple(ipaddress.ip_network(x) for x in (
    '0.0.0.0/8', '10.0.0.0/8', '100.64.0.0/10', '127.0.0.0/8', '169.254.0.0/16',
    '172.16.0.0/12', '192.0.0.0/24', '192.0.2.0/24', '192.168.0.0/16',
    '198.18.0.0/15', '198.51.100.0/24', '203.0.113.0/24', '224.0.0.0/3'))
FLOW_CLASSES = ('failed', 'handshake', 'no_syn', 'excluded', 'unprotected', 'late',
                'from_active', 'held', 'invalid')
GAP_REASONS = ('rotated', 'truncated', 'oversize', 'partial', 'missing', 'backlog')
TCP_FIN, TCP_SYN, TCP_RST, TCP_ACK = 0x01, 0x02, 0x04, 0x10
MAX_READ = 8 * 1024 * 1024
# Unread EVE above this is skipped and counted: evidence that old must not decide anything.
MAX_BACKLOG = 64 * 1024 * 1024
MAX_SOURCES = 20000
MAX_TOTAL_PAIRS = 400000
MAX_HISTORY_SOURCES = 8192
MAX_HISTORY_PER_SOURCE = 16
MAX_DECISION_LOG = 8 * 1024 * 1024
# Evidence from the future (clock step) must not push the window past real evidence.
MAX_CLOCK_SKEW = 60
# EVE writes a failed flow only after it is closed; evidence delayed longer than this
# (a backlog) shortens the window instead of being treated as current.
MAX_EVIDENCE_DELAY = 120
# After the decision fuse or a failed kernel update the source is evaluated again.
RETRY_SECONDS = 60
SWEEP_SECONDS = 15
METRICS_SECONDS = 15
IOC_CHECK_SECONDS = 30
DATE = re.compile(r'[0-9]{4}-[0-9]{2}-[0-9]{2}\Z')
NAME = re.compile(r'[A-Za-z0-9_.-]{1,15}\Z')
# Cheap byte prefilters, independent of JSON spacing; the parser decides.
FLOW_PREFILTER = (b'"flow"', b'"TCP"')
ALERT_PREFILTER = b'"alert"'
# Kinds of techniques from Suricata signature names (Emerging Threats, GPL and engine
# events). Kinds are counted, not signatures: probing a few database ports raises
# several signatures but is one technique. A reputation signature says who the source
# is, not what it does, so it is no technique.
SIG_REPUTATION = re.compile(r'POOR REPUTATION|^ET (CINS|COMPROMISED|DROP|DSHIELD|TOR|CIARMY|BOTCC|RBN)\b')
SIG_PORT = re.compile(r'SUSPICIOUS INBOUND|POTENTIAL (VNC|SSH) SCAN|^ET SCAN (RAPID|BEHAVIORAL UNUSUALLY FAST)\b')
SIG_PACKET = re.compile(r'^SURICATA (AF-PACKET|CHDLC|ERSPAN|ESP|ETHERTYPE|FRAG|GENEVE|GRE|ICMPV4|ICMPV6|IEEE802|'
                        r'IPV4|IPV6|LTNULL|MPLS|NSH|PPP|PPPOE|SCTP|SLL|STREAM|TCP|TCPV4|TCPV6|UDP|UDPV4|UDPV6|'
                        r'VLAN|VNTAG|VXLAN)\b')


def require(value, message):
    if not value:
        raise ValueError(message)


def bounded_text(value, limit):
    require(isinstance(value, str) and 0 < len(value.encode()) <= limit, 'text outside contract')
    require(not any(ord(c) < 32 or ord(c) == 127 for c in value), 'control character')
    return value


def integer(value, low, high):
    require(type(value) is int and low <= value <= high, 'integer outside contract')
    return value


def absolute(value):
    bounded_text(value, 256)
    require(value.startswith('/') and '/../' not in value + '/' and '//' not in value, 'absolute path required')
    return value


def network_list(values, *, minimum, maximum, min_prefix):
    require(isinstance(values, list) and minimum <= len(values) <= maximum, 'network list bound')
    out = []
    for value in values:
        bounded_text(value, 18)
        net = ipaddress.ip_network(value, strict=True)
        require(net.version == 4 and net.prefixlen >= min_prefix and str(net) == value, 'canonical IPv4 network')
        out.append(net)
    return tuple(out)


def merged(networks):
    """Same addresses as the kernel keeps them: auto-merge joins adjacent and nested prefixes."""
    return list(ipaddress.collapse_addresses(networks))


def day_end(value):
    """Unix time of the end of a YYYY-MM-DD day (UTC): the entry is valid through that day."""
    require(isinstance(value, str) and DATE.fullmatch(value), 'date YYYY-MM-DD')
    day = datetime.datetime.strptime(value, '%Y-%m-%d').replace(tzinfo=datetime.timezone.utc)
    return (day + datetime.timedelta(days=1)).timestamp()


WHITELIST_KEYS = {'network', 'kind', 'reporter', 'reason', 'added', 'expires'}


def whitelist_entries(values):
    require(isinstance(values, list) and len(values) <= 1024, 'whitelist bound')
    out = []
    for entry in values:
        require(isinstance(entry, dict) and set(entry) == WHITELIST_KEYS, 'whitelist entry fields')
        # Reported exceptions are narrow: one address or at most a /24.
        net = network_list([entry['network']], minimum=1, maximum=1, min_prefix=24)[0]
        require(entry['kind'] in ('reported', 'own_probe'), 'whitelist kind')
        bounded_text(entry['reporter'], 128)
        bounded_text(entry['reason'], 512)
        added = day_end(entry['added'])
        if entry['expires'] is None:
            # Only own permanent probes may stay without an expiry date.
            require(entry['kind'] == 'own_probe', 'reported whitelist entry requires an expiry date')
            until = None
        else:
            until = day_end(entry['expires'])
            require(until >= added, 'whitelist expiry before addition')
        out.append((net, until))
    return tuple(out)


CONFIG_KEYS = {'schema', 'mode', 'bridge', 'sensor_id', 'protected_networks', 'own_networks',
               'eve_file', 'ioc_file', 'state_directory', 'metrics_file', 'decision_log',
               'window_seconds', 'min_pairs', 'min_ports', 'block_pairs', 'block_techniques',
               'ttl_seconds', 'repeat_window_seconds',
               'set_size', 'max_decisions_per_minute', 'whitelist'}


def load_config(raw):
    """Validate the complete operator contract before any input is read."""
    config = json.loads(raw) if isinstance(raw, (bytes, str)) else raw
    require(isinstance(config, dict) and set(config) == CONFIG_KEYS, 'configuration fields')
    require(config['schema'] == SCHEMA, 'configuration schema')
    require(config['mode'] in ('observe', 'enforce', 'off'), 'mode must be observe, enforce or off')
    require(isinstance(config['bridge'], str) and NAME.fullmatch(config['bridge']), 'bridge name')
    require(isinstance(config['sensor_id'], str) and re.fullmatch(r'[a-z0-9-]{1,32}', config['sensor_id']),
            'sensor id')
    network_list(config['protected_networks'], minimum=1, maximum=64, min_prefix=16)
    network_list(config['own_networks'], minimum=0, maximum=64, min_prefix=8)
    for key in ('eve_file', 'ioc_file', 'state_directory', 'metrics_file', 'decision_log'):
        absolute(config[key])
    require(config['metrics_file'].endswith('/cs_public0_scan.prom'), 'metrics file name')
    integer(config['window_seconds'], 60, 3600)
    integer(config['min_pairs'], 10, 10000)
    integer(config['min_ports'], 2, config['min_pairs'])
    # The volume threshold is an escalation of the scan threshold, never below it.
    integer(config['block_pairs'], config['min_pairs'], 20000)
    # One kind is what every scan has; it must never be enough to block.
    integer(config['block_techniques'], 2, len(TECHNIQUES))
    ttl = config['ttl_seconds']
    require(isinstance(ttl, list) and 1 <= len(ttl) <= 6, 'TTL ladder bound')
    previous = 0
    for value in ttl:
        # Maximum 6 h per decision (ADR-067).
        integer(value, 60, 21600)
        require(value > previous, 'TTL ladder must increase')
        previous = value
    integer(config['repeat_window_seconds'], 3600, 7 * 86400)
    require(config['repeat_window_seconds'] > config['window_seconds'], 'repeat window must exceed the scan window')
    integer(config['set_size'], 64, 65536)
    integer(config['max_decisions_per_minute'], 1, 600)
    whitelist_entries(config['whitelist'])
    return config


def flags(value):
    if isinstance(value, str) and re.fullmatch(r'[0-9a-fA-F]{1,2}', value):
        return int(value, 16)
    return None


class Scope:
    def __init__(self, config):
        self.protected = network_list(config['protected_networks'], minimum=1, maximum=64, min_prefix=16)
        own = network_list(config['own_networks'], minimum=0, maximum=64, min_prefix=8)
        self.excluded = self.protected + own + SPECIAL

    @staticmethod
    def inside(address, nets):
        return any(address in net for net in nets)


def classify(raw, scope):
    """Return (class, src, dst, port, start) for an inbound TCP EVE flow, or None.

    failed    -- client SYN, handshake not completed (no reply, RST, or a scanner
                 that answers SYN-ACK with RST or RST+ACK);
    handshake -- client SYN, server SYN-ACK and a client ACK;
    no_syn    -- no usable evidence of an attempt: no client SYN, midstream, unknown
                 server flags or a gap in the observed stream.

    `flow.exception_policy` is no sign of a gap: with a configured midstream policy
    Suricata writes it to ordinary flows too."""
    if not all(token in raw for token in FLOW_PREFILTER):
        return None
    try:
        row = strict_json(raw.rstrip(b'\r\n'))
        if row.get('event_type') != 'flow' or row.get('proto') != 'TCP':
            return None
        if ':' in str(row.get('dest_ip', '')) or ':' in str(row.get('src_ip', '')):
            # IPv6 never reaches the IPv4-only protected networks.
            return ('unprotected', None, None, None, None)
        src = ipaddress.IPv4Address(row['src_ip'])
        dst = ipaddress.IPv4Address(row['dest_ip'])
        port = integer(row['dest_port'], 1, 65535)
        start = timestamp(row['flow']['start'])
        tcp = row.get('tcp') or {}
        require(isinstance(tcp, dict), 'tcp object')
    except (KeyError, TypeError, ValueError, AttributeError, RecursionError):
        return ('invalid', None, None, None, None)
    if not Scope.inside(dst, scope.protected):
        return ('unprotected', None, None, None, None)
    if Scope.inside(src, scope.excluded):
        return ('excluded', None, None, None, None)
    client = flags(tcp.get('tcp_flags_ts'))
    server = flags(tcp.get('tcp_flags_tc'))
    if client is None or server is None or not client & TCP_SYN or tcp.get('midstream'):
        return ('no_syn', None, None, None, None)
    sent = row['flow'].get('pkts_toserver')
    # Flags are OR-ed over the flow: SYN and RST+ACK alone is a refusal, not a handshake.
    refused = client & TCP_RST and type(sent) is int and sent <= 2
    if client & TCP_ACK and server & (TCP_SYN | TCP_ACK) == (TCP_SYN | TCP_ACK) and not refused:
        return ('handshake', str(src), str(dst), port, start)
    if tcp.get('ts_gap') or tcp.get('tc_gap'):
        return ('no_syn', None, None, None, None)
    return ('failed', str(src), str(dst), port, start)


def technique(signature):
    """Kind of scanning technique for a signature name; None for reputation signatures."""
    name = signature.upper()
    if SIG_REPUTATION.search(name):
        return None
    if SIG_PORT.search(name):
        return 'port_probe'
    if SIG_PACKET.search(name):
        return 'packet_anomaly'
    if name.startswith('SURICATA '):
        # Remaining engine events come from application layer parsers (TLS, HTTP, ...).
        return 'protocol_probe'
    return 'application_probe'


def classify_alert(raw, scope):
    """Return (src, kind, time) for an alert raised by an external client, or None.

    The alert must be on a packet of the flow initiator: an alert on the reply of a
    server that a protected guest contacted says nothing about scanning."""
    if ALERT_PREFILTER not in raw:
        return None
    try:
        row = strict_json(raw.rstrip(b'\r\n'))
        if row.get('event_type') != 'alert' or ':' in row['src_ip'] or ':' in row['dest_ip']:
            return None
        src = ipaddress.IPv4Address(row['src_ip'])
        dst = ipaddress.IPv4Address(row['dest_ip'])
        if not Scope.inside(dst, scope.protected) or Scope.inside(src, scope.excluded):
            return None
        flow = row.get('flow')
        if row.get('direction') == 'to_client' or (flow is not None and flow.get('src_ip') != row['src_ip']):
            return None
        kind = technique(bounded_text(row['alert']['signature'], 1024))
        seen = timestamp(row['timestamp'])
    except (KeyError, TypeError, ValueError, AttributeError, RecursionError):
        return None
    return None if kind is None else (str(src), kind, seen)


class Track:
    __slots__ = ('pairs', 'ports', 'last', 'handshakes', 'skip_until', 'retry_at', 'record_at')

    def __init__(self):
        self.pairs = {}
        self.ports = {}
        self.last = 0.0
        self.handshakes = 0
        # Whitelisted source: evidence is not collected until then.
        self.skip_until = 0.0
        # Decision fuse: evidence is collected, the decision waits until then. A delayed
        # record (record_at) does not delay a block.
        self.retry_at = 0.0
        self.record_at = 0.0


class Detector:
    """Bounded sliding-window state; time of evidence = EVE flow start.

    Memory is bounded independently of the input rate: per-source pair and port
    maps are capped, the number of sources and the total number of pairs are
    capped with least-recently-updated eviction. A flood of spoofed sources
    evicts state (fail-open, counted), it never grows memory."""

    def __init__(self, config, *, max_sources=MAX_SOURCES, max_pairs=MAX_TOTAL_PAIRS):
        self.window = config['window_seconds']
        self.min_pairs = config['min_pairs']
        self.min_ports = config['min_ports']
        self.ladder = list(config['ttl_seconds'])
        self.repeat_window = config['repeat_window_seconds']
        # Accepted evidence may be this old and must still find the previous occurrence.
        self.history_seconds = self.repeat_window + self.window + MAX_EVIDENCE_DELAY
        self.rate = config['max_decisions_per_minute']
        self.whitelist = whitelist_entries(config['whitelist'])
        self.block_pairs = config['block_pairs']
        self.block_techniques = config['block_techniques']
        # Above the caps the oldest evidence is dropped; both thresholds stay reachable.
        self.pair_cap = max(4 * self.min_pairs, 2 * self.block_pairs, 256)
        self.port_cap = max(4 * self.min_ports, 64)
        self.max_sources = max_sources
        self.max_pairs = max_pairs
        self.tracks = collections.OrderedDict()
        # src -> {kind: time of the last alert}; alerts usually precede the flow record.
        self.kinds = collections.OrderedDict()
        self.total_pairs = 0
        self.clock = 0.0
        self.wall = 0.0
        # Block decisions: src -> end. Recorded sources stay under evaluation.
        self.active = {}
        # src -> times of scan occurrences in the repeat window.
        self.history = {}
        self.recent = collections.deque()
        # State before the last block, for a block the kernel refused.
        self.undo = None
        self.ioc = None
        # Replay evaluates a stored IOC snapshot at its own time, not at the evidence clock.
        self.reputation_time = None
        self.flows = collections.Counter()
        self.counts = collections.Counter()
        self.detection_sum = 0.0
        self.delay_sum = 0.0

    def exception_end(self, src, now):
        """End of the whitelist exception valid now; 0 without one."""
        address = ipaddress.IPv4Address(src)
        return max((float('inf') if until is None else until for net, until in self.whitelist
                    if address in net and (until is None or now < until)), default=0.0)

    def whitelisted(self, src, now):
        return self.exception_end(src, now) > now

    def whitelist_state(self, now):
        active = sum(1 for _, until in self.whitelist if until is None or now < until)
        return active, len(self.whitelist) - active

    def reputation(self, src, now):
        if self.reputation_time is not None:
            now = self.reputation_time
        if self.ioc is None or not self.ioc.fresh(now):
            return 'unavailable', []
        match = self.ioc.match(src, now)
        if not match:
            return 'none', []
        # Older snapshot formats do not name the matching list.
        return 'match', sorted({x['name'] for x in match.get('matched_sources', [])})

    def _drop_track(self, src):
        track = self.tracks.pop(src, None)
        if track is not None:
            self.total_pairs -= len(track.pairs)

    def _evict(self):
        while self.tracks and (len(self.tracks) > self.max_sources or self.total_pairs > self.max_pairs):
            src, track = self.tracks.popitem(last=False)
            self.total_pairs -= len(track.pairs)
            self.counts['source_evictions'] += 1

    @staticmethod
    def _trim(mapping, cap):
        while len(mapping) > cap:
            del mapping[min(mapping, key=mapping.get)]

    def _prune(self, track, cutoff):
        before = len(track.pairs)
        track.pairs = {k: t for k, t in track.pairs.items() if t >= cutoff}
        track.ports = {k: t for k, t in track.ports.items() if t >= cutoff}
        self.total_pairs -= before - len(track.pairs)

    def _suspicious(self, track):
        return ((len(track.pairs) >= self.min_pairs and len(track.ports) >= self.min_ports)
                or len(track.pairs) >= self.block_pairs)

    def _repeated(self, track, last, seen):
        """Scan threshold met again a full window after the last occurrence, by newer evidence alone."""
        return (seen >= last + self.window
                and sum(1 for t in track.pairs.values() if t > last) >= self.min_pairs
                and sum(1 for t in track.ports.values() if t > last) >= self.min_ports)

    def _wall_clock(self, now):
        """After the wall clock was set back nothing kept may lie in the future.

        Evidence of the open window is dropped (fail-open); blocks keep their remaining
        time and occurrences their age."""
        back = self.wall - now
        if back > MAX_CLOCK_SKEW:
            self.tracks.clear()
            self.kinds.clear()
            self.total_pairs = 0
            self.active = {src: end - back for src, end in self.active.items()}
            self.history = {src: [t - back for t in times] for src, times in self.history.items()}
            self.clock = now
        self.wall = now

    def _advance(self, seen, now):
        """Evidence clock: monotonic, never far behind the wall clock."""
        self.clock = max(self.clock, seen, now - MAX_EVIDENCE_DELAY)

    def techniques(self, src):
        cutoff = self.clock - self.window
        return sorted(k for k, t in self.kinds.get(src, {}).items() if t >= cutoff)

    def observe(self, kind, src, dst, port, start, now):
        """Account one classified flow. Returns a decision dict or None."""
        if kind not in ('failed', 'handshake'):
            self.flows[kind] += 1
            return None
        if start > now + MAX_CLOCK_SKEW:
            self.flows['invalid'] += 1
            return None
        self._wall_clock(now)
        if self.active.get(src, 0.0) > now:
            self.flows['from_active'] += 1
            return None
        self._advance(start, now)
        if start < self.clock - self.window:
            self.flows['late'] += 1
            return None
        track = self.tracks.get(src)
        if track is None:
            track = self.tracks[src] = Track()
        else:
            self.tracks.move_to_end(src)
        track.last = max(track.last, start)
        self.flows[kind] += 1
        if kind == 'handshake':
            track.handshakes += 1
            self._evict()
            return None
        if track.skip_until > now:
            self.flows['held'] += 1
            return None
        pair = (dst, port)
        if pair not in track.pairs:
            self.total_pairs += 1
        track.pairs[pair] = max(track.pairs.get(pair, start), start)
        track.ports[port] = max(track.ports.get(port, start), start)
        if len(track.pairs) > self.pair_cap:
            self._trim(track.pairs, self.pair_cap)
            self.total_pairs -= 1
        if len(track.ports) > self.port_cap:
            self._trim(track.ports, self.port_cap)
        decision = self._check(src, track, start, now)
        self._evict()
        return decision

    def observe_alert(self, src, kind, seen, now):
        """Account one technique kind; it may complete the evidence of a tracked scan."""
        self.counts['technique:' + kind] += 1
        self._wall_clock(now)
        if seen > now + MAX_CLOCK_SKEW or self.active.get(src, 0.0) > now:
            return None
        self._advance(seen, now)
        kinds = self.kinds.setdefault(src, {})
        self.kinds.move_to_end(src)
        kinds[kind] = max(kinds.get(kind, seen), seen)
        while len(self.kinds) > self.max_sources:
            self.kinds.popitem(last=False)
        track = self.tracks.get(src)
        if track is None or track.skip_until > now:
            return None
        return self._check(src, track, seen, now)

    def _check(self, src, track, reached, now):
        if track.retry_at > now or not self._suspicious(track):
            return None
        self._prune(track, self.clock - self.window)
        return self._decide(src, track, reached, now) if self._suspicious(track) else None

    def _decide(self, src, track, reached, now):
        exception = self.exception_end(src, now)
        if exception > now:
            self.counts['whitelist_hits'] += 1
            self.total_pairs -= len(track.pairs)
            track.pairs, track.ports = {}, {}
            track.skip_until = min(now + self.window, exception)
            return None
        # Evidence time on both sides: EVE delay must not hide a repetition.
        previous = [t for t in self.history.get(src, []) if t > reached - self.repeat_window]
        status, sources = self.reputation(src, now)
        kinds = self.techniques(src)
        reasons = []
        if status == 'match':
            reasons.append('reputation')
        # Time of this source's own evidence; the shared clock may already be ahead of it.
        seen = max(track.last, reached)
        if previous and self._repeated(track, previous[-1], seen):
            # Evidence of the recorded threshold itself never counts as its repetition.
            reasons.append('repeat')
        if len(track.pairs) >= self.block_pairs:
            reasons.append('volume')
        if len(kinds) >= self.block_techniques:
            reasons.append('techniques')
        if not reasons and previous:
            return None  # already recorded, nothing new
        action = 'block' if reasons else 'record'
        if action == 'record' and track.record_at > now:
            return None
        while self.recent and not now - 60 < self.recent[0] <= now:
            self.recent.popleft()
        # Safety fuse: a burst of decisions means a flood or spoofing, not scanners.
        # Records drop nothing, so they may use only half of it; the rest is kept for blocks.
        if len(self.recent) >= (self.rate if action == 'block' else max(1, self.rate // 2)):
            self.counts['rate_limited'] += 1
            if action == 'block':
                track.retry_at = now + RETRY_SECONDS
            else:
                track.record_at = now + RETRY_SECONDS
            return None
        self.recent.append(now)
        # A block that escalates a record of the same scan is the same occurrence.
        occurrences = [t for t in previous if t + self.window <= seen]
        ttl = self.ladder[min(len(occurrences), len(self.ladder) - 1)]
        first = min(track.pairs.values())
        decision = {
            'src_ip': src, 'action': action, 'reasons': reasons, 'techniques': kinds,
            'reputation': {'status': status, 'sources': sources},
            'failed_pairs': len(track.pairs), 'ports': len(track.ports),
            'targets': len({d for d, _ in track.pairs}), 'handshakes': track.handshakes,
            'first_attempt_unix': first, 'threshold_unix': reached,
            'detection_seconds': round(max(0.0, reached - first), 3),
            'delay_seconds': round(max(0.0, now - reached), 3),
            'decided_unix': now, 'ttl_seconds': ttl, 'repeat': len(occurrences),
            'expires_unix': now + ttl,
        }
        self.undo = (src, track, self.kinds.get(src), self.history.get(src))
        self.history[src] = (occurrences + [seen])[-MAX_HISTORY_PER_SOURCE:]
        if len(self.history) > MAX_HISTORY_SOURCES:
            oldest = sorted(self.history, key=lambda k: self.history[k][-1])
            for key in oldest[:len(self.history) - MAX_HISTORY_SOURCES]:
                del self.history[key]
        if action == 'block':
            self._drop_track(src)
            self.kinds.pop(src, None)
            self.active[src] = now + ttl
            for reason in reasons:
                self.counts['reason:' + reason] += 1
        self.counts['decisions:%s:%s' % (action, status)] += 1
        self.detection_sum += decision['detection_seconds']
        self.delay_sum += decision['delay_seconds']
        return decision

    def block_failed(self, now):
        """The kernel refused the last block: keep its evidence and decide again later."""
        src, track, kinds, history = self.undo
        self.active.pop(src, None)
        self._drop_track(src)
        self.tracks[src] = track
        self.total_pairs += len(track.pairs)
        track.retry_at = now + RETRY_SECONDS
        if kinds is not None:
            self.kinds[src] = kinds
        if history is None:
            self.history.pop(src, None)
        else:
            self.history[src] = history

    def sweep(self, now):
        self._wall_clock(now)
        cutoff = self.clock - self.window
        for src in list(self.tracks):
            track = self.tracks[src]
            self._prune(track, cutoff)
            if not track.pairs and track.last < cutoff and track.skip_until <= now:
                self._drop_track(src)
        for src in [k for k, v in self.kinds.items() if max(v.values()) < cutoff]:
            del self.kinds[src]
        for src in [k for k, v in self.active.items() if v <= now]:
            del self.active[src]
        for src in list(self.history):
            kept = [t for t in self.history[src] if t > now - self.history_seconds]
            if kept:
                self.history[src] = kept
            else:
                del self.history[src]


class Follower:
    """Follow the live EVE file without replaying history.

    Starts at the end of the file. A rename rotation (new inode) drains the old
    descriptor to its end before switching; copytruncate (size below the read
    offset) restarts at offset 0. Lost or partial lines are counted, never
    guessed. Line length is bounded by the EVE record bound."""

    def __init__(self, path, gaps):
        self.path = path
        self.gaps = gaps
        self.f = None
        self.inode = None
        self.buf = b''
        self.discarding = False
        self.started = False
        self.lost = False

    @property
    def available(self):
        return self.f is not None and not self.lost

    def backlog(self):
        """Unread bytes of the open file."""
        return 0 if self.f is None else max(0, os.fstat(self.f.fileno()).st_size - self.f.tell())

    def _open(self, at_end):
        fd = os.open(self.path, os.O_RDONLY | getattr(os, 'O_NOFOLLOW', 0))
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode):
            os.close(fd)
            raise ValueError('EVE is not a regular file')
        self.f = os.fdopen(fd, 'rb', buffering=0)
        self.inode = (info.st_dev, info.st_ino)
        if at_end:
            self.f.seek(0, os.SEEK_END)
        self.buf = b''
        self.discarding = False

    def close(self):
        if self.f is not None:
            self.f.close()
            self.f = None

    def read(self, limit=MAX_READ):
        if self.f is None:
            try:
                self._open(at_end=not self.started)
                self.started = True
            except FileNotFoundError:
                self.gaps['missing'] += 1
                return []
        if self.backlog() > MAX_BACKLOG:
            self.gaps['backlog'] += 1
            self.f.seek(0, os.SEEK_END)
            self.buf = b''
            self.discarding = True
        chunk = self.f.read(limit)
        if not chunk:
            self._check_rotation()
            return []
        data = self.buf + chunk
        lines = data.split(b'\n')
        self.buf = lines.pop()
        if self.discarding and lines:
            lines.pop(0)
            self.discarding = False
        if len(self.buf) > MAX_RECORD:
            if not self.discarding:
                self.gaps['oversize'] += 1
            self.buf = b''
            self.discarding = True
        out = []
        for line in lines:
            if len(line) > MAX_RECORD:
                self.gaps['oversize'] += 1
            elif line:
                out.append(line)
        return out

    def _check_rotation(self):
        try:
            info = os.stat(self.path)
        except FileNotFoundError:
            # Between the two steps of a rotation this is normal; a lasting loss raises the alert.
            self.lost = True
            return
        self.lost = False
        if (info.st_dev, info.st_ino) != self.inode:
            # Old descriptor already read to its end: switch to the new file.
            if self.buf:
                self.gaps['partial'] += 1
            self.gaps['rotated'] += 1
            self.close()
            try:
                self._open(at_end=False)
            except FileNotFoundError:
                self.gaps['missing'] += 1
        elif os.fstat(self.f.fileno()).st_size < self.f.tell():
            if self.buf:
                self.gaps['partial'] += 1
            self.gaps['truncated'] += 1
            self.f.seek(0)
            self.buf = b''
            self.discarding = False


class Kernel:
    """Own nft table: one forward chain, two timeout sets, counters and, in enforce
    mode only, one drop verdict for the initial inbound SYN of a blocked source."""

    def __init__(self, bridge, *, enforce=False, runner=None):
        self.bridge = bridge
        self.enforce = enforce
        self.runner = runner or self._run

    @staticmethod
    def _run(args, payload=None):
        return subprocess.run(['nft', *args], input=payload, capture_output=True, timeout=30)

    def nft(self, *args, payload=None, check=True):
        result = self.runner(list(args), payload)
        if check:
            require(result.returncode == 0,
                    'nft operation failed: ' + result.stderr.decode(errors='replace')[:300])
        return result

    def create_batch(self, protected, size, replace=False, carry=None):
        out = []
        if replace:
            out.append(f'delete table bridge {TABLE}')
        out += [f'table bridge {TABLE} {{ comment "{OWNER}"; }}',
                f'add set bridge {TABLE} protected {{ type ipv4_addr; flags interval; auto-merge; }}']
        for name in SETS:
            out.append(f'add set bridge {TABLE} {name} {{ type ipv4_addr; flags timeout; size {size}; }}')
        for counter in SETS.values():
            out.append(f'add counter bridge {TABLE} {counter}')
        out.append(f'add chain bridge {TABLE} {CHAIN} {{ type filter hook forward priority {PRIORITY}; '
                   'policy accept; }')
        prefix = (f'add rule bridge {TABLE} {CHAIN} meta ibrname "{self.bridge}" '
                  f'meta obrname "{self.bridge}" ether type ip ip daddr @protected ')
        for name, counter in SETS.items():
            verdict = 'drop ' if self._drops(name) else ''
            out.append(prefix + f'ip saddr @{name} tcp flags & (fin | syn | rst | ack) == syn '
                       f'counter name {counter} {verdict}comment "{OWNER}:{name}"')
        out.append(f'add element bridge {TABLE} protected {{ ' + ', '.join(str(x) for x in merged(protected)) + ' }')
        for name, elements in (carry or {}).items():
            for address, remaining in list(elements.items())[:size]:
                if remaining > 0:
                    out.append(f'add element bridge {TABLE} {name} {{ {address} timeout {remaining}s }}')
        # Every update needs `destroy element`: refuse an old kernel here, not at the first decision.
        out.append(f'destroy element bridge {TABLE} scan_block {{ 192.0.2.1 }}')
        return ('\n'.join(out) + '\n').encode()

    def _drops(self, name):
        return self.enforce and name == 'scan_block'

    def table(self):
        result = self.nft('-j', 'list', 'table', 'bridge', TABLE, check=False)
        if result.returncode:
            tables = json.loads(self.nft('-j', 'list', 'tables').stdout)['nftables']
            require(not any(x.get('table', {}).get('family') == 'bridge' and
                            x.get('table', {}).get('name') == TABLE for x in tables),
                    'cannot read existing scan table')
            return None
        require(len(result.stdout) <= 16 * 1024 * 1024, 'kernel readback exceeds bound')
        return json.loads(result.stdout)['nftables']

    def conforms(self, rows, protected, size):
        """Exact structural contract. Returns a list of differences (empty = owned and exact)."""
        problems = []
        table = [x['table'] for x in rows if 'table' in x]
        if len(table) != 1 or table[0].get('comment') not in (OWNER, *LEGACY_OWNERS):
            return ['foreign']
        if table[0]['comment'] != OWNER:
            return ['legacy']
        sets = {x['set']['name']: x['set'] for x in rows if 'set' in x}
        if set(sets) != {'protected', *SETS}:
            problems.append('sets')
        else:
            if sets['protected'].get('type') != 'ipv4_addr' or set(sets['protected'].get('flags', [])) != {'interval'}:
                problems.append('protected set type')
            for name in SETS:
                row = sets[name]
                if (row.get('type') != 'ipv4_addr' or set(row.get('flags', [])) != {'timeout'}
                        or row.get('size') != size):
                    problems.append(name + ' set type')
            members = []
            try:
                for elem in sets['protected'].get('elem', []):
                    if isinstance(elem, dict) and 'prefix' in elem:
                        members.append(ipaddress.IPv4Network((elem['prefix']['addr'], elem['prefix']['len'])))
                    elif isinstance(elem, dict) and 'range' in elem:
                        members += ipaddress.summarize_address_range(*(ipaddress.IPv4Address(x) for x in elem['range']))
                    else:
                        members.append(ipaddress.IPv4Network(elem))
            except (KeyError, TypeError, ValueError):
                members = []
            if merged(members) != merged(protected):
                problems.append('protected members')
        chains = [x['chain'] for x in rows if 'chain' in x]
        if (len(chains) != 1 or chains[0].get('name') != CHAIN or chains[0].get('hook') != 'forward'
                or chains[0].get('prio') != PRIORITY or chains[0].get('policy') != 'accept'):
            problems.append('chain')
        rules = [x['rule'] for x in rows if 'rule' in x]
        common = [{'match': {'op': '==', 'left': {'meta': {'key': name}}, 'right': self.bridge}}
                  for name in ('ibrname', 'obrname')]
        expected = [(f'{OWNER}:{name}', common + [
            {'match': {'op': '==', 'left': {'payload': {'protocol': 'ip', 'field': 'daddr'}}, 'right': '@protected'}},
            {'match': {'op': '==', 'left': {'payload': {'protocol': 'ip', 'field': 'saddr'}}, 'right': '@' + name}},
            {'match': {'op': '==', 'left': {'&': [{'payload': {'protocol': 'tcp', 'field': 'flags'}},
                                                ['fin', 'syn', 'rst', 'ack']]}, 'right': 'syn'}},
            {'counter': counter}] + ([{'drop': None}] if self._drops(name) else []))
            for name, counter in SETS.items()]
        if [(r.get('comment'), r.get('expr')) for r in rules] != expected:
            problems.append('rules')
        if {x['counter']['name'] for x in rows if 'counter' in x} != set(SETS.values()):
            problems.append('counters')
        return problems

    def ensure(self, protected, size):
        rows = self.table()
        if rows is None:
            batch = self.create_batch(protected, size)
            self.nft('--check', '-f', '-', payload=batch)
            self.nft('-f', '-', payload=batch)
            return 'created'
        problems = self.conforms(rows, protected, size)
        if problems == ['foreign']:
            raise ValueError('scan table exists with a foreign owner; refusing to change it')
        if not problems:
            return 'kept'
        # Own table with another structure (upgrade, config or mode change): replace it in one
        # transaction. Blocks survive a change within one mode; a mode switch starts empty,
        # because an element decided in observe was never announced as a block.
        carry = None
        dropping = any('drop' in expr for x in rows if 'rule' in x for expr in x['rule'].get('expr', []))
        if problems != ['legacy'] and dropping == self.enforce:
            carry = {name: self._elements(rows, name) for name in SETS}
        batch = self.create_batch(protected, size, replace=True, carry=carry)
        self.nft('--check', '-f', '-', payload=batch)
        self.nft('-f', '-', payload=batch)
        return 'replaced:' + ','.join(problems)

    def withdraw(self):
        rows = self.table()
        if rows is None:
            return 'absent'
        table = [x['table'] for x in rows if 'table' in x]
        require(len(table) == 1 and table[0].get('comment') in (OWNER, *LEGACY_OWNERS),
                'refusing to delete a foreign scan table')
        self.nft('delete', 'table', 'bridge', TABLE)
        return 'deleted'

    def _change(self, lines):
        """One transaction; False when the kernel or nft refused it."""
        try:
            return self.nft('-f', '-', payload=('\n'.join(lines) + '\n').encode(), check=False).returncode == 0
        except (OSError, subprocess.SubprocessError):
            return False

    @staticmethod
    def _clear(address):
        require(str(ipaddress.IPv4Address(address)) == address, 'canonical address')
        return [f'destroy element bridge {TABLE} {name} {{ {address} }}' for name in SETS]

    def set(self, name, address, ttl):
        """Put the address in exactly one set with a fresh timeout.

        `add` alone keeps the old timeout of an element that is still present."""
        require(name in SETS, 'unknown set')
        integer(ttl, 60, 21600)
        return self._change(self._clear(address)
                            + [f'add element bridge {TABLE} {name} {{ {address} timeout {ttl}s }}'])

    def remove(self, address):
        return self._change(self._clear(address))

    @staticmethod
    def _elements(rows, name):
        out = {}
        for row in rows:
            if row.get('set', {}).get('name') != name:
                continue
            for elem in row['set'].get('elem', []):
                if isinstance(elem, dict) and isinstance(elem.get('elem'), dict):
                    value = elem['elem']
                    address, expires = value.get('val'), value.get('expires', value.get('timeout', 0))
                    if isinstance(address, str) and type(expires) is int:
                        out[address] = expires
        return out

    def elements(self, name):
        """Address -> remaining seconds, from the kernel (restart recovery)."""
        return self._elements(self.table() or [], name)

    def state(self, protected, size):
        """Counters, element counts and contract differences from one readback; None without a table."""
        try:
            rows = self.table()
        except (OSError, ValueError, KeyError, subprocess.SubprocessError):
            rows = None
        if rows is None:
            return None
        packets = {x['counter']['name']: x['counter'].get('packets', 0) for x in rows if 'counter' in x}
        return {'problems': self.conforms(rows, protected, size),
                'packets': {name: packets.get(counter, 0) for name, counter in SETS.items()},
                'active': {name: sum(1 for left in self._elements(rows, name).values() if left > 0) for name in SETS}}


def atomic(path, raw, mode=0o644):
    path = pathlib.Path(path)
    if path.exists() and (path.is_symlink() or not path.is_file()):
        raise ValueError('unsafe publication target')
    fd, temporary = tempfile.mkstemp(prefix='.scan-', dir=path.parent)
    try:
        with os.fdopen(fd, 'wb') as f:
            os.fchmod(f.fileno(), mode)
            f.write(raw)
            f.flush()
            os.fsync(f.fileno())
        os.replace(temporary, path)
    finally:
        if os.path.exists(temporary):
            os.unlink(temporary)


def iso(value):
    return datetime.datetime.fromtimestamp(value, datetime.timezone.utc).strftime('%Y-%m-%dT%H:%M:%S.%fZ')


def event(decision, config, kernel_status):
    """One SIEM line per decision, never one per flow.

    The common fields (observed_unix, remote_ip, direction, category,
    evidence_kind, enforcement, ioc.matched_sources) follow the record shape the
    sensor's Wazuh adapter already normalises for the IP and DNS channels.
    `enforcement` is `drop_syn` only when the kernel accepted the block element in
    enforce mode; in every other case nothing is dropped."""
    ident = hashlib.sha256('|'.join((config['sensor_id'], decision['src_ip'],
                                     repr(decision['decided_unix']))).encode()).hexdigest()
    sources = decision['reputation']['sources']
    dropped = config['mode'] == 'enforce' and decision['action'] == 'block' and kernel_status == 'added'
    enforcement = 'drop_syn' if dropped else 'none'
    return {
        'schema': EVENT_SCHEMA, 'event_id': ident, 'component': 'cs-public0-scan',
        'sensor_id': config['sensor_id'], 'mode': config['mode'], 'action': decision['action'],
        'observed_unix': decision['decided_unix'], 'remote_ip': decision['src_ip'],
        'direction': 'ingress', 'direction_basis': 'EVE_FLOW_CLIENT_SYN', 'category': 'scan',
        'evidence_kind': 'scan_decision', 'enforcement': enforcement, 'connection_evidence': 'attempted',
        'severity': 'medium' if decision['action'] == 'block' else 'low',
        'ioc': {'matched_sources': [{'name': name} for name in sources], 'enforcement': enforcement},
        'src_ip': decision['src_ip'], 'reasons': decision['reasons'], 'techniques': decision['techniques'],
        'reputation': decision['reputation'],
        'window_seconds': config['window_seconds'], 'failed_pairs': decision['failed_pairs'],
        'ports': decision['ports'], 'targets': decision['targets'], 'handshakes': decision['handshakes'],
        'first_attempt': iso(decision['first_attempt_unix']), 'threshold_at': iso(decision['threshold_unix']),
        'detection_seconds': decision['detection_seconds'], 'delay_seconds': decision['delay_seconds'],
        'decided_at': iso(decision['decided_unix']),
        'ttl_seconds': decision['ttl_seconds'], 'repeat': decision['repeat'],
        'expires_at': iso(decision['expires_unix']), 'kernel': kernel_status,
    }


def append_event(path, row):
    path = pathlib.Path(path)
    raw = (json.dumps(row, sort_keys=True, separators=(',', ':')) + '\n').encode()
    try:
        if path.stat().st_size + len(raw) > MAX_DECISION_LOG:
            os.replace(path, str(path) + '.1')
    except FileNotFoundError:
        pass
    fd = os.open(path, os.O_WRONLY | os.O_APPEND | os.O_CREAT | getattr(os, 'O_NOFOLLOW', 0), 0o640)
    try:
        os.write(fd, raw)
        os.fsync(fd)
    finally:
        os.close(fd)


def load_history(path, now, repeat_window):
    try:
        raw = pathlib.Path(path).read_bytes()
        data = json.loads(raw)
        require(isinstance(data, dict) and data.get('schema') == STATE_SCHEMA, 'state schema')
        history = data['history']
        require(isinstance(history, dict) and len(history) <= MAX_HISTORY_SOURCES, 'state bound')
        out = {}
        for address, times in history.items():
            require(str(ipaddress.IPv4Address(address)) == address, 'state address')
            require(isinstance(times, list) and len(times) <= MAX_HISTORY_PER_SOURCE, 'state times')
            kept = [float(t) for t in times if isinstance(t, (int, float)) and now - repeat_window < t <= now + 60]
            if kept:
                out[address] = kept
        return out, 'loaded'
    except FileNotFoundError:
        return {}, 'empty'
    except (ValueError, KeyError, TypeError):
        return {}, 'reset'


def save_history(path, history):
    raw = json.dumps({'schema': STATE_SCHEMA, 'history': history}, sort_keys=True, separators=(',', ':'))
    atomic(path, raw.encode(), 0o600)


def metrics_text(det, config, gaps, now, *, lines, last_event, kernel, kernel_errors, event_errors,
                 set_full, decisions_logged, started, eve_available=True, eve_backlog=0, up=True):
    """Textfile metrics; no label ever carries an address. `kernel` is Kernel.state() or None."""
    out = ['# HELP cs_public0_scan_info Scan detector (ADR-067): mode and version.',
           '# TYPE cs_public0_scan_info gauge',
           'cs_public0_scan_info{mode="%s",version="%s"} 1' % (config['mode'], VERSION),
           'cs_public0_scan_enforcing %d' % int(config['mode'] == 'enforce'),
           'cs_public0_scan_up %d' % int(up),
           'cs_public0_scan_eve_available %d' % int(eve_available),
           'cs_public0_scan_last_write_timestamp_seconds %.3f' % now,
           'cs_public0_scan_start_timestamp_seconds %.3f' % started,
           'cs_public0_scan_eve_last_flow_start_timestamp_seconds %.3f' % last_event,
           'cs_public0_scan_eve_backlog_bytes %d' % eve_backlog,
           'cs_public0_scan_eve_lines_total %d' % lines]
    for reason in GAP_REASONS:
        out.append('cs_public0_scan_eve_gaps_total{reason="%s"} %d' % (reason, gaps[reason]))
    for kind in FLOW_CLASSES:
        out.append('cs_public0_scan_flows_total{class="%s"} %d' % (kind, det.flows[kind]))
    for kind in TECHNIQUES:
        out.append('cs_public0_scan_technique_alerts_total{kind="%s"} %d' % (kind, det.counts['technique:' + kind]))
    for action in ACTIONS:
        for status in REPUTATION:
            if (action, status) != ('record', 'match'):  # a listed scanner is always a block
                out.append('cs_public0_scan_decisions_total{action="%s",reputation="%s"} %d'
                           % (action, status, det.counts['decisions:%s:%s' % (action, status)]))
    for reason in REASONS:
        out.append('cs_public0_scan_block_reasons_total{reason="%s"} %d' % (reason, det.counts['reason:' + reason]))
    for status in REPUTATION:
        out.append('cs_public0_scan_blocks_with_handshakes_total{reputation="%s"} %d'
                   % (status, det.counts['handshake_blocks:' + status]))
    out.append('cs_public0_scan_decision_events_total %d' % decisions_logged)
    for key in ('whitelist_hits', 'rate_limited', 'source_evictions'):
        out.append('cs_public0_scan_%s_total %d' % (key, det.counts[key]))
    out.append('cs_public0_scan_set_full_total %d' % set_full)
    out.append('cs_public0_scan_kernel_errors_total %d' % kernel_errors)
    out.append('cs_public0_scan_event_errors_total %d' % event_errors)
    out.append('cs_public0_scan_tracked_sources %d' % len(det.tracks))
    out.append('cs_public0_scan_tracked_pairs %d' % det.total_pairs)
    out.append('cs_public0_scan_kernel_table_present %d' % int(kernel is not None))
    # Exact rules, sets and protected networks of the configured mode.
    out.append('cs_public0_scan_kernel_table_conforms %d' % int(kernel is not None and not kernel['problems']))
    if kernel is not None:
        for name in SETS:
            out.append('cs_public0_scan_active_sources{set="%s"} %d' % (name, kernel['active'][name]))
            # scan_block: dropped in enforce, would be dropped in observe.
            out.append('cs_public0_scan_syn_packets_total{set="%s"} %d' % (name, kernel['packets'][name]))
    fresh = det.ioc is not None and det.ioc.fresh(now)
    out.append('cs_public0_scan_reputation_fresh %d' % int(fresh))
    out.append('cs_public0_scan_reputation_expires_timestamp_seconds %d' % (det.ioc.expires if det.ioc else 0))
    total = sum(v for k, v in det.counts.items() if k.startswith('decisions:'))
    # First attempt -> threshold, and threshold -> decision (EVE writes a failed flow late).
    out.append('cs_public0_scan_detection_seconds_sum %.3f' % det.detection_sum)
    out.append('cs_public0_scan_detection_seconds_count %d' % total)
    out.append('cs_public0_scan_decision_delay_seconds_sum %.3f' % det.delay_sum)
    out.append('cs_public0_scan_decision_delay_seconds_count %d' % total)
    active, expired = det.whitelist_state(now)
    out.append('cs_public0_scan_whitelist_entries{state="active"} %d' % active)
    out.append('cs_public0_scan_whitelist_entries{state="expired"} %d' % expired)
    return ('\n'.join(out) + '\n').encode()


def load_ioc(path):
    try:
        fd = os.open(path, os.O_RDONLY | getattr(os, 'O_NOFOLLOW', 0))
    except OSError:
        return None, None
    with os.fdopen(fd, 'rb') as f:
        info = os.fstat(f.fileno())
        if not stat.S_ISREG(info.st_mode) or info.st_size > 8 * 1024 * 1024:
            return None, None
        key = (info.st_ino, info.st_size, info.st_mtime_ns)
        try:
            return IOC(json.loads(f.read())), key
        except (OSError, ValueError, KeyError, TypeError, zlib.error):
            # Unreadable reputation means no reputation (reported as not fresh), never a crash.
            return None, key


class Service:
    def __init__(self, config, *, kernel=None, clock=time.time):
        self.config = config
        self.clock = clock
        self.kernel = kernel or Kernel(config['bridge'], enforce=config['mode'] == 'enforce')
        self.protected = network_list(config['protected_networks'], minimum=1, maximum=64, min_prefix=16)
        self.scope = Scope(config)
        self.det = Detector(config)
        self.gaps = collections.Counter()
        self.follower = Follower(config['eve_file'], self.gaps)
        self.state_file = str(pathlib.Path(config['state_directory']) / 'history.json')
        self.lines = 0
        self.last_event = 0.0
        self.kernel_errors = 0
        self.event_errors = 0
        self.set_full = 0
        self.decisions_logged = 0
        self.ioc_key = None
        self.stop = False
        self.started = clock()

    def prepare(self):
        result = self.kernel.ensure(self.protected, self.config['set_size'])
        now = self.clock()
        for name in SETS:
            for address, remaining in self.kernel.elements(name).items():
                if self.det.whitelisted(address, now) or Scope.inside(ipaddress.IPv4Address(address),
                                                                      self.scope.excluded):
                    # A new exception or own network takes effect at once, not after the TTL.
                    require(self.kernel.remove(address), 'cannot release a whitelisted address')
                elif name == 'scan_block' and remaining > 0:
                    self.det.active[address] = now + remaining
        self.det.history, _ = load_history(self.state_file, now,
                                           self.det.history_seconds)
        return result

    def refresh_ioc(self):
        try:
            info = os.stat(self.config['ioc_file'])
            key = (info.st_ino, info.st_size, info.st_mtime_ns)
        except OSError:
            self.det.ioc, self.ioc_key = None, None
            return
        if key != self.ioc_key:
            self.det.ioc, self.ioc_key = load_ioc(self.config['ioc_file'])

    def apply(self, decision, now):
        src, block = decision['src_ip'], decision['action'] == 'block'
        if block and sum(1 for v in self.det.active.values() if v > now) > self.config['set_size']:
            # Fail open: no new element, the decision is still reported.
            self.set_full += 1
            status = 'set_full'
        elif self.kernel.set('scan_block' if block else 'scan_record', src, decision['ttl_seconds']):
            status = 'added'
        else:
            self.kernel_errors += 1
            status = 'error'
        if block and status != 'added':
            self.det.block_failed(now)
        elif block and decision['handshakes'] and self.config['mode'] == 'enforce':
            # Only a block that really drops can hurt a client.
            self.det.counts['handshake_blocks:' + decision['reputation']['status']] += 1
        try:
            append_event(self.config['decision_log'], event(decision, self.config, status))
            self.decisions_logged += 1
            save_history(self.state_file, self.det.history)
        except OSError:
            # A full disk must not stop the detector; the counter raises the alert.
            self.event_errors += 1

    def process(self, raw, now):
        self.lines += 1
        decision = None
        alert = classify_alert(raw, self.scope)
        if alert is not None:
            decision = self.det.observe_alert(*alert, now)
        else:
            parsed = classify(raw, self.scope)
            if parsed is None:
                return None
            if parsed[4] is not None and parsed[4] <= now + MAX_CLOCK_SKEW:
                self.last_event = max(self.last_event, parsed[4])
            decision = self.det.observe(*parsed, now)
        if decision is not None:
            self.apply(decision, now)
        return decision

    def write_metrics(self, now, *, up=True):
        text = metrics_text(self.det, self.config, self.gaps, now, lines=self.lines, last_event=self.last_event,
                            kernel=self.kernel.state(self.protected, self.config['set_size']),
                            kernel_errors=self.kernel_errors, event_errors=self.event_errors,
                            set_full=self.set_full, decisions_logged=self.decisions_logged, started=self.started,
                            eve_available=self.follower.available, eve_backlog=self.follower.backlog(), up=up)
        try:
            atomic(self.config['metrics_file'], text)
        except OSError:
            # A full disk must not stop the detector; stale metrics raise the alert.
            self.event_errors += 1

    def run(self, *, iterations=None):
        last_sweep = last_metrics = last_ioc = 0.0
        loops = 0
        while not self.stop and (iterations is None or loops < iterations):
            loops += 1
            now = self.clock()
            if not 0 <= now - last_ioc < IOC_CHECK_SECONDS:  # also after the clock was set back
                self.refresh_ioc()
                last_ioc = now
            batch = self.follower.read()
            for raw in batch:
                self.process(raw, self.clock())
            now = self.clock()
            if not 0 <= now - last_sweep < SWEEP_SECONDS:
                self.det.sweep(now)
                last_sweep = now
            if not 0 <= now - last_metrics < METRICS_SECONDS:
                self.write_metrics(now)
                last_metrics = now
            if not batch and iterations is None:
                time.sleep(0.5)
        # A stopped detector says so; the kernel elements expire by their own TTL.
        self.write_metrics(self.clock(), up=iterations is not None)


def replay(config, paths, *, ioc_path=None):
    """Offline evaluation on EVE files with the evidence clock; no kernel, no log."""
    scope = Scope(config)
    det = Detector(config)
    if ioc_path:
        det.ioc, _ = load_ioc(ioc_path)
        if det.ioc is not None:
            det.reputation_time = det.ioc.fetched
    decisions = []
    last_sweep = 0.0
    for path in paths:
        opener = gzip.open if str(path).endswith('.gz') else open
        with opener(path, 'rb') as f:
            for raw in f:
                if len(raw) > MAX_RECORD:
                    continue
                # Evidence clock: the decision time is the time of the crossing record.
                alert = classify_alert(raw, scope)
                if alert is not None:
                    decision = det.observe_alert(*alert, max(alert[2], det.clock))
                else:
                    parsed = classify(raw, scope)
                    if parsed is None:
                        continue
                    decision = det.observe(*parsed, det.clock if parsed[4] is None else max(parsed[4], det.clock))
                if decision:
                    decisions.append({k: decision[k] for k in (
                        'src_ip', 'action', 'reasons', 'techniques', 'reputation', 'failed_pairs', 'ports', 'targets',
                        'handshakes', 'detection_seconds', 'ttl_seconds', 'repeat')} | {
                        'threshold_at': iso(decision['threshold_unix'])})
                if det.clock - last_sweep >= SWEEP_SECONDS:
                    det.sweep(det.clock)
                    last_sweep = det.clock
    return {'decisions': decisions, 'flows': dict(det.flows), 'counts': dict(det.counts)}


def read_config(path):
    with open(path, 'rb') as f:
        info = os.fstat(f.fileno())
        require(stat.S_ISREG(info.st_mode) and info.st_size <= 1024 * 1024, 'configuration file bound')
        return load_config(f.read())


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument('command', choices=('check', 'prepare', 'run', 'verify', 'unblock', 'withdraw', 'replay'))
    parser.add_argument('--config', required=True)
    parser.add_argument('--eve', action='append', default=[], help='replay: EVE file (plain or .gz)')
    parser.add_argument('--ioc', help='replay: IOC snapshot (ioc.json)')
    parser.add_argument('--address', help='unblock: IPv4 address to release')
    args = parser.parse_args(argv)
    config = read_config(args.config)
    if args.command == 'check':
        print(json.dumps({'schema': config['schema'], 'mode': config['mode'], 'sensor_id': config['sensor_id'],
                          'whitelist': len(config['whitelist'])}))
        return 0
    if args.command == 'replay':
        print(json.dumps(replay(config, args.eve, ioc_path=args.ioc), sort_keys=True))
        return 0
    kernel = Kernel(config['bridge'], enforce=config['mode'] == 'enforce')
    if args.command == 'verify':
        rows = kernel.table()
        protected = network_list(config['protected_networks'], minimum=1, maximum=64, min_prefix=16)
        problems = ['missing'] if rows is None else kernel.conforms(rows, protected, config['set_size'])
        print(json.dumps({'mode': config['mode'], 'problems': problems}))
        return 1 if problems else 0
    if args.command == 'unblock':
        # The running detector still ignores the address until the old TTL ends, so the
        # release holds for that time. A permanent exception belongs in the whitelist.
        require(args.address, 'unblock requires --address')
        rows = kernel.table()
        require(rows is not None and [x['table'].get('comment') for x in rows if 'table' in x] == [OWNER],
                'own scan table required')
        require(kernel.remove(args.address), 'kernel refused the release')
        print(json.dumps({'released': args.address}))
        return 0
    if args.command == 'withdraw' or (args.command == 'prepare' and config['mode'] == 'off'):
        print(json.dumps({'table': kernel.withdraw()}))
        return 0
    if args.command == 'prepare':
        service = Service(config, kernel=kernel)
        print(json.dumps({'table': service.prepare()}))
        return 0
    if config['mode'] == 'off':
        print(json.dumps({'mode': 'off'}))
        return 0
    service = Service(config, kernel=kernel)
    service.prepare()

    def stop(_signum, _frame):
        service.stop = True
    signal.signal(signal.SIGTERM, stop)
    signal.signal(signal.SIGINT, stop)
    service.run()
    return 0


if __name__ == '__main__':
    sys.exit(main())
