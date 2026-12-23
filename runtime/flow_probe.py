"""Read-only first-packet observation on guest taps and the public uplink.

The kernel object (bpf/flow_probe.c) is loaded by bpftool and pinned. This
daemon attaches the pinned programs with TCX (never clsact: libvirt bandwidth
limits own the ingress qdisc on guest taps), drains the bounded record queue,
maps taps to libvirt domains and writes bounded JSONL records, observe-only
behaviour events and aggregate Prometheus metrics.

It never drops, redirects or modifies packets, never calls a cloud API and
never blocks traffic. Detach removes only the programs it owns, identified by
their pinned file descriptors, preserving other TCX attachments.
"""
from __future__ import annotations

import argparse
from collections import OrderedDict
import ctypes
import ipaddress
import json
import math
import os
from pathlib import Path
import re
import socket
import stat
import struct
import subprocess
import sys
import time
import xml.etree.ElementTree as ET

# --- bpf(2) -----------------------------------------------------------------
SYS_BPF = 321  # x86_64
CMD_MAP_LOOKUP = 1
CMD_MAP_DELETE = 3
CMD_MAP_GET_NEXT_KEY = 4
CMD_OBJ_GET = 7
CMD_PROG_ATTACH = 8
CMD_PROG_DETACH = 9
CMD_OBJ_GET_INFO_BY_FD = 15
CMD_PROG_QUERY = 16
CMD_MAP_LOOKUP_AND_DELETE = 21
TCX_INGRESS = 46
TCX_EGRESS = 47

# Exactly the files installed next to this module (ansible/flow.yml pins). dns_ioc
# (D7 catalog contract) imports egress_model; both must ship with the probe.
BUNDLE_FILES = ('flow_probe.py', 'flow_ship.py', 'dns_ioc.py', 'egress_model.py', 'flow_probe.o')
PROGRAMS = ('flow_guest_out', 'flow_guest_in', 'flow_uplink')
MAPS = ('flow_records', 'flow_counters', 'flow_stats', 'flow_dns')

RECORD = struct.Struct('<QIIIIHHHBBII')  # struct flow_record, 40 bytes, no padding
COUNTER_FIELDS = ('packets_out', 'bytes_out', 'syn_out', 'udp_out', 'synack_in', 'rst_in')
SVC_NAMES = ('other', 'ssh', 'telnet', 'smtp', 'smb', 'rdp', 'vnc')
COUNTERS = struct.Struct('<' + 'Q' * (len(COUNTER_FIELDS) + len(SVC_NAMES)))
SIDES = {1: 'guest', 2: 'uplink'}
DNS_RECORD = struct.Struct('<QIIIHHHH128sI')  # struct dns_record, 160 bytes

_libc = None


def _sys():
    global _libc
    if _libc is None:
        _libc = ctypes.CDLL(None, use_errno=True)
        _libc.syscall.restype = ctypes.c_long
    return _libc


def bpf(cmd, attr):
    buf = ctypes.create_string_buffer(bytes(attr), len(attr))
    ret = _sys().syscall(SYS_BPF, cmd, buf, len(attr))
    if ret < 0:
        err = ctypes.get_errno()
        raise OSError(err, f'bpf cmd {cmd}: {os.strerror(err)}')
    return ret, buf.raw


def obj_get(path):
    p = ctypes.create_string_buffer(os.fsencode(path))
    attr = struct.pack('<QIIi4x', ctypes.addressof(p), 0, 0, 0)
    fd, _ = bpf(CMD_OBJ_GET, attr)
    return fd


def prog_id(fd):
    info = ctypes.create_string_buffer(256)
    attr = struct.pack('<IIQ', fd, len(info), ctypes.addressof(info))
    bpf(CMD_OBJ_GET_INFO_BY_FD, attr)
    return struct.unpack_from('<I', info.raw, 4)[0]


def prog_attach_attr(ifindex, prog_fd, attach_type):
    # target_ifindex, attach_bpf_fd, attach_type, attach_flags, replace_bpf_fd,
    # relative_fd, expected_revision (u64)
    return struct.pack('<IIIIIIQ', ifindex, prog_fd, attach_type, 0, 0, 0, 0)


def tcx_attach(ifindex, prog_fd, attach_type):
    bpf(CMD_PROG_ATTACH, prog_attach_attr(ifindex, prog_fd, attach_type))


def tcx_detach(ifindex, prog_fd, attach_type):
    bpf(CMD_PROG_DETACH, prog_attach_attr(ifindex, prog_fd, attach_type))


def tcx_query(ifindex, attach_type, cap=64):
    ids = (ctypes.c_uint32 * cap)()
    attr = struct.pack('<IIIIQI4xQQQQ', ifindex, attach_type, 0, 0,
                       ctypes.addressof(ids), cap, 0, 0, 0, 0)
    _, out = bpf(CMD_PROG_QUERY, attr)
    count = struct.unpack_from('<I', out, 24)[0]
    return list(ids[:min(count, cap)])


def map_delete(fd, key_raw):
    """Delete one map key; an already missing key is not an error."""
    key = ctypes.create_string_buffer(key_raw, len(key_raw))
    try:
        bpf(CMD_MAP_DELETE, struct.pack('<I4xQQQ', fd, ctypes.addressof(key), 0, 0))
    except OSError as e:
        if e.errno != 2:
            raise


def map_pop(fd, size):
    val = ctypes.create_string_buffer(size)
    attr = struct.pack('<I4xQQQ', fd, 0, ctypes.addressof(val), 0)
    try:
        bpf(CMD_MAP_LOOKUP_AND_DELETE, attr)
    except OSError as e:
        if e.errno == 2:  # ENOENT: queue empty
            return None
        raise
    return val.raw


def map_items(fd, key_size, val_size, limit=100000):
    key = ctypes.create_string_buffer(key_size)
    nxt = ctypes.create_string_buffer(key_size)
    val = ctypes.create_string_buffer(val_size)
    first = True
    out = []
    while len(out) < limit:
        attr = struct.pack('<I4xQQQ', fd, 0 if first else ctypes.addressof(key),
                           ctypes.addressof(nxt), 0)
        try:
            bpf(CMD_MAP_GET_NEXT_KEY, attr)
        except OSError as e:
            if e.errno == 2:
                break
            raise
        first = False
        ctypes.memmove(key, nxt, key_size)
        attr = struct.pack('<I4xQQQ', fd, ctypes.addressof(key), ctypes.addressof(val), 0)
        try:
            bpf(CMD_MAP_LOOKUP, attr)
        except OSError as e:
            if e.errno == 2:
                continue
            raise
        out.append((key.raw, val.raw))
    return out


# --- pure helpers (unit-tested) ----------------------------------------------
def ip4(value):
    return socket.inet_ntoa(struct.pack('<I', value))


def tai_offset_ns():
    return time.clock_gettime_ns(time.CLOCK_TAI) - time.clock_gettime_ns(time.CLOCK_REALTIME)


def decode_record(raw, offset_ns):
    ts, ifindex, saddr, daddr, seq, sport, dport, ip_id, ttl, side, _, _ = RECORD.unpack(raw)
    return {
        'ts_ns': ts - offset_ns, 'ifindex': ifindex, 'side': SIDES.get(side, 'unknown'),
        'src_ip': ip4(saddr), 'src_port': sport, 'dst_ip': ip4(daddr), 'dst_port': dport,
        'isn': seq, 'ttl': ttl, 'ip_id': ip_id,
    }


def decode_counters(raw):
    vals = COUNTERS.unpack(raw[:COUNTERS.size])
    out = dict(zip(COUNTER_FIELDS, vals))
    out['svc_syn'] = dict(zip(SVC_NAMES, vals[len(COUNTER_FIELDS):]))
    return out


def parse_qname(payload):
    """First question name of an ordinary DNS query, lower-case, no trailing dot.

    Returns None for responses, non-QUERY opcodes, compression in the question,
    truncated or oversized names. The name is used only for an in-memory
    catalog comparison and is never written unless it matches."""
    if len(payload) < 13:
        return None
    flags = int.from_bytes(payload[2:4], 'big')
    qdcount = int.from_bytes(payload[4:6], 'big')
    if flags & 0x8000 or (flags >> 11) & 0xF or qdcount < 1:
        return None
    labels, i = [], 12
    while True:
        if i >= len(payload):
            return None
        n = payload[i]
        if n == 0:
            break
        if n & 0xC0 or n > 63 or i + 1 + n > len(payload):
            return None
        label = payload[i + 1:i + 1 + n]
        try:
            labels.append(label.decode('ascii').lower())
        except UnicodeDecodeError:
            return None
        i += 1 + n
    name = '.'.join(labels)
    return name if 0 < len(name) <= 253 else None


def decode_dns(raw, offset_ns):
    ts, ifindex, saddr, daddr, sport, dport, length, _, payload, _ = DNS_RECORD.unpack(raw)
    return {'ts_ns': ts - offset_ns, 'ifindex': ifindex, 'src_ip': ip4(saddr), 'dst_ip': ip4(daddr),
            'src_port': sport, 'dst_port': dport, 'qname': parse_qname(payload[:min(length, 128)])}


def load_domain_catalog(path):
    """Qualified ThreatFox domain catalog shared with the DNS IOC module.

    Accepts the DNS IOC cache wrapper ({"catalog": {...}}) or a bare catalog and
    validates it with the same DomainCatalog contract (freshness, expiry, form).

    The probe runs as `python3 -I` (isolated: the script directory is not on
    sys.path), so the sibling module is imported from the bundle explicitly. A
    missing module is a catalog error (D7 paused), never a probe crash."""
    here = str(Path(__file__).resolve().parent)
    if here not in sys.path:
        sys.path.insert(0, here)
    try:
        from dns_ioc import DomainCatalog
    except ImportError as e:
        raise ValueError(f'dns_ioc module unavailable: {e}') from e
    value = json.loads(Path(path).read_text(encoding='utf-8'))
    if isinstance(value, dict) and 'catalog' in value:
        value = value['catalog']
    return DomainCatalog(value)


# --- clock (G7) --------------------------------------------------------------
TIME_ERROR = 5
STA_UNSYNC = 0x0040


def decode_timex(ret, raw):
    """(synced, maxerror_seconds, esterror_seconds) from adjtimex(2) output."""
    _modes, _offset, _freq, maxerror, esterror, status = struct.unpack_from('<I4xqqqqi', raw, 0)
    synced = ret != TIME_ERROR and not status & STA_UNSYNC
    return synced, maxerror / 1e6, esterror / 1e6


def clock_state():
    buf = ctypes.create_string_buffer(256)  # struct timex, modes=0: read only
    ret = _sys().adjtimex(buf)
    if ret < 0:
        return False, float('inf'), float('inf')
    return decode_timex(ret, buf.raw)


# --- reference correlation (input to the central correlator) -----------------
def correlate(guest, uplink, window_s=2.0, max_dt_s=0.05):
    """Join guest SYN records with uplink records of the same SYN.

    Key: (dst_ip, dst_port, isn) with TTL decremented by exactly one hop and a
    time window. SYN retransmissions share the ISN, so a key can carry several
    records on both sides. The constant clock offset between hosts is first
    estimated as the median delay of keys with exactly one record per side; then
    records are assigned one-to-one, nearest to the skew-corrected time first,
    so an uplink record is never used twice. A key whose uplink records name
    more than one public source, or guest records of more than one connection,
    is ambiguous and never confident."""
    def key(r):
        return (r['dst_ip'], r['dst_port'], r['isn'])

    gk, uk = {}, {}
    for i, g in enumerate(guest):
        gk.setdefault(key(g), []).append(i)
    for j, u in enumerate(uplink):
        uk.setdefault(key(u), []).append(j)

    def ok(g, u):
        return u['ttl'] == g['ttl'] - 1 and abs(u['ts_ns'] - g['ts_ns']) <= window_s * 1e9

    unique = sorted((uplink[uk[k][0]]['ts_ns'] - guest[gi[0]]['ts_ns']) / 1e9
                    for k, gi in gk.items() if len(gi) == 1 and len(uk.get(k, [])) == 1
                    and ok(guest[gi[0]], uplink[uk[k][0]]))
    skew = unique[len(unique) // 2] if unique else 0.0

    edges = []
    for k, gi in gk.items():
        for i in gi:
            for j in uk.get(k, []):
                if ok(guest[i], uplink[j]):
                    dt = (uplink[j]['ts_ns'] - guest[i]['ts_ns']) / 1e9
                    edges.append((abs(dt - skew), i, j, dt))
    edges.sort()
    used_g, used_u, best = set(), set(), {}
    for cost, i, j, dt in edges:
        if i in used_g or j in used_u:
            continue
        used_g.add(i)
        used_u.add(j)
        best[i] = (j, dt)
    pairs = []
    for i, g in enumerate(guest):
        if i not in best:
            pairs.append({'guest': g, 'uplink': None, 'ambiguous': False, 'confident': False})
            continue
        j, dt = best[i]
        sources = {(uplink[x]['src_ip'], uplink[x]['src_port']) for x in uk[key(g)] if ok(g, uplink[x])}
        # Competing guests: different connections (source tuple or tap) under the
        # same key within the window. Retransmissions of one connection share it.
        rivals = {(guest[y]['src_ip'], guest[y]['src_port'], guest[y].get('iface'), guest[y].get('vm_uuid'))
                  for y in gk[key(g)] if abs(guest[y]['ts_ns'] - g['ts_ns']) <= 2 * window_s * 1e9}
        amb = len(sources) > 1 or len(rivals) > 1
        pairs.append({'guest': g, 'uplink': uplink[j], 'ambiguous': amb, 'dt_s': dt,
                      'confident': not amb and bool(unique) and abs(dt - skew) <= max_dt_s})
    return pairs, skew


SYSTEM_VM = re.compile(r'^[rsv]-\d+-VM$')


def parse_domain_xml(text):
    """Return (uuid, name, [(target_dev, mac)]) from a libvirt domain XML."""
    root = ET.fromstring(text)
    if root.tag == 'domstatus':
        root = root.find('domain')
    if root is None:
        raise ValueError('no domain element')
    uuid = (root.findtext('uuid') or '').strip()
    name = (root.findtext('name') or '').strip()
    nics = []
    for iface in root.findall('./devices/interface'):
        t = iface.find('target')
        m = iface.find('mac')
        if t is not None and t.get('dev'):
            nics.append((t.get('dev'), m.get('address') if m is not None else None))
    return uuid, name, nics


def tap_map(state_dir='/run/libvirt/qemu'):
    out = {}
    for p in sorted(Path(state_dir).glob('*.xml')):
        try:
            uuid, name, nics = parse_domain_xml(p.read_text(encoding='utf-8'))
        except (OSError, ET.ParseError, ValueError):
            continue
        for dev, mac in nics:
            out[dev] = {'vm_uuid': uuid, 'vm_name': name, 'mac': mac,
                        'system_vm': bool(SYSTEM_VM.match(name))}
    return out


class _Recent:
    """Distinct keys last seen within a window, bounded to `cap` entries.

    Insertion order follows the last sighting, so the oldest entry is evicted
    first. A full structure means "at least cap distinct keys" - enough for a
    threshold comparison - while memory stays constant under a flood."""
    __slots__ = ('cap', 'seen')

    def __init__(self, cap):
        self.cap = cap
        self.seen = {}

    def add(self, key, ts):
        seen = self.seen
        if key in seen:
            del seen[key]
        elif len(seen) >= self.cap:
            del seen[next(iter(seen))]
        seen[key] = ts

    def prune(self, cutoff):
        seen = self.seen
        for key in [k for k, ts in seen.items() if ts < cutoff]:
            del seen[key]
        return len(seen)


class _VmState:
    __slots__ = ('per_second', 'dsts', 'fanout')

    def __init__(self, cap):
        self.per_second = {}
        self.dsts = _Recent(cap)
        self.fanout = {}


class Window:
    """Per-VM sliding behaviour state (observe-only detectors D1-D3).

    Memory per VM is bounded independently of the record rate: per-second
    counters for D1 and capped recent-destination sets for D2 and D3, so a SYN
    flood costs constant memory and constant evaluation time."""
    def __init__(self, seconds=60, cap=4096, service_ports=None):
        self.seconds = seconds
        self.cap = cap
        self.service_ports = frozenset(service_ports if service_ports is not None
                                       else DEFAULTS['thresholds']['service_ports'])
        self.rows = {}

    def add(self, vm, ts_s, dst, dport):
        st = self.rows.get(vm)
        if st is None:
            st = self.rows[vm] = _VmState(self.cap)
        sec = int(ts_s)
        st.per_second[sec] = st.per_second.get(sec, 0) + 1
        st.dsts.add(dst, ts_s)
        if dport in self.service_ports:
            fan = st.fanout.get(dport)
            if fan is None:
                fan = st.fanout[dport] = _Recent(self.cap)
            fan.add(dst, ts_s)

    def evaluate(self, now_s, thresholds):
        events = []
        cutoff = now_s - self.seconds
        ports = set(thresholds.get('service_ports', ()))
        for vm, st in list(self.rows.items()):
            for sec in [s for s in st.per_second if s < int(cutoff)]:
                del st.per_second[sec]
            count = sum(st.per_second.values())
            distinct = st.dsts.prune(cutoff)
            fan = 0
            for port, recent in list(st.fanout.items()):
                n = recent.prune(cutoff)
                if not n:
                    del st.fanout[port]
                elif port in ports:
                    fan = max(fan, n)
            if not st.per_second and not distinct:
                del self.rows[vm]
                continue
            checks = {
                'D1_new_conn_rate': count / self.seconds,
                'D2_distinct_dst': distinct,
                'D3_service_fanout': fan,
            }
            for name, value in checks.items():
                limit = thresholds.get(name)
                if limit is not None and value >= limit:
                    events.append({'detector': name, 'vm_uuid': vm, 'value': round(value, 3),
                                   'threshold': limit, 'window_s': self.seconds})
        return events


class FailWindow:
    """D4: share of the VM's own TCP connection attempts left without a SYN-ACK.

    The kernel keeps cumulative counters per guest tap: `syn_out` (SYN without ACK
    sent by the VM, retransmissions included), `synack_in` and `rst_in` (replies
    towards the VM). Each cycle adds the per-tap delta to per-second buckets of
    the VM. A tap whose ifindex now belongs to another VM, or whose counters went
    backwards (map entry recreated), only sets a new baseline, never a delta; so
    does a gap longer than `max_gap` (the delta could not be placed in time).
    Inbound connections to the VM do not count: their SYN-ACK leaves the VM.
    SYNs from the last `grace` seconds are not judged yet (their replies may still
    be on the way); replies are counted over the whole window.

    D6 reuses the same per-tap deltas of `packets_out`/`bytes_out` (every frame the
    VM sends: IPv4 with all fragments, IPv6 and the rest, private destinations
    included): the average packet and bit rate over the last `seconds`, each delta
    spread evenly over the seconds of its sampling interval. A window shortened by
    lost continuity only lowers the rate, so it can miss, never invent, an event.

    `now_s` is a monotonic clock: the counters carry no timestamps, and a wall
    clock stepped back would put two periods into the same seconds."""

    def __init__(self, seconds=60, grace=5, max_gap=30):
        self.seconds = seconds
        self.grace = grace
        self.max_gap = max_gap
        # ifindex -> (sample time, (vm, syn_out, synack_in, rst_in, packets_out, bytes_out))
        self.prev = {}
        # vm -> {second: [syn_out, synack_in, rst_in, packets_out, bytes_out]}
        self.rows = {}

    def update(self, now_s, taps):
        """taps: {ifindex: (vm_uuid, syn_out, synack_in, rst_in, packets_out, bytes_out)}
        of current guest taps."""
        sec = int(now_s)
        for idx, cur in taps.items():
            seen = self.prev.get(idx)
            self.prev[idx] = (now_s, cur)
            if seen is None:
                continue
            at, old = seen
            if (now_s - at > self.max_gap or old[0] != cur[0]
                    or any(c < o for c, o in zip(cur[1:], old[1:]))):
                # Continuity lost: the VM's collected window no longer has matching
                # replies, so it is dropped rather than judged half-complete.
                self.rows.pop(old[0], None)
                self.rows.pop(cur[0], None)
                continue
            delta = [c - o for c, o in zip(cur[1:], old[1:])]
            if not any(delta):
                continue
            rows = self.rows.setdefault(cur[0], {})
            bucket = rows.setdefault(sec, [0] * len(delta))
            for i, d in enumerate(delta[:3]):
                bucket[i] += d
            # D6 volume is a rate: spread it over the seconds it was sent in, so a
            # long sampling interval never pushes older traffic into the window.
            span = now_s - at
            for s in range(int(at), sec + 1):
                part = (min(s + 1, now_s) - max(s, at)) / span if span > 0 else 1.0
                if part <= 0:
                    continue
                b = rows.setdefault(s, [0] * len(delta))
                for i, d in enumerate(delta[3:], start=3):
                    b[i] += d * part
        for idx in [i for i in self.prev if i not in taps]:
            # Tap gone (migration, shutdown): its replies may now arrive elsewhere,
            # so the VM's window here is incomplete and is dropped with the baseline.
            self.rows.pop(self.prev.pop(idx)[1][0], None)

    def invalidate(self, ifindexes):
        """Forget baselines (and the VM windows) of taps whose measurement had a gap."""
        for idx in ifindexes:
            seen = self.prev.pop(idx, None)
            if seen is not None:
                self.rows.pop(seen[1][0], None)

    def evaluate(self, now_s, thresholds):
        limit = thresholds.get('D4_failed_conn_ratio')
        min_syn = max(int(thresholds.get('D4_min_syn', DEFAULTS['thresholds']['D4_min_syn'])), 1)
        bps_limit = thresholds.get('D6_out_bps')
        pps_limit = thresholds.get('D6_out_pps')
        judged = int(now_s - self.grace)          # SYNs at or after this second wait
        cutoff = judged - self.seconds
        start = now_s - self.seconds              # D6: the window (start, now]
        events = []
        for vm, secs in list(self.rows.items()):
            for s in [s for s in secs if s < cutoff]:
                del secs[s]
            if not secs:
                del self.rows[vm]
                continue
            if bps_limit is not None or pps_limit is not None:
                # Bucket s holds [s, s+1); the one straddling `start` counts in part.
                weight = {s: min(1.0, s + 1 - start) for s in secs if s + 1 > start}
                packets = sum(secs[s][3] * w for s, w in weight.items())
                bits = 8 * sum(secs[s][4] * w for s, w in weight.items())
                pps, bps = packets / self.seconds, bits / self.seconds
                over = [(m, v, lim) for m, v, lim in (('bps', bps, bps_limit), ('pps', pps, pps_limit))
                        if lim is not None and v >= lim]
                if over:
                    measure, value, lim = over[0]
                    events.append({'detector': 'D6_out_volume', 'vm_uuid': vm, 'measure': measure,
                                   'value': round(value, 3), 'threshold': lim,
                                   'window_s': self.seconds, 'out_bps': round(bps),
                                   'out_pps': round(pps, 1)})
            if limit is None:
                continue
            syn = sum(b[0] for s, b in secs.items() if s < judged)
            synack = sum(b[1] for b in secs.values())
            rst = sum(b[2] for b in secs.values())
            if syn < min_syn:
                continue
            ratio = max(0, syn - synack) / syn
            if ratio >= limit:
                events.append({'detector': 'D4_failed_conn_ratio', 'vm_uuid': vm,
                               'value': round(ratio, 3), 'threshold': limit,
                               'window_s': self.seconds, 'syn_out': syn,
                               'synack_in': synack, 'rst_in': rst})
        return events


def _ip_int(value):
    return struct.unpack('!I', socket.inet_aton(value))[0]


def parse_nets(nets):
    """IPv4 CIDR strings -> [(network int, mask int)]; ValueError on a bad entry."""
    if not isinstance(nets, (list, tuple)) or not all(isinstance(n, str) for n in nets):
        raise ValueError('networks must be a list of IPv4 CIDR strings')
    out = []
    for net in nets:
        n = ipaddress.IPv4Network(net, strict=False)   # AddressValueError is a ValueError
        out.append((int(n.network_address), int(n.netmask)))
    return out


# Never beaconing targets: private, shared (CGNAT), loopback, link-local.
D5_ALWAYS_EXCLUDED = ('10.0.0.0/8', '172.16.0.0/12', '192.168.0.0/16', '100.64.0.0/10',
                      '127.0.0.0/8', '169.254.0.0/16')


D5_RECENT_S = 3600           # a pair frequent enough is judged on its last hour
D5_HISTORY_MAX_S = 86400     # connection history the probe may be asked to keep


def d5_history_s(thresholds):
    """Seconds of history needed to see `D5_min_conn` connections of the slowest
    reportable beacon (`D5_max_interval_s`), with a margin for evaluation delay."""
    d = DEFAULTS['thresholds']
    conn = max(int(thresholds.get('D5_min_conn', d['D5_min_conn'])), 3)
    slowest = float(thresholds.get('D5_max_interval_s', d['D5_max_interval_s']))
    return max(D5_RECENT_S, math.ceil(conn * slowest) + 120)


class BeaconWindow:
    """D5: regular connections of a VM to the same public destination (C2 beaconing).

    Per (vm, dst, dport) the start times of distinct TCP connections (a SYN with
    the ISN of the previous one is a retransmission, not a connection) over the
    last `seconds` (see `d5_history_s`), at most `max_ts` each. A pair is reported
    when it has at least `D5_min_conn` connections, a mean interval within
    [`D5_min_interval_s`, `D5_max_interval_s`] and a coefficient of variation of
    the intervals <= `D5_beacon_cv`; then not again for `report_s` (one event a
    day for a steady legitimate poller). A pair with `D5_min_conn` connections in
    the last hour is judged on that hour, only a slower one on the whole history:
    older traffic never hides a frequent beacon that has just become regular.

    Private ranges and `D5_exclude_nets` (e.g. the operator's own public pool) are
    ignored. A pair with fewer than `D5_min_conn` connections is forgotten once it
    has been silent for longer than the coefficient of variation allows (`idle_s`):
    no reportable series can contain such a gap, and one-off destinations do not
    fill the cap. At the cap the VM with the most pairs loses its least recently
    seen one, so a scan costs constant memory and time and does not push out the
    pairs of quiet neighbours. Evaluation runs at most every `eval_s` seconds."""

    def __init__(self, seconds=7320, cap=16384, max_ts=64, report_s=86400, eval_s=60, exclude_nets=()):
        self.seconds = seconds
        self.recent = min(seconds, D5_RECENT_S)
        self.cap = cap
        self.max_ts = max_ts
        self.report_s = report_s
        self.eval_s = eval_s
        self.exclude = parse_nets(D5_ALWAYS_EXCLUDED + tuple(exclude_nets))
        # vm -> OrderedDict {(dst, dport): {isn: first seen ts}}, least recently seen
        # first. A plain dict would rescan its deleted head on every eviction.
        self.vms = {}
        self.total = 0      # pairs of all VMs
        self.reported = {}  # (vm, dst, dport) -> time of the last event, oldest first
        self.last_eval = float('-inf')

    def excluded(self, dst):
        try:
            ip = _ip_int(dst)
        except OSError:
            return True
        return any(ip & mask == net for net, mask in self.exclude)

    def add(self, vm, ts_s, dst, dport, isn):
        if self.excluded(dst):
            return
        pairs = self.vms.get(vm)
        if pairs is None:
            pairs = self.vms[vm] = OrderedDict()
        key = (dst, dport)
        st = pairs.get(key)
        if st is None:
            if self.total >= self.cap:
                max(self.vms.values(), key=len).popitem(last=False)
                self.total -= 1
            st = pairs[key] = {}
            self.total += 1
        else:
            pairs.move_to_end(key)
        if isn in st:
            return                           # retransmission of a known connection
        st[isn] = ts_s
        if len(st) > self.max_ts:
            del st[next(iter(st))]

    def idle_s(self, limit, hi):
        """Longest gap possible in a reportable pair. Among n gaps with mean m <= hi
        and a coefficient of variation <= limit none exceeds m * (1 + limit * sqrt(n))."""
        return hi * (1 + limit * self.max_ts ** 0.5)

    def _forget_report(self):
        """Evict the oldest report of a pair no longer tracked; one always exists,
        since all reported pairs plus the one being reported exceed `cap`."""
        del self.reported[next(k for k in self.reported if k[1:] not in self.vms.get(k[0], ()))]

    def evaluate(self, now_s, thresholds):
        limit = thresholds.get('D5_beacon_cv')
        if abs(now_s - self.last_eval) < self.eval_s:   # a clock stepped back must not pause D5
            return []
        self.last_eval = now_s
        cutoff = now_s - self.seconds
        for key in [k for k, at in self.reported.items() if at <= now_s - self.report_s]:
            del self.reported[key]
        max_events = max(int(thresholds.get('D5_max_events', 100)), 1)
        d = DEFAULTS['thresholds']
        min_conn = min(max(int(thresholds.get('D5_min_conn', d['D5_min_conn'])), 3), self.max_ts)
        lo = float(thresholds.get('D5_min_interval_s', d['D5_min_interval_s']))
        hi = float(thresholds.get('D5_max_interval_s', d['D5_max_interval_s']))
        silent = now_s - (self.seconds if limit is None else self.idle_s(limit, hi))
        events = []
        for vm, pairs in list(self.vms.items()):
            for pair, st in list(pairs.items()):
                for isn in [i for i, t in st.items() if t < cutoff]:
                    del st[isn]
                if not st or len(st) < min_conn and next(reversed(st.values())) < silent:
                    del pairs[pair]
                    self.total -= 1
                    continue
                key = (vm, *pair)
                if limit is None or len(st) < min_conn or key in self.reported or len(events) >= max_events:
                    continue
                ts = sorted(st.values())         # CPUs may deliver records slightly out of order
                window = self.seconds
                recent = [t for t in ts if t >= now_s - self.recent]
                if len(recent) >= min_conn:
                    ts, window = recent, self.recent
                gaps = [b - a for a, b in zip(ts, ts[1:])]
                mean = sum(gaps) / len(gaps)
                if not lo <= mean <= hi:
                    continue
                cv = (sum((g - mean) ** 2 for g in gaps) / len(gaps)) ** 0.5 / mean
                if cv > limit:
                    continue
                if len(self.reported) >= self.cap:
                    self._forget_report()
                self.reported[key] = now_s
                events.append({'detector': 'D5_beaconing', 'vm_uuid': vm, 'dst_ip': pair[0],
                               'dst_port': pair[1], 'value': round(cv, 4), 'threshold': limit,
                               'interval_s': round(mean, 1), 'connections': len(ts),
                               'window_s': window})
            if not pairs:
                del self.vms[vm]
        return events


DEFAULTS = {
    'schema': 'cs-public0-flow-v1',
    'pin_dir': '/sys/fs/bpf/cs-public0-flow',
    'object': '/usr/local/lib/cs-public0/flow_probe.o',
    'guest_prefix': 'vnet',
    'uplink': '',
    'state_dir': '/run/libvirt/qemu',
    'spool_dir': '/var/lib/cs-public0-flow',
    'metrics_file': '/var/lib/prometheus/node-exporter/cs_public0_flow.prom',
    'sensor_id': '',
    'record_budget_per_cycle': 20000,
    'spool_max_files': 48,
    'spool_max_bytes': 2 * 1024 ** 3,
    'file_max_bytes': 256 * 1024 ** 2,
    'events_max_bytes': 16 * 1024 ** 2,
    'event_cooldown_seconds': 300,
    'dns_catalog_file': '',
    'dns_budget_per_cycle': 5000,
    'clock_max_error_ms': 500,
    'thresholds': {'D1_new_conn_rate': 50, 'D2_distinct_dst': 500, 'D3_service_fanout': 100,
                   'service_ports': [22, 23, 25, 445, 3389, 5900],
                   # D4: >= 90% of at least 300 own SYNs in 60 s without a SYN-ACK.
                   'D4_failed_conn_ratio': 0.9, 'D4_min_syn': 300,
                   # D6: average over 60 s of every frame the VM sends (IPv6 and
                   # private destinations included): 2 Gbit/s or 100k packets/s.
                   'D6_out_bps': 2_000_000_000, 'D6_out_pps': 100_000,
                   # D5: >= 12 connections to one public dst:port, mean interval
                   # 10-600 s, coefficient of variation of the intervals <= 0.1.
                   # The history kept follows from these values (d5_history_s).
                   'D5_beacon_cv': 0.1, 'D5_min_conn': 12, 'D5_min_interval_s': 10,
                   'D5_max_interval_s': 600, 'D5_exclude_nets': []},
}
POSITIVE = ('record_budget_per_cycle', 'spool_max_files', 'spool_max_bytes', 'file_max_bytes',
            'events_max_bytes', 'event_cooldown_seconds', 'dns_budget_per_cycle', 'clock_max_error_ms')


def _number(value):
    return isinstance(value, (int, float)) and not isinstance(value, bool) and math.isfinite(value)


def check_thresholds(th):
    """Refuse thresholds that would crash a detector or silently blind it. A missing
    or null limit switches its detector off, which is a legitimate choice."""
    if not isinstance(th, dict):
        raise ValueError('thresholds must be an object')
    unknown = set(th) - set(DEFAULTS['thresholds']) - {'D5_max_events'}
    if unknown:
        raise ValueError(f'unknown thresholds: {sorted(unknown)}')
    for name, value in th.items():
        if name == 'service_ports':
            if not isinstance(value, list) or not all(
                    isinstance(p, int) and not isinstance(p, bool) and 0 < p < 65536 for p in value):
                raise ValueError(f'{name} must be a list of ports')
        elif name == 'D5_exclude_nets':
            try:
                parse_nets(value)
            except ValueError as e:
                raise ValueError(f'{name}: {e}') from None
        elif value is None and name in ('D1_new_conn_rate', 'D4_failed_conn_ratio', 'D5_beacon_cv',
                                        'D6_out_bps', 'D6_out_pps'):
            continue
        elif not _number(value) or value < 0 or (value == 0 and name not in ('D4_min_syn', 'D5_min_interval_s')):
            raise ValueError(f'{name} must be a positive number')
    if (th.get('D4_failed_conn_ratio') or 0) > 1:
        raise ValueError('D4_failed_conn_ratio is a fraction, at most 1')
    if 'D3_service_fanout' in th and not th.get('service_ports'):
        raise ValueError('D3_service_fanout needs service_ports')
    d = DEFAULTS['thresholds']
    if (th.get('D5_min_interval_s', d['D5_min_interval_s'])
            > th.get('D5_max_interval_s', d['D5_max_interval_s'])):
        raise ValueError('D5_min_interval_s exceeds D5_max_interval_s')
    if d5_history_s(th) > D5_HISTORY_MAX_S:
        raise ValueError(f'D5_min_conn x D5_max_interval_s needs more than {D5_HISTORY_MAX_S} s of history')


def load_config(path):
    cfg = json.loads(Path(path).read_text(encoding='utf-8')) if path else {}
    out = dict(DEFAULTS)
    unknown = set(cfg) - set(DEFAULTS)
    if unknown:
        raise ValueError(f'unknown config keys: {sorted(unknown)}')
    out.update(cfg)
    if out['schema'] != DEFAULTS['schema']:
        raise ValueError('schema')
    if not re.fullmatch(r'[a-z][a-z0-9]{0,14}', out['guest_prefix']):
        raise ValueError('guest_prefix')
    if out['uplink'] and not re.fullmatch(r'[A-Za-z0-9._-]{1,15}', out['uplink']):
        raise ValueError('uplink')
    if not str(out['pin_dir']).startswith('/sys/fs/bpf/'):
        raise ValueError('pin_dir must be under /sys/fs/bpf')
    for k in POSITIVE:
        if not isinstance(out[k], int) or isinstance(out[k], bool) or out[k] <= 0:
            raise ValueError(k)
    if not isinstance(out['dns_catalog_file'], str) or (out['dns_catalog_file']
                                                       and not out['dns_catalog_file'].startswith('/')):
        raise ValueError('dns_catalog_file must be empty or absolute')
    if out['file_max_bytes'] > out['spool_max_bytes']:
        raise ValueError('file_max_bytes exceeds spool_max_bytes')
    check_thresholds(out['thresholds'])
    return out


def detach_config(path):
    """What `unload` and `status` need: the pin directory. A wrong value or unknown
    key elsewhere must not leave programs attached, or an old object loaded."""
    cfg = json.loads(Path(path).read_text(encoding='utf-8')) if path else {}
    pin_dir = str(cfg.get('pin_dir', DEFAULTS['pin_dir']))
    if not pin_dir.startswith('/sys/fs/bpf/'):
        raise ValueError('pin_dir must be under /sys/fs/bpf')
    return dict(DEFAULTS, pin_dir=pin_dir)


def metrics_text(m):
    lines = []
    for name, (kind, help_, value) in sorted(m.items()):
        lines += [f'# HELP cs_public0_flow_{name} {help_}', f'# TYPE cs_public0_flow_{name} {kind}']
        if isinstance(value, dict):
            for label, v in sorted(value.items()):
                lines.append(f'cs_public0_flow_{name}{{detector="{label}"}} {v}')
        else:
            lines.append(f'cs_public0_flow_{name} {value}')
    return '\n'.join(lines) + '\n'


def write_atomic(path, data):
    path = Path(path)
    tmp = path.with_name(f'.{path.name}.{os.getpid()}.tmp')
    tmp.write_text(data, encoding='utf-8')
    os.replace(tmp, path)


# --- private spool -----------------------------------------------------------
def secure_dir(path):
    """Create or tighten a root-private directory; refuse links and foreign owners."""
    p = Path(path)
    try:
        os.mkdir(p, 0o700)
    except FileExistsError:
        pass
    st = os.lstat(p)
    if stat.S_ISLNK(st.st_mode) or not stat.S_ISDIR(st.st_mode):
        raise ValueError(f'{p} is not a real directory')
    if st.st_uid != os.geteuid():
        raise ValueError(f'{p} owned by another user')
    if stat.S_IMODE(st.st_mode) & 0o077:
        os.chmod(p, 0o700)
    return p


def open_private(path):
    flags = os.O_WRONLY | os.O_APPEND | os.O_CREAT | getattr(os, 'O_NOFOLLOW', 0) | getattr(os, 'O_CLOEXEC', 0)
    fd = os.open(path, flags, 0o600)
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise ValueError(f'{path} is not a regular file')
        if st.st_uid != os.geteuid() or st.st_nlink != 1:
            raise ValueError(f'{path} has a foreign owner or extra hard links')
        if stat.S_IMODE(st.st_mode) & 0o077:
            os.fchmod(fd, 0o600)
        return os.fdopen(fd, 'a', encoding='utf-8')
    except Exception:
        os.close(fd)
        raise


def prune_spool(directory, current, max_files, max_bytes):
    """Delete oldest record files beyond the count/byte budget; never the current one."""
    files = sorted(Path(directory).glob('records-*.jsonl'))
    sizes = {f: f.stat().st_size for f in files}
    removed = 0
    total = sum(sizes.values())
    for f in files:
        if f == current:
            continue
        if len(files) - removed <= max_files and total <= max_bytes:
            break
        total -= sizes[f]
        f.unlink(missing_ok=True)
        removed += 1
    return removed


class Cooldown:
    """Emit at most one event per (vm, detector) per window."""
    def __init__(self, seconds):
        self.seconds = seconds
        self.last = {}

    def allow(self, key, now):
        if now - self.last.get(key, -1e18) < self.seconds:
            return False
        self.last[key] = now
        for k in [k for k, t in self.last.items() if now - t > 4 * self.seconds]:
            del self.last[k]
        return True


# --- runtime -----------------------------------------------------------------
ALL_ATTACH = (('flow_guest_out', TCX_INGRESS), ('flow_guest_in', TCX_EGRESS),
              ('flow_uplink', TCX_EGRESS))


def interfaces():
    out = {}
    for d in Path('/sys/class/net').iterdir():
        try:
            out[d.name] = int((d / 'ifindex').read_text())
        except (OSError, ValueError):
            continue
    return out


class Probe:
    def __init__(self, cfg, maps=True):
        self.cfg = cfg
        self._fds = []
        try:
            pin = Path(cfg['pin_dir'])
            # Programs of an older object stay detachable: unload opens only the
            # programs that are actually pinned and never needs the maps.
            names = PROGRAMS if maps else tuple(p for p in PROGRAMS if (pin / 'progs' / p).exists())
            self.prog_fd = {p: self._open(pin / 'progs' / p) for p in names}
            self.prog_ids = {p: prog_id(fd) for p, fd in self.prog_fd.items()}
            self.map_fd = {m: self._open(pin / 'maps' / m) for m in MAPS} if maps else {}
        except Exception:
            self.close()
            raise
        self.offset = tai_offset_ns()
        if maps:
            self._init_detectors(cfg['thresholds'])
        self.attached_now = set()
        self.repaired = set()
        self.cooldown = Cooldown(cfg['event_cooldown_seconds'])
        self.records_total = 0
        self.spool_dropped = 0
        self.stale_detached = 0
        self.events_total = {}
        self.taps = {}
        self.taps_at = float('-inf')
        self.dns_total = 0
        self.dns_matches = 0
        self.dns_cooldown = Cooldown(cfg['event_cooldown_seconds'])
        self.catalog = None
        self.catalog_key = None
        self.prev_lost = None

    def _init_detectors(self, th):
        # Sets only need to prove "threshold reached"; a margin keeps the exact value visible.
        cap = 2 * max(int(th.get('D2_distinct_dst', 500)), int(th.get('D3_service_fanout', 100)), 1)
        self.window = Window(cap=cap, service_ports=th.get('service_ports', ()))
        self.fails = FailWindow()
        # History per pair must hold at least the required number of connections.
        self.beacons = BeaconWindow(seconds=d5_history_s(th), max_ts=max(64, int(th.get('D5_min_conn', 0))),
                                    exclude_nets=th.get('D5_exclude_nets', ()))

    def _open(self, path):
        fd = obj_get(path)
        self._fds.append(fd)
        return fd

    def close(self):
        while self._fds:
            try:
                os.close(self._fds.pop())
            except OSError:
                pass

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        self.close()

    def owned(self, ifaces=None, strict=False):
        """Actual attachments of our programs: {(ifindex, prog, attach_type)}.

        A vanished interface (ENODEV/ENOENT) is skipped. Other query errors are
        skipped in the periodic cycle but raised when strict (unload), so an
        unverifiable state never leads to removing the pins."""
        found = set()
        for _, idx in (ifaces or interfaces()).items():
            for prog, at in ALL_ATTACH:
                if prog not in self.prog_ids:
                    continue
                try:
                    if self.prog_ids[prog] in tcx_query(idx, at):
                        found.add((idx, prog, at))
                except OSError as e:
                    if strict and e.errno not in (2, 19):
                        raise
        return found

    def wanted(self, ifaces=None):
        out = set()
        for name, idx in (ifaces or interfaces()).items():
            if name.startswith(self.cfg['guest_prefix']):
                meta = self.taps.get(name)
                if meta and meta['system_vm']:
                    continue
                out.add((idx, 'flow_guest_out', TCX_INGRESS))
                out.add((idx, 'flow_guest_in', TCX_EGRESS))
            elif self.cfg['uplink'] and name == self.cfg['uplink']:
                out.add((idx, 'flow_uplink', TCX_EGRESS))
        return out

    def reconcile(self):
        """Attach missing, detach stale; returns (attached, missing, errors)."""
        ifaces = interfaces()
        want = self.wanted(ifaces)
        have = self.owned(ifaces)
        errors = missing = 0
        now_attached = set(have & want)
        # Interfaces that needed an attach this cycle: their counters may span a
        # period without one of the programs, so D4 restarts from a new baseline.
        self.repaired = {idx for idx, _, _ in want - have}
        for idx, prog, at in have - want:
            try:
                tcx_detach(idx, self.prog_fd[prog], at)
                self.stale_detached += 1
            except OSError as e:
                if e.errno != 19:
                    errors += 1
        attached = len(have & want)
        for idx, prog, at in want - have:
            try:
                tcx_attach(idx, self.prog_fd[prog], at)
                attached += 1
                now_attached.add((idx, prog, at))
            except OSError as e:
                if e.errno == 19:  # interface vanished between listing and attach
                    continue
                if e.errno == 17:  # attached concurrently
                    attached += 1
                    now_attached.add((idx, prog, at))
                    continue
                errors += 1
                missing += 1
        self.attached_now = now_attached
        return attached, missing, errors

    def detach_all(self):
        """Detach every own attachment; returns (detached, failures)."""
        detached, failures = 0, []
        for idx, prog, at in self.owned(strict=True):
            try:
                tcx_detach(idx, self.prog_fd[prog], at)
                detached += 1
            except OSError as e:
                if e.errno != 19:
                    failures.append((idx, prog, at, e.errno))
        return detached, failures

    def refresh_taps(self, now):
        """`now` is monotonic: a clock stepped back must not freeze the tap -> VM map."""
        if now - self.taps_at > 30:
            self.taps = tap_map(self.cfg['state_dir'])
            self.taps_at = now

    def drain(self, out, path):
        names = {idx: name for name, idx in interfaces().items()}
        try:
            size = path.stat().st_size if out is not None else 0
        except OSError:
            out, size = None, 0
        n = 0
        while n < self.cfg['record_budget_per_cycle']:
            raw = map_pop(self.map_fd['flow_records'], RECORD.size)
            if raw is None:
                break
            n += 1
            rec = decode_record(raw, self.offset)
            iface = names.get(rec['ifindex'], '')
            meta = self.taps.get(iface, {})
            rec.update(iface=iface, vm_uuid=meta.get('vm_uuid'), sensor=self.cfg['sensor_id'])
            if rec['side'] == 'guest' and rec['vm_uuid']:
                self.window.add(rec['vm_uuid'], rec['ts_ns'] / 1e9, rec['dst_ip'], rec['dst_port'])
                self.beacons.add(rec['vm_uuid'], rec['ts_ns'] / 1e9, rec['dst_ip'], rec['dst_port'],
                                 rec['isn'])
            line = json.dumps(rec, separators=(',', ':')) + '\n'
            if out is None or size + len(line) > self.cfg['file_max_bytes']:
                self.spool_dropped += 1
                continue
            try:
                out.write(line)
                size += len(line)
            except OSError:
                self.spool_dropped += 1
                out = None
        return n

    def guest_counters(self):
        """{ifindex: (vm_uuid, syn_out, synack_in, rst_in, packets_out, bytes_out)} for
        guest taps with a known VM."""
        names = {idx: name for name, idx in interfaces().items()}
        out = {}
        for key, raw in map_items(self.map_fd['flow_counters'], 4, COUNTERS.size):
            idx = struct.unpack('<I', key)[0]
            name = names.get(idx, '')
            if not name:
                # Counters of a vanished interface: free the entry so the bounded
                # map never fills up (a full map stops counting for new taps).
                # A tap created after the listing just restarts from zero.
                map_delete(self.map_fd['flow_counters'], key)
                continue
            meta = self.taps.get(name, {})
            if not name.startswith(self.cfg['guest_prefix']) or meta.get('system_vm') or not meta.get('vm_uuid'):
                continue
            # D4 needs both sides: without the egress program replies are not
            # counted, so the tap is left out (its VM window is dropped).
            if (idx in self.repaired
                    or not {(idx, 'flow_guest_out', TCX_INGRESS), (idx, 'flow_guest_in', TCX_EGRESS)} <= self.attached_now):
                continue
            c = decode_counters(raw)
            out[idx] = (meta['vm_uuid'], c['syn_out'], c['synack_in'], c['rst_in'],
                        c['packets_out'], c['bytes_out'])
        return out

    def stats(self):
        out = []
        for i in (0, 1, 2):
            key = ctypes.create_string_buffer(struct.pack('<I', i), 4)
            val = ctypes.create_string_buffer(8)
            attr = struct.pack('<I4xQQQ', self.map_fd['flow_stats'], ctypes.addressof(key),
                               ctypes.addressof(val), 0)
            bpf(CMD_MAP_LOOKUP, attr)
            out.append(struct.unpack('<Q', val.raw)[0])
        return out

    def refresh_catalog(self):
        path = self.cfg['dns_catalog_file']
        if not path:
            self.catalog = None
            return
        try:
            st = os.stat(path)
            key = (st.st_ino, st.st_size, st.st_mtime_ns)
            if key != self.catalog_key:
                self.catalog = load_domain_catalog(path)
                self.catalog_key = key
        except (OSError, ValueError, KeyError, TypeError):
            self.catalog, self.catalog_key = None, None

    def drain_dns(self, now):
        """Compare guest DNS questions with the catalog; keep only matches."""
        names = {idx: name for name, idx in interfaces().items()}
        events, n = [], 0
        fresh = self.catalog is not None and self.catalog.fresh(now)
        while n < self.cfg['dns_budget_per_cycle']:
            raw = map_pop(self.map_fd['flow_dns'], DNS_RECORD.size)
            if raw is None:
                break
            n += 1
            q = decode_dns(raw, self.offset)
            name = q.pop('qname')
            if not fresh or not name or name not in self.catalog.names:
                continue
            iface = names.get(q['ifindex'], '')
            meta = self.taps.get(iface, {})
            vm = meta.get('vm_uuid')
            if meta.get('system_vm') or not self.dns_cooldown.allow((vm, iface, name), time.monotonic()):
                continue
            self.dns_matches += 1
            events.append({'detector': 'D7_dns_ioc', 'vm_uuid': vm, 'domain': name,
                           'iface': iface, 'src_ip': q['src_ip'],
                           'resolver_ip': q['dst_ip'], 'observed_ns': q['ts_ns'],
                           'ioc': {**self.catalog.receipt, 'match': 'exact'}})
        self.dns_total += n
        return events, n

    def write_events(self, d, events, now):
        ev = d / 'events.jsonl'
        try:
            if ev.exists() and ev.stat().st_size > self.cfg['events_max_bytes']:
                os.replace(ev, d / 'events.jsonl.1')
            with open_private(ev) as f:
                for e in events:
                    f.write(json.dumps(e, separators=(',', ':')) + '\n')
        except OSError:
            self.spool_dropped += len(events)

    def cycle(self):
        now = time.time()
        self.refresh_taps(time.monotonic())
        attached, missing, errors = self.reconcile()
        # Repaired attachments invalidate D4 state even if the map read below fails.
        self.fails.invalidate(self.repaired)
        d = secure_dir(self.cfg['spool_dir'])
        path = d / time.strftime('records-%Y%m%dT%H.jsonl', time.gmtime(now))
        dropped_before = self.spool_dropped
        try:
            out = open_private(path)
        except (OSError, ValueError):
            out = None
        try:
            n = self.drain(out, path) if out else self.drain(None, path)
        finally:
            if out:
                try:
                    out.close()
                except OSError:
                    self.spool_dropped += 1
        prune_spool(d, path, self.cfg['spool_max_files'], self.cfg['spool_max_bytes'])
        self.records_total += n
        self.refresh_catalog()
        events, dns_n = self.drain_dns(now)
        for e in events:
            e.update(ts=int(now), mode='observe', sensor=self.cfg['sensor_id'])
            self.events_total[e['detector']] = self.events_total.get(e['detector'], 0) + 1
        read_at = time.monotonic()
        try:
            taps = self.guest_counters()
        except OSError:
            taps = None  # unreadable counters: D4 and D6 not judged this cycle, baselines kept
        found = self.window.evaluate(now, self.cfg['thresholds'])
        found += self.beacons.evaluate(now, self.cfg['thresholds'])
        if taps is not None:
            self.fails.update(read_at, taps)
            found += self.fails.evaluate(read_at, self.cfg['thresholds'])
        for e in found:
            # D5 has its own once-a-day suppression per destination (and an event cap
            # per evaluation); the shared per-(vm, detector) cooldown would hide the
            # other destinations of the same VM.
            if e['detector'] == 'D5_beaconing' or self.cooldown.allow((e['vm_uuid'], e['detector']), read_at):
                e.update(ts=int(now), mode='observe', sensor=self.cfg['sensor_id'])
                events.append(e)
                self.events_total[e['detector']] = self.events_total.get(e['detector'], 0) + 1
        if events:
            self.write_events(d, events, now)
        lost, skipped, dns_lost = self.stats()
        loss_free = self.prev_lost is not None and (lost, dns_lost) == self.prev_lost
        self.prev_lost = (lost, dns_lost)
        guests = sum(1 for name in interfaces() if name.startswith(self.cfg['guest_prefix']))
        synced, maxerr, _esterr = clock_state()
        clock_ok = synced and maxerr * 1000 <= self.cfg['clock_max_error_ms']
        catalog_fresh = int(self.catalog is not None and self.catalog.fresh(now))
        continuity = int(missing == 0 and errors == 0 and self.spool_dropped == dropped_before
                         and n < self.cfg['record_budget_per_cycle']
                         and dns_n < self.cfg['dns_budget_per_cycle'] and clock_ok and loss_free)
        m = {
            'up': ('gauge', 'Last cycle completed', 1),
            'last_cycle_unix_seconds': ('gauge', 'Last completed cycle', int(now)),
            'attachments': ('gauge', 'TCX attachments owned by the probe', attached),
            'attachments_missing': ('gauge', 'Wanted attachments that failed', missing),
            'attach_errors': ('gauge', 'Attach/detach errors in the last cycle', errors),
            'stale_detached_total': ('counter', 'Own attachments removed as no longer wanted', self.stale_detached),
            'guest_interfaces': ('gauge', 'Guest tap interfaces present', guests),
            'records_total': ('counter', 'Records drained since start', self.records_total),
            'records_lost_total': ('counter', 'Records lost on a full kernel queue', lost),
            'spool_dropped_total': ('counter', 'Records or events not written (budget or I/O)', self.spool_dropped),
            'parse_skipped_total': ('counter', 'Packets not parsed (non-IPv4 or short)', skipped),
            'continuity_known': ('gauge', 'No known loss in the last cycle', continuity),
            'events_total': ('counter', 'Observe-only detector events', self.events_total or {'none': 0}),
            'dns_queries_total': ('counter', 'Guest DNS questions compared with the catalog', self.dns_total),
            'dns_ioc_matches_total': ('counter', 'Guest DNS questions matching the catalog', self.dns_matches),
            'dns_records_lost_total': ('counter', 'DNS records lost on a full kernel queue', dns_lost),
            'dns_catalog_fresh': ('gauge', 'Qualified domain catalog loaded and current (D7 active)', catalog_fresh),
            'clock_synced': ('gauge', 'Kernel clock reports NTP synchronisation', int(synced)),
            'clock_maxerror_seconds': ('gauge', 'Kernel clock maximum error estimate',
                                       round(maxerr, 6) if maxerr != float('inf') else -1),
        }
        write_atomic(self.cfg['metrics_file'], metrics_text(m))
        return m


def load_object(cfg):
    pin = Path(cfg['pin_dir'])
    if (pin / 'progs' / PROGRAMS[0]).exists():
        missing = [m for m in MAPS if not (pin / 'maps' / m).exists()] + \
                  [p for p in PROGRAMS if not (pin / 'progs' / p).exists()]
        if missing:
            raise RuntimeError(f'pinned object is an older or partial ABI (missing {missing}); '
                               'run unload, then load')
        return 'already-loaded'
    (pin / 'maps').mkdir(parents=True, exist_ok=True)
    subprocess.run(['bpftool', 'prog', 'loadall', cfg['object'], str(pin / 'progs'),
                    'type', 'tc', 'pinmaps', str(pin / 'maps')], check=True)
    return 'loaded'


def unload(cfg):
    """Detach own programs, verify, then remove only the probe's own pins."""
    pin = Path(cfg['pin_dir'])
    expected = {'progs': set(PROGRAMS), 'maps': set(MAPS)}
    for sub, names in expected.items():
        present = {p.name for p in (pin / sub).iterdir()} if (pin / sub).exists() else set()
        foreign = present - names
        if foreign:
            raise RuntimeError(f'foreign objects in {pin / sub}: {sorted(foreign)}; nothing removed')
    with Probe(cfg, maps=False) as probe:
        detached, failures = probe.detach_all()
        remaining = probe.owned(strict=True)
    if failures or remaining:
        raise RuntimeError(f'detach incomplete (failures={failures}, remaining={sorted(remaining)}); '
                           'pins kept for retry')
    for sub, names in expected.items():
        for name in names:
            (pin / sub / name).unlink(missing_ok=True)
        if (pin / sub).exists():
            (pin / sub).rmdir()
    if pin.exists():
        pin.rmdir()
    return detached


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument('command', choices=('load', 'run', 'once', 'status', 'unload'))
    ap.add_argument('--config', default='/etc/cs-public0/flow.json')
    a = ap.parse_args(argv)
    read = detach_config if a.command in ('unload', 'status') else load_config
    cfg = read(a.config if Path(a.config).exists() else None)
    if a.command == 'load':
        print(load_object(cfg))
    elif a.command == 'unload':
        print(json.dumps({'detached': unload(cfg)}))
    elif a.command == 'status':
        print(json.dumps({'pinned': Path(cfg['pin_dir']).exists()}))
    elif a.command == 'once':
        with Probe(cfg) as probe:
            m = probe.cycle()
        print(json.dumps({k: v[2] for k, v in m.items()}))
    else:
        with Probe(cfg) as probe:
            while True:
                t0 = time.monotonic()
                probe.cycle()
                time.sleep(max(0.0, 1.0 - (time.monotonic() - t0)))
    return 0


if __name__ == '__main__':
    sys.exit(main())
