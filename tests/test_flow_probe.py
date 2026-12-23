"""Offline checks of the flow probe: kernel ABI layouts, decoding, libvirt
mapping, observe-only detectors and configuration bounds."""
from pathlib import Path
import json
import os
import re
import struct
import subprocess
import sys
import tempfile
import types
import unittest
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'runtime'))
import flow_probe as fp

SRC = (Path(__file__).resolve().parents[1] / 'bpf' / 'flow_probe.c').read_text(encoding='utf-8')

DOMSTATUS = """<domstatus state='running'>
  <domain type='kvm'>
    <name>i-2-77-VM</name>
    <uuid>3f1c2d4e-0000-4000-8000-000000000001</uuid>
    <devices>
      <interface type='bridge'><mac address='02:01:00:aa:00:01'/><target dev='vnet7'/></interface>
      <interface type='bridge'><mac address='02:01:00:bb:00:02'/></interface>
    </devices>
  </domain>
</domstatus>"""


class Layout(unittest.TestCase):
    def test_record_matches_c_struct(self):
        # u64 + 4*u32 + 3*u16 + 2*u8 + u32 = 36, padded to 8-byte alignment.
        self.assertEqual(fp.RECORD.size, 40)
        self.assertIn('__u32 pad[2];', SRC)
        self.assertIn('_Static_assert(sizeof(struct flow_record) == 40', SRC)
        self.assertIn('__builtin_memset(&rec, 0, sizeof(rec));', SRC)

    def test_counters_match_c_struct(self):
        self.assertEqual(fp.COUNTERS.size, 8 * (6 + 7))
        self.assertIn('#define SVC_MAX 7', SRC)

    def test_programs_never_terminate_or_drop(self):
        returns = re.findall(r'return\s+([^;]+);', SRC)
        verdicts = {r for r in returns if r.startswith('TC') or r.lstrip('-').isdigit()}
        self.assertEqual(verdicts, {'TCX_NEXT'})
        self.assertNotIn('bpf_redirect', SRC)
        self.assertNotIn('bpf_skb_store_bytes', SRC)

    def test_program_and_map_names_match(self):
        for name in fp.PROGRAMS:
            self.assertIn(f'int {name}(', SRC)
        for name in fp.MAPS:
            self.assertIn(f'}} {name} SEC(".maps")', SRC)

    def test_attach_attr_sizes(self):
        self.assertEqual(len(fp.prog_attach_attr(5, 9, fp.TCX_INGRESS)), 32)
        self.assertEqual(struct.unpack('<III', fp.prog_attach_attr(5, 9, 46)[:12]), (5, 9, 46))


class Decode(unittest.TestCase):
    def test_record(self):
        saddr = struct.unpack('<I', bytes([10, 1, 2, 3]))[0]
        daddr = struct.unpack('<I', bytes([198, 51, 100, 7]))[0]
        raw = fp.RECORD.pack(5_000_000_000, 12, saddr, daddr, 0xDEADBEEF, 40000, 22, 777, 64, 1, 0, 0)
        rec = fp.decode_record(raw, 1_000_000_000)
        self.assertEqual(rec, {'ts_ns': 4_000_000_000, 'ifindex': 12, 'side': 'guest',
                               'src_ip': '10.1.2.3', 'src_port': 40000, 'dst_ip': '198.51.100.7',
                               'dst_port': 22, 'isn': 0xDEADBEEF, 'ttl': 64, 'ip_id': 777})

    def test_counters(self):
        raw = fp.COUNTERS.pack(*range(1, 14))
        c = fp.decode_counters(raw)
        self.assertEqual(c['packets_out'], 1)
        self.assertEqual(c['rst_in'], 6)
        self.assertEqual(c['svc_syn']['ssh'], 8)


class FailRatio(unittest.TestCase):
    VM, OTHER = 'vm-a', 'vm-b'
    TH = {'D4_failed_conn_ratio': 0.9, 'D4_min_syn': 300}

    def test_scan_without_replies_fires_and_normal_traffic_does_not(self):
        w = fp.FailWindow()
        w.update(1000, {7: (self.VM, 0, 0, 0), 8: (self.OTHER, 0, 0, 0)})
        w.update(1010, {7: (self.VM, 400, 10, 5), 8: (self.OTHER, 400, 390, 0)})
        ev = w.evaluate(1016, self.TH)
        self.assertEqual([e['vm_uuid'] for e in ev], [self.VM])
        e = ev[0]
        self.assertEqual((e['detector'], e['syn_out'], e['synack_in'], e['rst_in']),
                         ('D4_failed_conn_ratio', 400, 10, 5))
        self.assertAlmostEqual(e['value'], 0.975)

    def test_too_few_syns_and_disabled_threshold_are_silent(self):
        w = fp.FailWindow()
        w.update(0, {7: (self.VM, 0, 0, 0)})
        w.update(5, {7: (self.VM, 299, 0, 0)})
        self.assertEqual(w.evaluate(5, self.TH), [])
        w.update(6, {7: (self.VM, 400, 0, 0)})
        self.assertEqual(w.evaluate(6, {}), [])  # host config without D4 keys
        small = fp.FailWindow()
        small.update(0, {7: (self.VM, 0, 0, 0)})
        small.update(1, {7: (self.VM, 10, 0, 0)})
        self.assertEqual(small.evaluate(7, {'D4_failed_conn_ratio': 0.9}), [])  # missing minimum = default 300, not 1

    def test_first_sample_ifindex_reuse_and_reset_are_baselines(self):
        w = fp.FailWindow()
        w.update(0, {7: (self.VM, 10_000, 0, 0)})        # first sight: no delta
        self.assertEqual(w.evaluate(0, self.TH), [])
        w.update(1, {7: (self.OTHER, 20_000, 0, 0)})     # ifindex now another VM
        w.update(2, {7: (self.OTHER, 5, 0, 0)})          # counters went backwards
        self.assertEqual(w.evaluate(2, self.TH), [])
        w.update(3, {})                                  # tap gone: baseline dropped
        w.update(4, {7: (self.OTHER, 1_000, 0, 0)})
        self.assertEqual(w.evaluate(4, self.TH), [])

    def test_syns_wait_for_replies_and_late_synacks_count(self):
        w = fp.FailWindow(grace=5)
        w.update(0, {7: (self.VM, 0, 0, 0)})
        w.update(10, {7: (self.VM, 400, 0, 0)})          # burst of SYNs just now
        self.assertEqual(w.evaluate(10, self.TH), [])     # not judged before replies
        w.update(12, {7: (self.VM, 400, 400, 0)})        # replies arrived
        self.assertEqual(w.evaluate(16, self.TH), [])

    def test_long_gap_is_baseline_not_burst(self):
        w = fp.FailWindow(max_gap=30)
        w.update(0, {7: (self.VM, 0, 0, 0)})
        w.update(180, {7: (self.VM, 360, 0, 0)})         # 2 SYN/s over 3 min
        self.assertEqual(w.evaluate(200, self.TH), [])
        self.assertEqual(w.rows, {})

    def test_gap_drops_collected_window_of_the_vm(self):
        w = fp.FailWindow(grace=5, max_gap=30)
        w.update(0, {7: (self.VM, 0, 0, 0)})
        w.update(1, {7: (self.VM, 400, 0, 0)})           # SYNs seen
        w.update(34, {7: (self.VM, 400, 400, 0)})        # replies arrived during a pause
        self.assertEqual(w.evaluate(34, self.TH), [])     # no false 100 % failure
        self.assertNotIn(self.VM, w.rows)

    def test_vanished_tap_drops_window_migration(self):
        w = fp.FailWindow(grace=5)
        w.update(0, {7: (self.VM, 0, 0, 0)})
        w.update(1, {7: (self.VM, 400, 0, 0)})
        w.update(2, {})                                  # VM migrated away
        self.assertEqual(w.evaluate(7, self.TH), [])
        self.assertNotIn(self.VM, w.rows)

    def test_guest_counters_need_both_attachments_and_free_vanished_entries(self):
        p = object.__new__(fp.Probe)
        p.cfg = {'guest_prefix': 'vnet'}
        p.map_fd = {'flow_counters': 3}
        p.taps = {'vnet1': {'vm_uuid': self.VM, 'system_vm': False},
                  'vnet2': {'vm_uuid': self.OTHER, 'system_vm': False}}
        p.attached_now = {(7, 'flow_guest_out', fp.TCX_INGRESS), (7, 'flow_guest_in', fp.TCX_EGRESS),
                          (8, 'flow_guest_out', fp.TCX_INGRESS)}  # egress on 8 failed
        p.repaired = set()
        def raw(syn, ack):
            vals = [0] * (len(fp.COUNTER_FIELDS) + len(fp.SVC_NAMES))
            vals[fp.COUNTER_FIELDS.index('syn_out')] = syn
            vals[fp.COUNTER_FIELDS.index('synack_in')] = ack
            vals[fp.COUNTER_FIELDS.index('packets_out')] = 11 * syn
            vals[fp.COUNTER_FIELDS.index('bytes_out')] = 1500 * syn
            return fp.COUNTERS.pack(*vals)
        items = [(struct.pack('<I', 7), raw(5, 4)), (struct.pack('<I', 8), raw(9, 0)),
                 (struct.pack('<I', 9), raw(1, 1))]
        deleted = []
        orig = fp.interfaces, fp.map_items, fp.map_delete
        fp.interfaces = lambda: {'vnet1': 7, 'vnet2': 8}
        fp.map_items = lambda fd, ks, vs: items
        fp.map_delete = lambda fd, key: deleted.append(struct.unpack('<I', key)[0])
        try:
            got = p.guest_counters()
        finally:
            fp.interfaces, fp.map_items, fp.map_delete = orig
        self.assertEqual(got, {7: (self.VM, 5, 4, 0, 55, 7500)})
        self.assertEqual(deleted, [9])
        p.repaired = {7}                                  # egress on 7 re-attached this cycle
        fp.interfaces, fp.map_items, fp.map_delete = (lambda: {'vnet1': 7, 'vnet2': 8}),            (lambda fd, ks, vs: items), (lambda fd, key: None)
        try:
            self.assertEqual(p.guest_counters(), {})
        finally:
            fp.interfaces, fp.map_items, fp.map_delete = orig

    def test_invalidate_drops_baseline_and_window(self):
        w = fp.FailWindow(grace=5)
        w.update(0, {7: (self.VM, 0, 0, 0)})
        w.update(1, {7: (self.VM, 400, 0, 0)})
        w.invalidate({7})                                # attachment repaired, map read failed
        w.update(10, {7: (self.VM, 800, 0, 0)})          # next sample: baseline only
        self.assertEqual(w.evaluate(10, self.TH), [])

    def test_window_expires(self):
        w = fp.FailWindow(seconds=60)
        w.update(0, {7: (self.VM, 0, 0, 0)})
        w.update(1, {7: (self.VM, 400, 0, 0)})
        self.assertEqual(len(w.evaluate(7, self.TH)), 1)
        self.assertEqual(w.evaluate(100, self.TH), [])
        self.assertEqual(w.rows, {})

    def test_defaults_enable_d4_and_ship_maps_sid(self):
        self.assertEqual(fp.DEFAULTS['thresholds']['D4_failed_conn_ratio'], 0.9)
        import flow_ship
        self.assertEqual(flow_ship.DETECTOR_SID['D4_failed_conn_ratio'], 100324)


class OutVolume(unittest.TestCase):
    VM, OTHER = 'vm-a', 'vm-b'
    TH = {'D6_out_bps': 2_000_000_000, 'D6_out_pps': 100_000}

    @staticmethod
    def tap(vm, packets, nbytes):
        return (vm, 0, 0, 0, packets, nbytes)

    def test_flood_fires_on_bits_and_on_packets_normal_does_not(self):
        w = fp.FailWindow()
        w.update(0, {7: self.tap(self.VM, 0, 0), 8: self.tap(self.OTHER, 0, 0),
                     9: self.tap('vm-c', 0, 0)})
        # 60 s: vm-a 18 GB (2.4 Gbit/s), vm-b 7.2 M small packets (120k pps),
        # vm-c 900 Mbit/s and 30k pps (below both thresholds).
        w.update(25, {7: self.tap(self.VM, 1_000_000, 9_000_000_000),
                      8: self.tap(self.OTHER, 3_600_000, 230_400_000),
                      9: self.tap('vm-c', 900_000, 3_375_000_000)})
        w.update(50, {7: self.tap(self.VM, 2_000_000, 18_000_000_000),
                      8: self.tap(self.OTHER, 7_200_000, 460_800_000),
                      9: self.tap('vm-c', 1_800_000, 6_750_000_000)})
        ev = {e['vm_uuid']: e for e in w.evaluate(55, self.TH)}
        self.assertEqual(set(ev), {self.VM, self.OTHER})
        a, b = ev[self.VM], ev[self.OTHER]
        self.assertEqual((a['detector'], a['measure'], a['threshold']), ('D6_out_volume', 'bps', 2_000_000_000))
        self.assertAlmostEqual(a['value'], 2.4e9)
        self.assertEqual((b['measure'], b['value'], b['out_pps']), ('pps', 120_000, 120_000))

    def test_disabled_thresholds_and_gap_are_silent(self):
        w = fp.FailWindow(max_gap=30)
        w.update(0, {7: self.tap(self.VM, 0, 0)})
        w.update(10, {7: self.tap(self.VM, 10_000_000, 20_000_000_000)})
        self.assertEqual(w.evaluate(10, {}), [])          # host config without D6 keys
        w.update(50, {7: self.tap(self.VM, 20_000_000, 40_000_000_000)})  # 40 s gap
        self.assertEqual(w.evaluate(50, self.TH), [])     # not placed in time: dropped
        self.assertNotIn(self.VM, w.rows)

    def test_rate_uses_only_last_window(self):
        w = fp.FailWindow(seconds=60, grace=5)
        w.update(0, {7: self.tap(self.VM, 0, 0)})
        w.update(1, {7: self.tap(self.VM, 0, 16_000_000_000)})   # 128 Gbit at second 1
        self.assertEqual(len(w.evaluate(2, self.TH)), 1)
        self.assertEqual(w.evaluate(61, self.TH), [])     # second 1 left the 60 s window

    def test_long_sampling_interval_does_not_inflate_rate(self):
        w = fp.FailWindow(max_gap=30)
        for t in (0, 30, 60, 89):                        # steady 90k pps, uneven samples
            w.update(t, {7: self.tap(self.VM, 90_000 * t, 0)})
        self.assertEqual(w.evaluate(89, self.TH), [])
        w.update(90, {7: self.tap(self.VM, 90_000 * 89 + 1_000_000, 0)})  # burst
        self.assertEqual([e['measure'] for e in w.evaluate(90, self.TH)], ['pps'])

    def test_steady_rate_just_over_threshold_counts_the_whole_window(self):
        w = fp.FailWindow(max_gap=30)
        for t in (0, 30, 60):
            w.update(t, {7: self.tap(self.VM, 101_000 * t, 0)})
        ev = w.evaluate(60, {'D6_out_pps': 100_000})
        self.assertEqual(len(ev), 1)
        self.assertAlmostEqual(ev[0]['value'], 101_000)
        w.update(60.5, {7: self.tap(self.VM, 101_000 * 60.5, 0)})
        self.assertAlmostEqual(w.evaluate(60.5, {'D6_out_pps': 100_000})[0]['value'], 101_000)

    def test_d4_and_d6_together_and_defaults(self):
        w = fp.FailWindow(grace=5)
        w.update(0, {7: (self.VM, 0, 0, 0, 0, 0)})
        w.update(1, {7: (self.VM, 400, 0, 0, 8_000_000, 512_000_000)})
        got = sorted(e['detector'] for e in w.evaluate(7, fp.DEFAULTS['thresholds']))
        self.assertEqual(got, ['D4_failed_conn_ratio', 'D6_out_volume'])
        import flow_ship
        self.assertEqual(flow_ship.DETECTOR_SID['D6_out_volume'], 100326)


class Beaconing(unittest.TestCase):
    VM = 'vm-a'
    TH = {'D5_beacon_cv': 0.1, 'D5_min_conn': 12, 'D5_min_interval_s': 10, 'D5_max_interval_s': 600}

    def feed(self, w, times, dst='203.0.113.7', port=443, vm=None):
        for i, t in enumerate(times):
            w.add(vm or self.VM, t, dst, port, 1000 + i)

    def test_regular_connections_fire_once_per_day(self):
        w = fp.BeaconWindow()
        self.feed(w, [60.0 * i + (0.5 if i % 2 else 0) for i in range(15)])
        ev = w.evaluate(900, self.TH)
        self.assertEqual(len(ev), 1)
        e = ev[0]
        self.assertEqual((e['detector'], e['dst_ip'], e['dst_port'], e['connections']),
                         ('D5_beaconing', '203.0.113.7', 443, 15))
        self.assertAlmostEqual(e['interval_s'], 60.0, places=0)
        self.feed(w, [900.0 + 60 * i for i in range(1, 5)])
        self.assertEqual(w.evaluate(1200, self.TH), [])          # already reported today
        self.assertEqual(len(w.evaluate(900 + 86400, self.TH) + w.evaluate(900 + 86400, self.TH)), 0)

    def test_irregular_few_fast_and_disabled_are_silent(self):
        import random
        rnd = random.Random(7)
        w = fp.BeaconWindow(eval_s=0)
        t, times = 0.0, []
        for _ in range(30):
            t += rnd.uniform(5, 300)
            times.append(t)
        self.feed(w, times)
        self.feed(w, [60.0 * i for i in range(8)], dst='203.0.113.8')        # too few
        self.feed(w, [2.0 * i for i in range(40)], dst='203.0.113.9')         # faster than 10 s
        self.assertEqual(w.evaluate(t, self.TH), [])
        self.feed(w, [t + 60.0 * i for i in range(1, 20)], dst='203.0.113.10')
        self.assertEqual(w.evaluate(t + 1200, {}), [])                       # host config without D5

    def test_retransmissions_private_and_excluded_nets_ignored(self):
        w = fp.BeaconWindow(exclude_nets=['198.51.100.0/24'])
        for i in range(15):
            w.add(self.VM, 60.0 * i, '203.0.113.7', 443, 5)                  # one ISN: retransmissions
            w.add(self.VM, 60.0 * i, '10.1.2.3', 443, i)
            w.add(self.VM, 60.0 * i, '198.51.100.200', 6443, i)
        self.assertEqual(w.evaluate(900, self.TH), [])
        self.assertEqual({vm: list(p) for vm, p in w.vms.items()}, {self.VM: [('203.0.113.7', 443)]})
        for bad in (['198.51.100.0/33'], ['2001:db8::/32'], ['nonsense'], '198.51.100.0/24', [7], None):
            with self.assertRaises(ValueError, msg=bad):
                fp.parse_nets(bad)

    def test_old_connections_leave_window_and_pairs_are_capped(self):
        w = fp.BeaconWindow(seconds=3600, eval_s=0)
        self.feed(w, [60.0 * i for i in range(15)])
        self.assertEqual(w.evaluate(10_000, self.TH), [])
        self.assertEqual((w.vms, w.total), ({}, 0))
        small = fp.BeaconWindow(cap=2)
        for i in range(5):
            small.add(self.VM, 1.0, '203.0.113.%d' % i, 443, i)
        self.assertEqual(list(small.vms[self.VM]), [('203.0.113.3', 443), ('203.0.113.4', 443)])
        self.assertEqual(small.total, 2)

    def live(self, interval, hours, w=None, jitter=0.0, start=0.0, isn=0):
        """Feed a beacon in real time with an evaluation every minute."""
        import random
        rnd = random.Random(3)
        w = w or fp.BeaconWindow()
        events, nxt, now = [], start, start
        while now < start + hours * 3600:
            now += 60
            while nxt < now:
                w.add(self.VM, nxt + rnd.uniform(-jitter, jitter), '203.0.113.7', 443, isn)
                isn += 1
                nxt += interval
            events += w.evaluate(now, self.TH)
        return events

    def test_whole_configured_interval_range_is_detectable(self):
        for interval in (10, 60, 300, 327, 330, 400, 500, 590, 600):
            ev = self.live(interval, 3, jitter=interval * 0.05)
            self.assertEqual(len(ev), 1, interval)
            self.assertAlmostEqual(ev[0]['interval_s'], interval, delta=interval * 0.02)
        self.assertEqual(self.live(600, 3)[0]['window_s'], 7320)
        self.assertEqual(self.live(60, 3)[0]['window_s'], 3600)
        self.assertEqual(self.live(700, 6), [])                              # above D5_max_interval_s

    def test_history_follows_thresholds(self):
        self.assertEqual(fp.d5_history_s({}), 7320)
        self.assertEqual(fp.d5_history_s({'D5_min_conn': 6}), 3720)
        self.assertEqual(fp.d5_history_s({'D5_min_conn': 12, 'D5_max_interval_s': 60}), 3600)

    def test_clock_stepped_back_does_not_pause_evaluation(self):
        w = fp.BeaconWindow()
        self.assertEqual(w.evaluate(100_000, self.TH), [])
        self.assertEqual(len(self.live(60, 1, w=w)), 1)

    def test_new_frequent_beacon_is_not_hidden_by_older_irregular_traffic(self):
        import random
        rnd = random.Random(5)
        w = fp.BeaconWindow()
        t, isn = 0.0, 100_000
        while t < 3600:                                                      # an hour of ordinary use
            w.add(self.VM, t, '203.0.113.7', 443, isn)
            t, isn = t + rnd.uniform(1, 400), isn + 1
        self.assertEqual(w.evaluate(3600, self.TH), [])
        ev = self.live(120, 1.1, w=w, start=3600.0)
        self.assertEqual([e['window_s'] for e in ev], [3600])
        self.assertAlmostEqual(ev[0]['interval_s'], 120, delta=3)

    def test_silent_pairs_are_forgotten(self):
        w = fp.BeaconWindow()
        self.feed(w, [600.0 * i for i in range(3)])
        w.evaluate(1200 + 1079, self.TH)
        self.assertEqual(w.total, 1)
        w.evaluate(1200 + 1141, self.TH)
        self.assertEqual((w.vms, w.total), ({}, 0))

    def test_regular_tail_is_reported_after_the_series_has_ended(self):
        # The irregular head leaves the last hour only when the pair is long silent.
        w, events = fp.BeaconWindow(), []
        times = [0, 5, 7, 200, 230] + [300 + 60 * i for i in range(15)]
        self.feed(w, times)
        for now in range(1200, 7200, 60):
            events += w.evaluate(now, self.TH)
        self.assertEqual([(e['connections'], e['interval_s']) for e in events], [(15, 60.0)])

    def test_forgetting_silent_pairs_never_hides_a_reportable_one(self):
        # The longest gap the coefficient of variation allows, at every position.
        for n in (12, 40, 63):
            gap = 599 * (1 + 0.1 * (n - 1) ** 0.5) * 0.999
            rest = (599 * n - gap) / (n - 1)
            for at in (0, n // 2, n - 1):
                w, t, events = fp.BeaconWindow(seconds=86400), 0.0, []
                w.recent = 86400
                for i in range(n + 1):
                    w.add(self.VM, t, '203.0.113.7', 443, i)
                    step = gap if i == at else rest
                    for s in range(60, int(step) + 1, 60):
                        events += w.evaluate(t + s, dict(self.TH, D5_min_conn=n + 1))
                    t += step
                self.assertEqual([e['connections'] for e in events], [n + 1], (n, at))

    def busy_host(self, rates, beacon, start=5400.0, hours=1.1, scan=0.0):
        """One-off destinations: {vm: new pairs per hour}, then a beacon of the first VM."""
        w, events, isn, nxt = fp.BeaconWindow(), [], 0, start
        due = dict.fromkeys(rates, 0.0)
        now, end = 0.0, start + hours * 3600
        while now < end:
            now += 120
            for vm, rate in rates.items():
                due[vm] += rate / 30 + (scan * 120 if vm == self.VM and now > start else 0)
                for _ in range(int(due[vm])):
                    isn += 1
                    w.add(vm, now - 60, '198.%d.%d.%d' % (18 + (isn >> 16), isn >> 8 & 255, isn & 255), 443, isn)
                due[vm] %= 1
            while nxt < now:
                isn += 1
                w.add(self.VM, nxt, '203.0.113.7', 443, isn)
                nxt += beacon
            events += w.evaluate(now, self.TH)
        return [(e['vm_uuid'], e['dst_ip']) for e in events]

    def test_beacon_is_found_among_one_off_destinations(self):
        want = [(self.VM, '203.0.113.7')]
        crowd = {'vm-%d' % i: 45 for i in range(250)}
        self.assertEqual(self.busy_host({self.VM: 1500, **crowd}, beacon=300), want)
        self.assertEqual(self.busy_host({self.VM: 0}, beacon=300, scan=20), want)   # a bot scans and calls home
        self.assertEqual(self.busy_host({self.VM: 0}, beacon=60, scan=100, hours=0.5), want)

    def test_scan_evicts_only_the_scanning_vm(self):
        w = fp.BeaconWindow(cap=1000, eval_s=0)
        isn = 0
        for i in range(13):
            w.add(self.VM, 600.0 * i, '203.0.113.7', 443, i)
            for d in range(2000):                                            # 2000 new targets per interval
                isn += 1
                w.add('scanner', 600.0 * i + d / 10, '198.51.%d.%d' % (d >> 8, d & 255), 1 + i, isn)
        self.assertEqual((len(w.vms['scanner']), len(w.vms[self.VM]), w.total), (999, 1, 1000))
        self.assertEqual([e['vm_uuid'] for e in w.evaluate(7250, self.TH)], [self.VM])

    def test_total_cap_takes_from_the_largest_vm(self):
        w = fp.BeaconWindow(cap=100)
        w.add('quiet', 0.0, '203.0.113.7', 443, 1)
        for d in range(500):
            for vm in ('scan-1', 'scan-2', 'scan-3'):
                w.add(vm, 1.0 + d, '198.51.%d.%d' % (d >> 8, d & 255), 22, d)
        self.assertEqual(w.total, 100)
        self.assertEqual(w.total, sum(len(p) for p in w.vms.values()))
        self.assertIn(('203.0.113.7', 443), w.vms['quiet'])
        self.assertLessEqual(max(len(p) for p in w.vms.values()), 34)
        w.evaluate(100_000, self.TH)
        self.assertEqual((w.vms, w.total), ({}, 0))

    def test_interleaved_retransmissions_are_not_connections(self):
        w = fp.BeaconWindow()
        for i in range(12):
            w.add(self.VM, 60.0 * i, '203.0.113.7', 443, i)
            for back in (1, 3, 7, 15, 31):                  # retransmissions of older SYNs
                if i * 60 + back < 720 and i:
                    w.add(self.VM, 60.0 * i + back, '203.0.113.7', 443, i - 1)
        ev = w.evaluate(720, self.TH)
        self.assertEqual([e['connections'] for e in ev], [12])

    def test_reports_and_events_are_bounded(self):
        w = fp.BeaconWindow(cap=50, eval_s=0)
        for p in range(120):
            self.feed(w, [60.0 * i for i in range(12)], dst='203.0.113.%d' % (p % 250), port=1000 + p)
        th = dict(self.TH, D5_max_events=10)
        self.assertEqual(len(w.evaluate(700, th)), 10)
        self.assertLessEqual(len(w.reported), 50)
        self.assertLessEqual(w.total, 50)

    def test_report_eviction_keeps_suppression_of_active_pairs(self):
        w = fp.BeaconWindow(cap=2, eval_s=0)
        self.feed(w, [60.0 * i for i in range(12)], dst='203.0.113.1')
        self.feed(w, [60.0 * i for i in range(12)], dst='203.0.113.2')
        self.assertEqual(len(w.evaluate(700, self.TH)), 2)
        self.feed(w, [700.0 + 60 * i for i in range(12)], dst='203.0.113.3')   # evicts pair .2
        for i in range(12):
            w.add(self.VM, 700.0 + 60 * i, '203.0.113.1', 443, 5000 + i)       # .1 stays active
        got = [e['dst_ip'] for e in w.evaluate(1400, self.TH)]
        got += [e['dst_ip'] for e in w.evaluate(1401, self.TH)]
        self.assertNotIn('203.0.113.1', got)

    def test_min_conn_above_history_is_capped(self):
        w = fp.BeaconWindow(max_ts=64)
        self.feed(w, [10.0 * i for i in range(70)])
        self.assertEqual(len(w.evaluate(700, dict(self.TH, D5_min_conn=100))), 1)

    def test_ship_row_keeps_destination(self):
        import json, flow_ship
        ev = {'detector': 'D5_beaconing', 'vm_uuid': '00000000-0000-0000-0000-000000000001',
              'dst_ip': '203.0.113.7', 'dst_port': 443, 'ts': 1000}
        row = flow_ship.event_row(json.dumps(ev).encode())
        self.assertEqual((row['sid'], row['dst_ip'], row['dst_port']), (100325, '203.0.113.7', 443))

    def test_defaults_and_ship_sid(self):
        self.assertEqual(fp.DEFAULTS['thresholds']['D5_beacon_cv'], 0.1)
        import flow_ship
        self.assertEqual(flow_ship.DETECTOR_SID['D5_beaconing'], 100325)


class Libvirt(unittest.TestCase):
    def test_domstatus(self):
        uuid, name, nics = fp.parse_domain_xml(DOMSTATUS)
        self.assertEqual((uuid, name), ('3f1c2d4e-0000-4000-8000-000000000001', 'i-2-77-VM'))
        self.assertEqual(nics, [('vnet7', '02:01:00:aa:00:01')])

    def test_tap_map_and_system_vm(self):
        with tempfile.TemporaryDirectory() as d:
            Path(d, 'i-2-77-VM.xml').write_text(DOMSTATUS, encoding='utf-8')
            Path(d, 'r-9-VM.xml').write_text(DOMSTATUS.replace('i-2-77-VM', 'r-9-VM')
                                             .replace('vnet7', 'vnet8'), encoding='utf-8')
            Path(d, 'broken.xml').write_text('<domstatus>', encoding='utf-8')
            m = fp.tap_map(d)
        self.assertFalse(m['vnet7']['system_vm'])
        self.assertTrue(m['vnet8']['system_vm'])


class Detectors(unittest.TestCase):
    T = {'D1_new_conn_rate': 5, 'D2_distinct_dst': 50, 'D3_service_fanout': 20, 'service_ports': [22]}

    def test_ssh_fanout_triggers_d3_not_d2(self):
        w = fp.Window(60)
        for i in range(30):
            w.add('vm-a', 100 + i, f'203.0.113.{i}', 22)
        ev = {e['detector'] for e in w.evaluate(130, self.T)}
        self.assertIn('D3_service_fanout', ev)
        self.assertNotIn('D2_distinct_dst', ev)

    def test_quiet_vm_and_window_expiry(self):
        w = fp.Window(60)
        w.add('vm-b', 10, '203.0.113.1', 443)
        self.assertEqual(w.evaluate(20, self.T), [])
        self.assertEqual(w.evaluate(200, self.T), [])
        self.assertNotIn('vm-b', w.rows)

    def test_flood_state_is_bounded(self):
        # G4: 50 000 SYN/s for 60 s must not grow the window with the record count.
        w = fp.Window(60, cap=100, service_ports=[22])
        for i in range(300_000):
            w.add('vm-f', 1000 + i / 5000, f'10.{i >> 16 & 255}.{i >> 8 & 255}.{i & 255}', 22)
        st = w.rows['vm-f']
        self.assertLessEqual(len(st.dsts.seen), 100)
        self.assertLessEqual(len(st.fanout[22].seen), 100)
        self.assertLessEqual(len(st.per_second), 61)
        ev = {e['detector']: e['value'] for e in w.evaluate(1060, self.T)}
        self.assertEqual(ev['D1_new_conn_rate'], 5000.0)
        self.assertEqual(ev['D2_distinct_dst'], 100)  # capped: proves ">= threshold" only
        self.assertIn('D3_service_fanout', ev)

    def test_recent_keeps_latest_and_expires(self):
        r = fp._Recent(3)
        for k, ts in (('a', 1), ('b', 2), ('c', 3), ('a', 4), ('d', 5)):
            r.add(k, ts)
        self.assertEqual(list(r.seen), ['c', 'a', 'd'])  # 'b' was the oldest sighting
        self.assertEqual(r.prune(4), 2)
        self.assertEqual(list(r.seen), ['a', 'd'])


class Config(unittest.TestCase):
    def test_defaults_and_rejections(self):
        self.assertEqual(fp.load_config(None)['guest_prefix'], 'vnet')
        with tempfile.TemporaryDirectory() as d:
            p = Path(d, 'c.json')
            for bad in ('{"nope": 1}', '{"pin_dir": "/tmp/x"}', '{"uplink": "eth0; rm"}',
                        '{"guest_prefix": "../x"}'):
                p.write_text(bad, encoding='utf-8')
                with self.assertRaises(ValueError, msg=bad):
                    fp.load_config(p)

    def test_thresholds_are_validated(self):
        good = {'D1_new_conn_rate': 50, 'D5_beacon_cv': 0.1, 'D5_min_conn': 12, 'D5_max_interval_s': 600,
                'D5_exclude_nets': ['198.51.100.0/24', '203.0.113.9/32'], 'D5_max_events': 5,
                'service_ports': [22, 25]}
        off = {'D1_new_conn_rate': None, 'D4_failed_conn_ratio': None, 'D4_min_syn': 0, 'D5_beacon_cv': None,
               'D5_min_interval_s': 0, 'D6_out_bps': None, 'D6_out_pps': None}
        bad = ([], {'D5_beacon_cvv': 0.1}, {'D2_distinct_dst': None}, {'D1_new_conn_rate': '50'},
               {'D1_new_conn_rate': True}, {'D6_out_bps': 0}, {'D6_out_bps': float('nan')},
               {'D4_failed_conn_ratio': 90}, {'D3_service_fanout': 100},
               {'service_ports': 22}, {'service_ports': [0]}, {'service_ports': ['22']},
               {'D5_exclude_nets': '198.51.100.0/24'}, {'D5_exclude_nets': None},
               {'D5_exclude_nets': ['2001:db8::/32']}, {'D5_exclude_nets': [7]},
               {'D5_min_interval_s': 601},                              # above the default maximum
               {'D5_min_conn': 100, 'D5_max_interval_s': 3600})         # days of history: never detectable
        with tempfile.TemporaryDirectory() as d:
            p = Path(d, 'c.json')
            for th in ({}, good, off, fp.DEFAULTS['thresholds']):
                p.write_text(json.dumps({'thresholds': th}), encoding='utf-8')
                self.assertEqual(fp.load_config(p)['thresholds'], th)
            for th in bad:
                p.write_text(json.dumps({'thresholds': th}), encoding='utf-8')
                with self.assertRaises(ValueError, msg=th):
                    fp.load_config(p)

    def test_bad_configuration_stops_load_but_never_unload(self):
        pin = '/sys/fs/bpf/cs-public0-flow-none'
        with tempfile.TemporaryDirectory() as d:
            p = Path(d, 'c.json')
            for bad in ({'thresholds': {'D5_exclude_nets': ['2001:db8::/32']}}, {'thresholds': None},
                        {'D5_exclude_nets': []}, {'guest_prefix': '../x'}, {'event_cooldown_seconds': None}):
                p.write_text(json.dumps({'pin_dir': pin, **bad}), encoding='utf-8')
                with mock.patch.object(fp, 'load_object') as load, self.assertRaises(ValueError, msg=bad):
                    fp.main(['load', '--config', str(p)])
                load.assert_not_called()
                with mock.patch.object(fp, 'tai_offset_ns', return_value=0), \
                        mock.patch.object(fp, 'interfaces', return_value={}), mock.patch('builtins.print') as out:
                    self.assertEqual(fp.main(['unload', '--config', str(p)]), 0)
                out.assert_called_once_with('{"detached": 0}')
                self.assertEqual(fp.detach_config(p)['pin_dir'], pin)
            p.write_text('{"pin_dir": "/tmp/x"}', encoding='utf-8')
            with self.assertRaises(ValueError):
                fp.detach_config(p)

    def test_installer_checks_thresholds_before_touching_the_host(self):
        import yaml
        play = yaml.safe_load((Path(__file__).resolve().parents[1] / 'ansible' / 'flow.yml')
                              .read_text(encoding='utf-8'))[0]
        names = [t['name'] for t in play['tasks']]
        at = names.index('Validate the probe configuration with the pinned loader')
        self.assertLess(at, names.index('Create dedicated directories'))
        code = play['tasks'][at]['ansible.builtin.command']['argv'][4]
        module = str(Path(fp.__file__).resolve())
        for th, rc in ((fp.DEFAULTS['thresholds'], 0), ({'D5_exclude_nets': ['2001:db8::/32']}, 1)):
            r = subprocess.run([sys.executable, '-I', '-B', '-c', code, module], text=True, capture_output=True,
                               input=json.dumps({'thresholds': th}))
            self.assertEqual(r.returncode, rc, r.stderr)
        self.assertIn('D5_exclude_nets', r.stderr)

    def test_metrics_have_no_address_or_vm_labels(self):
        text = fp.metrics_text({'up': ('gauge', 'x', 1),
                                'events_total': ('counter', 'x', {'D1_new_conn_rate': 2})})
        self.assertIn('cs_public0_flow_events_total{detector="D1_new_conn_rate"} 2', text)
        self.assertNotRegex(text, r'vm_uuid|ip=|src=|dst=')


class Spool(unittest.TestCase):
    @unittest.skipUnless(hasattr(fp.os, 'geteuid'), 'POSIX permissions')
    def test_private_dir_and_files(self):
        with tempfile.TemporaryDirectory() as d:
            sp = Path(d, 'spool')
            sp.mkdir(mode=0o755)
            fp.secure_dir(sp)
            self.assertEqual(sp.stat().st_mode & 0o777, 0o700)
            f = sp / 'records-x.jsonl'
            f.write_text('', encoding='utf-8')
            f.chmod(0o644)
            with fp.open_private(f) as h:
                h.write('{}' + chr(10))
            self.assertEqual(f.stat().st_mode & 0o777, 0o600)
            link = sp / 'link.jsonl'
            link.symlink_to(f)
            with self.assertRaises(OSError):
                fp.open_private(link)
            hard = sp / 'hard.jsonl'
            os.link(f, hard)
            with self.assertRaises(ValueError):
                fp.open_private(hard)
            hard.unlink()
            other = Path(d, 'dirlink')
            other.symlink_to(sp)
            with self.assertRaises(ValueError):
                fp.secure_dir(other)

    def test_prune_by_count_and_bytes_keeps_current(self):
        with tempfile.TemporaryDirectory() as d:
            files = [Path(d, f'records-2026111{i}T00.jsonl') for i in range(5)]
            for f in files:
                f.write_bytes(b'x' * 100)
            self.assertEqual(fp.prune_spool(d, files[-1], max_files=3, max_bytes=10**6), 2)
            self.assertEqual(fp.prune_spool(d, files[-1], max_files=10, max_bytes=150), 2)
            self.assertEqual(sorted(Path(d).glob('*.jsonl')), [files[-1]])

    def test_cooldown(self):
        c = fp.Cooldown(300)
        self.assertTrue(c.allow(('vm', 'D1'), 0))
        self.assertFalse(c.allow(('vm', 'D1'), 299))
        self.assertTrue(c.allow(('vm', 'D2'), 299))
        self.assertTrue(c.allow(('vm', 'D1'), 301))

    def test_unload_refuses_foreign_pins_before_touching_kernel(self):
        with tempfile.TemporaryDirectory() as d:
            cfg = dict(fp.DEFAULTS, pin_dir=d)
            Path(d, 'progs').mkdir()
            Path(d, 'progs', 'someone_else').write_text('', encoding='utf-8')
            with self.assertRaises(RuntimeError):
                fp.unload(cfg)
            self.assertTrue(Path(d, 'progs', 'someone_else').exists())

    def test_budget_config_validation(self):
        with tempfile.TemporaryDirectory() as d:
            p = Path(d, 'c.json')
            for bad in ('{"spool_max_bytes": 0}', '{"file_max_bytes": true}',
                        '{"file_max_bytes": 3000000000}'):
                p.write_text(bad, encoding='utf-8')
                with self.assertRaises(ValueError, msg=bad):
                    fp.load_config(p)


@unittest.skipUnless(hasattr(fp.os, 'geteuid'), 'POSIX spool')
class Cycle(unittest.TestCase):
    """drain() and cycle() with the kernel replaced by in-memory queues."""
    VM = '3f1c2d4e-0000-4000-8000-000000000001'
    TAP = 7

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.wall, self.mono = 1_800_000_000.0, 5_000.0
        self.queue, self.counters = [], [0] * (len(fp.COUNTER_FIELDS) + len(fp.SVC_NAMES))
        clock = types.SimpleNamespace(time=lambda: self.wall, monotonic=lambda: self.mono,
                                      strftime=fp.time.strftime, gmtime=fp.time.gmtime)
        self.taps = {'vnet1': {'vm_uuid': self.VM, 'vm_name': 'i-2-77-VM', 'mac': None, 'system_vm': False}}
        for name, value in {
                'time': clock, 'tai_offset_ns': lambda: 0, 'obj_get': lambda path: os.open(os.devnull, os.O_RDONLY),
                'prog_id': lambda fd: fd, 'interfaces': lambda: {'vnet1': self.TAP}, 'tap_map': lambda d: dict(self.taps),
                'map_pop': lambda fd, size: self.queue.pop(0) if size == fp.RECORD.size and self.queue else None,
                'map_items': lambda fd, k, v: [(struct.pack('<I', self.TAP), fp.COUNTERS.pack(*self.counters))],
                'clock_state': lambda: (True, 0.01, 0.01)}.items():
            patch = mock.patch.object(fp, name, value)
            patch.start()
            self.addCleanup(patch.stop)
        cfg = dict(fp.DEFAULTS, spool_dir=str(Path(self.tmp.name, 'spool')), sensor_id='ci',
                   metrics_file=str(Path(self.tmp.name, 'flow.prom')))
        self.probe = fp.Probe(cfg)
        self.addCleanup(self.probe.close)
        ids = list(self.probe.prog_ids.values())
        for patch in (mock.patch.object(fp, 'tcx_query', lambda idx, at: ids),
                      mock.patch.object(self.probe, 'stats', lambda: [0, 0, 0])):
            patch.start()
            self.addCleanup(patch.stop)

    def syn(self, dst, isn):
        self.queue.append(fp.RECORD.pack(int(self.wall * 1e9), self.TAP, 1, struct.unpack(
            '<I', fp.socket.inet_aton(dst))[0], isn, 40000, 443, 1, 64, 1, 0, 0))

    def step(self, seconds):
        self.wall += seconds
        self.mono += seconds

    def events(self):
        path = Path(self.probe.cfg['spool_dir'], 'events.jsonl')
        return [json.loads(x) for x in path.read_text(encoding='utf-8').splitlines()] if path.exists() else []

    def test_beacons_of_one_vm_reach_the_spool_each_with_its_target(self):
        for i in range(13):                                    # two targets every 10 minutes
            self.syn('203.0.113.7', 2 * i)
            self.syn('203.0.113.8', 2 * i + 1)
            self.syn('192.168.1.1', 1000 + i)
            self.probe.cycle()
            self.step(600)
        got = [(e['detector'], e['vm_uuid'], e['dst_ip'], e['dst_port'], e['interval_s'], e['mode'], e['sensor'])
               for e in self.events()]
        self.assertEqual(got, [('D5_beaconing', self.VM, d, 443, 600.0, 'observe', 'ci')
                               for d in ('203.0.113.7', '203.0.113.8')])
        self.assertEqual(self.probe.events_total, {'D5_beaconing': 2})

    def volume(self, seconds, bps):
        for _ in range(seconds):
            self.counters[fp.COUNTER_FIELDS.index('bytes_out')] += bps // 8
            self.counters[fp.COUNTER_FIELDS.index('packets_out')] += bps // 8 // 9000
            self.step(1)
            self.probe.cycle()

    def test_clock_step_does_not_change_the_volume(self):
        self.probe.cycle()
        self.volume(90, 1_300_000_000)                         # 65% of the 2 Gbit/s threshold
        self.wall -= 45                                        # e.g. a corrected clock
        self.volume(90, 1_300_000_000)
        self.wall += 45
        self.volume(5, 1_300_000_000)
        self.assertEqual(self.events(), [])
        self.volume(60, 2_100_000_000)
        self.assertEqual([(e['detector'], e['measure']) for e in self.events()], [('D6_out_volume', 'bps')])

    def test_volume_sample_time_is_the_moment_of_reading(self):
        def slow(now, thresholds):                             # evaluation of the other detectors takes 5 s
            self.mono += self.delay
            return []
        self.delay = 0
        with mock.patch.object(self.probe.window, 'evaluate', slow):
            self.probe.cycle()
            self.volume(40, 1_900_000_000)
            self.delay = 5
            self.volume(1, 1_900_000_000)
            self.delay = 0
            self.volume(5, 1_900_000_000)
            self.volume(70, 1_900_000_000)
        self.assertEqual(self.events(), [])

    def test_clock_step_does_not_freeze_the_vm_map(self):
        self.probe.cycle()
        self.taps['vnet1'] = dict(self.taps['vnet1'], vm_uuid='next-vm')
        self.wall -= 3600
        for _ in range(32):
            self.step(1)
            self.probe.cycle()
        self.assertEqual(self.probe.taps['vnet1']['vm_uuid'], 'next-vm')


def dns_query(name, flags=0x0100, qd=1):
    body = b''.join(bytes([len(x)]) + x.encode() for x in name.split('.')) + b'\x00\x00\x01\x00\x01'
    return b'\x12\x34' + flags.to_bytes(2, 'big') + qd.to_bytes(2, 'big') + b'\x00' * 6 + body


def catalog_value(now, domains=('bad.example',), expires_in=3600):
    return {'schema': 'cs-public0-domain-catalog-v1', 'source': 'threatfox', 'domains': sorted(domains),
            'sha256': 'a' * 64, 'fetched_unix': now - 60, 'published_unix': now - 120,
            'expires_unix': now + expires_in}


class Dns(unittest.TestCase):
    def test_dns_record_layout(self):
        self.assertEqual(fp.DNS_RECORD.size, 160)
        self.assertIn('_Static_assert(sizeof(struct dns_record) == 160', SRC)
        self.assertIn('flow_dns', fp.MAPS)
        self.assertIn('emit_dns(skb, ip, l4)', SRC)
        self.assertIn('asm volatile("" : "+r"(n));', SRC)  # bound survives for older verifiers

    def test_parse_query_name(self):
        self.assertEqual(fp.parse_qname(dns_query('Bad.Example')), 'bad.example')
        self.assertEqual(fp.parse_qname(dns_query('a.b.c.example')), 'a.b.c.example')

    def test_reject_response_opcode_compression_and_garbage(self):
        self.assertIsNone(fp.parse_qname(dns_query('bad.example', flags=0x8180)))  # response
        self.assertIsNone(fp.parse_qname(dns_query('bad.example', flags=0x2800)))  # UPDATE opcode
        self.assertIsNone(fp.parse_qname(dns_query('bad.example', qd=0)))
        compressed = dns_query('x.example')[:12] + b'\xc0\x0c\x00\x01\x00\x01'
        self.assertIsNone(fp.parse_qname(compressed))
        self.assertIsNone(fp.parse_qname(dns_query('a' * 64 + '.example')))
        self.assertIsNone(fp.parse_qname(dns_query('bad.example')[:20]))  # truncated
        self.assertIsNone(fp.parse_qname(b'\x00' * 5))

    def test_decode_dns_record(self):
        payload = dns_query('bad.example')
        saddr = struct.unpack('<I', bytes([10, 0, 0, 5]))[0]
        daddr = struct.unpack('<I', bytes([10, 0, 0, 1]))[0]
        raw = fp.DNS_RECORD.pack(2_000_000_000, 7, saddr, daddr, 53000, 53, len(payload), 0,
                                 payload.ljust(128, b'\x00'), 0)
        q = fp.decode_dns(raw, 1_000_000_000)
        self.assertEqual((q['ts_ns'], q['src_ip'], q['dst_ip'], q['qname']),
                         (1_000_000_000, '10.0.0.5', '10.0.0.1', 'bad.example'))

    def test_catalog_shared_contract(self):
        now = int(fp.time.time())
        with tempfile.TemporaryDirectory() as d:
            wrapped = Path(d, 'domain-catalog.json')
            wrapped.write_text(json.dumps({'identity': [1], 'policy': 'x', 'catalog': catalog_value(now)}),
                               encoding='utf-8')
            cat = fp.load_domain_catalog(wrapped)
            self.assertTrue(cat.fresh(now))
            self.assertIn('bad.example', cat.names)
            bare = Path(d, 'bare.json')
            bare.write_text(json.dumps(catalog_value(now, expires_in=-1)), encoding='utf-8')
            expired = fp.load_domain_catalog(bare)  # well-formed but past expiry: D7 pauses
            self.assertFalse(expired.fresh(now))
            bad = Path(d, 'bad.json')
            bad.write_text(json.dumps(catalog_value(now, domains=('Bad.Example',))), encoding='utf-8')
            with self.assertRaises(ValueError):
                fp.load_domain_catalog(bad)

    def test_catalog_import_works_in_isolated_mode(self):
        # Production runs `python3 -I` from the installed bundle: only BUNDLE_FILES
        # are present and the bundle directory is not on sys.path.
        import shutil
        import subprocess
        now = int(fp.time.time())
        runtime = Path(fp.__file__).resolve().parent
        with tempfile.TemporaryDirectory() as d, tempfile.TemporaryDirectory() as bundle:
            for name in fp.BUNDLE_FILES:
                if name.endswith('.py'):
                    shutil.copy(runtime / name, Path(bundle, name))
            p = Path(d, 'domain-catalog.json')
            p.write_text(json.dumps({'catalog': catalog_value(now)}), encoding='utf-8')
            script = Path(bundle, 'flow_probe.py')
            code = ('import importlib.util,sys;'
                    f'spec=importlib.util.spec_from_file_location("fp", {str(script)!r});'
                    'm=importlib.util.module_from_spec(spec);spec.loader.exec_module(m);'
                    f'print(len(m.load_domain_catalog({str(p)!r}).names))')
            r = subprocess.run([sys.executable, '-I', '-c', code], capture_output=True, text=True, cwd=d)
            self.assertEqual(r.returncode, 0, r.stderr)
            self.assertEqual(r.stdout.strip(), '1')

    def test_missing_catalog_module_pauses_d7_not_probe(self):
        import builtins
        real = builtins.__import__

        def no_dns_ioc(name, *a, **k):
            if name == 'dns_ioc':
                raise ImportError('simulated')
            return real(name, *a, **k)
        with tempfile.TemporaryDirectory() as d:
            p = Path(d, 'domain-catalog.json')
            p.write_text(json.dumps({'catalog': catalog_value(int(fp.time.time()))}), encoding='utf-8')
            saved = sys.modules.pop('dns_ioc', None)
            builtins.__import__ = no_dns_ioc
            try:
                with self.assertRaises(ValueError):
                    fp.load_domain_catalog(p)
                probe = fp.Probe.__new__(fp.Probe)
                probe.cfg = {'dns_catalog_file': str(p)}
                probe.catalog, probe.catalog_key = object(), ('x',)
                probe.refresh_catalog()  # must not raise
                self.assertIsNone(probe.catalog)
            finally:
                builtins.__import__ = real
                if saved is not None:
                    sys.modules['dns_ioc'] = saved

    def test_config_catalog_path(self):
        with tempfile.TemporaryDirectory() as d:
            p = Path(d, 'c.json')
            p.write_text('{"dns_catalog_file": "relative.json"}', encoding='utf-8')
            with self.assertRaises(ValueError):
                fp.load_config(p)
            p.write_text('{"dns_catalog_file": "/var/lib/cs-public0-dns/domain-catalog.json"}', encoding='utf-8')
            self.assertTrue(fp.load_config(p)['dns_catalog_file'].endswith('domain-catalog.json'))


class Clock(unittest.TestCase):
    @staticmethod
    def timex(maxerror_us, status):
        return struct.pack('<I4xqqqqi', 0, 0, 0, maxerror_us, 100, status).ljust(256, b'\x00')

    def test_synced(self):
        self.assertEqual(fp.decode_timex(0, self.timex(12_000, 0x2001)), (True, 0.012, 0.0001))

    def test_unsynced_by_state_or_flag(self):
        self.assertFalse(fp.decode_timex(fp.TIME_ERROR, self.timex(16_000_000, 0x0041))[0])
        self.assertFalse(fp.decode_timex(0, self.timex(5_000, fp.STA_UNSYNC))[0])


class Correlation(unittest.TestCase):
    @staticmethod
    def rec(side, ts, isn, src='10.0.0.5', sport=40000, dst='198.51.100.9', ttl=None):
        return {'side': side, 'ts_ns': int(ts * 1e9), 'isn': isn, 'src_ip': src, 'src_port': sport,
                'dst_ip': dst, 'dst_port': 443, 'ttl': ttl if ttl is not None else (64 if side == 'g' else 63)}

    def test_constant_clock_skew_is_tolerated(self):
        guest = [self.rec('g', 100 + i, 1000 + i) for i in range(10)]
        uplink = [self.rec('u', 100 + i + 1.2, 1000 + i, src='203.0.113.1') for i in range(10)]
        pairs, skew = fp.correlate(guest, uplink, window_s=2.0, max_dt_s=0.05)
        self.assertAlmostEqual(skew, 1.2, places=3)
        self.assertTrue(all(p['confident'] for p in pairs))

    def test_retransmission_pairs_with_nearest_record(self):
        guest = [self.rec('g', 100.0, 7), self.rec('g', 101.0, 7), self.rec('g', 50.0, 99)]
        uplink = [self.rec('u', 100.0003, 7, src='203.0.113.1'), self.rec('u', 101.0004, 7, src='203.0.113.1'),
                  self.rec('u', 50.0003, 99, src='203.0.113.1')]
        pairs, _ = fp.correlate(guest, uplink)
        self.assertEqual([round(p['dt_s'], 4) for p in pairs], [0.0003, 0.0004, 0.0003])
        self.assertTrue(all(p['confident'] and not p['ambiguous'] for p in pairs))

    def test_skew_with_retransmissions_assigns_one_to_one(self):
        # reviewer scenario: true skew 1.2 s, three transmissions of one SYN
        guest = [self.rec('g', t, 7) for t in (100, 101, 102)] + [self.rec('g', 50 + i, 500 + i) for i in range(3)]
        uplink = [self.rec('u', t + 1.2, 7, src='203.0.113.1') for t in (100, 101, 102)] +                  [self.rec('u', 50 + i + 1.2, 500 + i, src='203.0.113.1') for i in range(3)]
        pairs, skew = fp.correlate(guest, uplink)
        self.assertAlmostEqual(skew, 1.2, places=3)
        self.assertEqual([round(p['dt_s'], 3) for p in pairs[:3]], [1.2, 1.2, 1.2])
        used = [id(p['uplink']) for p in pairs if p['uplink']]
        self.assertEqual(len(used), len(set(used)))
        self.assertTrue(all(p['confident'] for p in pairs))

    def test_competing_guests_under_one_key_are_ambiguous(self):
        # reviewer scenario: two VMs, same (dst, port, isn); router passes only one
        anchor_g = [self.rec('g', 50.0, 1)]
        anchor_u = [self.rec('u', 50.0001, 1, src='203.0.113.1')]
        guest = anchor_g + [self.rec('g', 100.0, 7, src='10.0.0.5'), self.rec('g', 100.001, 7, src='10.0.0.6')]
        uplink = anchor_u + [self.rec('u', 100.002, 7, src='203.0.113.1')]
        pairs, _ = fp.correlate(guest, uplink)
        hits = [p for p in pairs[1:] if p['uplink']]
        self.assertEqual(len(hits), 1)
        self.assertTrue(hits[0]['ambiguous'] and not hits[0]['confident'])
        self.assertTrue(pairs[0]['confident'])

    def test_no_unambiguous_anchor_means_no_confidence(self):
        guest = [self.rec('g', 100.0, 7), self.rec('g', 101.0, 7)]
        uplink = [self.rec('u', 100.0003, 7, src='203.0.113.1'), self.rec('u', 101.0004, 7, src='203.0.113.1')]
        pairs, _ = fp.correlate(guest, uplink)
        self.assertTrue(all(p['uplink'] is not None and not p['confident'] for p in pairs))

    def test_older_pins_refused_and_unload_needs_no_maps(self):
        with tempfile.TemporaryDirectory() as d:
            for sub, names in (('progs', fp.PROGRAMS), ('maps', ('flow_records', 'flow_counters', 'flow_stats'))):
                Path(d, sub).mkdir()
                for n in names:
                    Path(d, sub, n).write_text('', encoding='utf-8')
            with self.assertRaises(RuntimeError):
                fp.load_object(dict(fp.DEFAULTS, pin_dir=d))

    def test_ambiguous_collision_is_never_confident(self):
        guest = [self.rec('g', 100.0, 5)]
        uplink = [self.rec('u', 100.0002, 5, src='203.0.113.1'), self.rec('u', 100.0003, 5, src='203.0.113.2')]
        pairs, _ = fp.correlate(guest, uplink)
        self.assertTrue(pairs[0]['ambiguous'])
        self.assertFalse(pairs[0]['confident'])

    def test_wrong_hop_or_outside_window_is_unmatched(self):
        guest = [self.rec('g', 100.0, 9), self.rec('g', 200.0, 10)]
        uplink = [self.rec('u', 100.0001, 9, src='203.0.113.1', ttl=64),
                  self.rec('u', 205.0, 10, src='203.0.113.1')]
        pairs, _ = fp.correlate(guest, uplink, window_s=2.0)
        self.assertEqual([p['uplink'] for p in pairs], [None, None])


if __name__ == '__main__':
    unittest.main()
