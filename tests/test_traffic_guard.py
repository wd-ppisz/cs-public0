import copy
import json
import pathlib
import subprocess
import sys
import tempfile
import unittest

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1] / 'runtime'))
import traffic_guard as tg  # noqa: E402

A, B = '203.0.113.10', '203.0.113.11'
WALL = 1700000000


def raw(**changes):
    limits = {'tcp_source': {'rate': 300, 'burst': 300}, 'tcp_new': {'rate': 1000, 'burst': 2000},
              'udp': None, 'icmp': None, 'fragment': None}
    return {'schema': tg.SCHEMA, 'mode': 'observe', 'bridge': 'public0', 'sensor_id': 'lab',
            'protected_networks': ['203.0.113.0/24'], 'state_directory': '/var/lib/x', 'metrics_file': '/var/lib/m.prom',
            'event_log': '/var/lib/x/events.jsonl', 'sample_seconds': 2, 'quiet_seconds': 60,
            'source_set_size': 65536, 'limits': limits, **changes}


class ConfigTest(unittest.TestCase):
    def test_accepts_the_example_and_merges_networks(self):
        config = tg.load_config(raw(protected_networks=['203.0.113.0/25', '203.0.113.128/25']))
        self.assertEqual([str(x) for x in config['protected_networks']], ['203.0.113.0/24'])

    def test_rejects_invalid_values(self):
        limits = raw()['limits']
        for change in ({'mode': 'off'}, {'extra': 1}, {'schema': 'x'}, {'bridge': 'a"b'}, {'protected_networks': []},
                       {'protected_networks': ['203.0.113.1/24']}, {'protected_networks': ['2001:db8::/64']},
                       {'protected_networks': ['10.0.0.0/8']}, {'state_directory': 'x'}, {'event_log': '/a/../b'},
                       {'sample_seconds': 0}, {'sample_seconds': True}, {'quiet_seconds': 1}, {'source_set_size': 10},
                       {'limits': {'udp': None}}, {'limits': {**limits, 'udp': 5}},
                       {'limits': {**limits, 'udp': {'rate': 100, 'burst': 50}}},
                       {'limits': {**limits, 'udp': {'rate': 1, 'burst': 50}}},
                       {'limits': {**limits, 'udp': {'rate': '100', 'burst': 100}}},
                       {'tcp_limit_exempt': None}, {'tcp_limit_exempt': [A]}, {'tcp_limit_exempt': [{'address': A}]},
                       {'tcp_limit_exempt': [{'address': A, 'port': 0}]},
                       {'tcp_limit_exempt': [{'address': A, 'port': '443'}]},
                       {'tcp_limit_exempt': [{'address': '198.51.100.1', 'port': 443}]},
                       {'tcp_limit_exempt': [{'address': '2001:db8::1', 'port': 443}]},
                       {'tcp_limit_exempt': [{'address': A, 'port': 443}] * 2}):
            with self.subTest(change), self.assertRaises(ValueError):
                tg.load_config(raw(**change))


class RulesetTest(unittest.TestCase):
    def test_observe_has_no_drop(self):
        rules = tg.ruleset(tg.load_config(raw()))
        self.assertNotIn('drop', rules)
        self.assertIn('priority -242; policy accept;', rules)

    def test_enforce_drops_only_applied_limits_source_first(self):
        rules = tg.ruleset(tg.load_config(raw(mode='enforce')))
        limited = [x for x in rules.splitlines() if ' goto excess_of_' in x]
        self.assertEqual(['tcp_source' in limited[0], 'tcp_new' in limited[1], len(limited)], [True, True, 2])
        self.assertIn('limit rate over 1000/second burst 2000 packets', limited[1])
        # The verdict is a rule of its own: a full evidence set must not prevent it.
        self.assertEqual([x for x in rules.splitlines() if 'drop' in x], ['    drop'] * 2)
        self.assertIn(f'size {256 * tg.PORTS};', rules)

    def test_measured_only_limits_have_no_bucket(self):
        rules = tg.ruleset(tg.load_config(raw(limits=dict.fromkeys(tg.LIMITS))))
        self.assertNotIn('limit rate', rules)
        self.assertIn('update @seen_udp { ip daddr . oifname counter }', rules)

    def test_every_bucket_and_counter_is_kept_per_output_port(self):
        limits = {x: {'rate': 10, 'burst': 1000} for x in tg.LIMITS}
        rules = tg.ruleset(tg.load_config(raw(limits=limits))).splitlines()
        used = [x for x in rules if ' counter }' in x or 'limit rate' in x]
        self.assertEqual(len(used), len(tg.CLASSES) + 2 * len(tg.LIMITS))
        self.assertFalse([x for x in used if ' . oifname ' not in x])
        # A bucket that expires before it refills would hand out a new burst too early.
        self.assertIn('timeout 100s;', next(x for x in rules if 'set limit_udp ' in x))

    def test_exempt_connections_are_counted_and_skip_both_tcp_limits(self):
        exempt = [{'address': B, 'port': 443}, {'address': A, 'port': 443}]
        plain = tg.ruleset(tg.load_config(raw())).splitlines()
        rules = tg.ruleset(tg.load_config(raw(tcp_limit_exempt=exempt))).splitlines()
        rule = f'    ip daddr . tcp dport {{ {A} . 443, {B} . 443 }} accept'
        at = rules.index(rule)
        self.assertEqual(rules[at - 1], '    update @seen_tcp_new { ip daddr . oifname counter }')
        self.assertIn('goto excess_of_tcp_source', rules[at + 1])
        self.assertIn('goto excess_of_tcp_new', rules[at + 2])
        # Nothing else changes, so the other limits and addresses work as before.
        self.assertEqual(rules[:at] + rules[at + 1:], plain)


class FakeNft:
    """Answers `nft` calls from memory; keeps every call."""

    def __init__(self, comment=None):
        self.comment, self.calls, self.rows = comment, [], []

    def __call__(self, args, payload=None):
        self.calls.append((args, payload))
        out = {'nftables': []}
        if args == ('-j', 'list', 'tables'):
            out['nftables'] = [{'table': {'family': 'bridge', 'name': tg.TABLE}}] if self.comment else []
        elif args[:3] == ('-j', '--terse', 'list'):
            out['nftables'] = [{'metainfo': {}}, {'table': {'name': tg.TABLE, 'comment': self.comment, 'handle': 7}},
                               *self.rows]
        elif args == ('-f', '-'):
            self.comment = tg.OWNER
        elif args[:2] == ('delete', 'table'):
            self.comment = None
        return subprocess.CompletedProcess(args, 0, json.dumps(out).encode(), b'')


class KernelTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.config = {**tg.load_config(raw()), 'state_directory': self.tmp.name}

    def test_create_keep_drift_and_withdraw(self):
        nft = FakeNft()
        kernel = tg.Kernel(self.config, nft)
        self.assertEqual([kernel.ensure(), kernel.ensure()], ['created', 'kept'])
        batch = next(p for a, p in nft.calls if a == ('-f', '-')).decode()
        self.assertTrue(batch.startswith(f'add table bridge {tg.TABLE}\ndelete table bridge {tg.TABLE}\n'))
        nft.rows = [{'counter': {'name': 'excess_udp', 'packets': 5, 'bytes': 9, 'handle': 3}}]
        self.assertFalse(kernel.conforms())
        self.assertEqual(kernel.ensure(), 'replaced')
        nft.rows[0]['counter'].update(packets=77, handle=12)
        self.assertTrue(kernel.conforms(), 'counter values and handles are not drift')
        self.assertFalse(tg.Kernel({**self.config, 'mode': 'enforce'}, nft).conforms())
        self.assertEqual([kernel.withdraw(), kernel.withdraw()], ['deleted', 'absent'])

    def test_sources_are_unknown_without_the_limit_per_source(self):
        limits = {**self.config['limits'], 'tcp_source': None}
        self.assertEqual(tg.Kernel({**self.config, 'limits': limits}, FakeNft()).sources('tcp_new', A), {})

    def test_foreign_table_is_never_touched(self):
        nft = FakeNft('someone-else')
        kernel = tg.Kernel(self.config, nft)
        for action in (kernel.ensure, kernel.withdraw):
            with self.assertRaisesRegex(ValueError, 'foreign owner'):
                action()
        self.assertFalse(any('delete' in a or '-f' in a for a, _ in nft.calls))


class TotalsTest(unittest.TestCase):
    def test_copies_of_a_packet_count_once(self):
        totals = tg.Totals()
        self.assertEqual(totals.add({(A, 'vnet1'): (7, 70)}), {A: (0, 0)}, 'older packets are the baseline')
        # 100 packets copied to three ports, then 50 only to the right one.
        flood = {(A, 'vnet1'): (107, 1070), (A, 'vnet2'): (100, 1000), (A, 'uplink'): (100, 1000)}
        self.assertEqual(totals.add(flood), {A: (100, 1000)})
        self.assertEqual(totals.add({**flood, (A, 'vnet2'): (150, 1500)}), {A: (150, 1500)})

    def test_a_new_port_and_an_expired_counter_never_lower_the_total(self):
        totals = tg.Totals()
        totals.add({(A, 'vnet1'): (0, 0)})
        for counters, expected in (({(A, 'vnet1'): (500, 5000)}, 500), ({(A, 'vnet9'): (20, 200)}, 520),
                                   ({}, 520), ({(A, 'vnet9'): (5, 50)}, 525), ({(A, 'vnet9'): (2, 20)}, 527)):
            totals.add(counters)
            self.assertEqual(totals.rows[A], (expected, expected * 10))


class MeterTest(unittest.TestCase):
    @staticmethod
    def seen(packets):
        return {'tcp_new': {A: (packets, packets * 60)}}

    def test_first_sample_is_a_baseline(self):
        meter = tg.Meter(60)
        self.assertEqual(meter.sample(self.seen(5000), {'tcp_new': {A: (900, 1)}}, WALL + 100, 100), [])
        self.assertEqual((meter.last_excess, meter.peak('tcp_new', A)), ({}, 0))

    def test_episode_starts_accumulates_and_ends_after_quiet(self):
        meter = tg.Meter(60)
        meter.sample(self.seen(0), {'tcp_new': {}}, WALL + 100, 100)
        change = meter.sample(self.seen(4000), {'tcp_new': {A: (500, 1)}}, WALL + 102, 102)
        self.assertEqual([x[:3] for x in change], [('start', 'tcp_new', A)])
        self.assertEqual(meter.sample(self.seen(12000), {'tcp_new': {A: (6500, 1)}}, WALL + 104, 104), [])
        self.assertEqual(meter.sample(self.seen(12000), {'tcp_new': {A: (6500, 1)}}, WALL + 163, 163), [])
        (kind, _, _, episode), = meter.sample(self.seen(12000), {'tcp_new': {A: (6500, 1)}}, WALL + 164, 164)
        self.assertEqual((kind, episode), ('end', {'started': WALL + 102, 'excess': 6500, 'peak': 4000,
                                           'ended': WALL + 104}))
        self.assertEqual(meter.episodes['tcp_new'], 1)

    def test_a_corrected_clock_changes_no_rate_and_no_episode(self):
        for jump in (3600, -3600):
            meter = tg.Meter(60)
            meter.sample(self.seen(0), {'tcp_new': {}}, WALL, 100)
            meter.sample(self.seen(4000), {'tcp_new': {A: (500, 1)}}, WALL + 2, 102)
            change = meter.sample(self.seen(8000), {'tcp_new': {A: (900, 1)}}, WALL + jump, 104)
            self.assertEqual((change, meter.active[('tcp_new', A)]['excess'], meter.peak('tcp_new', A)), ([], 900, 2000))

    def test_peak_is_kept_for_a_minute_and_a_reset_is_not_negative(self):
        meter = tg.Meter(60)
        for now, packets in ((0, 0), (2, 2000), (4, 2010), (6, 10)):
            meter.sample(self.seen(packets), {}, WALL + now, now)
        self.assertEqual(meter.peak('tcp_new', A), 1000)
        meter.sample(self.seen(10), {}, WALL + 61.9, 61.9)
        self.assertEqual(meter.peak('tcp_new', A), 1000)
        meter.sample(self.seen(10), {}, WALL + 62.1, 62.1)
        self.assertLess(meter.peak('tcp_new', A), 6)


class FakeKernel:
    def __init__(self):
        self.data = {'seen_' + x: {} for x in tg.CLASSES} | {'over_' + x: {} for x in tg.LIMITS}
        self.reads, self.fail = [], False

    def counted(self, name):
        self.reads.append(name)
        if self.fail:
            raise ValueError('nft operation failed')
        return copy.deepcopy(self.data[name])

    def excess(self):
        return {x: sum(v[0] for v in self.data['over_' + x].values()) for x in tg.LIMITS}

    def sources(self, limit, dst):
        return {'sources': 2, 'examples': ['198.51.100.1', '198.51.100.2']}

    def conforms(self):
        return True


class ServiceTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        root = pathlib.Path(self.tmp.name)
        self.config = {**tg.load_config(raw()), 'metrics_file': str(root / 'g.prom'), 'event_log': str(root / 'e.jsonl')}
        self.now = 1000.0
        self.kernel = FakeKernel()
        self.service = tg.Service(self.config, kernel=self.kernel, clock=lambda: WALL + self.now,
                                  tick=lambda: self.now)

    def events(self):
        path = pathlib.Path(self.config['event_log'])
        return [json.loads(x) for x in path.read_text().splitlines()] if path.exists() else []

    def test_events_metrics_and_cheap_reads(self):
        self.kernel.data['seen_tcp_new'] = {(A, 'vnet1'): (10, 600), (B, 'vnet2'): (1, 60)}
        self.service.step()
        self.kernel.reads.clear()
        self.now += 2
        self.service.step()
        self.assertFalse([x for x in self.kernel.reads if x.startswith('over_')], 'no change, no extra read')
        for port, before in (('vnet1', 10), ('vnet2', 0)):  # copied to both ports
            self.kernel.data['seen_tcp_new'][(A, port)] = (before + 6000, (before + 6000) * 60)
            self.kernel.data['over_tcp_new'][(A, port)] = (2000, 120000)
        self.now += 2
        self.service.step()
        self.service.verify()
        self.service.write()
        self.now += 60
        self.service.step()
        start, end = self.events()
        self.assertEqual((start['event'], start['limit'], start['dst_ip'], start['excess_packets'], start['peak_pps'],
                          start['sources'], start['mode']), ('start', 'tcp_new', A, 2000, 3000, 2, 'observe'))
        self.assertEqual((end['event'], end['ended']), ('end', tg.iso(WALL + 1004)))
        text = pathlib.Path(self.config['metrics_file']).read_text()
        for line in (f'cs_public0_guard_excess_packets_total{{limit="tcp_new",dst="{A}"}} 2000',
                     f'cs_public0_guard_excess_packets_total{{limit="tcp_new",dst="{B}"}} 0',
                     f'cs_public0_guard_last_excess_timestamp_seconds{{limit="tcp_new",dst="{A}"}} {WALL + 1004}.0',
                     f'cs_public0_guard_peak_packets_per_second{{class="tcp_new",dst="{A}"}} 3000.0',
                     'cs_public0_guard_limit_packets_per_second{limit="tcp_source"} 300',
                     'cs_public0_guard_enforcing 0', 'cs_public0_guard_kernel_table_conforms 1'):
            self.assertIn(line + '\n', text)
        self.assertNotIn('198.51.100.', text)
        self.assertNotIn('limit="udp"', text)

    def test_stopping_closes_the_episode_as_interrupted(self):
        self.service.step()
        self.kernel.data['over_tcp_new'][(A, 'vnet1')] = (5, 300)
        self.now += 2
        self.service.step()
        self.service.stop()
        self.assertEqual([(x['event'], x.get('interrupted')) for x in self.events()], [('start', None), ('end', True)])

    def test_failed_read_keeps_running_and_leaves_the_sample_old(self):
        self.service.step()
        self.kernel.fail = True
        self.now += 50
        self.service.step()
        self.service.write()
        text = pathlib.Path(self.config['metrics_file']).read_text()
        self.assertIn('cs_public0_guard_kernel_errors_total 1\n', text)
        self.assertIn(f'cs_public0_guard_last_sample_timestamp_seconds {WALL + 1000}.0\n', text)

    def test_unwritable_event_log_is_counted(self):
        self.service.config = {**self.config, 'event_log': self.tmp.name + '/missing/e.jsonl'}
        self.service.step()
        self.kernel.data['over_tcp_new'][(A, 'vnet1')] = (5, 300)
        self.now += 2
        self.service.step()
        self.assertEqual(self.service.event_errors, 1)


if __name__ == '__main__':
    unittest.main()
