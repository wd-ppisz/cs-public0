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
                       {'limits': {**limits, 'udp': {'rate': '100', 'burst': 100}}}):
            with self.subTest(change), self.assertRaises(ValueError):
                tg.load_config(raw(**change))


class RulesetTest(unittest.TestCase):
    def test_observe_has_no_drop(self):
        rules = tg.ruleset(tg.load_config(raw()))
        self.assertNotIn('drop', rules)
        self.assertIn('priority -242; policy accept;', rules)

    def test_enforce_drops_only_applied_limits_source_first(self):
        rules = tg.ruleset(tg.load_config(raw(mode='enforce')))
        dropping = [x for x in rules.splitlines() if x.endswith(' drop')]
        self.assertEqual(['tcp_source' in dropping[0], 'tcp_new' in dropping[1], len(dropping)], [True, True, 2])
        self.assertIn('limit rate over 1000/second burst 2000 packets', dropping[1])
        self.assertIn('size 256;', rules)

    def test_measured_only_limits_have_no_bucket(self):
        rules = tg.ruleset(tg.load_config(raw(limits=dict.fromkeys(tg.LIMITS))))
        self.assertNotIn('limit rate', rules)
        self.assertIn('add @seen_udp { ip daddr counter }', rules)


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

    def test_foreign_table_is_never_touched(self):
        nft = FakeNft('someone-else')
        kernel = tg.Kernel(self.config, nft)
        for action in (kernel.ensure, kernel.withdraw):
            with self.assertRaisesRegex(ValueError, 'foreign owner'):
                action()
        self.assertFalse(any('delete' in a or '-f' in a for a, _ in nft.calls))


class MeterTest(unittest.TestCase):
    @staticmethod
    def seen(packets):
        return {'tcp_new': {A: (packets, packets * 60)}}

    def test_first_sample_is_a_baseline(self):
        meter = tg.Meter(60)
        self.assertEqual(meter.sample(self.seen(5000), {'tcp_new': {A: (900, 1)}}, 100), [])
        self.assertEqual((meter.last_excess, meter.peak('tcp_new', A)), ({}, 0))

    def test_episode_starts_accumulates_and_ends_after_quiet(self):
        meter = tg.Meter(60)
        meter.sample(self.seen(0), {'tcp_new': {}}, 100)
        change = meter.sample(self.seen(4000), {'tcp_new': {A: (500, 1)}}, 102)
        self.assertEqual([x[:3] for x in change], [('start', 'tcp_new', A)])
        self.assertEqual(meter.sample(self.seen(12000), {'tcp_new': {A: (6500, 1)}}, 104), [])
        self.assertEqual(meter.sample(self.seen(12000), {'tcp_new': {A: (6500, 1)}}, 163), [])
        (kind, _, _, episode), = meter.sample(self.seen(12000), {'tcp_new': {A: (6500, 1)}}, 164)
        self.assertEqual((kind, episode), ('end', {'started': 102, 'excess': 6500, 'peak': 4000, 'ended': 104}))
        self.assertEqual(meter.episodes['tcp_new'], 1)

    def test_peak_is_kept_for_a_minute_and_a_reset_is_not_negative(self):
        meter = tg.Meter(60)
        for now, packets in ((0, 0), (2, 2000), (4, 2010), (6, 10)):
            meter.sample(self.seen(packets), {}, now)
        self.assertEqual(meter.peak('tcp_new', A), 1000)
        meter.sample(self.seen(10), {}, 61.9)
        self.assertEqual(meter.peak('tcp_new', A), 1000)
        meter.sample(self.seen(10), {}, 62.1)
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
        self.service = tg.Service(self.config, kernel=self.kernel, clock=lambda: self.now)

    def events(self):
        path = pathlib.Path(self.config['event_log'])
        return [json.loads(x) for x in path.read_text().splitlines()] if path.exists() else []

    def test_events_metrics_and_cheap_reads(self):
        self.kernel.data['seen_tcp_new'] = {A: (10, 600), B: (1, 60)}
        self.service.step()
        self.kernel.reads.clear()
        self.now += 2
        self.service.step()
        self.assertFalse([x for x in self.kernel.reads if x.startswith('over_')], 'no change, no extra read')
        self.kernel.data['seen_tcp_new'][A] = (6010, 360600)
        self.kernel.data['over_tcp_new'][A] = (2000, 120000)
        self.now += 2
        self.service.step()
        self.service.verify()
        self.service.write()
        self.now += 60
        self.service.step()
        start, end = self.events()
        self.assertEqual((start['event'], start['limit'], start['dst_ip'], start['excess_packets'], start['peak_pps'],
                          start['sources'], start['mode']), ('start', 'tcp_new', A, 2000, 3000, 2, 'observe'))
        self.assertEqual((end['event'], end['ended']), ('end', '1970-01-01T00:16:44Z'))
        text = pathlib.Path(self.config['metrics_file']).read_text()
        for line in (f'cs_public0_guard_excess_packets_total{{limit="tcp_new",dst="{A}"}} 2000',
                     f'cs_public0_guard_excess_packets_total{{limit="tcp_new",dst="{B}"}} 0',
                     f'cs_public0_guard_last_excess_timestamp_seconds{{limit="tcp_new",dst="{A}"}} 1004.0',
                     f'cs_public0_guard_peak_packets_per_second{{class="tcp_new",dst="{A}"}} 3000.0',
                     'cs_public0_guard_limit_packets_per_second{limit="tcp_source"} 300',
                     'cs_public0_guard_enforcing 0', 'cs_public0_guard_kernel_table_conforms 1'):
            self.assertIn(line + '\n', text)
        self.assertNotIn('198.51.100.', text)
        self.assertNotIn('limit="udp"', text)

    def test_failed_read_keeps_running_and_leaves_the_sample_old(self):
        self.service.step()
        self.kernel.fail = True
        self.now += 50
        self.service.step()
        self.service.write()
        text = pathlib.Path(self.config['metrics_file']).read_text()
        self.assertIn('cs_public0_guard_kernel_errors_total 1\n', text)
        self.assertIn('cs_public0_guard_last_sample_timestamp_seconds 1000.0\n', text)

    def test_unwritable_event_log_is_counted(self):
        self.service.config = {**self.config, 'event_log': self.tmp.name + '/missing/e.jsonl'}
        self.service.step()
        self.kernel.data['over_tcp_new'][A] = (5, 300)
        self.now += 2
        self.service.step()
        self.assertEqual(self.service.event_errors, 1)


if __name__ == '__main__':
    unittest.main()
