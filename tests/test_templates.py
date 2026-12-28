"""Validate the deployed configuration, not just the template source text."""
import datetime
import importlib.util
import io
import json
import os
from pathlib import Path, PurePosixPath
from types import SimpleNamespace
import stat
import tempfile
from unittest.mock import patch
import re
import unittest

import jinja2
import yaml

ROOT = Path(__file__).resolve().parents[1]


def defaults():
    value = yaml.safe_load((ROOT / 'ansible/roles/cs_public0/defaults/main.yml').read_text())
    return value


def environment():
    env = jinja2.Environment(loader=jinja2.FileSystemLoader(ROOT / 'config'),
                             undefined=jinja2.StrictUndefined)
    env.filters['to_json'] = json.dumps
    env.filters['dirname'] = lambda value: str(Path(value).parent)
    env.filters['basename'] = lambda value: Path(value).name
    return env


class Templates(unittest.TestCase):
    def test_installer_allows_system_log_group_but_rejects_unsafe_leaf(self):
        tasks = yaml.safe_load((ROOT / 'ansible/roles/cs_public0/tasks/main.yml').read_text())
        task = next(t for t in tasks if t['name'].startswith('Reject unsafe existing directories'))
        code = task['ansible.builtin.command']['argv'][2]
        class FakePath(PurePosixPath):
            unsafe = None
            def lstat(self):
                mode = stat.S_IFDIR | (0o775 if str(self) == '/var/log' or str(self) == self.unsafe else 0o755)
                return SimpleNamespace(st_mode=mode, st_uid=0)
        with patch('pathlib.Path', FakePath):
            with patch('sys.argv', ['check', '/var/log/cs-public0']):
                exec(compile(code, '<directory validation>', 'exec'), {})
                FakePath.unsafe = '/var/log/cs-public0'
                with self.assertRaises(SystemExit):
                    exec(compile(code, '<directory validation>', 'exec'), {})
            FakePath.unsafe = '/var/lib'
            with patch('sys.argv', ['check', '/var/lib/cs-public0']), self.assertRaises(SystemExit):
                exec(compile(code, '<directory validation>', 'exec'), {})

    def test_suricata_availability_and_rules(self):
        data = yaml.safe_load(environment().get_template('suricata.yaml.j2').render(defaults()))
        self.assertEqual(data['nfq']['mode'], 'accept')
        self.assertTrue(data['nfq']['fail-open'])
        self.assertEqual(data['nfq']['batchcount'], 1)
        self.assertEqual(data['rule-files'], ['local.rules'])
        self.assertEqual(data['threshold-file'], '/dev/null')
        self.assertEqual(data['flow']['memcap-policy'], 'pass-packet')
        self.assertEqual(data['stream']['memcap-policy'], 'pass-flow')
        self.assertEqual(data['stream']['midstream-policy'], 'pass-flow')
        self.assertFalse(data['stream']['drop-invalid'])
        self.assertEqual(data['stream']['reassembly']['memcap-policy'], 'pass-flow')
        self.assertEqual(data['app-layer']['error-policy'], 'pass-flow')
        self.assertEqual(data['unix-command']['filename'], '/run/cs-public0/suricata.socket')
        self.assertNotIn('af-packet', data)

    def test_systemd_lifecycle_and_read_only_monitor(self):
        env = environment()
        service = env.get_template('cs-public0.service.j2').render(defaults())
        self.assertIn('ExecStartPost=/usr/local/libexec/cs-public0 arm', service)
        self.assertIn('ExecStopPost=/usr/local/libexec/cs-public0 disarm', service)
        self.assertIn('RuntimeDirectoryPreserve=yes', service)
        self.assertIn('Conflicts=suricata.service', service)
        self.assertNotIn('flush ruleset', service)
        monitor = env.get_template('cs-public0-monitor.service.j2').render(defaults())
        self.assertIn('ExecStart=/usr/local/libexec/cs-public0 monitor', monitor)
        self.assertNotIn(' disarm', monitor)

    def test_start_and_validation_use_the_same_reloadable_yaml_rules(self):
        service = environment().get_template('cs-public0.service.j2').render(defaults())
        start = next(line for line in service.splitlines() if line.startswith('ExecStart='))
        self.assertNotIn(' -S ', start)
        self.assertNotIn(' -s ', start)
        tasks = yaml.safe_load((ROOT / 'ansible/roles/cs_public0/tasks/main.yml').read_text())
        task = next(t for t in tasks if t['name'] == 'Validate the complete Suricata configuration')
        argv = task['ansible.builtin.command']['argv']
        self.assertNotIn('-S', argv)
        self.assertNotIn('-s', argv)
        self.assertIn('--simulate-ips', argv)
        self.assertIn('unix-command.enabled=no', argv)
        self.assertIn('--set stream.inline=yes', start)
        self.assertTrue(any(a == '--set' and b == 'stream.inline=yes' for a, b in zip(argv, argv[1:])))
        profile = yaml.safe_load(environment().get_template('suricata.yaml.j2').render(defaults()))
        self.assertEqual(profile['default-rule-path'], defaults()['cs_public0_rules_dir'])
        self.assertEqual(profile['rule-files'], ['local.rules'])

    def test_buffer_gate_precedes_selector_and_monitor_uses_same_request(self):
        settings = {**defaults(), 'cs_public0_nfq_gso': True,
                    'cs_public0_nfq_rcvbuf_size': 16777216,
                    'cs_public0_nfq_gso_binary_sha256': 'a' * 64}
        service = environment().get_template('cs-public0.service.j2').render(settings)
        gate = next(line for line in service.splitlines() if line.startswith('ExecStartPost=')
                    and '--require' in line)
        arm = 'ExecStartPost=/usr/local/libexec/cs-public0 arm'
        self.assertLess(service.index(gate), service.index(arm))
        self.assertIn('--rcvbuf-size 16777216 --require', gate)
        start = next(line for line in service.splitlines() if line.startswith('ExecStart='))
        self.assertIn('--set nfq.rcvbuf-size=16777216', start)
        monitor = environment().get_template('cs-public0-monitor.service.j2').render(settings)
        self.assertIn('--rcvbuf-size 16777216 --metrics-file ', monitor)
        passive = environment().get_template('cs-public0.service.j2').render(defaults())
        self.assertNotIn('--set nfq.rcvbuf-size=', passive)
        self.assertNotIn('--require', passive)

    def test_passive_install_default_and_example(self):
        self.assertIs(defaults()['cs_public0_enabled'], False)
        example = yaml.safe_load((ROOT / 'examples/apache-cloudstack-kvm/settings.yml').read_text())
        self.assertIs(example['cs_public0_enabled'], False)
        tasks = yaml.safe_load((ROOT / 'ansible/roles/cs_public0/tasks/main.yml').read_text())
        activation = next(task for task in tasks if task['name'] == 'Apply the explicit activation choice')
        self.assertEqual(activation['when'], 'not ansible_check_mode')
        planned = next(task for task in tasks if task['name'] == 'Report the planned activation choice in check mode')
        self.assertEqual(planned['when'], 'ansible_check_mode')

    def test_alert_rules_and_documentation_inventory(self):
        rules = (ROOT / 'config/local.rules').read_text().splitlines()
        active = [line for line in rules if line.strip() and not line.startswith('#')]
        self.assertTrue(active)
        self.assertTrue(all(line.startswith('alert ') for line in active))
        inventory = (ROOT / 'examples/apache-cloudstack-kvm/inventory.ini').read_text()
        self.assertIn('hypervisor.example.invalid', inventory)

    def test_alerts_do_not_hide_unknown_state(self):
        groups = yaml.safe_load((ROOT / 'monitoring/prometheus/alerts.yml').read_text())['groups']
        expr = '\n'.join(rule['expr'] for group in groups for rule in group['rules'])
        self.assertNotIn('or vector(0)', expr)
        self.assertIn('unless on(job, instance, bridge, queue)', expr)
        self.assertIn('time() - cs_public0_last_publish_unix_seconds', expr)


class ScanAcceptance(unittest.TestCase):
    """Runs the acceptance script of ansible/scan.yml with a fake clock and an EVE file."""

    def accept(self, *, packets, flow_metric=0, flow_record=None, lines=80, stats_until=75, conforms=1, rotate=False):
        block = next(t for t in yaml.safe_load((ROOT / 'ansible/scan.yml').read_text())[0]['tasks']
                     if t['name'] == 'Activate and accept the detector, or withdraw it')['block']
        script = next(t for t in block if t['name'].startswith('Require positive'))['ansible.builtin.command']['argv'][-1]
        begin = 1_800_000_000.0
        clock = [begin]
        with tempfile.TemporaryDirectory() as tmp:
            tmp = Path(tmp)
            eve, metrics, code = tmp / 'eve.json', tmp / 'scan.prom', tmp / 'code.py'
            code.write_text('')
            os.utime(code, (begin - 60, begin - 60))
            # History before the window: a TCP flow and a sensor restart must not matter.
            old = datetime.datetime.fromtimestamp(begin - 60, datetime.timezone.utc).strftime('%Y-%m-%dT%H:%M:%S.%f+0000')
            eve.write_text('{"event_type":"flow","proto":"TCP"}\n' + json.dumps(
                {'timestamp': old, 'event_type': 'stats', 'stats': {'decoder': {'pkts': 10 ** 9}}})
                + '\n{"event_type":"stats","cut')

            def tick(seconds=0):
                clock[0] += seconds
                age = clock[0] - begin
                names = {'up': 1, 'eve_available': 1, 'kernel_table_present': 1, 'kernel_table_conforms': conforms,
                         'enforcing': 1, 'last_write_timestamp_seconds': clock[0], 'start_timestamp_seconds': begin - 5,
                         'eve_lines_total': lines, 'flows_total{class="failed"}': flow_metric}
                metrics.write_text(''.join(f'cs_public0_scan_{k} {v}\n' for k, v in names.items()))
                if rotate and age == 30:
                    eve.rename(tmp / 'eve.json.1')
                    eve.write_text('')
                if age <= stats_until:
                    at = datetime.datetime.fromtimestamp(clock[0], datetime.timezone.utc)
                    with eve.open('a') as f:
                        f.write('\n' + json.dumps({'timestamp': at.strftime('%Y-%m-%dT%H:%M:%S.%f+0000'),
                                'event_type': 'stats', 'stats': {'decoder': {'pkts': packets(age)}}}) + '\n')
                        if flow_record and age == 30:
                            f.write(json.dumps({'event_type': 'flow', 'proto': flow_record}) + '\n')

            tick()
            given = json.dumps({'metrics': str(metrics), 'mode': 'enforce', 'bundle': 'b', 'config': 'c',
                                'eve': str(eve), 'files': [str(code)]})
            with patch('sys.stdin', io.StringIO(given)), patch('time.time', lambda: clock[0]), \
                    patch('time.sleep', tick), patch('subprocess.run', return_value=SimpleNamespace(returncode=0)), \
                    patch('sys.stdout', io.StringIO()) as out:
                exec(compile(script, 'scan.yml', 'exec'), {'__name__': 'accept'})
            return json.loads(out.getvalue())['idle_bridge'], clock[0] - begin

    def test_flows_are_accepted_at_once(self):
        self.assertEqual(self.accept(packets=lambda age: age, flow_metric=5), (False, 0))

    def test_idle_bridge_is_accepted_after_the_whole_window(self):
        idle, waited = self.accept(packets=lambda age: 207860)
        self.assertTrue(idle)
        self.assertGreaterEqual(waited, 75)

    def test_bridge_with_broadcasts_only_is_accepted(self):
        idle, waited = self.accept(packets=lambda age: 207860 + int(age * 1.8), flow_record='UDP')
        self.assertTrue(idle)
        self.assertGreaterEqual(waited, 75)

    def test_blind_detector_is_refused(self):
        for name, case in {
                'packets without flow records': {'packets': lambda age: age * 5},
                'packets before the first new statistics': {'packets': lambda age: 400 * int(age > 0)},
                'late packets': {'packets': lambda age: 400 * int(age > 70)},
                'sensor restarted': {'packets': lambda age: 207860 if age < 40 else 7},
                'TCP flow the detector did not count': {'packets': lambda age: 7, 'flow_record': 'TCP'},
                'detector reads nothing': {'packets': lambda age: 7, 'lines': 0},
                'sensor stopped writing': {'packets': lambda age: 7, 'stats_until': 36},
                'rotated file': {'packets': lambda age: 7, 'rotate': True},
                'table differs': {'packets': lambda age: 7, 'conforms': 0}}.items():
            with self.subTest(name), self.assertRaises(SystemExit):
                self.accept(**case)


if __name__ == '__main__':
    unittest.main()
