import datetime as dt
import base64
import copy
import json
from pathlib import Path
import sys
import struct
import unittest
import zlib
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'runtime'))
import ip_intelligence as ipi
import policy_inventory as inv
from egress_model import IOC, qualify_feed_roles

NOW = 1794168000


class IntelligenceTests(unittest.TestCase):
    def test_invalid_line_rejects_complete_feed(self):
        for bad in (b'1.2.3.4\n<script>\n', b'1.2.3.4 999\n', b'0.0.0.0/0\n', b'1.2.3.4;flush ruleset\n'):
            with self.subTest(raw=bad), self.assertRaises(ValueError):
                ipi.parse('ipinsights', bad, NOW)

    def test_nonpublic_addresses_are_filtered(self):
        result = ipi.parse('ipinsights', b'# list\n1.2.3.4\n10.0.0.1\n127.0.0.1\n224.0.0.1\n', NOW)
        self.assertEqual(result['addresses'], ['1.2.3.4/32'])
        self.assertEqual(result['filtered'], 3)

    def test_mixed_feed_filters_ipv6_without_losing_valid_ipv4(self):
        parsed = ipi.parse('ipinsights', b'1.2.3.4\n2001:db8::1\n2001:4860:4860::8888\n', NOW)
        self.assertEqual(parsed['addresses'], ['1.2.3.4/32'])
        self.assertEqual(parsed['filtered'], 2)

    def test_firehol_bogons_are_filtered_but_public_overbroad_prefix_is_refused(self):
        parsed = ipi.parse('firehol1', b'1.2.3.0/24\n224.0.0.0/3\n10.0.0.0/8\n', NOW)
        self.assertEqual(parsed['addresses'], ['1.2.3.0/24'])
        self.assertEqual(parsed['filtered'], 2)
        with self.assertRaises(ValueError):
            ipi.parse('firehol1', b'0.0.0.0/1\n', NOW)

    def test_spamhaus_ndjson_retains_networks_and_skips_metadata(self):
        raw = b'{"cidr":"5.6.7.0/24","sblid":"x"}\n{"type":"metadata","copyright":"Spamhaus"}\n'
        self.assertEqual(ipi.parse('spamhaus', raw, NOW)['addresses'], ['5.6.7.0/24'])

    def test_empty_ip_feed_refused(self):
        with self.assertRaises(ValueError):
            ipi.parse('ipinsights', b'# no entries\n', NOW)

    def fox(self, **kwargs):
        row = {'ioc_type': 'ip:port', 'ioc': '5.6.7.8:443', 'confidence_level': 100,
               'first_seen': dt.datetime.fromtimestamp(NOW - 60, dt.timezone.utc).strftime('%Y-%m-%d %H:%M:%S UTC'),
               'last_seen': None, 'threat_type': 'botnet_cc'}
        row.update(kwargs)
        return json.dumps({'query_status': 'ok', 'data': [row]}).encode()

    def test_threatfox_drop_retains_port_and_requires_c2_confidence(self):
        self.assertEqual(ipi.parse('threatfox', self.fox(), NOW)['endpoints'], [('5.6.7.8/32', 443)])
        for kwargs in ({'confidence_level': 75}, {'threat_type': 'payload_delivery'}, {'ioc': '5.6.7.8:0'}):
            self.assertEqual(ipi.parse('threatfox', self.fox(**kwargs), NOW)['endpoints'], [])

    def test_old_threatfox_ioc_refused(self):
        parsed = ipi.parse('threatfox', self.fox(first_seen='2020-01-01 00:00:00 UTC'), NOW)
        self.assertEqual(parsed['addresses'], [])
        self.assertEqual(parsed['filtered'], 1)

    def test_otx_decodes_its_own_json_without_threatfox_branch(self):
        raw = json.dumps({'results': [{'indicators': [
            {'type': 'IPv4', 'indicator': '5.6.7.8'},
            {'type': 'domain', 'indicator': 'C2.Example.com.'},
            {'type': 'IPv4', 'indicator': '10.1.2.3'}]}]}).encode()
        parsed = ipi.parse('otx', raw, NOW)
        self.assertEqual(parsed['addresses'], ['5.6.7.8/32'])
        self.assertEqual(parsed['domains'], ['c2.example.com'])
        self.assertEqual(parsed['filtered'], 1)
        self.assertEqual(parsed['endpoints'], [])

    def test_otx_invalid_response_is_not_accepted(self):
        for raw in (b'{"error":"unauthorized"}', b'broken json', b'{"results":{}}'):
            with self.subTest(raw=raw), self.assertRaises(ValueError):
                ipi.parse('otx', raw, NOW)

    def test_domain_is_detection_context_and_never_ip_drop(self):
        parsed = ipi.parse('threatfox', self.fox(ioc_type='domain', ioc='C2.Example.COM.'), NOW)
        self.assertEqual(parsed['domains'], ['c2.example.com'])
        self.assertEqual(parsed['endpoints'], [])
        self.assertEqual(parsed['addresses'], [])

    def feed(self, addresses, **kwargs):
        return dict(addresses=addresses, endpoints=[], domains=[], fetched_unix=NOW - 30,
                    expires_unix=NOW + 120, **kwargs)

    def test_direction_and_protected_overlap(self):
        feeds = {'ipsum3': self.feed(['1.2.3.4/32', '83.168.93.5/32']),
                 'spamhaus': self.feed(['5.6.7.0/24']), 'firehol1': self.feed(['9.10.11.12/32'])}
        for feed in feeds.values():
            feed['expires_unix'] = NOW + 7200
        result = ipi.policy(feeds, ipi.protected_config(['83.168.92.0/22']), NOW)
        self.assertEqual(result['incoming'], ['1.2.3.4/32', '5.6.7.0/24'])
        self.assertEqual(result['outgoing'], [])
        self.assertEqual(result['c2_ports'], [])

    def test_quarantined_ipinsights_never_blocks_public_resolver_replies(self):
        feed = self.feed(['1.1.1.1/32', '8.8.8.8/32', '1.2.3.4/32'], sha256='a' * 64)
        self.assertEqual(ipi.policy({'ipinsights': feed}, [], NOW),
                         {'incoming': [], 'outgoing': [], 'c2_ports': []})
        self.assertEqual(ipi.active_versions({'ipinsights': feed}, NOW), {})
        snapshot = ipi.ioc_snapshot({'ipinsights': feed}, [], NOW)
        match = IOC(snapshot).match('1.1.1.1', NOW)
        self.assertEqual(match['matched_sources'][0]['name'], 'ipinsights')
        self.assertEqual(match['severity'], 'low')
        self.assertEqual(match['category'], 'reputation')
        self.assertEqual(match['enforcement'], 'none')

    def test_outgoing_threatfox_and_firehol_are_observation_only(self):
        feeds = {'firehol1': self.feed(['1.2.3.4/32']),
                 'threatfox': dict(self.feed(['5.6.7.8/32']), endpoints=[('5.6.7.8/32', 443)])}
        self.assertEqual(ipi.policy(feeds, [], NOW), {'incoming': [], 'outgoing': [], 'c2_ports': []})
        self.assertIsNotNone(IOC(ipi.ioc_snapshot(feeds, [], NOW)).match('5.6.7.8', NOW))

    def test_packed_ioc_rejects_bombs_trailing_streams_and_corrupt_ranges(self):
        original = ipi.ioc_snapshot({'ipinsights': self.feed(['1.1.1.1/32'])}, [], NOW)
        cases = [
            (1, zlib.compress(b'x' * 1000000)),
            (1, zlib.compress(struct.pack('!II', 1, 1)) + zlib.compress(b'other')),
            (1, zlib.compress(struct.pack('!II', 9, 1))),
            (2, zlib.compress(struct.pack('!IIII', 1, 9, 8, 10))),
        ]
        for count, packed in cases:
            with self.subTest(count=count, size=len(packed)), self.assertRaises(ValueError):
                data = copy.deepcopy(original)
                data['sources'][0].update(range_count=count, ranges_zlib_b64=base64.b64encode(packed).decode())
                data['content_sha256'] = ipi.sha(json.dumps({'sources': data['sources']}, sort_keys=True,
                                                          separators=(',', ':')).encode())
                IOC(data)

    def test_overlap_keeps_both_source_receipts_and_ipinsights_alone_low(self):
        feeds = {'ipinsights': self.feed(['1.1.1.1/32', '5.6.7.8/32']),
                 'spamhaus': self.feed(['5.6.7.0/24'])}
        ioc = IOC(ipi.ioc_snapshot(feeds, [], NOW))
        self.assertEqual(ioc.match('1.1.1.1', NOW)['severity'], 'low')
        match = ioc.match('5.6.7.8', NOW)
        self.assertEqual([x['name'] for x in match['matched_sources']], ['ipinsights', 'spamhaus'])
        self.assertEqual(match['enforcement'], 'none')
        self.assertEqual(match['severity'], 'high')
        self.assertEqual(match['category'], 'ioc')

    def test_attacker_source_feed_cannot_accuse_an_egress_destination(self):
        original = {'direction': 'egress', 'category': 'reputation', 'severity': 'low',
                    'evidence_kind': 'ioc_contact_observation', 'signature': None,
                    'ioc': {'matched_sources': [{'name': 'ipinsights'}]}}
        for direction in ('egress', 'unknown'):
            item = copy.deepcopy(original); item['direction'] = direction
            self.assertIsNone(qualify_feed_roles(item))
        inbound = copy.deepcopy(original); inbound['direction'] = 'ingress'
        self.assertEqual(qualify_feed_roles(inbound)['category'], 'reputation')
        signature = copy.deepcopy(original)
        signature.update(category='scan', evidence_kind='signature_match', signature={'sid': 1})
        self.assertEqual(qualify_feed_roles(signature)['category'], 'scan')
        self.assertIsNone(signature['ioc'])
        mixed = copy.deepcopy(original)
        mixed.update(category='ioc', severity='high')
        mixed['ioc']['matched_sources'].append({'name': 'threatfox'})
        self.assertEqual(qualify_feed_roles(mixed)['ioc']['matched_sources'], [{'name': 'threatfox'}])

    def test_expired_last_good_is_not_reapplied(self):
        feed = self.feed(['1.2.3.4/32'])
        feed['expires_unix'] = NOW
        self.assertEqual(ipi.policy({'ipsum3': feed}, [], NOW)['incoming'], [])

    def test_short_source_cannot_expire_a_still_valid_source_between_timer_ticks(self):
        long = self.feed(['1.2.3.4/32'], sha256='a' * 64)
        long['expires_unix'] = NOW + 7200
        short = self.feed(['5.6.7.0/24'], sha256='b' * 64)
        feeds = {'ipsum3': long, 'spamhaus': short}
        for elapsed in (0, 121, 300, 600):
            with self.subTest(elapsed=elapsed):
                now = NOW + elapsed
                self.assertEqual(ipi.policy(feeds, [], now)['incoming'], ['1.2.3.4/32'])
                self.assertEqual(ipi.active_versions(feeds, now), {'ipsum3': 'a' * 64})
                self.assertEqual(ipi.kernel_ttl(feeds, now), 3600)
        # The short feed remains available for passive observation until expiry.
        self.assertIsNotNone(IOC(ipi.ioc_snapshot(feeds, [], NOW)).match('5.6.7.4', NOW))

    def test_enforcement_lifetime_boundary_has_timer_and_runtime_margin(self):
        feed = self.feed(['1.2.3.4/32'], sha256='a' * 64)
        feed['expires_unix'] = NOW + ipi.MIN_ENFORCEMENT_REMAINING + 1
        self.assertEqual(ipi.kernel_ttl({'ipsum3': feed}, NOW), 901)
        self.assertEqual(ipi.policy({'ipsum3': feed}, [], NOW)['incoming'], ['1.2.3.4/32'])
        self.assertEqual(ipi.policy({'ipsum3': feed}, [], NOW + 1)['incoming'], [])
        self.assertEqual(ipi.active_versions({'ipsum3': feed}, NOW + 1), {})

    def test_age_policy_tolerates_skipped_provider_releases(self):
        ages = {name: spec['age'] for name, spec in ipi.SOURCES.items()}
        self.assertEqual(ages['spamhaus'], 7 * 86400)
        self.assertEqual({n: ages[n] for n in ('ipsum3', 'firehol1')},
                         dict.fromkeys(('ipsum3', 'firehol1'), 4 * 86400))
        self.assertEqual({n: ages[n] for n in ('ipinsights', 'otx')},
                         dict.fromkeys(('ipinsights', 'otx'), 3 * 86400))

    def test_retired_feodo_is_accepted_in_the_installed_configuration_but_never_fetched(self):
        installed = {'sources': ['feodo', 'firehol1', 'ipinsights', 'ipsum3', 'otx', 'spamhaus', 'threatfox'],
                     'required_sources': ['ipinsights', 'ipsum3', 'spamhaus', 'threatfox']}
        self.assertNotIn('feodo', ipi.SOURCES)
        self.assertEqual(ipi.active_sources(installed),
                         ['firehol1', 'ipinsights', 'ipsum3', 'otx', 'spamhaus', 'threatfox'])
        self.assertEqual(ipi.active_sources({'sources': ['ipsum3']}), ['ipsum3'])
        for config in ({'sources': ['ipsum3', 'unknown']}, {'sources': ['ipsum3', 'feodo']},
                       {'sources': ['feodo'], 'required_sources': ['feodo']}):
            with self.assertRaises(ValueError, msg=config):
                ipi.active_sources(config)
        state = {'feeds': {'feodo': self.feed(['1.2.3.4/32']), 'ipsum3': self.feed(['5.6.7.8/32'])},
                 'status': {'feodo': {'result': 'UNAVAILABLE_LAST_GOOD_RETAINED', 'attempted_unix': NOW},
                            'ipsum3': {'result': 'OK', 'attempted_unix': NOW}}}
        ipi.drop_retired(state)
        self.assertEqual((set(state['feeds']), set(state['status'])), ({'ipsum3'}, {'ipsum3'}))
        self.assertNotIn('source="feodo"', ipi.metrics(state, NOW))
        with self.assertRaisesRegex(ValueError, 'source not allowed'):
            ipi.retrieve('https://feodotracker.abuse.ch/downloads/ipblocklist_recommended.txt')

    def test_threatfox_validity_fits_the_passive_dns_catalog(self):
        from dns_ioc import DomainCatalog
        fetched = NOW - 30
        feed = dict(self.feed([], sha256='a' * 64), domains=['c2.example.com'], published_unix=fetched - 5,
                    expires_unix=ipi.expiry('threatfox', fetched, fetched - 5))
        self.assertTrue(DomainCatalog.from_updater_state({'feeds': {'threatfox': feed}}).fresh(NOW))
        ipi.revalidate({'threatfox': feed})
        self.assertTrue(DomainCatalog.from_updater_state({'feeds': {'threatfox': feed}}).fresh(NOW))

    def test_six_day_old_spamhaus_publication_is_still_enforced(self):
        published = NOW - 6 * 86400  # No new release over a long holiday weekend.
        raw = b'{"cidr":"5.6.7.0/24","sblid":"x"}\n{"type":"metadata","timestamp":1}\n'
        with patch.object(ipi, 'retrieve', return_value=(raw, published)), \
                patch.object(ipi.time, 'time', return_value=NOW):
            fetched = ipi.fetch_source('spamhaus', NOW, '/nonexistent')
        self.assertEqual(fetched['expires_unix'], published + 7 * 86400)
        self.assertEqual(ipi.policy({'spamhaus': fetched}, [], NOW)['incoming'], ['5.6.7.0/24'])
        with patch.object(ipi, 'retrieve', return_value=(raw, NOW - 7 * 86400 - 1)), \
                patch.object(ipi.time, 'time', return_value=NOW), \
                self.assertRaisesRegex(ValueError, 'source publication stale'):
            ipi.fetch_source('spamhaus', NOW, '/nonexistent')

    def test_threatfox_response_above_the_generic_byte_bound_is_accepted(self):
        import tempfile
        seen = dt.datetime.fromtimestamp(NOW - 3600, dt.timezone.utc).strftime('%Y-%m-%d %H:%M:%S UTC')
        row = {'ioc': 'c2.example.com', 'ioc_type': 'domain', 'confidence_level': 100,
               'first_seen': seen, 'reference': 'x' * 900}
        raw = json.dumps({'query_status': 'ok', 'data': [row] * 18027}).encode()  # Rows on 2026-11-27.
        self.assertGreater(len(raw), ipi.MAX_BYTES)
        limits = {}

        def bounded(url, *, key=None, data=None, limit=ipi.MAX_BYTES):
            limits[url] = limit
            body = raw if url == ipi.SOURCES['threatfox']['url'] else b'{"cidr":"5.6.7.0/24"}\n'
            ipi.require(len(body) <= limit, 'feed response exceeds byte bound')
            return body, NOW - 60

        with tempfile.TemporaryDirectory() as credentials, \
                patch.object(ipi, 'retrieve', side_effect=bounded), \
                patch.object(ipi.time, 'time', return_value=NOW):
            (Path(credentials) / 'abuse-ch').write_text('k' * 32 + '\n')
            fetched = ipi.fetch_source('threatfox', NOW, credentials)
            ipi.fetch_source('spamhaus', NOW, credentials)
        self.assertEqual(fetched['domains'], ['c2.example.com'])
        # Only ThreatFox gets the larger bound; every other source keeps the generic one.
        self.assertEqual(limits, {ipi.SOURCES['threatfox']['url']: 64 * 1024 * 1024,
                                  ipi.SOURCES['spamhaus']['url']: ipi.MAX_BYTES})
        self.assertEqual([n for n, s in ipi.SOURCES.items() if 'max_bytes' in s], ['threatfox'])

    def test_retained_receipt_follows_the_installed_age_policy(self):
        published = NOW - 4 * 86400 - 3600
        # Accepted earlier under the four-day policy of v8, retained after the publication aged out.
        feed = dict(self.feed(['5.6.7.0/24'], sha256='a' * 64), fetched_unix=NOW - 7200,
                    published_unix=published, expires_unix=published + 4 * 86400)
        feeds = {'spamhaus': feed, 'unknown': {'fetched_unix': 1, 'published_unix': 1, 'expires_unix': 2},
                 'ipsum3': dict(self.feed(['1.2.3.4/32']), expires_unix=NOW + 60)}
        self.assertEqual(ipi.policy(feeds, [], NOW)['incoming'], [])
        ipi.revalidate(feeds)
        self.assertEqual(feed['expires_unix'], published + 7 * 86400)
        self.assertEqual(feeds['unknown']['expires_unix'], 2)
        self.assertEqual(feeds['ipsum3']['expires_unix'], NOW + 60)  # No publication time: unchanged.
        self.assertEqual(ipi.policy(feeds, [], NOW)['incoming'], ['5.6.7.0/24'])
        self.assertEqual(ipi.active_versions(feeds, NOW), {'spamhaus': 'a' * 64})
        # A receipt is never extended beyond the policy, and a shorter policy shortens it.
        feed['expires_unix'] = published + 30 * 86400
        with patch.dict(ipi.SOURCES['spamhaus'], age=86400):
            ipi.revalidate(feeds)
        self.assertEqual(feed['expires_unix'], published + 86400)
        self.assertEqual(ipi.policy(feeds, [], NOW)['incoming'], [])

    def test_successor_playbook_admits_only_the_same_kernel_owner(self):
        text = (Path(__file__).resolve().parents[1] / 'ansible' / 'ip-intelligence.yml').read_text()
        self.assertEqual(text.count('\n          - ' + ipi.OWNER + '\n'), 1)

    def test_growth_guard_recovers_after_empty_or_expired_snapshot(self):
        fetched = self.feed(['5.6.7.8/32'] * 201)
        for previous in (None, self.feed([]), dict(self.feed(['1.2.3.4/32']), expires_unix=NOW)):
            with self.subTest(previous=previous):
                ipi.guard_source_growth(previous, fetched, NOW)
        # An ongoing valid nonempty source still retains the anomaly guard.
        with self.assertRaisesRegex(ValueError, 'unexpected source growth'):
            ipi.guard_source_growth(self.feed(['1.2.3.4/32']), fetched, NOW)
        ipi.guard_source_growth(self.feed(['1.2.3.4/32'] * 200), fetched, NOW)

    def test_nft_transaction_is_scoped_and_keeps_counters_on_refresh(self):
        candidate = {'incoming': ['1.2.3.4/32'], 'outgoing': [], 'c2_ports': []}
        first = ipi.nft_batch(candidate, create=True, ttl=3600, protected=['83.168.93.0/24']).decode()
        self.assertIn('meta ibrname "public0" meta obrname "public0"', first)
        self.assertIn('priority -250', first)
        self.assertNotIn('flush ruleset', first)
        self.assertIn('timeout 3600s', first)
        self.assertIn('ip daddr @protected ip saddr @incoming tcp flags', first)
        self.assertIn('(fin | syn | rst | ack) == syn', first)
        self.assertNotIn('ip daddr @outgoing', first)
        refresh = ipi.nft_batch(candidate, create=False, ttl=3600, protected=['83.168.93.0/24']).decode()
        self.assertNotIn('add chain', refresh)
        self.assertNotIn('add counter', refresh)
        self.assertNotIn('delete table', refresh)

    def test_kernel_builder_refuses_any_outgoing_enforcement(self):
        for candidate in ({'incoming': [], 'outgoing': ['1.1.1.1/32'], 'c2_ports': []},
                          {'incoming': [], 'outgoing': [], 'c2_ports': [('1.1.1.1', 443)]}):
            with self.assertRaisesRegex(ValueError, 'egress enforcement is prohibited'):
                ipi.nft_batch(candidate, create=True, ttl=3600, protected=['83.168.93.0/24'])

    def test_redirect_and_credential_host_rejected(self):
        for url in ('http://ipinsights.io/x', 'https://evil.example/feed', 'https://user@www.ipinsights.io/x'):
            with self.assertRaises(ValueError):
                ipi.retrieve(url)
        with self.assertRaises(ValueError):
            ipi.retrieve(ipi.SOURCES['ipinsights']['url'], key='synthetic')

    def test_inventory_parses_exact_drop_list(self):
        raw = b'drop http any any -> any any (msg:"Example"; reference:cve,2021-1234; sid:42; rev:3;)\n'
        self.assertEqual(inv.rules(raw), [{'sid': 42, 'rev': 3, 'message': 'Example', 'cve': '2021-1234'}])
        with self.assertRaises(ValueError):
            inv.rules(raw + raw)

    def test_inventory_hash_mismatch_never_reports_success(self):
        with self.assertRaises(ValueError):
            inv.inventory({'baseline': {}}, {'expected_rules_sha256': 'a' * 64},
                          {'rules_sha256': 'b' * 64}, b'', True, NOW)

    def test_source_time_is_not_invented_from_mtime(self):
        state = {'last_transaction': '/var/lib/x/batch-1794167900-abc123'}
        with patch.object(inv, 'read', return_value=json.dumps({'sources': [
                {'url': 'https://api.first.org/data/v1/epss?x', 'sha256': 'a' * 64}]}).encode()):
            result = inv.decision_inventory(state)[0]
        self.assertEqual(result['decision_unix'], 1794167900)
        self.assertEqual(result['retrieved_timestamp_known'], 0)
        self.assertEqual(result['retrieved_unix'], 0)

    def test_observer_snapshot_matches_prefixes_without_expansion(self):
        feeds = {'spamhaus': self.feed(['5.6.7.0/24']), 'threatfox': self.feed(['9.10.11.12/32']),
                 'ipinsights': self.feed(['1.2.3.4/32'])}
        result = ipi.ioc_snapshot(feeds, [], NOW)
        ioc = IOC(result)
        self.assertEqual(ioc.match('5.6.7.99', NOW)['matched_sources'][0]['matched_range'], '5.6.7.0-5.6.7.255')
        self.assertIsNotNone(ioc.match('9.10.11.12', NOW))
        self.assertIsNone(ioc.match('5.6.8.1', NOW))
        self.assertEqual(ioc.match('1.2.3.4', NOW)['matched_sources'][0]['name'], 'ipinsights')
        self.assertIsNone(ioc.match('5.6.7.99', NOW + 120))

    def test_observer_snapshot_content_hash_and_own_exemptions(self):
        result = ipi.ioc_snapshot({'spamhaus': self.feed(['5.6.7.0/24'])},
                                  ipi.protected_config(['5.6.7.4/32']), NOW)
        self.assertIsNone(IOC(result).match('5.6.7.5', NOW))
        result['sources'][0]['range_count'] = 1
        with self.assertRaises(ValueError):
            IOC(result)

    def test_noop_does_not_rebuild_unchanged_sets_but_renews_before_expiry(self):
        feed = self.feed(['1.2.3.4/32'], sha256='a' * 64)
        feed['expires_unix'] = NOW + 7200
        state = {'feeds': {'ipsum3': feed}, 'apply_success': True, 'last_apply_unix': NOW - 100,
                 'kernel_expires_unix': NOW + 3500, 'applied_source_versions': {'ipsum3': 'a' * 64}}
        self.assertFalse(ipi.refresh_required(state, NOW))
        self.assertTrue(ipi.refresh_required(state, NOW + 1701))
        state['kernel_expires_unix'] = NOW + 500
        self.assertTrue(ipi.refresh_required(state, NOW))
        state['kernel_expires_unix'] = NOW + 3500
        state['feeds']['ipsum3']['sha256'] = 'b' * 64
        self.assertTrue(ipi.refresh_required(state, NOW))

    def test_failed_apply_or_clock_reversal_never_takes_noop_path(self):
        state = {'feeds': {}, 'apply_success': False, 'last_apply_unix': NOW,
                 'kernel_expires_unix': NOW + 3600, 'applied_source_versions': {}}
        self.assertTrue(ipi.refresh_required(state, NOW))
        state['apply_success'] = True
        self.assertTrue(ipi.refresh_required(state, NOW - 1))


if __name__ == '__main__':
    unittest.main()
