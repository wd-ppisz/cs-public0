"""Scan detector (ADR-067): pure detector, EVE classification, nft contract, follower.

No kernel, network or sensor access: nft is replaced by a recording fake.
"""
import base64
import collections
import copy
import gzip
import hashlib
import json
import os
import pathlib
import struct
import sys
import tempfile
import unittest
import zlib

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1] / "runtime"))
import scan_detector as s  # noqa: E402

NOW = 1795836000.0  # 2026-11-28T03:20:00Z
# Documentation ranges only: 203.0.113.0/24 is protected, 198.51.100.0/24 plays the
# internet. The detector itself treats both as special sources, so the second one is
# released for these tests; Classify.test_special_sources covers the real list.
SPECIAL = s.SPECIAL
s.SPECIAL = tuple(net for net in SPECIAL if str(net) != "198.51.100.0/24")
MIN_PAIRS, MIN_PORTS, BLOCK_PAIRS = 50, 20, 120
BASE = {
    "schema": "cs-public0-scan-v2", "mode": "enforce", "bridge": "public0", "sensor_id": "lab",
    "protected_networks": ["203.0.113.0/24"], "own_networks": ["198.51.100.240/28"],
    "eve_file": "/var/log/suricata/eve.json",
    "ioc_file": "/var/lib/cs-public0-ip-intelligence/ioc.json",
    "state_directory": "/var/lib/cs-public0-scan",
    "metrics_file": "/var/lib/node_exporter/cs_public0_scan.prom",
    "decision_log": "/var/lib/cs-public0-scan/events.jsonl",
    "window_seconds": 600, "min_pairs": MIN_PAIRS, "min_ports": MIN_PORTS,
    "block_pairs": BLOCK_PAIRS, "block_techniques": 3,
    "ttl_seconds": [900, 3600, 21600], "repeat_window_seconds": 86400,
    "set_size": 4096, "max_decisions_per_minute": 60,
    "whitelist": [
        {"network": "198.51.100.200/32", "kind": "own_probe", "reporter": "operator",
         "reason": "external monitoring", "added": "2026-11-28", "expires": None},
        {"network": "198.51.100.208/28", "kind": "reported", "reporter": "customer",
         "reason": "security audit", "added": "2026-11-01", "expires": "2026-11-20"},
    ],
}
SCANNER = "198.51.100.29"
OTHER = "198.51.100.99"
CLIENT = "198.51.100.5"


def config(**changes):
    out = copy.deepcopy(BASE)
    out.update(changes)
    return s.load_config(out)


def stamp(t):
    return s.iso(t).replace("Z", "+0000")


def flow(src, dst, port, start, ts="02", tc="14", **extra):
    row = {"timestamp": stamp(start + 31), "event_type": "flow", "src_ip": src, "src_port": 40000,
           "dest_ip": dst, "dest_port": port, "proto": "TCP",
           "flow": {"start": stamp(start), "end": stamp(start + 1), "state": "closed"},
           "tcp": {"tcp_flags": ts, "tcp_flags_ts": ts, "tcp_flags_tc": tc, "state": "closed"}}
    row.update(extra)
    return (json.dumps(row, separators=(",", ":")) + "\n").encode()


def alert(src, signature, seen, dst="203.0.113.140", **extra):
    row = {"timestamp": stamp(seen), "event_type": "alert", "src_ip": src, "src_port": 40000,
           "dest_ip": dst, "dest_port": 443, "proto": "TCP", "direction": "to_server",
           "alert": {"action": "allowed", "signature_id": 1, "signature": signature},
           "flow": {"start": stamp(seen), "src_ip": src, "dest_ip": dst}}
    row.update(extra)
    return (json.dumps(row, separators=(",", ":")) + "\n").encode()


def ioc_snapshot(ranges_by_source, now=NOW):
    sources = []
    for name, ranges in sorted(ranges_by_source.items()):
        packed = b"".join(struct.pack("!II", a, b) for a, b in ranges)
        sources.append({"name": name, "mode": "detect", "ranges_zlib_b64": base64.b64encode(zlib.compress(packed)).decode(),
                        "range_count": len(ranges), "sha256": hashlib.sha256(packed).hexdigest(),
                        "fetched_unix": int(now) - 60, "expires_unix": int(now) + 3600})
    content = {"sources": sources}
    digest = hashlib.sha256(json.dumps(content, sort_keys=True, separators=(",", ":")).encode()).hexdigest()
    return {"schema": "cs-public0-egress-ioc-v3", "source": "test", "version": digest, "content_sha256": digest,
            "published_unix": int(now) - 10, "fetched_unix": int(now) - 10, "expires_unix": int(now) + 3600, **content}


def addr(text):
    return int.from_bytes(bytes(int(x) for x in text.split(".")), "big")


def listed(*addresses, now=NOW):
    return s.IOC(ioc_snapshot({"ipinsights": sorted((addr(a), addr(a)) for a in addresses)}, now))


def scan(det, src=SCANNER, start=NOW, count=100, ports=None, targets=8, now=None, step=0.5):
    """Feed a port scan: `count` distinct failed (target, port) pairs. Returns decisions."""
    out = []
    for i in range(count):
        dst = "203.0.113.%d" % (30 + i % targets)
        port = (ports[i % len(ports)] if ports else 1000 + i)
        t = start + i * step
        d = det.observe("failed", src, dst, port, t, now if now is not None else t)
        if d:
            out.append(d)
    return out


class Config(unittest.TestCase):
    def test_modes(self):
        for mode in ("observe", "enforce", "off"):
            self.assertEqual(config(mode=mode)["mode"], mode)
        with self.assertRaisesRegex(ValueError, "mode must be"):
            config(mode="block")

    def test_contract_rejects_unknown_fields_and_wide_or_undated_exceptions(self):
        bad = copy.deepcopy(BASE)
        bad["extra"] = 1
        with self.assertRaises(ValueError):
            s.load_config(bad)
        with self.assertRaisesRegex(ValueError, "schema"):
            config(schema="cs-public0-scan-v1")
        good = {"network": "198.51.100.1/32", "kind": "reported", "reporter": "a", "reason": "b",
                "added": "2026-11-28", "expires": "2026-12-28"}
        config(whitelist=[good])
        for change, message in (({"network": "198.51.100.0/23"}, "canonical IPv4 network"),
                                ({"expires": None}, "requires an expiry"), ({"extra": 1}, "fields")):
            with self.subTest(change=change), self.assertRaisesRegex(ValueError, message):
                config(whitelist=[{**good, **change}])

    def test_bounds(self):
        for change in ({"ttl_seconds": [900, 30000]}, {"ttl_seconds": [3600, 900]}, {"min_ports": MIN_PAIRS + 1},
                       {"block_pairs": MIN_PAIRS - 1}, {"block_techniques": 1}, {"block_techniques": 5},
                       {"window_seconds": 3600, "repeat_window_seconds": 3600}):
            with self.subTest(change=change), self.assertRaises(ValueError):
                config(**change)


class Classify(unittest.TestCase):
    def setUp(self):
        self.scope = s.Scope(config())

    def test_failed_variants(self):
        # SYN unanswered, closed port (RST), open port answered by a stateless scanner's RST.
        for ts, tc in (("02", "00"), ("02", "14"), ("06", "12")):
            with self.subTest(ts=ts, tc=tc):
                self.assertEqual(s.classify(flow(SCANNER, "203.0.113.140", 22, NOW, ts, tc), self.scope)[0], "failed")

    def test_handshake_and_scope(self):
        kind = lambda *args: s.classify(flow(*args), self.scope)[0]  # noqa: E731
        self.assertEqual(kind(CLIENT, "203.0.113.140", 443, NOW, "1b", "1b"), "handshake")
        self.assertEqual(kind("198.51.100.244", "203.0.113.140", 22, NOW), "excluded")
        self.assertEqual(kind("10.1.1.1", "203.0.113.140", 22, NOW), "excluded")
        self.assertEqual(kind("203.0.113.141", "203.0.113.140", 22, NOW), "excluded")
        self.assertEqual(kind(SCANNER, "192.0.2.8", 53, NOW), "unprotected")
        self.assertEqual(kind("2001:db8::1", "2001:db8::2", 22, NOW), "unprotected")
        self.assertEqual(kind(SCANNER, "203.0.113.140", 22, NOW, "10", "10"), "no_syn")
        mid = flow(SCANNER, "203.0.113.140", 22, NOW)
        mid = mid.replace(b'"state":"closed"}}', b'"state":"closed","midstream":true}}')
        self.assertEqual(s.classify(mid, self.scope)[0], "no_syn")

    def test_refusal_gap_and_unknown_server_flags(self):
        def kind(ts, tc, sent=None, **tcp):
            row = json.loads(flow(SCANNER, "203.0.113.140", 22, NOW, ts, tc))
            if sent is not None:
                row["flow"]["pkts_toserver"] = sent
            row["tcp"].update(tcp)
            return s.classify(json.dumps(row, separators=(",", ":")).encode(), self.scope)[0]
        # SYN and RST+ACK alone refuse an open port; with more packets there was a session.
        self.assertEqual(kind("16", "12", 2), "failed")
        self.assertEqual(kind("16", "12", 3), "handshake")
        self.assertEqual(kind("16", "12"), "handshake")
        # An unseen part of the stream or unknown server flags prove no failure.
        self.assertEqual(kind("02", "00", 1, tc_gap=True), "no_syn")
        self.assertEqual(kind("02", "00", 1, ts_gap=True), "no_syn")
        self.assertEqual(kind("1b", "1b", 9, tc_gap=True), "handshake")
        for server in (None, "zz"):
            self.assertEqual(kind("02", server), "no_syn")

    def test_exception_policy_is_no_gap(self):
        row = json.loads(flow(SCANNER, "203.0.113.140", 22, NOW, "02", "00"))
        row["flow"]["exception_policy"] = [{"target": "stream_midstream", "policy": "pass_flow"}]
        self.assertEqual(s.classify(json.dumps(row, separators=(",", ":")).encode(), self.scope)[0], "failed")

    def test_special_sources(self):
        self.addCleanup(setattr, s, "SPECIAL", s.SPECIAL)
        s.SPECIAL = SPECIAL
        scope = s.Scope(config())
        for src in ("10.1.1.1", "100.64.0.1", "169.254.1.1", "192.0.2.1", SCANNER, "224.0.0.1"):
            self.assertEqual(s.classify(flow(src, "203.0.113.140", 22, NOW), scope)[0], "excluded", src)

    def test_non_flow_and_invalid(self):
        self.assertIsNone(s.classify(b'{"event_type":"alert","proto":"TCP"}', self.scope))
        self.assertIsNone(s.classify(b'{"event_type":"flow","proto":"UDP"}', self.scope))
        for raw in (b'{"event_type":"flow","proto":"TCP","src_ip":1}', b'{"event_type":"flow","proto":"TCP",',
                    b'["event_type","flow","TCP"]', b'"flow""TCP"' + b"[" * 60000):
            self.assertEqual(s.classify(raw, self.scope)[0], "invalid", raw[:40])

    def test_techniques_by_kind(self):
        for signature, kind in (
                ("ET SCAN Suspicious inbound to mySQL port 3306", "port_probe"),
                ("ET SCAN Potential VNC Scan 5800-5820", "port_probe"),
                ("ET SCAN Behavioral Unusually fast Terminal Server Traffic Potential Scan", "port_probe"),
                ("SURICATA ICMPv4 unknown code", "packet_anomaly"),
                ("SURICATA TCP option invalid length", "packet_anomaly"),
                ("SURICATA STREAM Packet with invalid timestamp", "packet_anomaly"),
                ("SURICATA TLS invalid SNI length", "protocol_probe"),
                ("SURICATA HTTP Request line incomplete", "protocol_probe"),
                ("SURICATA Applayer Mismatch protocol both directions", "protocol_probe"),
                ("ET SCAN HID VertX and Edge door controllers discover", "application_probe"),
                ("GPL DNS named version attempt", "application_probe"),
                ("ET EXPLOIT Apache HTTP Server path traversal", "application_probe"),
                ("ET CINS Active Threat Intelligence Poor Reputation IP group 73", None),
                ("ET DROP Spamhaus DROP Listed Traffic Inbound group 5", None),
                ("ET TOR Known Tor Exit Node Traffic group 1", None),
                ("ET COMPROMISED Known Compromised or Hostile Host Traffic", None)):
            self.assertEqual(s.technique(signature), kind, signature)

    def test_alert_counts_only_for_the_client_that_opened_the_flow(self):
        sig = "SURICATA TLS invalid SNI length"
        self.assertEqual(s.classify_alert(alert(SCANNER, sig, NOW), self.scope), (SCANNER, "protocol_probe", NOW))
        # A server contacted by a protected guest: the reply raises the alert.
        reply = alert(SCANNER, sig, NOW, flow={"start": stamp(NOW), "src_ip": "203.0.113.140", "dest_ip": SCANNER})
        self.assertIsNone(s.classify_alert(reply, self.scope))
        self.assertIsNone(s.classify_alert(alert(SCANNER, sig, NOW, direction="to_client"), self.scope))
        self.assertIsNone(s.classify_alert(alert("203.0.113.9", sig, NOW), self.scope))
        self.assertIsNone(s.classify_alert(alert(SCANNER, sig, NOW, dst="192.0.2.8"), self.scope))
        self.assertIsNone(s.classify_alert(alert(SCANNER, "ET DROP Dshield Block Listed Source", NOW), self.scope))
        self.assertIsNone(s.classify_alert(alert("2001:db8::1", sig, NOW), self.scope))
        self.assertIsNone(s.classify_alert(b'{"event_type":"alert","alert":1', self.scope))
        # An alert without a flow object (packet event) still names its sender.
        bare = json.loads(alert(SCANNER, "SURICATA ICMPv4 unknown code", NOW))
        del bare["flow"], bare["direction"]
        self.assertEqual(s.classify_alert(json.dumps(bare).encode(), self.scope)[1], "packet_anomaly")


class Detect(unittest.TestCase):
    def setUp(self):
        self.det = s.Detector(config())

    def test_simple_scan_off_list_is_recorded_once(self):
        decisions = scan(self.det, count=BLOCK_PAIRS - 1)
        self.assertEqual(len(decisions), 1)
        d = decisions[0]
        self.assertEqual((d["action"], d["reasons"], d["failed_pairs"], d["ttl_seconds"], d["repeat"]),
                         ("record", [], MIN_PAIRS, 900, 0))
        self.assertEqual(d["reputation"]["status"], "unavailable")
        self.assertAlmostEqual(d["detection_seconds"], (MIN_PAIRS - 1) * 0.5)
        # A recorded source is not ignored: evidence is still collected.
        self.assertFalse(self.det.active)
        self.assertEqual(self.det.flows["from_active"], 0)
        self.assertEqual(len(self.det.tracks[SCANNER].pairs), BLOCK_PAIRS - 1)

    def test_listed_scanner_is_blocked_at_the_scan_threshold(self):
        self.det.ioc = listed(SCANNER)
        decisions = scan(self.det, count=400, step=0.1, now=NOW)
        self.assertEqual([(d["action"], d["reasons"], d["failed_pairs"]) for d in decisions],
                         [("block", ["reputation"], MIN_PAIRS)])
        self.assertEqual(decisions[0]["reputation"], {"status": "match", "sources": ["ipinsights"]})
        # Later flows of a blocked source are not evaluated again.
        self.assertEqual(self.det.flows["from_active"], 400 - MIN_PAIRS)
        self.assertEqual(scan(self.det, src=OTHER, count=60, now=NOW)[0]["reputation"]["status"], "none")

    def test_reputation_alone_never_decides(self):
        self.det.ioc = listed(SCANNER)
        self.assertEqual(scan(self.det, count=MIN_PAIRS - 1, now=NOW), [])

    def test_volume_escalates_the_same_scan_with_the_first_ttl(self):
        decisions = scan(self.det, count=300, step=0.1)
        self.assertEqual([(d["action"], d["reasons"], d["failed_pairs"], d["ttl_seconds"], d["repeat"])
                          for d in decisions],
                         [("record", [], MIN_PAIRS, 900, 0), ("block", ["volume"], BLOCK_PAIRS, 900, 0)])

    def test_volume_counts_pairs_even_on_few_ports(self):
        self.assertEqual(scan(self.det, count=MIN_PAIRS * 2, ports=[22], targets=200), [])
        d = scan(self.det, src=OTHER, count=BLOCK_PAIRS, ports=[22], targets=200)
        self.assertEqual([(x["action"], x["reasons"], x["ports"]) for x in d], [("block", ["volume"], 1)])

    def test_three_technique_kinds_block(self):
        for n, kind in enumerate(("port_probe", "port_probe", "packet_anomaly")):
            self.assertIsNone(self.det.observe_alert(SCANNER, kind, NOW + n, NOW + n))
        self.assertEqual([d["action"] for d in scan(self.det, count=60)], ["record"])
        # The third kind arrives after the record: the alert itself completes the evidence.
        d = self.det.observe_alert(SCANNER, "protocol_probe", NOW + 40, NOW + 40)
        self.assertEqual((d["action"], d["reasons"], d["ttl_seconds"]), ("block", ["techniques"], 900))
        self.assertEqual(d["techniques"], ["packet_anomaly", "port_probe", "protocol_probe"])
        # Before the scan threshold any number of kinds is not enough.
        for kind in s.TECHNIQUES:
            self.assertIsNone(self.det.observe_alert(OTHER, kind, NOW + 41, NOW + 41))
        self.assertEqual([d["reasons"] for d in scan(self.det, src=OTHER, start=NOW + 41, count=60)], [["techniques"]])

    def test_techniques_expire_with_the_window(self):
        for kind in ("port_probe", "packet_anomaly"):
            self.det.observe_alert(SCANNER, kind, NOW, NOW)
        self.assertEqual([d["action"] for d in scan(self.det, start=NOW + 700, count=60)], ["record"])
        self.assertIsNone(self.det.observe_alert(SCANNER, "protocol_probe", NOW + 740, NOW + 740))
        self.assertEqual(self.det.techniques(SCANNER), ["protocol_probe"])

    def test_second_scan_within_a_day_is_blocked(self):
        self.assertEqual([d["action"] for d in scan(self.det, count=60)], ["record"])
        d = scan(self.det, start=NOW + 7200, count=60)
        self.assertEqual([(x["action"], x["reasons"], x["ttl_seconds"], x["repeat"]) for x in d],
                         [("block", ["repeat"], 3600, 1)])

    def test_second_scan_after_a_day_is_a_first_one_again(self):
        scan(self.det, count=60)
        self.assertEqual([d["action"] for d in scan(self.det, start=NOW + 86400 + 60, count=60)], ["record"])

    def test_continuing_scan_is_blocked_after_the_window(self):
        # One new pair every 10 s: 60 pairs in any 600 s, below the volume threshold.
        # A full window after the record the scan still meets the threshold.
        decisions = scan(self.det, count=200, step=10)
        self.assertEqual([(d["action"], d["reasons"]) for d in decisions], [("record", []), ("block", ["repeat"])])
        waited = decisions[1]["threshold_unix"] - decisions[0]["threshold_unix"]
        self.assertEqual(waited, 600)

    def test_repetition_never_gets_the_first_ttl(self):
        # Another source moves the shared clock ahead; the ladder follows the scanner's own evidence.
        out = []
        for i in range(120):
            t = NOW + i * 10
            self.det.observe("failed", OTHER, "203.0.113.40", 22, t + 15, t + 15)
            out += [d for d in [self.det.observe("failed", SCANNER, "203.0.113.40", 1000 + i, t, t + 15)] if d]
        self.assertEqual([(d["action"], d["reasons"], d["ttl_seconds"], d["repeat"]) for d in out],
                         [("record", [], 900, 0), ("block", ["repeat"], 3600, 1)])

    def test_tail_of_the_recorded_scan_is_no_repetition(self):
        # Recorded at the 50th pair (NOW + 24.5), then 40 more pairs and single probes until
        # after the window: newer evidence alone never meets the threshold again.
        self.assertEqual([d["action"] for d in scan(self.det, count=90)], ["record"])
        self.assertEqual(scan(self.det, start=NOW + 620, count=9, ports=[7001 + i for i in range(9)], step=0.1), [])
        self.assertEqual(scan(self.det, start=NOW + 660, count=20, ports=[8001 + i for i in range(20)], step=5), [])

    def test_repetition_at_the_edge_of_the_repeat_window(self):
        # Evidence time decides, whatever the delay of the EVE record.
        for age, delay, expected in ((86390, 0, "block"), (86390, 100, "block"), (86410, 0, "record"), (86410, 100, "record")):
            with self.subTest(age=age, delay=delay):
                det = s.Detector(config())
                det.history = {SCANNER: [NOW - age]}
                d = [x for i in range(MIN_PAIRS) for x in [det.observe(
                    "failed", SCANNER, "203.0.113.40", 1000 + i, NOW, NOW + delay)] if x]
                self.assertEqual([x["action"] for x in d], [expected])

    def test_history_outlives_the_oldest_accepted_evidence(self):
        # The sweep runs before the late records of a scan that met the threshold within 24 h.
        first = NOW - 86390
        for delay in (200, 600):
            det = s.Detector(config())
            det.history = {SCANNER: [first]}
            det.sweep(NOW + delay - 60)
            d = [x for i in range(MIN_PAIRS) for x in [det.observe(
                "failed", SCANNER, "203.0.113.40", 1000 + i, NOW, NOW + delay)] if x]
            self.assertEqual([(x["action"], x["reasons"]) for x in d], [("block", ["repeat"])])
        det.sweep(first + 86400 + 721)
        self.assertNotIn(first, det.history.get(SCANNER, []))

    def test_restart_keeps_the_record_and_the_repetition(self):
        scan(self.det, count=60)
        again = s.Detector(config())
        again.history = json.loads(json.dumps(self.det.history))
        self.assertEqual(scan(again, start=NOW + 60, count=60), [])
        self.assertEqual([d["reasons"] for d in scan(again, start=NOW + 1300, count=60)], [["repeat"]])

    def test_listing_after_the_record_blocks(self):
        self.det.ioc = listed(OTHER)
        self.assertEqual([d["action"] for d in scan(self.det, count=60, now=NOW)], ["record"])
        self.det.ioc = listed(SCANNER)
        d = self.det.observe("failed", SCANNER, "203.0.113.40", 9999, NOW + 31, NOW + 31)
        self.assertEqual((d["action"], d["reasons"]), ("block", ["reputation"]))

    def test_busy_legitimate_client_never_decides(self):
        for i in range(2000):
            self.det.observe("handshake", CLIENT, "203.0.113.140", 443, NOW + i * 0.1, NOW + i * 0.1)
        # A few failures (timeouts) on the same service: one pair, one port.
        for i in range(50):
            self.det.observe("failed", CLIENT, "203.0.113.140", 443, NOW + i, NOW + i)
        self.assertFalse(self.det.history)
        self.assertEqual(self.det.flows["handshake"], 2000)

    def test_decision_reports_handshakes(self):
        self.det.observe("handshake", SCANNER, "203.0.113.140", 443, NOW, NOW)
        d = scan(self.det, count=BLOCK_PAIRS, step=0.1)
        self.assertEqual(d[-1]["handshakes"], 1)
        # Counted by the service, only for a block the kernel accepted.
        self.assertFalse([k for k in self.det.counts if k.startswith("handshake_blocks:")])

    def test_pairs_outside_window_do_not_count(self):
        few = MIN_PAIRS - 1
        self.assertEqual(scan(self.det, count=few, step=1), [])
        self.assertEqual(scan(self.det, start=NOW + 700, count=few, step=1), [])

    def test_whitelist_hit_is_counted_and_held(self):
        self.det.ioc = listed("198.51.100.200")
        self.assertEqual(scan(self.det, src="198.51.100.200", count=300, step=0.1, now=NOW), [])
        self.assertFalse(self.det.active or self.det.history)
        self.assertEqual(self.det.counts["whitelist_hits"], 1)
        self.assertEqual(self.det.flows["held"], 300 - MIN_PAIRS)
        self.assertEqual(self.det.total_pairs, 0)

    def test_expired_whitelist_entry_stops_protecting(self):
        self.assertEqual(len(scan(self.det, src="198.51.100.210", count=60)), 1)
        self.assertEqual(self.det.whitelist_state(NOW), (1, 1))

    def test_hold_ends_with_the_whitelist_entry(self):
        end = s.day_end("2026-11-28")
        det = s.Detector(config(whitelist=[{"network": "198.51.100.210/32", "kind": "reported", "reporter": "customer",
                                            "reason": "audit", "added": "2026-11-01", "expires": "2026-11-28"}]))
        self.assertEqual(scan(det, src="198.51.100.210", start=end - 20, count=60, step=0.1), [])
        self.assertEqual(det.counts["whitelist_hits"], 1)
        self.assertEqual([d["action"] for d in scan(det, src="198.51.100.210", start=end + 1, count=60, step=0.1)],
                         ["record"])

    def test_every_ioc_snapshot_format_gives_a_reputation(self):
        class Old:
            expires = NOW + 3600
            def fresh(self, now):
                return True
            def match(self, address, now, traffic=None):
                return {"source": "legacy"}
        self.det.ioc = Old()
        self.assertEqual([(d["action"], d["reputation"]) for d in scan(self.det, count=60)],
                         [("block", {"status": "match", "sources": []})])

    def test_clock_step_back_drops_future_evidence_and_keeps_remaining_time(self):
        back = 7200
        self.det.active = {OTHER: NOW + 600}
        self.det.history = {OTHER: [NOW - 100]}
        self.assertEqual(scan(self.det, count=40, step=0.1), [])
        self.det.observe_alert(SCANNER, "port_probe", NOW, NOW)
        self.assertIsNone(self.det.observe("failed", SCANNER, "203.0.113.40", 9999, NOW - back, NOW - back))
        self.assertEqual((self.det.total_pairs, len(self.det.tracks), self.det.techniques(SCANNER)), (1, 1, []))
        # The wall clock was last read at NOW + 3.9 at most; the block keeps its remaining time.
        self.assertAlmostEqual(self.det.active[OTHER], NOW - back + 600, delta=5)
        self.assertAlmostEqual(self.det.history[OTHER][0], NOW - back - 100, delta=5)
        self.assertEqual(len(scan(self.det, start=NOW - back + 1, count=60, step=0.1)), 1)

    def test_rate_fuse_delays_decisions_and_keeps_evidence(self):
        det = s.Detector(config(max_decisions_per_minute=4))
        sources = ["198.51.100.%d" % (n + 1) for n in range(8)]
        made = [d for src in sources[:5] for d in scan(det, src=src, count=60, step=0.01, now=NOW)]
        # Records drop nothing: they get half of the budget and are counted once per minute.
        self.assertEqual([d["action"] for d in made], ["record"] * 2)
        self.assertEqual(det.counts["rate_limited"], 3)
        # The other half is kept for blocks, also for a source whose record was delayed.
        made = [d for src in sources[4:] for d in scan(det, src=src, start=NOW + 1, count=BLOCK_PAIRS, step=0.01, now=NOW)]
        self.assertEqual([(d["src_ip"], d["action"]) for d in made], [(x, "block") for x in sources[4:6]])
        d = det.observe("failed", sources[3], "203.0.113.40", 9999, NOW + 61, NOW + 61)
        self.assertEqual((d["action"], d["failed_pairs"]), ("record", 61))

    def test_backlog_evidence_is_late_and_the_clock_follows_a_step_back(self):
        self.assertEqual(scan(self.det, count=300, step=0.1, now=NOW + 3 * 3600), [])
        self.assertEqual(self.det.flows["late"], 300)
        # A usual EVE delay changes nothing.
        det = s.Detector(config())
        self.assertEqual(len(scan(det, count=60, step=0.1, now=NOW + 90)), 1)
        # The wall clock is set back by two hours: evidence counts again at once.
        self.assertEqual(len(scan(det, src=OTHER, start=NOW - 7200, count=60, step=0.1)), 1)

    def test_repetition_is_measured_in_evidence_time(self):
        for delay in (0, 60, 115):
            with self.subTest(delay=delay):
                det = s.Detector(config())
                def feed(start):
                    return [d["reasons"] for i in range(60) for d in [det.observe(
                        "failed", SCANNER, "203.0.113.40", 1000 + i, start + i * 0.1, start + i * 0.1 + delay)] if d]
                self.assertEqual(feed(NOW), [[]])
                self.assertEqual(feed(NOW + 630), [["repeat"]])

    def test_ttl_ladder_on_repeat(self):
        self.det.ioc = listed(SCANNER)
        self.det.reputation_time = NOW
        ttls, when = [], NOW
        for _ in range(4):
            d = scan(self.det, start=when, count=60, step=0.1)
            self.assertEqual([x["action"] for x in d], ["block"])
            ttls.append(d[0]["ttl_seconds"])
            when = d[0]["expires_unix"] + 1
        self.assertEqual(ttls, [900, 3600, 21600, 21600])
        # After the repeat window the ladder starts again.
        d = scan(self.det, start=when + 86400 + 10, count=60, step=0.1)
        self.assertEqual(d[0]["ttl_seconds"], 900)

    def test_memory_bounds_evict_least_recent(self):
        det = s.Detector(config(), max_sources=50, max_pairs=500)
        for n in range(200):
            src = "198.51.100.%d" % (n + 1)
            det.observe("failed" if n % 2 else "handshake", src, "203.0.113.140", 22, NOW + n, NOW + n)
            det.observe_alert(src, "port_probe", NOW + n, NOW + n)
        self.assertLessEqual(len(det.tracks), 50)
        self.assertLessEqual(len(det.kinds), 50)
        self.assertEqual(det.counts["source_evictions"], 150)
        scan(det, src="198.51.100.230", start=NOW + 300, count=600, ports=list(range(1, 500)), step=0.01)
        self.assertLessEqual(det.total_pairs, 500)
        self.assertEqual(det.total_pairs, sum(len(t.pairs) for t in det.tracks.values()))

    def test_late_and_future_evidence_ignored_and_sweep_releases_state(self):
        self.det.observe("failed", SCANNER, "203.0.113.140", 22, NOW + 2000, NOW + 2000)
        self.det.observe("failed", OTHER, "203.0.113.140", 22, NOW, NOW + 2000)
        self.assertEqual(self.det.flows["late"], 1)
        # A clock step must not push the window past real evidence.
        self.det.observe("failed", OTHER, "203.0.113.140", 22, NOW + 90000, NOW + 2000)
        self.det.observe_alert(OTHER, "port_probe", NOW + 90000, NOW + 2000)
        self.assertEqual((self.det.flows["invalid"], self.det.clock), (1, NOW + 2000))
        self.det.observe_alert(OTHER, "port_probe", NOW + 2000, NOW + 2000)
        self.det.clock = NOW + 4000
        self.det.sweep(NOW + 4000)
        self.assertEqual((len(self.det.tracks), len(self.det.kinds), self.det.total_pairs), (0, 0, 0))


class FakeNft:
    """Records nft invocations; table readback from a JSON document."""

    def __init__(self, rows=None, elements=None):
        self.calls = []
        self.rows = rows
        for row in rows or []:
            if row.get("set", {}).get("name") in (elements or {}):
                row["set"]["elem"] = [{"elem": {"val": a, "timeout": 900, "expires": r}}
                                      for a, r in elements[row["set"]["name"]].items()]
        self.fail_change = False

    def changes(self):
        """Element transactions (not table batches) as text."""
        return [c[1].decode() for c in self.calls if c[0] == ["-f", "-"] and b"table bridge" not in c[1]]

    def __call__(self, args, payload=None):
        self.calls.append((args, payload))
        out, code = b"", 0
        if args[:3] == ["-j", "list", "table"]:
            if self.rows is None:
                code = 1
            else:
                out = json.dumps({"nftables": self.rows}).encode()
        elif args[:2] == ["-j", "list"] and args[2] == "tables":
            out = json.dumps({"nftables": [{"metainfo": {}}]}).encode()
        elif args == ["-f", "-"]:
            if b"table bridge" in payload:
                self.rows = owned_rows(enforce=b" drop " in payload)
            elif self.fail_change:
                code = 1
        return type("R", (), {"returncode": code, "stdout": out, "stderr": b"err"})()


def owned_rows(protected=("203.0.113.0/24",), size=4096, bridge="public0", enforce=True, owner=s.OWNER):
    common = [{"match": {"op": "==", "left": {"meta": {"key": k}}, "right": bridge}} for k in ("ibrname", "obrname")]
    rows = [{"table": {"family": "bridge", "name": s.TABLE, "comment": owner}},
            {"set": {"name": "protected", "type": "ipv4_addr", "flags": ["interval"],
                     "elem": [{"prefix": {"addr": p.split("/")[0], "len": int(p.split("/")[1])}} for p in protected]}}]
    for name in s.SETS:
        rows.append({"set": {"name": name, "type": "ipv4_addr", "flags": ["timeout"], "size": size}})
    rows += [{"counter": {"name": c, "packets": 7}} for c in s.SETS.values()]
    rows.append({"chain": {"name": s.CHAIN, "hook": "forward", "prio": s.PRIORITY, "policy": "accept"}})
    for name, counter in s.SETS.items():
        rows.append({"rule": {"comment": f"{s.OWNER}:{name}", "expr": common + [
            {"match": {"op": "==", "left": {"payload": {"protocol": "ip", "field": "daddr"}}, "right": "@protected"}},
            {"match": {"op": "==", "left": {"payload": {"protocol": "ip", "field": "saddr"}}, "right": "@" + name}},
            {"match": {"op": "==", "left": {"&": [{"payload": {"protocol": "tcp", "field": "flags"}},
                                                ["fin", "syn", "rst", "ack"]]}, "right": "syn"}},
            {"counter": counter}] + ([{"drop": None}] if enforce and name == "scan_block" else [])}})
    return rows


class KernelContract(unittest.TestCase):
    PROTECTED = (s.ipaddress.ip_network("203.0.113.0/24"),)

    def kernel(self, rows=None, enforce=True, **kwargs):
        fake = FakeNft(rows, **kwargs)
        return s.Kernel("public0", enforce=enforce, runner=fake), fake

    def test_only_enforce_has_one_drop_on_the_block_set(self):
        for enforce in (False, True):
            batch = s.Kernel("public0", enforce=enforce).create_batch(self.PROTECTED, 4096).decode()
            rules = [line for line in batch.splitlines() if line.startswith("add rule")]
            self.assertEqual(len(rules), 2)
            self.assertEqual([" drop " in r for r in rules], [enforce, False])
            for rule in rules:
                self.assertIn("ip daddr @protected", rule)
                self.assertIn("tcp flags & (fin | syn | rst | ack) == syn", rule)
                self.assertIn('meta ibrname "public0" meta obrname "public0"', rule)
            self.assertIn("ip saddr @scan_block", rules[0])
            for word in ("reject", "queue", "jump", "goto", "redirect", "nat", "flush"):
                self.assertNotIn(word, batch)
            # Only the chain policy accepts.
            self.assertEqual(batch.count("accept"), 1)
            self.assertIn("priority -245", batch)
            self.assertIn("size 4096", batch)

    def test_conforms_exact_foreign_legacy_and_mode(self):
        k, _ = self.kernel()
        self.assertEqual(k.conforms(owned_rows(), self.PROTECTED, 4096), [])
        self.assertEqual(k.conforms(owned_rows(enforce=False), self.PROTECTED, 4096), ["rules"])
        observe, _ = self.kernel(enforce=False)
        self.assertEqual(observe.conforms(owned_rows(enforce=False), self.PROTECTED, 4096), [])
        # A drop that nobody asked for is a difference in observe.
        self.assertEqual(observe.conforms(owned_rows(), self.PROTECTED, 4096), ["rules"])
        self.assertEqual(k.conforms(owned_rows(owner="someone-else"), self.PROTECTED, 4096), ["foreign"])
        self.assertEqual(k.conforms(owned_rows(owner=s.LEGACY_OWNERS[0]), self.PROTECTED, 4096), ["legacy"])
        self.assertIn("protected members", k.conforms(owned_rows(("192.0.2.0/24",)), self.PROTECTED, 4096))

    def test_adjacent_and_nested_networks_conform_after_auto_merge(self):
        nets = [s.ipaddress.ip_network(n) for n in ("203.0.113.0/25", "203.0.113.128/25", "203.0.113.64/26")]
        k, _ = self.kernel()
        self.assertEqual(k.conforms(owned_rows(), nets, 4096), [])
        self.assertIn("protected { 203.0.113.0/24 }", k.create_batch(nets, 4096).decode())
        # The kernel lists a merged part that is no single prefix as a range, a host as a string.
        nets = [s.ipaddress.ip_network(n) for n in ("203.0.113.0/25", "203.0.113.128/26", "192.0.2.9/32")]
        rows = owned_rows()
        rows[1]["set"]["elem"] = ["192.0.2.9", {"range": ["203.0.113.0", "203.0.113.191"]}]
        self.assertEqual(k.conforms(rows, nets, 4096), [])
        for elem in ({"range": ["203.0.113.0", "203.0.113.190"]}, {"other": 1}, "x"):
            rows[1]["set"]["elem"] = ["192.0.2.9", elem]
            self.assertEqual(k.conforms(rows, nets, 4096), ["protected members"])

    def test_ensure_creates_keeps_replaces_and_refuses(self):
        k, fake = self.kernel()
        self.assertEqual(k.ensure(self.PROTECTED, 4096), "created")
        self.assertEqual([c[0][:2] for c in fake.calls[-2:]], [["--check", "-f"], ["-f", "-"]])
        self.assertEqual(k.ensure(self.PROTECTED, 4096), "kept")
        k, fake = self.kernel(owned_rows(size=1024))
        self.assertTrue(k.ensure(self.PROTECTED, 4096).startswith("replaced:"))
        self.assertTrue(fake.calls[-1][1].startswith(b"delete table bridge cs_public0_scan\n"))
        for rows in (owned_rows(), owned_rows(owner=s.LEGACY_OWNERS[0])):
            self.assertEqual(self.kernel(rows)[0].withdraw(), "deleted")
        self.assertEqual(self.kernel()[0].withdraw(), "absent")
        for action in (lambda k: k.ensure(self.PROTECTED, 4096), lambda k: k.withdraw()):
            with self.assertRaisesRegex(ValueError, "foreign"):
                action(self.kernel(owned_rows(owner="foreign"))[0])

    def test_replacement_carries_blocks_only_within_one_mode(self):
        elements = {"scan_block": {SCANNER: 700, OTHER: 0}, "scan_record": {CLIENT: 60}}
        kept = "add element bridge cs_public0_scan scan_block { %s timeout 700s }" % SCANNER
        for rows, enforce, carried in ((owned_rows(size=1024), True, True),
                                       (owned_rows(size=1024, enforce=False), False, True),
                                       (owned_rows(enforce=False), True, False),
                                       (owned_rows(), False, False),
                                       (owned_rows(owner=s.LEGACY_OWNERS[0], enforce=False), False, False)):
            k, fake = self.kernel(rows, enforce=enforce, elements=copy.deepcopy(elements))
            self.assertTrue(k.ensure(self.PROTECTED, 4096).startswith("replaced:"))
            batch = fake.calls[-1][1].decode()
            self.assertEqual(kept in batch, carried)
            self.assertNotIn(OTHER, batch)

    def test_set_moves_the_address_and_renews_its_timeout(self):
        k, fake = self.kernel(owned_rows())
        self.assertTrue(k.set("scan_block", SCANNER, 3600))
        self.assertEqual(fake.changes(), [
            "destroy element bridge cs_public0_scan scan_block { %s }\n"
            "destroy element bridge cs_public0_scan scan_record { %s }\n"
            "add element bridge cs_public0_scan scan_block { %s timeout 3600s }\n" % ((SCANNER,) * 3)])
        for name, address, ttl in (("protected", SCANNER, 900), ("scan_block", "198.51.100.0/24", 900),
                                   ("scan_block", SCANNER, 21601), ("scan_block", SCANNER + " }; flush", 900)):
            with self.assertRaises(ValueError):
                k.set(name, address, ttl)

        def broken(args, payload=None):
            raise s.subprocess.TimeoutExpired("nft", 30)
        self.assertFalse(s.Kernel("public0", runner=broken).set("scan_block", SCANNER, 900))
        self.assertIsNone(s.Kernel("public0", runner=broken).state(self.PROTECTED, 4096))

    def test_state_reads_everything_at_once(self):
        k, fake = self.kernel(owned_rows(), elements={"scan_block": {SCANNER: 700, OTHER: 0}})
        self.assertEqual(k.state(self.PROTECTED, 4096), {
            "problems": [], "packets": {"scan_block": 7, "scan_record": 7}, "active": {"scan_block": 1, "scan_record": 0}})
        self.assertEqual(len(fake.calls), 1)
        self.assertIsNone(self.kernel()[0].state(self.PROTECTED, 4096))


@unittest.skipIf(os.name == "nt", "rename of an open file and O_NOFOLLOW are POSIX runtime contract")
class FollowerAndService(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = pathlib.Path(self.tmp.name)
        self.eve = self.root / "eve.json"
        self.eve.write_bytes(flow(SCANNER, "203.0.113.140", 1, NOW - 50))

    def tearDown(self):
        self.tmp.cleanup()

    def append(self, raw, path=None):
        with open(path or self.eve, "ab") as f:
            f.write(raw)

    def test_follower_starts_at_end_and_survives_rotation(self):
        gaps = collections.Counter()
        f = s.Follower(str(self.eve), gaps)
        self.assertEqual(f.read(), [])
        self.append(b"one\ntw")
        self.assertEqual(f.read(), [b"one"])
        self.append(b"o\n")
        self.assertEqual(f.read(), [b"two"])
        # Rename rotation: lines appended to the old file before the switch are still read.
        os.replace(self.eve, str(self.eve) + ".1")
        self.append(b"late\n", str(self.eve) + ".1")
        self.eve.write_bytes(b"new\n")
        self.assertEqual(f.read(), [b"late"])
        self.assertEqual(f.read(), [])
        self.assertEqual(f.read(), [b"new"])
        self.assertEqual(gaps["rotated"], 1)
        # copytruncate: the size drops below the offset.
        os.truncate(self.eve, 0)
        self.assertEqual(f.read(), [])
        self.append(b"after\n")
        self.assertEqual(f.read(), [b"after"])
        self.assertEqual(gaps["truncated"], 1)
        # Oversize lines are skipped, the following line is kept.
        self.append(b"x" * (s.MAX_RECORD + 10) + b"\nok\n")
        self.assertEqual(f.read(), [b"ok"])
        self.assertEqual(gaps["oversize"], 1)
        f.close()

    def service(self, fake, **changes):
        cfg = config(eve_file=str(self.eve), ioc_file=str(self.root / "ioc.json"),
                     state_directory=str(self.root), metrics_file=str(self.root / "cs_public0_scan.prom"),
                     decision_log=str(self.root / "events.jsonl"), **changes)
        clock = iter(NOW + 60 + i * 0.001 for i in range(10**7))
        kernel = s.Kernel("public0", enforce=cfg["mode"] == "enforce", runner=fake)
        return s.Service(cfg, kernel=kernel, clock=lambda: next(clock))

    def events(self):
        return [json.loads(x) for x in (self.root / "events.jsonl").read_text().splitlines()]

    def feed(self, svc, src, count=60, start=NOW):
        self.append(b"".join(flow(src, "203.0.113.%d" % (30 + i % 9), 2000 + i, start + i * 0.2) for i in range(count)))
        svc.run(iterations=2)

    def test_end_to_end_block_and_record(self):
        for mode, enforcement in (("enforce", "drop_syn"), ("observe", "none")):
            with self.subTest(mode=mode):
                for name in ("events.jsonl", "history.json"):
                    (self.root / name).unlink(missing_ok=True)
                (self.root / "ioc.json").write_text(json.dumps(
                    ioc_snapshot({"ipinsights": [(addr(SCANNER), addr(SCANNER))]})))
                fake = FakeNft()
                svc = self.service(fake, mode=mode)
                self.assertEqual(svc.prepare(), "created")
                svc.run(iterations=1)
                self.append(b"".join(flow(CLIENT, "203.0.113.140", 443, NOW + i, "1b", "1b") for i in range(20)))
                self.feed(svc, SCANNER)
                self.feed(svc, OTHER)
                svc.follower.close()
                block, record = self.events()
                self.assertEqual((block["schema"], block["sensor_id"], block["mode"], block["action"],
                                  block["enforcement"], block["ioc"]["enforcement"], block["kernel"]),
                                 ("cs-public0-scan-decision-v2", "lab", mode, "block", enforcement, enforcement, "added"))
                self.assertEqual((block["remote_ip"], block["reasons"], block["ioc"]["matched_sources"]),
                                 (SCANNER, ["reputation"], [{"name": "ipinsights"}]))
                self.assertEqual((record["remote_ip"], record["action"], record["enforcement"], record["reasons"]),
                                 (OTHER, "record", "none", []))
                self.assertIsInstance(block["observed_unix"], float)
                self.assertEqual(len(block["event_id"]), 64)
                self.assertEqual([c.splitlines()[-1] for c in fake.changes()], [
                    "add element bridge cs_public0_scan scan_block { %s timeout 900s }" % SCANNER,
                    "add element bridge cs_public0_scan scan_record { %s timeout 900s }" % OTHER])
                metrics = (self.root / "cs_public0_scan.prom").read_text()
                for line in ('decisions_total{action="block",reputation="match"} 1',
                             'decisions_total{action="record",reputation="none"} 1',
                             'block_reasons_total{reason="reputation"} 1', 'syn_packets_total{set="scan_block"} 7',
                             'enforcing %d' % (mode == "enforce"), "kernel_table_conforms 1", "reputation_fresh 1",
                             'info{mode="%s",version="2"} 1' % mode):
                    self.assertIn("cs_public0_scan_" + line + "\n", metrics)
                self.assertNotIn("198.51.100.", metrics)
                self.assertEqual(sorted(json.loads((self.root / "history.json").read_text())["history"]),
                                 sorted([SCANNER, OTHER]))

    def test_only_real_blocks_with_handshakes_are_counted(self):
        for mode, fail, expected in (("enforce", False, 1), ("enforce", True, 0), ("observe", False, 0)):
            with self.subTest(mode=mode, fail=fail):
                fake = FakeNft()
                svc = self.service(fake, mode=mode, block_pairs=MIN_PAIRS)
                svc.prepare()
                svc.run(iterations=1)
                fake.fail_change = fail
                self.append(flow(SCANNER, "203.0.113.140", 443, NOW, "1b", "1b"))
                self.feed(svc, SCANNER, count=MIN_PAIRS)
                svc.follower.close()
                self.assertEqual(sum(v for k, v in svc.det.counts.items() if k.startswith("handshake_blocks:")), expected)

    def test_alerts_from_eve_complete_a_block(self):
        svc = self.service(FakeNft())
        svc.prepare()
        svc.run(iterations=1)
        for n, signature in enumerate(("ET SCAN Potential SSH Scan", "SURICATA ICMPv4 unknown code",
                                       "SURICATA TLS invalid SNI length")):
            self.append(alert(SCANNER, signature, NOW + n))
        self.feed(svc, SCANNER)
        svc.follower.close()
        self.assertEqual([(e["action"], e["reasons"]) for e in self.events()], [("block", ["techniques"])])

    def test_restart_restores_blocks_and_kernel_errors_are_retried(self):
        fake = FakeNft(owned_rows(), elements={"scan_block": {SCANNER: 600}, "scan_record": {CLIENT: 600}})
        svc = self.service(fake, block_pairs=MIN_PAIRS)
        self.assertEqual(svc.prepare(), "kept")
        self.assertEqual(list(svc.det.active), [SCANNER])
        svc.run(iterations=1)
        fake.fail_change = True
        self.feed(svc, SCANNER)
        self.feed(svc, OTHER)
        svc.follower.close()
        self.assertEqual([(e["remote_ip"], e["action"], e["enforcement"], e["kernel"]) for e in self.events()],
                         [(OTHER, "block", "none", "error")])
        self.assertEqual(svc.kernel_errors, 1)
        # Nothing is lost: the same evidence blocks as soon as the kernel accepts it.
        self.assertNotIn(OTHER, svc.det.active)
        self.assertNotIn(OTHER, svc.det.history)
        self.assertEqual(svc.det.total_pairs, sum(len(t.pairs) for t in svc.det.tracks.values()))
        fake.fail_change = False
        decision = svc.det.observe("failed", OTHER, "203.0.113.40", 9999, NOW + 125, NOW + 125)
        self.assertEqual((decision["action"], decision["failed_pairs"], decision["repeat"]), ("block", 61, 0))

    def test_new_exception_releases_a_blocked_address_at_start(self):
        probe = "198.51.100.200"
        fake = FakeNft(owned_rows(), elements={"scan_block": {probe: 600, SCANNER: 600}})
        svc = self.service(fake)
        svc.prepare()
        self.assertEqual(list(svc.det.active), [SCANNER])
        self.assertEqual(len(fake.changes()), 1)
        self.assertIn("destroy element bridge cs_public0_scan scan_block { %s }" % probe, fake.changes()[0])
        # An address that became an own network is released the same way.
        fake = FakeNft(owned_rows(), elements={"scan_block": {SCANNER: 600}})
        svc = self.service(fake, own_networks=["198.51.100.0/27"])
        svc.prepare()
        self.assertFalse(svc.det.active)
        self.assertEqual(len(fake.changes()), 1)

    def test_unwritable_event_log_does_not_stop_the_detector(self):
        svc = self.service(FakeNft())
        svc.prepare()
        svc.run(iterations=1)
        (self.root / "events.jsonl").mkdir()
        self.feed(svc, SCANNER)
        svc.follower.close()
        self.assertEqual((svc.event_errors, svc.decisions_logged), (1, 0))
        self.assertIn("cs_public0_scan_event_errors_total 1\n", (self.root / "cs_public0_scan.prom").read_text())

    def test_unwritable_metrics_and_broken_reputation_do_not_stop_the_detector(self):
        svc = self.service(FakeNft())
        svc.prepare()
        snapshot = ioc_snapshot({"ipinsights": [(addr(SCANNER), addr(SCANNER))]})
        snapshot["sources"][0]["ranges_zlib_b64"] = base64.b64encode(b"not a zlib stream").decode()
        content = {"sources": snapshot["sources"]}
        digest = hashlib.sha256(json.dumps(content, sort_keys=True, separators=(",", ":")).encode()).hexdigest()
        snapshot.update(version=digest, content_sha256=digest)
        (self.root / "ioc.json").write_text(json.dumps(snapshot))
        atomic = s.atomic
        def full(path, raw, mode=0o644):
            if str(path).endswith(".prom"):
                raise OSError(28, "No space left on device")
            atomic(path, raw, mode)
        s.atomic = full
        try:
            svc.run(iterations=1)
            self.feed(svc, SCANNER)
        finally:
            s.atomic = atomic
            svc.follower.close()
        self.assertGreaterEqual(svc.event_errors, 2)
        self.assertEqual([(e["action"], e["reputation"]["status"]) for e in self.events()], [("record", "unavailable")])

    def test_lost_input_and_backlog_are_reported(self):
        svc = self.service(FakeNft())
        svc.prepare()
        svc.run(iterations=1)
        metrics = self.root / "cs_public0_scan.prom"
        self.assertIn("cs_public0_scan_eve_available 1\n", metrics.read_text())
        limit, s.MAX_BACKLOG = s.MAX_BACKLOG, 100
        try:
            self.append(b"x" * 90 + b"\n" + b"y" * 90)
            svc.run(iterations=1)
            self.append(b"tail of the skipped line\nkept\n")
            self.assertEqual(svc.follower.read(), [b"kept"])
        finally:
            s.MAX_BACKLOG = limit
        self.eve.unlink()
        svc.run(iterations=1)
        text = metrics.read_text()
        svc.follower.close()
        self.assertIn('cs_public0_scan_eve_gaps_total{reason="backlog"} 1\n', text)
        self.assertIn("cs_public0_scan_eve_available 0\n", text)
        self.assertIn("cs_public0_scan_eve_backlog_bytes 0\n", text)

    def test_full_set_fails_open(self):
        svc = self.service(FakeNft(), set_size=64, block_pairs=MIN_PAIRS)
        svc.prepare()
        svc.run(iterations=1)
        svc.det.active = {"198.51.100.%d" % (n + 100): NOW + 9999 for n in range(64)}
        self.feed(svc, SCANNER)
        svc.follower.close()
        self.assertEqual([(e["kernel"], e["enforcement"]) for e in self.events()], [("set_full", "none")])
        self.assertEqual(svc.set_full, 1)

    def test_history_of_version_1_is_kept(self):
        path = self.root / "history.json"
        path.write_text(json.dumps({"schema": "cs-public0-scan-state-v1", "history": {SCANNER: [NOW - 5000]}}))
        svc = self.service(FakeNft())
        svc.prepare()
        svc.run(iterations=1)
        self.feed(svc, SCANNER)
        svc.follower.close()
        self.assertEqual([(e["action"], e["reasons"], e["repeat"]) for e in self.events()], [("block", ["repeat"], 1)])

    def test_replay_gzip(self):
        path = self.root / "eve.json.2.gz"
        with gzip.open(path, "wb") as f:
            f.write(b"".join(flow(SCANNER, "203.0.113.%d" % (30 + i % 9), 2000 + i, NOW + i * 0.2) for i in range(300)))
            f.write(b'{"event_type":"stats"}\n')
        result = s.replay(config(), [str(path)])
        self.assertEqual([(d["src_ip"], d["action"]) for d in result["decisions"]],
                         [(SCANNER, "record"), (SCANNER, "block")])
        self.assertEqual(result["flows"], {"failed": BLOCK_PAIRS, "from_active": 300 - BLOCK_PAIRS})


if __name__ == "__main__":
    unittest.main()
