import hashlib
import json
import tempfile
import unittest
from pathlib import Path
from core.behavior_metadata import enrich_record
from core.evidence import fingerprint, validate_output, atomic_json
from core.flow_manager import build_flows
from core.feature_engine import extract_flow_features
from core.threat_detector import DetectionConfig, analyze_behaviors, detect_cross_flow_patterns
from core.report_generator import build_report


def packet(t, src='10.0.0.1', dst='8.8.8.8', sport=40000, dport=443, protocol='TCP', length=100, syn=False, dns_length=0):
    return dict(time=t, src=src, dst=dst, sport=sport, dport=dport, protocol=protocol, length=length, syn=syn, dns_length=dns_length)


def analyze(packets, cfg=None):
    return detect_cross_flow_patterns(analyze_behaviors(extract_flow_features(build_flows(packets)), cfg), cfg)


def rules(result):
    return {f['rule'] for d in result.values() for f in d['findings']}


class DetectionTests(unittest.TestCase):
    def test_tls_mimic_requires_unframed_initial_server_payload(self):
        # A 51-byte handshake body is followed by data outside the SSL record.
        hello = bytes.fromhex('1603000037010000330300') + bytes(49)
        binary = bytes(range(64, 256)) + bytes(range(64))
        rule = 'TLS_MIMIC_BINARY_EXCHANGE'
        for client, server, expected in (
            (hello + binary, binary, True),
            (hello, binary, False),
            (hello + binary, b'\x16\x03\x00' + binary, False),
        ):
            rows = [
                enrich_record(packet(0, syn=True), b'', 2),
                enrich_record(packet(1, src='8.8.8.8', dst='10.0.0.1', sport=443, dport=40000), b'', 18),
                enrich_record(dict(packet(2), frame=3), client, 24),
                enrich_record(dict(packet(3, src='8.8.8.8', dst='10.0.0.1', sport=443, dport=40000),
                                   frame=4), server, 24),
            ]
            self.assertEqual(rule in rules(analyze(rows)), expected)

    def test_c2_endpoint_correlation_requires_same_client_and_recent_anchor(self):
        rows = [
            dict(packet(0), payload_length=128, tcp_control='encoded_http_callback'),
        ]
        for stamp, port, client in ((50, 40001, '10.0.0.1'),
                                    (60, 40002, '10.0.0.2'),
                                    (1900, 40003, '10.0.0.1')):
            rows.extend((
                packet(stamp, src=client, sport=port, syn=True),
                dict(packet(stamp + 1, src='8.8.8.8', dst=client, sport=443, dport=port),
                     tcp_flags=18),
            ))
        findings = analyze(rows)
        matches = {key[2] for key, flow in findings.items()
                   if 'C2_ENDPOINT_CONNECTION' in {item['rule'] for item in flow['findings']}}
        self.assertEqual(matches, {40001})

    def test_beacon(self):
        self.assertIn('C2_BEACON', rules(analyze(packet(t) for t in range(0, 60, 10))))

    def test_benign_short_traffic(self):
        self.assertEqual(rules(analyze([packet(1), packet(2)])), set())

    def test_out_of_order_and_reverse(self):
        packets = [packet(10), packet(1), packet(3, src='8.8.8.8', dst='10.0.0.1', sport=443, dport=40000, length=300)]
        data = extract_flow_features(build_flows(packets))[('10.0.0.1','8.8.8.8',40000,443,'TCP')]
        self.assertEqual(data['duration'], 9)
        self.assertEqual(data['timestamps'], [1, 10])
        self.assertAlmostEqual(data['directional_byte_ratio'], .4)

    def test_exfil(self):
        self.assertIn('POSSIBLE_EXFIL', rules(analyze([packet(0, length=3_000_000), packet(20, length=3_000_000)])))

    def test_icmp(self):
        self.assertIn('ICMP_FLOOD', rules(analyze(packet(i/100, protocol='ICMP', sport=None, dport=None) for i in range(30))))

    def test_dns_query_length(self):
        self.assertIn('DNS_TUNNELING', rules(analyze(packet(i, protocol='UDP', dport=53, dns_length=80) for i in range(5))))
        self.assertNotIn('DNS_TUNNELING', rules(analyze(packet(i, protocol='UDP', dport=53, length=900) for i in range(5))))

    def test_scan_time_scope(self):
        self.assertIn('PORT_SCAN', rules(analyze(packet(i, dport=i+100, syn=True) for i in range(15))))
        self.assertNotIn('PORT_SCAN', rules(analyze(packet(i*120, dport=i+100, syn=True) for i in range(15))))

    def test_scan_requires_syn(self):
        self.assertNotIn('PORT_SCAN', rules(analyze(packet(i, dport=i+100) for i in range(15))))

    def test_repeated_attempts(self):
        self.assertIn('BRUTE_FORCE', rules(analyze(packet(i, sport=40000+i, dport=22, syn=True) for i in range(5))))
        self.assertNotIn('BRUTE_FORCE', rules(analyze(packet(i, sport=40000+i, dport=443, syn=True) for i in range(5))))

    def test_flood_not_ddos(self):
        cfg = DetectionConfig(flood_pps=50)
        self.assertEqual(rules(analyze([packet(i/100) for i in range(200)], cfg)), {'FLOOD'})

    def test_fast_tcp_transfer_with_reverse_traffic_is_not_a_rate_only_flood(self):
        cfg = DetectionConfig(flood_pps=50)
        outgoing = [dict(packet(i/100, length=1400), payload_length=1346) for i in range(200)]
        acknowledgments = [packet(i/100, src='8.8.8.8', dst='10.0.0.1',
                                  sport=443, dport=40000, length=54) for i in range(200)]
        self.assertNotIn('FLOOD', rules(analyze(outgoing + acknowledgments, cfg)))

    def test_distributed_flood(self):
        cfg = DetectionConfig(flood_pps=50, window_seconds=5)
        packets = [packet(i/100, src=f'10.0.0.{source}') for source in range(1,6) for i in range(100)]
        self.assertIn('DDOS', rules(analyze(packets, cfg)))

    def test_flow_limit(self):
        with self.assertRaises(ValueError):
            build_flows([packet(0),packet(1,dport=80)], max_flows=1)

    def test_config_rejects_invalid(self):
        for kwargs in ({'window_seconds':0},{'beacon_max_cv':float('nan')},{'scan_targets':True}):
            with self.assertRaises(ValueError):
                DetectionConfig(**kwargs)

    def test_report(self):
        data = analyze(packet(t) for t in range(0,60,10))
        report = build_report(data, evidence={'sha256':'a'*64}, geo=False)
        event = report['timeline'][0]
        self.assertEqual(event['destination_port'],443)
        self.assertEqual(event['findings'][0]['candidate_attack_technique'],'T1071')
        self.assertEqual(report['summary']['total_events'],1)
        self.assertEqual(len(event['finding_id']),64)
        json.dumps(report, allow_nan=False)

    def test_empty_report(self):
        self.assertEqual(build_report(analyze([]), geo=False)['summary']['total_events'],0)


class EvidenceTests(unittest.TestCase):
    def test_fingerprint_and_output_protection(self):
        with tempfile.TemporaryDirectory() as tmp:
            evidence = Path(tmp)/'test.pcap'
            evidence.write_bytes(b'evidence')
            self.assertEqual(fingerprint(evidence)['sha256'],hashlib.sha256(b'evidence').hexdigest())
            with self.assertRaises(ValueError):
                validate_output(evidence,evidence)
            target = Path(tmp)/'report.json'
            atomic_json({'ok':True},target)
            with self.assertRaises(FileExistsError):
                atomic_json({'ok':False},target)
            self.assertTrue(json.loads(target.read_text())['ok'])
            atomic_json({'ok':False},target,overwrite=True)
            self.assertFalse(json.loads(target.read_text())['ok'])
