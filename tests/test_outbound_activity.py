from types import SimpleNamespace
import struct
import unittest

from core.outbound_activity import OutboundActivity, dns_answer_addresses
from core.threat_detector import DetectionConfig

CLIENT = '10.0.0.2'
SERVER = '8.8.8.8'


def segment(frame, time, **changes):
    values = dict(src=CLIENT, dst=SERVER, sport=40000, dport=7492, proto='TCP',
                  flags=2, data=b'', scope=(), frame=frame, timestamp=time)
    return SimpleNamespace(**dict(values, **changes))


def answer():
    return (struct.pack('!6H', 1, 0x8180, 1, 1, 0, 0)
            + b'\x07example\x04test\0' + struct.pack('!HH', 1, 1)
            + b'\xc0\x0c' + struct.pack('!HHIH', 1, 1, 60, 4) + bytes([8, 8, 8, 8]))


def flow():
    return dict(findings=[], behavior='NORMAL', duration=140, reverse_payload_packets=8,
                reverse_payload_bytes=128, directional_byte_ratio=.9)


class OutboundActivityTests(unittest.TestCase):
    def test_framed_exchange_requires_distinct_records_in_both_directions(self):
        key = CLIENT, SERVER, 40000, 7492, 'TCP'
        for reverse_scope, echoed, expected in (((), False, True), ((1,), False, False),
                                                ((), True, False)):
            activity = OutboundActivity()
            for n in range(9):
                size = 16 * (n % 3 + 1)
                data = str(size).encode() + b'\0' + bytes([n]) * size
                activity.observe(segment(n + 1, n, flags=24, data=data), (), None)
            for n in range(2):
                data = b'16\0' + bytes([0 if echoed else n]) * 16
                activity.observe(segment(n + 20, n + 20, src=SERVER, dst=CLIENT,
                                         sport=7492, dport=40000, flags=24,
                                         scope=reverse_scope, data=data), (), None)
            result = flow()
            activity.summarize({key: result}, DetectionConfig())
            self.assertEqual('BIDIRECTIONAL_FRAMED_TCP' in
                             {finding['rule'] for finding in result['findings']}, expected)

    def test_dns_answers_and_prior_resolution(self):
        data = answer()
        self.assertEqual(dns_answer_addresses(data), [SERVER])
        self.assertFalse(dns_answer_addresses(data[:-1]))
        self.assertFalse(dns_answer_addresses(data[:12] + b'\xc0\x0c' + data[14:]))
        activity = OutboundActivity()
        activity.observe(segment(1, 0, src='10.0.0.1', dst=CLIENT, sport=53,
                                 dport=30000, proto='UDP', data=data), (), None)
        activity.observe(segment(2, 1), (), None)
        activity.observe(segment(3, 2, flags=24, data=b'|Ghost|'), (), None)
        item = flow()
        activity.summarize({(CLIENT, SERVER, 40000, 7492, 'TCP'):item}, DetectionConfig())
        self.assertEqual(item['findings'], [])

    def test_clusters_distinct_services_and_links_direct_uploads(self):
        activity = OutboundActivity()
        for frame, host in ((1, 'checkip.dyndns.org'), (2, 'ip-api.com')):
            activity.observe(segment(frame, frame, proto='UDP'), [('dns_query', host)], None)
        flows = {}
        for i in range(2):
            sport = 40000 + i
            activity.observe(segment(3 + i*2, 4 + i, sport=sport), (), None)
            activity.observe(segment(4 + i*2, 5 + i, sport=sport, flags=24, data=b'|Ghost|' + b'x'*30000), (), None)
            flows[CLIENT, SERVER, sport, 7492, 'TCP'] = flow()
        observations, episodes = activity.summarize(flows, DetectionConfig())
        self.assertEqual(len(observations['recon_clusters']), 1)
        self.assertEqual(episodes[0]['outbound_payload_bytes'], 60014)
        self.assertFalse(episodes[0]['directional_sequence'])
        for item in flows.values():
            self.assertEqual([f['rule'] for f in item['findings']],
                             ['DIRECT_TCP_ACTIVITY', 'DIRECT_TCP_UPLOAD_AFTER_RECON'])

    def test_behavioral_incident_needs_neither_signature_nor_recon_domains(self):
        for include_second_upload in (True, False):
            activity = OutboundActivity()
            flows = {}
            for i, payload_bytes in enumerate([200, 30000] + ([30000] if include_second_upload else [])):
                sport = 50000 + i
                activity.observe(segment(1 + 2*i, 30*i, sport=sport), (), None)
                activity.observe(segment(2 + 2*i, 30*i + 1, sport=sport, flags=24,
                                         data=b'x' * payload_bytes), (), None)
                flows[CLIENT, SERVER, sport, 7492, 'TCP'] = (flow() if i else dict(
                    flow(), reverse_payload_bytes=300000, directional_byte_ratio=.01))
            _, episodes = activity.summarize(flows, DetectionConfig())
            self.assertEqual(bool(episodes), include_second_upload)
            if episodes:
                self.assertTrue(episodes[0]['directional_sequence'])
                self.assertIsNone(episodes[0]['recon'])
                self.assertEqual(episodes[0]['outbound_payload_bytes'], 60000)

    def test_periodic_resets_across_default_window_boundaries(self):
        activity = OutboundActivity()
        flows = {}
        for i in range(6):
            sport = 40000 + i
            activity.observe(segment(i + 1, i * 120, sport=sport), (), None)
            flows[CLIENT, SERVER, sport, 7492, 'TCP'] = dict(flow(), reverse_payload_packets=0, reverse_rst=1)
        activity.summarize(flows, DetectionConfig())
        for item in flows.values():
            [finding] = item['findings']
            self.assertEqual(finding['rule'], 'TCP_PERIODIC_CONNECTION_ATTEMPT')
            self.assertEqual(finding['metrics']['connection_outcome'], 'reset_before_handshake')
