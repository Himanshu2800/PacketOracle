from types import SimpleNamespace
import unittest

from core.tls_cadence import TLSCadence


class TLSCadenceTests(unittest.TestCase):
    def test_periodic_distinct_connections_with_server_payload(self):
        for times, replies, expected in (
            ([0, 120, 240, 360, 480, 600], True, 6),
            ([0, 120, 240, 360, 480, 600], False, 0),
            ([0, 31, 43, 100, 800, 900], True, 0),
        ):
            tracker = TLSCadence()
            flows = {}
            for i, stamp in enumerate(times):
                key = ('10.0.0.1', '8.8.8.8', 40000 + i, 443, 'TCP')
                packet = SimpleNamespace(src=key[0], dst=key[1], sport=key[2], dport=key[3],
                                         scope=(), timestamp=stamp, frame=i + 1, frames=())
                tracker.observe(packet, 'example.test')
                tracker.observe(packet, 'example.test')
                flows[key] = dict(reverse_payload_packets=int(replies), findings=[], behavior='NORMAL')
            tracker.mark_findings(flows, .2)
            found = [flow['findings'][0] for flow in flows.values() if flow['findings']]
            self.assertEqual(len(found), expected)
            if found:
                self.assertEqual(found[0]['metrics']['evidence_frames'], list(range(1, 7)))

    def test_direct_tls_reconnects_and_controls(self):
        client = '10.0.0.9'
        server = '9.9.9.9'
        hello = b'\x16\x03\x03\x00\x2a\x01\x00\x00\x26' + bytes(38)
        reply = b'\x16\x03\x03\x00\x40\x02\x00\x00\x26' + bytes(38)
        application = b'\x17\x03\x03\x00\x04data'
        for mode, expected in (
            ('direct', 8), ('standard port', 0), ('named custom TLS', 0),
            ('DNS resolved', 0), ('no server reply', 0), ('irregular starts', 0),
        ):
            with self.subTest(mode=mode):
                tracker = TLSCadence()
                flows = {}
                port = 443 if mode == 'standard port' else 54431
                resolved = {((), client, server): 0} if mode == 'DNS resolved' else {}
                for i in range(8):
                    sport = 40000 + i
                    key = client, server, sport, port, 'TCP'
                    stamp = 1 + (i ** 2 * 20 if mode == 'irregular starts' else i * 110)
                    packet = SimpleNamespace(
                        src=client, dst=server, sport=sport, dport=port, data=hello,
                        scope=(), timestamp=stamp, frame=i * 3 + 1)
                    tracker.observe_direct(packet, 'service.example' if mode == 'named custom TLS' else None)
                    if mode != 'no server reply':
                        tracker.observe_direct(SimpleNamespace(
                            src=server, dst=client, sport=port, dport=sport, data=reply,
                            scope=(), timestamp=stamp + .1, frame=i * 3 + 2), None)
                    packet.data = application
                    packet.timestamp += .2
                    packet.frame += 2
                    tracker.observe_direct(packet, None)
                    flows[key] = dict(syn_count=1, reverse_synack=1, duration=60,
                                      findings=[], behavior='NORMAL')
                tracker.mark_direct_findings(flows, resolved, .2)
                findings = [item for flow in flows.values() for item in flow['findings']]
                self.assertEqual(len(findings), expected)
                if findings:
                    self.assertEqual(findings[0]['metrics']['evidence_frames'], [1, 2, 3])
