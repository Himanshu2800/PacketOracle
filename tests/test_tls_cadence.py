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
