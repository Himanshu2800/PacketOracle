import unittest
from types import SimpleNamespace

from core.tcp_payload_cadence import TCPPayloadCadence


class PayloadCadenceTests(unittest.TestCase):
    def test_requires_new_sequences_and_replies(self):
        for port, replies, unique, expected in ((7000, 8, True, True), (443, 8, True, False),
                                                (7000, 0, True, False), (7000, 8, False, False)):
            detector = TCPPayloadCadence()
            key = ('10.0.0.1', '8.8.8.8', 40000, port, 'TCP')
            flow = dict(behavior='NORMAL', findings=[], reverse_payload_packets=replies)
            for i in range(8):
                detector.observe(SimpleNamespace(src=key[0], dst=key[1], sport=key[2], dport=key[3],
                    data=b'x' * 20, scope=(), seq=i * 20 if unique else 0,
                    timestamp=10 * i, frame=i + 1, frames=()))
            detector.mark_findings({key: flow}, .2)
            self.assertEqual(bool(flow['findings']), expected)
