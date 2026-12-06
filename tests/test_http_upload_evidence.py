from types import SimpleNamespace
import unittest

from core.http_upload_evidence import direct_upload_metadata, mark_direct_uploads


class DirectUploadTests(unittest.TestCase):
    def test_only_observed_large_multipart_posts_to_literal_destination(self):
        payload = (b'POST /upload HTTP/1.1\r\nHost: 8.8.8.8\r\n'
                   b'Content-Type: multipart/form-data; boundary=example\r\n'
                   b'Content-Length: 1048576\r\n\r\nbody')
        packet = SimpleNamespace(src='10.0.0.2', dst='8.8.8.8', dport=80, frames=(), frame=3)
        for invalid in (payload[:-8], payload.replace(b'1048576', b'100'),
                        payload.replace(b'8.8.8.8', b'example.test')):
            packet.data = invalid
            self.assertIsNone(direct_upload_metadata(packet))
        packet.data = payload
        metrics = direct_upload_metadata(packet)
        key = (packet.src, packet.dst, 40000, packet.dport, 'TCP')
        flow = dict(total_bytes=1000, reverse_packets=5, directional_byte_ratio=.9,
                    behavior='NORMAL', findings=[])
        mark_direct_uploads({key:flow}, {key:metrics})
        self.assertEqual(flow['findings'], [])
        flow['total_bytes'] = 1050000
        mark_direct_uploads({key:flow}, {key:metrics})
        self.assertEqual(flow['findings'][0]['metrics']['evidence_frames'], [3])
