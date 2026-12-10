import unittest
from types import SimpleNamespace

from core.ftp_observations import FTPUploads


def segment(frame, data, reverse=False):
    a, b = '10.0.0.2', '8.8.8.8'
    src, dst = (b, a) if reverse else (a, b)
    sport, dport = (21, 40000) if reverse else (40000, 21)
    return SimpleNamespace(scope=(), src=src, dst=dst, sport=sport, dport=dport,
                           frame=frame, frames=(), timestamp=frame, flags=0, data=data)


class FTPUploadsTests(unittest.TestCase):
    def test_requires_accepted_store_and_completion_on_same_flow(self):
        tracker = FTPUploads()
        for frame, data, reverse in (
            (1, b'RETR ordinary.zip\r\n', False),
            (2, b'150 Opening\r\n226 Complete\r\n', True),
            (3, b'STOR sensitive-name\r\n', False),
            (4, b'550 Failed\r\n', True),
            (5, b'STOR private-name\r\n', False),
            (6, b'150 Opening\r\n', True),
            (7, b'226-Transfer status\r\n226 Complete\r\n', True),
            (8, b'226 Complete\r\n', True),
        ):
            tracker.observe(segment(frame, data, reverse))
        [metrics] = tracker.completed.values()
        self.assertEqual(metrics, dict(confirmed_uploads=1, examples=[
            dict(request_frames=[5], accepted_frames=[6], completed_frames=[7])]))
