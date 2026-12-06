"""Local synthetic capture regression tests; no traffic is transmitted."""
import tempfile
import unittest
from pathlib import Path
from ctf.engine import analyze
from ctf.generate_fixtures import packet, pcap


def sample_fragment(index, value):
    raw = bytearray(packet(b'fixture payload', proto=1))
    raw[18:20] = (0x3200 + index).to_bytes(2, 'big')
    raw[20:22] = (0x2000 | value).to_bytes(2, 'big')
    return bytes(raw)


class HeaderTests(unittest.TestCase):
    def investigate(self, frames, prefix=None):
        with tempfile.TemporaryDirectory() as d:
            path = Path(d) / 'test.pcap'
            pcap(path, frames)
            return analyze(path, prefix=prefix)

    def test_shuffled_header_metadata(self):
        flag = b'HQ23{local_fixture}'
        frames = [sample_fragment(i, b) for i, b in enumerate(flag)]
        r = self.investigate(frames[::-1] + [sample_fragment(0, flag[0])])
        self.assertEqual(r['answer']['values'], [flag.decode()])
        self.assertEqual(r['answer']['frames'], list(range(1, len(flag)+1)))
        self.assertIn('header metadata', r['flags'][0]['source'])
        self.assertEqual(r['protocol_counts']['IPV4_FRAGMENT'],len(flag)+1)
        self.assertNotIn('UNPARSED',r['protocol_counts'])
        self.assertTrue(any('not reassembled' in w for w in r['warnings']))

    def test_missing_index(self):
        flag = b'CTF{missing_index}'
        frames = [sample_fragment(i, b) for i, b in enumerate(flag) if i != 5]
        self.assertEqual(self.investigate(frames)['answer']['values'], [])

    def test_conflicting_index(self):
        flag = b'CTF{conflict}'
        frames = [sample_fragment(i, b) for i, b in enumerate(flag)]
        frames += [sample_fragment(5, ord('X'))]
        self.assertEqual(self.investigate(frames)['answer']['values'], [])

    def test_ordinary_fragments(self):
        frames = [sample_fragment(i, i*8) for i in range(12)]
        self.assertEqual(self.investigate(frames)['answer']['values'], [])
