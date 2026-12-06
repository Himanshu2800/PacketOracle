import json
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest

from console.worker import native_dfir
from ctf.generate_fixtures import dns, packet, pcap


class PublishedIndicatorsTests(unittest.TestCase):
    def test_default_native_analysis_uses_exact_published_names(self):
        queries = [packet(dns(name), src='10.0.0.2', dst='8.8.8.8',
                          dport=53, sport=40000 + i)
                   for i, name in enumerate((b'auukk.com', b'auukk.com.example.test'))]
        with TemporaryDirectory() as tmp:
            path = Path(tmp) / 'capture.pcap'
            report = Path(tmp) / 'report.json'
            pcap(path, queries)
            native_dfir(path, report, dict(sessions=False, geoip=False, intel=False))
            data = json.loads(report.read_text())
        self.assertFalse(data['threat_intelligence']['operator_feed_enabled'])
        [flow] = data['timeline']
        [finding] = flow['findings']
        self.assertEqual(finding['rule'], 'IOC_NETWORK_NAME_MATCH')
        self.assertEqual(finding['metrics']['host'], 'auukk.com')
        self.assertEqual(finding['metrics']['evidence_frames'], [1])
