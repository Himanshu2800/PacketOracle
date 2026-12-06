"""Dependency-gated tests; CI installs Scapy and GeoIP dependencies."""
import importlib.util
import json
from pathlib import Path
import tempfile
import unittest


@unittest.skipUnless(importlib.util.find_spec('scapy'), 'Scapy not installed')
class PcapIntegration(unittest.TestCase):
    def test_ipv4_ipv6_and_cli(self):
        from scapy.all import Ether, IP, IPv6, TCP, UDP, wrpcap
        from main import main
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory)/'test.pcap'
            output = Path(directory)/'report.json'
            packets = []
            for t in range(6):
                pkt = Ether()/IP(src='10.0.0.1',dst='8.8.8.8')/TCP(sport=42000,dport=443)
                pkt.time = t*10
                packets.append(pkt)
            pkt = Ether()/IPv6(src='fd00::1',dst='2001:4860:4860::8888')/UDP(sport=50000,dport=123)
            pkt.time = 60
            packets.append(pkt)
            wrpcap(str(path),packets)
            self.assertEqual(main([str(path),'-o',str(output),'--no-geoip','--sessions']),0)
            report = json.loads(output.read_text())
            self.assertEqual(report['capture_stats']['packets_parsed'],7)
            self.assertEqual(report['summary']['total_flows'],2)
            self.assertEqual(len(report['session_analysis']['sessions']),2)
            self.assertEqual(report['timeline'][0]['behavior'],'C2_BEACON')
            self.assertEqual(main([str(path),'-o',str(path),'--overwrite']),1)
            self.assertEqual(main([str(path),'-o',str(output),'--max-packets','1','--overwrite']),1)
