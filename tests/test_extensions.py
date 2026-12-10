import hashlib
import json
import tempfile
import unittest
from pathlib import Path
from core.sessions import Stream, SessionTracker
from core.intel import Intel
from core.report_generator import build_report
from tools.dashboard import render
from tools.export_siem import serialize
from tools.benchmark import score, synthetic
from test_detection import analyze, packet


def tcp(t, seq, payload=b'', flags=0, reverse=False):
    p=packet(t)
    if reverse:
        p.update(src=p['dst'],dst=p['src'],sport=p['dport'],dport=p['sport'])
    p.update(tcp_seq=seq,tcp_flags=flags,transport_payload=payload)
    return p


class Extensions(unittest.TestCase):
    def test_reorder_overlap(self):
        s=Stream();s.add(103,b'def',100);s.add(100,b'abc',100);s.add(102,b'cd',100)
        result=s.summary()
        self.assertEqual(result['observed_unique_payload_bytes'],6)
        self.assertEqual(result['overlap_bytes'],2)
        self.assertEqual(result['observed_contiguous_sha256'],hashlib.sha256(b'abcdef').hexdigest())

    def test_gap_and_wrap(self):
        s=Stream();s.add(2**32-2,b'ab',10);s.add(0,b'cd',10)
        self.assertEqual(s.summary()['observed_unique_payload_bytes'],4)
        s.add(5,b'z',10)
        self.assertEqual(s.summary()['internal_gap_bytes'],3)
        self.assertIsNone(s.summary()['observed_contiguous_sha256'])

    def test_budget(self):
        s=SessionTracker(max_bytes=3);s.observe(tcp(0,1,b'abcde'));s.observe(tcp(1,6,b'xx'))
        r=s.report();self.assertEqual(r['buffered_bytes'],3)
        stream=r['sessions'][0]['directions'][0]
        self.assertEqual(stream['omitted_payload_bytes'],4)
        self.assertIsNone(stream['observed_contiguous_sha256'])

    def test_reused_tcp_tuple_and_reverse(self):
        s=SessionTracker();s.observe(tcp(1,1,flags=2));s.observe(tcp(2,9,b'ok',reverse=True));s.observe(tcp(3,2,flags=4));s.observe(tcp(4,20,flags=2))
        rows=s.report()['sessions'];self.assertEqual(len(rows),2)
        self.assertEqual(rows[0]['packet_counts'],[2,1]);self.assertTrue(rows[0]['reset'])
        self.assertTrue(rows[1]['syn_observed'])

    def test_udp_idle_and_session_limit(self):
        s=SessionTracker(idle_seconds=10,max_sessions=2)
        for t in [0,1,20,40]:s.observe(dict(packet(t,protocol='UDP'),transport_payload=b'hi'))
        r=s.report();self.assertEqual(len(r['sessions']),2);self.assertEqual(r['skipped_packets'],1)
        self.assertEqual(r['sessions'][0]['datagram_counts'],[2,0])

    def test_intel_and_normal_flows(self):
        intel=Intel([{'indicator':'8.8.8.0/24','label':'test'},{'indicator':'2001:db8::/32'}])
        self.assertEqual(len(intel.match('2001:db8::1')),1);self.assertEqual(intel.match('1.1.1.1'),[])
        normal=analyze([packet(0)]); hits=intel.enrich(normal)
        r=build_report(normal,geo=False,intel_matches=hits,intel_enabled=True)
        self.assertEqual(r['summary']['total_events'],0);self.assertEqual(len(r['threat_intelligence']['matched_flows']),1)
        self.assertEqual(hits[0]['matches'][0]['role'],'destination')
        with self.assertRaises(ValueError):Intel([{'indicator':'192.0.2.1/24'}])

    def test_exact_ip_intel_is_a_timeline_finding(self):
        intel = Intel([{'indicator': '8.8.8.8'}])
        flows = analyze([packet(0)])
        intel.enrich(flows)
        report = build_report(flows, geo=False)
        self.assertEqual(report['summary']['all_rule_counts'], {'IOC_IP_MATCH': 1})

    def test_export_formats(self):
        r=build_report(analyze(packet(t) for t in range(0,60,10)),geo=False,evidence={'sha256':'a'*64})
        e=list(serialize(r,'ecs'))[0];self.assertEqual(e['destination']['port'],443);self.assertEqual(e['rule']['name'],'C2_BEACON')
        bulk=list(serialize(r,'elastic-bulk'));self.assertEqual(len(bulk),2);self.assertEqual(bulk[0]['index']['_id'],e['event']['id'])
        for fmt in ('sentinel','wazuh'):
            row=list(serialize(r,fmt))[0];self.assertEqual(row['evidence_sha256'],'a'*64);self.assertEqual(row['rule'],'C2_BEACON')
            json.dumps(row,allow_nan=False)

    def test_dashboard_script_escape(self):
        r=build_report({},geo=False,evidence={'sha256':'</script><img src=x onerror=alert(1)>'})
        html=render(r);self.assertNotIn('</script><img',html);self.assertIn('\\u003c/script\\u003e',html)
        self.assertIn('Content-Security-Policy',html)

    def test_metrics(self):
        result=score([({'C2_BEACON'},{'C2_BEACON','PORT_SCAN'}),({'C2_BEACON'},set()),(set(),set())])
        self.assertEqual(result['per_rule']['C2_BEACON']['recall'],.5)
        self.assertEqual(result['per_rule']['PORT_SCAN']['precision'],0)
        self.assertEqual(result['per_rule']['DDOS']['precision'],None)
        self.assertAlmostEqual(result['exact_capture_match_rate'],1/3)

    def test_synthetic_benchmark(self):
        result=synthetic(100);self.assertEqual(result['packets'],100);self.assertGreater(result['packets_per_second'],0)

if __name__=='__main__':unittest.main()
