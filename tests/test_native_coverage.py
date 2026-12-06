import json
import tempfile
import unittest
from pathlib import Path
from ctf.native_decode import NativeDecoder
from ctf.engine import analyze
from ctf.generate_fixtures import pcap,packet
from ctf.protocol_fixtures import fragments,arp,split_http_flows
from core.http_stream import SplitHTTP
from console.worker import native_dfir

class NativeCoverageTests(unittest.TestCase):
    def decode(self,frames):
        d=NativeDecoder()
        found=[p for i,raw in enumerate(frames,1) if (p:=d.feed(i,1700000000+i,1,raw))]
        stats=d.finish()
        self.assertEqual(stats['packets_seen'],stats['packets_parsed']+stats['packets_skipped'])
        return found,stats
    def test_fragment_families_out_of_order(self):
        for v6 in (False,True):
            flag=b'CTF{reassembled_payload}'
            frames=fragments(flag,v6)[::-1]
            ps,s=self.decode(frames)
            self.assertEqual(len(ps),1)
            self.assertEqual((ps[0].data,ps[0].frames,ps[0].wire_bytes),(flag,(1,2),sum(map(len,frames))))
            self.assertEqual((s['packets_parsed'],s['decoded_ip_datagrams'],s['reassembled_datagrams']),(2,1,1))
            with tempfile.TemporaryDirectory() as d:
                p=Path(d)/'frag.pcap';pcap(p,frames)
                r=analyze(p);self.assertEqual(r['answer']['values'],[flag.decode()]);self.assertEqual(r['answer']['frames'],[1,2])
    def test_incomplete_and_overlap(self):
        a,b=fragments(b'CTF{never_guess}')
        ps,s=self.decode([a]);self.assertFalse(ps);self.assertEqual(s['skipped_reasons'],{'ipv4_fragment_incomplete':1})
        ps,s=self.decode([a,a,b]);self.assertFalse(ps);self.assertEqual(s['packets_skipped'],3);self.assertEqual(s['skipped_reasons'],{'ipv4_fragment_conflict':3})
    def test_no_cross_interface_reassembly(self):
        a,b=fragments(b'CTF{separate_interfaces}')
        d=NativeDecoder();self.assertIsNone(d.feed(1,1,1,a,(1,0)));self.assertIsNone(d.feed(2,2,1,b,(1,1)))
        self.assertEqual(d.finish()['packets_skipped'],2)
    def test_arp_and_esp_are_distinct(self):
        ps,s=self.decode([arp(),packet(b'ciphertext',proto=50),packet(b'ok')])
        self.assertEqual(len(ps),1);self.assertEqual(s['skipped_reasons'],{'arp':1,'encrypted_esp':1})
    def test_no_generic_warning_and_grouped_split_http(self):
        with tempfile.TemporaryDirectory() as d:
            root=Path(d);p=root/'capture.pcap';out=root/'report.json'
            pcap(p,split_http_flows()+[arp()]);native_dfir(p,out,dict(config={},sessions=True,intel=False,geoip=False,capture_name="original.pcapng"))
            r=json.loads(out.read_text());s=r['capture_stats']
            self.assertEqual(r['evidence']['filename'], 'original.pcapng')
            self.assertEqual(s['packets_seen'],21);self.assertEqual(s['packets_parsed'],20);self.assertEqual(s['split_http_headers_recovered'],10)
            self.assertEqual(s['skipped_reasons'],{'arp':1});self.assertEqual(r['warnings'],[])
            g=next(x for x in r['triage_groups']['groups'] if x['rule']=='HTTP_REPEATED_POST')
            self.assertEqual(g['flow_count'],10)
            self.assertTrue(any(len(f['metrics'].get('evidence_frames',[]))==2 for e in r['timeline'] for f in e['findings'] if f['rule']=='HTTP_REPEATED_POST'))
    def test_no_join_across_tcp_gap(self):
        d=NativeDecoder();h=SplitHTTP()
        p=d.feed(1,1,1,packet(b'POST / HTTP/1.0\r\nHo',proto=6,seq=10))
        self.assertIsNone(h.observe(p))
        q=d.feed(2,2,1,packet(b'st: lab.example\r\n\r\n',proto=6,seq=999))
        self.assertIsNone(h.observe(q));self.assertEqual(h.recovered,0)
