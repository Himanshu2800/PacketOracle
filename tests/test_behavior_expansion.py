import unittest
import struct
from core.behavior_metadata import enrich_record, dns_metadata
from core.threat_detector import DetectionConfig
from test_detection import packet, analyze, rules


def row(t, **kwargs):
    fields={k:kwargs.pop(k) for k in tuple(kwargs) if k in ('src','dst','sport','dport','protocol','length','syn','dns_length')}
    return dict(packet(t, **fields), **kwargs)

class ExpandedRules(unittest.TestCase):
    def test_syn_flood_and_completed_handshake(self):
        data=[row(i/100, syn=True,tcp_flags=2) for i in range(100)]
        self.assertIn('TCP_SYN_FLOOD',rules(analyze(data)))
        data.append(row(.5,src='8.8.8.8',dst='10.0.0.1',sport=443,dport=40000,tcp_flags=18))
        self.assertNotIn('TCP_SYN_FLOOD',rules(analyze(data)))

    def test_rst_burst_and_mixed(self):
        data=[row(i/20,tcp_flags=4) for i in range(30)]
        self.assertIn('TCP_RESET_BURST',rules(analyze(data)))
        self.assertNotIn('TCP_RESET_BURST',rules(analyze(data+[row(i/20,tcp_flags=16) for i in range(30)])))

    def test_horizontal_and_replies(self):
        data=[row(i, dst=f'8.8.8.{i+1}',syn=True,tcp_flags=2) for i in range(20)]
        self.assertIn('HORIZONTAL_SCAN',rules(analyze(data)))
        replies=[row(i+.1,src=f'8.8.8.{i+1}',dst='10.0.0.1',sport=443,dport=40000,tcp_flags=18) for i in range(20)]
        self.assertNotIn('HORIZONTAL_SCAN',rules(analyze(data+replies)))

    def test_internal_services(self):
        data=[row(i,dst=f'10.0.1.{i+1}',dport=445,syn=True) for i in range(10)]
        self.assertIn('INTERNAL_SERVICE_FANOUT',rules(analyze(data)))
        self.assertNotIn('INTERNAL_SERVICE_FANOUT',rules(analyze(data[:9])))

    def test_distributed_auth(self):
        data=[row(i,src=f'10.0.0.{i+1}',dport=22,syn=True) for i in range(8)]
        self.assertIn('DISTRIBUTED_AUTH_ATTEMPTS',rules(analyze(data)))
        self.assertNotIn('DISTRIBUTED_AUTH_ATTEMPTS',rules(analyze([dict(x,dport=443) for x in data])))

    def test_udp_probe(self):
        data=[row(i,protocol='UDP',dport=1000+i) for i in range(25)]
        self.assertIn('UDP_PROBE_FANOUT',rules(analyze(data)))
        replies=[row(i+.1,protocol='UDP',src='8.8.8.8',dst='10.0.0.1',sport=1000+i,dport=40000) for i in range(25)]
        self.assertNotIn('UDP_PROBE_FANOUT',rules(analyze(data+replies)))

    def test_cross_flow_beacon(self):
        data=[row(i*5,sport=40000+i,syn=True) for i in range(8)]
        self.assertIn('CROSS_FLOW_BEACON',rules(analyze(data)))
        self.assertNotIn('CROSS_FLOW_BEACON',rules(analyze([dict(x,time=t) for x,t in zip(data,[0,1,2,5,7,15,17,50])])))

    def test_nxdomain(self):
        data=[row(i/2,protocol='UDP',src='8.8.8.8',dst='10.0.0.1',sport=53,dport=40000+i,dns_response=True,dns_nxdomain=True) for i in range(30)]
        self.assertIn('DNS_NXDOMAIN_BURST',rules(analyze(data)))
        self.assertNotIn('DNS_NXDOMAIN_BURST',rules(analyze(data+[dict(x,dns_nxdomain=False) for x in data])))

    def test_dns_txt(self):
        data=[row(i,protocol='UDP',dport=53,sport=40000+i,dns_length=30,dns_txt=True) for i in range(20)]
        self.assertIn('DNS_TXT_BURST',rules(analyze(data)))
        self.assertNotIn('DNS_TXT_BURST',rules(analyze(data+[dict(x,dns_txt=False) for x in data])))

    def test_dns_long_fanout(self):
        data=[row(i,protocol='UDP',dport=53,sport=40000+i,dns_length=90) for i in range(10)]
        self.assertIn('DNS_LONG_QUERY_FANOUT',rules(analyze(data)))
        self.assertNotIn('DNS_LONG_QUERY_FANOUT',rules(analyze([dict(x,dns_length=30) for x in data])))

    def test_http_rejections(self):
        data=[row(i,src='8.8.8.8',dst='10.0.0.1',sport=80,dport=40000+i,http_status=401) for i in range(15)]
        self.assertIn('HTTP_AUTH_REJECTION_BURST',rules(analyze(data)))
        self.assertNotIn('HTTP_AUTH_REJECTION_BURST',rules(analyze([dict(x,http_status=200) for x in data])))

    def test_aggregate_exfil(self):
        # 5 separate transfers, each below legacy 5MB rule threshold.
        data=[row(i+j/10,sport=40000+i,length=1_000_000) for i in range(5) for j in range(4)]
        self.assertIn('POSSIBLE_AGGREGATE_EXFIL',rules(analyze(data)))
        rev=[row(i+j/10,src='8.8.8.8',dst='10.0.0.1',sport=443,dport=40000+i,length=1_000_000) for i in range(5) for j in range(4)]
        self.assertNotIn('POSSIBLE_AGGREGATE_EXFIL',rules(analyze(data+rev)))

    def test_time_scope_and_config(self):
        data=[row(i*120, dst=f'8.8.8.{i+1}',syn=True) for i in range(20)]
        self.assertNotIn('HORIZONTAL_SCAN',rules(analyze(data)))
        data=[dict(x,time=i) for i,x in enumerate(data)]
        self.assertNotIn('HORIZONTAL_SCAN',rules(analyze(data,DetectionConfig(horizontal_scan_hosts=21))))

    def test_metadata(self):
        q=b'\x03www\x07example\x03com\0'+struct.pack('!HH',16,1)
        query=struct.pack('!HHHHHH',1,0x100,1,0,0,0)+q
        self.assertEqual(dns_metadata(query),{'dns_length':15,'dns_txt':True})
        response=struct.pack('!HHHHHH',1,0x8183,1,0,0,0)+q
        self.assertEqual(dns_metadata(response),{'dns_response':True,'dns_nxdomain':True})
        self.assertEqual(dns_metadata(query[:-1]),{})
        self.assertEqual(dns_metadata(struct.pack('!H',len(query))+query,tcp=True),dns_metadata(query))
        self.assertEqual(enrich_record(row(0),b'HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\n\r\n',4)['http_status'],403)

    def test_native_and_replay_pcap(self):
        from ctf.generate_fixtures import packet as wire_packet, pcap
        from console.worker import native_dfir
        from live.__main__ import Windows,replay
        from pathlib import Path
        import tempfile,json
        q=b'\x03www\x07example\x03com\0'+struct.pack('!HH',1,1)
        response=struct.pack('!HHHHHH',1,0x8183,1,0,0,0)+q
        with tempfile.TemporaryDirectory() as tmp:
            path=Path(tmp)/'dns.pcap';out=Path(tmp)/'report.json'
            pcap(path,[wire_packet(response,src='8.8.8.8',dst='10.0.0.1',sport=53,dport=40000+i) for i in range(30)])
            native_dfir(path,out,{'sessions':False,'geoip':False})
            self.assertEqual(json.loads(out.read_text())['summary']['all_rule_counts']['DNS_NXDOMAIN_BURST'],30)
            events=[];replay(path,Windows(60,100,100,DetectionConfig()),events.append)
            self.assertEqual(events[0]['summary']['all_rule_counts']['DNS_NXDOMAIN_BURST'],30)

    def test_routine_udp_cadence_and_mixed_payload(self):
        for port, payload in (
            (123, b'\x23' + bytes(47)),
            (1900, b'M-SEARCH * HTTP/1.1\r\nMAN: "ssdp:discover"\r\n\r\n'),
        ):
            with self.subTest(port=port):
                rows = [row(i * 5, protocol='UDP', dport=port) for i in range(12)]
                for item in rows:
                    enrich_record(item, payload)
                self.assertNotIn('C2_BEACON', rules(analyze(rows)))
                rows[0].pop('routine_udp')
                enrich_record(rows[0], b'unknown traffic')
                self.assertIn('C2_BEACON', rules(analyze(rows)))


    def test_tcp_control_requires_payload_evidence(self):
        callback = b'POST /?' + b'a7' * 50 + b' HTTP/1.1\nCB2: 1\n\n'
        status = (b'Hash: ' + b'4' * 32 + b'\r\nID: test\r\nSession: test\r\nDomain: test\r\n'
                  b'RBL: 0\r\nSent: 1\r\nFailed: 0\r\nCatchall: 0\r\n')
        for value, rule, fragment in (
            (callback, 'HTTP_ENCODED_CALLBACK', b'CB2: 1'),
            (status, 'MAIL_BOT_STATUS', b'Catchall: 0'),
        ):
            with self.subTest(rule=rule):
                sample = row(0, dport=4444, frame=23)
                enrich_record(sample, value)
                flows = analyze([sample])
                [finding] = next(iter(flows.values()))['findings']
                self.assertEqual(finding['rule'], rule)
                self.assertEqual(finding['metrics']['evidence_frames'], [23])
                sample = row(0, dport=6667)
                enrich_record(sample, value.replace(fragment, b''))
                self.assertNotIn(rule, rules(analyze([sample])))

        register = row(0, dport=6667)
        reply = row(1, src='8.8.8.8', dst='10.0.0.1', sport=6667, dport=40000)
        enrich_record(register, b'NICK helper\r\nUSER helper 0 0 :helper\r\n')
        enrich_record(reply, b':peer PRIVMSG #room :.login omitted\r\n')
        self.assertNotIn('IRC_CHANNEL_CONTROL', rules(analyze([register])))
        self.assertIn('IRC_CHANNEL_CONTROL', rules(analyze([register, reply])))


if __name__ == '__main__':
    unittest.main()
