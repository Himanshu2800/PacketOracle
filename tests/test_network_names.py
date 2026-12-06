from types import SimpleNamespace
import unittest

from core.intel import Intel
from core.network_names import tls_server_name
from ctf.generate_fixtures import dns


def vector(value, width):
    return len(value).to_bytes(width, 'big') + value


class NetworkNameTests(unittest.TestCase):
    def test_complete_client_hello_and_truncation(self):
        name = vector(b'EXAMPLE.test', 2)
        sni = b'\0\0' + vector(vector(b'\0' + name, 2), 2)
        hello = b'\x03\x03' + bytes(32) + b'\0' + vector(b'\x13\x01', 2) + b'\x01\0' + vector(sni, 2)
        record = b'\x16\x03\x01' + vector(b'\x01' + vector(hello, 3), 2)
        self.assertEqual(tls_server_name(record), 'example.test')
        for n in range(len(record)):
            self.assertIsNone(tls_server_name(record[:n]))

    def test_only_exact_configured_dns_names_are_retained(self):
        intel = Intel([dict(indicator='example.test', type='domain')])
        a,b='10.0.0.2','8.8.8.8'
        for value in (b'sub.example.test', b'example.test'):
            intel.observe(SimpleNamespace(src=a,dst=b,sport=41000,dport=53,proto='UDP',
                                         data=dns(value),frame=7,frames=()))
        key=(a,b,41000,53,'UDP')
        flows={key:dict(start_time=0, behavior='NORMAL', findings=[])}
        [result]=intel.enrich(flows)
        self.assertEqual(len(result['matches']),1)
        self.assertEqual(result['matches'][0]['evidence_frames'],[7])
        self.assertEqual(flows[key]['behavior'],'IOC_NETWORK_NAME_MATCH')
