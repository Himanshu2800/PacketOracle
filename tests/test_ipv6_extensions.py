import struct
import unittest
from ctf.capture import parse
from ctf.generate_fixtures import packet

class IPv6ExtensionTests(unittest.TestCase):
    def with_extensions(self, headers, next_header):
        raw=bytearray(packet(b'CTF{ext}',ipv6=True))
        raw[20]=next_header
        raw[18:20]=struct.pack('!H',int.from_bytes(raw[18:20],'big')+len(headers))
        raw[54:54]=headers
        return parse(1,1700000000,1,bytes(raw))
    def test_fixture_address_family(self):
        raw=packet(b'CTF{ext}',ipv6=True)
        p=parse(1,1700000000,1,raw)
        self.assertEqual((p.src,p.dst,p.proto,p.data),('2001:db8::1','2001:db8::2','UDP',b'CTF{ext}'))
        with self.assertRaises(ValueError):
            packet(b'',src='192.0.2.1',ipv6=True)
    def test_options_chain(self):
        p=self.with_extensions(bytes([43,0])+b'\0'*6+bytes([60,0])+b'\0'*6+bytes([17,0])+b'\0'*6,0)
        self.assertEqual((p.proto,p.data),('UDP',b'CTF{ext}'))
    def test_authentication_header(self):
        p=self.with_extensions(bytes([17,1])+b'\0'*10,51)
        self.assertEqual(p.data,b'CTF{ext}')
    def test_atomic_fragment(self):
        p=self.with_extensions(bytes([17,0])+b'\0'*6,44)
        self.assertEqual(p.data,b'CTF{ext}')
    def test_non_atomic_fragment(self):
        self.assertIsNone(self.with_extensions(bytes([17,0,0,1])+b'\0'*4,44))
    def test_truncated_extension(self):
        self.assertIsNone(self.with_extensions(bytes([17,255])+b'\0'*6,0))
