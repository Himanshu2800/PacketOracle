"""Original browser regression fixtures; no external or sensitive capture data."""
import sys
import struct
import zlib
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
from ctf.generate_fixtures import pcap, packet
from ctf.capture import parse
from ctf.protocol_fixtures import fragments,arp,split_http_flows

def chunk(tag, body):
    return struct.pack('!I',len(body))+tag+body+struct.pack('!I',zlib.crc32(tag+body)&0xffffffff)

def make_png():
    data=b'CTF{browser_pixel_evidence}'
    pixels=bytearray([128]*(16*16*3))
    for i,bit in enumerate(int(b) for byte in data for b in f'{byte:08b}'):
        pixels[i]|=bit
    raw=b''.join(b'\0'+pixels[i:i+48] for i in range(0,len(pixels),48))
    return b'\x89PNG\r\n\x1a\n'+chunk(b'IHDR',struct.pack('!IIBBBBB',16,16,8,2,0,0,0))+chunk(b'IDAT',zlib.compress(raw))+chunk(b'IEND',b'')

def main(root):
    root.mkdir(parents=True,exist_ok=True)
    pcap(root/'pixel.pcap',[packet(make_png())])
    raw=bytearray(packet(b'CTF{ipv6_extension_evidence}',ipv6=True))
    pos=14
    raw[pos+6]=0
    raw[pos+4:pos+6]=struct.pack('!H',int.from_bytes(raw[pos+4:pos+6],'big')+8)
    raw[pos+40:pos+40]=bytes([17,0,0,0,0,0,0,0])
    parsed=parse(1,1700000000,1,bytes(raw))
    assert parsed and parsed.proto=='UDP' and parsed.data==b'CTF{ipv6_extension_evidence}', 'Invalid IPv6 regression fixture'
    pcap(root/'ipv6.pcap',[bytes(raw)])
    pcap(root/'frag4.pcap',fragments(b'CTF{ipv4_fragment_recovered}')[::-1])
    pcap(root/'frag6.pcap',fragments(b'CTF{ipv6_fragment_recovered}',True)[::-1])
    pcap(root/'coverage.pcap',split_http_flows()+[arp()])

if __name__=='__main__':main(Path(sys.argv[1]))
