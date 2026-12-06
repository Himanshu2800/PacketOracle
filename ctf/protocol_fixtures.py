"""Small deterministic protocol regression fixtures (no external data)."""
import struct
from ctf.generate_fixtures import packet

def fragments(value, ipv6=False):
    raw=packet(value,ipv6=ipv6)
    h=54 if ipv6 else 34
    body=raw[h:];result=[]
    # 16 bytes includes the UDP header and only part of the flag.
    for offset,more,data in [(0,True,body[:16]),(16,False,body[16:])]:
        header=bytearray(raw[:h])
        if ipv6:
            header[20]=44
            header[18:20]=struct.pack('!H',8+len(data))
            header.extend(struct.pack('!BBHI',17,0,offset|int(more),0x12345678))
        else:
            header[16:18]=struct.pack('!H',20+len(data))
            header[18:20]=struct.pack('!H',0x1234)
            header[20:22]=struct.pack('!H',(offset//8)|(0x2000 if more else 0))
        result.append(bytes(header)+data)
    return result

def arp():
    return bytes.fromhex('ffffffffffff0200000000010806'+'0001080006040001'+'020000000001c0000201'+'000000000000c0000202')

def split_http_flows():
    rows=[]
    a=b'POST /callback HTTP/1.0\r\nHo'
    b=b'st: sample.example\r\nContent-Length: 0\r\n\r\n'
    for i in range(10):
        kw=dict(proto=6,src='10.0.0.2',dst='8.8.8.8',sport=40000+i,dport=80)
        rows.extend([packet(a,seq=100,**kw),packet(b,seq=100+len(a),**kw)])
    return rows
