"""Bounded offline classic PCAP and basic PCAPNG parser; no external dependencies."""
import struct, ipaddress
from dataclasses import dataclass

@dataclass
class Packet:
    frame:int; timestamp:float; src:str; dst:str; proto:str; sport:int; dport:int; data:bytes; seq:int=0; group:int=0; kind:int=0; flags:int=0; frames:tuple=(); wire_bytes:int=0; scope:tuple=()


def records(path, max_frames=200000, max_bytes=128*1024**2, with_context=False):
    if path.stat().st_size > max_bytes: raise ValueError('Capture exceeds input limit')
    with path.open('rb') as f:
        magic=f.read(4); f.seek(0)
        formats={b'\xd4\xc3\xb2\xa1':('<',1e6),b'\xa1\xb2\xc3\xd4':('>',1e6),b'\x4d\x3c\xb2\xa1':('<',1e9),b'\xa1\xb2\x3c\x4d':('>',1e9)}
        count=0
        if magic in formats:
            e,scale=formats[magic]; h=f.read(24)
            if len(h)!=24: raise ValueError('Truncated PCAP header')
            link=struct.unpack_from(e+'I',h,20)[0]&0xffff
            while (h:=f.read(16)):
                if len(h)!=16: raise ValueError('Truncated packet header')
                sec,sub,n,_=struct.unpack(e+'IIII',h)
                if n>4*1024**2: raise ValueError('Packet exceeds limit')
                data=f.read(n)
                if len(data)!=n: raise ValueError('Truncated packet')
                count+=1
                if count>max_frames: raise ValueError('Frame limit exceeded')
                row=(count,sec+sub/scale,link,data)
                yield (*row, (0,0)) if with_context else row
        elif magic==b'\x0a\x0d\x0d\x0a':
            e='<'; interfaces=[]; section=0
            while (h:=f.read(8)):
                if len(h)!=8: raise ValueError('Truncated PCAPNG block')
                if h[:4]==magic:
                    bom=f.read(4)
                    e={b'\x4d\x3c\x2b\x1a':'<',b'\x1a\x2b\x3c\x4d':'>'}.get(bom)
                    if not e: raise ValueError('Invalid byte order')
                    f.seek(-4,1); interfaces=[]; section+=1
                typ,n=struct.unpack(e+'II',h)
                if n<12 or n%4 or n>4*1024**2: raise ValueError('Invalid block length')
                b=f.read(n-8)
                if len(b)!=n-8 or struct.unpack_from(e+'I',b,len(b)-4)[0]!=n: raise ValueError('Truncated PCAPNG block')
                b=b[:-4]
                if typ==1:
                    if len(b)<8: raise ValueError('Invalid interface')
                    link=struct.unpack_from(e+'H',b)[0]; scale=1e6; off=8
                    while off+4<=len(b):
                        code,l=struct.unpack_from(e+'HH',b,off); off+=4
                        if not code: break
                        if off+l>len(b): raise ValueError('Invalid interface option')
                        if code==9 and l==1: scale=2**(b[off]&127) if b[off]&128 else 10**b[off]
                        off+=(l+3)&~3
                    interfaces.append((link,scale))
                elif typ==6:
                    if len(b)<20: raise ValueError('Invalid enhanced packet')
                    idx,hi,lo,n,_=struct.unpack_from(e+'IIIII',b)
                    if idx>=len(interfaces) or n>len(b)-20: raise ValueError('Invalid packet interface/length')
                    link,scale=interfaces[idx]; count+=1
                    if count>max_frames: raise ValueError('Frame limit exceeded')
                    row=(count,((hi<<32)|lo)/scale,link,b[20:20+n])
                    yield (*row, (section,idx)) if with_context else row
                elif typ in (2,3): raise ValueError('Unsupported legacy PCAPNG packet block; convert using editcap')
        else: raise ValueError('Unsupported capture format')


def parse(frame,ts,link,b):
    if link==1:
        if len(b)<14:return
        kind=int.from_bytes(b[12:14],'big'); off=14
        while kind in (0x8100,0x88a8) and off+4<=len(b):kind=int.from_bytes(b[off+2:off+4],'big');off+=4
        if kind not in (0x800,0x86dd):return
        b=b[off:]
    elif link in (101,228,229):pass
    elif link==113:
        if len(b)<16:return
        b=b[16:]
    elif link==276:
        if len(b)<20:return
        b=b[20:]
    else:return
    if not b:return
    ver=b[0]>>4
    if ver==4 and len(b)>=20:
        off=(b[0]&15)*4; total=int.from_bytes(b[2:4],'big')
        if off<20 or total<off or len(b)<total or int.from_bytes(b[6:8],'big')&0x3fff:return
        src=str(ipaddress.ip_address(b[12:16])); dst=str(ipaddress.ip_address(b[16:20])); proto=b[9]; b=b[off:total]
    elif ver==6 and len(b)>=40:
        total=40+int.from_bytes(b[4:6],'big')
        if len(b)<total:return
        src=str(ipaddress.ip_address(b[8:24])); dst=str(ipaddress.ip_address(b[24:40])); proto=b[6]; b=b[40:total]
        # Bounded extension traversal. Non-atomic fragments need full reassembly.
        for _ in range(16):
            if proto in (0,43,60): # Hop-by-Hop, Routing, Destination Options
                if len(b)<2:return
                nxt,n=b[0],(b[1]+1)*8
                if n>len(b):return
                proto,b=nxt,b[n:]
            elif proto==51: # Authentication Header
                if len(b)<2:return
                nxt,n=b[0],(b[1]+2)*4
                if n<12 or n>len(b):return
                proto,b=nxt,b[n:]
            elif proto==44: # IPv6 fragment header
                if len(b)<8:return
                field=int.from_bytes(b[2:4],'big')
                if field&0xfff9:return
                proto,b=b[0],b[8:] # atomic fragment: complete transport datagram
            else:break
        else:return
    else:return
    if proto==6 and len(b)>=20:
        sp,dp,seq=struct.unpack_from('!HHI',b); off=(b[12]>>4)*4
        if 20<=off<=len(b):return Packet(frame,ts,src,dst,'TCP',sp,dp,b[off:],seq=seq,flags=b[13])
    elif proto==17 and len(b)>=8:
        sp,dp,n=struct.unpack_from('!HHH',b)
        if 8<=n<=len(b):return Packet(frame,ts,src,dst,'UDP',sp,dp,b[8:n])
    elif proto in (1,58) and len(b)>=8 and b[0] in (0,8,128,129):
        ident,seq=struct.unpack_from('!HH',b,4)
        return Packet(frame,ts,src,dst,'ICMP' if proto==1 else 'ICMPv6',0,0,b[8:],seq=seq,group=ident,kind=b[0])
    if proto in (6,17):return None # malformed or truncated transport header
    return Packet(frame,ts,src,dst,'OTHER',0,0,b'')
