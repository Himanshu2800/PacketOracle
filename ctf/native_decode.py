"""Bounded native decoding with explicit frame coverage and fragment provenance.
Never joins overlapping fragments; no fragment-derived transport finding until complete.
"""
from collections import Counter
import math
from .capture import parse
from .wireless import decode as wifi_decode

MAX_GROUPS=1024
MAX_PARTS=128
MAX_BUFFER=8*1024**2
MAX_AGE_FRAMES=4096
MAX_AGE_SECONDS=60

def network(link, raw):
    """Return network payload, encapsulation scope, and failure/other reason."""
    scope=()
    if link==1:
        if len(raw)<14:return None,scope,'truncated_link'
        kind=int.from_bytes(raw[12:14],'big');off=14;tags=[]
        while kind in (0x8100,0x88a8,0x9100):
            if off+4>len(raw) or len(tags)>=8:return None,scope,'invalid_vlan'
            tags.append((kind,int.from_bytes(raw[off:off+2],'big')&4095))
            kind=int.from_bytes(raw[off+2:off+4],'big');off+=4
        scope=tuple(tags)
    elif link in (101,228,229):
        if not raw:return None,scope,'truncated_ip'
        return raw,scope,None
    elif link==113:
        if len(raw)<16:return None,scope,'truncated_link'
        kind=int.from_bytes(raw[14:16],'big');off=16
    elif link==276:
        if len(raw)<20:return None,scope,'truncated_link'
        kind=int.from_bytes(raw[:2],'big');off=20
        scope=(int.from_bytes(raw[4:8],'big'),)
    elif link in (105,127):
        w=wifi_decode(link,raw)
        if not w:return None,scope,'wifi_unparsed'
        if w['protected']:return None,scope,'wifi_protected'
        if not w.get('ip'):return None,scope,'wifi_non_ip'
        return w['ip'],(w['bssid'],w['transmitter'],w['receiver']),None
    elif link in (0,108): # BSD loopback
        if len(raw)<4:return None,scope,'truncated_link'
        family=int.from_bytes(raw[:4],'big' if link==108 else 'little')
        if link==0 and family not in (2,10,24,28,30):family=int.from_bytes(raw[:4],'big')
        if family not in (2,10,24,28,30):return None,scope,'non_ip'
        return raw[4:],scope,None
    else:return None,scope,'unsupported_link_type'
    if kind==0x806:return None,scope,'arp'
    if kind not in (0x800,0x86dd):return None,scope,'non_ip'
    return raw[off:],scope,None

def inspect_ip(raw):
    """Returns (complete IP packet, fragment metadata, reason)."""
    if not raw:return None,None,'truncated_ip'
    ver=raw[0]>>4
    if ver==4:
        if len(raw)<20:return None,None,'truncated_ipv4'
        h=(raw[0]&15)*4;total=int.from_bytes(raw[2:4],'big')
        if h<20 or total<h:return None,None,'invalid_ipv4'
        if len(raw)<total:return None,None,'truncated_ipv4'
        raw=raw[:total];field=int.from_bytes(raw[6:8],'big')
        if not field&0x3fff:
            return (None,None,'encrypted_esp') if raw[9]==50 else (raw,None,None)
        offset=(field&8191)*8;more=bool(field&8192)
        key=(4,raw[12:20],raw[9],raw[4:6])
        # Only the offset-zero fragment supplies the reconstructed IPv4 header.
        return None,(key,offset,more,raw[:h],raw[h:],None),None
    if ver!=6:return None,None,'unknown_ip_version'
    if len(raw)<40:return None,None,'truncated_ipv6'
    total=40+int.from_bytes(raw[4:6],'big')
    if total>len(raw):return None,None,'truncated_ipv6'
    raw=raw[:total];pos=40;proto=raw[6];prev=6
    for _ in range(16):
        if proto in (0,43,60,51):
            if pos+2>total:return None,None,'invalid_ipv6_extension'
            n=(raw[pos+1]+2)*4 if proto==51 else (raw[pos+1]+1)*8
            if n<(12 if proto==51 else 8) or pos+n>total:return None,None,'invalid_ipv6_extension'
            prev,proto=pos,raw[pos];pos+=n
        elif proto==44:
            if pos+8>total:return None,None,'invalid_ipv6_fragment'
            field=int.from_bytes(raw[pos+2:pos+4],'big')
            if not field&0xfff9:return raw,None,None
            nxt=raw[pos];offset=field&0xfff8;more=bool(field&1)
            # Ignore mutable payload length / hop limit when grouping; require
            # identical pre-fragment extension bytes and next-header chain.
            key=(6,raw[8:40],raw[pos+4:pos+8],nxt,raw[6],raw[40:pos])
            return None,(key,offset,more,raw[:pos],raw[pos+8:],(prev,nxt)),None
        elif proto==50:return None,None,'encrypted_esp'
        else:return raw,None,None
    return None,None,'ipv6_extension_limit'

class NativeDecoder:
    def __init__(self):
        self.seen=0;self.parsed=0;self.datagrams=0;self.reassembled=0
        self.reassembled_frames=0;self.skipped=Counter();self.protocols=Counter()
        self.groups={};self.blocked={};self.buffered=0;self.clock=-math.inf
        self.fragment_frames=Counter()
    def _drop(self,key,reason):
        g=self.groups.pop(key,None)
        if g:
            self.buffered-=g['bytes']
            self.skipped[reason]+=len(g['parts'])
    def _expire(self,frame):
        for key,g in list(self.groups.items()):
            if frame-g['frame']>MAX_AGE_FRAMES or self.clock-g['time']>MAX_AGE_SECONDS:
                self._drop(key,'ipv%d_fragment_incomplete'%key[2][0])
        for key,(f,t) in list(self.blocked.items()):
            if frame-f>MAX_AGE_FRAMES or self.clock-t>MAX_AGE_SECONDS:del self.blocked[key]
    def _reject(self,key,reason,frame):
        self._drop(key,reason)
        if len(self.blocked)<MAX_GROUPS:self.blocked[key]=(frame,self.clock)
        self.skipped[reason]+=1
    def _accept(self,raw,frame,ts,frames,wire,version=None,scope=()):
        if version:
            complete,fragment,reason=inspect_ip(raw)
            if reason or fragment or complete is None:
                self.skipped[reason or 'ipv%d_fragment_invalid'%version]+=len(frames);return None
        p=parse(frame,ts,101,raw)
        if p is None:
            self.skipped['ipv%d_fragment_invalid'%version if version else 'invalid_transport_or_ip']+=len(frames)
            return None
        p.frames=tuple(sorted(frames));p.wire_bytes=wire;p.scope=scope
        self.parsed+=len(frames);self.datagrams+=1;self.protocols[p.proto]+=len(frames)
        if version:
            self.reassembled+=1;self.reassembled_frames+=len(frames)
        return p
    def feed(self,frame,ts,link,raw,context=(0,0)):
        self.seen+=1
        if not math.isfinite(ts) or not -62135596800<=ts<253402300799:
            self.skipped['invalid_timestamp']+=1;return None
        self.clock=max(self.clock,ts)
        if frame%128==0:self._expire(frame)
        ip,scope,reason=network(link,raw)
        if reason:self.skipped[reason]+=1;return None
        complete,frag,reason=inspect_ip(ip)
        if reason:self.skipped[reason]+=1;return None
        if complete is not None:return self._accept(complete,frame,ts,[frame],len(raw),scope=(context,link,scope))
        identity,offset,more,head,data,patch=frag
        version=identity[0];prefix='ipv%d_fragment_'%version
        self.fragment_frames[str(version)]+=1
        key=(context,(link,scope),identity)
        if key in self.blocked:
            f,t=self.blocked[key]
            if frame-f<=MAX_AGE_FRAMES and self.clock-t<=MAX_AGE_SECONDS:
                self.skipped[prefix+'conflict']+=1;return None
            del self.blocked[key]
        g=self.groups.get(key)
        if g and (frame-g['frame']>MAX_AGE_FRAMES or self.clock-g['time']>MAX_AGE_SECONDS):
            self._drop(key,prefix+'incomplete');g=None
        if not data or offset+len(data)>65535 or (more and len(data)%8):
            self._reject(key,prefix+'invalid',frame);return None
        if g is None:
            if len(self.groups)>=MAX_GROUPS or len(self.blocked)>=MAX_GROUPS:
                self.skipped[prefix+'budget']+=1;return None
            g=dict(parts={},bytes=0,frame=frame,time=self.clock,end=None,header=None)
            self.groups[key]=g
        end=offset+len(data)
        if len(g['parts'])>=MAX_PARTS or self.buffered+len(data)>MAX_BUFFER:
            self._reject(key,prefix+'budget',frame);return None
        if any(offset<o+len(v[0]) and o<end for o,v in g['parts'].items()):
            self._reject(key,prefix+'conflict',frame);return None
        if (g['end'] is not None and (end>g['end'] or (more and end>=g['end']) or (not more and end!=g['end']))) or (not more and any(o+len(v[0])>end for o,v in g['parts'].items())):
            self._reject(key,prefix+'conflict',frame);return None
        if not more:g['end']=end
        if offset==0:g['header']=(head,patch,frame,ts)
        g['parts'][offset]=(data,frame,len(raw));g['bytes']+=len(data);self.buffered+=len(data)
        if g['end'] is None or g['header'] is None:return None
        cursor=0
        for o,v in sorted(g['parts'].items()):
            if o!=cursor:return None
            cursor+=len(v[0])
        if cursor!=g['end']:return None
        head,patch,first,stamp=g['header'];h=bytearray(head)
        payload=b''.join(v[0] for _,v in sorted(g['parts'].items()))
        frames=[v[1] for v in g['parts'].values()];wire=sum(v[2] for v in g['parts'].values())
        self.buffered-=g['bytes'];del self.groups[key]
        if version==4:
            if len(h)+len(payload)>65535:
                self.skipped[prefix+'invalid']+=len(frames);return None
            h[2:4]=(len(h)+len(payload)).to_bytes(2,'big');h[6:8]=b'\0\0';h[10:12]=b'\0\0'
        else:
            size=len(h)-40+len(payload)
            if size>65535:self.skipped[prefix+'invalid']+=len(frames);return None
            prev,nxt=patch;h[prev]=nxt;h[4:6]=size.to_bytes(2,'big')
        return self._accept(bytes(h)+payload,first,stamp,frames,wire,version,scope=(context,link,scope))
    def finish(self):
        for key in list(self.groups):self._drop(key,'ipv%d_fragment_incomplete'%key[2][0])
        return dict(packets_seen=self.seen,packets_parsed=self.parsed,packets_skipped=sum(self.skipped.values()),
                    decoded_ip_datagrams=self.datagrams,reassembled_datagrams=self.reassembled,
                    reassembled_frames=self.reassembled_frames,fragment_frames=dict(self.fragment_frames),
                    skipped_reasons=dict(self.skipped),protocol_counts=dict(self.protocols),
                    count_note='Capture frame counts are original records; reassembled datagrams contribute one flow observation with combined captured wire bytes. ARP and other non-IP frames are classified, not treated as IP flows.')
