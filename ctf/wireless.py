"""Bounded passive 802.11 metadata and cleartext LLC extraction; no key cracking."""
from collections import defaultdict

def mac(b):
    return ':'.join(f'{x:02x}' for x in b)

def decode(link, b):
    if link == 127:  # Radiotap
        if len(b)<8 or b[0]!=0:return None
        n=int.from_bytes(b[2:4],'little')
        if not 8<=n<=len(b):return None
        b=b[n:]
    elif link!=105:return None
    if len(b)<24:return None
    fc=int.from_bytes(b[:2],'little'); typ=(fc>>2)&3; sub=(fc>>4)&15
    to_ds=bool(fc&0x100); from_ds=bool(fc&0x200); protected=bool(fc&0x4000)
    a1,a2,a3=map(mac,(b[4:10],b[10:16],b[16:22]))
    r=dict(type=typ,subtype=sub,receiver=a1,transmitter=a2,protected=protected,bssid=None,ssid=None,channel=None,security=None)
    if typ==0:
        r['bssid']=a3
        # Beacon/probe response: 12 fixed bytes, then tagged parameters.
        if sub in (8,5) and len(b)>=36:
            privacy=bool(int.from_bytes(b[34:36],'little')&0x10); r['security']='privacy-bit set' if privacy else 'open advertised'; i=36
            while i+2<=len(b):
                tag,n=b[i:i+2];i+=2
                if i+n>len(b):break
                v=b[i:i+n];i+=n
                if tag==0 and n<=32:r['ssid']=v.decode('utf-8','replace')
                if tag==3 and n==1:r['channel']=v[0]
                if tag==48:r['security']='RSN advertised'
                if tag==221 and v.startswith(b'\x00\x50\xf2\x01') and r['security']!='RSN advertised':r['security']='WPA advertised'
    elif typ==2:
        r['bssid']=None if to_ds and from_ds else a1 if to_ds else a2 if from_ds else a3
        off=24+6*int(to_ds and from_ds)+2*int(bool(sub&8))+4*int(bool(sub&8 and fc&0x8000))
        # Do not treat protected, fragmented or A-MSDU frames as plain IP.
        seq=int.from_bytes(b[22:24],'little')
        qosoff=24+6*int(to_ds and from_ds)
        amsdu=bool(sub&8 and len(b)>qosoff and b[qosoff]&0x80)
        if not protected and not amsdu and not (fc&0x400 or seq&15) and b[off:off+6]==b'\xaa\xaa\x03\x00\x00\x00':
            etype=b[off+6:off+8]
            if etype in (b'\x08\x00',b'\x86\xdd'):r['ip']=b[off+8:]
    return r

class Wireless:
    def __init__(self):self.networks={};self.frames=0;self.protected=0;self.unsupported=0
    def observe(self,frame,link,data):
        if link not in (105,127):return None
        self.frames+=1;r=decode(link,data)
        if not r:self.unsupported+=1;return None
        self.protected+=r['protected']
        if r['ssid'] is not None and r['bssid']:
            key=(r['bssid'],r['ssid']);n=self.networks.setdefault(key,dict(bssid=key[0],ssid=key[1],channel=r['channel'],security=r['security'],frames=[]))
            if len(n['frames'])<10000:n['frames'].append(frame)
        return r.get('ip')
    def report(self):return dict(frames=self.frames,protected_frames=self.protected,unsupported_frames=self.unsupported,networks=list(self.networks.values()),note='Advertised metadata only; protected Wi-Fi data is not decrypted.')
