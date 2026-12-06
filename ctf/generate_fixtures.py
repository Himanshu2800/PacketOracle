"""Generate 45 original CTF-style PCAP/PCAPNG fixtures, not external competition data."""
import argparse,base64,codecs,gzip,hashlib,io,ipaddress,json,random,struct,zipfile
from pathlib import Path

def ip(s):return ipaddress.ip_address(s).packed

def packet(data=b'',proto=17,src=None,dst=None,sport=40000,dport=80,seq=100,ident=1,ipv6=False,flags=0x18):
    # Default to documentation addresses of the requested IP family.
    src=src if src is not None else ('2001:db8::1' if ipv6 else '192.0.2.1')
    dst=dst if dst is not None else ('2001:db8::2' if ipv6 else '198.51.100.2')
    address=ipaddress.IPv6Address if ipv6 else ipaddress.IPv4Address
    src,dst=str(address(src)),str(address(dst))
    if proto==6:b=struct.pack('!HHIIBBHHH',sport,dport,seq,0,0x50,flags,8192,0,0)+data
    elif proto==17:b=struct.pack('!HHHH',sport,dport,8+len(data),0)+data
    elif proto==1:b=struct.pack('!BBHHH',8,0,0,ident,seq)+data
    else:b=data
    if ipv6:return bytes.fromhex('00000000000200000000000186dd')+struct.pack('!IHBB',6<<28,len(b),proto,64)+ip(src)+ip(dst)+b
    return bytes.fromhex('0000000000020000000000010800')+struct.pack('!BBHHHBBH4s4s',0x45,0,20+len(b),1,0,64,proto,0,ip(src),ip(dst))+b

def pcap(path,frames,ng=False):
    if not ng:
        with path.open('wb') as f:
            f.write(struct.pack('<IHHIIII',0xa1b2c3d4,2,4,0,0,65535,1))
            for i,b in enumerate(frames):f.write(struct.pack('<IIII',1700000000+i,0,len(b),len(b))+b)
    else:
        def block(t,b):
            b+=b'\x00'*((-len(b))%4);n=len(b)+12;return struct.pack('<II',t,n)+b+struct.pack('<I',n)
        with path.open('wb') as f:
            f.write(block(0x0a0d0d0a,struct.pack('<IHHq',0x1a2b3c4d,1,0,-1)));f.write(block(1,struct.pack('<HHI',1,0,65535)))
            for i,b in enumerate(frames):f.write(block(6,struct.pack('<IIIII',0,0,i*1000,len(b),len(b))+b))

def dns(name):return struct.pack('!HHHHHH',1,0x100,1,0,0,0)+b''.join(bytes([len(x)])+x for x in name.split(b'.'))+b'\x00\x00\x01\x00\x01'
def http(target,body):return b'POST '+target+b' HTTP/1.1\r\nHost: lab.example\r\nContent-Length: '+str(len(body)).encode()+b'\r\n\r\n'+body

def generate(root):
    root.mkdir(parents=True,exist_ok=True);rng=random.Random(731028);cases=[]
    def record(cat,frames,expected,q='find flag',prefix=None,status='candidate',ng=False):
        i=len(cases)+1;name=f'{i:02d}-{cat}'+('.pcapng' if ng else '.pcap');p=root/name;pcap(p,frames,ng);cases.append(dict(id=f'synthetic-{i:02d}',category=cat,capture=name,expected=expected,question=q,prefix=prefix,status=status,sha256=hashlib.sha256(p.read_bytes()).hexdigest()))
    for i in range(3):
        def flag(prefix='CTF'):return (prefix+'{'+''.join(rng.choice('abcdefghijklmnopqrstuvwxyz0123456789') for _ in range(18))+'}').encode()
        for cat,fn in [('plain',lambda x:x),('base64',base64.b64encode),('base32',base64.b32encode),('hex',lambda x:x.hex().encode()),('binary',lambda x:''.join(f'{v:08b}' for v in x).encode()),('rot13',lambda x:codecs.encode(x.decode(),'rot_13').encode()),('reverse',lambda x:x[::-1]),('nested',lambda x:base64.b64encode(x.hex().encode())),('gzip',gzip.compress)]:
            f=flag();record(cat,[packet(fn(f))],[f.decode()],ng=i==2)
        f=flag();z=io.BytesIO()
        with zipfile.ZipFile(z,'w',zipfile.ZIP_DEFLATED) as a:a.writestr('note.txt',f)
        record('zip',[packet(z.getvalue(),6)],[f.decode()])
        f=flag();half=len(f)//2;record('tcp_reorder',[packet(f[half:],6,seq=100+half),packet(f[:half],6,seq=100),packet(f[:half],6,seq=100)],[f.decode()])
        f=flag();record('icmp_sequence',[packet(f[j:j+4],1,seq=j//4,ident=22) for j in range(0,len(f),4)][::-1],[f.decode()])
        f=flag();record('dns_chunks',[packet(dns(base64.b32encode(f)[j:j+10].rstrip(b'=')+b'.lab.example'),17,dport=53) for j in range(0,len(base64.b32encode(f)),10)],[f.decode()])
        if i==0:record('question',[packet(dns(b'vault.example'),17,dport=53)],['vault.example'],'Which domain was queried?')
        elif i==1:record('question',[packet(b'GET /evidence.zip HTTP/1.1\r\nHost: lab.example\r\n\r\n',6)],['evidence.zip'],'What file was downloaded?')
        else:record('question',[packet(b'hi'),packet(b'bye',src='192.0.2.3')],['3'],'How many unique hosts?')
        if i==0:record('negative',[packet(b'ordinary noise')],[],status='not_found')
        elif i==1:record('negative',[packet(b'CTF{never',6,seq=100),packet(b'join}',6,seq=300)],[],status='not_found')
        else:record('negative',[packet(b'normal')],[],'What is the encryption key?',status='unsupported')
    (root/'manifest.json').write_text(json.dumps(cases,indent=2)+'\n');print(f'{len(cases)} fixtures')
if __name__=='__main__':
    p=argparse.ArgumentParser();p.add_argument('directory',type=Path);generate(p.parse_args().directory)
