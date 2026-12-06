"""Evidence-backed CTF triage. Never executes recovered content or queries a network."""
import base64, binascii, codecs, hashlib, io, json, re, zipfile, zlib
from collections import defaultdict, Counter
from pathlib import Path
from urllib.parse import unquote_to_bytes
from .capture import records,parse
from .header_channels import HeaderChannels
from .native_decode import NativeDecoder

FLAG=rb'(?i)(?:picoctf|flag|ctf|htb|thm|hq[0-9]{0,6}|epicctf|academy)\{[^{}\x00-\x1f\x7f]{1,200}\}'
MAX_BLOB=2*1024*1024
MAX_NODES=512

def variants(data):
    """One bounded transform step, including tokenized encodings."""
    if len(data)>MAX_BLOB:return
    if b'%' in data:
        v=unquote_to_bytes(data)
        if v!=data:yield 'URL decode',v
    if b'\x00' in data:
        for enc in ('utf-16-le','utf-16-be'):
            try:yield enc,data.decode(enc).encode('utf-8')
            except UnicodeError:pass
    if data.startswith((b'\x1f\x8b',b'x\x01',b'x\x9c',b'x\xda')):
        try:
            d=zlib.decompressobj(47); v=d.decompress(data,MAX_BLOB+1)
            if d.eof and len(v)<=MAX_BLOB:yield 'decompress',v
        except zlib.error:pass
    if data.startswith(b'PK\x03\x04'):
        try:
            with zipfile.ZipFile(io.BytesIO(data)) as z:
                total=0
                for info in z.infolist()[:32]:
                    if info.is_dir() or info.file_size>MAX_BLOB or info.flag_bits&1:continue
                    total+=info.file_size
                    if total>MAX_BLOB:break
                    with z.open(info) as f:v=f.read(MAX_BLOB+1)
                    if len(v)<=MAX_BLOB:yield 'ZIP member '+info.filename[:150],v
        except (ValueError,OSError,RuntimeError,zipfile.BadZipFile,NotImplementedError):pass
    if data and len(data)<=65536 and all(32<=x<127 or x in (9,10,13) for x in data):
        yield 'reverse',data[::-1]
        yield 'ROT13',codecs.decode(data.decode('ascii'),'rot_13').encode('ascii')
    # Entire compact body and token candidates. Avoid treating arbitrary binary as text.
    for token in list(dict.fromkeys(re.findall(rb'[A-Za-z0-9+/=_-]{8,65536}',data)))[:64]:
        if re.fullmatch(rb'[0-9a-fA-F]+',token) and len(token)%2==0:
            try:yield 'hex decode',bytes.fromhex(token.decode())
            except ValueError:pass
        if re.fullmatch(rb'[01]{16,}',token) and len(token)%8==0:
            yield 'binary decode',bytes(int(token[i:i+8],2) for i in range(0,len(token),8))
        if re.fullmatch(rb'[A-Z2-7]+=*',token):
            try:yield 'Base32 decode',base64.b32decode(token+b'='*((-len(token))%8))
            except (ValueError,binascii.Error):pass
        try:yield 'Base64 decode',base64.b64decode(token+b'='*((-len(token))%4),altchars=b'-_',validate=True)
        except (ValueError,binascii.Error):pass

def scan(data,pattern,depth=3,budget=None):
    pending=[(data,[])]; seen=set(); results=[]
    for _ in range(MAX_NODES):
        if not pending:break
        if budget is not None and (budget[0]<=0 or budget[1]<=0):break
        b,chain=pending.pop(0)
        if len(b)>MAX_BLOB:continue
        digest=hashlib.sha256(b).digest()
        if digest in seen:continue
        seen.add(digest)
        if budget is not None:
            budget[0]-=1;budget[1]-=len(b)
        for m in pattern.finditer(b):
            try: value=m.group().decode('utf-8')
            except UnicodeError:continue
            results.append((value,chain))
        if len(chain)<depth and len(pending)<MAX_NODES:
            queued_bytes=sum(len(v) for v,_ in pending)
            for label,v in variants(b):
                if v and v!=b and len(pending)<MAX_NODES and queued_bytes+len(v)<=8*MAX_BLOB:
                    pending.append((v,chain+[label]));queued_bytes+=len(v)
    return results

def reassemble(items):
    """Directional TCP chunks; gaps never silently joined; overlapping bytes trimmed."""
    if not items:return
    origin=items[0].seq
    def rel(p):return ((p.seq+bool(p.flags&2)-origin+2**31)%2**32)-2**31
    data=bytearray(); frames=[]; end=None
    for p in sorted(items,key=lambda p:(rel(p),p.frame)):
        start=rel(p)
        if end is None or start>end or len(data)+len(p.data)>MAX_BLOB:
            if data:yield bytes(data),frames
            data=bytearray();frames=[];end=start
        skip=max(0,end-start)
        if skip<len(p.data):data.extend(p.data[skip:]);frames.extend(p.frames or (p.frame,));end=start+len(p.data)
    if data:yield bytes(data),frames

def dns_questions(data):
    if len(data)<12:return
    count=int.from_bytes(data[4:6],'big'); i=12
    for _ in range(min(count,32)):
        labels=[]; jumps=set(); pos=i; after=None
        while pos<len(data):
            n=data[pos];pos+=1
            if n==0:
                i=after or pos;break
            if n&0xc0==0xc0 and pos<len(data):
                dest=((n&63)<<8)|data[pos]
                if dest in jumps or len(jumps)>=16:return
                jumps.add(dest);after=after or pos+1;pos=dest;continue
            if n>63 or pos+n>len(data):return
            labels.append(data[pos:pos+n]);pos+=n
        else:return
        if i+4>len(data):return
        i+=4
        if labels:yield labels

def http_messages(data):
    # Handles content-length and bounded complete bodies, not chunked/multipart parsing.
    p=re.compile(rb'(?:^|\r\n)((?:GET|POST|PUT|PATCH|HEAD|DELETE) [^\r\n]+ HTTP/1\.[01]|HTTP/1\.[01] [0-9]{3}[^\r\n]*)\r\n')
    pos=0
    while (m:=p.search(data,pos)):
        stop=data.find(b'\r\n\r\n',m.start(1))
        if stop<0:break
        header=data[m.start(1):stop]; start=stop+4
        length=re.search(rb'(?im)^Content-Length:\s*(\d{1,8})\s*$',header)
        n=int(length.group(1)) if length else 0
        if n>MAX_BLOB or start+n>len(data):break
        yield m.group(1),header,data[start:start+n]
        pos=start+n

def analyze(path,question=None,prefix=None,max_frames=200000,artifact_dir=None,tls_keylog=None,stego=False):
    path=Path(path); pat=re.compile(re.escape(prefix.encode())+rb'\{[^{}\x00-\x1f\x7f]{1,200}\}' if prefix else FLAG)
    found={}; stats=Counter(); hosts=set(); domains={}; requests=[]; packets=[]; blobs=[]; streams=defaultdict(list); icmp=defaultdict(list); dns_parts=defaultdict(list); posts=defaultdict(list); artifacts=[]; warnings=[]; payload_budget=32*1024**2; used=0; budget_hit=False; blob_bytes=0; blob_cap_hit=False
    def add(data,frames,source):
        nonlocal blob_bytes,blob_cap_hit
        if not data:return
        if len(data)<=MAX_BLOB and len(blobs)<4096 and blob_bytes+len(data)<=64*1024**2:
            blobs.append((data,list(frames),source));blob_bytes+=len(data)
        else:blob_cap_hit=True
    def artifact(data,frames,source):
        if not data:return
        sigs=[(b'PK\x03\x04','zip'),(b'%PDF-','pdf'),(b'\x89PNG\r\n\x1a\n','png'),(b'\xff\xd8\xff','jpg'),(b'\x1f\x8b','gz')]
        ext=next((e for s,e in sigs if data.startswith(s)), 'bin')
        digest=hashlib.sha256(data).hexdigest(); name=f'{digest}.{ext}'
        if not any(a['sha256']==digest for a in artifacts):
            artifacts.append(dict(sha256=digest,bytes=len(data),frames=frames,source=source,filename=name))
            if artifact_dir:
                root=Path(artifact_dir);root.mkdir(parents=True,exist_ok=True)
                try:
                    with (root/name).open('xb') as f:f.write(data)
                except FileExistsError: warnings.append('Artifact already exists: '+name)
    from .wireless import Wireless
    wireless=Wireless()
    headers=HeaderChannels(); decoder=NativeDecoder()
    count=0
    before=hashlib.sha256(path.read_bytes()).hexdigest() if path.stat().st_size<=128*1024**2 else None
    if before is None:raise ValueError('Capture exceeds input limit')
    for frame,ts,link,b,context in records(path,max_frames,with_context=True):
        count=frame; headers.observe(frame,link,b); wireless.observe(frame,link,b)
        p=decoder.feed(frame,ts,link,b,context)
        if not p:continue
        stats[p.proto]+=len(p.frames);hosts.update((p.src,p.dst));packets.extend((f,p.src,p.dst,p.proto,p.sport,p.dport) for f in p.frames)
        if not p.data:continue
        if used+len(p.data)>payload_budget:budget_hit=True;continue
        used+=len(p.data);add(p.data,p.frames,'reassembled IP payload' if len(p.frames)>1 else 'packet payload')
        if p.proto=='TCP':streams[(p.src,p.dst,p.sport,p.dport)].append(p)
        if p.proto in ('ICMP','ICMPv6') and p.kind in (8,128):icmp[(p.src,p.dst,p.group)].append(p)
        if p.proto=='UDP' and (p.sport==53 or p.dport==53):
            for labels in dns_questions(p.data):
                name=b'.'.join(labels).decode('ascii','replace');domains.setdefault(name,[]).extend(p.frames)
                add(b'.'.join(labels),p.frames,'DNS name')
                if len(labels)>=3:dns_parts[(p.src,p.dst,tuple(labels[-2:]))].append((labels[0],p.frames))
    if budget_hit:warnings.append('Payload budget exceeded; scan incomplete')
    if len(blobs)>=4096:warnings.append('Candidate blob cap reached; scan incomplete')
    for key,items in streams.items():
        for data,frames in reassemble(items):
            add(data,frames,'TCP stream '+str(key))
            for start,head,body in http_messages(data):
                if start.startswith(b'HTTP/'):
                    artifact(body,frames,'HTTP response body')
                else:
                    method,target,_=start.split(b' ',2); host=re.search(rb'(?im)^Host:\s*([^\r\n]+)',head)
                    target=target.decode('utf8','replace'); requests.append(dict(method=method.decode(),target=target,host=host.group(1).decode('utf8','replace').strip() if host else None,frames=frames))
                    if method==b'POST' and body:posts[key[:2]].append((target,body,frames))
                add(body,frames,'HTTP body')
    for key,items in icmp.items():
        order={}
        for p in items:order.setdefault(p.seq,p)
        ordered=[order[k] for k in sorted(order)];add(b''.join(p.data for p in ordered),[f for p in ordered for f in (p.frames or (p.frame,))],'ICMP echo payload sequence')
    for key,items in dns_parts.items():add(b''.join(v for v,_ in items),[f for _,fs in items for f in fs],'DNS first-label concatenation')
    for key,items in posts.items():
        decoded=[]
        for target,body,frames in sorted(items,key=lambda v:min(v[2])):
            try:raw=base64.b64decode(body.strip(),validate=True)
            except (ValueError,binascii.Error):continue
            decoded.append((target,raw,frames))
        if 1<len(decoded)<=32:
            add(b''.join(v for _,v,_ in decoded),[f for _,_,fs in decoded for f in fs],'ordered Base64 HTTP POST bodies')
            # Explicit challenge convention: handshake/key and payload routes. No key cracking.
            keys=[(v,fs) for t,v,fs in decoded if t.rstrip('/').split('/')[-1] in ('handshake','key') and 0<len(v)<=128]
            payloads=[(v,fs) for t,v,fs in decoded if t.rstrip('/').split('/')[-1] in ('payload','ciphertext')]
            if len(keys)==1 and len(payloads)==1:
                k,kf=keys[0];v,vf=payloads[0];add(bytes(x^k[i%len(k)] for i,x in enumerate(v)),kf+vf,'explicit HTTP key + ciphertext XOR')
    if tls_keylog:
        from .tls import decrypt
        try:
            tls_count=0
            for frame,raw in decrypt(path,tls_keylog):
                add(raw,[frame],'TLS supplied-key TShark field');tls_count+=1
            if not tls_count:warnings.append('TLS adapter returned no application bytes; key/capture support not established')
        except ValueError as exc:warnings.append(str(exc))
    if stego:
        from .stego import extract
        try:import PIL
        except ImportError:warnings.append('Pillow absent; image pixel extraction unavailable')
        images=set()
        for data,frames,source in list(blobs):
            if not data.startswith((b'\x89PNG\r\n\x1a\n',b'\xff\xd8\xff')):continue
            h=hashlib.sha256(data).digest()
            if h in images:continue
            if len(images)>=16:warnings.append('Image steganography limit reached');break
            images.add(h)
            for method,raw in extract(data):add(raw,frames,source+' / '+method)
    decode_budget=[100000,256*1024**2]
    for data,frames,source in blobs:
        if min(decode_budget)<=0:break
        for value,chain in scan(data,pat,budget=decode_budget):
            candidate=dict(value=value,frames=sorted(set(frames)),source=source,transforms=chain)
            if value not in found or (len(chain),len(frames))<(len(found[value]['transforms']),len(found[value]['frames'])):found[value]=candidate
    for candidate in headers.candidates(pat):
        found.setdefault(candidate['value'],candidate)
    if headers.truncated:warnings.append('Fragment header analysis limit reached; scan incomplete')
    if blob_cap_hit or min(decode_budget)<=0:warnings.append('Blob or decode budget exceeded; scan incomplete')
    coverage=decoder.finish()
    for reason,n in coverage['skipped_reasons'].items():
        label='IPV4_FRAGMENT' if reason.startswith('ipv4_fragment') else 'IPV6_FRAGMENT' if reason.startswith('ipv6_fragment') else 'ARP' if reason=='arp' else 'WIFI' if reason.startswith('wifi_') else 'UNPARSED'
        stats[label]+=n
    if stats['IPV4_FRAGMENT'] or stats['IPV6_FRAGMENT']:warnings.append('Some fragment payloads were not reassembled (missing, invalid, conflicting or over budget); IPv4 header-channel evidence is analyzed independently.')
    if stats['UNPARSED']:warnings.append('Some frames were unsupported or truncated; see capture coverage for reasons.')
    if hashlib.sha256(path.read_bytes()).hexdigest()!=before:raise ValueError('Capture changed during analysis')
    report=dict(capture=path.name,sha256=before,frames=count,protocol_counts=dict(stats),capture_coverage=coverage,hosts=sorted(hosts),dns=[dict(name=k,frames=v) for k,v in domains.items()],http_requests=requests,artifacts=artifacts,flags=list(found.values()),warnings=warnings,wireless=wireless.report())
    report['answer']=answer(report,question,packets)
    if warnings:report['answer']['incomplete']=True
    return report

def answer(r,q,packets):
    q=(q or '').lower().strip() or 'find flag'; values=[]; frames=[]; method=''
    flag_requests={'solve','solve it','solve this','solve challenge','solve this challenge','solve the challenge','find the answer','get the answer','what is the answer','what is the solution'}
    if any(w in q for w in ('ssid','bssid','wireless channel','wi-fi channel','wifi channel')):
        field='bssid' if 'bssid' in q else 'channel' if 'channel' in q else 'ssid'
        entries=[x for x in r['wireless']['networks'] if x[field] not in (None,'')]
        values=list(dict.fromkeys(str(x[field]) for x in entries));frames=sorted({f for x in entries for f in x['frames']});method='802.11 beacon/probe-response advertised metadata'
    elif 'flag' in q or q.rstrip('?.!') in flag_requests:
        values=[f['value'] for f in r['flags']];frames=sorted({i for f in r['flags'] for i in f['frames']});method='flag pattern, bounded decoding, IP reconstruction and fragment header analysis'
    elif ('how many' in q or 'count' in q or 'number of' in q) and ('host' in q or 'ip address' in q):values=[str(len(r['hosts']))];frames=[p[0] for p in packets];method='unique parsed IP endpoints'
    elif ('how many' in q or 'count' in q or 'number of' in q) and ('packet' in q or 'frame' in q):values=[str(r['frames'])];method='capture record count'
    elif 'domain' in q or 'dns name' in q:values=[d['name'] for d in r['dns']];frames=sorted({i for d in r['dns'] for i in d['frames']});method='DNS question parsing'
    elif 'file' in q and ('download' in q or 'transfer' in q or 'request' in q):
        values=list(dict.fromkeys(x['target'].split('?',1)[0].rsplit('/',1)[-1] for x in r['http_requests'] if x['method']=='GET' and '.' in x['target'].rsplit('/',1)[-1]));frames=sorted({i for x in r['http_requests'] for i in x['frames']});method='HTTP GET target (not proof of completed transfer)'
    elif 'http' in q and ('path' in q or 'url' in q or 'request' in q):values=list(dict.fromkeys(x['target'] for x in r['http_requests']));frames=sorted({i for x in r['http_requests'] for i in x['frames']});method='HTTP request line'
    elif 'protocol' in q and 'most' in q:
        c={k:v for k,v in r['protocol_counts'].items() if k not in ('UNPARSED','OTHER','IPV4_FRAGMENT','IPV6_FRAGMENT','ARP','WIFI')}
        if c:values=[k for k,v in c.items() if v==max(c.values())];method='parsed protocol counts'
    elif 'port scan' in q:
        by=defaultdict(set); ev=defaultdict(list)
        for f,s,d,p,sp,dp in packets:
            if p=='TCP':by[s].add((d,dp));ev[s].append(f)
        values=[s for s,x in by.items() if len(x)>=15];frames=sorted({f for s in values for f in ev[s]});method='candidate source contacted >=15 destination pairs (not proof of scanning)'
    else:return dict(status='unsupported',values=[],frames=[],method='Question is outside supported templates. Recovered flags are listed separately.')
    return dict(status='candidate' if len(values)==1 else 'ambiguous' if values else 'not_found',values=values,frames=frames[:10000],method=method)
