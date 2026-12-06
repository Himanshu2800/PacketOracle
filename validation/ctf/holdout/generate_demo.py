import base64,codecs,hashlib,json,random,secrets,sys
from pathlib import Path
from ctf.holdout import engine_hash
from ctf.generate_fixtures import pcap,packet,dns
sys.path.insert(0,'tests')
from test_selected_extensions import wifi_pcap,beacon,image_flag
root=Path('validation/ctf/holdout');seed=secrets.randbits(64);rng=random.Random(seed);cases=[];truth={};frozen=engine_hash()
def f():return ('CTF{'+''.join(rng.choice('abcdefghijklmnopqrstuvwxyz0123456789') for _ in range(24))+'}').encode()
def add(name,frames,expected,status='candidate',question='find flag',wifi=False,stego=False,required=None):
    p=root/(name+'.pcap');(wifi_pcap if wifi else pcap)(p,frames);h=hashlib.sha256(p.read_bytes()).hexdigest();cases.append(dict(id=name,capture=p.name,sha256=h,question=question,stego=stego));truth[name]=dict(expected=expected,status=status,sha256=h,required_frames=required or [])
for i in range(4):
    flag=f();a=base64.b64encode(flag);add(f'encoded-{i}',[packet(a,17),packet(b'unrelated')],[flag.decode()],required=[1])
    flag=f();cut=rng.randint(5,len(flag)-5);add(f'reassembly-{i}',[packet(flag[cut:],6,seq=100+cut),packet(flag[:cut],6,seq=100)],[flag.decode()],required=[1,2])
    ssid=f'Lab-{rng.randrange(10000,99999)}';add(f'wifi-{i}',[beacon(ssid.encode(),i+1)],[ssid],question='What is the SSID?',wifi=True,required=[1])
    flag=f();add(f'stego-{i}',[packet(image_flag(flag))],[flag.decode()],stego=True,required=[1])
add('negative',[packet(b'ordinary capture')],[],'not_found')
a,b=f(),f();add('ambiguous',[packet(a),packet(b)],[a.decode(),b.decode()],'ambiguous',required=[1,2])
(root/'unlabeled.json').write_text(json.dumps(cases,indent=2)+'\n');(root/'labels.json').write_text(json.dumps(truth,indent=2)+'\n');(root/'provenance.json').write_text(json.dumps(dict(seed=seed,engine_sha256_before_generation=frozen,classification='developer-generated prospective synthetic split; NOT independent blind holdout'),indent=2)+'\n')
