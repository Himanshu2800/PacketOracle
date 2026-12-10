"""Single-user, loopback-only console; no cloud calls, shell or remote access."""
import asyncio, importlib.util, json, os, re, secrets, shutil, signal, subprocess, sys, tempfile, threading, time
from pathlib import Path
from contextvars import ContextVar
from urllib.parse import urlsplit
import hashlib, hmac
from typing import Literal
from fastapi import FastAPI, HTTPException, Request
from fastapi.responses import FileResponse, HTMLResponse, StreamingResponse
from pydantic import BaseModel, Field, ValidationError
from core.threat_detector import DetectionConfig
from live.interfaces import capture_interfaces

BASE=Path(__file__).resolve().parent.parent
STATIC=Path(__file__).resolve().parent/'static'
LIMIT=128*1024**2
MAX_CASES=12
MAX_ACTIVE=2
TOKEN=secrets.token_urlsafe(32)
STORE=tempfile.TemporaryDirectory(prefix='packetoracle-console-')
CASES={}; LOCK=threading.RLock()
PUBLIC_ORIGIN=os.environ.get('PACKETORACLE_PUBLIC_ORIGIN','').rstrip('/')
PUBLIC=bool(PUBLIC_ORIGIN)
ORIGIN=urlsplit(PUBLIC_ORIGIN)
if PUBLIC and (sys.platform!='linux' or not ORIGIN.hostname or ORIGIN.username or ORIGIN.password or ORIGIN.path or ORIGIN.query or ORIGIN.fragment or (ORIGIN.scheme!='https' and not (ORIGIN.scheme=='http' and ORIGIN.hostname=='127.0.0.1'))):
    raise RuntimeError('Public mode requires Linux and an HTTPS origin (loopback HTTP for development only)')
COOKIE='__Host-packetoracle' if ORIGIN.scheme=='https' else 'packetoracle_dev'
SECRET=secrets.token_bytes(32)
OWNER=ContextVar('case_owner',default=None)
TTL=900
SESSION_TTL=3600
CREATION_RATES={}
def session_token():
    value=f'{int(time.time())}.{secrets.token_urlsafe(32)}'
    return value+'.'+hmac.new(SECRET,value.encode(),hashlib.sha256).hexdigest()

def valid_session(value):
    if not re.fullmatch(r'[0-9]{1,12}\.[A-Za-z0-9_-]{43}\.[0-9a-f]{64}',value or ''):
        return False
    stamp,_,signature=value.split('.')
    if not 0<=time.time()-int(stamp)<SESSION_TTL:return False
    return secrets.compare_digest(signature,hmac.new(SECRET,value.rsplit('.',1)[0].encode(),hashlib.sha256).hexdigest())

def expire_cases():
    with LOCK:
        for cid,c in list(CASES.items()):
            if c['status'] not in ('running','stopping') and not c['uploading'] and c.get('expires',float('inf'))<=time.monotonic():
                shutil.rmtree(c['root'],ignore_errors=True);del CASES[cid]

async def sweep():
    while True:
        await asyncio.sleep(15)
        await asyncio.to_thread(expire_cases)


app=FastAPI(title='PacketOracle Local Console',docs_url=None,redoc_url=None,openapi_url=None)

class Options(BaseModel):
    mode:Literal['ctf','dfir','live']
    question:str=Field(default='',max_length=1000)
    prefix:str=Field(default='',max_length=40)
    artifacts:bool=True
    stego:bool=True
    tls:bool=False
    sessions:bool=True
    geoip:bool=False
    parser:Literal['auto','native','scapy']='auto'
    intel:bool=False
    config:dict=Field(default_factory=dict)
    replay:bool=True
    interface:str=Field(default='',max_length=128)
    window:int=Field(default=10,ge=1,le=300)
    duration:int=Field(default=60,ge=1,le=3600)
    authorized:bool=False

@app.middleware('http')
async def local_only(request:Request,call_next):
    host=request.headers.get('host','')
    if PUBLIC:
        if host.lower()!=ORIGIN.netloc.lower():return HTMLResponse('Invalid host',403)
        origin=request.headers.get('origin')
        if origin and origin!=PUBLIC_ORIGIN:return HTMLResponse('Cross-origin request rejected',403)
        session=request.cookies.get(COOKIE,'')
        if request.url.path.startswith('/api/'):
            if not valid_session(session) or not secrets.compare_digest(request.headers.get('x-console-token','').encode(),session.encode()):
                return HTMLResponse('Anonymous session required; reload the page',403)
            if request.method=='POST' and request.url.path.endswith('/start'):
                length=request.headers.get('content-length','')
                if not length.isdecimal() or len(length)>8 or int(length)>16384:return HTMLResponse('Options body exceeds limit or has no length',413)
            if request.method=='POST' and request.url.path=='/api/cases':
                ip=request.client.host if request.client else 'unknown'
                now=time.monotonic()
                with LOCK:
                    for k,(_,until) in list(CREATION_RATES.items()):
                        if until<=now:del CREATION_RATES[k]
                    count,until=CREATION_RATES.get(ip,(0,now+60))
                    if count>=6 or (ip not in CREATION_RATES and len(CREATION_RATES)>=2048):
                        return HTMLResponse('Case creation rate limited',429)
                    CREATION_RATES[ip]=(count+1,until)
        owner=OWNER.set(session if valid_session(session) else None)
        try:response=await call_next(request)
        finally:OWNER.reset(owner)
        response.headers.update({'Cache-Control':'no-store','X-Content-Type-Options':'nosniff','Referrer-Policy':'no-referrer',
                                 'Content-Security-Policy':"default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self' data:; connect-src 'self'; base-uri 'none'; frame-ancestors 'none'; form-action 'none'"})
        return response
    if not re.fullmatch(r'(?:localhost|127\.0\.0\.1|\[::1\])(?::\d{1,5})?',host,re.I):
        return HTMLResponse('Loopback access only',403)
    origin=request.headers.get('origin')
    if origin and origin not in ('http://'+host,'https://'+host):return HTMLResponse('Cross-origin request rejected',403)
    if request.url.path.startswith('/api/') and not secrets.compare_digest(request.headers.get('x-console-token',''),TOKEN):
        return HTMLResponse('Local console token required',403)
    response=await call_next(request)
    response.headers.update({'Cache-Control':'no-store','X-Content-Type-Options':'nosniff','Referrer-Policy':'no-referrer',
                             'Content-Security-Policy':"default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self' data:; connect-src 'self'; base-uri 'none'; frame-ancestors 'none'; form-action 'self'"})
    return response

@app.get('/')
def home(request:Request):
    page=(STATIC/'index.html').read_text(encoding='utf-8')
    if not PUBLIC:return HTMLResponse(page.replace('__TOKEN__',TOKEN))
    session=request.cookies.get(COOKIE,'')
    if not valid_session(session):session=session_token()
    page=page.replace('__TOKEN__',session).replace('Local-only workspace','Anonymous web workspace').replace('Evidence stays on this machine.','Uploads processed on the server; results expire after 15 minutes. Download what you need.').replace('PACKETORACLE // LOCAL INVESTIGATION TOOL','PACKETORACLE // ANONYMOUS PCAP ANALYSIS').replace('<button class="nav" data-mode="live">','<button hidden class="nav" data-mode="live">').replace('or select an authorized live interface','to begin')
    response=HTMLResponse(page)
    response.set_cookie(COOKIE,session,max_age=SESSION_TTL,secure=ORIGIN.scheme=='https',httponly=True,samesite='strict',path='/')
    return response
@app.get('/app.js')
def js():return FileResponse(STATIC/'app.js',media_type='text/javascript; charset=utf-8')
@app.get('/style.css')
def css():return FileResponse(STATIC/'style.css',media_type='text/css; charset=utf-8')


def capabilities():
    if PUBLIC:
        return {'public':True,'scapy':False,'geoip2':False,'pillow':importlib.util.find_spec('PIL') is not None,'tshark':False,
                'interfaces':[],'interface_details':[],'interface_error':'Public edition supports offline analysis only.',
                'max_upload_mib':128,'max_cases':2,'max_active':1,'retention_seconds':TTL}
    scapy_available=importlib.util.find_spec('scapy') is not None
    adapters, error=capture_interfaces() if scapy_available else ([], 'Scapy is unavailable; install Scapy and Npcap/libpcap for physical capture.')
    return {'scapy':scapy_available,'geoip2':importlib.util.find_spec('geoip2') is not None,
            'pillow':importlib.util.find_spec('PIL') is not None,'tshark':shutil.which('tshark') is not None,
            'interfaces':[x['id'] for x in adapters], 'interface_details':adapters, 'interface_error':error,
            'max_upload_mib':128,'max_cases':MAX_CASES,'max_active':MAX_ACTIVE}

@app.get('/api/capabilities')
def caps():return capabilities()


def get(cid):
    with LOCK:
        if cid not in CASES or (PUBLIC and CASES[cid].get('owner')!=OWNER.get()):raise HTTPException(404,'Case not found')
        return CASES[cid]

def terminate(c,grace=False):
    p=c.get('process')
    if p and p.poll() is None:
        try:
            if os.name=='posix':os.killpg(p.pid,signal.SIGINT if grace else signal.SIGKILL)
            elif grace:p.terminate()
            else:p.kill()
        except ProcessLookupError:pass

def public(c):
    return {**{k:c[k] for k in ('id','name','mode','status','created','error','has_capture','has_tls','has_intel')},
            'live_source': c.get('live_source')}

@app.get('/api/cases')
def cases():
    with LOCK:return [public(c) for c in reversed(list(CASES.values())) if not PUBLIC or c.get('owner')==OWNER.get()]

@app.post('/api/cases')
def create():
    with LOCK:
        if len(CASES)>=MAX_CASES:raise HTTPException(409,'Case limit reached; delete an inactive case')
        if PUBLIC and sum(c.get('owner')==OWNER.get() for c in CASES.values())>=2:raise HTTPException(429,'Two cases per session; delete an existing case')
        cid=secrets.token_hex(12);root=Path(STORE.name)/cid;root.mkdir(mode=0o700)
        c=dict(id=cid,root=root,name='Untitled investigation',mode=None,status='draft',created=time.time(),error=None,
               has_capture=False,has_tls=False,has_intel=False,uploading=False)
        if PUBLIC:c.update(owner=OWNER.get(),expires=time.monotonic()+TTL)
        CASES[cid]=c
        return public(c)

async def upload(c,request,kind):
    if PUBLIC and kind=='tls':raise HTTPException(400,'TLS key uploads are local-only')
    filename={'capture':'capture.pcap','tls':'tls.keylog','intel':'intel.json'}[kind]; maximum=LIMIT if kind=='capture' else 2*1024**2 if PUBLIC else 4*1024**2
    with LOCK:
        if c['status']!='draft' or c['uploading']:raise HTTPException(409,'Case is busy or already started')
        c['uploading']=True
    tmp=c['root']/(filename+'.part');total=0
    try:
        length=request.headers.get('content-length')
        if length and (not length.isdecimal() or len(length)>12 or int(length)>maximum):raise HTTPException(413,'Upload too large or invalid length')
        with tmp.open('wb') as f:
            chunks=request.stream().__aiter__()
            deadline=time.monotonic()+60
            while True:
                try:chunk=await asyncio.wait_for(chunks.__anext__(),timeout=max(0.01,deadline-time.monotonic())) if PUBLIC else await chunks.__anext__()
                except StopAsyncIteration:break
                except asyncio.TimeoutError:raise HTTPException(408,'Upload time limit exceeded') from None
                if PUBLIC and time.monotonic()>deadline:raise HTTPException(408,'Upload time limit exceeded')
                total+=len(chunk)
                if total>maximum:raise HTTPException(413,'Upload too large')
                f.write(chunk)
        if not total:raise HTTPException(400,'Empty upload')
        if kind=='capture':
            with tmp.open('rb') as f:magic=f.read(4)
            if magic not in (b'\xd4\xc3\xb2\xa1',b'\xa1\xb2\xc3\xd4',b'\x4d\x3c\xb2\xa1',b'\xa1\xb2\x3c\x4d',b'\x0a\x0d\x0d\x0a'):raise HTTPException(400,'Not a supported PCAP/PCAPNG file')
        elif kind=='intel':
            from core.intel import Intel
            try:Intel.load(tmp)
            except (ValueError,TypeError,KeyError) as e:raise HTTPException(400,'Invalid IOC feed: '+str(e)) from None
        os.replace(tmp,c['root']/filename)
        with LOCK:
            c['has_'+kind]=True
            if PUBLIC:c['expires']=time.monotonic()+TTL
            if kind=='capture':c['name']=request.query_params.get('name','capture.pcap')[:200]
        return public(c)
    finally:
        tmp.unlink(missing_ok=True)
        with LOCK:c['uploading']=False

@app.put('/api/cases/{cid}/upload/{kind}')
async def put(cid:str,kind:Literal['capture','tls','intel'],request:Request):return await upload(get(cid),request,kind)


def storage_size(root):
    total=0
    for path in root.rglob('*'):
        try:
            if path.is_file():total+=path.stat().st_size
        except FileNotFoundError:pass
    return total

def monitor(c,timeout):
    p=c['process']; deadline=time.monotonic()+timeout
    try:
        while p.poll() is None:
            if time.monotonic()>deadline:
                c['error']='Worker time limit exceeded';terminate(c);break
            if storage_size(c['root'])>256*1024**2:
                c['error']='Case storage limit exceeded';terminate(c);break
            time.sleep(.25)
        code=p.wait()
        if PUBLIC:
            for name in ('capture.pcap','intel.json','tls.keylog','config.json','options.json'):
                (c['root']/name).unlink(missing_ok=True)
        with LOCK:
            if PUBLIC:c['expires']=time.monotonic()+TTL
            if c['status']=='stopping':c['status']='stopped'
            elif code==0 and not c['error']:c['status']='complete'
            else:
                c['status']='failed'
                if not c['error']:
                    if PUBLIC:c['error']='Analysis failed or exceeded resource limits; try a smaller or supported capture'
                    else:
                        err=c['root']/'worker.log'
                        with err.open('rb') as f:
                            f.seek(max(0,err.stat().st_size-4096));c['error']=f.read().decode('utf8','replace').strip() or f'Worker exited {code}'
    except Exception as e:
        terminate(c)
        if PUBLIC:
            try:p.wait(timeout=5)
            except subprocess.TimeoutExpired:pass
            for name in ('capture.pcap','intel.json','tls.keylog','config.json','options.json'):
                (c['root']/name).unlink(missing_ok=True)
        with LOCK:
            c['status']='failed';c['error']='Analysis worker failed' if PUBLIC else str(e)
            if PUBLIC:c['expires']=time.monotonic()+TTL
    finally:
        # TLS session secrets need not remain on disk after the worker exits.
        (c['root']/'tls.keylog').unlink(missing_ok=True)

@app.post('/api/cases/{cid}/start')
def start(cid:str,opts:Options):
    c=get(cid); data=opts.model_dump() if hasattr(opts,'model_dump') else opts.dict(); cap=capabilities()
    with LOCK:
        if c['status']!='draft' or c['uploading']:raise HTTPException(409,'Case already started or uploading')
        if PUBLIC:
            if opts.mode not in ('dfir','ctf') or opts.tls or opts.geoip or opts.parser=='scapy':raise HTTPException(400,'Public edition supports bounded offline DFIR/CTF only')
            if any(x.get('owner')==OWNER.get() and x['status'] in ('running','stopping') for x in CASES.values()):raise HTTPException(429,'One active worker per session')
        if sum(x['status'] in ('running','stopping') for x in CASES.values())>=MAX_ACTIVE:raise HTTPException(409,'Concurrent worker limit reached')
        if (opts.mode!='live' or opts.replay) and not c['has_capture']:raise HTTPException(400,'Upload a capture first')
        if opts.tls and (not c['has_tls'] or not cap['tshark']):raise HTTPException(400,'TLS analysis requires uploaded key log and TShark')
        if opts.intel and not c['has_intel']:raise HTTPException(400,'Upload an IOC feed first')
        if opts.geoip and not cap['geoip2']:raise HTTPException(400,'GeoIP dependency unavailable')
        if opts.prefix and not re.fullmatch(r'[A-Za-z0-9_\-]{1,40}',opts.prefix):raise HTTPException(400,'Invalid flag prefix')
        if opts.parser=='auto':data['parser']='scapy' if cap['scapy'] else 'native'
        if opts.mode=='dfir' and data['parser']=='scapy' and not cap['scapy']:raise HTTPException(400,'Scapy unavailable; select native parser')
        if opts.mode=='live' and not opts.replay:
            if not opts.authorized:raise HTTPException(400,'Confirm authorization to monitor this interface')
            if not cap['scapy']:raise HTTPException(400,'Live capture requires Scapy; use replay')
            if opts.interface not in cap['interfaces']:raise HTTPException(400,'Unknown capture interface; refresh the adapter list and select a Scapy adapter')
        try:DetectionConfig(**opts.config)
        except (TypeError,ValueError) as e:raise HTTPException(400,str(e)) from None
        if opts.config:(c['root']/'config.json').write_text(json.dumps(opts.config), encoding='utf-8')
        data['capture_name'] = c['name']
        (c['root']/'options.json').write_text(json.dumps(data), encoding='utf-8');c['mode']=opts.mode;c['status']='running'
        if opts.mode=='live':
            c['live_source']='replay' if opts.replay else 'interface'
            if not opts.replay:c['name']='Live - '+next(x['label'] for x in cap['interface_details'] if x['id']==opts.interface)
        try:
            with (c['root']/'worker.log').open('wb') as log:
                env={'PATH':os.defpath,'HOME':str(c['root']),'LANG':'C.UTF-8','PYTHONDONTWRITEBYTECODE':'1','PYTHONUTF8':'1','PYTHONIOENCODING':'utf-8'} if PUBLIC else {**os.environ,'PYTHONUTF8':'1','PYTHONIOENCODING':'utf-8'}
                module='console.public_worker' if PUBLIC else 'console.worker'
                c['process']=subprocess.Popen([sys.executable,'-m',module,str(c['root'])],cwd=BASE,env=env,stdin=subprocess.DEVNULL,stdout=log,stderr=log,start_new_session=os.name=='posix')
        except OSError as e:c['status']='failed';c['error']=str(e);raise HTTPException(500,'Could not start worker') from None
        threading.Thread(target=monitor,args=(c,120 if PUBLIC else opts.duration+60 if opts.mode=='live' and not opts.replay else 240),daemon=True).start()
        return public(c)

@app.post('/api/cases/{cid}/stop')
def stop(cid:str):
    c=get(cid)
    with LOCK:
        if c['status']!='running':raise HTTPException(409,'Case is not running')
        c['status']='stopping';terminate(c,grace=c['mode']=='live')
        def force():
            time.sleep(5)
            with LOCK:
                if c['status']=='stopping':terminate(c)
        threading.Thread(target=force,daemon=True).start()
        return public(c)

@app.delete('/api/cases/{cid}')
def delete(cid:str):
    c=get(cid)
    with LOCK:
        if c['status'] in ('running','stopping') or c['uploading']:raise HTTPException(409,'Stop worker or finish upload first')
        shutil.rmtree(c['root']);del CASES[cid]
        return {'deleted':True}


def read_json(path):
    if not path.exists():return None
    if path.stat().st_size>32*1024**2:raise HTTPException(413,'Report too large for console')
    return json.loads(path.read_text(encoding='utf-8'))

def live_view(path):
    from collections import deque,Counter
    windows=deque(maxlen=100);alerts=deque(maxlen=500);totals=Counter();rules=Counter()
    if path.exists():
        with path.open('rb') as f:
            for line in f:
                if not line.endswith(b'\n'):break
                try:r=json.loads(line)
                except ValueError:continue
                stats=r['stats'];summary=r['summary'];totals.update(windows=1,packets=stats['parsed'],skipped=stats['unparsed'],drops=stats['application_drops'],alerts=summary['total_events'],flows=summary['total_flows']);rules.update(summary.get('all_rule_counts',summary['behavior_counts']))
                windows.append({k:r[k] for k in ('window','start','end','complete','summary','stats')})
                for a in r['alerts']:alerts.append(dict(a,window=r['window']))
    return {'windows':list(windows),'alerts':list(alerts),'totals':dict(totals),'rules':dict(rules),'note':'Recent 100 windows and 500 alerts shown; download the full NDJSON log. Application drops are not kernel drop counts.'}

@app.get('/api/cases/{cid}')
def detail(cid:str):
    c=get(cid);root=c['root']; result=public(c)
    if c['mode']=='live':result['live']=live_view(root/'live.ndjson')
    elif c['status']=='complete':
        result['report']=read_json(root/'report.json');result['preview']=read_json(root/'preview.json')
    return result

@app.get('/api/cases/{cid}/download/{kind}')
def download(cid:str,kind:Literal['report','live','preview']):
    c=get(cid);name={'report':'report.json','live':'live.ndjson','preview':'preview.json'}[kind];p=c['root']/name
    if c['status'] not in ('complete','stopped','failed') or not p.is_file():raise HTTPException(404,'Download not available')
    return FileResponse(p,filename=name,media_type='application/octet-stream')

@app.get('/api/cases/{cid}/export/{format}')
def export_siem(cid:str,format:Literal['ecs','elastic-bulk','wazuh','sentinel']):
    c=get(cid)
    if c['status']!='complete' or c['mode']!='dfir':raise HTTPException(409,'Completed DFIR report required')
    report=read_json(c['root']/'report.json')
    from tools.export_siem import serialize
    def stream():
        for row in serialize(report,format):yield json.dumps(row,allow_nan=False)+'\n'
    return StreamingResponse(stream(),media_type='application/x-ndjson',headers={'Content-Disposition':f'attachment; filename="{format}.ndjson"'})

@app.get('/api/cases/{cid}/artifacts/{name}')
def artifact(cid:str,name:str):
    c=get(cid)
    if not re.fullmatch(r'[0-9a-f]{64}\.(?:zip|pdf|png|jpg|gz|bin)',name):raise HTTPException(404,'Artifact not found')
    path=c['root']/'artifacts'/name
    if c['status']!='complete' or not path.is_file():raise HTTPException(404,'Artifact not found')
    return FileResponse(path,filename=name,media_type='application/octet-stream')

@app.on_event('startup')
async def startup():
    if PUBLIC:app.state.sweeper=asyncio.create_task(sweep())

@app.on_event('shutdown')
async def shutdown():
    if PUBLIC and hasattr(app.state,'sweeper'):app.state.sweeper.cancel()
    with LOCK:
        for c in CASES.values():terminate(c)
        for c in CASES.values():
            p=c.get('process')
            if p:
                try:p.wait(timeout=5)
                except subprocess.TimeoutExpired:pass
        CASES.clear();STORE.cleanup()
