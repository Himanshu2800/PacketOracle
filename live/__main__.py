"""Passive, bounded live NIDS with replay for unprivileged testing. Metadata only."""
import argparse,json,sys,time,signal
from pathlib import Path
from dataclasses import asdict
from core.flow_manager import build_flows
from core.feature_engine import extract_flow_features
from core.threat_detector import DetectionConfig,analyze_behaviors,detect_cross_flow_patterns
from core.report_generator import build_report
from ctf.capture import records,parse
from ctf.engine import dns_questions
from core.http_metadata import request_metadata
from core.behavior_metadata import enrich_record

def record(frame,ts,link,data):
    p=parse(frame,ts,link,data)
    if p is None:return None
    length=0
    if p.proto=='UDP' and p.dport==53:
        length=max((len(b'.'.join(x)) for x in dns_questions(p.data)),default=0)
    row=dict(time=ts,src=p.src,dst=p.dst,sport=p.sport or None,dport=p.dport or None,protocol=p.proto,length=len(data),syn=bool(p.flags&2 and not p.flags&16),dns_length=length)
    enrich_record(row,p.data,p.flags)
    meta=request_metadata(p.data) if p.proto=='TCP' else None
    if meta: row.update(http_request=meta,frame=frame)
    return row

class Windows:
    def __init__(self,seconds,max_packets,max_flows,config):
        if min(seconds,max_packets,max_flows)<=0:raise ValueError('Positive limits required')
        self.seconds=seconds;self.max_packets=max_packets;self.max_flows=max_flows;self.cfg=config;self.reset();self.index=0
    def reset(self):self.rows=[];self.dropped=0;self.skipped=0;self.keys=set()
    def add(self,r):
        if r is None:self.skipped+=1;return
        key=tuple(r[k] for k in ('src','dst','sport','dport','protocol'))
        if len(self.rows)>=self.max_packets or (key not in self.keys and len(self.keys)>=self.max_flows):self.dropped+=1;return
        self.keys.add(key);self.rows.append(r)
    def flush(self,start,end):
        flows=build_flows(self.rows,self.max_flows);analyzed=detect_cross_flow_patterns(analyze_behaviors(extract_flow_features(flows),self.cfg),self.cfg)
        report=build_report(analyzed,capture_stats=dict(parsed=len(self.rows),unparsed=self.skipped,application_drops=self.dropped),config=asdict(self.cfg),geo=False)
        self.index+=1
        result=dict(schema='packetoracle.live.v1',window=self.index,start=start,end=end,complete=self.dropped==0 and self.skipped==0,summary=report['summary'],stats=report['capture_stats'],alerts=report['timeline'])
        self.reset();return result

def replay(path,windows,emit):
    start=None;last=None
    for frame,ts,link,data in records(Path(path)):
        if last is not None and ts<last:raise ValueError('Replay requires monotonic capture timestamps')
        if start is None:start=ts
        if ts>=start+windows.seconds:
            emit(windows.flush(start,start+windows.seconds));start=ts
        windows.add(record(frame,ts,link,data));last=ts
    if start is not None:emit(windows.flush(start,last))

def capture(interface,windows,emit,duration):
    try:from scapy.all import sniff
    except ImportError:raise ValueError('Live capture requires Scapy; replay does not') from None
    from live.interfaces import resolve_capture_interface
    interface=resolve_capture_interface(interface)
    from core.packet_analyzer import iter_parsed
    stop=False;old=signal.getsignal(signal.SIGINT)
    def halt(*_):
        nonlocal stop;stop=True
    signal.signal(signal.SIGINT,halt)
    deadline=time.monotonic()+duration
    try:
        while not stop and time.monotonic()<deadline:
            start=time.time();remaining=min(windows.seconds,max(0,deadline-time.monotonic()))
            def observe(pkt):windows.add(next(iter_parsed([pkt]),None))
            # Non-promiscuous by default; sniff only, no packets transmitted.
            sniff(iface=interface,store=False,promisc=False,timeout=remaining,prn=observe,stop_filter=lambda _:stop)
            emit(windows.flush(start,time.time()))
    finally:signal.signal(signal.SIGINT,old)

def main(argv=None):
    p=argparse.ArgumentParser(description='Passive NIDS; monitor authorized networks only');g=p.add_mutually_exclusive_group(required=True);g.add_argument('--interface');g.add_argument('--replay',type=Path);p.add_argument('--window',type=int,default=30);p.add_argument('--duration',type=int,default=300);p.add_argument('--max-packets',type=int,default=50000);p.add_argument('--max-flows',type=int,default=10000);p.add_argument('--config',type=Path);p.add_argument('-o','--output',type=Path);a=p.parse_args(argv)
    try:
        if not 1<=a.window<=300 or not 1<=a.duration<=86400 or not 1<=a.max_packets<=200000 or not 1<=a.max_flows<=100000:raise ValueError('Limits outside safe range')
        cfg=DetectionConfig(**(json.loads(a.config.read_text()) if a.config else {}));w=Windows(a.window,a.max_packets,a.max_flows,cfg)
        if a.output:
            a.output.parent.mkdir(parents=True,exist_ok=True);out=a.output.open('x',encoding='utf8')
        else:out=sys.stdout
        try:
            def emit(r):out.write(json.dumps(r,allow_nan=False)+'\n');out.flush()
            if a.replay:replay(a.replay,w,emit)
            else:capture(a.interface,w,emit,a.duration)
        finally:
            if out is not sys.stdout:out.close()
        return 0
    except (OSError,ValueError,TypeError) as e:print('Live mode failed:',e,file=sys.stderr);return 1
if __name__=='__main__':raise SystemExit(main())
