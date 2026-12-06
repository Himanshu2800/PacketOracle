"""Local subprocess entry point. Inputs are server-generated paths and validated options."""
import json, math, os, sys
from dataclasses import asdict
from pathlib import Path
from core.evidence import fingerprint, atomic_json


def preview(path, out):
    from ctf.capture import records, parse
    from ctf.wireless import Wireless
    rows=[]; wifi=Wireless()
    try:
        for frame, ts, link, data in records(path):
            if len(rows)>=250: break
            ip=wifi.observe(frame,link,data)
            p=parse(frame,ts,101,ip) if ip else parse(frame,ts,link,data)
            rows.append(dict(frame=frame,time=ts,link=link,length=len(data),source=p.src if p else None,
                             destination=p.dst if p else None,protocol=p.proto if p else 'WIFI' if link in (105,127) else 'UNPARSED',
                             sport=p.sport if p else None,dport=p.dport if p else None,hex=(p.data if p else data)[:64].hex(' ')))
        atomic_json({'rows':rows,'note':'First 250 capture records only; payload preview limited to 64 bytes.'},out)
    except Exception as e:
        atomic_json({'rows':[],'note':f'Preview unavailable: {e}'},out)


def native_dfir(path, out, opts):
    from ctf.capture import records, parse
    from ctf.wireless import Wireless
    from ctf.engine import dns_questions
    from core.flow_manager import build_flows
    from core.feature_engine import extract_flow_features
    from core.threat_detector import DetectionConfig, analyze_behaviors, detect_cross_flow_patterns
    from core.report_generator import build_report
    from core.sessions import SessionTracker
    from core.intel import Intel
    from core.http_metadata import request_metadata
    from core.behavior_metadata import enrich_record
    cfg=DetectionConfig(**opts.get('config',{})); stats=dict(packets_seen=0,packets_parsed=0,packets_skipped=0)
    tracker=SessionTracker() if opts['sessions'] else None
    before=fingerprint(path); wifi=Wireless()
    def rows():
        for frame,ts,link,data in records(path):
            stats['packets_seen']+=1
            ip=wifi.observe(frame,link,data); p=parse(frame,ts,101,ip) if ip else parse(frame,ts,link,data)
            if not p or not math.isfinite(ts) or not -62135596800<=ts<253402300799:
                stats['packets_skipped']+=1; continue
            stats['packets_parsed']+=1
            dns=max((len(b'.'.join(x)) for x in dns_questions(p.data)),default=0) if p.proto=='UDP' and p.dport==53 else 0
            r=dict(time=ts,src=p.src,dst=p.dst,sport=p.sport if p.proto in ('TCP','UDP') else None,
                   dport=p.dport if p.proto in ('TCP','UDP') else None,protocol=p.proto,length=len(data),
                   syn=bool(p.flags&2 and not p.flags&16),dns_length=dns)
            enrich_record(r,p.data,p.flags)
            if p.proto=='TCP':
                meta=request_metadata(p.data)
                if meta:r.update(http_request=meta,frame=frame)
            if tracker: tracker.observe(dict(r,transport_payload=p.data,tcp_seq=p.seq,tcp_flags=p.flags))
            yield r
    flows=build_flows(rows(),100000)
    if fingerprint(path)!=before: raise ValueError('Evidence changed during analysis')
    analyzed=detect_cross_flow_patterns(analyze_behaviors(extract_flow_features(flows),cfg),cfg)
    intel=Intel.load(path.parent/'intel.json') if opts.get('intel') else None
    matches=intel.enrich(analyzed) if intel else []
    report=build_report(analyzed,evidence=before,capture_stats=stats,config=asdict(cfg),geo=opts['geoip'],
                        sessions=tracker.report() if tracker else None,intel_matches=matches,intel_enabled=bool(intel))
    report['parser']='native bounded parser'; report['warnings']=['Native parser supports common IPv6 extension headers, but does not reassemble fragmented IP datagrams or decrypt ESP.']
    atomic_json(report,out)


def main():
    root=Path(sys.argv[1]).resolve(); opts=json.loads((root/'options.json').read_text(encoding='utf-8')); mode=opts['mode']; path=root/'capture.pcap'; out=root/'report.json'
    if os.name=='posix':
        import resource
        # Bound single output files; worker is still not a security sandbox.
        resource.setrlimit(resource.RLIMIT_FSIZE,(32*1024**2,32*1024**2))
    if mode=='ctf':
        from ctf.engine import analyze
        result=analyze(path,opts['question'],opts['prefix'],artifact_dir=root/'artifacts' if opts['artifacts'] else None,
                       tls_keylog=root/'tls.keylog' if opts['tls'] else None,stego=opts['stego'])
        atomic_json(result,out); preview(path,root/'preview.json')
    elif mode=='dfir':
        if opts['parser']=='native':native_dfir(path,out,opts)
        else:
            from main import main as dfir
            args=[str(path),'-o',str(out),'--max-packets','200000','--max-file-mib','128']
            if not opts['geoip']:args+=['--no-geoip']
            if opts['sessions']:args+=['--sessions']
            if opts['intel']:args+=['--intel',str(root/'intel.json')]
            if opts.get('config'):args+=['--config',str(root/'config.json')]
            if dfir(args):return 1
        preview(path,root/'preview.json')
    elif mode=='live':
        from live.__main__ import main as live
        args=['--window',str(opts['window']),'--duration',str(opts['duration']),'-o',str(root/'live.ndjson')]
        args+=['--replay',str(path)] if opts['replay'] else ['--interface',opts['interface']]
        if opts.get('config'):args+=['--config',str(root/'config.json')]
        return live(args)
    return 0

if __name__=='__main__':
    try:raise SystemExit(main())
    except Exception as e:
        print(f'{type(e).__name__}: {e}',file=sys.stderr);raise SystemExit(1)
