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
    from ctf.capture import records
    from ctf.engine import dns_questions
    from core.flow_manager import build_flows
    from core.feature_engine import extract_flow_features
    from core.threat_detector import DetectionConfig, analyze_behaviors, detect_cross_flow_patterns
    from core.report_generator import build_report
    from core.sessions import SessionTracker
    from core.intel import Intel
    from core.published_indicators import FEED_VERSION, PUBLISHED_INDICATORS
    from core.behavior_metadata import enrich_record
    cfg=DetectionConfig(**opts.get('config',{}))
    tracker=SessionTracker() if opts['sessions'] else None
    from ctf.native_decode import NativeDecoder
    from core.http_stream import SplitHTTP
    from core.triage_groups import correlate_incidents, cross_domain_post_incidents, group_findings, mark_executable_downloads
    from core.capture_observations import CaptureObservations, cross_domain_post_groups
    from core.ftp_observations import FTPUploads
    from core.network_names import packet_names
    from core.tls_cadence import TLSCadence
    from core.outbound_activity import OutboundActivity, outbound_incidents
    before=fingerprint(path); decoder=NativeDecoder(); http=SplitHTTP()
    observations = CaptureObservations()
    ftp = FTPUploads()
    tls = TLSCadence()
    outbound = OutboundActivity()
    operator_feed_enabled = bool(opts.get('intel'))
    intel = (Intel.load(path.parent / 'intel.json', bundled=PUBLISHED_INDICATORS)
             if operator_feed_enabled else Intel([], bundled=PUBLISHED_INDICATORS))
    def rows():
        for frame,ts,link,data,context in records(path,with_context=True):
            p=decoder.feed(frame,ts,link,data,context)
            if not p:continue
            ts=p.timestamp
            dns=max((len(b'.'.join(x)) for x in dns_questions(p.data)),default=0) if p.proto=='UDP' and p.dport==53 else 0
            r=dict(time=ts,frame=p.frame,src=p.src,dst=p.dst,sport=p.sport if p.proto in ('TCP','UDP') else None,
                   dport=p.dport if p.proto in ('TCP','UDP') else None,protocol=p.proto,length=p.wire_bytes,
                   syn=bool(p.flags&2 and not p.flags&16),dns_length=dns)
            enrich_record(r,p.data,p.flags)
            names = tuple(packet_names(p))
            hit = None
            if p.proto=='TCP':
                server_name = next((name for role, name in names if role == 'tls_sni'), None)
                tls.observe(p, server_name)
                tls.observe_direct(p, server_name)
                hit=http.observe(p)
                observations.observe(p, hit)
                ftp.observe(p)
                if hit:
                    meta,frames,stamp=hit
                    r.update(http_request=meta,frame=frames[0],http_frames=frames,http_time=stamp)
            intel.observe(p, names)
            outbound.observe(p, names, hit)
            if tracker: tracker.observe(dict(r,transport_payload=p.data,tcp_seq=p.seq,tcp_flags=p.flags))
            yield r
    flows=build_flows(rows(),100000)
    stats=decoder.finish(); stats['split_http_headers_recovered']=http.recovered; stats['split_http_buffer_evictions']=http.evicted
    if fingerprint(path)!=before: raise ValueError('Evidence changed during analysis')
    analyzed=detect_cross_flow_patterns(analyze_behaviors(extract_flow_features(flows),cfg),cfg)
    mark_executable_downloads(analyzed, observations.attachments)
    ftp.mark_findings(analyzed)
    tls.mark_findings(analyzed, cfg.beacon_max_cv)
    if not outbound.dns_limited:
        tls.mark_direct_findings(analyzed, outbound.resolved, cfg.beacon_max_cv)
    activity, episodes = outbound.summarize(analyzed, cfg)
    matches=intel.enrich(analyzed)
    report=build_report(analyzed,evidence={**before, 'filename': opts.get('capture_name') or before['filename']},capture_stats=stats,config=asdict(cfg),geo=opts['geoip'],
                        sessions=tracker.report() if tracker else None,intel_matches=matches,intel_enabled=True)
    report['threat_intelligence'].update(operator_feed_enabled=operator_feed_enabled,
        bundled_feed_version=FEED_VERSION, bundled_indicator_count=len(PUBLISHED_INDICATORS))
    report['parser']='native bounded parser'; report['warnings']=[]
    reasons=stats['skipped_reasons']
    unresolved=sum(n for k,n in reasons.items() if '_fragment_' in k)
    if unresolved:report['warnings'].append(f'{unresolved} fragment frames could not be safely reassembled; inspect coverage reasons.')
    if reasons.get('encrypted_esp'):report['warnings'].append('Encrypted ESP traffic observed; plaintext is not available.')
    other=sum(n for k,n in reasons.items() if k not in ('arp','non_ip','wifi_non_ip','encrypted_esp') and '_fragment_' not in k)
    if other:report['warnings'].append(f'{other} frames were unsupported, protected, invalid or truncated; see coverage reasons.')
    if http.evicted:report['warnings'].append('Split HTTP header buffer limit reached; stream coverage may be incomplete.')
    report['coverage_note']='No findings does not prove safety. Native HTTP detection handles complete request headers and bounded contiguous split headers; out-of-order gaps, encrypted traffic, chunked bodies and evasive traffic can be missed. Short-flow correlation uses overlapping start-time windows. Reputation uses the bundled exact-domain snapshot and any supplied feed.'
    if intel and intel.observation_limit_reached:report['warnings'].append('IOC network name tracking reached its evidence limit.')
    if tls.limited:report['warnings'].append('TLS cadence tracking reached its evidence limit.')
    if ftp.limited:report['warnings'].append('FTP transfer tracking reached its evidence limit.')
    report['capture_observations'] = observations.report(cfg)
    report['outbound_activity'] = activity
    report['behavioral_triage'] = cross_domain_post_groups(analyzed)
    report['incidents'] = correlate_incidents(report['timeline']) + outbound_incidents(report['timeline'], episodes, activity['service_contacts'])
    report['incidents'].extend(cross_domain_post_incidents(report['behavioral_triage']))
    report['summary']['total_incidents'] = len(report['incidents'])
    report['triage_groups']=group_findings(report['timeline'])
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
            if dfir(args, capture_name=opts.get('capture_name')):return 1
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
