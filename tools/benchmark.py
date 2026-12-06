"""Capture-level multi-label validation and in-process synthetic flow benchmark."""
import argparse
import json
import subprocess
import sys
import tempfile
import time
import tracemalloc
from pathlib import Path
from core.flow_manager import build_flows
from core.feature_engine import extract_flow_features
from core.threat_detector import analyze_behaviors, detect_cross_flow_patterns, RULES
from core.evidence import atomic_json


def score(cases):
    scores={}; total=[0,0,0,0]
    for rule in sorted(RULES):
        tp=fp=fn=tn=0
        for expected,predicted in cases:
            a,b=rule in expected,rule in predicted
            tp+=a and b;fp+=not a and b;fn+=a and not b;tn+=not a and not b
        counts=[tp,fp,fn,tn];total=[a+b for a,b in zip(total,counts)]
        scores[rule]=metrics(*counts)
    return {'per_rule':scores,'micro':metrics(*total),'exact_capture_match_rate':sum(a==b for a,b in cases)/len(cases) if cases else None}


def metrics(tp,fp,fn,tn):
    ratio=lambda n,d:n/d if d else None
    return dict(tp=tp,fp=fp,fn=fn,tn=tn,precision=ratio(tp,tp+fp),recall=ratio(tp,tp+fn),
                f1=ratio(2*tp,2*tp+fp+fn),false_positive_rate=ratio(fp,fp+tn))


def validate(manifest):
    raw=json.loads(manifest.read_text(encoding='utf-8'))
    if not isinstance(raw,list) or not raw:raise ValueError('Manifest must contain at least one capture')
    cases=[]; details=[]; seen=set()
    with tempfile.TemporaryDirectory() as tmp:
        for i,entry in enumerate(raw):
            path=(manifest.parent/entry['pcap']).resolve()
            if path in seen:raise ValueError('Duplicate capture path in manifest')
            seen.add(path)
            labels=entry['labels']
            if not isinstance(labels,list) or not all(isinstance(x,str) and x in RULES for x in labels):raise ValueError('Unknown/invalid label')
            expected=set(labels); out=Path(tmp)/f'{i}.json'
            t=time.perf_counter()
            result=subprocess.run([sys.executable,str(Path(__file__).resolve().parents[1]/'main.py'),str(path),'--no-geoip','-o',str(out)],capture_output=True,text=True)
            elapsed=time.perf_counter()-t
            if result.returncode:raise RuntimeError(f'Analysis failed for {path.name}: {result.stderr.strip()}')
            report=json.loads(out.read_text()); predicted=set(report['summary']['all_rule_counts']); cases.append((expected,predicted))
            n=report['capture_stats']['packets_seen']
            details.append({'capture':path.name,'sha256':report['evidence']['sha256'],'expected':sorted(expected),'predicted':sorted(predicted),'packets':n,'elapsed_seconds':elapsed,'packets_per_second':n/elapsed})
    return {'mode':'capture_level_multilabel','captures':details,'metrics':score(cases),'note':'Labels must be exhaustive per capture. Not flow-level accuracy; dataset choice and class imbalance affect results.'}


def synthetic(n):
    def packets():
        for i in range(n):
            yield dict(time=i*.013,src='10.0.0.1',dst='192.0.2.44',sport=40000+(i%1000),dport=443,protocol='TCP',length=100,syn=False,dns_length=0)
    tracemalloc.start();t=time.perf_counter()
    flows=build_flows(packets()); out=detect_cross_flow_patterns(analyze_behaviors(extract_flow_features(flows)))
    elapsed=time.perf_counter()-t;_,peak=tracemalloc.get_traced_memory();tracemalloc.stop()
    return {'mode':'synthetic_parsed_packet_pipeline','packets':n,'flows':len(out),'elapsed_seconds':elapsed,'packets_per_second':n/elapsed,'tracemalloc_peak_bytes':peak,'note':'Includes Python flow aggregation and detection with tracemalloc overhead; excludes PCAP parsing, sessions, IOC, GeoIP and disk I/O. Not production throughput.'}


def main():
    p=argparse.ArgumentParser(description=__doc__); g=p.add_mutually_exclusive_group(required=True);g.add_argument('--manifest',type=Path);g.add_argument('--synthetic',type=int);p.add_argument('-o','--output',type=Path,required=True);a=p.parse_args()
    if a.synthetic is not None and not 1<=a.synthetic<=1_000_000:p.error('Synthetic size must be 1..1000000')
    if a.output.exists():p.error('Output already exists')
    data=validate(a.manifest) if a.manifest else synthetic(a.synthetic)
    atomic_json(data,a.output);print(json.dumps(data,indent=2))


if __name__=='__main__':main()
