"""Run manifest-driven exact answer benchmark; expected answers never enter analyzer."""
import argparse,json,time,hashlib
from pathlib import Path
from collections import Counter
from .engine import analyze

def run(manifest):
    manifest=Path(manifest); cases=json.loads(manifest.read_text()); rows=[]
    for c in cases:
        t=time.perf_counter();p=manifest.parent/c['capture']
        try:
            if c.get('sha256') and hashlib.sha256(p.read_bytes()).hexdigest()!=c['sha256']:raise ValueError('Capture hash mismatch')
            r=analyze(p,c.get('question'),c.get('prefix')); a=r['answer']; got=sorted(set(a['values'])); expected=sorted(set(c['expected'])); ok=got==expected and a['status']==c.get('status','candidate') and (not got or bool(a['frames']) or c.get('allow_no_frames',False));row=dict(id=c['id'],category=c['category'],expected=expected,actual=got,status=a['status'],frames=a['frames'],pass_=ok,sha256=r['sha256'],evidence=r['flags'])
        except Exception as e:row=dict(id=c['id'],category=c['category'],pass_=False,error=str(e))
        row['seconds']=round(time.perf_counter()-t,5);rows.append(row)
    counts=Counter(r['category'] for r in rows);passed=Counter(r['category'] for r in rows if r['pass_']);return dict(total=len(rows),passed=sum(r['pass_'] for r in rows),categories={k:{'total':v,'passed':passed[k]} for k,v in counts.items()},cases=rows)

def main():
    p=argparse.ArgumentParser();p.add_argument('manifest');p.add_argument('-o',required=True,type=Path);a=p.parse_args();r=run(a.manifest);a.o.write_text(json.dumps(r,indent=2)+'\n');print(f"{r['passed']}/{r['total']} passed");return int(r['passed']!=r['total'])
if __name__=='__main__':raise SystemExit(main())
