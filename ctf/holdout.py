"""Two-stage evaluation: predict without labels, then grade against sealed ground truth."""
import argparse,hashlib,json,sys,time
from pathlib import Path
from .engine import analyze

def digest(p):
    h=hashlib.sha256()
    with Path(p).open('rb') as f:
        for b in iter(lambda:f.read(1024*1024),b''):h.update(b)
    return h.hexdigest()
def engine_hash():
    root=Path(__file__).resolve().parent
    h=hashlib.sha256()
    for p in sorted(root.glob('*.py')):
        h.update(p.name.encode()+b'\0'+p.read_bytes())
    return h.hexdigest()
def write_new(path,obj):
    with Path(path).open('x',encoding='utf8') as f:json.dump(obj,f,indent=2);f.write('\n')
def predict(manifest,out):
    m=Path(manifest).resolve();root=m.parent;cases=json.loads(m.read_text());rows=[];seen=set();version=engine_hash()
    for c in cases:
        if set(c)-{'id','capture','sha256','question','prefix','stego','tls_keylog'}:raise ValueError('Unlabeled manifest contains unexpected fields')
        if c['id'] in seen:raise ValueError('Duplicate case ID')
        seen.add(c['id']);p=(root/c['capture']).resolve();start=time.perf_counter()
        try:
            if not p.is_relative_to(root) or digest(p)!=c['sha256']:raise ValueError('Capture path/hash mismatch')
            key=None
            if c.get('tls_keylog'):
                key=(root/c['tls_keylog']).resolve()
                if not key.is_relative_to(root):raise ValueError('Keylog must be inside case directory')
            r=analyze(p,c.get('question'),c.get('prefix'),stego=bool(c.get('stego')),tls_keylog=key)
            row=dict(id=c['id'],sha256=r['sha256'],answer=r['answer'],warnings=r['warnings'])
        except (OSError,ValueError) as e:row=dict(id=c['id'],sha256=c['sha256'],error=str(e))
        row['seconds']=round(time.perf_counter()-start,6);rows.append(row)
    if engine_hash()!=version:raise ValueError('Engine modified while predicting')
    obj=dict(engine_sha256=version,manifest_sha256=digest(m),cases=rows);write_new(out,obj);return obj

def grade(prediction,labels,out):
    p=json.loads(Path(prediction).read_text());truth=json.loads(Path(labels).read_text());rows=[];ids=[c['id'] for c in p['cases']]
    if len(set(ids))!=len(ids) or set(ids)!=set(truth):raise ValueError('Prediction/label IDs differ or are duplicated')
    for c in p['cases']:
        t=truth[c['id']];a=c.get('answer',{});values=sorted(set(a.get('values',[])));expected=sorted(set(t['expected']));expected_frames=set(t.get('required_frames',[]));frames=set(a.get('frames',[]));ok=not c.get('error') and c['sha256']==t['sha256'] and values==expected and a.get('status')==t['status'] and expected_frames<=frames and (not expected or bool(frames) or t.get('allow_no_frames',False));rows.append(dict(id=c['id'],passed=bool(ok),expected=expected,actual=values,status=a.get('status'),required_frames=sorted(expected_frames),actual_frames=sorted(frames),error=c.get('error')))
    result=dict(total=len(rows),passed=sum(c['passed'] for c in rows),prediction_sha256=digest(prediction),labels_sha256=digest(labels),engine_sha256=p['engine_sha256'],cases=rows);write_new(out,result);return result

def main():
    p=argparse.ArgumentParser(description=__doc__);sub=p.add_subparsers(dest='command',required=True);a=sub.add_parser('predict');a.add_argument('manifest');a.add_argument('-o',required=True);b=sub.add_parser('grade');b.add_argument('predictions');b.add_argument('labels');b.add_argument('-o',required=True);args=p.parse_args()
    if args.command=='predict':r=predict(args.manifest,args.o);print(f"Predictions committed: {len(r['cases'])} | {digest(args.o)}")
    else:r=grade(args.predictions,args.labels,args.o);print(f"{r['passed']}/{r['total']} passed");return int(r['passed']!=r['total'])
    return 0
if __name__=='__main__':raise SystemExit(main())
