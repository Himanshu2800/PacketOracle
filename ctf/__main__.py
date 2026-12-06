import argparse,json,sys
from pathlib import Path
from .engine import analyze

def main(argv=None):
    p=argparse.ArgumentParser(description='Offline CTF capture analysis');p.add_argument('capture');p.add_argument('--question');p.add_argument('--flag-prefix');p.add_argument('--artifacts',type=Path);p.add_argument('-o','--output',type=Path);p.add_argument('--tls-keylog',type=Path);p.add_argument('--stego',action='store_true');a=p.parse_args(argv)
    try:
        if a.output and a.output.resolve()==Path(a.capture).resolve():raise ValueError('Cannot overwrite evidence')
        if a.tls_keylog and a.output and a.output.resolve()==a.tls_keylog.resolve():raise ValueError('Cannot overwrite TLS key log')
        report=analyze(a.capture,a.question,a.flag_prefix,artifact_dir=a.artifacts,tls_keylog=a.tls_keylog,stego=a.stego)
        data=json.dumps(report,indent=2,ensure_ascii=False)
        if a.output:
            a.output.parent.mkdir(parents=True,exist_ok=True)
            with a.output.open('x',encoding='utf8') as f:f.write(data+'\n')
        print(json.dumps(report['answer'],indent=2))
        if not a.output:print(data)
        return 0
    except (OSError,ValueError) as e:print(f'CTF analysis failed: {e}',file=sys.stderr);return 1
if __name__=='__main__':raise SystemExit(main())
