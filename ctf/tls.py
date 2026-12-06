"""Offline TLS plaintext adapter: requires user-supplied NSS session key log and TShark."""
import os,shutil,subprocess,tempfile
from pathlib import Path
MAX_OUTPUT=16*1024**2

def parse_rows(lines):
    for row in lines:
        fields=row.rstrip('\r\n').split('\t')
        if len(fields)!=2 or not fields[0].isdigit():continue
        # TShark's data.data / http.file_data fields are hex bytes.
        for field in fields[1].split(','):
            try:raw=bytes.fromhex(field.replace(':',''))
            except ValueError:continue
            if raw and len(raw)<=2*1024**2:yield int(fields[0]),raw

def decrypt(path,keylog):
    path=Path(path).resolve();keylog=Path(keylog).resolve()
    if not keylog.is_file() or keylog.stat().st_size>4*1024**2:raise ValueError('Key log must be a regular file under 4 MiB')
    if not shutil.which('tshark'):raise ValueError('TLS adapter requires TShark installed on PATH')
    # No shell, no name resolution, no network key retrieval. A temporary isolated profile.
    with tempfile.TemporaryDirectory() as d:
        env=dict(os.environ,WIRESHARK_CONFIG_DIR=d)
        args=['tshark','-n','-r',str(path),'-o','tls.keylog_file:'+str(keylog),'-Y','tls && (http.file_data || data.data)','-T','fields','-E','occurrence=a','-E','aggregator=,','-e','frame.number','-e','http.file_data','-e','data.data']
        # Output limits enforced while subprocess writes; timeout prevents indefinite parsing.
        with tempfile.TemporaryFile() as out:
            if os.name=='posix':
                import resource
                def limit():resource.setrlimit(resource.RLIMIT_FSIZE,(MAX_OUTPUT,MAX_OUTPUT))
            else:raise ValueError('TLS adapter requires POSIX resource limits (Linux/macOS)')
            try:p=subprocess.run(args,stdout=out,stderr=subprocess.DEVNULL,timeout=90,env=env,preexec_fn=limit)
            except subprocess.TimeoutExpired:raise ValueError('TLS dissection exceeded timeout') from None
            if p.returncode:raise ValueError('TLS dissection failed or exceeded output limit')
            out.seek(0)
            # Combine separate data fields before parsing.
            for line in out:
                parts=line.decode('ascii','replace').rstrip('\r\n').split('\t')
                if len(parts)==3:yield from parse_rows([parts[0]+'\t'+','.join(parts[1:])])
