"""Fetch public training PCAPs on a network-enabled host; verify SHA-256 and Git blob IDs."""
import argparse,hashlib,json
from pathlib import Path
from urllib.request import urlopen

def main():
    p=argparse.ArgumentParser();p.add_argument('manifest',type=Path);a=p.parse_args();root=a.manifest.parent.resolve()
    for c in json.loads(a.manifest.read_text()):
        target=(root/c['capture']).resolve()
        if not target.is_relative_to(root):raise ValueError('Invalid capture path')
        url=c['url']
        if not url.startswith('https://raw.githubusercontent.com/joshbrunty/CTF-training/'):raise ValueError('Unexpected source')
        with urlopen(url,timeout=30) as response:data=response.read(2*1024*1024+1)
        if len(data)>2*1024*1024 or hashlib.sha256(data).hexdigest()!=c['sha256'] or hashlib.sha1(f'blob {len(data)}\0'.encode()+data).hexdigest()!=c['git_blob_sha1']:raise ValueError('File hash mismatch: '+c['id'])
        target.parent.mkdir(parents=True,exist_ok=True)
        if target.exists():
            if target.read_bytes()!=data:raise ValueError('Refusing to overwrite different file')
        else:
            with target.open('xb') as out:out.write(data)
        print('Verified',target.name)
if __name__=='__main__':main()
