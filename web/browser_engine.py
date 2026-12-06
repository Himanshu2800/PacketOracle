"""WASM adapter: reuse the native offline engine without subprocesses or disk storage."""
import sys
import json
import hashlib
import re
from pathlib import Path

sys.path.insert(0, '/engine')
from console import worker
from ctf.engine import analyze
from core.threat_detector import DetectionConfig

ROOT = Path('/case')
MAX_REPORT = 32 * 1024**2

def write_json(value, path):
    # Emscripten MEMFS does not need host filesystem hard-link publication.
    content = json.dumps(value, ensure_ascii=True, allow_nan=False).encode('utf-8')
    if len(content) > MAX_REPORT:
        raise ValueError('Report exceeds browser output budget; use local edition')
    Path(path).write_bytes(content)

def fingerprint(path):
    path = Path(path)
    digest = hashlib.sha256()
    with path.open('rb') as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b''):
            digest.update(chunk)
    return {'filename':path.name, 'size_bytes':path.stat().st_size, 'sha256':digest.hexdigest()}

def run():
    opts = json.loads((ROOT/'options.json').read_text())
    if opts.get('mode') not in ('dfir', 'ctf'):
        raise ValueError('Browser edition supports offline DFIR and CTF only')
    if opts.get('tls') or opts.get('geoip'):
        raise ValueError('TLS decryption and GeoIP are local-only')
    opts['parser'] = 'native'
    opts['geoip'] = False
    opts['config'] = opts.get('config', {})
    if not isinstance(opts['config'],dict):
        raise ValueError('Threshold overrides must be an object')
    DetectionConfig(**opts['config'])
    prefix = opts.get('prefix','')
    if prefix and not re.fullmatch(r'[A-Za-z0-9_-]{1,40}',prefix):
        raise ValueError('Invalid flag prefix')
    path = ROOT/'capture.pcap'
    out = ROOT/'report.json'
    worker.atomic_json = write_json
    worker.fingerprint = fingerprint
    if opts['mode']=='dfir':
        worker.native_dfir(path,out,opts)
    else:
        result = analyze(path, opts.get('question','')[:1000], prefix,
            artifact_dir=ROOT/'artifacts' if opts.get('artifacts') else None,
            tls_keylog=None, stego=bool(opts.get('stego')))
        if opts.get('stego'):
            result['warnings'].append('Browser image inspection is limited to PNG text and appended data; Pillow pixel analysis requires the local edition.')
        write_json(result,out)
    worker.preview(path,ROOT/'preview.json')

run()
