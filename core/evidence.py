"""Evidence fingerprinting and safe report writes (offline only)."""
import hashlib
import json
import os
import tempfile
from pathlib import Path


def fingerprint(path):
    path = Path(path)
    if not path.is_file():
        raise ValueError('Evidence must be a regular file')
    digest = hashlib.sha256()
    with path.open('rb') as handle:
        before = os.fstat(handle.fileno())
        for chunk in iter(lambda: handle.read(1024 * 1024), b''):
            digest.update(chunk)
        after = os.fstat(handle.fileno())
    if (before.st_size, before.st_mtime_ns) != (after.st_size, after.st_mtime_ns):
        raise ValueError('Evidence changed during hashing')
    return {'filename': path.name, 'size_bytes': after.st_size,
            'sha256': digest.hexdigest()}


def validate_output(source, target):
    source, target = Path(source), Path(target)
    if source.resolve() == target.resolve() or (target.exists() and source.samefile(target)):
        raise ValueError('Report path must not refer to input evidence')


def atomic_json(report, target, overwrite=False):
    target = Path(target)
    target.parent.mkdir(parents=True, exist_ok=True)
    fd, name = tempfile.mkstemp(prefix='.report-', dir=target.parent)
    try:
        with os.fdopen(fd, 'w', encoding='utf-8') as handle:
            json.dump(report, handle, indent=2, allow_nan=False)
            handle.write('\n')
            handle.flush()
            os.fsync(handle.fileno())
        if overwrite:
            os.replace(name, target)
        else:
            # Atomic no-clobber publication on filesystems with hard links.
            os.link(name, target)
    finally:
        if os.path.exists(name):
            os.unlink(name)
    return str(target)
