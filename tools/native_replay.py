"""Replay native DFIR on a labeled corpus with default rules and no IOC feed."""
import argparse
import json
from pathlib import Path
from tempfile import TemporaryDirectory

from console.worker import native_dfir
from core.evidence import atomic_json


def run(captures):
    rows = []
    for capture in captures:
        with TemporaryDirectory() as root:
            output = Path(root) / 'report.json'
            native_dfir(capture, output, dict(sessions=False, geoip=False, intel=False))
            report = json.loads(output.read_text())
        rows.append({key: report[key] for key in ('evidence', 'summary', 'capture_stats', 'warnings')})
    return rows


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('captures', type=Path, nargs='+')
    parser.add_argument('-o', '--output', type=Path, required=True)
    args = parser.parse_args()
    rows = run(args.captures)
    atomic_json(rows, args.output)
    for row in rows:
        print(row['evidence']['filename'], row['summary']['all_rule_counts'])


if __name__ == '__main__':
    main()
