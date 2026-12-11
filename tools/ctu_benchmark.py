"""Reproduce the offline CTU-13 C2 flow benchmark from public PCAP and Binetflow pairs."""

import argparse
import csv
from collections import Counter, defaultdict
from datetime import datetime
import json
from pathlib import Path
import re
import tempfile
from zoneinfo import ZoneInfo

from console.worker import native_dfir
from core.evidence import atomic_json, fingerprint, validate_output
from ctf.capture import parse, records


C2_RULES = frozenset({
    'C2_BEACON', 'CROSS_FLOW_BEACON', 'HTTP_ENCODED_CALLBACK',
    'HTTP_OPAQUE_QUERY_CALLBACK', 'HTTP_PERIODIC_POST', 'HTTP_RECURRING_FORM_POST', 'HTTP_RECURRING_QUERY',
    'IRC_CHANNEL_CONTROL', 'MAIL_BOT_STATUS', 'TLS_DIRECT_RECONNECT',
    'TLS_MIMIC_BINARY_EXCHANGE', 'TLS_PERIODIC_RECONNECT',
})
CONTEXT_RULES = frozenset({'C2_ENDPOINT_CONNECTION', 'C2_HTTP_REFERRER_LINK'})
C2_LABEL = re.compile(r'(?:^|-)CC\d')
LABEL_FIELDS = {'StartTime', 'Dur', 'Proto', 'SrcAddr', 'Sport', 'DstAddr', 'Dport', 'Label'}
CLOCK_TOLERANCE_SECONDS = 2


def flow_key(protocol, source, source_port, destination, destination_port):
    protocol = protocol.lower()
    if protocol not in ('tcp', 'udp'):
        source_port = destination_port = 0
    return protocol, tuple(sorted(((source, source_port or 0), (destination, destination_port or 0))))


def label_port(value):
    value = value.strip()
    return int(value, 16 if value.lower().startswith('0x') else 10) if value else 0


def overlaps(start, end, other_start, other_end):
    return (start <= other_end + CLOCK_TOLERANCE_SECONDS
            and other_start <= end + CLOCK_TOLERANCE_SECONDS)


def score_capture(capture, labels, report, zone):
    observed = {}
    for row in records(capture):
        packet = parse(*row)
        if packet is None:
            continue
        key = flow_key(packet.proto, packet.src, packet.sport, packet.dst, packet.dport)
        bounds = observed.setdefault(key, [packet.timestamp, packet.timestamp, False])
        bounds[0] = min(bounds[0], packet.timestamp)
        bounds[1] = max(bounds[1], packet.timestamp)
        bounds[2] |= bool(packet.data)

    detections = defaultdict(list)
    for event in report['timeline']:
        rules = (C2_RULES | CONTEXT_RULES).intersection(f['rule'] for f in event['findings'])
        if rules:
            key = flow_key(event['protocol'], event['source'], event['source_port'],
                           event['destination'], event['destination_port'])
            detections[key].append((datetime.fromisoformat(event['start_utc']).timestamp(),
                                    datetime.fromisoformat(event['end_utc']).timestamp(), rules))

    counts = Counter()
    coverage = Counter()
    missed_by_label = Counter()
    with labels.open(encoding='utf-8-sig', newline='') as handle:
        reader = csv.DictReader(handle)
        if not LABEL_FIELDS.issubset(reader.fieldnames or ()):
            raise ValueError(f'{labels.name} is missing required Binetflow columns')
        for row in reader:
            label = row['Label']
            is_c2 = 'From-Botnet' in label and C2_LABEL.search(label)
            is_normal = 'From-Normal' in label
            if not (is_c2 or is_normal):
                continue
            if is_c2:
                counts['labeled_c2'] += 1
            try:
                key = flow_key(row['Proto'], row['SrcAddr'], label_port(row['Sport']),
                               row['DstAddr'], label_port(row['Dport']))
            except ValueError:
                continue
            bounds = observed.get(key)
            if bounds is None:
                continue
            start = datetime.fromisoformat(row['StartTime'].replace('/', '-')).replace(tzinfo=zone).timestamp()
            end = start + float(row['Dur'])
            if not overlaps(start, end, *bounds[:2]):
                continue
            hits = set().union(*(rules for lo, hi, rules in detections.get(key, ())
                                 if overlaps(start, end, lo, hi)))
            if is_c2:
                counts['observable_c2'] += 1
                if hits & C2_RULES:
                    counts['matched_c2'] += 1
                    coverage.update(hits & C2_RULES)
                else:
                    counts['context_only_c2_matches'] += bool(CONTEXT_RULES & hits)
                    missed_by_label[label] += 1
                    counts['missed_without_payload'] += not bounds[2]
            elif is_normal:
                counts['observable_normal'] += 1
                counts['normal_c2_matches'] += bool(hits & C2_RULES)
                counts['normal_context_matches'] += bool(CONTEXT_RULES & hits)

    observable = counts['observable_c2']
    matched = counts['matched_c2']
    return dict(labeled_c2=counts['labeled_c2'], observable_c2=observable, matched_c2=matched,
                missed_c2=observable - matched, missed_without_payload=counts['missed_without_payload'],
                observable_normal=counts['observable_normal'], normal_c2_matches=counts['normal_c2_matches'],
                context_only_c2_matches=counts['context_only_c2_matches'],
                normal_context_matches=counts['normal_context_matches'],
                c2_recall=matched / observable if observable else None, matches_by_rule=dict(coverage),
                misses_by_label=dict(missed_by_label))


def run(cases, controls, zone, output):
    inputs = [path for pair in cases for path in pair] + controls
    for source in inputs:
        validate_output(source, output)
    captures = []
    benign_controls = []
    totals = Counter()
    seen_captures = set()
    with tempfile.TemporaryDirectory() as directory:
        for index, (capture, labels) in enumerate([*cases, *((p, None) for p in controls)]):
            report_path = Path(directory) / f'{index}.json'
            native_dfir(capture, report_path, {'geoip': False, 'sessions': False, 'intel': False})
            report = json.loads(report_path.read_text(encoding='utf-8'))
            digest = report['evidence']['sha256']
            if digest in seen_captures:
                raise ValueError(f'Duplicate capture content: {capture.name}')
            seen_captures.add(digest)
            if labels is None:
                counts = report['summary']['all_rule_counts']
                benign_controls.append(dict(capture=report['evidence'],
                                            c2_rule_counts={rule: count for rule, count in counts.items()
                                                            if rule in C2_RULES},
                                            context_alerts=sum(counts.get(rule, 0) for rule in CONTEXT_RULES)))
                continue
            incoming_evidence = fingerprint(labels)
            metrics = score_capture(capture, labels, report, zone)
            if fingerprint(capture) != report['evidence'] or fingerprint(labels) != incoming_evidence:
                raise ValueError(f'Input evidence changed while scoring {capture.name}')
            captures.append(dict(capture=report['evidence'], labels=incoming_evidence, **metrics))
            totals.update({key: value for key, value in metrics.items() if isinstance(value, int)})
    observable = totals['observable_c2']
    return dict(mode='ctu_bidirectional_c2_overlap', label_timezone=zone.key,
                clock_tolerance_seconds=CLOCK_TOLERANCE_SECONDS, rules=sorted(C2_RULES),
                operator_ioc_feed=False, totals=dict(totals),
                c2_recall=totals['matched_c2'] / observable if observable else None,
                captures=captures, normal_controls=benign_controls,
                note='Matches use bidirectional flow keys and time overlap. Unobserved labels are excluded. '
                     'This measures C2 alert overlap on the supplied captures, not general accuracy.')


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--case', type=Path, nargs=2, action='append', required=True,
                        metavar=('PCAP', 'BINETFLOW'))
    parser.add_argument('--normal', type=Path, action='append', default=[], metavar='PCAP')
    parser.add_argument('--timezone', default='Europe/Prague', help='Timezone of the label timestamps')
    parser.add_argument('--target', type=int, help='Fail unless at least this many observable C2 rows match')
    parser.add_argument('--expected-observable', type=int, help='Assert the benchmark denominator')
    parser.add_argument('-o', '--output', type=Path, required=True)
    args = parser.parse_args()
    for name, value in (('--target', args.target), ('--expected-observable', args.expected_observable)):
        if value is not None and value < 1:
            parser.error(f'{name} must be positive')
    result = run(args.case, args.normal, ZoneInfo(args.timezone), args.output)
    atomic_json(result, args.output)
    matched = result['totals'].get('matched_c2', 0)
    observable = result['totals'].get('observable_c2', 0)
    print(f'C2 coverage: {matched}/{observable} observable labeled records')
    contextual = result['totals'].get('context_only_c2_matches', 0)
    print(f'Coverage including endpoint context: {matched + contextual}/{observable}')
    if args.expected_observable is not None and observable != args.expected_observable:
        print(f'Unexpected denominator: expected {args.expected_observable}, got {observable}')
        return 1
    if args.target is not None and matched < args.target:
        print(f'Target unmet: {args.target - matched} more matches required')
        return 1
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
