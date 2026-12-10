"""Versioned, evidence-linked JSON; existing summary/timeline fields retained."""
from collections import Counter
from datetime import datetime, timezone
import hashlib
import json
from core.evidence import atomic_json


def _utc(timestamp):
    return datetime.fromtimestamp(timestamp, timezone.utc).isoformat()


def build_report(analyzed_flows, evidence=None, capture_stats=None, config=None, geo=True, sessions=None, intel_matches=None, intel_enabled=False):
    cache = {}
    def lookup(ip):
        if ip not in cache:
            if geo:
                from core.geo_ip import lookup_ip
                cache[ip] = lookup_ip(ip)
            else:
                cache[ip] = dict(country='Unknown', city='Unknown', lat=None, lon=None)
        return cache[ip]
    timeline = []
    for key, data in analyzed_flows.items():
        if data['behavior'] == 'NORMAL':
            continue
        src, dst, sport, dport, protocol = key
        source, dest = lookup(src), lookup(dst)
        identifier = hashlib.sha256(json.dumps([(evidence or {}).get('sha256'), key, data['start_time']], separators=(',', ':')).encode()).hexdigest()
        timeline.append({'finding_id': identifier, 'time': data['start_time'],
                         'start_utc': _utc(data['start_time']), 'end_utc': _utc(data['end_time']),
                         'source': src, 'destination': dst, 'source_port': sport, 'destination_port': dport,
                         'protocol': protocol, 'behavior': data['behavior'], 'score': data['confidence'],
                         'packet_count': data['packet_count'], 'total_bytes': data['total_bytes'],
                         'duration_seconds': data['duration'], 'packets_per_sec': data['packets_per_sec'],
                         'reverse_bytes': data.get('reverse_bytes', 0), 'findings': data.get('findings', []),
                         'intel_matches': data.get('intel_matches', []),
                         'src_country': source['country'], 'src_city': source['city'],
                         'dst_country': dest['country'], 'dst_city': dest['city'],
                         'src_lat': source['lat'], 'src_lon': source['lon'],
                         'dst_lat': dest['lat'], 'dst_lon': dest['lon']})
    timeline.sort(key=lambda event: (event['time'], event['finding_id']))
    counts = Counter(e['behavior'] for e in timeline)
    rules = Counter(f['rule'] for e in timeline for f in e['findings'])
    return {'schema_version': '2.1', 'generated_at_utc': datetime.now(timezone.utc).isoformat(),
            'evidence': evidence, 'capture_stats': capture_stats or {}, 'detection_config': config or {},
            'score_note': 'Heuristic prioritization score, not probability or confirmation of compromise.',
            'coverage_note': 'No findings means no configured rule matched, not a clean capture. HTTP detection sees complete cleartext request headers in a single TCP payload only; TLS, split headers, unknown protocols and slow or evasive activity may be missed. DNS/HTTP observations can include retransmissions. Short-flow correlation uses overlapping start-time windows; long flows, cross-window activity and encrypted application traffic can be missed. Reputation requires an operator-supplied feed.',
            'session_analysis': sessions, 'threat_intelligence': {'enabled': intel_enabled, 'matched_flows': intel_matches or []},
            'summary': {'total_events': len(timeline), 'total_flows': len(analyzed_flows),
                        'unique_behaviors': sorted(rules), 'behavior_counts': dict(rules),
                        'primary_behavior_counts': dict(counts),
                        'all_rule_counts': dict(rules), 'total_rule_matches': sum(rules.values())}, 'timeline': timeline}


def save_report(analyzed_flows, output_path='reports/forensic_report.json', **kwargs):
    overwrite = kwargs.pop('overwrite', False)
    return atomic_json(build_report(analyzed_flows, **kwargs), output_path, overwrite)
