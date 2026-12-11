"""Deduplicate flow memberships and correlate native offline findings."""
from collections import defaultdict
from datetime import datetime, timezone
import hashlib
import json

from .threat_detector import mark

CALLBACK_RULES = {'HTTP_REPEATED_POST', 'HTTP_PERIODIC_POST'}
MAX_INCIDENT_INTERVAL = 24 * 60 * 60
HIGH_SEVERITY_START_INTERVAL = 15 * 60
INCIDENT_SAMPLE_LIMIT = 10


def mark_executable_downloads(flows, attachments):
    for attachment in attachments:
        if not attachment['filename'].lower().endswith('.exe') or attachment['mz_magic'] is not True:
            continue
        key = (attachment['client'], attachment['server'], attachment['client_port'],
               attachment['server_port'], 'TCP')
        if key in flows:
            mark(flows[key], 'HTTP_EXECUTABLE_DOWNLOAD', .70, attachment)


def cross_domain_post_incidents(triage):
    incidents = []
    for group in triage['cross_domain_post_groups']:
        if (group['repeated_hostnames'] < 4 or group['distinct_destination_addresses'] < 4
                or group['distinct_flows'] < 20):
            continue
        first = datetime.fromtimestamp(group['first_seen'], timezone.utc).isoformat()
        last = datetime.fromtimestamp(group['last_seen'], timezone.utc).isoformat()
        identity = [group['client'], group['destination_port'], first, group['sample_evidence_frames']]
        incidents.append(dict(
            incident_id=hashlib.sha256(json.dumps(identity).encode()).hexdigest(),
            title='Suspicious cross-domain HTTP POST activity',
            kind='cross_domain_post_activity', severity='medium', score=.60,
            source=group['client'], destination=f"{group['distinct_hostnames']} HTTP hostnames",
            unique_flow_count=group['distinct_flows'], first_utc=first, last_utc=last,
            candidate_attack_techniques=['T1071.001'], behavior_evidence=group))
    return incidents


def correlate_incidents(timeline):
    downloads = defaultdict(list)
    callbacks = defaultdict(list)
    for event in timeline:
        by_host = defaultdict(dict)
        for finding in event['findings']:
            rule, metrics = finding['rule'], finding['metrics']
            if rule == 'HTTP_EXECUTABLE_DOWNLOAD':
                downloads[event['source'], metrics['http_host']].append((event, metrics))
            elif rule in CALLBACK_RULES:
                by_host[metrics['http_host']][rule] = metrics
        for host, matches in by_host.items():
            callbacks[event['source'], host].append((event, matches))

    incidents = []
    for (client, host), stages in downloads.items():
        anchor = min(metrics['response_time'] for _, metrics in stages)
        linked = {}
        for event, matches in callbacks.get((client, host), ()):
            eligible = {rule: metrics for rule, metrics in matches.items()
                        if 0 < metrics['request_time'] - anchor <= MAX_INCIDENT_INTERVAL}
            if eligible:
                linked[event['finding_id']] = eligible
        periodic = [matches['HTTP_PERIODIC_POST'] for matches in linked.values()
                    if 'HTTP_PERIODIC_POST' in matches]
        if len(periodic) < 3:
            continue

        latest = max(metrics['request_time'] for matches in linked.values() for metrics in matches.values())
        stages = [(event, metrics) for event, metrics in stages if metrics['response_time'] < latest]
        download_ids = sorted({event['finding_id'] for event, _ in stages})
        incident_id = hashlib.sha256(json.dumps([client, host, download_ids]).encode()).hexdigest()
        all_ids = sorted(set(download_ids) | linked.keys())
        first_periodic_delay = min(metrics['request_time'] for metrics in periodic) - anchor
        early = first_periodic_delay <= HIGH_SEVERITY_START_INTERVAL
        incidents.append(dict(incident_id=incident_id, severity='high' if early else 'medium',
            score=.85 if early else .65, first_periodic_delay_seconds=first_periodic_delay,
            title='Executable download followed by periodic HTTP callbacks',
            source=client, http_host=host, candidate_attack_techniques=['T1105', 'T1071.001'],
            first_utc=datetime.fromtimestamp(anchor, timezone.utc).isoformat(),
            last_utc=datetime.fromtimestamp(latest, timezone.utc).isoformat(),
            unique_flow_count=len(all_ids), callback_flow_count=len(linked),
            periodic_flow_count=len(periodic), download_finding_ids=download_ids,
            sample_flow_finding_ids=all_ids[:INCIDENT_SAMPLE_LIMIT], downloads=[metrics for _, metrics in stages],
            periodic_evidence_frames=sorted({frame for metrics in periodic for frame in metrics.get('evidence_frames', [])}),
            correlation_window_seconds=MAX_INCIDENT_INTERVAL))
    return sorted(incidents, key=lambda incident: (incident['first_utc'], incident['incident_id']))


def group_findings(timeline):
    groups = {}
    direct_tls = {(event['source'], event['destination'], event['source_port'], event['destination_port'])
                  for event in timeline
                  if any(f['rule'] == 'TLS_DIRECT_RECONNECT' for f in event['findings'])}
    for event in timeline:
        hosts = {f['metrics'].get('http_host') for f in event['findings']
                 if f['rule'] in CALLBACK_RULES}
        for finding in event['findings']:
            rule = finding['rule']
            if rule == 'IOC_IP_MATCH' and event['protocol'] == 'TCP':
                src, dst = event['source'], event['destination']
                sport, dport = event['source_port'], event['destination_port']
                if (src, dst, sport, dport) in direct_tls or (dst, src, dport, sport) in direct_tls:
                    continue
            host = finding['metrics'].get('http_host')
            if rule == 'CROSS_FLOW_BEACON' and len(hosts) == 1:
                host = next(iter(hosts))
            is_callback = rule in CALLBACK_RULES or (rule == 'CROSS_FLOW_BEACON' and host is not None)
            family = 'HTTP_CALLBACK' if is_callback else rule
            destination = None if is_callback else event['destination']
            port = event['destination_port'] if rule == 'TLS_DIRECT_RECONNECT' else None
            key = (event['source'], destination, event['protocol'], family, host, port)
            group = groups.setdefault(key, dict(source=key[0], destination=destination,
                protocol=key[2], rule=family, host=host, first_utc=event['start_utc'],
                last_utc=event['end_utc'], ids=set(), rules=set(), destinations=set(), sample_finding_ids=[]))
            if port is not None:
                group['destination_port'] = port
                group['severity'] = 'medium'
                frames = group.setdefault('sample_evidence_frames', [])
                for frame in finding['metrics']['evidence_frames']:
                    if len(frames) < 15 and frame not in frames:
                        frames.append(frame)
                if any(f['rule'] == 'IOC_IP_MATCH' for f in event['findings']):
                    group['rules'].add('IOC_IP_MATCH')
                    group['ioc_corroborated'] = True
            group['rules'].add(rule)
            group['destinations'].add(event['destination'])
            group['first_utc'] = min(group['first_utc'], event['start_utc'])
            group['last_utc'] = max(group['last_utc'], event['end_utc'])
            if event['finding_id'] not in group['ids'] and len(group['sample_finding_ids']) < 5:
                group['sample_finding_ids'].append(event['finding_id'])
            group['ids'].add(event['finding_id'])
    for group in groups.values():
        group['flow_count'] = len(group.pop('ids'))
        group['rules'] = sorted(group['rules'])
        group['destinations'] = sorted(group['destinations'])
    rows = sorted(groups.values(), key=lambda g: (-g['flow_count'], g['source'],
                  g['destination'] or '', g['rule'], g['host'] or ''))
    return dict(total_groups=len(rows), groups=rows[:1000],
                note='Groups consolidate overlapping HTTP callback rules and direct TLS endpoint evidence. Individual rule matches remain in the timeline.')
