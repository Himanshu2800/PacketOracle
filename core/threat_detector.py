"""Explainable heuristics, not malware identification or calibrated probabilities."""
from bisect import bisect_left
from collections import defaultdict
from dataclasses import dataclass, fields
from ipaddress import ip_address
from statistics import mean, median, pstdev
import math


@dataclass(frozen=True)
class DetectionConfig:
    window_seconds: int = 60
    scan_targets: int = 15
    repeated_attempts: int = 5
    flood_pps: int = 1000
    icmp_pps: int = 50
    ddos_sources: int = 5
    exfil_bytes: int = 5_000_000
    dns_long_queries: int = 5
    beacon_min_packets: int = 6
    beacon_max_cv: float = 0.2
    http_post_flows: int = 10
    syn_flood_packets: int = 100
    syn_flood_pps: int = 50
    reset_burst_packets: int = 30
    horizontal_scan_hosts: int = 20
    internal_service_hosts: int = 10
    distributed_auth_sources: int = 8
    udp_probe_targets: int = 25
    cross_flow_beacon_min: int = 8
    dns_nxdomain_min: int = 30
    dns_txt_min: int = 20
    dns_long_query_flows: int = 10
    http_rejection_flows: int = 15
    aggregate_exfil_bytes: int = 20_000_000
    aggregate_exfil_flows: int = 5

    def __post_init__(self):
        for field in fields(self):
            value = getattr(self, field.name)
            if field.name == 'beacon_max_cv':
                if type(value) not in (float, int) or not 0 < value < 1:
                    raise ValueError('beacon_max_cv must be between zero and one')
            elif type(value) is not int or not 1 <= value <= 10**12:
                raise ValueError(f'{field.name} must be a positive integer <= 10^12')
        if self.beacon_min_packets < 3 or self.ddos_sources < 2 or self.cross_flow_beacon_min < 3:
            raise ValueError('beacon_min_packets and cross_flow_beacon_min >= 3; ddos_sources >= 2 required')


RULES = {
    'DIRECT_TCP_FOLLOWUP_UPLOAD': ('medium', 'T1041', 'Outbound-dominant transfers followed a sustained inbound-dominant TCP session to the same endpoint'),
    'BIDIRECTIONAL_FRAMED_TCP': ('medium', 'T1095', 'Repeated binary records with matching length prefixes in both directions'),
    'DIRECT_TCP_ACTIVITY': ('medium', 'T1095', 'Unclassified outbound TCP on a nonstandard port with no earlier DNS answer observed'),
    'DIRECT_TCP_UPLOAD_AFTER_RECON': ('medium', 'T1041', 'Outbound-dominant payload after clustered IP/geolocation lookups; purpose unverified'),
    'TCP_PERIODIC_CONNECTION_ATTEMPT': ('medium', None, 'Regular outbound attempts across connections without observed payload; check connection outcome'),
    'HTTP_ENCODED_CALLBACK': ('medium', 'T1071.001', 'Encoded HTTP request with a matching callback protocol marker'),
    'MAIL_BOT_STATUS': ('medium', 'T1095', 'Structured mail bot status message with digest, session and sending counters'),
    'IRC_CHANNEL_CONTROL': ('medium', 'T1071', 'IRC registration followed by a channel login command'),
    'HTTP_OPAQUE_QUERY_CALLBACK': ('medium', 'T1071.001', 'Repeated opaque HTTP queries with malformed escaping and a server reply'),
    'HTTP_RECURRING_QUERY': ('medium', 'T1071.001', 'Repeated machine-like HTTP queries to one endpoint'),
    'HTTP_RECURRING_FORM_POST': ('medium', 'T1071.001', 'Recurring compact form POSTs to one HTTP endpoint across distinct connections'),
    'C2_HTTP_ENDPOINT_ACTIVITY': ('low', 'T1071.001', 'HTTP request near corroborated opaque callbacks to the same virtual host and endpoint'),
    'C2_HTTP_REFERRER_LINK': ('low', 'T1071.001', 'HTTP request refers to a page with nearby C2 evidence from the same client'),
    'C2_ENDPOINT_CONNECTION': ('low', 'T1071', 'Payload-free TCP connection to an endpoint with nearby C2 evidence from the same client'),
    'TLS_MIMIC_BINARY_EXCHANGE': ('medium', 'T1001.003', 'SSLv3 ClientHello framing followed by unframed binary in both directions'),
    'TLS_DIRECT_RECONNECT': ('medium', 'T1071', 'Repeated direct TLS connections without visible SNI or prior DNS, with similar durations and recurring starts'),
    'TLS_PERIODIC_RECONNECT': ('low', 'T1071', 'Regular TLS reconnects to one observed server name; legitimate polling can produce this pattern'),
    'IOC_IP_MATCH': ('medium', None, 'A flow endpoint exactly matches an operator-supplied IP indicator; verify indicator context'),
    'IOC_NETWORK_NAME_MATCH': ('medium', None, 'A threat intelligence domain matched a DNS query or visible TLS server name'),
    'FTP_OUTBOUND_UPLOAD': ('medium', 'T1048.003', 'A public FTP server acknowledged an outbound STOR transfer; authorized uploads can match'),
    'HTTP_EXECUTABLE_DOWNLOAD': ('medium', 'T1105', 'HTTP attachment declares an EXE and its response body starts with MZ; execution and complete transfer are unverified'),
    'TCP_SYN_FLOOD': ('medium', None, 'High rate of SYN starts without observed reverse SYN-ACK; incomplete capture or retransmission possible'),
    'TCP_RESET_BURST': ('medium', None, 'Concentrated TCP resets; possible service disruption or connection failures'),
    'HORIZONTAL_SCAN': ('medium', 'T1046', 'Many hosts probed on one TCP port without observed successful exchange'),
    'INTERNAL_SERVICE_FANOUT': ('medium', 'T1046', 'One internal source contacts many internal hosts on remote service ports; inventory tools possible'),
    'DISTRIBUTED_AUTH_ATTEMPTS': ('medium', 'T1110', 'Many source hosts initiate short connections to one authentication service; login outcome unverified'),
    'UDP_PROBE_FANOUT': ('medium', 'T1046', 'Many distinct UDP targets without observed reverse traffic; discovery or asymmetric capture possible'),
    'CROSS_FLOW_BEACON': ('medium', None, 'Periodic small short connections to one endpoint across source ports; scheduled legitimate clients possible'),
    'DNS_NXDOMAIN_BURST': ('medium', None, 'High count and proportion of NXDOMAIN responses; possible domain generation or misconfiguration'),
    'DNS_TXT_BURST': ('medium', None, 'Many TXT queries with substantial TXT query share; legitimate verification services possible'),
    'DNS_LONG_QUERY_FANOUT': ('medium', 'T1071.004', 'Many distinct DNS flows containing long queries; possible tunnel, legitimate long names possible'),
    'HTTP_AUTH_REJECTION_BURST': ('medium', None, 'Many separate cleartext HTTP 401/403/407 response flows; auth failures or policy blocks possible'),
    'POSSIBLE_AGGREGATE_EXFIL': ('medium', None, 'Large asymmetric outbound traffic spread across multiple short flows; legitimate uploads possible'),
    'HTTP_PERIODIC_POST': ('medium', 'T1071.001', 'Regular cleartext HTTP/1.0 POSTs across outbound connections over multiple minutes; scheduled clients possible'),
    'HTTP_REPEATED_POST': ('medium', 'T1071.001', 'Repeated cleartext HTTP/1.0 POSTs across distinct outbound flows to the same host; possible automated callback, benign clients possible'),
    'IOC_DOMAIN_MATCH': ('high', None, 'Observed HTTP Host matches a threat intelligence domain indicator; verify feed provenance and context'),
    'ICMP_FLOOD': ('high', None, 'Elevated ICMP packet rate'),
    'FLOOD': ('medium', None, 'High directional packet rate without evidence of a two-way TCP exchange'),
    'DDOS': ('high', 'T1498', 'Multiple sources with high aggregate rate to one destination'),
    'DNS_TUNNELING': ('medium', 'T1071.004', 'Repeated unusually long DNS queries'),
    'C2_BEACON': ('medium', 'T1071', 'Periodic low-jitter traffic; benign polling possible'),
    'POSSIBLE_EXFIL': ('high', 'T1041', 'Large asymmetric local-to-public transfer; channel unverified'),
    'PORT_SCAN': ('medium', 'T1046', 'Many distinct destinations/ports in a short window'),
    'BRUTE_FORCE': ('medium', 'T1110', 'Repeated short TCP starts on a likely authentication port; failure unverified'),
}
AUTH_PORTS = {21, 22, 23, 3389, 445, 5900, 1433, 3306, 5432}


def mark(data, behavior, score, metrics):
    severity, technique, reason = RULES[behavior]
    finding = {'rule': behavior, 'severity': severity, 'score': score,
               'candidate_attack_technique': technique, 'reason': reason, 'metrics': metrics}
    if not any(item['rule'] == behavior for item in data['findings']):
        data['findings'].append(finding)
    # First rule remains the primary label for backwards-compatible reporting.
    if data['behavior'] == 'NORMAL':
        data['behavior'], data['confidence'] = behavior, score


def uncorroborated_tcp_rate(protocol, flow):
    """A two-way TCP exchange needs more than packet rate for a flood finding."""
    return (protocol == 'TCP' and flow.get('reverse_packets', 0) > 0
            and (flow.get('reverse_synack', 0) or flow.get('tcp_synack', 0)
                 or flow.get('tcp_payload_packets', 0) or flow.get('reverse_payload_packets', 0)))


def analyze_behaviors(featured_flows, config=None):
    cfg = config or DetectionConfig()
    out = {}
    for key, f in featured_flows.items():
        src, dst, sport, dport, protocol = key
        data = {**f, 'behavior': 'NORMAL', 'confidence': 0.0, 'findings': []}
        out[key] = data
        if protocol == 'TCP':
            control = f.get('tcp_control', {})
            reverse_control = f.get('reverse_tcp_control', {})
            for signature, rule in (('encoded_http_callback', 'HTTP_ENCODED_CALLBACK'),
                                    ('mail_bot_status', 'MAIL_BOT_STATUS')):
                if signature in control:
                    frames = [control[signature]] if control[signature] is not None else []
                    mark(data, rule, .75, {'evidence_frames': frames})
            first, client_frame = f.get('first_payload_profile', (None, None))
            reverse_first, server_frame = f.get('reverse_first_payload_profile', (None, None))
            if (f.get('syn_count') and f.get('reverse_synack')
                    and first == 'ssl3_hello_opaque_suffix' and reverse_first == 'unframed_binary'):
                frames = [frame for frame in (client_frame, server_frame) if frame is not None]
                mark(data, 'TLS_MIMIC_BINARY_EXCHANGE', .75, {'evidence_frames': frames})
            if 'irc_registration' in control and 'irc_channel_login' in reverse_control:
                frames = [frame for frame in (control['irc_registration'], reverse_control['irc_channel_login'])
                          if frame is not None]
                mark(data, 'IRC_CHANNEL_CONTROL', .65, {'evidence_frames': frames})
        n, duration, pps = f['packet_count'], f['duration'], f['packets_per_sec']
        if protocol in ('ICMP', 'ICMPv6') and n >= 20 and duration > 0 and pps >= cfg.icmp_pps:
            mark(data, 'ICMP_FLOOD', .75, {'packets': n, 'packets_per_sec': pps})
        elif n >= 100 and duration >= 1 and pps >= cfg.flood_pps and not uncorroborated_tcp_rate(protocol, f):
            mark(data, 'FLOOD', .65, {'packets': n, 'packets_per_sec': pps})
        if protocol in ('UDP', 'TCP') and dport == 53 and f.get('dns_long_queries', 0) >= cfg.dns_long_queries:
            mark(data, 'DNS_TUNNELING', .6, {'long_queries': f['dns_long_queries'], 'query_length_threshold': 60})
        if protocol == 'TCP' and duration > 0:
            syns = f.get('syn_count', 0)
            if syns >= cfg.syn_flood_packets and syns / duration >= cfg.syn_flood_pps and syns / n >= .9 and not f.get('reverse_synack', 0) and not f.get('reverse_payload_packets', 0):
                mark(data, 'TCP_SYN_FLOOD', .65, {'syn_observations': syns, 'syn_per_second': syns/duration, 'reverse_synack': 0})
            resets = f.get('tcp_rst', 0)
            if resets >= cfg.reset_burst_packets and resets / n >= .8 and resets / duration >= 10:
                mark(data, 'TCP_RESET_BURST', .5, {'reset_observations': resets, 'resets_per_second': resets/duration})
        times = f['timestamps']
        gaps = [b-a for a, b in zip(times, times[1:])]
        routine_udp = protocol == 'UDP' and f.get('routine_udp_packets', 0) == n
        if protocol in ('TCP', 'UDP') and not routine_udp and dport != 53 and n >= cfg.beacon_min_packets and gaps:
            avg = mean(gaps)
            cv = pstdev(gaps) / avg if avg > 0 else math.inf
            if 1 <= median(gaps) <= 3600 and cv <= cfg.beacon_max_cv and f['avg_packet_size'] <= 500:
                mark(data, 'C2_BEACON', .6, {'median_interval_seconds': median(gaps), 'interval_cv': cv})
        source, dest = ip_address(src), ip_address(dst)
        if source.is_private and not source.is_loopback and dest.is_global and duration >= 10 and f['total_bytes'] >= cfg.exfil_bytes and f.get('directional_byte_ratio', 0) >= .9:
            mark(data, 'POSSIBLE_EXFIL', .65, {'bytes': f['total_bytes'], 'directional_byte_ratio': f['directional_byte_ratio']})
    return out


def periodic_cadence(times, minimum_interval, maximum_cv):
    gaps = [end - start for start, end in zip(times, times[1:])]
    if not gaps or min(gaps) <= 0:
        return None
    interval = median(gaps)
    variability = pstdev(gaps) / mean(gaps)
    if minimum_interval <= interval <= 3600 and variability <= maximum_cv:
        return {'median_interval_seconds': interval, 'interval_cv': variability}
    return None


def detect_periodic_posts(flows, cfg):
    groups = defaultdict(list)
    for (src, dst, _, port, proto), flow in flows.items():
        if proto != 'TCP' or not ip_address(dst).is_global:
            continue
        source = ip_address(src)
        if not source.is_private or source.is_loopback or source.is_multicast:
            continue
        for request in flow.get('http_requests', []):
            if request['method'] == 'POST' and request['version'] == '1.0':
                groups[src, request['host'], port].append((request, flow))
    for (_, host, port), members in groups.items():
        if len(members) < cfg.http_post_flows:
            continue
        members.sort(key=lambda member: member[0]['time'])
        cadence = periodic_cadence([req['time'] for req, _ in members], 60, cfg.beacon_max_cv)
        if cadence is None:
            continue
        for req, flow in members:
            metrics = dict(cadence, http_host=host, destination_port=port,
                           distinct_directional_flows=len(members), request_time=req['time'])
            if req.get('frames'):
                metrics['evidence_frames'] = req['frames']
            mark(flow, 'HTTP_PERIODIC_POST', .65, metrics)


def detect_recurring_form_posts(flows, config):
    groups = defaultdict(dict)
    for key, flow in flows.items():
        client, server, _, port, proto = key
        if proto != 'TCP' or not ip_address(server).is_global or not flow.get('reverse_payload_packets'):
            continue
        for request in flow.get('http_requests', ()):
            size = request.get('declared_form_bytes', 0)
            if request['method'] == 'POST' and 1 <= size <= 1024:
                groups[client, server, port, request['host'], request['target_hash']][key] = request
    for (_, _, port, host, _), members in groups.items():
        if len(members) < max(8, config.http_post_flows):
            continue
        times = sorted(request['time'] for request in members.values())
        if times[-1] - times[0] < 300:
            continue
        gaps = [end - start for start, end in zip(times, times[1:]) if end > start]
        if len(gaps) < 7:
            continue
        interval = median(gaps)
        recurring = sum(abs(gap - interval) <= interval * .30 for gap in gaps)
        recurring_run = any(periodic_cadence(times[index:index + 6], 5, config.beacon_max_cv)
                            for index in range(len(times) - 5))
        if not 5 <= interval <= 600 or (recurring < max(5, len(gaps) // 3) and not recurring_run):
            continue
        for key, request in members.items():
            mark(flows[key], 'HTTP_RECURRING_FORM_POST', .65, dict(
                http_host=host, destination_port=port, median_interval_seconds=interval,
                recurring_intervals=recurring, distinct_directional_flows=len(members),
                request_time=request['time'], evidence_frames=request.get('frames', [])))


def detect_opaque_http_callbacks(flows):
    groups = defaultdict(dict)
    for key, flow in flows.items():
        client, server, _, port, proto = key
        if proto != 'TCP' or not flow.get('reverse_payload_packets') or not ip_address(server).is_global:
            continue
        for request in flow.get('http_requests', ()):
            if request.get('opaque_callback_query'):
                groups[client, server, port, request['host'], request['target_hash']][key] = request
    for (_, _, port, host, _), members in groups.items():
        if len(members) < 2:
            continue
        for key, request in members.items():
            mark(flows[key], 'HTTP_OPAQUE_QUERY_CALLBACK', .65, dict(
                http_host=host, destination_port=port, request_time=request['time'],
                distinct_directional_flows=len(members), evidence_frames=request.get('frames', [])))


def detect_recurring_http_queries(flows):
    groups = defaultdict(dict)
    for key, flow in flows.items():
        client, server, _, port, proto = key
        if proto != 'TCP' or not ip_address(server).is_global:
            continue
        for request in flow.get('http_requests', ()):
            if request.get('automated_query'):
                groups[client, server, port, request.get('agent_hash') or request['host']][key] = request
    for (_, _, port, _), members in groups.items():
        if len(members) < 8:
            continue
        by_route = defaultdict(list)
        for key, request in members.items():
            if flows[key].get('reverse_payload_packets'):
                by_route[request['host'], request['target_hash']].append(request)
        linked_hosts = set()
        linked_routes = set()
        for (host, route), requests in by_route.items():
            if len(requests) < 6:
                continue
            times = sorted(request['time'] for request in requests)
            gaps = [end - start for start, end in zip(times, times[1:]) if end > start]
            if len(gaps) < 5 or times[-1] - times[0] < 180:
                continue
            interval = median(gaps)
            consistent = sum(abs(gap - interval) <= interval * .30 for gap in gaps)
            if (20 <= interval <= 600 and consistent >= max(5, len(gaps) // 2)
                    or sum(r['encoded_query'] for r in requests) >= 6):
                linked_hosts.add(host)
                linked_routes.add(route)
        if not linked_hosts:
            continue
        # Repeated requests on at least two shared routes corroborate a virtual-host alias.
        routes_by_host = defaultdict(set)
        for (host, route), requests in by_route.items():
            if len(requests) >= 3:
                routes_by_host[host].add(route)
        alias_routes = defaultdict(set)
        for host, routes in routes_by_host.items():
            if host in linked_hosts:
                continue
            for anchor in linked_hosts:
                shared = routes & routes_by_host[anchor]
                if len(shared) >= 2:
                    alias_routes[host].update(shared)
        linked = [(key, request) for key, request in members.items()
                  if request['host'] in linked_hosts
                  or request['target_hash'] in linked_routes
                  or request['target_hash'] in alias_routes[request['host']]]
        for key, request in linked:
            mark(flows[key], 'HTTP_RECURRING_QUERY', .60, dict(
                http_host=request['host'], destination_port=port, request_time=request['time'],
                distinct_directional_flows=len(linked), evidence_frames=request.get('frames', [])))


def detect_c2_http_endpoint_activity(flows):
    episodes = defaultdict(list)
    for (client, server, source_port, port, protocol), flow in flows.items():
        for finding in flow['findings']:
            if finding['rule'] == 'HTTP_OPAQUE_QUERY_CALLBACK':
                metrics = finding['metrics']
                episodes[client, server, port, metrics['http_host']].append(
                    (metrics['request_time'], source_port, tuple(metrics['evidence_frames'])))
    for entries in episodes.values():
        entries.sort()

    for (client, server, source_port, port, protocol), flow in flows.items():
        if protocol != 'TCP' or not flow.get('reverse_payload_packets'):
            continue
        for request in flow.get('http_requests', ()):
            if request.get('opaque_callback_query'):
                continue
            entries = episodes.get((client, server, port, request['host']), ())
            stamp = request['time']
            end = bisect_left(entries, (stamp,))
            start = bisect_left(entries, (stamp - 45,))
            recent = [(time, frames) for time, anchor_port, frames in entries[start:end]
                      if anchor_port != source_port]
            if len(recent) >= 2:
                frames = set(request['frames'])
                frames.update(frame for _, anchor_frames in recent for frame in anchor_frames)
                mark(flow, 'C2_HTTP_ENDPOINT_ACTIVITY', .45, dict(
                    http_host=request['host'], destination_port=port, request_time=stamp,
                    preceding_callback_count=len(recent), evidence_frames=sorted(frames)))
                break


def detect_c2_http_referrer_links(flows):
    anchor_rules = {'HTTP_OPAQUE_QUERY_CALLBACK', 'HTTP_RECURRING_QUERY'}
    anchors = defaultdict(list)
    for key, flow in flows.items():
        for finding in flow['findings']:
            if finding['rule'] not in anchor_rules:
                continue
            stamp = finding['metrics']['request_time']
            frames = finding['metrics']['evidence_frames']
            for request in flow.get('http_page_requests', ()):
                if request.get('page_hash') and request['time'] == stamp and request['frames'] == frames:
                    anchors[key[0], request['page_hash']].append((stamp, key, tuple(frames)))
    for entries in anchors.values():
        entries.sort()

    for key, flow in flows.items():
        if not flow.get('reverse_payload_packets'):
            continue
        for request in flow.get('http_page_requests', ()):
            entries = anchors.get((key[0], request.get('referrer_hash')))
            if not entries:
                continue
            stamp = request['time']
            index = bisect_left(entries, (stamp,))
            if index == 0:
                continue
            anchor_time, anchor_key, anchor_frames = entries[index - 1]
            if key != anchor_key and stamp - anchor_time <= 120:
                mark(flow, 'C2_HTTP_REFERRER_LINK', .45, dict(
                    http_host=request['host'], destination_port=key[3],
                    anchor_time=anchor_time, anchor_source_port=anchor_key[2],
                    anchor_destination=anchor_key[1], anchor_destination_port=anchor_key[3],
                    evidence_frames=sorted(set(request['frames']) | set(anchor_frames))))
                break


def detect_c2_endpoint_connections(flows):
    anchor_rules = {'HTTP_ENCODED_CALLBACK', 'HTTP_OPAQUE_QUERY_CALLBACK',
                    'HTTP_RECURRING_FORM_POST', 'IRC_CHANNEL_CONTROL',
                    'MAIL_BOT_STATUS', 'TLS_MIMIC_BINARY_EXCHANGE'}
    window = 30 * 60
    anchors = defaultdict(list)
    for (client, server, source_port, port, protocol), flow in flows.items():
        if protocol != 'TCP' or not flow.get('tcp_payload_packets'):
            continue
        rule = next((item['rule'] for item in flow['findings'] if item['rule'] in anchor_rules), None)
        if rule:
            anchors[client, server, port].append((flow['start_time'], source_port, rule))
    for entries in anchors.values():
        entries.sort()

    for (client, server, _, port, protocol), flow in flows.items():
        if (protocol != 'TCP' or not flow.get('syn_count') or not flow.get('reverse_synack')
                or flow.get('tcp_payload_packets') or flow.get('reverse_payload_packets')
                or flow['duration'] > 60):
            continue
        entries = anchors.get((client, server, port))
        if not entries:
            continue
        stamp = flow['start_time']
        index = bisect_left(entries, (stamp,))
        candidates = entries[max(0, index - 1):index + 1]
        anchor_time, anchor_port, rule = min(candidates, key=lambda entry: abs(entry[0] - stamp))
        if abs(anchor_time - stamp) <= window:
            mark(flow, 'C2_ENDPOINT_CONNECTION', .45, dict(
                anchor_rule=rule, anchor_time=anchor_time, anchor_source_port=anchor_port,
                anchor_offset_seconds=anchor_time - stamp, destination_port=port))


def detect_cross_flow_patterns(analyzed_flows, config=None):
    """Two overlapping fixed windows; group by flow start, not every packet."""
    cfg = config or DetectionConfig()
    for offset in (0, cfg.window_seconds / 2):
        scans, attempts, flood = defaultdict(list), defaultdict(list), defaultdict(list)
        posts = defaultdict(dict)
        for key, data in analyzed_flows.items():
            src, dst, sport, dport, proto = key
            bucket = math.floor((data['start_time'] + offset) / cfg.window_seconds)
            if proto == 'TCP' and ip_address(src).is_private and not ip_address(src).is_loopback and ip_address(dst).is_global:
                for req in data.get('http_requests', []):
                    if req['method']=='POST' and req['version']=='1.0':
                        group=(math.floor((req['time']+offset)/cfg.window_seconds),src,req['host'])
                        posts[group][key]=(data,req)
            if proto == 'TCP' and data.get('syn_count', 0) and data['packet_count'] <= 4:
                scans[(bucket, src)].append((key, data))
            if proto == 'TCP' and data.get('syn_count', 0) and data['packet_count'] <= 10 and dport in AUTH_PORTS:
                attempts[(bucket, src, dst, dport)].append((key, data))
            if (0 < data['duration'] <= cfg.window_seconds and data['packet_count'] >= 20
                    and not uncorroborated_tcp_rate(proto, data)):
                flood[(bucket, dst, dport, proto)].append((key, data))
        for (_,src,host), group in posts.items():
            if len(group) >= cfg.http_post_flows:
                for data, req in group.values():
                    metrics={'http_host':host,'distinct_directional_flows':len(group),'window_seconds':cfg.window_seconds,'request_time':req['time']}
                    if req['frame'] is not None: metrics['evidence_frame']=req['frame']
                    if req.get('frames'):metrics['evidence_frames']=req['frames']
                    mark(data,'HTTP_REPEATED_POST',.65,metrics)
        for group in scans.values():
            targets = len({(k[1], k[3]) for k, _ in group})
            if targets >= cfg.scan_targets:
                for _, data in group:
                    mark(data, 'PORT_SCAN', .7, {'distinct_targets': targets, 'window_seconds': cfg.window_seconds})
        for group in attempts.values():
            if len(group) >= cfg.repeated_attempts:
                for _, data in group:
                    outcome = ('reset_before_handshake' if data.get('reverse_rst') and not data.get('reverse_synack') else 'outcome_unconfirmed')
                    mark(data, 'BRUTE_FORCE', .55, {'short_connection_flows': len(group), 'window_seconds': cfg.window_seconds, 'connection_outcome': outcome})
        for group in flood.values():
            sources = len({key[0] for key, _ in group})
            aggregate_pps = sum(d['packet_count'] for _, d in group) / cfg.window_seconds
            if sources >= cfg.ddos_sources and aggregate_pps >= cfg.flood_pps:
                for _, data in group:
                    mark(data, 'DDOS', .75, {'distinct_sources': sources, 'window_normalized_pps': aggregate_pps, 'window_seconds': cfg.window_seconds})
    expanded_cross_flow(analyzed_flows, cfg)
    detect_periodic_posts(analyzed_flows, cfg)
    detect_recurring_form_posts(analyzed_flows, cfg)
    detect_opaque_http_callbacks(analyzed_flows)
    detect_recurring_http_queries(analyzed_flows)
    detect_c2_http_referrer_links(analyzed_flows)
    detect_c2_http_endpoint_activity(analyzed_flows)
    detect_c2_endpoint_connections(analyzed_flows)
    return analyzed_flows


# These groups use short directional flows and overlapping start-time windows.
# They are heuristics, not protocol/authentication ground truth.
LOCAL_SERVICES = AUTH_PORTS | {135, 139, 5985, 5986}
UDP_EXCLUSIONS = {53, 67, 68, 123, 137, 138, 161, 162, 443, 1900, 5353, 5355}


def expanded_cross_flow(flows, cfg):
    for offset in (0, cfg.window_seconds / 2):
        groups = defaultdict(list)
        for key, d in flows.items():
            src, dst, sp, dp, proto = key
            if d['duration'] > cfg.window_seconds: continue
            bucket = math.floor((d['start_time'] + offset) / cfg.window_seconds)
            source, dest = ip_address(src), ip_address(dst)
            if source.is_multicast or dest.is_multicast or source.is_loopback or dest.is_loopback: continue
            def add(rule, *parts): groups[(rule,bucket,*parts)].append((key,d))
            short_start = proto == 'TCP' and d.get('syn_count',0) and d['packet_count'] <= 10 and not d.get('tcp_payload_packets',0)
            if short_start and not d.get('reverse_synack',0) and not d.get('reverse_payload_packets',0):
                add('HORIZONTAL_SCAN',src,dp)
                if dp in AUTH_PORTS: add('DISTRIBUTED_AUTH_ATTEMPTS',dst,dp)
            if proto == 'TCP' and d.get('syn_count',0) and dp in LOCAL_SERVICES and source.is_private and dest.is_private:
                add('INTERNAL_SERVICE_FANOUT',src)
            if proto == 'UDP' and dp not in UDP_EXCLUSIONS and sp not in UDP_EXCLUSIONS and d['packet_count'] <= 3 and not d.get('reverse_packets',0) and dest.is_global:
                add('UDP_PROBE_FANOUT',src)
            if proto in ('TCP','UDP') and dp != 53 and (proto!='UDP' or dp not in UDP_EXCLUSIONS) and dp not in LOCAL_SERVICES and source.is_private and dest.is_global and d['duration'] <= 3 and d['total_bytes'] <= 4000 and (proto=='UDP' or d.get('syn_count',0)):
                add('CROSS_FLOW_BEACON',src,dst,dp,proto)
            if proto in ('TCP','UDP') and dp==53:
                if d.get('dns_queries',0): add('DNS_TXT_BURST',src,dst)
                if d.get('dns_long_queries',0): add('DNS_LONG_QUERY_FANOUT',src,dst)
            if proto in ('TCP','UDP') and sp==53 and d.get('dns_responses',0): add('DNS_NXDOMAIN_BURST',dst,src)
            if proto=='TCP' and d.get('http_rejections',0): add('HTTP_AUTH_REJECTION_BURST',dst,src,sp)
            if proto in ('TCP','UDP') and source.is_private and dest.is_global and d['total_bytes'] >= 100_000:
                add('POSSIBLE_AGGREGATE_EXFIL',src,dst)
        for (rule,_,*parts), members in groups.items():
            n=len(members); metrics={'distinct_directional_flows':n,'window_seconds':cfg.window_seconds}
            fired=False
            if rule in ('HORIZONTAL_SCAN','INTERNAL_SERVICE_FANOUT'):
                hosts=len({k[1] for k,d in members}); metrics['distinct_destination_hosts']=hosts
                fired=hosts >= (cfg.horizontal_scan_hosts if rule=='HORIZONTAL_SCAN' else cfg.internal_service_hosts)
            elif rule=='DISTRIBUTED_AUTH_ATTEMPTS':
                sources=len({k[0] for k,d in members}); metrics['distinct_sources']=sources; fired=sources>=cfg.distributed_auth_sources
            elif rule=='UDP_PROBE_FANOUT':
                targets=len({(k[1],k[3]) for k,d in members}); metrics['distinct_targets']=targets; fired=targets>=cfg.udp_probe_targets
            elif rule=='CROSS_FLOW_BEACON' and n>=cfg.cross_flow_beacon_min:
                times=sorted(d['start_time'] for k,d in members); gaps=[b-a for a,b in zip(times,times[1:])]
                avg=mean(gaps) if gaps else 0; cv=pstdev(gaps)/avg if avg>0 else math.inf
                if 2<=median(gaps)<=60 and cv<=cfg.beacon_max_cv:
                    metrics.update(median_interval_seconds=median(gaps),interval_cv=cv); fired=True
            elif rule in ('DNS_TXT_BURST','DNS_NXDOMAIN_BURST'):
                field,total_field,threshold=('dns_txt','dns_queries',cfg.dns_txt_min) if rule=='DNS_TXT_BURST' else ('dns_nxdomain','dns_responses',cfg.dns_nxdomain_min)
                hits=sum(d.get(field,0) for k,d in members); total=sum(d.get(total_field,0) for k,d in members)
                metrics.update(observations=hits,total_dns_observations=total,ratio=hits/total if total else 0)
                fired=hits>=threshold and total>0 and hits/total>=.8
            elif rule=='DNS_LONG_QUERY_FANOUT': fired=n>=cfg.dns_long_query_flows
            elif rule=='HTTP_AUTH_REJECTION_BURST': fired=n>=cfg.http_rejection_flows
            elif rule=='POSSIBLE_AGGREGATE_EXFIL':
                sent=sum(d['total_bytes'] for k,d in members); reverse=sum(d.get('reverse_bytes',0) for k,d in members)
                ratio=sent/(sent+reverse) if sent+reverse else 0
                metrics.update(bytes=sent,directional_byte_ratio=ratio); fired=n>=cfg.aggregate_exfil_flows and sent>=cfg.aggregate_exfil_bytes and ratio>=.9
            if fired:
                for key,d in members:
                    outcome = ('reset_before_handshake' if d.get('reverse_rst') and not d.get('reverse_synack') else 'outcome_unconfirmed')
                    mark(d,rule,.55,dict(metrics, connection_outcome=outcome)
                         if rule == 'CROSS_FLOW_BEACON' and key[4] == 'TCP' else metrics)
    return flows
