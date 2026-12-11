"""Bounded evidence for outbound recon, direct TCP transfers and service contacts."""
from collections import defaultdict
from ipaddress import ip_address
from datetime import datetime, timezone
from hashlib import sha256
import re
from struct import unpack_from

from .threat_detector import mark, periodic_cadence

LOOKUPS = {'ip-api.com', 'checkip.dyndns.org', 'reallyfreegeoip.org',
           'api.ipify.org', 'ipinfo.io', 'icanhazip.com', 'ifconfig.me'}
STANDARD_PORTS = {20, 21, 22, 23, 25, 53, 80, 110, 143, 443, 445, 465, 587,
                  853, 993, 995, 1883, 3389, 8000, 8080, 8443}
SMTP_PORTS = {25, 465, 587}
HTTP_START = re.compile(rb'^(?:GET|POST|HEAD|PUT|DELETE|OPTIONS|PATCH|CONNECT) |^HTTP/')
LENGTH_PREFIX = re.compile(rb'([1-9][0-9]{0,3})\x00')
LIMIT = 10000
RECON_SECONDS = 120
UPLOAD_BYTES = 50 * 1024
FOLLOWUP_SECONDS = 600
SUSTAINED_SECONDS = 120
LARGE_PAYLOAD_BYTES = 256 * 1024


def dns_answer_addresses(payload):
    """Read only complete A/AAAA answer records in a standard DNS response."""
    if len(payload) < 12:
        return ()
    _, flags, questions, answers = unpack_from('!HHHH', payload)
    if flags & 0xfa0f != 0x8000 or questions > 16 or answers > 64:
        return ()
    offset = 12

    def skip_name():
        nonlocal offset
        for _ in range(128):
            length = payload[offset]
            offset += 1
            if length == 0:
                return
            if length & 0xc0 == 0xc0:
                if offset >= len(payload):
                    raise ValueError
                pointer = ((length & 63) << 8) | payload[offset]
                if not 12 <= pointer < offset - 1:
                    raise ValueError
                offset += 1
                return
            if length > 63 or offset + length > len(payload):
                raise ValueError
            offset += length
        raise ValueError

    addresses = []
    try:
        for _ in range(questions):
            skip_name()
            if offset + 4 > len(payload):
                return ()
            offset += 4
        for _ in range(answers):
            skip_name()
            if offset + 10 > len(payload):
                return ()
            kind, klass, _, size = unpack_from('!HHIH', payload, offset)
            offset += 10
            if offset + size > len(payload):
                return ()
            if klass == 1 and (kind, size) in ((1, 4), (28, 16)):
                addresses.append(str(ip_address(payload[offset:offset + size])))
            offset += size
    except (IndexError, ValueError):
        return ()
    return addresses


class OutboundActivity:
    def __init__(self):
        self.resolved = {}
        self.lookups = defaultdict(list)
        self.connections = {}
        self.framed_records = {}
        self.limited = False
        self.dns_limited = False

    def observe(self, p, names, request):
        if p.sport == 53 and p.proto in ('UDP', 'TCP'):
            data = p.data
            if p.proto == 'TCP':
                size = int.from_bytes(data[:2], 'big')
                data = data[2:2 + size] if size and len(data) >= size + 2 else b''
            for address in dns_answer_addresses(data):
                key = (p.scope, p.dst, address)
                if key in self.resolved or len(self.resolved) < LIMIT:
                    self.resolved[key] = min(p.timestamp, self.resolved.get(key, p.timestamp))
                else:
                    self.dns_limited = True
                    self.limited = True
        for role, host in names:
            if role == 'dns_query' and host in LOOKUPS:
                key = (p.scope, p.src)
                if key in self.lookups or len(self.lookups) < LIMIT:
                    items = self.lookups[key]
                    if len(items) < 128:
                        items.append((p.timestamp, host, p.frame))
                    else:
                        self.limited = True
                else:
                    self.limited = True
        if p.proto != 'TCP':
            return
        self.observe_framed_record(p)
        is_start = p.flags & 18 == 2
        key = (p.src, p.dst, p.sport, p.dport, 'TCP')
        if key not in self.connections:
            src = ip_address(p.src)
            if not is_start or not src.is_private or src.is_loopback or not ip_address(p.dst).is_global:
                return
            if len(self.connections) >= LIMIT:
                self.limited = True
                return
            self.connections[key] = dict(scope=p.scope, start=p.timestamp, frame=p.frame, payload=0,
                                        markers=[], recognized=False, service=None, service_frame=None, starttls=False)
        conn = self.connections[key]
        conn['payload'] += len(p.data)
        if request or HTTP_START.match(p.data) or p.data.startswith(b'\x16\x03'):
            conn['recognized'] = True
        for role, host in names:
            if role == 'tls_sni':
                conn['recognized'] = True
                if host == 'api.telegram.org' or key[3] in SMTP_PORTS:
                    conn['service'], conn['service_frame'] = host, p.frame
        if key[3] in SMTP_PORTS and re.search(rb'(?im)(?:^|\n)STARTTLS\r?\n', p.data[:4096]):
            conn['starttls'] = True
        if len(conn['markers']) < 6 and b'|Ghost|' in p.data[:8192]:
            conn['markers'].append(p.frame)

    def observe_framed_record(self, packet):
        match = LENGTH_PREFIX.match(packet.data)
        if not match:
            return
        size = int(match[1])
        if size < 16 or size % 16 or match.end() + size != len(packet.data):
            return
        key = packet.scope, (packet.src, packet.dst, packet.sport, packet.dport, 'TCP')
        records = self.framed_records.get(key)
        if records is None:
            if len(self.framed_records) >= LIMIT:
                self.limited = True
                return
            records = self.framed_records[key] = {}
        if len(records) < 64:
            records.setdefault(sha256(packet.data).digest(), (size, packet.frame))

    def mark_framed_exchanges(self, flows):
        for (scope, key), outbound in self.framed_records.items():
            client, server, source_port, port, protocol = key
            if len(outbound) < 8 or port in STANDARD_PORTS or not ip_address(client).is_private:
                continue
            if not ip_address(server).is_global:
                continue
            reverse = server, client, port, source_port, protocol
            inbound = self.framed_records.get((scope, reverse), {})
            sizes = {size for size, _ in outbound.values()}
            if len(inbound) < 2 or len(sizes) < 3 or key not in flows:
                continue
            frames = sorted({frame for _, frame in (*outbound.values(), *inbound.values())})
            mark(flows[key], 'BIDIRECTIONAL_FRAMED_TCP', .60, dict(
                outbound_record_count=len(outbound), inbound_record_count=len(inbound),
                outbound_body_sizes=sorted(sizes), evidence_frames=frames[:32]))

    def summarize(self, flows, config):
        self.mark_framed_exchanges(flows)
        clusters = []
        first_recon = {}
        for (scope, client), items in self.lookups.items():
            items.sort()
            for i, (start, _, _) in enumerate(items):
                window = [item for item in items[i:] if item[0] - start <= RECON_SECONDS]
                services = sorted({item[1] for item in window})
                if len(services) >= 2:
                    cluster = dict(client=client, start_time=start, end_time=window[-1][0],
                                   services=services, evidence_frames=sorted({w[2] for w in window}))
                    clusters.append(cluster)
                    first_recon[scope, client] = cluster
                    break

        services = []
        families = defaultdict(list)
        reconnects = defaultdict(list)
        for key, conn in self.connections.items():
            flow = flows.get(key)
            if flow is None:
                continue
            client, dst, _, port, _ = key
            scope = conn['scope']
            prior_dns = self.resolved.get((scope, client, dst), float('inf')) <= conn['start']
            if conn['service'] == 'api.telegram.org' or (port in SMTP_PORTS and flow.get('reverse_payload_packets', 0)):
                services.append(dict(client=client, destination=dst, port=port,
                    service='telegram_api' if conn['service'] == 'api.telegram.org' else 'smtp',
                    server_name=conn['service'], starttls_observed=conn['starttls'],
                    observed_outbound_payload_bytes=conn['payload'],
                    observed_inbound_payload_bytes=flow.get('reverse_payload_bytes', 0),
                    start_time=conn['start'],
                    evidence_frames=[conn['service_frame'] or conn['frame']]))
            if port in STANDARD_PORTS or conn['recognized']:
                continue
            if not conn['payload'] and not flow.get('reverse_payload_packets', 0):
                reconnects[(scope, client, dst, port)].append((conn['start'], key, conn['frame']))
            if prior_dns or self.dns_limited or not conn['payload'] or not flow.get('reverse_payload_packets', 0):
                continue
            metrics = dict(destination_port=port, duration_seconds=flow['duration'],
                           observed_outbound_payload_bytes=conn['payload'],
                           observed_inbound_payload_bytes=flow.get('reverse_payload_bytes', 0),
                           prior_dns_answer_observed=False, marker_frames=conn['markers'],
                           evidence_frames=sorted({conn['frame'], *conn['markers']}))
            inbound = metrics['observed_inbound_payload_bytes']
            total = conn['payload'] + inbound
            if total >= LARGE_PAYLOAD_BYTES or (flow['duration'] >= SUSTAINED_SECONDS and total >= 16 * 1024):
                mark(flow, 'DIRECT_TCP_ACTIVITY', .65 if total >= LARGE_PAYLOAD_BYTES else .55, metrics)
            families[(scope, client, dst, port)].append((key, conn['start'], metrics))

        episodes = []
        for (scope, client, dst, port), group in families.items():
            group.sort(key=lambda item: item[1])
            recon = first_recon.get((scope, client))
            uploads = [item for item in group if flows[item[0]]['directional_byte_ratio'] >= .80]
            anchor = next((item for item in group
                           if item[2]['duration_seconds'] >= SUSTAINED_SECONDS
                           and item[2]['observed_inbound_payload_bytes'] >= LARGE_PAYLOAD_BYTES
                           and item[2]['observed_inbound_payload_bytes'] >= 4 * item[2]['observed_outbound_payload_bytes']), None)
            followups = [item for item in uploads if anchor and 0 < item[1] - anchor[1] <= FOLLOWUP_SECONDS]
            high = (len(followups) >= 2
                    and sum(item[2]['observed_outbound_payload_bytes'] for item in followups) >= UPLOAD_BYTES)
            if high:
                uploads = followups
                members = [anchor, *uploads]
                start = anchor[1]
            elif recon:
                start = recon['start_time']
                members = [item for item in group if 0 <= item[1] - start <= FOLLOWUP_SECONDS]
                uploads = [item for item in uploads if 0 <= item[1] - start <= FOLLOWUP_SECONDS]
                if not any(any(f['rule'] == 'DIRECT_TCP_ACTIVITY' for f in flows[key]['findings'])
                           for key, _, _ in members):
                    continue
            else:
                continue
            outbound = sum(item[2]['observed_outbound_payload_bytes'] for item in uploads)
            if outbound < UPLOAD_BYTES:
                continue
            related_recon = recon if recon and abs(start - recon['start_time']) <= RECON_SECONDS else None
            rule = 'DIRECT_TCP_FOLLOWUP_UPLOAD' if high else 'DIRECT_TCP_UPLOAD_AFTER_RECON'
            for key, _, metrics in uploads:
                mark(flows[key], rule, .70,
                     dict(metrics, aggregate_observed_upload_bytes=outbound, upload_flow_count=len(uploads)))
            episodes.append(dict(source=client, destination=dst, destination_port=port,
                start_time=min(start, related_recon['start_time']) if related_recon else start,
                recon=related_recon, outbound_payload_bytes=outbound, directional_sequence=high,
                flow_keys=[key for key, _, _ in members]))
        for (_, _, _, port), group in reconnects.items():
            group.sort()
            if len(group) < 6:
                continue
            for i in range(len(group) - 5):
                block = group[i:i + 6]
                cadence = periodic_cadence([t for t, _, _ in block], 2, config.beacon_max_cv)
                if cadence:
                    for _, key, frame in block:
                        flow = flows[key]
                        outcome = ('reset_before_handshake' if flow.get('reverse_rst') and
                                   not flow.get('reverse_synack') else 'outcome_unconfirmed')
                        metrics = dict(cadence, destination_port=port, connection_outcome=outcome,
                                       evidence_frames=[frame], attempts_in_cadence=len(block),
                                       cadence_scope='capture')
                        existing = next((f for f in flow['findings'] if f['rule'] == 'CROSS_FLOW_BEACON'), None)
                        if existing:
                            existing['metrics'].update(metrics)
                        else:
                            mark(flow, 'TCP_PERIODIC_CONNECTION_ATTEMPT', .55, metrics)
        return dict(recon_clusters=clusters, service_contacts=services, limit_reached=self.limited), episodes


def outbound_incidents(timeline, episodes, services):
    by_key = {(e['source'], e['destination'], e['source_port'], e['destination_port'], e['protocol']):e
              for e in timeline}
    result = []
    for episode in episodes:
        members = [by_key[key] for key in episode['flow_keys'] if key in by_key]
        if not members:
            continue
        identifiers = sorted(e['finding_id'] for e in members)
        recon = episode['recon']
        result.append(dict(incident_id=sha256(''.join(identifiers).encode()).hexdigest(),
            severity='high' if episode['directional_sequence'] else 'medium',
            score=.80 if episode['directional_sequence'] else .65,
            title='Inbound-dominant TCP session followed by outbound transfers' if episode['directional_sequence']
                  else 'IP/geolocation lookups and direct TCP transfers',
            source=episode['source'], destination=episode['destination'],
            destination_port=episode['destination_port'],
            candidate_attack_techniques=(['T1016.001'] if recon else []) + ['T1095', 'T1041'],
            first_utc=datetime.fromtimestamp(episode['start_time'], timezone.utc).isoformat(),
            last_utc=max(e['end_utc'] for e in members), unique_flow_count=len(members),
            sample_flow_finding_ids=identifiers[:10], recon=recon,
            observed_outbound_payload_bytes=episode['outbound_payload_bytes'],
            service_contacts=[contact for contact in services if contact['client'] == episode['source']
                and 0 <= contact['start_time'] - episode['start_time'] <= FOLLOWUP_SECONDS][:10],
            evidence_frames=sorted({n for e in members for f in e['findings']
                                    for n in f['metrics'].get('evidence_frames', [])})))
    return result
