"""Bounded HTTP attachment and MQTT cadence metadata for native offline triage."""
from collections import Counter, OrderedDict, defaultdict
from urllib.parse import urlsplit
import re

from .http_metadata import normalize_domain
from .threat_detector import periodic_cadence

_ATTACHMENT = re.compile(rb'attachment;[ \t]*filename="([a-z0-9_. -]{1,128})"', re.I)
_STATUS = re.compile(rb'HTTP/1\.[01] (\d{3})(?: .*)?')


def attachment_headers(lines):
    headers = defaultdict(list)
    for line in lines:
        name, sep, value = line.partition(b':')
        if sep:
            headers[name.lower()].append(value.strip())
    disposition = headers[b'content-disposition']
    length = headers[b'content-length']
    if ([value.lower() for value in headers[b'content-type']] != [b'application/octet-stream'] or
            headers[b'transfer-encoding'] or len(disposition) != 1 or len(length) != 1):
        return None
    filename = _ATTACHMENT.fullmatch(disposition[0])
    if filename and re.fullmatch(rb'[1-9][0-9]{0,11}', length[0]):
        return {'filename': filename[1].decode('ascii'), 'declared_bytes': int(length[0]),
                'content_type': headers[b'content-type'][0].decode('ascii')}
    return None


_MANIFEST_SECTION = re.compile(rb'^\[[a-zA-Z][a-zA-Z0-9_-]{0,63}\]$')
_EXECUTABLE_NAME = re.compile(r'[a-z0-9_.-]{1,120}\.exe', re.I)


def cleartext_update_references(headers, body):
    fields_by_header = defaultdict(list)
    for line in headers:
        name, sep, value = line.partition(b':')
        if sep:
            fields_by_header[name.lower()].append(value.strip().lower())
    types = [value.split(b';', 1)[0].strip() for value in fields_by_header[b'content-type']]
    if types != [b'text/plain'] or fields_by_header[b'content-encoding'] not in ([], [b'identity']):
        return []
    transfer = fields_by_header[b'transfer-encoding']
    if transfer:
        if transfer != [b'chunked']:
            return []
        # Keep only chunks whose size and terminating CRLF are present in the capture.
        chunks = []
        while body:
            size, separator, rest = body.partition(b'\r\n')
            if not separator or not re.fullmatch(rb'[a-fA-F0-9]{1,8}', size):
                break
            length = int(size, 16)
            if length == 0 or rest[length:length + 2] != b'\r\n':
                break
            chunks.append(rest[:length])
            body = rest[length + 2:]
        body = b''.join(chunks)
    # The response buffer is bounded by the caller. Ignore a clipped final line.
    sections = []
    fields = None
    for raw in body.split(b'\n')[:-1]:
        line = raw.strip()
        if line.startswith(b'['):
            fields = None
            if _MANIFEST_SECTION.fullmatch(line):
                fields = defaultdict(list)
                sections.append(fields)
        elif fields is not None:
            key, sep, value = line.partition(b'=')
            if sep and key.lower() in (b'url', b'md5'):
                fields[key.lower()].append(value.strip())
    references = []
    for fields in sections:
        urls, digests = fields[b'url'], fields[b'md5']
        if (len(urls) != 1 or len(digests) != 1 or not re.fullmatch(rb'[!-~]+', urls[0])
                or not re.fullmatch(rb'[a-fA-F0-9]{32}', digests[0])):
            continue
        try:
            url = urlsplit(urls[0].decode('ascii'))
            host = normalize_domain(url.hostname or '')
            port = url.port
        except (ValueError, UnicodeError):
            continue
        filename = url.path.rsplit('/', 1)[-1]
        if (url.scheme == 'http' and host and url.username is None and url.password is None
                and _EXECUTABLE_NAME.fullmatch(filename)):
            references.append(dict(download_host=host, download_port=port or 80,
                                   filename=filename, declared_md5=digests[0].decode('ascii').lower()))
    return references


def mqtt_connect(payload):
    # MQTT CONNECT has fixed flags and a protocol name after Remaining Length.
    if not payload.startswith(b'\x10'):
        return False
    remaining = 0
    for offset, byte in enumerate(payload[1:5]):
        remaining += (byte & 127) << (7 * offset)
        if byte < 128:
            start = offset + 2
            return (10 <= remaining <= len(payload) - start and
                    payload[start:start + 7] in (b'\x00\x04MQTT\x04', b'\x00\x04MQTT\x05'))
    return False


class CaptureObservations:
    def __init__(self):
        self.pending = OrderedDict()
        self.attachments = []
        self.update_references = []
        self.mqtt = defaultdict(dict)
        self.limited = False

    def observe(self, packet, request=None):
        key = (packet.scope, packet.src, packet.dst, packet.sport, packet.dport)
        reverse = (packet.scope, packet.dst, packet.src, packet.dport, packet.sport)
        if packet.flags & 2 and not packet.flags & 16:
            self.pending.pop(key, None)
            self.pending.pop(reverse, None)
        if request:
            meta, frames, stamp = request
            if meta['method'] != 'GET':
                self.pending.pop(key, None)
                return
            if key not in self.pending and len(self.pending) >= 4096:
                self.pending.popitem(last=False)
                self.limited = True
            self.pending[key] = (meta['host'], frames, stamp, meta.get('user_agent'))
        elif reverse in self.pending and packet.data.startswith(b'HTTP/1.'):
            head, sep, body = packet.data[:8192].partition(b'\r\n\r\n')
            start, *lines = head.split(b'\r\n')
            status = _STATUS.fullmatch(start) if sep else None
            if status and int(status[1]) >= 200:
                host, frames, stamp, user_agent = self.pending.pop(reverse)
                timely_success = status[1] == b'200' and 0 <= packet.timestamp - stamp <= 60
                attachment = attachment_headers(lines) if timely_success else None
                if timely_success:
                    for reference in cleartext_update_references(lines, body):
                        if len(self.update_references) >= 1000:
                            self.limited = True
                            break
                        self.update_references.append(dict(reference, manifest_host=host,
                           client=packet.dst, server=packet.src, request_frames=frames,
                           response_frames=list(packet.frames or (packet.frame,))))
                if attachment:
                    if len(self.attachments) < 1000:
                        self.attachments.append(dict(attachment, http_host=host,
                            client=packet.dst, client_port=packet.dport, server=packet.src, server_port=packet.sport,
                            response_time=packet.timestamp, user_agent=user_agent,
                            mz_magic=(body.startswith(b'MZ') if len(body) >= 2 else None),
                            request_frames=frames, response_frames=list(packet.frames or (packet.frame,))))
                    else:
                        self.limited = True
        if packet.flags & 5:
            self.pending.pop(key, None)
            self.pending.pop(reverse, None)
        if packet.dport == 1883 and mqtt_connect(packet.data):
            group = (packet.scope, packet.src, packet.dst)
            if group not in self.mqtt and len(self.mqtt) >= 256:
                self.limited = True
                return
            flows = self.mqtt[group]
            if packet.sport not in flows and len(flows) >= 4096:
                self.limited = True
                return
            flows.setdefault(packet.sport, (packet.timestamp, packet.frame))

    def report(self, config):
        cadence = []
        for (_, source, destination), flows in self.mqtt.items():
            if len(flows) < config.cross_flow_beacon_min:
                continue
            ordered = sorted(flows.values())
            metrics = periodic_cadence([stamp for stamp, _ in ordered], 60, config.beacon_max_cv)
            if metrics:
                cadence.append(dict(metrics, source=source, destination=destination, destination_port=1883,
                                    distinct_connections=len(flows), evidence_frames=[frame for _, frame in ordered],
                                    severity='informational'))
        return {'http_attachments': self.attachments, 'periodic_mqtt': cadence,
                'http_update_references': self.update_references, 'limit_reached': self.limited,
                'note': 'HTTP attachments reflect declared headers. Transfer completion, file contents and execution are unverified.'}


def cross_domain_post_groups(flows):
    """Summarize similarly shaped cleartext POSTs across hostnames."""
    groups = defaultdict(list)
    for key, flow in flows.items():
        client, _, _, port, protocol = key
        if protocol != 'TCP':
            continue
        for request in flow.get('http_requests', ()):
            if 'post_shape' in request:
                groups[client, port, request['post_shape']].append((key, request))

    leads = []
    for (client, port, _), members in groups.items():
        requests = [request for _, request in members]
        host_counts = Counter(request['host'] for request in requests)
        domains = sorted(host_counts)
        flow_keys = {key for key, _ in members}
        addresses = {key[1] for key in flow_keys}
        repeated_hosts = sum(count >= 2 for count in host_counts.values())
        if len(domains) < 4:
            continue
        stamps = [request['time'] for request in requests]
        frames = sorted({frame for request in requests for frame in request['frames'] if frame is not None})
        leads.append(dict(
            client=client, destination_port=port, distinct_hostnames=len(domains),
            observed_flow_host_pairs=len(requests), distinct_flows=len(flow_keys),
            distinct_destination_addresses=len(addresses), repeated_hostnames=repeated_hosts,
            sample_hostnames=domains[:16],
            first_seen=min(stamps), last_seen=max(stamps),
            evidence_frame_count=len(frames), sample_evidence_frames=frames[:32]))
    leads.sort(key=lambda lead: (-lead['distinct_hostnames'], -lead['observed_flow_host_pairs'],
                                 lead['first_seen'], lead['client'], lead['destination_port']))
    return dict(cross_domain_post_groups=leads[:25], total_groups=len(leads))
