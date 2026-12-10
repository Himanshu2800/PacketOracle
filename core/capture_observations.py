"""Bounded HTTP attachment and MQTT cadence metadata for native offline triage."""
from collections import OrderedDict, defaultdict
import re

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
                attachment = attachment_headers(lines) if status[1] == b'200' else None
                if attachment and 0 <= packet.timestamp - stamp <= 60:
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
                'limit_reached': self.limited,
                'note': 'HTTP attachments reflect declared headers. Transfer completion, file contents and execution are unverified.'}
