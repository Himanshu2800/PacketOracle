"""Bounded metadata for sizeable cleartext uploads to literal public addresses."""
from ipaddress import ip_address
import re

from .threat_detector import mark

_HTTP_POST = re.compile(rb'POST [^\x00-\x20]{1,2048} HTTP/1\.[01]$')
_DIGITS = re.compile(rb'[0-9]{1,12}')
MIN_UPLOAD_BYTES = 1024 * 1024


def direct_upload_metadata(packet):
    if not packet.data.startswith(b'POST '):
        return None
    head, sep, _ = packet.data[:8192].partition(b'\r\n\r\n')
    start, *headers = head.split(b'\r\n')
    if not sep or not _HTTP_POST.fullmatch(start):
        return None
    fields = {}
    for header in headers:
        key, delimiter, value = header.partition(b':')
        key = key.lower()
        if not delimiter or key in fields:
            return None
        fields[key] = value.strip()
    address = ip_address(packet.dst)
    source = ip_address(packet.src)
    host = fields.get(b'host', b'')
    expected = str(address) if address.version == 4 else f'[{address}]'
    if not source.is_private or source.is_loopback or not address.is_global:
        return None
    if host.lower() not in (expected.encode(), f'{expected}:{packet.dport}'.encode()):
        return None
    if b'transfer-encoding' in fields:
        return None
    media_type = fields.get(b'content-type', b'').split(b';', 1)[0].strip().lower()
    length = fields.get(b'content-length', b'')
    if media_type != b'multipart/form-data' or not _DIGITS.fullmatch(length):
        return None
    declared = int(length)
    if declared >= MIN_UPLOAD_BYTES:
        return dict(declared_bytes=declared, content_type='multipart/form-data',
                    evidence_frames=list(packet.frames or (packet.frame,)))
    return None


def mark_direct_uploads(flows, candidates):
    for key, metrics in candidates.items():
        flow = flows.get(key)
        if (flow and flow['total_bytes'] >= metrics['declared_bytes']
                and flow.get('reverse_packets', 0) and flow['directional_byte_ratio'] >= .85):
            mark(flow, 'HTTP_DIRECT_IP_UPLOAD', .60, dict(metrics,
                 captured_flow_bytes=flow['total_bytes'], directional_byte_ratio=flow['directional_byte_ratio']))
