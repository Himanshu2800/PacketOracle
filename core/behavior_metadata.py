"""Bounded protocol metadata shared by native, Scapy and replay parsers.
No DNS names, HTTP response bodies or credentials retained by these helpers.
"""
import re

_STATUS = re.compile(rb'HTTP/1\.[01] ([1-5][0-9]{2})(?: [^\r\n]*)?\r\n')


def dns_metadata(payload, tcp=False):
    if tcp:
        if len(payload) < 2: return {}
        size = int.from_bytes(payload[:2], 'big')
        if size < 12 or size > len(payload)-2: return {}
        payload = payload[2:2+size]
    if len(payload) < 12 or int.from_bytes(payload[4:6], 'big') != 1: return {}
    flags = int.from_bytes(payload[2:4], 'big')
    if flags & 0x7800: return {}  # standard queries/responses only
    pos, end, length, seen = 12, None, 0, set()
    while pos < len(payload):
        n = payload[pos]; pos += 1
        if n == 0: break
        if n & 0xc0 == 0xc0:
            if pos >= len(payload): return {}
            dest = ((n & 63) << 8) | payload[pos]
            if dest < 12 or dest in seen or len(seen) >= 16: return {}
            seen.add(dest)
            if end is None: end = pos+1
            pos = dest; continue
        if n > 63 or pos+n > len(payload): return {}
        length += n+1; pos += n
        if length > 254: return {}
    else: return {}
    pos = end if end is not None else pos
    if pos+4 > len(payload) or not length: return {}
    if int.from_bytes(payload[pos+2:pos+4], 'big') != 1: return {}
    if flags & 0x8000:
        return {'dns_response': True, 'dns_nxdomain': (flags & 15)==3}
    return {'dns_length': length-1, 'dns_txt': int.from_bytes(payload[pos:pos+2], 'big')==16}


def enrich_record(row, payload, flags=0):
    proto, sp, dp = row['protocol'], row['sport'], row['dport']
    if proto == 'TCP':
        row['tcp_flags'] = flags
        row['payload_length'] = len(payload)
        if payload.startswith(b'HTTP/1.'):
            head, sep, _ = payload[:8192].partition(b'\r\n\r\n')
            m = _STATUS.match(head+b'\r\n') if sep else None
            if m: row['http_status'] = int(m[1])
    if proto in ('TCP','UDP') and 53 in (sp, dp):
        meta = dns_metadata(payload, tcp=proto=='TCP')
        if dp==53 and not meta.get('dns_response'): row.update(meta)
        elif sp==53 and meta.get('dns_response'): row.update(meta)
    return row
