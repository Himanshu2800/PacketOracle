"""Bounded protocol metadata shared by native, Scapy and replay parsers.
No DNS names, HTTP response bodies or credentials retained by these helpers.
"""
import re

_LEGACY_CALLBACK = re.compile(rb'POST /\?[0-9a-fA-F]{96,2048} HTTP/1\.[01]\r?\n')
_DONBOT_HASH = re.compile(rb'Hash: [0-9a-fA-F]{32}\r\n')
_IRC_CONTROL = re.compile(rb'(?m)^:[^ \r\n]+ PRIVMSG #[^ \r\n]+ :\.login [^\r\n]+\r?$')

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


def routine_discovery_or_time_sync(source_port, destination_port, payload):
    if 123 in (source_port, destination_port) and len(payload) == 48:
        version = (payload[0] >> 3) & 7
        mode = payload[0] & 7
        if 1 <= version <= 4 and (mode == 3 and destination_port == 123
                                  or mode == 4 and source_port == 123):
            return True
    if 1900 not in (source_port, destination_port):
        return False
    head, sep, _ = payload[:2048].partition(b'\r\n\r\n')
    if not sep:
        return False
    first, _, headers = head.partition(b'\r\n')
    headers = headers.lower().split(b'\r\n')
    if first == b'M-SEARCH * HTTP/1.1':
        return any(line.partition(b':')[2].strip() == b'"ssdp:discover"'
                   for line in headers if line.startswith(b'man:'))
    if first == b'NOTIFY * HTTP/1.1':
        return any(line.partition(b':')[2].strip() in (b'ssdp:alive', b'ssdp:byebye', b'ssdp:update')
                   for line in headers if line.startswith(b'nts:'))
    return False


def tcp_control_metadata(payload):
    data = payload[:4096]
    if _LEGACY_CALLBACK.match(data):
        headers = data.replace(b'\r\n', b'\n').partition(b'\n\n')
        if headers[1] and any(line.lower().strip() == b'cb2: 1'
                              for line in headers[0].split(b'\n')[1:]):
            return 'encoded_http_callback'
    if _DONBOT_HASH.match(data):
        fields = {line.partition(b':')[0] for line in data.split(b'\r\n')}
        if {b'ID', b'Session', b'Domain', b'RBL', b'Sent', b'Failed', b'Catchall'} <= fields:
            return 'mail_bot_status'
    if b'PRIVMSG #' in data and _IRC_CONTROL.search(data):
        return 'irc_channel_login'
    if data.startswith(b'NICK ') and b'\nUSER ' in data:
        return 'irc_registration'
    return None


def first_payload_profile(payload):
    """Keep only protocol framing and byte-diversity metadata."""
    if payload.startswith(b'\x16\x03\x00\x00') and len(payload) >= 125:
        record_end = 5 + int.from_bytes(payload[3:5], 'big')
        hello_end = 9 + int.from_bytes(payload[6:9], 'big')
        suffix = payload[record_end:record_end + 64]
        if (payload[5] == 1 and payload[9:11] == b'\x03\x00'
                and 47 <= record_end == hello_end <= len(payload) - 64
                and not 20 <= suffix[0] <= 24 and len(set(suffix)) >= 45):
            return 'ssl3_hello_opaque_suffix'
    if (len(payload) >= 256 and not 20 <= payload[0] <= 24
            and len(set(payload[:256])) >= 145):
        return 'unframed_binary'
    return None


def enrich_record(row, payload, flags=0):
    proto, sp, dp = row['protocol'], row['sport'], row['dport']
    if proto == 'TCP':
        row['tcp_flags'] = flags
        row['payload_length'] = len(payload)
        profile = first_payload_profile(payload)
        if profile:
            row['first_payload_profile'] = profile
        control = tcp_control_metadata(payload)
        if control:
            row['tcp_control'] = control
        if payload.startswith(b'HTTP/1.'):
            head, sep, _ = payload[:8192].partition(b'\r\n\r\n')
            m = _STATUS.match(head+b'\r\n') if sep else None
            if m: row['http_status'] = int(m[1])
    if proto == 'UDP' and routine_discovery_or_time_sync(sp, dp, payload):
        row['routine_udp'] = True
    if proto in ('TCP','UDP') and 53 in (sp, dp):
        meta = dns_metadata(payload, tcp=proto=='TCP')
        if dp==53 and not meta.get('dns_response'): row.update(meta)
        elif sp==53 and meta.get('dns_response'): row.update(meta)
    return row
