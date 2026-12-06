"""Extract visible DNS query names and TLS ClientHello SNI for offline IOC matching."""
from .http_metadata import normalize_domain


def _vector(data, offset, width):
    if offset + width > len(data):
        raise ValueError('Truncated vector length')
    start = offset + width
    end = start + int.from_bytes(data[offset:start], 'big')
    if end > len(data):
        raise ValueError('Truncated vector')
    return data[start:end], end


def tls_server_name(payload):
    if not payload.startswith(b'\x16\x03') or len(payload) < 9:
        return None
    try:
        record, _ = _vector(memoryview(payload), 3, 2)
        if not record or record[0] != 1:
            return None
        hello, _ = _vector(record, 1, 3)
        _, pos = _vector(hello, 34, 1)
        _, pos = _vector(hello, pos, 2)
        _, pos = _vector(hello, pos, 1)
        extensions, end = _vector(hello, pos, 2)
        if end != len(hello):
            return None
        pos = 0
        while pos < len(extensions):
            kind = extensions[pos:pos + 2]
            extension, pos = _vector(extensions, pos + 2, 2)
            if kind != b'\x00\x00':
                continue
            names, end = _vector(extension, 0, 2)
            if end != len(extension) or not names or names[0] != 0:
                return None
            raw, end = _vector(names, 1, 2)
            if end == len(names):
                return normalize_domain(bytes(raw).decode('ascii'))
            return None
    except (ValueError, UnicodeError):
        return None
    return None


def packet_names(packet):
    if packet.proto not in ('TCP', 'UDP'):
        return
    if packet.dport == 53:
        from ctf.engine import dns_questions
        data = packet.data
        if packet.proto == 'TCP':
            try:
                data, _ = _vector(data, 0, 2)
            except ValueError:
                return
        if len(data) < 12 or data[2] & 0xf8:
            return
        for labels in dns_questions(data):
            try:
                name = normalize_domain(b'.'.join(labels).decode('ascii'))
            except UnicodeError:
                continue
            if name:
                yield 'dns_query', name
    elif packet.proto == 'TCP':
        name = tls_server_name(packet.data)
        if name:
            yield 'tls_sni', name
