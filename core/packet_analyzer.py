"""Extract outer IP flow features; never persist DNS names or payloads."""
import math
from core.http_metadata import request_metadata
from core.behavior_metadata import enrich_record


def iter_parsed(packets, stats=None, include_transport=False):
    from scapy.layers.inet import IP, TCP, UDP, ICMP
    from scapy.layers.inet6 import IPv6, IPv6ExtHdrFragment
    from scapy.layers.dns import DNS, DNSQR
    from scapy.packet import NoPayload
    numbered = stats is not None
    if stats is None:
        stats = {}
    for packet in packets:
        stats['packets_seen'] = stats.get('packets_seen', 0) + 1
        layer = packet
        while not isinstance(layer, (IP, IPv6, NoPayload)):
            layer = layer.payload
        if isinstance(layer, NoPayload):
            stats['packets_skipped'] = stats.get('packets_skipped', 0) + 1
            continue
        timestamp = float(packet.time)
        if not math.isfinite(timestamp) or not -62135596800 <= timestamp < 253402300799:
            stats['packets_skipped'] = stats.get('packets_skipped', 0) + 1
            continue
        transport = layer.payload
        # Walk IPv6 extension headers only, never parse an encapsulated IP flow.
        while transport.__class__.__name__.startswith('IPv6ExtHdr') and not isinstance(transport, IPv6ExtHdrFragment):
            transport = transport.payload
        proto, sport, dport, syn, dns_length = 'OTHER', None, None, False, 0
        fragmented = (isinstance(layer, IP) and (int(layer.frag) != 0 or bool(layer.flags.MF))) or isinstance(transport, IPv6ExtHdrFragment)
        if not fragmented:
            if isinstance(transport, (TCP, UDP)):
                proto = 'TCP' if isinstance(transport, TCP) else 'UDP'
                sport, dport = int(transport.sport), int(transport.dport)
                if proto == 'TCP':
                    syn = bool(int(transport.flags) & 2) and not bool(int(transport.flags) & 16)
                if dport == 53 and isinstance(transport.payload, DNS):
                    dns = transport.payload
                    if not dns.qr and dns.qdcount:
                        question = dns.qd[0] if isinstance(dns.qd, list) else dns.qd
                        if isinstance(question, DNSQR):
                            dns_length = len(question.qname.rstrip(b'.'))
            elif isinstance(transport, ICMP):
                proto = 'ICMP'
            elif transport.__class__.__name__.startswith('ICMPv6'):
                proto = 'ICMPv6'
        stats['packets_parsed'] = stats.get('packets_parsed', 0) + 1
        record = {'time': timestamp, 'src': layer.src, 'dst': layer.dst,
               'length': len(packet), 'protocol': proto, 'sport': sport,
               'dport': dport, 'syn': syn, 'dns_length': dns_length}
        if proto in ('TCP', 'UDP'):
            enrich_record(record, bytes(transport.payload), int(transport.flags) if proto == 'TCP' else 0)
        if proto == 'TCP':
            meta = request_metadata(bytes(transport.payload))
            if meta:
                record['http_request'] = meta
                if numbered: record['frame'] = stats['packets_seen']
        if include_transport and proto in ('TCP', 'UDP'):
            payload = bytes(transport.payload)
            from scapy.packet import Padding
            if Padding in transport.payload:
                padding_length = len(bytes(transport.payload[Padding]))
                if padding_length:
                    payload = payload[:-padding_length]
            record['transport_payload'] = payload
            if proto == 'TCP':
                record['tcp_seq'] = int(transport.seq)
                record['tcp_flags'] = int(transport.flags)
        yield record


def parse_packets(packets):
    return list(iter_parsed(packets))
