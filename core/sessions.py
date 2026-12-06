"""Bounded TCP byte coverage and UDP datagram sessions (payload never exported)."""
from dataclasses import dataclass, field
import hashlib


@dataclass
class Stream:
    anchor: int | None = None
    segments: list = field(default_factory=list)
    omitted_bytes: int = 0

    def add(self, seq, payload, budget):
        if not payload:
            return 0
        if self.anchor is None:
            self.anchor = seq
        # Signed relative offset handles wraparound within a 2 GiB span.
        offset = ((seq - self.anchor + 2**31) % 2**32) - 2**31
        keep = min(len(payload), budget)
        if keep:
            self.segments.append((offset, len(self.segments), payload[:keep]))
        self.omitted_bytes += len(payload) - keep
        return keep

    def summary(self):
        end = None
        gaps = overlap = unique = 0
        digest = hashlib.sha256()
        for start, _, data in sorted(self.segments):
            if end is None:
                end = start
            if start > end:
                gaps += start - end
            skip = min(len(data), max(0, end - start))
            overlap += skip
            tail = data[skip:]
            digest.update(tail)
            unique += len(tail)
            end = max(end, start + len(data))
        return {'observed_unique_payload_bytes': unique, 'internal_gap_bytes': gaps,
                'overlap_bytes': overlap, 'omitted_payload_bytes': self.omitted_bytes,
                'observed_contiguous_sha256': digest.hexdigest() if unique and not gaps and not self.omitted_bytes else None}


class SessionTracker:
    def __init__(self, idle_seconds=120, max_sessions=10000, max_bytes=16*1024**2):
        if min(idle_seconds, max_sessions, max_bytes) <= 0:
            raise ValueError('Session limits must be positive')
        self.idle, self.limit, self.budget = idle_seconds, max_sessions, max_bytes
        self.used = 0
        self.active = {}
        self.sessions = []
        self.skipped_packets = 0

    def observe(self, pkt):
        proto = pkt['protocol']
        if proto not in ('TCP', 'UDP'):
            return
        a, b = (pkt['src'], pkt['sport']), (pkt['dst'], pkt['dport'])
        first, second = sorted((a,b))
        key = (first, second, proto)
        direction = int(a != first)
        t = pkt['time']
        s = self.active.get(key)
        flags = pkt.get('tcp_flags', 0)
        seq = pkt.get('tcp_seq', 0)
        syn = proto == 'TCP' and bool(flags & 2) and not bool(flags & 16)
        # Retransmitted SYN with same ISN stays in the session unless closed/idle.
        new_syn = syn and s is not None and (s['closed'] or (s['initial_syn'] is not None and s['initial_syn'] != (direction,seq)))
        if s is None or t - s['end_time'] > self.idle or new_syn:
            if len(self.sessions) >= self.limit:
                self.active.pop(key, None)
                self.skipped_packets += 1
                return
            s = dict(session_id=len(self.sessions)+1, endpoints=[list(first), list(second)], protocol=proto,
                     start_time=t, end_time=t, packet_counts=[0,0], transport_payload_bytes=[0,0],
                     initial_syn=None, fin=set(), closed=False, reset=False, streams=[Stream(),Stream()])
            self.sessions.append(s)
            self.active[key] = s
        s['start_time'] = min(s['start_time'],t)
        s['end_time'] = max(s['end_time'],t)
        s['packet_counts'][direction] += 1
        payload = pkt.get('transport_payload', b'')
        s['transport_payload_bytes'][direction] += len(payload)
        if proto == 'TCP':
            if syn and s['initial_syn'] is None:
                s['initial_syn'] = (direction,seq)
            if flags & 1:
                s['fin'].add(direction)
            if flags & 4:
                s['reset'] = True
            s['closed'] = s['reset'] or len(s['fin']) == 2
            self.used += s['streams'][direction].add((seq + bool(flags & 2)) % 2**32, payload, self.budget-self.used)

    def report(self):
        rows = []
        for s in self.sessions:
            row = {k:v for k,v in s.items() if k not in ('streams','fin','initial_syn')}
            if s['protocol'] == 'TCP':
                row['syn_observed'] = s['initial_syn'] is not None
                row['directions'] = [stream.summary() for stream in s['streams']]
            else:
                row['datagram_counts'] = row['packet_counts']
            rows.append(row)
        return {'sessions': rows, 'skipped_packets': self.skipped_packets, 'buffered_bytes': self.used,
                'idle_seconds': self.idle, 'max_sessions': self.limit, 'max_buffer_bytes': self.budget,
                'note': 'Capture-order sessionization; TCP hashes cover observed contiguous bytes only, not guaranteed complete streams. UDP preserves datagram counts, not a byte stream.'}
