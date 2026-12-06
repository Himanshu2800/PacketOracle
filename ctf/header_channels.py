"""Offline triage of suspicious IPv4 fragment metadata; never reinterprets it as payload."""
from collections import defaultdict
from dataclasses import dataclass


@dataclass(frozen=True)
class Fragment:
    frame: int
    src: bytes
    dst: bytes
    protocol: int
    identification: int
    offset_units: int
    more: bool


def fragment(frame, link, raw):
    """Extract metadata without claiming that a fragment has a transport header."""
    if link == 1:
        if len(raw) < 14:
            return
        ether = int.from_bytes(raw[12:14], 'big')
        start = 14
        while ether in (0x8100, 0x88a8) and start + 4 <= len(raw):
            ether = int.from_bytes(raw[start+2:start+4], 'big')
            start += 4
        if ether != 0x0800:
            return
    elif link in (101, 228):
        start = 0
    elif link == 113:
        if len(raw) < 16 or raw[14:16] != b'\x08\x00':
            return
        start = 16
    elif link == 276:
        if len(raw) < 20 or raw[:2] != b'\x08\x00':
            return
        start = 20
    else:
        return
    ip = raw[start:]
    if len(ip) < 20 or ip[0] >> 4 != 4:
        return
    ihl = (ip[0] & 15) * 4
    total = int.from_bytes(ip[2:4], 'big')
    if not 20 <= ihl <= total <= len(ip):
        return
    field = int.from_bytes(ip[6:8], 'big')
    offset = field & 0x1fff
    if not offset:
        return
    return Fragment(frame, ip[12:16], ip[16:20], ip[9],
                    int.from_bytes(ip[4:6], 'big'), offset, bool(field & 0x2000))


class HeaderChannels:
    """Test one bounded CTF hypothesis: ID low byte indexes ASCII fragment offsets.

    Use only noninitial fragments, group by endpoints/protocol/ID high byte,
    split gaps and conflicting positions, and require an actual flag match.
    This is not IP reassembly or a determination of malicious traffic.
    """
    def __init__(self, limit=16384):
        self.limit = limit
        self.count = 0
        self.truncated = False
        self.groups = defaultdict(dict)

    def observe(self, frame, link, raw):
        item = fragment(frame, link, raw)
        if not item:
            return
        self.count += 1
        if self.count > self.limit:
            self.truncated = True
            return item
        key = (item.src, item.dst, item.protocol, item.identification >> 8)
        idx = item.identification & 255
        group = self.groups[key]
        val = item.offset_units
        if not 32 <= val <= 126 or (idx in group and group[idx] is not None and group[idx][0] != val):
            group[idx] = None
        elif idx not in group:
            group[idx] = (val, frame)
        return item

    def candidates(self, pattern):
        for key, group in self.groups.items():
            data = bytearray()
            frames = []
            previous = None
            def matches():
                for m in pattern.finditer(bytes(data)):
                    try:
                        value = m.group().decode('ascii')
                    except UnicodeError:
                        continue
                    yield dict(value=value, frames=sorted(frames[m.start():m.end()]),
                               source='IPv4 fragment header metadata (ID-indexed offset units)',
                               transforms=['group by IP endpoints, protocol and high ID byte',
                                           'order by low ID byte', 'interpret fragment offset units as ASCII'])
            for idx, entry in sorted(group.items()):
                if entry is None or (previous is not None and idx != previous + 1):
                    yield from matches()
                    data.clear()
                    frames.clear()
                previous = idx
                if entry is not None:
                    data.append(entry[0])
                    frames.append(entry[1])
            yield from matches()
