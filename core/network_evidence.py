"""Bounded packet evidence for native triage, independent of findings and IOC feeds."""

MAX_NAMES = 1000
MAX_ENDPOINTS = 1000
MAX_PEERS_PER_NAME = 8


class NetworkEvidence:
    def __init__(self):
        self.names = {}
        self.endpoints = {}
        self.limited = False

    def observe_name(self, client, peer, kind, name, frames):
        key = (client, kind, name)
        if key not in self.names and len(self.names) == MAX_NAMES:
            self.limited = True
            return
        row = self.names.setdefault(key, dict(client=client, kind=kind, name=name,
                                              first_frames=list(frames), observations=0, peers=set()))
        row['observations'] += 1
        if len(row['peers']) < MAX_PEERS_PER_NAME or peer in row['peers']:
            row['peers'].add(peer)
        else:
            self.limited = True

    def observe_packet(self, packet, names):
        frames = packet.frames or (packet.frame,)
        for kind, name in names:
            self.observe_name(packet.src, packet.dst, kind, name, frames)
        if packet.proto not in ('TCP', 'UDP'):
            return
        key = (packet.src, packet.dst, packet.dport, packet.proto)
        if key not in self.endpoints and len(self.endpoints) == MAX_ENDPOINTS:
            self.limited = True
            return
        row = self.endpoints.setdefault(key, dict(source=packet.src, destination=packet.dst,
            destination_port=packet.dport, protocol=packet.proto, first_frames=list(frames),
            packets=0, wire_bytes=0))
        row['packets'] += len(frames)
        row['wire_bytes'] += packet.wire_bytes

    def report(self):
        return dict(
            names=[{**row, 'peers': sorted(row['peers'])} for row in self.names.values()],
            endpoints=sorted(self.endpoints.values(), key=lambda row: (-row['wire_bytes'], row['first_frames'][0])),
            limit_reached=self.limited,
        )
