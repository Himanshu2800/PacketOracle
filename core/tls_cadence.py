"""Detect sustained, visible TLS reconnect cadence without a reputation feed."""
from collections import defaultdict
from ipaddress import ip_address

from .threat_detector import mark, periodic_cadence


class TLSCadence:
    def __init__(self):
        self.connections = {}
        self.limited = False

    def observe(self, packet, name):
        if not name:
            return
        source, destination = ip_address(packet.src), ip_address(packet.dst)
        if not source.is_private or source.is_loopback or source.is_multicast or not destination.is_global:
            return
        key = (packet.src, packet.dst, packet.sport, packet.dport, 'TCP')
        scoped_key = packet.scope, key
        if scoped_key in self.connections:
            return
        if len(self.connections) >= 20000:
            self.limited = True
            return
        self.connections[scoped_key] = (name, packet.timestamp, tuple(packet.frames or (packet.frame,)))

    def mark_findings(self, flows, maximum_cv):
        groups = defaultdict(list)
        for (scope, key), (name, stamp, frames) in self.connections.items():
            flow = flows.get(key)
            if flow and flow.get('reverse_payload_packets', 0):
                groups[(scope, key[0], name, key[3])].append((stamp, key, frames))
        for (_, _, name, port), members in groups.items():
            members.sort()
            for index in range(len(members) - 5):
                window = members[index:index + 6]
                cadence = periodic_cadence([item[0] for item in window], 30, min(maximum_cv, .10))
                if cadence:
                    evidence = sorted({frame for _, _, frames in window for frame in frames})
                    metrics = dict(cadence, tls_server_name=name, destination_port=port,
                                   observed_connections=len(window), evidence_frames=evidence)
                    for _, key, _ in window:
                        mark(flows[key], 'TLS_PERIODIC_RECONNECT', .60, metrics)
