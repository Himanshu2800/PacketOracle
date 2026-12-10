"""Detect sustained, visible TLS reconnect cadence without a reputation feed."""
from collections import defaultdict
from ipaddress import ip_address
from statistics import median

from .outbound_activity import STANDARD_PORTS

from .threat_detector import mark, periodic_cadence


class TLSCadence:
    def __init__(self):
        self.connections = {}
        self.direct_connections = {}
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

    def observe_direct(self, packet, name):
        """Track complete direct ClientHellos and corroborating server/client records."""
        data = packet.data
        if len(data) < 6 or data[1] != 3:
            return
        key = (packet.src, packet.dst, packet.sport, packet.dport, 'TCP')
        scoped_key = packet.scope, key
        if data[0] == 22 and data[5] == 1 and len(data) >= 9:
            record_length = int.from_bytes(data[3:5], 'big')
            hello_length = int.from_bytes(data[6:9], 'big')
            if (name or packet.dport in STANDARD_PORTS or hello_length < 38
                    or hello_length + 4 > record_length or record_length + 5 > len(data)):
                return
            source, destination = ip_address(packet.src), ip_address(packet.dst)
            if not source.is_private or source.is_loopback or source.is_multicast or not destination.is_global:
                return
            if scoped_key not in self.direct_connections:
                if len(self.direct_connections) >= 20000:
                    self.limited = True
                    return
                self.direct_connections[scoped_key] = [packet.timestamp, packet.frame, None, None]
        elif data[0] == 22 and data[5] == 2 and len(data) >= 9:
            reverse = (packet.dst, packet.src, packet.dport, packet.sport, 'TCP')
            entry = self.direct_connections.get((packet.scope, reverse))
            if entry and entry[2] is None and packet.timestamp >= entry[0]:
                record_length = int.from_bytes(data[3:5], 'big')
                hello_length = int.from_bytes(data[6:9], 'big')
                if 38 <= hello_length <= record_length - 4:
                    entry[2] = packet.frame
        elif data[0] == 23 and 0 < int.from_bytes(data[3:5], 'big') <= len(data) - 5:
            entry = self.direct_connections.get(scoped_key)
            if entry and entry[2] is not None and entry[3] is None and packet.timestamp >= entry[0]:
                entry[3] = packet.frame

    def mark_direct_findings(self, flows, resolved, maximum_cv):
        endpoints = defaultdict(list)
        for (scope, key), (stamp, hello, reply, application) in self.direct_connections.items():
            flow = flows.get(key)
            client, destination, _, port, _ = key
            if (flow and flow['syn_count'] and flow['reverse_synack'] and application is not None
                    and resolved.get((scope, client, destination), float('inf')) > stamp):
                endpoints[scope, client, destination, port].append(
                    (stamp, key, flow['duration'], (hello, reply, application)))
        for (_, _, _, port), members in endpoints.items():
            if len(members) < 8:
                continue
            members.sort()
            times = [member[0] for member in members]
            if times[-1] - times[0] < 600:
                continue
            cadence = periodic_cadence(times, 30, min(maximum_cv, .30))
            typical_duration = median(member[2] for member in members)
            similar_duration = sum(abs(member[2] - typical_duration) <= typical_duration * .25
                                   for member in members)
            if not cadence or not 20 <= typical_duration <= 180 or similar_duration * 4 < len(members) * 3:
                continue
            for _, key, _, frames in members:
                mark(flows[key], 'TLS_DIRECT_RECONNECT', .65, dict(
                    cadence, destination_port=port, observed_connections=len(members),
                    median_connection_duration_seconds=typical_duration,
                    prior_dns_answer_observed=False, tls_server_name=None, evidence_frames=list(frames)))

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
