"""Flag sustained non-web TCP payload cadence as a triage lead."""
from ipaddress import ip_address

from .threat_detector import mark, periodic_cadence

STANDARD_PORTS = {20, 21, 22, 25, 53, 80, 110, 143, 443, 465, 587, 853, 993, 995, 1883, 8000, 8080, 8443}
MAX_SERIES = 10000
MAX_SAMPLES = 256
SAMPLE_WINDOW = 8


class TCPPayloadCadence:
    def __init__(self):
        self.series = {}
        self.limited = False

    def observe(self, packet):
        size = len(packet.data)
        if packet.dport in STANDARD_PORTS or not 8 <= size <= 256:
            return
        src = ip_address(packet.src)
        if not src.is_private or src.is_loopback or not ip_address(packet.dst).is_global:
            return
        key = (packet.src, packet.dst, packet.sport, packet.dport, 'TCP')
        series_key = packet.scope, key, size
        if series_key not in self.series and len(self.series) >= MAX_SERIES:
            self.limited = True
            return
        samples = self.series.setdefault(series_key, {})
        if packet.seq in samples:
            return
        if len(samples) >= MAX_SAMPLES:
            self.limited = True
            return
        samples[packet.seq] = packet.timestamp, tuple(packet.frames or (packet.frame,))

    def mark_findings(self, flows, maximum_cv):
        for (_, key, size), samples in self.series.items():
            flow = flows.get(key)
            if not flow or flow.get('reverse_payload_packets', 0) < SAMPLE_WINDOW:
                continue
            ordered = sorted(samples.values())
            for i in range(len(ordered) - SAMPLE_WINDOW + 1):
                block = ordered[i:i + SAMPLE_WINDOW]
                cadence = periodic_cadence([stamp for stamp, _ in block], 3, min(maximum_cv, .08))
                if cadence:
                    frames = sorted({frame for _, packet_frames in block for frame in packet_frames})
                    mark(flow, 'TCP_PERIODIC_PAYLOAD', .55, dict(cadence, payload_bytes=size,
                         observations=SAMPLE_WINDOW, evidence_frames=frames))
                    break
