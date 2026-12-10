"""Track successful outbound cleartext FTP uploads without retaining command arguments."""
from collections import OrderedDict
from ipaddress import ip_address
import re

from .threat_detector import mark

_STORE = re.compile(rb'^STOR [^\r\n]+\r\n', re.I | re.M)
_REPLY = re.compile(rb'^(125|150|226|[45][0-9]{2}) [^\r\n]*\r\n', re.M)


class FTPUploads:
    def __init__(self):
        self.pending = OrderedDict()
        self.completed = {}
        self.limited = False

    def observe(self, packet):
        if 21 not in (packet.sport, packet.dport):
            return
        outbound = packet.dport == 21
        client, server = (packet.src, packet.dst) if outbound else (packet.dst, packet.src)
        client_port = packet.sport if outbound else packet.dport
        key = (packet.scope, client, server, client_port)
        if packet.flags & 2 and not packet.flags & 16:
            self.pending.pop(key, None)
        data = packet.data[:8192]
        frames = list(packet.frames or (packet.frame,))
        if outbound and _STORE.search(data) and ip_address(client).is_private and ip_address(server).is_global:
            if key not in self.pending and len(self.pending) >= 1024:
                self.pending.popitem(last=False)
                self.limited = True
            self.pending[key] = (packet.timestamp, frames, [])
        elif not outbound and key in self.pending:
            started, request_frames, preliminary = self.pending[key]
            if not 0 <= packet.timestamp - started <= 600:
                self.pending.pop(key)
                return
            for reply in _REPLY.findall(data):
                if reply in (b'125', b'150'):
                    preliminary[:] = frames
                    continue
                self.pending.pop(key, None)
                if reply == b'226' and preliminary:
                    flow_key = (client, server, client_port, 21, 'TCP')
                    if flow_key in self.completed or len(self.completed) < 4096:
                        transfers = self.completed.setdefault(flow_key, dict(confirmed_uploads=0, examples=[]))
                        transfers['confirmed_uploads'] += 1
                        if len(transfers['examples']) < 5:
                            transfers['examples'].append(dict(request_frames=request_frames,
                                accepted_frames=preliminary, completed_frames=frames))
                    else:
                        self.limited = True
                break
        if packet.flags & 5:
            self.pending.pop(key, None)

    def mark_findings(self, flows):
        for key, metrics in self.completed.items():
            if key in flows:
                mark(flows[key], 'FTP_OUTBOUND_UPLOAD', .55, metrics)
