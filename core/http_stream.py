"""Conservative split cleartext HTTP headers, bounded and contiguous only."""
from .http_metadata import request_metadata
from collections import OrderedDict

METHODS=(b'GET ',b'POST ',b'HEAD ',b'PUT ',b'PATCH ',b'DELETE ',b'OPTIONS ',b'CONNECT ')
def with_user_agent(meta, data):
    if meta['method'] != 'GET':
        return meta
    head = data.split(b'\r\n\r\n', 1)[0]
    values = [line.partition(b':')[2].strip() for line in head.split(b'\r\n')[1:]
              if line.partition(b':')[0].lower() == b'user-agent']
    if len(values) == 1 and all(32 <= byte <= 126 for byte in values[0][:256]):
        return dict(meta, user_agent=values[0][:256].decode('ascii'))
    return meta


class SplitHTTP:
    def __init__(self):
        self.pending=OrderedDict();self.recovered=0;self.evicted=0
    def observe(self,p):
        key=(p.scope,p.src,p.dst,p.sport,p.dport)
        if p.flags&2:self.pending.pop(key,None)
        if not p.data:
            if p.flags&5:self.pending.pop(key,None)
            return None
        seq=(p.seq+bool(p.flags&2))%2**32
        data=p.data
        direct=request_metadata(data)
        if direct:
            self.pending.pop(key,None)
            return with_user_agent(direct, data[:8192]),list(p.frames or (p.frame,)),p.timestamp
        g=self.pending.get(key)
        if g and (p.frame-g['frame']>128 or abs(p.timestamp-g['time'])>30):
            self.pending.pop(key,None);g=None
        if g:
            # Exact retransmission of the initial segment is ignored; any
            # other overlap or gap discards the candidate without guessing.
            if seq==g['start'] and data==g['initial']:return None
            if seq!=g['next'] or len(g['data'])+len(data)>8192:
                self.pending.pop(key,None);g=None
            else:
                g['data']+=data;g['next']=(seq+len(data))%2**32;g['frames'].extend(p.frames or (p.frame,))
                if b'\r\n\r\n' in g['data']:
                    self.pending.pop(key,None);meta=request_metadata(g['data'])
                    if meta:self.recovered+=1;return with_user_agent(meta, g['data']),sorted(set(g['frames'])),g['time']
                elif p.flags&5:self.pending.pop(key,None)
                return None
        if len(data)<8192 and b'\r\n\r\n' not in data and any(data.startswith(m) or m.startswith(data) for m in METHODS) and not p.flags&5:
            if len(self.pending)>=512:self.pending.popitem(last=False);self.evicted+=1
            self.pending[key]=dict(start=seq,next=(seq+len(data))%2**32,initial=data,data=data,frames=list(p.frames or (p.frame,)),frame=p.frame,time=p.timestamp)
        return None
