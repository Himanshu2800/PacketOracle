"""Offline, operator-supplied exact IP/CIDR and HTTP Host indicators; no external requests."""
import ipaddress
import json
from pathlib import Path
from core.http_metadata import normalize_domain
from core.threat_detector import mark


class Intel:
    def __init__(self, entries):
        if not isinstance(entries, list) or len(entries) > 10000:
            raise ValueError('IOC feed must be a JSON list of at most 10000 entries')
        self.index = {}
        self.domains = {}
        for item in entries:
            if not isinstance(item, dict) or not isinstance(item.get('indicator'), str):
                raise ValueError('Each IOC requires an indicator string')
            if item.get('type') == 'domain':
                domain = normalize_domain(item['indicator'])
                if not domain: raise ValueError('Invalid exact domain indicator')
                self.domains.setdefault(domain, []).append({'indicator':domain,'type':'domain','source':str(item.get('source','local'))[:200],'label':str(item.get('label','unclassified'))[:200]})
                continue
            if item.get('type') not in (None,'ip','cidr'): raise ValueError('Unsupported IOC type')
            network = ipaddress.ip_network(item['indicator'], strict=True)
            info = {'indicator': str(network), 'source': str(item.get('source','local'))[:200],
                    'label': str(item.get('label','unclassified'))[:200]}
            self.index.setdefault((network.version, network.prefixlen), {}).setdefault(int(network.network_address), []).append(info)

    @classmethod
    def load(cls, path):
        path = Path(path)
        if path.stat().st_size > 2*1024**2:
            raise ValueError('IOC feed exceeds 2 MiB')
        return cls(json.loads(path.read_text(encoding='utf-8')))

    def match(self, value):
        addr = ipaddress.ip_address(value)
        matches = []
        for prefix in range(addr.max_prefixlen, -1, -1):
            group = self.index.get((addr.version,prefix))
            if group:
                bits = addr.max_prefixlen-prefix
                matches.extend(group.get((int(addr)>>bits)<<bits, ()))
                if len(matches) >= 20:
                    break
        return matches[:20]

    def enrich(self, flows):
        cache = {}
        matched = []
        for key, data in flows.items():
            hits = []
            for role, ip in zip(('source','destination'),key[:2]):
                if ip not in cache:
                    cache[ip] = self.match(ip)
                hits.extend({'role':role,'ip':ip,**entry} for entry in cache[ip])
            for req in data.get('http_requests', []):
                matches=self.domains.get(req['host'], [])[:20]
                if matches:
                    hits.extend({'role':'http_host','host':req['host'],**entry} for entry in matches)
                    metrics={'http_host':req['host'],'request_time':req['time'],'indicator_sources':sorted({m['source'] for m in matches})}
                    if req['frame'] is not None: metrics['evidence_frame']=req['frame']
                    if req.get('frames'):metrics['evidence_frames']=req['frames']
                    mark(data,'IOC_DOMAIN_MATCH',.8,metrics)
            if hits:
                data['intel_matches'] = hits
                matched.append({'source':key[0], 'destination':key[1], 'source_port':key[2], 'destination_port':key[3],
                                'protocol':key[4], 'start_time':data['start_time'], 'matches':hits})
        return matched
