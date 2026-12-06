"""Offline, operator-supplied exact IP/CIDR and domain indicators; no external requests."""
import ipaddress
import json
from pathlib import Path
from core.http_metadata import normalize_domain
from core.threat_detector import mark


class Intel:
    def __init__(self, entries, *, bundled=()):
        if not isinstance(entries, list) or len(entries) > 10000:
            raise ValueError('IOC feed must be a JSON list of at most 10000 entries')
        self.index = {}
        self.domains = {}
        self.exact_ips = set()
        self.network_observations = {}
        self.observation_limit_reached = False
        for item in (*entries, *bundled):
            if not isinstance(item, dict) or not isinstance(item.get('indicator'), str):
                raise ValueError('Each IOC requires an indicator string')
            if item.get('type') == 'domain':
                domain = normalize_domain(item['indicator'])
                if not domain: raise ValueError('Invalid exact domain indicator')
                self.domains.setdefault(domain, []).append({'indicator':domain,'type':'domain','source':str(item.get('source','local'))[:200],'label':str(item.get('label','unclassified'))[:200]})
                continue
            if item.get('type') not in (None,'ip','cidr'): raise ValueError('Unsupported IOC type')
            network = ipaddress.ip_network(item['indicator'], strict=True)
            if network.prefixlen == network.max_prefixlen:
                self.exact_ips.add(str(network))
            info = {'indicator': str(network), 'source': str(item.get('source','local'))[:200],
                    'label': str(item.get('label','unclassified'))[:200]}
            self.index.setdefault((network.version, network.prefixlen), {}).setdefault(int(network.network_address), []).append(info)

    @classmethod
    def load(cls, path, *, bundled=()):
        path = Path(path)
        if path.stat().st_size > 2*1024**2:
            raise ValueError('IOC feed exceeds 2 MiB')
        return cls(json.loads(path.read_text(encoding='utf-8')), bundled=bundled)

    def match(self, value):
        if not self.index:
            return []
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

    def observe(self, packet, names=None):
        if not self.domains:
            return
        from core.network_names import packet_names
        for role, name in packet_names(packet) if names is None else names:
            if name not in self.domains:
                continue
            key = (packet.src, packet.dst, packet.sport, packet.dport, packet.proto)
            if key not in self.network_observations and len(self.network_observations) >= 10000:
                self.observation_limit_reached = True
                continue
            observations = self.network_observations.setdefault(key, {})
            if (role, name) not in observations and len(observations) >= 8:
                self.observation_limit_reached = True
                continue
            observations.setdefault((role, name), list(packet.frames or (packet.frame,)))

    def enrich(self, flows):
        cache = {}
        matched = []
        for key, data in flows.items():
            hits = []
            for role, ip in zip(('source','destination'),key[:2]):
                if ip not in cache:
                    cache[ip] = self.match(ip)
                hits.extend({'role':role,'ip':ip,**entry} for entry in cache[ip])
            exact = [hit for hit in hits if hit['indicator'] in self.exact_ips]
            if exact:
                mark(data, 'IOC_IP_MATCH', .70, {
                    'endpoints': sorted({hit['ip'] for hit in exact}),
                    'indicator_sources': sorted({hit['source'] for hit in exact}),
                })
            for req in data.get('http_requests', []):
                matches=self.domains.get(req['host'], [])[:20]
                if matches:
                    hits.extend({'role':'http_host','host':req['host'],**entry} for entry in matches)
                    metrics={'http_host':req['host'],'request_time':req['time'],'indicator_sources':sorted({m['source'] for m in matches})}
                    if req['frame'] is not None: metrics['evidence_frame']=req['frame']
                    if req.get('frames'):metrics['evidence_frames']=req['frames']
                    mark(data,'IOC_DOMAIN_MATCH',.8,metrics)
            for (role, name), frames in self.network_observations.get(key, {}).items():
                entries = self.domains[name][:20]
                hits.extend({'role':role, 'host':name, 'evidence_frames':frames, **entry}
                            for entry in entries)
                mark(data, 'IOC_NETWORK_NAME_MATCH', .70, {
                    'host':name, 'observation':role, 'evidence_frames':frames,
                    'indicator_sources':sorted({entry['source'] for entry in entries}),
                })
            if hits:
                data['intel_matches'] = hits
                matched.append({'source':key[0], 'destination':key[1], 'source_port':key[2], 'destination_port':key[3],
                                'protocol':key[4], 'start_time':data['start_time'], 'matches':hits})
        return matched
