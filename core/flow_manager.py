"""Directional five-tuple aggregation with bounded flow count."""


def build_flows(parsed_packets, max_flows=100_000):
    flows = {}
    for pkt in parsed_packets:
        key = (pkt['src'], pkt['dst'], pkt['sport'], pkt['dport'], pkt['protocol'])
        t = pkt['time']
        if key not in flows:
            if len(flows) >= max_flows:
                raise ValueError(f'Flow limit ({max_flows}) exceeded; no report written')
            flows[key] = dict(start_time=t, end_time=t, packet_count=0,
                              total_bytes=0, timestamps=[], packet_sizes=[],
                              syn_count=0, dns_long_queries=0, dns_queries=0, http_requests=[], tcp_rst=0, tcp_synack=0,
                              tcp_payload_packets=0, tcp_payload_bytes=0, routine_udp_packets=0, tcp_control={}, dns_responses=0, dns_nxdomain=0, dns_txt=0, http_rejections=0)
        f = flows[key]
        f['start_time'] = min(f['start_time'], t)
        f['end_time'] = max(f['end_time'], t)
        f['packet_count'] += 1
        f['total_bytes'] += pkt['length']
        f['timestamps'].append(t)
        f['packet_sizes'].append(pkt['length'])
        f['syn_count'] += int(pkt.get('syn', False))
        flags = pkt.get('tcp_flags', 0)
        f['tcp_rst'] += int(bool(flags & 4))
        f['tcp_synack'] += int(flags & 18 == 18)
        if pkt['protocol'] == 'TCP':
            payload_length = pkt.get('payload_length', 0)
            if payload_length and not f['tcp_payload_packets'] and pkt.get('first_payload_profile'):
                f['first_payload_profile'] = (pkt['first_payload_profile'], pkt.get('frame'))
            f['tcp_payload_packets'] += int(payload_length > 0)
            f['tcp_payload_bytes'] += payload_length
        if pkt.get('tcp_control'):
            f['tcp_control'].setdefault(pkt['tcp_control'], pkt.get('frame'))
        f['routine_udp_packets'] += int(pkt.get('routine_udp', False))
        f['dns_responses'] += int(pkt.get('dns_response', False))
        f['dns_nxdomain'] += int(pkt.get('dns_nxdomain', False))
        f['dns_txt'] += int(pkt.get('dns_txt', False))
        f['http_rejections'] += int(pkt.get('http_status') in (401,403,407))
        length = pkt.get('dns_length', 0)
        f['dns_queries'] += int(length > 0)
        f['dns_long_queries'] += int(length >= 60)
        meta = pkt.get('http_request')
        if meta:
            request = {**meta, 'time': pkt.get('http_time', t), 'frame': pkt.get('frame'),
                       'frames': pkt.get('http_frames') or ([pkt['frame']] if pkt.get('frame') is not None else [])}
            if len(f['http_requests']) < 8:
                signature = (meta['host'], meta['method'], meta['version'])
                if not any((m['host'], m['method'], m['version']) == signature for m in f['http_requests']):
                    f['http_requests'].append(request)
            if meta.get('page_hash'):
                pages = f.setdefault('http_page_requests', [])
                identity = (meta['page_hash'], meta.get('referrer_hash'))
                if len(pages) < 16 and not any((p['page_hash'], p.get('referrer_hash')) == identity for p in pages):
                    pages.append(request)
    return flows
