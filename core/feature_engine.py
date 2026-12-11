"""Directional rates and reverse-flow context; not TCP session reassembly."""


def extract_flow_features(flows):
    result = {}
    for key, f in flows.items():
        duration = f['end_time'] - f['start_time']
        n, size = f['packet_count'], f['total_bytes']
        src, dst, sport, dport, protocol = key
        reverse = flows.get((dst, src, dport, sport, protocol), {})
        reverse_bytes = reverse.get('total_bytes', 0)
        result[key] = {**f, 'duration': duration,
                       'packets_per_sec': n / duration if duration > 0 else 0,
                       'bytes_per_sec': size / duration if duration > 0 else 0,
                       'avg_packet_size': size / n if n else 0,
                       'timestamps': sorted(f['timestamps']),
                       'reverse_bytes': reverse_bytes,
                       'reverse_packets': reverse.get('packet_count', 0),
                       'reverse_synack': reverse.get('tcp_synack', 0),
                       'reverse_rst': reverse.get('tcp_rst', 0),
                       'reverse_payload_packets': reverse.get('tcp_payload_packets', 0),
                       'reverse_payload_bytes': reverse.get('tcp_payload_bytes', 0),
                       'reverse_first_payload_profile': reverse.get('first_payload_profile', (None, None)),
                       'reverse_tcp_control': reverse.get('tcp_control', {}),
                       'directional_byte_ratio': size / (size + reverse_bytes) if size + reverse_bytes else 0}
    return result
