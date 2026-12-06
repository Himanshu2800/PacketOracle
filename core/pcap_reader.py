"""Stream captures without loading a Scapy PacketList into memory."""


def iter_pcap(path, max_packets=1_000_000):
    from scapy.all import PcapReader
    if max_packets < 1:
        raise ValueError('max_packets must be positive')
    with PcapReader(str(path)) as reader:
        for index, packet in enumerate(reader):
            if index >= max_packets:
                raise ValueError(f'Packet limit ({max_packets}) exceeded; no report written')
            yield packet


def load_pcap(pcap_path):
    """Compatibility helper; new CLI uses the streaming iterator."""
    return list(iter_pcap(pcap_path))
