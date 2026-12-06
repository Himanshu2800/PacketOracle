"""Discover and resolve local capture adapters using Scapy, not OS socket aliases."""
import ipaddress


def capture_interfaces():
    """Return (adapter records, diagnostic). No capture is started by discovery."""
    try:
        from scapy.all import conf
        records = []
        seen = set()
        for dev in conf.ifaces.values():
            if not dev.is_valid():
                continue
            ident = str(dev.network_name or '')
            if not ident or ident in seen:
                continue
            seen.add(ident)
            name = str(dev.name or ident)
            description = str(dev.description or name)
            ip = str(dev.ip or '')
            try:
                addr = ipaddress.ip_address(ip)
                if addr.is_unspecified:
                    ip = ''
                routable = not (addr.is_loopback or addr.is_link_local or addr.is_unspecified)
            except ValueError:
                ip = ''
                routable = False
            label = description if name == description else f'{name} - {description}'
            if ip:
                label += f' ({ip})'
            records.append(dict(id=ident, name=name, description=description, ip=ip,
                                index=dev.index, label=label, has_address=routable))
        records.sort(key=lambda x: (not x['has_address'], x['label'].casefold(), x['id']))
        return records, None if records else 'No usable Scapy capture interfaces found. Check Npcap/libpcap and capture permissions; replay is available.'
    except Exception as exc:
        return [], f'Capture adapter discovery failed: {type(exc).__name__}: {exc}'


def resolve_capture_interface(identifier):
    """Use Scapy's own name/GUID resolver and pass its object to sniff."""
    from scapy.all import conf
    from scapy.interfaces import resolve_iface
    dev = resolve_iface(identifier)
    if not dev.is_valid():
        raise ValueError('Selected interface is not available for capture')
    return dev
