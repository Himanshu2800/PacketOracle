"""Bounded cleartext HTTP request metadata; no body, URL path, or credentials retained.
Only complete request headers within a single TCP payload are recognized.
"""
import re
import ipaddress

_REQUEST = re.compile(rb'(GET|POST|HEAD|PUT|PATCH|DELETE|OPTIONS|CONNECT) [^\r\n ]{1,2048} HTTP/(1\.[01])\r\n')
_HOST = re.compile(rb'(?im)^Host:[ \t]*([^\r\n]+)\r?$')
_DOMAIN = re.compile(r'(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\Z', re.ASCII)

def normalize_domain(value):
    value=value.lower().rstrip('.')
    if not _DOMAIN.fullmatch(value): return None
    try: ipaddress.ip_address(value)
    except ValueError: return value
    return None

def request_metadata(payload):
    if not payload or not payload.startswith((b'GET ',b'POST ',b'HEAD ',b'PUT ',b'PATCH ',b'DELETE ',b'OPTIONS ',b'CONNECT ')): return None
    head, sep, _=payload[:8192].partition(b'\r\n\r\n')
    if not sep: return None
    req=_REQUEST.match(head+b'\r\n')
    if not req: return None
    hosts=_HOST.findall(head)
    if len(hosts)!=1: return None
    try: host=hosts[0].strip().decode('ascii')
    except UnicodeError: return None
    if ':' in host:
        host,port=host.rsplit(':',1)
        if not port.isascii() or not port.isdigit() or len(port)>5 or not 1<=int(port)<=65535:return None
    domain=normalize_domain(host)
    if not domain:return None
    return {'host':domain,'method':req[1].decode('ascii'),'version':req[2].decode('ascii')}
