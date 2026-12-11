"""Bounded cleartext HTTP request metadata; no body, raw request target, or credentials retained.
Only complete request headers within a single TCP payload are recognized.
"""
import re
from hashlib import sha256
import ipaddress

_REQUEST = re.compile(rb'(GET|POST|HEAD|PUT|PATCH|DELETE|OPTIONS|CONNECT) ([^\r\n ]{1,2048}) HTTP/(1\.[01])\r\n')
_OPAQUE_QUERY = re.compile(rb'[a-zA-Z0-9.%_+/-]{64,2048}\Z')
_INVALID_ESCAPE = re.compile(rb'%(?![0-9a-fA-F]{2})')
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
    result = {'host': domain, 'method': req[1].decode('ascii'), 'version': req[3].decode('ascii')}
    if req[1] == b'GET':
        route, _, query = req[2].partition(b'?')
        if (_OPAQUE_QUERY.fullmatch(query) and len(_INVALID_ESCAPE.findall(query)) >= 4
                and not re.search(rb'(?im)^(?:Cookie|Referer|User-Agent):', head)
                and re.search(rb'(?im)^Cache-Control:[ \t]*no-cache[ \t]*\r?$', head)):
            result.update(opaque_callback_query=True, target_hash=sha256(route).hexdigest())
        if (b'=' in query and not re.search(rb'(?im)^(?:Cookie|Referer):', head)
                and not re.search(rb'(?i)\.(?:png|gif|jpe?g|css|js|ico|svg|woff2?)$', route)):
            agents = re.findall(rb'(?im)^User-Agent:[ \t]*([^\r\n]+)', head)
            result.update(target_hash=sha256(route).hexdigest(), automated_query=True,
                          agent_hash=sha256(agents[0]).hexdigest() if len(agents) == 1 else None,
                          encoded_query=bool(re.search(rb'(?:=|^)[a-zA-Z0-9%+/=_-]{96,}(?:&|$)', query)))
    if req[1] == b'POST':
        fields = {}
        for line in head.split(b'\r\n')[1:]:
            name, sep, value = line.partition(b':')
            if sep:
                fields.setdefault(name.lower(), []).append(value.strip())
        lengths = fields.get(b'content-length', [])
        types = fields.get(b'content-type', [])
        if (len(lengths) == len(types) == 1 and not fields.get(b'transfer-encoding')
                and re.fullmatch(rb'[0-9]{1,4}', lengths[0])
                and types[0].split(b';', 1)[0].strip().lower() == b'application/x-www-form-urlencoded'):
            result.update(target_hash=sha256(req[2].split(b'?', 1)[0]).hexdigest(),
                          declared_form_bytes=int(lengths[0]))
    return result
