"""Local GeoLite2 City lookup, with graceful handling of unavailable data."""
import ipaddress
import os

import geoip2.database
import geoip2.errors

GEOIP_DB_PATH = os.environ.get(
    "GEOIP_DB_PATH",
    os.path.join(os.path.dirname(os.path.dirname(__file__)), "GeoLite2-City.mmdb"),
)
_UNKNOWN = {"country": "Unknown", "city": "Unknown", "lat": None, "lon": None}
_reader = None
_reader_load_attempted = False


def _get_reader():
    global _reader, _reader_load_attempted
    if _reader_load_attempted:
        return _reader
    _reader_load_attempted = True
    if os.path.exists(GEOIP_DB_PATH):
        try:
            _reader = geoip2.database.Reader(GEOIP_DB_PATH)
        except Exception as exc:
            print(f" Could not open GeoIP database at {GEOIP_DB_PATH}: {exc}")
    else:
        print(f" GeoIP database not found at {GEOIP_DB_PATH} - geo fields will be reported as 'Unknown'. See README for setup.")
    return _reader


def _is_private(ip):
    try:
        addr = ipaddress.ip_address(ip)
    except ValueError:
        return True
    return (addr.is_private or addr.is_loopback or addr.is_link_local or addr.is_multicast or addr.is_reserved or addr.is_unspecified)


def lookup_ip(ip):
    if _is_private(ip):
        return dict(_UNKNOWN)
    reader = _get_reader()
    if reader is None:
        return dict(_UNKNOWN)
    try:
        response = reader.city(ip)
        return {"country": response.country.name or "Unknown", "city": response.city.name or "Unknown", "lat": response.location.latitude, "lon": response.location.longitude}
    except geoip2.errors.AddressNotFoundError:
        return dict(_UNKNOWN)
    except Exception as exc:
        print(f" GeoIP lookup failed for {ip}: {exc}")
        return dict(_UNKNOWN)
