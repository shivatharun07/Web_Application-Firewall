import re
import ipaddress
from urllib.parse import unquote, urlparse
from typing import Tuple, Optional, List
from .base import BaseDetector

# Dangerous URL schemes that should never appear in user-supplied values
_DANGEROUS_SCHEMES = [
    (r'file\s*://',        'Dangerous scheme: file://'),
    (r'gopher\s*://',      'Dangerous scheme: gopher://'),
    (r'dict\s*://',        'Dangerous scheme: dict://'),
    (r'ftp\s*://',         'Dangerous scheme: ftp://'),
    (r'smb\s*://',         'Dangerous scheme: smb://'),
]

# Internal / private hostnames and cloud-metadata endpoints
_INTERNAL_HOST_PATTERNS = [
    (r'(?:^|[/@])localhost(?:[:/]|$)',              'Internal host: localhost'),
    (r'(?:^|[/@])127\.\d+\.\d+\.\d+(?:[:/]|$)',    'Internal host: 127.x.x.x'),
    (r'(?:^|[/@])0\.0\.0\.0(?:[:/]|$)',             'Internal host: 0.0.0.0'),
    (r'(?:^|[/@])\[?::1\]?(?:[:/]|$)',             'Internal host: ::1'),
    (r'169\.254\.169\.254',                          'Cloud metadata: 169.254.169.254'),
    (r'metadata\.google\.internal',                  'Cloud metadata: metadata.google.internal'),
    (r'metadata\.azure\.com',                        'Cloud metadata: metadata.azure.com'),
]

# Private IP CIDR ranges — matched via ipaddress after extracting host from URL
_PRIVATE_RANGES = [
    ipaddress.ip_network('10.0.0.0/8'),
    ipaddress.ip_network('172.16.0.0/12'),
    ipaddress.ip_network('192.168.0.0/16'),
]

# Headers that legitimately carry URLs and should be inspected
_URL_HEADERS = {
    'referer',
    'origin',
    'x-custom-url',
    'x-target',
    'x-url',
    'redirect',
    'destination'
}

# Compile all regex patterns once
_COMPILED_SCHEMES = [(re.compile(p, re.IGNORECASE), lbl) for p, lbl in _DANGEROUS_SCHEMES]
_COMPILED_HOSTS   = [(re.compile(p, re.IGNORECASE), lbl) for p, lbl in _INTERNAL_HOST_PATTERNS]


def _decode(value: str) -> str:
    """Apply up to two rounds of URL decoding to catch double-encoded payloads."""
    try:
        once = unquote(value)
        twice = unquote(once)
        return twice
    except Exception:
        return value


def _check_private_ip(host: str) -> Optional[str]:
    """Return a label if host resolves to a private IP range, else None."""
    host = host.strip('[]')   # strip IPv6 brackets
    try:
        addr = ipaddress.ip_address(host)
        for net in _PRIVATE_RANGES:
            if addr in net:
                return f'Private IP range: {host} in {net}'
    except ValueError:
        pass
    return None


def _scan_value(value: str) -> Tuple[bool, Optional[str]]:
    """
    Check a single string value for SSRF indicators.
    Applies double-decode, scheme checks, internal-host checks,
    and private-IP-range checks on any parseable URL inside the value.
    """
    decoded = _decode(value)

    # 1. Dangerous schemes (raw and decoded)
    for compiled, label in _COMPILED_SCHEMES:
        if compiled.search(decoded):
            return True, label

    # 2. Internal host / cloud-metadata patterns
    for compiled, label in _COMPILED_HOSTS:
        if compiled.search(decoded):
            return True, label

    # 3. Try to extract a host from anything that looks like a URL and
    #    check against private CIDR ranges
    try:
        parsed = urlparse(decoded if '://' in decoded else 'http://' + decoded)
        host = parsed.hostname or ''
        if host:
            hit = _check_private_ip(host)
            if hit:
                return True, hit
    except Exception:
        pass

    return False, None


class SSRFDetector(BaseDetector):

    def __init__(self):
        super().__init__(name='SSRF Detection', enabled=True)

    def detect(self, request) -> Tuple[bool, Optional[str]]:
        # Query parameters
        for value in request.args.values():
            if value:
                hit, label = _scan_value(value)
                if hit:
                    return True, label

        # POST form data + JSON body
        if request.method in ('POST', 'PUT', 'PATCH'):
            for value in request.form.values():
                if value:
                    hit, label = _scan_value(value)
                    if hit:
                        return True, label
            try:
                json_data = request.get_json(silent=True) or {}
                hit, label = self._check_dict(json_data)
                if hit:
                    return True, label
            except Exception:
                pass

        # Selected headers known to carry URL values
        for header_name, header_value in request.headers:
            if header_name.lower() in _URL_HEADERS and header_value:
                hit, label = _scan_value(header_value)
                if hit:
                    return True, label

        # Cookies
        for value in request.cookies.values():
            if value:
                hit, label = _scan_value(value)
                if hit:
                    return True, label

        # Request path
        if request.path:
            hit, label = _scan_value(request.path)
            if hit:
                return True, label

        return False, None

    # Override BaseDetector._check_string so _check_dict (from base) calls our scanner
    def _check_string(self, value: str) -> Tuple[bool, Optional[str]]:
        return _scan_value(value)

    def get_patterns(self) -> List[dict]:
        patterns = [{'pattern': p, 'name': lbl, 'type': 'scheme'}
                    for p, lbl in _DANGEROUS_SCHEMES]
        patterns += [{'pattern': p, 'name': lbl, 'type': 'internal-host'}
                     for p, lbl in _INTERNAL_HOST_PATTERNS]
        patterns += [{'pattern': str(net), 'name': f'Private range: {net}', 'type': 'cidr'}
                     for net in _PRIVATE_RANGES]
        return patterns
