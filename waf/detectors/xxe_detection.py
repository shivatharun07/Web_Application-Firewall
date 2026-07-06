import re
from urllib.parse import unquote
from typing import Tuple, Optional, List
from .base import BaseDetector

# ---------------------------------------------------------------------------
# Compiled detection patterns — ordered from most specific to broadest
# ---------------------------------------------------------------------------
# Each tuple: (compiled_regex, human-readable label)
_PATTERNS = [
    # Core XXE structural markers
    (re.compile(r'<!DOCTYPE\s',          re.IGNORECASE), '<!DOCTYPE declaration'),
    (re.compile(r'<!ENTITY\s',           re.IGNORECASE), '<!ENTITY declaration'),
    (re.compile(r'\bSYSTEM\b',           re.IGNORECASE), 'SYSTEM keyword'),
    (re.compile(r'\bPUBLIC\b',           re.IGNORECASE), 'PUBLIC keyword'),

    # Entity references used in XXE payloads
    (re.compile(r'&xxe;',               re.IGNORECASE), '&xxe; entity reference'),
    (re.compile(r'&file;',              re.IGNORECASE), '&file; entity reference'),

    # Dangerous URI schemes — both plain and inside XML/entity contexts
    (re.compile(r'file\s*://',          re.IGNORECASE), 'file:// scheme'),
    (re.compile(r'php\s*://',           re.IGNORECASE), 'php:// scheme'),
    (re.compile(r'expect\s*://',        re.IGNORECASE), 'expect:// scheme'),
    (re.compile(r'jar\s*://',           re.IGNORECASE), 'jar:// scheme'),
    (re.compile(r'gopher\s*://',        re.IGNORECASE), 'gopher:// scheme'),
    (re.compile(r'ftp\s*://',           re.IGNORECASE), 'ftp:// scheme'),
    (re.compile(r'data\s*://',          re.IGNORECASE), 'data:// scheme'),

    # http/https are only suspicious inside DOCTYPE/ENTITY contexts — detect
    # them when they appear alongside XML structural markers (checked separately
    # in _scan_xml_context) but also flag raw occurrences in parameter values
    # that already contain XML markup characters.
    (re.compile(
        r'(?:<!DOCTYPE|<!ENTITY|SYSTEM|PUBLIC).*?https?\s*://',
        re.IGNORECASE | re.DOTALL,
    ), 'http(s):// inside XML entity declaration'),
]

# Lightweight check: does the value look like it contains XML markup?
_XML_MARKER_RE = re.compile(r'<[!?/]?[a-zA-Z]|&#?\w+;')


def _decode(value: str) -> str:
    """Apply up to two rounds of URL-decoding to defeat double-encoded payloads."""
    try:
        once  = unquote(value)
        twice = unquote(once)
        return twice
    except Exception:
        return value


def _scan(value: str) -> Tuple[bool, Optional[str]]:
    """
    Scan a single string value against all compiled XXE patterns.
    Applies double URL-decode before checking.
    Returns (True, label) on first match, else (False, None).
    """
    decoded = _decode(value)

    for pattern, label in _PATTERNS:
        if pattern.search(decoded):
            return True, f'XXE pattern detected: {label}'

    return False, None


# Headers excluded from scanning (structural / non-content headers)
_SAFE_HEADERS = {
    'host', 'content-length', 'accept-encoding', 'accept-language',
    'connection', 'user-agent', 'cache-control', 'upgrade-insecure-requests',
    'sec-fetch-site', 'sec-fetch-mode', 'sec-fetch-dest',
    'origin', 'pragma',
}


class XXEDetector(BaseDetector):

    def __init__(self):
        super().__init__(name='XXE Detection', enabled=True)

    # ------------------------------------------------------------------
    # Core detection — called by BaseDetector.analyze_request()
    # ------------------------------------------------------------------

    def detect(self, request) -> Tuple[bool, Optional[str]]:
        # 1. Raw XML / text body — highest priority surface for XXE
        content_type = request.content_type or ''
        if 'xml' in content_type or 'text' in content_type:
            try:
                raw_body = request.get_data(as_text=True)
                if raw_body:
                    hit, label = _scan(raw_body)
                    if hit:
                        return True, label
            except Exception:
                pass

        # 2. Query parameters
        for value in request.args.values():
            if value:
                hit, label = _scan(value)
                if hit:
                    return True, label

        # 3. Form data
        for value in request.form.values():
            if value:
                hit, label = _scan(value)
                if hit:
                    return True, label

        # 4. JSON body — scan string values recursively
        try:
            body = request.get_json(silent=True) or {}
            if isinstance(body, dict):
                hit, label = self._check_dict(body)
                if hit:
                    return True, label
        except Exception:
            pass

        # 5. Headers (skip safe structural headers)
        for header_name, header_value in request.headers:
            if header_name.lower() in _SAFE_HEADERS:
                continue
            if header_value:
                hit, label = _scan(header_value)
                if hit:
                    return True, label

        # 6. Cookies
        for value in request.cookies.values():
            if value:
                hit, label = _scan(value)
                if hit:
                    return True, label

        return False, None

    # ------------------------------------------------------------------
    # Hook for BaseDetector._check_dict recursive scanning
    # ------------------------------------------------------------------

    def _check_string(self, value: str) -> Tuple[bool, Optional[str]]:
        return _scan(value)

    # ------------------------------------------------------------------
    # Pattern metadata — used by /waf/status and detector info endpoint
    # ------------------------------------------------------------------

    def get_patterns(self) -> List[dict]:
        return [
            {
                'pattern': pattern.pattern,
                'name':    label,
                'type':    'xxe',
            }
            for pattern, label in _PATTERNS
        ]
