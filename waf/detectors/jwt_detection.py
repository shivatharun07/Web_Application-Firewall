import re
import json
import base64
from typing import Tuple, Optional, List
from .base import BaseDetector

# Maximum allowed JWT byte size (8 KB)
_MAX_JWT_BYTES = 8192

# Characters valid in Base64URL encoding
_B64URL_RE = re.compile(r'^[A-Za-z0-9\-_]*$')

# Algorithm values that should be rejected outright
_DANGEROUS_ALGS = {'none', 'NONE', 'None', 'nOnE'}

# Suspicious / weak algorithm patterns (case-insensitive check applied separately)
_SUSPICIOUS_ALG_RE = re.compile(
    r'^(?:none|null|undefined|RS256withNone|HS256withNone)$',
    re.IGNORECASE
)

# Header names that may carry a JWT value
_JWT_HEADERS = {'authorization', 'x-access-token', 'x-auth-token'}

# Query parameter names that may carry a JWT value
_JWT_PARAMS = {'token', 'jwt', 'access_token'}


def _b64url_decode(segment: str) -> Optional[bytes]:
    """
    Decode a Base64URL segment, adding padding as required.
    Returns None if the segment contains illegal characters or fails to decode.
    """
    if not _B64URL_RE.match(segment):
        return None
    padding = (-len(segment)) % 4
    try:
        return base64.urlsafe_b64decode(segment + '=' * padding)
    except Exception:
        return None


def _extract_bearer(header_value: str) -> Optional[str]:
    """Extract the token string from a 'Bearer <token>' Authorization header."""
    parts = header_value.split()
    if len(parts) == 2 and parts[0].lower() == 'bearer':
        return parts[1]
    return None


def _inspect_token(token: str) -> Tuple[bool, Optional[str]]:
    """
    Inspect a candidate JWT string and return (is_malicious, reason).

    Checks applied in order:
      1. Size limit (> 8 KB)
      2. Structural validity (exactly 3 dot-separated parts)
      3. Base64URL validity of header and payload segments
      4. Header JSON decodability
      5. alg: none / dangerous algorithm
      6. Suspicious algorithm value
      7. Empty or missing signature
    """
    # 1. Size guard
    if len(token.encode('utf-8')) > _MAX_JWT_BYTES:
        return True, 'JWT exceeds maximum allowed size (8 KB)'

    # 2. Structure: must be exactly header.payload.signature
    parts = token.split('.')
    if len(parts) != 3:
        return True, f'Malformed JWT structure: {len(parts)} parts (expected 3)'

    header_b64, payload_b64, signature_b64 = parts

    # 3. Base64URL validity of header segment
    header_raw = _b64url_decode(header_b64)
    if header_raw is None:
        return True, 'Invalid Base64URL encoding in JWT header'

    # Base64URL validity of payload segment
    if _b64url_decode(payload_b64) is None:
        return True, 'Invalid Base64URL encoding in JWT payload'

    # 4. Header must be valid JSON
    try:
        header = json.loads(header_raw.decode('utf-8'))
    except Exception:
        return True, 'JWT header is not valid JSON'

    # 5. alg: none check
    alg = header.get('alg', '')
    if not isinstance(alg, str):
        return True, f'JWT alg field is not a string: {alg!r}'

    if alg in _DANGEROUS_ALGS:
        return True, f'JWT algorithm "none" detected (alg bypass attack)'

    if _SUSPICIOUS_ALG_RE.match(alg):
        return True, f'Suspicious JWT algorithm value: {alg!r}'

    # 6. Empty / missing signature
    if signature_b64 == '':
        return True, 'JWT has an empty signature (unsigned token)'

    sig_raw = _b64url_decode(signature_b64)
    if sig_raw is not None and len(sig_raw) == 0:
        return True, 'JWT signature decodes to zero bytes (effectively unsigned)'

    return False, None


def _collect_candidates(request) -> List[Tuple[str, str]]:
    """
    Collect (source_label, token_string) pairs from all request surfaces
    that may carry a JWT.
    """
    candidates = []

    # Authorization: Bearer <token>  +  other JWT-bearing headers
    for header_name, header_value in request.headers:
        lower = header_name.lower()
        if lower == 'authorization':
            token = _extract_bearer(header_value)
            if token:
                candidates.append(('Authorization header', token))
        elif lower in _JWT_HEADERS:
            candidates.append((f'{header_name} header', header_value.strip()))

    # Query parameters
    for param, value in request.args.items():
        if param.lower() in _JWT_PARAMS and value:
            candidates.append((f'query param "{param}"', value.strip()))

    # Cookies
    for name, value in request.cookies.items():
        if name.lower() in _JWT_PARAMS and value:
            candidates.append((f'cookie "{name}"', value.strip()))

    # POST form fields
    for name, value in request.form.items():
        if name.lower() in _JWT_PARAMS and value:
            candidates.append((f'form field "{name}"', value.strip()))

    # JSON body fields
    try:
        body = request.get_json(silent=True) or {}
        if isinstance(body, dict):
            for name, value in body.items():
                if name.lower() in _JWT_PARAMS and isinstance(value, str) and value:
                    candidates.append((f'JSON field "{name}"', value.strip()))
    except Exception:
        pass

    return candidates


class JWTDetector(BaseDetector):

    def __init__(self):
        super().__init__(name='JWT Security', enabled=True)

    def detect(self, request) -> Tuple[bool, Optional[str]]:
        for source, token in _collect_candidates(request):
            # Only inspect strings that look like they could be a JWT
            # (at least two dots, no whitespace)
            if token.count('.') < 2 or ' ' in token:
                continue
            is_malicious, reason = _inspect_token(token)
            if is_malicious:
                return True, f'{reason} (from {source})'
        return False, None

    def get_patterns(self) -> List[dict]:
        return [
            {'pattern': 'alg: none',              'name': 'Algorithm None bypass',       'type': 'jwt'},
            {'pattern': 'empty signature',         'name': 'Missing/empty signature',     'type': 'jwt'},
            {'pattern': 'malformed structure',     'name': 'Invalid JWT structure',        'type': 'jwt'},
            {'pattern': 'invalid base64url',       'name': 'Invalid Base64URL encoding',  'type': 'jwt'},
            {'pattern': 'size > 8 KB',             'name': 'Oversized JWT',               'type': 'jwt'},
            {'pattern': 'suspicious algorithm',    'name': 'Suspicious algorithm value',  'type': 'jwt'},
            {'pattern': 'non-string alg field',    'name': 'Type confusion in alg field', 'type': 'jwt'},
            {'pattern': 'header not valid JSON',   'name': 'Corrupt JWT header',          'type': 'jwt'},
        ]
