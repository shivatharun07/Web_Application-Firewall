import re
from typing import Tuple, Optional, List
from .base import BaseDetector

# ---------------------------------------------------------------------------
# Compiled detection patterns
# Each tuple: (compiled_regex, human-readable label)
# ---------------------------------------------------------------------------
_PATTERNS = [
    # AWS Access Key ID  — AKIA / ASIA prefix, 16 uppercase alphanumeric chars
    (
        re.compile(r'\b(AKIA|ASIA)[A-Z0-9]{16}\b'),
        'AWS Access Key ID',
    ),
    # GitHub Personal Access Token — classic ghp_ and newer github_pat_ formats
    (
        re.compile(r'\bghp_[A-Za-z0-9]{36,}\b'),
        'GitHub Personal Access Token (ghp_)',
    ),
    (
        re.compile(r'\bgithub_pat_[A-Za-z0-9_]{36,}\b'),
        'GitHub Personal Access Token (github_pat_)',
    ),
    # Google API Key — AIza prefix, 35 Base64-like characters
    (
        re.compile(r'\bAIza[A-Za-z0-9\-_]{35}\b'),
        'Google API Key',
    ),
    # Stripe secret keys
    (
        re.compile(r'\bsk_live_[A-Za-z0-9]{24,}\b'),
        'Stripe Secret Key (live)',
    ),
    (
        re.compile(r'\bsk_test_[A-Za-z0-9]{24,}\b'),
        'Stripe Secret Key (test)',
    ),
    # Stripe publishable keys
    (
        re.compile(r'\bpk_live_[A-Za-z0-9]{24,}\b'),
        'Stripe Publishable Key (live)',
    ),
    (
        re.compile(r'\bpk_test_[A-Za-z0-9]{24,}\b'),
        'Stripe Publishable Key (test)',
    ),
    # OpenAI API Key — sk- prefix, at least 32 alphanumeric/dash chars
    (
        re.compile(r'\bsk-[A-Za-z0-9\-_]{32,}\b'),
        'OpenAI API Key',
    ),
    # Slack tokens — xoxb (bot), xoxp (user), xoxa (app-level)
    (
        re.compile(r'\bxoxb-[A-Za-z0-9\-]{24,}\b'),
        'Slack Bot Token (xoxb)',
    ),
    (
        re.compile(r'\bxoxp-[A-Za-z0-9\-]{24,}\b'),
        'Slack User Token (xoxp)',
    ),
    (
        re.compile(r'\bxoxa-[A-Za-z0-9\-]{24,}\b'),
        'Slack App Token (xoxa)',
    ),
    # Generic Bearer token longer than 80 characters (catches unknown providers)
    (
        re.compile(r'\bBearer\s+([A-Za-z0-9\-_\.~\+/]{80,})\b'),
        'Generic long Bearer token (>80 chars)',
    ),
]

# Headers that are explicitly excluded from scanning to reduce false positives
# (these carry well-known non-secret values)
_SAFE_HEADERS = {
    'host', 'content-type', 'content-length', 'accept', 'accept-encoding',
    'accept-language', 'connection', 'user-agent', 'cache-control',
    'upgrade-insecure-requests', 'sec-fetch-site', 'sec-fetch-mode',
    'sec-fetch-dest', 'referer', 'origin',
}


def _scan(value: str) -> Tuple[bool, Optional[str]]:
    """
    Scan a single string value against all compiled API key patterns.
    Returns (True, label) on first match, else (False, None).
    """
    for pattern, label in _PATTERNS:
        if pattern.search(value):
            return True, f'API key detected: {label}'
    return False, None


class APIKeyDetector(BaseDetector):

    def __init__(self):
        super().__init__(name='API Key Detection', enabled=True)

    # ------------------------------------------------------------------
    # Core detection logic
    # ------------------------------------------------------------------

    def detect(self, request) -> Tuple[bool, Optional[str]]:
        # 1. Query parameters
        for value in request.args.values():
            if value:
                hit, label = _scan(value)
                if hit:
                    return True, label

        # 2. POST / PUT / PATCH form data and JSON body
        if request.method in ('POST', 'PUT', 'PATCH'):
            for value in request.form.values():
                if value:
                    hit, label = _scan(value)
                    if hit:
                        return True, label

            try:
                body = request.get_json(silent=True) or {}
                if isinstance(body, dict):
                    hit, label = self._check_dict(body)
                    if hit:
                        return True, label
            except Exception:
                pass

        # 3. Headers (skip safe/structural headers)
        for header_name, header_value in request.headers:
            if header_name.lower() in _SAFE_HEADERS:
                continue
            if header_value:
                hit, label = _scan(header_value)
                if hit:
                    return True, label

        # 4. Cookies
        for value in request.cookies.values():
            if value:
                hit, label = _scan(value)
                if hit:
                    return True, label

        return False, None

    # ------------------------------------------------------------------
    # Required by BaseDetector — allows _check_dict to call _scan
    # ------------------------------------------------------------------

    def _check_string(self, value: str) -> Tuple[bool, Optional[str]]:
        return _scan(value)

    # ------------------------------------------------------------------
    # Pattern metadata for /waf/status and detector info endpoint
    # ------------------------------------------------------------------

    def get_patterns(self) -> List[dict]:
        return [
            {
                'pattern': pattern.pattern,
                'name': label,
                'type': 'api-key',
            }
            for pattern, label in _PATTERNS
        ]
