"""
Custom Rule Detector
User-defined regex rules stored in Redis.
Each rule is stored as a Redis hash under key: custom_rule:<id>
"""

import re
import json
import uuid
import logging
from urllib.parse import unquote
from typing import Tuple, Optional, List, Dict
from .base import BaseDetector

logger = logging.getLogger(__name__)

RULE_KEY_PREFIX = 'custom_rule:'
SAFE_HEADERS = {'host', 'user-agent', 'accept', 'accept-encoding',
                'accept-language', 'connection', 'content-length'}


class CustomRuleDetector(BaseDetector):
    """
    Evaluates every enabled custom rule against the incoming request.
    Rules are loaded fresh from Redis on each request so changes take
    effect immediately without restarting the WAF.
    """

    def __init__(self, redis_client=None, redis_available: bool = False):
        super().__init__(name='Custom Rule', enabled=True)
        self.redis_client   = redis_client
        self.redis_available = redis_available

    # ── Redis CRUD ────────────────────────────────────────────────────────────

    def add_rule(self, name: str, pattern: str, action: str = 'block') -> Dict:
        """
        Persist a new rule to Redis.
        Returns the created rule dict, or raises on invalid regex / Redis error.
        """
        # Validate regex before storing
        try:
            re.compile(pattern, re.IGNORECASE)
        except re.error as e:
            raise ValueError(f"Invalid regex pattern: {e}")

        rule_id = str(uuid.uuid4())
        rule = {
            'id':      rule_id,
            'name':    name.strip(),
            'pattern': pattern.strip(),
            'action':  action.lower(),
            'enabled': 'true',
        }

        if not self.redis_available:
            raise RuntimeError("Redis is unavailable")

        self.redis_client.hset(f'{RULE_KEY_PREFIX}{rule_id}', mapping=rule)
        logger.info(f"Custom Rule: added rule '{name}' id={rule_id}")
        return self._to_dict(rule)

    def get_all_rules(self) -> List[Dict]:
        if not self.redis_available:
            return []
        try:
            rules = []
            for key in self.redis_client.keys(f'{RULE_KEY_PREFIX}*'):
                raw = self.redis_client.hgetall(key)
                if raw:
                    rules.append(self._to_dict(raw))
            rules.sort(key=lambda r: r['name'].lower())
            return rules
        except Exception as e:
            logger.error(f"Custom Rule: get_all_rules error - {e}")
            return []

    def delete_rule(self, rule_id: str) -> bool:
        if not self.redis_available:
            return False
        try:
            deleted = self.redis_client.delete(f'{RULE_KEY_PREFIX}{rule_id}')
            if deleted:
                logger.info(f"Custom Rule: deleted rule id={rule_id}")
            return bool(deleted)
        except Exception as e:
            logger.error(f"Custom Rule: delete_rule error - {e}")
            return False

    def enable_rule(self, rule_id: str) -> bool:
        return self._set_enabled(rule_id, 'true')

    def disable_rule(self, rule_id: str) -> bool:
        return self._set_enabled(rule_id, 'false')

    def _set_enabled(self, rule_id: str, value: str) -> bool:
        if not self.redis_available:
            return False
        try:
            key = f'{RULE_KEY_PREFIX}{rule_id}'
            if not self.redis_client.exists(key):
                return False
            self.redis_client.hset(key, 'enabled', value)
            logger.info(f"Custom Rule: set rule id={rule_id} enabled={value}")
            return True
        except Exception as e:
            logger.error(f"Custom Rule: _set_enabled error - {e}")
            return False

    # ── BaseDetector interface ────────────────────────────────────────────────

    def detect(self, request) -> Tuple[bool, Optional[str]]:
        rules = self.get_all_rules()
        if not rules:
            return False, None

        # Build one combined target string from all inspectable parts
        parts = self._extract_parts(request)

        for rule in rules:
            if not rule['enabled']:
                continue
            try:
                compiled = re.compile(rule['pattern'], re.IGNORECASE)
            except re.error:
                continue

            for part in parts:
                if compiled.search(part):
                    logger.warning(
                        f"Custom Rule '{rule['name']}' matched pattern "
                        f"'{rule['pattern']}' in request"
                    )
                    return True, f"Custom Rule: {rule['name']} — {rule['pattern']}"

        return False, None

    def get_patterns(self) -> List[Dict]:
        return [
            {
                'pattern': r['pattern'],
                'name':    r['name'],
                'type':    'custom',
                'enabled': r['enabled'],
            }
            for r in self.get_all_rules()
        ]

    # ── Private helpers ───────────────────────────────────────────────────────

    def _extract_parts(self, request) -> List[str]:
        """Collect all inspectable string values from the request."""
        parts = []

        # URL path
        if request.path:
            parts.append(unquote(request.path))

        # Query string values
        for v in request.args.values():
            parts.append(unquote(v))

        # Headers (skip safe/boring ones)
        for k, v in request.headers:
            if k.lower() not in SAFE_HEADERS:
                parts.append(v)

        # Body — form fields
        for v in request.form.values():
            parts.append(v)

        # Body — raw (for JSON / plain text payloads)
        try:
            raw = request.get_data(as_text=True)
            if raw:
                parts.append(raw)
        except Exception:
            pass

        return parts

    @staticmethod
    def _to_dict(raw: dict) -> Dict:
        """Normalise a Redis hgetall result into a clean rule dict."""
        return {
            'id':      raw.get('id', ''),
            'name':    raw.get('name', ''),
            'pattern': raw.get('pattern', ''),
            'action':  raw.get('action', 'block'),
            'enabled': raw.get('enabled', 'true') == 'true',
        }
