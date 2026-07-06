"""
Detectors package for WAF
Modular detector architecture for attack detection
"""

from .base import BaseDetector
from .sqli import SQLiDetector
from .xss import XSSDetector
from .path_traversal import PathTraversalDetector
from .rate_limit import RateLimitDetector
from .brute_force import BruteForceDetector
from .ip_ban import record_attack, is_blocked, get_blocked_ips, unblock_ip, get_ipban_stats

# Backward compatibility
from .sql_injection import SQLInjectionDetector

__all__ = [
    'BaseDetector',
    'SQLiDetector',
    'XSSDetector',
    'PathTraversalDetector',
    'RateLimitDetector',
    'BruteForceDetector',
    'SQLInjectionDetector',  # For backward compatibility
    'record_attack',
    'is_blocked',
    'get_blocked_ips',
    'unblock_ip',
    'get_ipban_stats',
]
