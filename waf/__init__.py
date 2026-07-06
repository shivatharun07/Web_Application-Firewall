"""
WAF (Web Application Firewall) package
"""

from .logger import WAFLogger, get_waf_logger
from .detectors import SQLInjectionDetector

__version__ = "1.0.0"
__all__ = ['WAFLogger', 'get_waf_logger', 'SQLInjectionDetector']
