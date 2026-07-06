"""
Central WAF Rule Engine
Orchestrates all attack detectors and makes blocking decisions
"""

from typing import Tuple, Optional, Dict, List
import redis
import logging
from waf.detectors.sqli import SQLiDetector
from waf.detectors.xss import XSSDetector
from waf.detectors.path_traversal import PathTraversalDetector
from waf.detectors.rate_limit import RateLimitDetector
from waf.detectors.brute_force import BruteForceDetector
from waf.detectors.command_injection import CommandInjectionDetector
from waf.detectors.geoip_filter import GeoIPDetector
from waf.detectors.custom_rule import CustomRuleDetector
from waf.detectors.file_upload_scanner import FileUploadScanner
from waf.detectors.bot_detection import BotDetector
from waf.detectors.ssrf_detection import SSRFDetector
from waf.detectors.jwt_detection import JWTDetector
from waf.detectors.api_key_detection import APIKeyDetector
from waf.detectors.xxe_detection import XXEDetector
from waf.detectors.honeypot_detection import HoneypotDetector
logger = logging.getLogger(__name__)


class WAFEngine:
    """
    Central WAF Rule Engine
    Coordinates all detectors and determines if request should be blocked
    """
    
    def __init__(self, rate_limit_mode: str = 'testing'):
        """
        Initialize WAF engine with all detectors
        
        Args:
            rate_limit_mode: 'testing' (10 req/min) or 'production' (100 req/min)
        """
        self.detectors = [
    # IP blocking and rate limiting (checked first)
    RateLimitDetector(enabled=True, mode=rate_limit_mode),
    BruteForceDetector(enabled=True),

    # Custom user-defined rules (checked before built-in detectors)
    # CustomRuleDetector is initialised after Redis; placeholder here

    # Traditional attack detection
    SQLiDetector(),
    XSSDetector(),
    PathTraversalDetector(),
    CommandInjectionDetector(),
]
        
        # Mapping of detector names to detector instances
        self.detector_map = {detector.name: detector for detector in self.detectors}
        
        # Redis client for IP blocking
        try:
            self.redis_client = redis.Redis(
                host='localhost',
                port=6379,
                db=0,
                decode_responses=True,
                socket_connect_timeout=5
            )
            self.redis_client.ping()
            self.redis_available = True
            logger.info("WAF Engine: Redis connected for IP blocking")
        except Exception as e:
            logger.warning(f"WAF Engine: Redis unavailable - {str(e)}")
            self.redis_available = False
            self.redis_client = None

        # GeoIP detector needs access to the shared Redis client
        self.geoip_detector = GeoIPDetector(
            redis_client=self.redis_client,
            redis_available=self.redis_available
        )
        self.detectors.append(self.geoip_detector)
        self.detector_map[self.geoip_detector.name] = self.geoip_detector

        # Custom Rule detector — inserted at index 2 (after rate limit + brute force)
        self.custom_rule_detector = CustomRuleDetector(
            redis_client=self.redis_client,
            redis_available=self.redis_available
        )
        self.detectors.insert(2, self.custom_rule_detector)
        self.detector_map[self.custom_rule_detector.name] = self.custom_rule_detector

        # File Upload Scanner — inserted at index 3 (after custom rules, before SQLi)
        self.file_upload_scanner = FileUploadScanner()
        self.detectors.insert(3, self.file_upload_scanner)
        self.detector_map[self.file_upload_scanner.name] = self.file_upload_scanner

        # Bot Detection — inserted at index 4 (after file upload, before SQLi)
        self.bot_detector = BotDetector()
        self.detectors.insert(4, self.bot_detector)
        self.detector_map[self.bot_detector.name] = self.bot_detector

        # SSRF Detection — inserted at index 5 (after bot detection, before SQLi)
        self.ssrf_detector = SSRFDetector()
        self.detectors.insert(5, self.ssrf_detector)
        self.detector_map[self.ssrf_detector.name] = self.ssrf_detector

        # JWT Security — inserted at index 6 (after SSRF detection, before SQLi)
        self.jwt_detector = JWTDetector()
        self.detectors.insert(6, self.jwt_detector)
        self.detector_map[self.jwt_detector.name] = self.jwt_detector

        # API Key Detection — inserted at index 7 (after JWT, before SQLi)
        self.apikey_detector = APIKeyDetector()
        self.detectors.insert(7, self.apikey_detector)
        self.detector_map[self.apikey_detector.name] = self.apikey_detector

        # XXE Detection — inserted at index 8 (after API Key, before SQLi)
        self.xxe_detector = XXEDetector()
        self.detectors.insert(8, self.xxe_detector)
        self.detector_map[self.xxe_detector.name] = self.xxe_detector

        # Honeypot Detection — inserted at index 9
        self.honeypot_detector = HoneypotDetector()
        self.detectors.insert(9, self.honeypot_detector)
        self.detector_map[self.honeypot_detector.name] = self.honeypot_detector

    
    def get_client_ip(self, request) -> str:
        """
        Extract client IP from request.
        Handles X-Forwarded-For header for proxied requests.
        """
        if request.headers.get('X-Forwarded-For'):
            return request.headers.get('X-Forwarded-For').split(',')[0].strip()
        return request.remote_addr
    
    def is_ip_blocked(self, client_ip: str) -> bool:
        """
        Check if IP is in the blocked list.
        
        Args:
            client_ip: Client IP address
        
        Returns:
            True if blocked, False otherwise
        """
        if not self.redis_available:
            return False
        
        try:
            key = f'blocked_ip:{client_ip}'
            blocked = self.redis_client.get(key)
            return blocked is not None
        except Exception as e:
            logger.error(f"WAF Engine: Error checking blocked IP {client_ip} - {str(e)}")
            return False
    
    def block_ip(self, client_ip: str, duration: int = 300) -> bool:
        """
        Temporarily block an IP address.
        
        Args:
            client_ip: Client IP address
            duration: Block duration in seconds (default 5 minutes)
        
        Returns:
            True if successful, False otherwise
        """
        if not self.redis_available:
            return False
        
        try:
            key = f'blocked_ip:{client_ip}'
            self.redis_client.setex(key, duration, '1')
            logger.warning(f"WAF Engine: Blocked IP {client_ip} for {duration}s")
            return True
        except Exception as e:
            logger.error(f"WAF Engine: Error blocking IP {client_ip} - {str(e)}")
            return False
    
    def unblock_ip(self, client_ip: str) -> bool:
        """
        Unblock an IP address.
        
        Args:
            client_ip: Client IP address
        
        Returns:
            True if successful, False otherwise
        """
        if not self.redis_available:
            return False
        
        try:
            key = f'blocked_ip:{client_ip}'
            self.redis_client.delete(key)
            logger.info(f"WAF Engine: Unblocked IP {client_ip}")
            return True
        except Exception as e:
            logger.error(f"WAF Engine: Error unblocking IP {client_ip} - {str(e)}")
            return False
    
    def analyze_request(self, request) -> Tuple[bool, Optional[str], Optional[str]]:
        """
        Analyze request through all detectors in order:
        1. Check blocked IP list
        2. Check rate limiting
        3. Check brute force protection
        4. Check SQL Injection
        5. Check XSS
        6. Check Path Traversal
        
        Args:
            request: Flask request object
        
        Returns:
            Tuple: (is_blocked, detector_name, pattern_matched)
        """
        client_ip = self.get_client_ip(request)

        # Whitelist bypass
        if self.is_ip_whitelisted(client_ip):
             return False, None, None
        # Step 1: Check blocked IP list
        if self.is_ip_blocked(client_ip):
            return True, 'Blocked IP', f'IP {client_ip} is temporarily blocked'
        
        # Steps 2-6: Check all detectors in order
        for detector in self.detectors:
            is_malicious, pattern = detector.analyze_request(request)

            if is_malicious:
                # Track attack count per IP (excluding Rate Limiting and Brute Force)
                if detector.name not in ('Rate Limiting', 'Brute Force'):
                    try:
                        from waf.detectors.ip_ban import record_attack
                        record_attack(client_ip)
                    except Exception as e:
                        logger.error(f"WAF Engine: Error calling record_attack for {client_ip} - {e}")

                return True, detector.name, pattern

        return False, None, None
    
    def get_block_message(self, detector_name: str) -> str:
        """
        Get user-friendly block message for detector
        
        Args:
            detector_name: Name of detector that triggered
        
        Returns:
            Block message string
        """
        messages = {
    'Rate Limiting': 'Blocked by WAF - Too Many Requests',
    'Brute Force': 'Blocked by WAF - Brute Force Attack Detected',
    'SQL Injection': 'Blocked by WAF - SQL Injection',
    'Cross-Site Scripting': 'Blocked by WAF - Cross Site Scripting',
    'Path Traversal': 'Blocked by WAF - Path Traversal',
    'Command Injection': 'Blocked by WAF - Command Injection',
    'Blocked IP': 'Blocked by WAF - IP Temporarily Blocked',
    'Geo-IP Filter': 'Blocked by WAF - Country Blocked',
    'Custom Rule':    'Blocked by WAF - Custom Rule Triggered',
    'File Upload':    'Blocked by WAF - Malicious File Upload Detected',
    'Bot Detection':  'Blocked by WAF - Bot/Scanner Detected',
    'SSRF Detection': 'Blocked by WAF - SSRF Attack Detected',
    'JWT Security':      'Blocked by WAF - Malicious JWT Detected',
    'API Key Detection': 'Blocked by WAF - API Key Leak Detected',
    'XXE Detection':     'Blocked by WAF - XXE Attack Detected',
    'Honeypot Detection': 'Blocked by WAF - Fake endpoint accessed',
}
        return messages.get(detector_name, 'Blocked by WAF - Attack Detected')
    
    def get_detector_info(self, detector_name: str) -> Optional[Dict]:
        """
        Get information about a specific detector
        
        Args:
            detector_name: Name of detector
        
        Returns:
            Dictionary with detector info or None
        """
        detector = self.detector_map.get(detector_name)
        if not detector:
            return None
        
        return {
            'name': detector.name,
            'enabled': detector.enabled,
            'patterns': detector.get_patterns()
        }
    
    def get_all_detectors_info(self) -> List[Dict]:
        """
        Get information about all detectors
        
        Returns:
            List of detector information dictionaries
        """
        return [
            {
                'name': detector.name,
                'enabled': detector.enabled,
                'patterns': len(detector.get_patterns())
            }
            for detector in self.detectors
        ]
    
    def enable_detector(self, detector_name: str) -> bool:
        """
        Enable a detector
        
        Args:
            detector_name: Name of detector to enable
        
        Returns:
            True if successful, False if detector not found
        """
        detector = self.detector_map.get(detector_name)
        if detector:
            detector.enabled = True
            return True
        return False
    
    def disable_detector(self, detector_name: str) -> bool:
        """
        Disable a detector
        
        Args:
            detector_name: Name of detector to disable
        
        Returns:
            True if successful, False if detector not found
        """
        detector = self.detector_map.get(detector_name)
        if detector:
            detector.enabled = False
            return True
        return False
    
    def add_detector(self, detector) -> None:
        """
        Add a new detector to the engine
        
        Args:
            detector: Detector instance
        """
        self.detectors.append(detector)
        self.detector_map[detector.name] = detector
    
    def remove_detector(self, detector_name: str) -> bool:
        """
        Remove a detector from the engine
        
        Args:
            detector_name: Name of detector to remove
        
        Returns:
            True if successful, False if detector not found
        """
        detector = self.detector_map.get(detector_name)
        if detector and detector in self.detectors:
            self.detectors.remove(detector)
            del self.detector_map[detector_name]
            return True
        return False
    
    def get_enabled_count(self) -> int:
        """Get count of enabled detectors"""
        return sum(1 for d in self.detectors if d.enabled)
    
    def get_total_patterns(self) -> int:
        """Get total count of all patterns across detectors"""
        return sum(len(d.get_patterns()) for d in self.detectors)
    
    def is_redis_connected(self) -> bool:
        """Check if Redis is connected"""
        return self.redis_available
    
    def get_blocked_ips_count(self) -> int:
        """Get count of currently blocked IPs"""
        if not self.redis_available:
            return 0
        
        try:
            keys = self.redis_client.keys('blocked_ip:*')
            return len(keys)
        except Exception as e:
            logger.error(f"WAF Engine: Error getting blocked IPs count - {str(e)}")
            return 0
    
    def get_all_blocked_ips(self) -> List[str]:
        """Get list of all currently blocked IPs"""
        if not self.redis_available:
            return []
        
        try:
            keys = self.redis_client.keys('blocked_ip:*')
            ips = [key.replace('blocked_ip:', '') for key in keys]
            return ips
        except Exception as e:
            logger.error(f"WAF Engine: Error getting blocked IPs - {str(e)}")
            return []
        
    def whitelist_ip(self, client_ip: str) -> bool:

        if not self.redis_available:
            return False
        try:
            key = f'whitelist_ip:{client_ip}'
            self.redis_client.set(key, '1')
            return True
        except Exception as e:
            logger.error(f"Whitelist error: {e}")
        return False

    def is_ip_whitelisted(self, client_ip: str) -> bool:

        if not self.redis_available:
            return False

        try:
            key = f'whitelist_ip:{client_ip}'
            return self.redis_client.get(key) is not None

        except Exception as e:
            logger.error(f"Whitelist check error: {e}")
            return False

    def remove_whitelist_ip(self, client_ip: str) -> bool:

        if not self.redis_available:
            return False

        try:
            key = f'whitelist_ip:{client_ip}'
            self.redis_client.delete(key)
            return True

        except Exception as e:
            logger.error(f"Whitelist remove error: {e}")
            return False
    
    def get_whitelisted_ips(self) -> List[str]:

        if not self.redis_available:
            return []

        try:
            keys = self.redis_client.keys('whitelist_ip:*')

            return [
                key.replace('whitelist_ip:', '')
                for key in keys
            ]

        except Exception as e:
            logger.error(f"Whitelist list error: {e}")
            return []

    # ── Custom Rule management ──────────────────────────────────────────────

    def add_custom_rule(self, name: str, pattern: str, action: str = 'block') -> dict:
        return self.custom_rule_detector.add_rule(name, pattern, action)

    def get_custom_rules(self) -> List[Dict]:
        return self.custom_rule_detector.get_all_rules()

    def delete_custom_rule(self, rule_id: str) -> bool:
        return self.custom_rule_detector.delete_rule(rule_id)

    def enable_custom_rule(self, rule_id: str) -> bool:
        return self.custom_rule_detector.enable_rule(rule_id)

    def disable_custom_rule(self, rule_id: str) -> bool:
        return self.custom_rule_detector.disable_rule(rule_id)

    # ── File Upload Scanner ─────────────────────────────────────────────────

    def get_upload_scanner_info(self) -> Dict:
        return self.file_upload_scanner.get_scanner_info()

    # ── Geo-IP country management ─────────────────────────────────────────────

    def block_country(self, country_code: str) -> bool:
        return self.geoip_detector.block_country(country_code)

    def unblock_country(self, country_code: str) -> bool:
        return self.geoip_detector.unblock_country(country_code)

    def get_blocked_countries(self) -> List[str]:
        return self.geoip_detector.get_blocked_countries()

    def get_country_for_ip(self, ip: str) -> Optional[str]:
        return self.geoip_detector.get_country(ip)


# Global engine instance
_waf_engine = None


def get_waf_engine() -> WAFEngine:
    """Get or create global WAF engine instance"""
    global _waf_engine
    if _waf_engine is None:
        _waf_engine = WAFEngine()
    return _waf_engine
