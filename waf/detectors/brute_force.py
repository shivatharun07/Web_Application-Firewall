"""
Brute Force Attack Detector
Protects login endpoints from brute force attacks by tracking failed login attempts.

Features:
- Track failed login attempts per IP
- Detect more than 5 failed attempts within 5 minutes
- Temporarily block IP on brute force detection
- Monitor POST /login endpoint
"""

from waf.detectors.base import BaseDetector
from typing import Tuple, Optional
import redis
import logging

logger = logging.getLogger(__name__)


class BruteForceDetector(BaseDetector):
    """
    Brute force detector that tracks failed login attempts per IP.
    Blocks IPs attempting excessive failed logins.
    """
    
    def __init__(self, enabled: bool = True):
        """
        Initialize brute force detector.
        
        Args:
            enabled: Whether detector is enabled
        """
        super().__init__(name='Brute Force', enabled=enabled)
        
        # Configuration
        self.failed_attempt_threshold = 5  # More than 5 attempts triggers block
        self.time_window = 300  # 5 minutes
        self.block_duration = 300  # Block for 5 minutes
        self.login_endpoints = ['/login', '/api/login', '/admin/login']
        
        # Initialize Redis connection
        try:
            self.redis_client = redis.Redis(
                host='localhost',
                port=6379,
                db=0,
                decode_responses=True,
                socket_connect_timeout=5
            )
            # Test connection
            self.redis_client.ping()
            self.redis_available = True
            logger.info("Brute Force Detector: Redis connected")
        except Exception as e:
            logger.warning(f"Brute Force Detector: Redis unavailable - {str(e)}")
            self.redis_available = False
    
    def get_client_ip(self, request) -> str:
        """
        Extract client IP from request.
        Handles X-Forwarded-For header for proxied requests.
        """
        if request.headers.get('X-Forwarded-For'):
            return request.headers.get('X-Forwarded-For').split(',')[0].strip()
        return request.remote_addr
    
    def is_login_endpoint(self, request) -> bool:
        """
        Check if request is to a login endpoint.
        
        Args:
            request: Flask request object
        
        Returns:
            True if request is to login endpoint, False otherwise
        """
        path = request.path.lower()
        return any(endpoint in path for endpoint in self.login_endpoints)
    
    def is_ip_blocked(self, client_ip: str) -> bool:
        """
        Check if IP is temporarily blocked due to brute force attempts.
        
        Args:
            client_ip: Client IP address
        
        Returns:
            True if blocked, False otherwise
        """
        if not self.redis_available:
            return False
        
        try:
            key = f'bruteforce_blocked:{client_ip}'
            blocked = self.redis_client.get(key)
            return blocked is not None
        except Exception as e:
            logger.error(f"Brute Force Detector: Error checking block status for {client_ip} - {str(e)}")
            return False
    
    def block_ip(self, client_ip: str) -> bool:
        """
        Block IP temporarily.
        
        Args:
            client_ip: Client IP address
        
        Returns:
            True if successful, False otherwise
        """
        if not self.redis_available:
            return False
        
        try:
            key = f'bruteforce_blocked:{client_ip}'
            self.redis_client.setex(key, self.block_duration, '1')
            logger.warning(f"Brute Force Detector: Blocked {client_ip} for {self.block_duration}s")
            return True
        except Exception as e:
            logger.error(f"Brute Force Detector: Error blocking {client_ip} - {str(e)}")
            return False
    
    def record_failed_attempt(self, client_ip: str) -> int:
        """
        Record a failed login attempt for IP.
        
        Args:
            client_ip: Client IP address
        
        Returns:
            Total failed attempts
        """
        if not self.redis_available:
            return 0
        
        try:
            key = f'bruteforce_attempts:{client_ip}'
            
            # Increment failed attempts
            attempts = self.redis_client.incr(key)
            
            # Set expiration if first attempt
            if attempts == 1:
                self.redis_client.expire(key, self.time_window)
            
            logger.info(f"Brute Force Detector: Failed login attempt {attempts} from {client_ip}")
            
            # Check if threshold exceeded
            if attempts > self.failed_attempt_threshold:
                self.block_ip(client_ip)
                logger.warning(f"Brute Force Detector: Brute force detected from {client_ip} - {attempts} attempts")
            
            return attempts
        except Exception as e:
            logger.error(f"Brute Force Detector: Error recording attempt for {client_ip} - {str(e)}")
            return 0
    
    def get_failed_attempts(self, client_ip: str) -> int:
        """
        Get current failed attempt count for IP.
        
        Args:
            client_ip: Client IP address
        
        Returns:
            Current failed attempt count
        """
        if not self.redis_available:
            return 0
        
        try:
            key = f'bruteforce_attempts:{client_ip}'
            count = self.redis_client.get(key)
            return int(count) if count else 0
        except Exception as e:
            logger.error(f"Brute Force Detector: Error getting attempts for {client_ip} - {str(e)}")
            return 0
    
    def detect(self, request) -> Tuple[bool, Optional[str]]:
        """
        Analyze request for brute force attack.
        
        Args:
            request: Flask request object
        
        Returns:
            Tuple: (is_malicious, pattern_name)
        """
        if not self.enabled:
            return False, None
        
        try:
            client_ip = self.get_client_ip(request)
            
            # Only monitor login endpoints
            if not self.is_login_endpoint(request):
                return False, None
            
            # Check if IP is already blocked
            if self.is_ip_blocked(client_ip):
                return True, f"IP {client_ip} temporarily blocked due to brute force attempts"
            
            return False, None
        
        except Exception as e:
            logger.error(f"Brute Force Detector: Error during detection - {str(e)}")
            return False, None
    
    def analyze_request(self, request) -> Tuple[bool, Optional[str]]:
        """
        Alias for detect() to match detector interface.
        """
        return self.detect(request)
    
    def get_patterns(self):
        """
        Get list of detection patterns.
        
        Returns:
            List of pattern descriptions
        """
        return [
            f"Brute force threshold: {self.failed_attempt_threshold} failed attempts",
            f"Detection window: {self.time_window} seconds",
            f"Block duration: {self.block_duration} seconds",
            f"Monitored endpoints: {', '.join(self.login_endpoints)}"
        ]
    
    def reset_ip(self, client_ip: str) -> bool:
        """
        Reset brute force tracking for specific IP.
        
        Args:
            client_ip: Client IP address
        
        Returns:
            True if successful, False otherwise
        """
        if not self.redis_available:
            return False
        
        try:
            attempts_key = f'bruteforce_attempts:{client_ip}'
            blocked_key = f'bruteforce_blocked:{client_ip}'
            
            self.redis_client.delete(attempts_key)
            self.redis_client.delete(blocked_key)
            
            logger.info(f"Brute Force Detector: Reset tracking for {client_ip}")
            return True
        except Exception as e:
            logger.error(f"Brute Force Detector: Error resetting {client_ip} - {str(e)}")
            return False
    
    def get_stats(self) -> dict:
        """
        Get brute force detection statistics.
        
        Returns:
            Dictionary with stats
        """
        return {
            'threshold': self.failed_attempt_threshold,
            'time_window': self.time_window,
            'block_duration': self.block_duration,
            'redis_available': self.redis_available
        }
