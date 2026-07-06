"""
Rate Limiting Detector
Implements IP-based rate limiting using Redis for temporary storage.

Features:
- Track requests per client IP
- Count requests within configurable time window
- Testing mode: 10 requests per minute
- Production mode: 100 requests per minute
- Automatic expiration using Redis TTL
"""

from waf.detectors.base import BaseDetector
from typing import Tuple, Optional
import redis
import logging

logger = logging.getLogger(__name__)


class RateLimitDetector(BaseDetector):
    """
    Rate limiting detector that uses Redis for tracking request counts.
    Blocks IPs that exceed the configured request rate.
    """
    
    def __init__(self, enabled: bool = True, mode: str = 'testing'):
        """
        Initialize rate limit detector.
        
        Args:
            enabled: Whether detector is enabled
            mode: 'testing' (10 req/min) or 'production' (100 req/min)
        """
        super().__init__(name='Rate Limiting', enabled=enabled)
        self.mode = mode
        
        # Rate limits (requests per minute)
        self.limits = {
            'testing': 10,
            'production': 100
        }
        
        self.limit = self.limits.get(mode, 10)
        self.window = 60  # 60 seconds
        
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
            logger.info(f"Rate Limiter: Redis connected (Mode: {mode}, Limit: {self.limit}/min)")
        except Exception as e:
            logger.warning(f"Rate Limiter: Redis unavailable - {str(e)}")
            self.redis_available = False
    
    def get_client_ip(self, request) -> str:
        """
        Extract client IP from request.
        Handles X-Forwarded-For header for proxied requests.
        """
        if request.headers.get('X-Forwarded-For'):
            return request.headers.get('X-Forwarded-For').split(',')[0].strip()
        return request.remote_addr
    
    def get_request_count(self, client_ip: str) -> int:
        """
        Get current request count for IP.
        
        Args:
            client_ip: Client IP address
        
        Returns:
            Current request count
        """
        if not self.redis_available:
            return 0
        
        try:
            key = f'rate_limit:{client_ip}'
            count = self.redis_client.get(key)
            return int(count) if count else 0
        except Exception as e:
            logger.error(f"Rate Limiter: Error getting count for {client_ip} - {str(e)}")
            return 0
    
    def increment_request_count(self, client_ip: str) -> int:
        """
        Increment request count for IP and set/update TTL.
        
        Args:
            client_ip: Client IP address
        
        Returns:
            New request count
        """
        if not self.redis_available:
            return 0
        
        try:
            key = f'rate_limit:{client_ip}'
            
            # Increment the counter
            count = self.redis_client.incr(key)
            
            # Set expiration if first request in window
            if count == 1:
                self.redis_client.expire(key, self.window)
            
            return count
        except Exception as e:
            logger.error(f"Rate Limiter: Error incrementing count for {client_ip} - {str(e)}")
            return 0
    
    def is_rate_limited(self, client_ip: str) -> bool:
        """
        Check if client IP has exceeded rate limit.
        
        Args:
            client_ip: Client IP address
        
        Returns:
            True if rate limited, False otherwise
        """
        if not self.enabled or not self.redis_available:
            return False
        
        try:
            count = self.get_request_count(client_ip)
            
            # If at or above limit, block
            if count > self.limit:
                return True
            
            # Otherwise, increment and allow
            self.increment_request_count(client_ip)
            return False
        
        except Exception as e:
            logger.error(f"Rate Limiter: Error checking limit for {client_ip} - {str(e)}")
            return False
    
    def detect(self, request) -> Tuple[bool, Optional[str]]:
        """
        Analyze request for rate limit violation.
        
        Args:
            request: Flask request object
        
        Returns:
            Tuple: (is_malicious, pattern_name)
            Returns (False, None) if Redis unavailable to allow graceful degradation
        """
        if not self.enabled:
            return False, None
        
        try:
            client_ip = self.get_client_ip(request)
            
            # Check if rate limited
            if self.is_rate_limited(client_ip):
                return True, f"Rate limit exceeded for {client_ip} ({self.limit}/min)"
            
            return False, None
        
        except Exception as e:
            logger.error(f"Rate Limiter: Error during detection - {str(e)}")
            # Don't block on error - let request through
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
            f"Rate limit exceeded - {self.limit} requests per minute",
            f"Testing mode: {self.limit} requests/minute",
            f"Time window: {self.window} seconds"
        ]
    
    def get_stats(self) -> dict:
        """
        Get rate limiting statistics.
        
        Returns:
            Dictionary with stats
        """
        return {
            'mode': self.mode,
            'limit': self.limit,
            'window': self.window,
            'redis_available': self.redis_available
        }
    
    def reset_ip(self, client_ip: str) -> bool:
        """
        Reset rate limit counter for specific IP.
        
        Args:
            client_ip: Client IP address
        
        Returns:
            True if successful, False otherwise
        """
        if not self.redis_available:
            return False
        
        try:
            key = f'rate_limit:{client_ip}'
            self.redis_client.delete(key)
            return True
        except Exception as e:
            logger.error(f"Rate Limiter: Error resetting {client_ip} - {str(e)}")
            return False
