import logging
from waf.database import log_honeypot_attack

logger = logging.getLogger(__name__)

class HoneypotDetector:
    def __init__(self, enabled=True):
        self.name = 'Honeypot Detection'
        # Can be configured via environment variable in production
        self.enabled = enabled
        
        # Fake endpoints acting as traps
        self.fake_endpoints = [
            '/admin',
            '/administrator',
            '/wp-admin',
            '/phpmyadmin',
            '/.git',
            '/.env',
            '/config.php',
            '/backup.zip',
            '/debug',
            '/server-status',
            '/api/debug',
            '/hidden',
            '/secret'
        ]

    def get_patterns(self):
        return self.fake_endpoints

    def analyze_request(self, request):
        if not self.enabled:
            return False, None

        path = request.path

        # Check if the requested path matches any of the fake endpoints
        for endpoint in self.fake_endpoints:
            if path == endpoint or path.startswith(endpoint + '/'):
                # Extract client IP
                client_ip = request.remote_addr
                if request.headers.get('X-Forwarded-For'):
                    client_ip = request.headers.get('X-Forwarded-For').split(',')[0].strip()
                
                user_agent = request.headers.get('User-Agent', 'Unknown')
                reason = f"Accessed fake endpoint: {endpoint}"
                
                # Log specifically to the honeypot_logs table
                try:
                    log_honeypot_attack(
                        ip=client_ip,
                        method=request.method,
                        path=path,
                        user_agent=user_agent,
                        detection_reason=reason
                    )
                except Exception as e:
                    logger.error(f"Failed to log honeypot attack: {e}")

                # Return True to indicate blocking, along with the pattern triggered
                return True, reason

        return False, None
