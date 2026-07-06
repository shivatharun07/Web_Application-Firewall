"""
Path Traversal Detector
Detects path traversal attack patterns (Local File Inclusion)
"""

import re
from urllib.parse import unquote
from typing import Tuple, Optional, List
from .base import BaseDetector


class PathTraversalDetector(BaseDetector):
    """
    Detects Path Traversal and Local File Inclusion (LFI) attempts
    """
    
    def __init__(self):
        """Initialize Path Traversal detector"""
        super().__init__(name='Path Traversal', enabled=True)
        
        # Path traversal and LFI patterns
        self.patterns_list = [
            # Directory traversal sequences
            (r"\.\./", "../ sequence"),
            (r"\.\.[/\\]", "../ or ..\\ sequence"),
            (r"%2e%2e/", "URL encoded ../"),
            (r"%2e%2e\\", "URL encoded ..\\"),
            
            # Windows path traversal
            (r"\.\.\\" , "..\\ sequence"),
            (r"%5c", "URL encoded backslash"),
            
            # Encoded traversal
            (r"\.\.%2f", "Mixed encoded ../"),
            (r"%252e%252e", "Double encoded .."),
            
            # Common sensitive files - Unix/Linux
            (r"/etc/passwd", "/etc/passwd"),
            (r"/etc/shadow", "/etc/shadow"),
            (r"/etc/hosts", "/etc/hosts"),
            (r"/root/\.ssh", "SSH private keys"),
            (r"/proc/self", "/proc/self"),
            (r"/var/www", "/var/www"),
            (r"/home/", "/home/ directory"),
            
            # Common sensitive files - Windows
            (r"boot\.ini", "boot.ini"),
            (r"win\.ini", "win.ini"),
            (r"autoexec\.bat", "autoexec.bat"),
            (r"config\.sys", "config.sys"),
            (r"windows/system32", "Windows system32"),
            (r"winnt/system32", "WINNT system32"),
            
            # Common sensitive files - General
            (r"\.env", ".env file"),
            (r"web\.config", "web.config"),
            (r"app\.config", "app.config"),
            (r"\.htaccess", ".htaccess"),
            (r"\.htpasswd", ".htpasswd"),
            (r"\.git/", ".git directory"),
            (r"\.svn/", ".svn directory"),
            (r"\.hg/", ".hg directory"),
            
            # Database files
            (r"\.sqlite", ".sqlite database"),
            (r"\.db", ".db database"),
            (r"\.mdb", ".mdb database"),
            
            # Config and source files
            (r"php\.ini", "php.ini"),
            (r"\.php~", "PHP backup file"),
            (r"\.asp~", "ASP backup file"),
            (r"settings\.py", "Django settings"),
            (r"local_settings\.py", "Django local settings"),
            
            # Application specific
            (r"web\.xml", "web.xml"),
            (r"web-inf", "WEB-INF directory"),
            (r"meta-inf", "META-INF directory"),
            
            # Null byte injection (older systems)
            (r"%00", "Null byte"),
            (r"\\x00", "Null byte hex"),
        ]
        
        # Compile patterns for performance
        self.compiled_patterns = [
            (re.compile(pattern, re.IGNORECASE), name)
            for pattern, name in self.patterns_list
        ]
    
    def detect(self, request) -> Tuple[bool, Optional[str]]:
        """
        Detect Path Traversal in request
        
        Args:
            request: Flask request object
        
        Returns:
            Tuple: (is_malicious, pattern_name)
        """
        # Check query parameters
        for key, value in request.args.items():
            if value:
                is_malicious, pattern = self._check_string(value)
                if is_malicious:
                    return True, pattern
        
        # Check POST form data
        if request.method == 'POST':
            for key, value in request.form.items():
                if value:
                    is_malicious, pattern = self._check_string(value)
                    if is_malicious:
                        return True, pattern
            
            # Check JSON data
            try:
                json_data = request.get_json() or {}
                is_malicious, pattern = self._check_dict(json_data)
                if is_malicious:
                    return True, pattern
            except:
                pass
        
        # Check headers
        safe_headers = {'host', 'user-agent', 'accept', 'accept-encoding'}
        for header_key in request.headers.keys():
            if header_key.lower() not in safe_headers:
                header_value = request.headers.get(header_key)
                if header_value:
                    is_malicious, pattern = self._check_string(header_value)
                    if is_malicious:
                        return True, pattern
        
        # Check cookies
        for key, value in request.cookies.items():
            if value:
                is_malicious, pattern = self._check_string(value)
                if is_malicious:
                    return True, pattern
        
        # Check URL path specifically
        if request.path:
            is_malicious, pattern = self._check_string(request.path)
            if is_malicious:
                return True, pattern
        
        return False, None
    
    def _check_string(self, value: str) -> Tuple[bool, Optional[str]]:
        """
        Check if string contains path traversal patterns
        
        Returns:
            Tuple: (is_malicious, pattern_name)
        """
        try:
            # Decode URL encoding
            decoded_value = unquote(value)
        except:
            decoded_value = value
        
        # Check against all patterns
        for pattern, pattern_name in self.compiled_patterns:
            if pattern.search(decoded_value):
                return True, pattern_name
        
        return False, None
    
    def get_patterns(self) -> List[dict]:
        """Get list of detection patterns"""
        return [
            {"pattern": p, "name": n, "type": "regex"}
            for p, n in self.patterns_list
        ]
