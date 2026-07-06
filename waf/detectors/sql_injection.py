"""
SQL Injection Detector
Detects common SQL injection attack patterns
"""

import re
from urllib.parse import unquote


class SQLInjectionDetector:
    """
    Detects SQL injection attempts in HTTP requests
    """
    
    def __init__(self):
        """Initialize detector with SQL injection patterns"""
        self.patterns = [
            # Basic SQL keywords with quotes
            (r"'\s*OR\s*'?.*'?\s*=\s*'", "OR 1=1 variant"),
            (r"'\s*OR\s*1\s*=\s*1", "OR 1=1"),
            (r'".*"\s*OR\s*"', "OR with double quotes"),
            (r"'\s*OR\s*''\s*=\s*'", "OR ''=''"),
            
            # UNION-based injection
            (r"UNION\s+SELECT", "UNION SELECT"),
            (r"UNION\s+ALL\s+SELECT", "UNION ALL SELECT"),
            
            # Stacked queries
            (r";\s*(DROP|DELETE|UPDATE|INSERT)", "Stacked query"),
            
            # Time-based blind SQL injection
            (r"(SLEEP|BENCHMARK)\s*\(", "Sleep/Benchmark function"),
            (r"WAITFOR\s+DELAY", "WAITFOR DELAY"),
            
            # Boolean-based blind SQL injection
            (r"AND\s+1\s*=\s*1", "AND 1=1"),
            (r"AND\s+1\s*=\s*2", "AND 1=2"),
            
            # Error-based SQL injection
            (r"extractvalue\s*\(", "extractvalue"),
            (r"updatexml\s*\(", "updatexml"),
            
            # Common database functions
            (r"(CAST|CONVERT)\s*\(.*FROM", "CAST/CONVERT"),
            (r"(GROUP_CONCAT|CONCAT_WS)\s*\(", "Concatenation function"),
            
            # Comment syntax
            (r"--\s*$", "SQL comment --"),
            (r"/\*.*\*/", "SQL comment /* */"),
            (r"#", "SQL comment #"),
            
            # Common schema enumeration
            (r"information_schema", "Information schema access"),
            (r"sysobjects", "Sysobjects access"),
            (r"mysql\.user", "MySQL user table access"),
            
            # Admin/privilege keywords
            (r"\bADMIN\b", "Admin keyword"),
            (r"\bSA\b|\bDBA\b", "Privilege keyword"),
        ]
        
        # Compile patterns for performance
        self.compiled_patterns = [
            (re.compile(pattern, re.IGNORECASE), name)
            for pattern, name in self.patterns
        ]
    
    def detect(self, request):
        """
        Detect SQL injection in request
        
        Args:
            request: Flask request object
        
        Returns:
            Tuple: (is_malicious, pattern_matched)
        """
        # Check query parameters
        for key, value in request.args.items():
            if value:
                is_malicious, pattern = self._check_string(value)
                if is_malicious:
                    return True, pattern
        
        # Check POST data
        if request.method == 'POST':
            # Check form data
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
        for header_key, header_value in request.headers:
            if header_key.lower() not in ['host', 'user-agent', 'accept']:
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
        
        # Check URL path
        if request.path:
            is_malicious, pattern = self._check_string(request.path)
            if is_malicious:
                return True, pattern
        
        return False, None
    
    def _check_dict(self, data, max_depth=5):
        """
        Recursively check dictionary values
        """
        if max_depth <= 0:
            return False, None
        
        for key, value in data.items():
            if isinstance(value, dict):
                is_malicious, pattern = self._check_dict(value, max_depth - 1)
                if is_malicious:
                    return True, pattern
            elif isinstance(value, list):
                for item in value:
                    if isinstance(item, str):
                        is_malicious, pattern = self._check_string(item)
                        if is_malicious:
                            return True, pattern
            elif isinstance(value, str):
                is_malicious, pattern = self._check_string(value)
                if is_malicious:
                    return True, pattern
        
        return False, None
    
    def _check_string(self, value):
        """
        Check if string contains SQL injection patterns
        
        Returns:
            Tuple: (is_malicious, pattern_name)
        """
        # Decode URL encoding
        try:
            decoded_value = unquote(value)
        except:
            decoded_value = value
        
        # Check against all patterns
        for pattern, pattern_name in self.compiled_patterns:
            if pattern.search(decoded_value):
                return True, pattern_name
        
        return False, None
    
    def get_patterns(self):
        """Get list of detection patterns"""
        return [{"pattern": p, "name": n} for p, n in self.patterns]
