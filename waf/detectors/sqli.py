"""
SQL Injection Detector
Detects SQL injection attack patterns
"""

import re
from urllib.parse import unquote
from typing import Tuple, Optional, List
from .base import BaseDetector


class SQLiDetector(BaseDetector):
    """
    Detects SQL injection attempts in HTTP requests
    """
    
    def __init__(self):
        """Initialize SQL injection detector"""
        super().__init__(name='SQL Injection', enabled=True)
        
        # SQL injection attack patterns
        self.patterns_list = [
            # Basic OR-based injection
            (r"'\s*OR\s*'?.*'?\s*=\s*'", "OR '...'='... variant"),
            (r"'\s*OR\s*1\s*=\s*1", "OR 1=1"),
            (r'".*"\s*OR\s*"', "OR with double quotes"),
            (r"'\s*OR\s*''\s*=\s*'", "OR ''=''"),
            (r"1'\s*OR\s*'1'", "1' OR '1"),
            
            # UNION-based injection
            (r"UNION\s+SELECT", "UNION SELECT"),
            (r"UNION\s+ALL\s+SELECT", "UNION ALL SELECT"),
            (r"UNION\s+DISTINCT\s+SELECT", "UNION DISTINCT SELECT"),
            
            # Stacked queries
            (r";\s*(DROP|DELETE|UPDATE|INSERT|TRUNCATE)", "Stacked query"),
            
            # Time-based blind SQL injection
            (r"(SLEEP|BENCHMARK)\s*\(", "Sleep/Benchmark function"),
            (r"WAITFOR\s+DELAY", "WAITFOR DELAY"),
            (r"DBMS_LOCK\s*\.SLEEP", "DBMS_LOCK.SLEEP"),
            
            # Boolean-based blind SQL injection
            (r"AND\s+1\s*=\s*1", "AND 1=1"),
            (r"AND\s+1\s*=\s*2", "AND 1=2"),
            (r"AND\s+true", "AND true"),
            (r"AND\s+false", "AND false"),
            
            # Error-based SQL injection
            (r"extractvalue\s*\(", "extractvalue function"),
            (r"updatexml\s*\(", "updatexml function"),
            (r"convert\s*\(\s*int", "convert to int"),
            (r"cast\s*\(\s*", "CAST function"),
            
            # String concatenation
            (r"(GROUP_CONCAT|CONCAT_WS|CONCAT)\s*\(", "Concatenation function"),
            
            # Comment syntax
            (r"--\s*$|--\s+", "SQL comment --"),
            (r"/\*.*\*/", "SQL comment /* */"),
            (r"#\s", "SQL comment #"),
            
            # Schema enumeration
            (r"information_schema", "information_schema access"),
            (r"sysobjects", "sysobjects access"),
            (r"syscolumns", "syscolumns access"),
            (r"mysql\.user", "MySQL user table"),
            (r"pg_tables", "PostgreSQL tables"),
            
            # Admin/privilege keywords
            (r"\bADMIN\b.*'", "Admin with quote"),
            (r"\bSA\b\s*[;']", "SA privilege keyword"),
            (r"\bDBA\b\s*[;']", "DBA privilege keyword"),
        ]
        
        # Compile patterns for performance
        self.compiled_patterns = [
            (re.compile(pattern, re.IGNORECASE), name)
            for pattern, name in self.patterns_list
        ]
    
    def detect(self, request) -> Tuple[bool, Optional[str]]:
        """
        Detect SQL injection in request
        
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
        
        # Check headers (excluding common safe headers)
        safe_headers = {'host', 'user-agent', 'accept', 'accept-encoding', 'accept-language'}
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
        
        # Check URL path
        if request.path:
            is_malicious, pattern = self._check_string(request.path)
            if is_malicious:
                return True, pattern
        
        return False, None
    
    def _check_string(self, value: str) -> Tuple[bool, Optional[str]]:
        """
        Check if string contains SQL injection patterns
        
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
