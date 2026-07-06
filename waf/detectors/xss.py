"""
Cross-Site Scripting (XSS) Detector
Detects XSS attack patterns
"""

import re
from urllib.parse import unquote
from typing import Tuple, Optional, List
from .base import BaseDetector


class XSSDetector(BaseDetector):
    """
    Detects Cross-Site Scripting (XSS) attempts in HTTP requests
    """
    
    def __init__(self):
        """Initialize XSS detector"""
        super().__init__(name='Cross-Site Scripting', enabled=True)
        
        # XSS attack patterns
        self.patterns_list = [
            # Script tags
            (r"<\s*script[^>]*>", "<script> tag"),
            (r"</\s*script\s*>", "</script> tag"),
            (r"<\s*script", "Script tag start"),
            
            # JavaScript protocol
            (r"javascript\s*:", "javascript: protocol"),
            (r"java\s*\n\s*script\s*:", "Obfuscated javascript:"),
            
            # Event handlers
            (r"on\s*load\s*=", "onload event handler"),
            (r"on\s*error\s*=", "onerror event handler"),
            (r"on\s*click\s*=", "onclick event handler"),
            (r"on\s*mouse\s*over\s*=", "onmouseover event handler"),
            (r"on\s*mouse\s*out\s*=", "onmouseout event handler"),
            (r"on\s*focus\s*=", "onfocus event handler"),
            (r"on\s*blur\s*=", "onblur event handler"),
            (r"on\s*change\s*=", "onchange event handler"),
            (r"on\s*submit\s*=", "onsubmit event handler"),
            (r"on\s*key\s*down\s*=", "onkeydown event handler"),
            (r"on\s*key\s*up\s*=", "onkeyup event handler"),
            (r"on\s*double\s*click\s*=", "ondblclick event handler"),
            
            # Alert function
            (r"alert\s*\(", "alert() function"),
            (r"prompt\s*\(", "prompt() function"),
            (r"confirm\s*\(", "confirm() function"),
            
            # Dangerous HTML tags
            (r"<\s*iframe", "<iframe> tag"),
            (r"<\s*embed", "<embed> tag"),
            (r"<\s*object", "<object> tag"),
            (r"<\s*img[^>]*src", "<img src="),
            (r"<\s*svg", "<svg> tag"),
            
            # eval and other dangerous functions
            (r"eval\s*\(", "eval() function"),
            (r"expression\s*\(", "expression() function"),
            (r"vbscript\s*:", "vbscript: protocol"),
            (r"data\s*:text/html", "data: protocol with HTML"),
            
            # Base64 encoded script
            (r"base64", "base64 encoding"),
            
            # DOM manipulation
            (r"innerHTML\s*=", "innerHTML assignment"),
            (r"outerHTML\s*=", "outerHTML assignment"),
            (r"document\.write", "document.write"),
            (r"\.replace\(", ".replace() method"),
            
            # Encoding bypasses
            (r"&#x3c;", "HTML hex encoded <"),
            (r"&#60;", "HTML decimal encoded <"),
            (r"&#x3e;", "HTML hex encoded >"),
            (r"&#62;", "HTML decimal encoded >"),
            (r"%3c", "URL encoded <"),
            (r"%3e", "URL encoded >"),
        ]
        
        # Compile patterns for performance
        self.compiled_patterns = [
            (re.compile(pattern, re.IGNORECASE), name)
            for pattern, name in self.patterns_list
        ]
    
    def detect(self, request) -> Tuple[bool, Optional[str]]:
        """
        Detect XSS in request
        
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
        
        # Check URL path
        if request.path:
            is_malicious, pattern = self._check_string(request.path)
            if is_malicious:
                return True, pattern
        
        return False, None
    
    def _check_string(self, value: str) -> Tuple[bool, Optional[str]]:
        """
        Check if string contains XSS patterns
        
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
