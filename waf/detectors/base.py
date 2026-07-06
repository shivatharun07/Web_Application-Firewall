"""
Base Detector Class
Provides interface for all attack detectors
"""

from abc import ABC, abstractmethod
from typing import Tuple, Optional


class BaseDetector(ABC):
    """
    Abstract base class for all attack detectors
    All detectors must implement this interface
    """
    
    def __init__(self, name: str, enabled: bool = True):
        """
        Initialize detector
        
        Args:
            name: Name of the detector (e.g., 'SQL Injection')
            enabled: Whether detector is enabled
        """
        self.name = name
        self.enabled = enabled
        self.patterns = []
    
    @abstractmethod
    def detect(self, request) -> Tuple[bool, Optional[str]]:
        """
        Analyze request for attack patterns
        
        Args:
            request: Flask request object
        
        Returns:
            Tuple: (is_malicious, pattern_name)
        """
        pass
    
    @abstractmethod
    def get_patterns(self):
        """
        Get list of detection patterns for this detector
        
        Returns:
            List of pattern descriptions
        """
        pass
    
    def _check_string(self, value: str) -> Tuple[bool, Optional[str]]:
        """
        Override in subclass to implement string checking logic
        
        Args:
            value: String to check
        
        Returns:
            Tuple: (is_malicious, pattern_name)
        """
        return False, None
    
    def _check_dict(self, data: dict, max_depth: int = 5) -> Tuple[bool, Optional[str]]:
        """
        Recursively check dictionary values
        
        Args:
            data: Dictionary to check
            max_depth: Maximum nesting depth
        
        Returns:
            Tuple: (is_malicious, pattern_name)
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
    
    def analyze_request(self, request) -> Tuple[bool, Optional[str]]:
        """
        Public method to analyze request
        Uses template method pattern
        
        Args:
            request: Flask request object
        
        Returns:
            Tuple: (is_malicious, pattern_name)
        """
        if not self.enabled:
            return False, None
        
        return self.detect(request)
