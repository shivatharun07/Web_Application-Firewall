"""
WAF Logging System
Handles all logging for the reverse proxy WAF
"""

import logging
import json
from datetime import datetime
from pathlib import Path
import colorlog

# Ensure logs directory exists
LOGS_DIR = Path(__file__).parent.parent / 'logs'
LOGS_DIR.mkdir(exist_ok=True)

LOG_FILE = LOGS_DIR / 'waf.log'
BLOCKED_LOG_FILE = LOGS_DIR / 'waf_blocked.log'


class WAFLogger:
    """
    Handles logging for WAF operations
    """
    
    def __init__(self):
        """Initialize loggers"""
        self.main_logger = self._setup_main_logger()
        self.blocked_logger = self._setup_blocked_logger()
    
    def _setup_main_logger(self):
        """Setup main logger with color support"""
        logger = logging.getLogger('WAF_MAIN')
        logger.setLevel(logging.DEBUG)
        
        # Console handler with colors
        console_handler = logging.StreamHandler()
        console_handler.setLevel(logging.INFO)
        console_formatter = colorlog.ColoredFormatter(
            '%(log_color)s[%(asctime)s]%(reset)s %(levelname)-8s %(message)s',
            datefmt='%Y-%m-%d %H:%M:%S',
            log_colors={
                'DEBUG': 'cyan',
                'INFO': 'green',
                'WARNING': 'yellow',
                'ERROR': 'red',
                'CRITICAL': 'red,bg_white',
            }
        )
        console_handler.setFormatter(console_formatter)
        
        # File handler
        file_handler = logging.FileHandler(LOG_FILE)
        file_handler.setLevel(logging.DEBUG)
        file_formatter = logging.Formatter(
            '[%(asctime)s] %(levelname)s - %(message)s',
            datefmt='%Y-%m-%d %H:%M:%S'
        )
        file_handler.setFormatter(file_formatter)
        
        logger.addHandler(console_handler)
        logger.addHandler(file_handler)
        
        return logger
    
    def _setup_blocked_logger(self):
        """Setup logger for blocked requests"""
        logger = logging.getLogger('WAF_BLOCKED')
        logger.setLevel(logging.INFO)
        
        # File handler only
        file_handler = logging.FileHandler(BLOCKED_LOG_FILE)
        file_handler.setLevel(logging.INFO)
        file_formatter = logging.Formatter(
            '[%(asctime)s] %(message)s',
            datefmt='%Y-%m-%d %H:%M:%S'
        )
        file_handler.setFormatter(file_formatter)
        
        logger.addHandler(file_handler)
        
        return logger
    
    def log_request(self, client_ip, method, url, path=None, headers=None):
        """
        Log incoming request
        """
        log_entry = {
            'timestamp': datetime.now().isoformat(),
            'type': 'REQUEST',
            'client_ip': client_ip,
            'method': method,
            'url': url,
            'path': path or url
        }
        
        self.main_logger.info(
            f"Request - {method} {path or url} from {client_ip}"
        )
    
    def log_blocked_request(self, client_ip, method, url, path=None, reason=None, pattern=None):
        """
        Log blocked request with detailed information
        """
        # Map detector names to attack types
        attack_type_map = {
            'SQL Injection': 'SQL Injection',
            'Cross-Site Scripting': 'Cross-Site Scripting',
            'Path Traversal': 'Path Traversal',
            'Rate Limiting': 'Rate Limit Exceeded',
            'Brute Force': 'Brute Force Attack',
            'Blocked IP': 'Blocked IP Access',
        }
        
        attack_type = attack_type_map.get(reason, reason or 'Unknown Attack')
        
        log_entry = {
            'timestamp': datetime.now().isoformat(),
            'client_ip': client_ip,
            'method': method,
            'url': url,
            'path': path or url,
            'attack_type': attack_type,
            'reason': reason,
            'pattern': pattern,
            'action_taken': 'BLOCKED'
        }
        
        self.blocked_logger.info(json.dumps(log_entry))
        self.main_logger.warning(
            f"BLOCKED: {attack_type} - {method} {path or url} from {client_ip}"
        )
    
    def log_forwarded_request(self, client_ip, method, url, backend_status):
        """
        Log successfully forwarded request
        """
        self.main_logger.debug(
            f"Forwarded - {method} {url} -> Backend Status: {backend_status}"
        )
    
    def log_error(self, error_message, client_ip=None):
        """
        Log error message
        """
        if client_ip:
            self.main_logger.error(f"Error ({client_ip}): {error_message}")
        else:
            self.main_logger.error(f"Error: {error_message}")
    
    def get_log_file_path(self):
        """Get path to main log file"""
        return str(LOG_FILE)
    
    def get_blocked_log_file_path(self):
        """Get path to blocked requests log file"""
        return str(BLOCKED_LOG_FILE)
    
    def tail_logs(self, lines=10, log_type='main'):
        """
        Get last N lines from log file
        """
        log_file = LOG_FILE if log_type == 'main' else BLOCKED_LOG_FILE
        
        try:
            with open(log_file, 'r') as f:
                all_lines = f.readlines()
                return ''.join(all_lines[-lines:])
        except FileNotFoundError:
            return f"Log file not found: {log_file}"


# Global logger instance
_waf_logger = None


def get_waf_logger():
    """Get or create global WAF logger instance"""
    global _waf_logger
    if _waf_logger is None:
        _waf_logger = WAFLogger()
    return _waf_logger
