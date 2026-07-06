import re
from typing import Tuple, Optional, List
from .base import BaseDetector

MALICIOUS_UA_PATTERNS = [
    (r"sqlmap",          "sqlmap scanner"),
    (r"nikto",           "Nikto scanner"),
    (r"nmap",            "Nmap scanner"),
    (r"acunetix",        "Acunetix scanner"),
    (r"nessus",          "Nessus scanner"),
    (r"zgrab",           "zgrab scanner"),
    (r"masscan",         "masscan scanner"),
    (r"python-requests", "python-requests client"),
    (r"aiohttp",         "aiohttp client"),
    (r"libwww-perl",     "libwww-perl client"),
    (r"\bcurl\b",        "curl client"),
    (r"\bwget\b",        "wget client"),
]

SCAN_PATHS = [
    "/wp-admin",
    "/phpmyadmin",
    "/.env",
    "/config.php",
]


class BotDetector(BaseDetector):

    def __init__(self):
        super().__init__(name="Bot Detection", enabled=True)
        self.compiled_ua = [
            (re.compile(p, re.IGNORECASE), label)
            for p, label in MALICIOUS_UA_PATTERNS
        ]

    def detect(self, request) -> Tuple[bool, Optional[str]]:
        # 1. Check User-Agent
        ua = request.headers.get("User-Agent", "")
        if ua:
            for pattern, label in self.compiled_ua:
                if pattern.search(ua):
                    return True, f"Malicious User-Agent: {label}"

        # 2. Check scan paths
        path = request.path.lower()
        for scan_path in SCAN_PATHS:
            if path.startswith(scan_path):
                return True, f"Scanner probe: {scan_path}"

        return False, None

    def get_patterns(self) -> List[dict]:
        patterns = [{"pattern": p, "name": n, "type": "user-agent"} for p, n in MALICIOUS_UA_PATTERNS]
        patterns += [{"pattern": p, "name": p, "type": "scan-path"} for p in SCAN_PATHS]
        return patterns
