"""
File Upload Scanner Detector
Scans uploaded files for dangerous extensions, filenames, and content signatures.
Inspects multipart/form-data requests only.
"""

import os
import re
import logging
from typing import Tuple, Optional, List, Dict
from .base import BaseDetector

logger = logging.getLogger(__name__)

# ── Threat definitions ────────────────────────────────────────────────────────

DANGEROUS_EXTENSIONS = {
    'php', 'php3', 'php4', 'php5', 'php7', 'phtml',
    'jsp', 'jspx',
    'asp', 'aspx', 'asa', 'cer',
    'exe', 'dll', 'so', 'bin',
    'bat', 'cmd', 'com',
    'sh', 'bash', 'zsh', 'ksh',
    'ps1', 'psm1', 'psd1',
    'py', 'pyc',
    'pl', 'pm',
    'cgi', 'htaccess',
}

DANGEROUS_FILENAME_KEYWORDS = {
    'shell', 'backdoor', 'malware', 'payload',
    'virus', 'webshell', 'rootkit', 'exploit',
    'hack', 'pwn', 'reverse',
}

# Bytes / strings that strongly indicate malicious file content
DANGEROUS_SIGNATURES: List[Tuple[bytes, str]] = [
    (b'<?php',           'PHP opening tag'),
    (b'<%@',            'JSP directive'),
    (b'<% ',            'JSP/ASP scriptlet'),
    (b'<%=',            'JSP/ASP expression'),
    (b'eval(',          'eval() call'),
    (b'exec(',          'exec() call'),
    (b'system(',        'system() call'),
    (b'shell_exec(',    'shell_exec() call'),
    (b'passthru(',      'passthru() call'),
    (b'popen(',         'popen() call'),
    (b'proc_open(',     'proc_open() call'),
    (b'subprocess.',    'Python subprocess'),
    (b'os.system(',     'Python os.system'),
    (b'os.popen(',      'Python os.popen'),
    (b'Runtime.exec(',  'Java Runtime.exec'),
    (b'<script>',       'Embedded <script> tag'),
    (b'javascript:',    'javascript: URI'),
    (b'vbscript:',      'vbscript: URI'),
    (b'MZ\x90\x00',     'PE executable header (MZ)'),
    (b'\x7fELF',        'ELF executable header'),
]

# Maximum bytes read from each file for signature scanning (64 KB)
MAX_SCAN_BYTES = 65536


class FileUploadScanner(BaseDetector):
    """
    Detects malicious file uploads by inspecting:
      1. File extension (against DANGEROUS_EXTENSIONS)
      2. Filename keywords (against DANGEROUS_FILENAME_KEYWORDS)
      3. File content signatures (first MAX_SCAN_BYTES bytes)

    Only fires on multipart/form-data requests that contain file fields.
    """

    def __init__(self):
        super().__init__(name='File Upload', enabled=True)
        # Pre-compile filename keyword regex for speed
        self._kw_pattern = re.compile(
            '|'.join(re.escape(k) for k in DANGEROUS_FILENAME_KEYWORDS),
            re.IGNORECASE
        )

    # ── BaseDetector interface ────────────────────────────────────────────────

    def detect(self, request) -> Tuple[bool, Optional[str]]:
        # Only act on requests that carry file uploads
        content_type = request.content_type or ''
        if 'multipart/form-data' not in content_type:
            return False, None

        files = request.files
        if not files:
            return False, None

        for field_name, file_storage in files.items():
            filename = file_storage.filename or ''
            if not filename:
                continue

            # 1 — Extension check
            hit, reason = self._check_extension(filename)
            if hit:
                logger.warning(
                    f"FileUploadScanner: blocked '{filename}' — {reason}"
                )
                return True, f"Dangerous file extension: {reason} (file: {filename})"

            # 2 — Filename keyword check
            hit, reason = self._check_filename_keywords(filename)
            if hit:
                logger.warning(
                    f"FileUploadScanner: blocked '{filename}' — {reason}"
                )
                return True, f"Dangerous filename keyword: {reason} (file: {filename})"

            # 3 — Content signature check
            hit, reason = self._check_content(file_storage)
            if hit:
                logger.warning(
                    f"FileUploadScanner: blocked '{filename}' — {reason}"
                )
                return True, f"Dangerous file content: {reason} (file: {filename})"

        return False, None

    def get_patterns(self) -> List[Dict]:
        patterns = []
        for ext in sorted(DANGEROUS_EXTENSIONS):
            patterns.append({'pattern': f'.{ext}', 'name': f'Extension: .{ext}', 'type': 'extension'})
        for kw in sorted(DANGEROUS_FILENAME_KEYWORDS):
            patterns.append({'pattern': kw, 'name': f'Filename keyword: {kw}', 'type': 'filename'})
        for _, desc in DANGEROUS_SIGNATURES:
            patterns.append({'pattern': desc, 'name': f'Signature: {desc}', 'type': 'signature'})
        return patterns

    # ── Private helpers ───────────────────────────────────────────────────────

    def _check_extension(self, filename: str) -> Tuple[bool, Optional[str]]:
        """Check all extensions in the filename (catches double extensions like shell.php.jpg)."""
        basename = os.path.basename(filename).lower()
        parts = basename.split('.')
        # Check every part after the first as a potential extension
        for part in parts[1:]:
            ext = part.strip()
            if ext in DANGEROUS_EXTENSIONS:
                return True, f'.{ext}'
        return False, None

    def _check_filename_keywords(self, filename: str) -> Tuple[bool, Optional[str]]:
        basename = os.path.basename(filename)
        match = self._kw_pattern.search(basename)
        if match:
            return True, match.group(0).lower()
        return False, None

    def _check_content(self, file_storage) -> Tuple[bool, Optional[str]]:
        """Read up to MAX_SCAN_BYTES and scan for binary/text signatures."""
        try:
            chunk = file_storage.read(MAX_SCAN_BYTES)
            # Rewind so the file can still be forwarded downstream
            file_storage.seek(0)
        except Exception as e:
            logger.debug(f"FileUploadScanner: could not read file content — {e}")
            return False, None

        chunk_lower = chunk.lower()
        for signature, description in DANGEROUS_SIGNATURES:
            if signature.lower() in chunk_lower:
                return True, description

        return False, None

    # ── Public info ───────────────────────────────────────────────────────────

    @staticmethod
    def get_scanner_info() -> Dict:
        return {
            'name':                  'File Upload Scanner',
            'dangerous_extensions':  sorted(DANGEROUS_EXTENSIONS),
            'filename_keywords':     sorted(DANGEROUS_FILENAME_KEYWORDS),
            'content_signatures':    [desc for _, desc in DANGEROUS_SIGNATURES],
            'max_scan_bytes':        MAX_SCAN_BYTES,
        }
