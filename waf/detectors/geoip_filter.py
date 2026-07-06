"""
Geo-IP Filter Detector
Detects and blocks requests from specified countries using GeoLite2 database.

Setup:
    pip install geoip2
    Download GeoLite2-Country.mmdb from https://dev.maxmind.com/geoip/geolite2-free-geolocation-data
    Place at: waf/data/GeoLite2-Country.mmdb
"""

import os
import logging
import redis
from typing import Tuple, Optional, List
from .base import BaseDetector

logger = logging.getLogger(__name__)

try:
    import geoip2.database
    import geoip2.errors
    GEOIP2_AVAILABLE = True
except ImportError:
    GEOIP2_AVAILABLE = False
    logger.warning("GeoIP Filter: geoip2 library not installed. Run: pip install geoip2")

# Path to GeoLite2-Country.mmdb
DB_PATH = os.path.join(os.path.dirname(__file__), '..', '..', 'geoip', 'GeoLite2-Country.mmdb')

# IPs that should never be geo-blocked (loopback, private ranges)
PRIVATE_PREFIXES = ('127.', '10.', '192.168.', '::1', 'localhost')


class GeoIPDetector(BaseDetector):
    """
    Blocks HTTP requests originating from countries stored in Redis
    under keys: blocked_country:<ISO-2-code>
    """

    def __init__(self, redis_client=None, redis_available: bool = False):
        super().__init__(name='Geo-IP Filter', enabled=True)

        self.redis_client = redis_client
        self.redis_available = redis_available
        self._reader = None

        if not GEOIP2_AVAILABLE:
            self.enabled = False
            return

        db_path = os.path.normpath(DB_PATH)
        if not os.path.isfile(db_path):
            logger.warning(
                f"GeoIP Filter: Database not found at {db_path}. "
                "Download GeoLite2-Country.mmdb and place it at waf/data/GeoLite2-Country.mmdb"
            )
            self.enabled = False
            return

        try:
            self._reader = geoip2.database.Reader(db_path)
            logger.info("GeoIP Filter: GeoLite2 database loaded successfully")
        except Exception as e:
            logger.error(f"GeoIP Filter: Failed to open database - {e}")
            self.enabled = False

    # ── Public helpers used by WAFEngine ──────────────────────────────────────

    def block_country(self, country_code: str) -> bool:
        if not self.redis_available:
            return False
        try:
            self.redis_client.set(f'blocked_country:{country_code.upper()}', '1')
            logger.warning(f"GeoIP Filter: Blocked country {country_code.upper()}")
            return True
        except Exception as e:
            logger.error(f"GeoIP Filter: block_country error - {e}")
            return False

    def unblock_country(self, country_code: str) -> bool:
        if not self.redis_available:
            return False
        try:
            self.redis_client.delete(f'blocked_country:{country_code.upper()}')
            logger.info(f"GeoIP Filter: Unblocked country {country_code.upper()}")
            return True
        except Exception as e:
            logger.error(f"GeoIP Filter: unblock_country error - {e}")
            return False

    def get_blocked_countries(self) -> List[str]:
        if not self.redis_available:
            return []
        try:
            keys = self.redis_client.keys('blocked_country:*')
            return [k.replace('blocked_country:', '') for k in keys]
        except Exception as e:
            logger.error(f"GeoIP Filter: get_blocked_countries error - {e}")
            return []

    def get_country(self, ip: str) -> Optional[str]:
        """Return ISO-3166-1 alpha-2 country code for the given IP, or None."""
        if not self._reader:
            return None
        if any(ip.startswith(p) for p in PRIVATE_PREFIXES):
            return None
        try:
            record = self._reader.country(ip)
            return record.country.iso_code
        except geoip2.errors.AddressNotFoundError:
            return None
        except Exception as e:
            logger.debug(f"GeoIP Filter: lookup error for {ip} - {e}")
            return None

    def is_country_blocked(self, country_code: str) -> bool:
        if not self.redis_available or not country_code:
            return False
        try:
            return self.redis_client.get(f'blocked_country:{country_code.upper()}') is not None
        except Exception as e:
            logger.error(f"GeoIP Filter: is_country_blocked error - {e}")
            return False

    # ── BaseDetector interface ────────────────────────────────────────────────

    def detect(self, request) -> Tuple[bool, Optional[str]]:
        client_ip = self._get_ip(request)
        country_code = self.get_country(client_ip)

        if country_code and self.is_country_blocked(country_code):
            logger.warning(
                f"GeoIP Filter: Blocked request from {client_ip} ({country_code})"
            )
            return True, f"Country blocked: {country_code}"

        return False, None

    def get_patterns(self) -> List[dict]:
        return [
            {"pattern": code, "name": f"Blocked country: {code}", "type": "geo"}
            for code in self.get_blocked_countries()
        ]

    # ── Private ───────────────────────────────────────────────────────────────

    def _get_ip(self, request) -> str:
        xff = request.headers.get('X-Forwarded-For')
        if xff:
            return xff.split(',')[0].strip()
        return request.remote_addr or ''

    def __del__(self):
        if self._reader:
            try:
                self._reader.close()
            except Exception:
                pass
