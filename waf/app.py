"""
Reverse Proxy with WAF - Main Application
Port: 8080

Features:
- Intercepts incoming requests
- Forwards to backend server (Port 5000)
- Modular attack detection (SQLi, XSS, Path Traversal)
- Central WAF rule engine
- Logs all requests and blocked attacks
"""

from flask import Flask, request, Response
from waf.database import (
    log_attack,
    get_attack_stats,
    get_recent_attacks,
    get_upload_scan_stats,
    get_bot_stats,
    get_ssrf_stats,
    get_jwt_stats,
    get_apikey_stats,
    get_xxe_stats,
    get_honeypot_stats
)
from flask import Flask, request, Response
from flask_cors import CORS
import requests
import logging
import json
from datetime import datetime
from pathlib import Path
import sys

# Add parent directory to path for imports
sys.path.insert(0, str(Path(__file__).parent.parent))

from waf.logger import WAFLogger
from waf.engine import get_waf_engine

app = Flask(__name__)

CORS(
    app,
    resources={r"/*": {"origins": "*"}}
)

# Initialize logger
waf_logger = WAFLogger()
logger = logging.getLogger(__name__)

# Initialize WAF engine (manages all detectors)
waf_engine = get_waf_engine()

# Backend server configuration
BACKEND_URL = 'http://192.168.100.20:5000'

# HTTP methods to support
ALLOWED_METHODS = ['GET', 'POST', 'PUT', 'DELETE', 'PATCH', 'HEAD', 'OPTIONS']


def analyze_request(request_obj):
    """
    Analyze request through WAF engine
    Returns: (is_blocked, detector_name, pattern_matched)
    """
    return waf_engine.analyze_request(request_obj)


def forward_request(method, path, params=None, data=None, headers=None, cookies=None):
    """
    Forward request to backend server
    """
    try:
        url = f"{BACKEND_URL}{path}"
        
        # Prepare headers (exclude host-related headers)
        forwarded_headers = {}
        if headers:
            for key, value in headers.items():
                if key.lower() not in ['host', 'connection']:
                    forwarded_headers[key] = value
        
        # Make request
        if method.upper() == 'GET':
            response = requests.get(
                url,
                params=params,
                headers=forwarded_headers,
                cookies=cookies,
                timeout=10
            )
        elif method.upper() == 'POST':
            response = requests.post(
                url,
                params=params,
                data=data,
                headers=forwarded_headers,
                cookies=cookies,
                timeout=10
            )
        elif method.upper() == 'PUT':
            response = requests.put(
                url,
                params=params,
                data=data,
                headers=forwarded_headers,
                cookies=cookies,
                timeout=10
            )
        elif method.upper() == 'DELETE':
            response = requests.delete(
                url,
                params=params,
                headers=forwarded_headers,
                cookies=cookies,
                timeout=10
            )
        elif method.upper() == 'PATCH':
            response = requests.patch(
                url,
                params=params,
                data=data,
                headers=forwarded_headers,
                cookies=cookies,
                timeout=10
            )
        else:
            return None
        
        return response
    except requests.exceptions.RequestException as e:
        logger.error(f"Error forwarding request: {str(e)}")
        return None


@app.before_request
def before_request_handler():
    """
    Pre-process incoming requests:
    1. Check blocked IP list
    2. Check rate limiting
    3. Check brute force protection
    4. Check SQL Injection
    5. Check XSS
    6. Check Path Traversal
    7. Forward request
    """
    # Log request
    client_ip = request.remote_addr
    if request.headers.get('X-Forwarded-For'):
        client_ip = request.headers.get('X-Forwarded-For').split(',')[0].strip()
    
    method = request.method
    url = request.url
    path = request.path
    
    waf_logger.log_request(
        client_ip=client_ip,
        method=method,
        url=url,
        path=path,
        headers=dict(request.headers)
    )

    # Skip WAF dashboard endpoints
    if request.path.startswith('/waf/'):
        return None
    
    # Before executing detectors
    import waf.detectors.ip_ban as ip_ban
    if ip_ban.is_blocked(client_ip):
        waf_logger.log_blocked_request(
            client_ip=client_ip,
            method=method,
            url=url,
            path=path,
            reason="IP Ban System",
            pattern="IP temporarily blocked due to repeated malicious activity"
        )
        logger.warning(
            f"BLOCKED: IP Ban System blocked request from {client_ip}"
        )
        try:
            log_attack(
                client_ip=client_ip,
                attack_type="IP Ban System",
                method=method,
                request_path=path,
                detector="IP Ban System",
                pattern="IP temporarily blocked due to repeated malicious activity",
                action="BLOCKED"
            )
        except Exception as e:
            logger.error(f"MySQL logging error (IP Ban System): {e}")

        return {
            "status": "blocked",
            "detector": "IP Ban System",
            "message": "IP temporarily blocked due to repeated malicious activity"
        }, 403
    
    # Analyze request through WAF engine
    # Analyze request through WAF engine
    is_blocked, detector_name, pattern = analyze_request(request)

    if is_blocked:

        waf_logger.log_blocked_request(
            client_ip=client_ip,
            method=method,
            url=url,
            path=path,
            reason=detector_name,
            pattern=pattern
        )

        logger.warning(
            f"BLOCKED: {detector_name} detected in request from {client_ip}"
        )

        # Store attack in MySQL
        try:
            log_attack(
                client_ip=client_ip,
                attack_type=detector_name,
                method=method,
                request_path=path,
                detector=detector_name,
                pattern=str(pattern),
                action="BLOCKED"
            )
        except Exception as e:
            logger.error(f"MySQL logging error: {e}")

        message = waf_engine.get_block_message(detector_name)

        status_code = 403

        if detector_name == "Rate Limiting":
            status_code = 429

        return {
            "status": "blocked",
            "message": message,
            "detector": detector_name,
            "pattern": pattern
        }, status_code


@app.route('/', defaults={'path': ''}, methods=ALLOWED_METHODS)
@app.route('/<path:path>', methods=ALLOWED_METHODS)
def reverse_proxy(path):
    """
    Main reverse proxy handler
    Forwards all requests to backend server
    """
    try:
        # Reconstruct path
        full_path = f"/{path}" if path else "/"
        
        # Forward request
        backend_response = forward_request(
            method=request.method,
            path=full_path,
            params=request.args,
            data=request.get_data(),
            headers=dict(request.headers),
            cookies=request.cookies
        )
        
        if backend_response is None:
            return {
                "status": "error",
                "message": "Backend server unavailable"
            }, 503
        
        # Return backend response
        return Response(
            response=backend_response.content,
            status=backend_response.status_code,
            headers=dict(backend_response.headers)
        )
    
    except Exception as e:
        logger.error(f"Proxy error: {str(e)}")
        return {
            "status": "error",
            "message": "Proxy server error"
        }, 500


@app.route('/waf/status', methods=['GET'])
def waf_status():
    """
    WAF Status endpoint (for monitoring)
    Shows comprehensive WAF engine status and metrics
    """
    # Get rate limiter detector
    rate_limit_detector = waf_engine.detector_map.get('Rate Limiting')
    
    return {
        "status": "active",
        "service": "Reverse Proxy WAF",
        "backend": BACKEND_URL,
        "detectors": [d['name'] for d in waf_engine.get_all_detectors_info()],
        "enabled_detectors": waf_engine.get_enabled_count(),
        "total_detectors": len(waf_engine.detectors),
        "total_patterns": waf_engine.get_total_patterns(),
        "blocked_ips": waf_engine.get_blocked_ips_count(),
        "rate_limit_enabled": rate_limit_detector.enabled if rate_limit_detector else False,
        "rate_limit_mode": rate_limit_detector.mode if rate_limit_detector else None,
        "redis_connected": waf_engine.is_redis_connected(),
        "timestamp": datetime.now().isoformat()
    }


@app.route('/waf/detector/<detector_name>', methods=['GET'])
def waf_detector_info(detector_name):
    """
    Get detailed information about a specific detector
    """
    detector_info = waf_engine.get_detector_info(detector_name)
    if not detector_info:
        return {
            "status": "error",
            "message": f"Detector '{detector_name}' not found"
        }, 404
    
    return {
        "status": "success",
        "detector": detector_info
    }


@app.errorhandler(404)
def not_found(error):
    """Handle 404 errors"""
    return {
        "status": "error",
        "message": "Endpoint not found"
    }, 404


@app.errorhandler(500)
def server_error(error):
    """Handle 500 errors"""
    return {
        "status": "error",
        "message": "Proxy server error"
    }, 500

@app.route('/waf/stats', methods=['GET'])
def waf_stats():

    try:
        return {
            "status": "success",
            "stats": get_attack_stats()
        }

    except Exception as e:
        return {
            "status": "error",
            "message": str(e)
        }, 500


@app.route('/waf/attacks', methods=['GET'])
def waf_attacks():

    try:
        attacks = get_recent_attacks()

        return {
            "status": "success",
            "count": len(attacks),
            "attacks": attacks
        }

    except Exception as e:
        return {
            "status": "error",
            "message": str(e)
        }, 500


@app.route('/waf/whitelist', methods=['GET'])
def get_whitelist():
    return {
        "status": "success",
        "ips": waf_engine.get_whitelisted_ips()
    }


@app.route('/waf/whitelist/add', methods=['POST'])
def add_whitelist():
    data = request.get_json()
    ip = data.get("ip")
    waf_engine.whitelist_ip(ip)
    return {
        "status": "success",
        "message": f"{ip} added to whitelist"
    }


@app.route('/waf/whitelist/remove', methods=['POST'])
def remove_whitelist():
    data = request.get_json()
    ip = data.get("ip")
    waf_engine.remove_whitelist_ip(ip)
    return {
        "status": "success",
        "message": f"{ip} removed from whitelist"
    }


@app.route('/waf/blocked_ips', methods=['GET'])
def get_blocked_ips():
    try:
        ips = waf_engine.get_all_blocked_ips()
        return {
            "status": "success",
            "ips": ips
        }
    except Exception as e:
        logger.error(f"Error fetching blocked IPs: {e}")
        return {
            "status": "error",
            "message": str(e)
        }, 500


@app.route('/waf/unblock_ip', methods=['POST'])
def unblock_ip_route():
    data = request.get_json()
    if not data or not data.get("ip"):
        return {
            "status": "error",
            "message": "IP address is required"
        }, 400
    ip = data.get("ip")
    success = waf_engine.unblock_ip(ip)
    if success:
        return {
            "status": "success",
            "message": f"{ip} unblocked"
        }
    return {
        "status": "error",
        "message": "Failed to unblock IP. Redis may be unavailable."
    }, 500


@app.route('/waf/countries', methods=['GET'])
def get_blocked_countries():
    try:
        countries = waf_engine.get_blocked_countries()
        return {
            "status": "success",
            "countries": countries
        }
    except Exception as e:
        logger.error(f"Error fetching blocked countries: {e}")
        return {"status": "error", "message": str(e)}, 500


@app.route('/waf/country/block', methods=['POST'])
def block_country():
    data = request.get_json()
    if not data or not data.get("country_code"):
        return {"status": "error", "message": "country_code is required"}, 400
    code = data["country_code"].upper().strip()
    if len(code) != 2 or not code.isalpha():
        return {"status": "error", "message": "country_code must be a 2-letter ISO code"}, 400
    success = waf_engine.block_country(code)
    if success:
        try:
            client_ip = request.remote_addr
            log_attack(
                client_ip=client_ip,
                attack_type='Geo-IP Filter',
                method=request.method,
                request_path=request.path,
                detector='Geo-IP Filter',
                pattern=f'Country blocked: {code}',
                action='BLOCKED'
            )
        except Exception as e:
            logger.error(f"MySQL logging error (block_country): {e}")
        return {"status": "success", "message": f"{code} blocked"}
    return {"status": "error", "message": "Failed to block country. Redis may be unavailable."}, 500


@app.route('/waf/country/unblock', methods=['POST'])
def unblock_country():
    data = request.get_json()
    if not data or not data.get("country_code"):
        return {"status": "error", "message": "country_code is required"}, 400
    code = data["country_code"].upper().strip()
    success = waf_engine.unblock_country(code)
    if success:
        return {"status": "success", "message": f"{code} unblocked"}
    return {"status": "error", "message": "Failed to unblock country. Redis may be unavailable."}, 500


# ───────────────────────────────────────────────────────────────
# Custom Rules
# ───────────────────────────────────────────────────────────────

@app.route('/waf/rules', methods=['GET'])
def get_custom_rules():
    try:
        rules = waf_engine.get_custom_rules()
        return {"status": "success", "rules": rules}
    except Exception as e:
        logger.error(f"Error fetching custom rules: {e}")
        return {"status": "error", "message": str(e)}, 500


@app.route('/waf/rules/add', methods=['POST'])
def add_custom_rule():
    data = request.get_json()
    if not data:
        return {"status": "error", "message": "Request body is required"}, 400

    name    = (data.get('name') or '').strip()
    pattern = (data.get('pattern') or '').strip()
    action  = (data.get('action') or 'block').strip().lower()

    if not name:
        return {"status": "error", "message": "Rule name is required"}, 400
    if not pattern:
        return {"status": "error", "message": "Rule pattern is required"}, 400
    if action not in ('block', 'log'):
        return {"status": "error", "message": "action must be 'block' or 'log'"}, 400

    try:
        rule = waf_engine.add_custom_rule(name, pattern, action)
        logger.info(f"Custom rule added: {rule['id']} - {name}")
        return {"status": "success", "rule": rule}
    except ValueError as e:
        return {"status": "error", "message": str(e)}, 400
    except RuntimeError as e:
        return {"status": "error", "message": str(e)}, 503
    except Exception as e:
        logger.error(f"Error adding custom rule: {e}")
        return {"status": "error", "message": str(e)}, 500


@app.route('/waf/rules/delete/<rule_id>', methods=['DELETE'])
def delete_custom_rule(rule_id):
    try:
        success = waf_engine.delete_custom_rule(rule_id)
        if success:
            return {"status": "success", "message": "Rule deleted"}
        return {"status": "error", "message": "Rule not found"}, 404
    except Exception as e:
        logger.error(f"Error deleting custom rule: {e}")
        return {"status": "error", "message": str(e)}, 500


@app.route('/waf/rules/enable/<rule_id>', methods=['POST'])
def enable_custom_rule(rule_id):
    try:
        success = waf_engine.enable_custom_rule(rule_id)
        if success:
            return {"status": "success", "message": "Rule enabled"}
        return {"status": "error", "message": "Rule not found"}, 404
    except Exception as e:
        logger.error(f"Error enabling custom rule: {e}")
        return {"status": "error", "message": str(e)}, 500


@app.route('/waf/rules/disable/<rule_id>', methods=['POST'])
def disable_custom_rule(rule_id):
    try:
        success = waf_engine.disable_custom_rule(rule_id)
        if success:
            return {"status": "success", "message": "Rule disabled"}
        return {"status": "error", "message": "Rule not found"}, 404
    except Exception as e:
        logger.error(f"Error disabling custom rule: {e}")
        return {"status": "error", "message": str(e)}, 500


@app.route('/waf/bot/status', methods=['GET'])
def bot_status():
    detector = waf_engine.detector_map.get('Bot Detection')
    if not detector:
        return {'status': 'error', 'message': 'Bot detector not found'}, 404
    return {
        'status': 'success',
        'enabled': detector.enabled,
        'patterns': len(detector.get_patterns()),
        'name': detector.name,
    }


@app.route('/waf/bot/stats', methods=['GET'])
def bot_stats():
    try:
        return {'status': 'success', 'data': get_bot_stats()}
    except Exception as e:
        logger.error(f"Error fetching bot stats: {e}")
        return {'status': 'error', 'message': str(e)}, 500


@app.route('/waf/ssrf/status', methods=['GET'])
def ssrf_status():
    detector = waf_engine.detector_map.get('SSRF Detection')
    if not detector:
        return {'status': 'error', 'message': 'SSRF detector not found'}, 404
    return {
        'status': 'success',
        'enabled': detector.enabled,
        'patterns': len(detector.get_patterns()),
        'name': detector.name,
    }


@app.route('/waf/ssrf/stats', methods=['GET'])
def ssrf_stats():
    try:
        return {'status': 'success', 'data': get_ssrf_stats()}
    except Exception as e:
        logger.error(f"Error fetching SSRF stats: {e}")
        return {'status': 'error', 'message': str(e)}, 500


@app.route('/waf/jwt/status', methods=['GET'])
def jwt_status():
    detector = waf_engine.detector_map.get('JWT Security')
    if not detector:
        return {'status': 'error', 'message': 'JWT detector not found'}, 404
    return {
        'status':   'success',
        'enabled':  detector.enabled,
        'patterns': len(detector.get_patterns()),
        'name':     detector.name,
    }


@app.route('/waf/jwt/stats', methods=['GET'])
def jwt_stats():
    try:
        return {'status': 'success', 'data': get_jwt_stats()}
    except Exception as e:
        logger.error(f"Error fetching JWT stats: {e}")
        return {'status': 'error', 'message': str(e)}, 500


@app.route('/waf/apikey/status', methods=['GET'])
def apikey_status():
    detector = waf_engine.detector_map.get('API Key Detection')
    if not detector:
        return {'status': 'error', 'message': 'API Key detector not found'}, 404
    return {
        'status':   'success',
        'enabled':  detector.enabled,
        'patterns': len(detector.get_patterns()),
        'name':     detector.name,
    }


@app.route('/waf/apikey/stats', methods=['GET'])
def apikey_stats():
    try:
        return {'status': 'success', 'data': get_apikey_stats()}
    except Exception as e:
        logger.error(f"Error fetching API Key stats: {e}")
        return {'status': 'error', 'message': str(e)}, 500


@app.route('/waf/xxe/status', methods=['GET'])
def xxe_status():
    detector = waf_engine.detector_map.get('XXE Detection')
    if not detector:
        return {'status': 'error', 'message': 'XXE detector not found'}, 404
    return {
        'status':   'success',
        'enabled':  detector.enabled,
        'patterns': len(detector.get_patterns()),
        'name':     detector.name,
    }


@app.route('/waf/xxe/stats', methods=['GET'])
def xxe_stats():
    try:
        return {'status': 'success', 'data': get_xxe_stats()}
    except Exception as e:
        logger.error(f"Error fetching XXE stats: {e}")
        return {'status': 'error', 'message': str(e)}, 500


@app.route('/waf/honeypot/status', methods=['GET'])
def honeypot_status():
    detector = waf_engine.detector_map.get('Honeypot Detection')
    if not detector:
        return {'status': 'error', 'message': 'Honeypot detector not found'}, 404
    return {
        'status':   'success',
        'enabled':  detector.enabled,
        'patterns': len(detector.get_patterns()),
        'name':     detector.name,
    }


@app.route('/waf/honeypot/stats', methods=['GET'])
def honeypot_stats():
    try:
        return {'status': 'success', 'data': get_honeypot_stats()}
    except Exception as e:
        logger.error(f"Error fetching Honeypot stats: {e}")
        return {'status': 'error', 'message': str(e)}, 500


# ───────────────────────────────────────────────────────────────
# File Upload Scanner
# ───────────────────────────────────────────────────────────────

@app.route('/waf/upload_scanner/status', methods=['GET'])
def upload_scanner_status():
    try:
        info = waf_engine.get_upload_scanner_info()
        detector = waf_engine.detector_map.get('File Upload')
        return {
            'status':  'success',
            'enabled': detector.enabled if detector else False,
            'scanner': info,
        }
    except Exception as e:
        logger.error(f"Error fetching upload scanner status: {e}")
        return {'status': 'error', 'message': str(e)}, 500


@app.route('/waf/upload_scanner/stats', methods=['GET'])
def upload_scanner_stats():
    try:
        stats = get_upload_scan_stats()
        return {'status': 'success', 'data': stats}
    except Exception as e:
        logger.error(f"Error fetching upload scanner stats: {e}")
        return {'status': 'error', 'message': str(e)}, 500


@app.route('/waf/ipban/status', methods=['GET'])
def ipban_status():
    """Get all temporarily blocked IPs and their remaining TTL."""
    try:
        from waf.detectors.ip_ban import get_blocked_ips
        blocked = get_blocked_ips()
        return {
            "status": "success",
            "blocked_ips": blocked
        }
    except Exception as e:
        logger.error(f"Error fetching IP ban status: {e}")
        return {"status": "error", "message": str(e)}, 500


@app.route('/waf/ipban/unblock', methods=['POST'])
def ipban_unblock():
    """Manually unblock a client IP."""
    try:
        data = request.get_json()
        if not data or not data.get("ip"):
            return {"status": "error", "message": "IP address is required"}, 400
        
        ip = data["ip"]
        from waf.detectors.ip_ban import unblock_ip
        success = unblock_ip(ip)
        if success:
            return {
                "status": "success",
                "message": f"IP {ip} successfully unblocked"
            }
        return {
            "status": "error",
            "message": f"IP {ip} is not currently blocked or failed to unblock"
        }, 404
    except Exception as e:
        logger.error(f"Error manual unblocking IP: {e}")
        return {"status": "error", "message": str(e)}, 500


@app.route('/waf/ipban/stats', methods=['GET'])
def ipban_stats():
    """Get IP ban system statistics."""
    try:
        from waf.detectors.ip_ban import get_ipban_stats
        return get_ipban_stats()
    except Exception as e:
        logger.error(f"Error fetching IP ban stats: {e}")
        return {"status": "error", "message": str(e)}, 500


if __name__ == '__main__':
    logger.info("Starting Reverse Proxy WAF on port 8080")
    logger.info(f"Backend server: {BACKEND_URL}")
    app.run(host='192.168.100.10', port=8080, debug=True)
