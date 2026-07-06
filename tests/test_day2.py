"""
Test Script - Day 2: Modular Detectors & Central WAF Engine

Tests SQL Injection, XSS, and Path Traversal detection with central engine.

Usage:
    python test_day2.py
"""

import subprocess
import time
import requests
import json
import sys
from pathlib import Path
from datetime import datetime

# Colors for output
class Colors:
    GREEN = '\033[92m'
    RED = '\033[91m'
    YELLOW = '\033[93m'
    BLUE = '\033[94m'
    RESET = '\033[0m'


def print_section(title):
    """Print a section header"""
    print(f"\n{Colors.BLUE}{'='*70}")
    print(f"  {title}")
    print(f"{'='*70}{Colors.RESET}\n")


def print_test(test_name, passed, message=""):
    """Print test result"""
    status = f"{Colors.GREEN}PASS{Colors.RESET}" if passed else f"{Colors.RED}FAIL{Colors.RESET}"
    print(f"  [{status}] {test_name}")
    if message:
        print(f"       {message}")


def test_waf_status():
    """Test WAF status endpoint"""
    print_section("Testing WAF Status Endpoint")
    
    try:
        response = requests.get('http://127.0.0.1:8080/waf/status', timeout=5)
        passed = response.status_code == 200
        print_test("WAF status endpoint", passed, f"Status: {response.status_code}")
        
        if passed:
            data = response.json()
            print_test("Status response", 'detectors' in data, 
                      f"Detectors: {len(data.get('detectors', []))}")
        return passed
    except Exception as e:
        print_test("WAF status endpoint", False, str(e))
        return False


def test_sql_injection_attacks():
    """Test SQL Injection detection"""
    print_section("Testing SQL Injection Detection")
    
    test_cases = [
        ("' OR 1=1--", "OR 1=1"),
        ("' OR '1'='1", "OR '1'='1"),
        ("UNION SELECT 1,2,3", "UNION SELECT"),
        ("'; DROP TABLE users--", "Stacked query"),
        ("' AND SLEEP(5)--", "SLEEP function"),
    ]
    
    passed_count = 0
    for payload, description in test_cases:
        try:
            params = {'q': payload}
            response = requests.get('http://127.0.0.1:8080/search', params=params, timeout=5)
            is_blocked = response.status_code == 403
            print_test(f"SQLi blocked - {description}", is_blocked, 
                      f"Status: {response.status_code}")
            if is_blocked:
                passed_count += 1
                # Verify detector name
                data = response.json()
                if 'detector' in data:
                    print(f"         Detector: {data['detector']}")
        except Exception as e:
            print_test(f"SQLi test - {description}", False, str(e))
    
    return passed_count == len(test_cases)


def test_xss_attacks():
    """Test XSS detection"""
    print_section("Testing Cross-Site Scripting (XSS) Detection")
    
    test_cases = [
        ("<script>alert('xss')</script>", "<script> tag"),
        ("javascript:alert('xss')", "javascript: protocol"),
        ("onload=alert('xss')", "onload handler"),
        ("onerror=alert('xss')", "onerror handler"),
        ("alert('xss')", "alert() function"),
    ]
    
    passed_count = 0
    for payload, description in test_cases:
        try:
            params = {'name': payload}
            response = requests.get('http://127.0.0.1:8080/greet', params=params, timeout=5)
            is_blocked = response.status_code == 403
            print_test(f"XSS blocked - {description}", is_blocked, 
                      f"Status: {response.status_code}")
            if is_blocked:
                passed_count += 1
                # Verify detector name
                data = response.json()
                if 'detector' in data:
                    print(f"         Detector: {data['detector']}")
        except Exception as e:
            print_test(f"XSS test - {description}", False, str(e))
    
    return passed_count == len(test_cases)


def test_path_traversal_attacks():
    """Test Path Traversal detection"""
    print_section("Testing Path Traversal Detection")
    
    test_cases = [
        ("../../../etc/passwd", "../ sequence"),
        ("..\\..\\windows\\system32", "..\\ sequence"),
        ("/etc/passwd", "/etc/passwd file"),
        ("boot.ini", "boot.ini file"),
        ("....//....//etc/passwd", "Encoded traversal"),
    ]
    
    passed_count = 0
    for payload, description in test_cases:
        try:
            params = {'file': payload}
            response = requests.get('http://127.0.0.1:8080/page', params=params, timeout=5)
            is_blocked = response.status_code == 403
            print_test(f"Path Traversal blocked - {description}", is_blocked, 
                      f"Status: {response.status_code}")
            if is_blocked:
                passed_count += 1
                # Verify detector name
                data = response.json()
                if 'detector' in data:
                    print(f"         Detector: {data['detector']}")
        except Exception as e:
            print_test(f"Path Traversal test - {description}", False, str(e))
    
    return passed_count == len(test_cases)


def test_normal_requests():
    """Test that normal requests still pass through"""
    print_section("Testing Normal Requests (Should Pass)")
    
    test_cases = [
        ('GET', '/', {}, "Root endpoint"),
        ('GET', '/search', {'q': 'laptop'}, "Search with safe query"),
        ('GET', '/greet', {'name': 'John'}, "Greet with safe name"),
        ('GET', '/page', {'file': 'index.html'}, "Page with safe filename"),
    ]
    
    passed_count = 0
    for method, endpoint, params, description in test_cases:
        try:
            if method == 'GET':
                response = requests.get(f'http://127.0.0.1:8080{endpoint}', 
                                       params=params, timeout=5)
            
            is_allowed = response.status_code == 200
            print_test(f"Normal request allowed - {description}", is_allowed, 
                      f"Status: {response.status_code}")
            if is_allowed:
                passed_count += 1
        except Exception as e:
            print_test(f"Normal request - {description}", False, str(e))
    
    return passed_count == len(test_cases)


def test_detector_info():
    """Test detector information endpoint"""
    print_section("Testing Detector Information Endpoints")
    
    detectors = ['SQL Injection', 'Cross-Site Scripting', 'Path Traversal']
    passed_count = 0
    
    for detector_name in detectors:
        try:
            # URL encode the detector name
            response = requests.get(
                f'http://127.0.0.1:8080/waf/detector/{detector_name}', 
                timeout=5
            )
            is_found = response.status_code == 200
            print_test(f"Detector info - {detector_name}", is_found, 
                      f"Status: {response.status_code}")
            if is_found:
                passed_count += 1
        except Exception as e:
            print_test(f"Detector info - {detector_name}", False, str(e))
    
    return passed_count == len(detectors)


def test_post_attacks():
    """Test attacks in POST requests"""
    print_section("Testing POST Request Attacks")
    
    test_cases = [
        (
            {'username': "admin' OR '1'='1", 'password': 'pass'},
            'SQL Injection in POST',
            'SQL Injection'
        ),
        (
            {'username': 'user', 'password': "<script>alert('xss')</script>"},
            'XSS in POST',
            'Cross-Site Scripting'
        ),
    ]
    
    passed_count = 0
    for payload, description, expected_detector in test_cases:
        try:
            response = requests.post('http://127.0.0.1:8080/login', 
                                    json=payload, timeout=5)
            is_blocked = response.status_code == 403
            print_test(f"POST attack blocked - {description}", is_blocked, 
                      f"Status: {response.status_code}")
            if is_blocked:
                data = response.json()
                detector_matches = data.get('detector') == expected_detector
                if detector_matches:
                    passed_count += 1
        except Exception as e:
            print_test(f"POST attack - {description}", False, str(e))
    
    return passed_count == len(test_cases)


def test_logging():
    """Test if logging is working"""
    print_section("Testing Logging System")
    
    logs_dir = Path(__file__).parent.parent / 'logs'
    waf_log = logs_dir / 'waf.log'
    blocked_log = logs_dir / 'waf_blocked.log'
    
    waf_exists = waf_log.exists()
    print_test("WAF log file exists", waf_exists, f"Path: {waf_log}")
    
    blocked_exists = blocked_log.exists()
    print_test("Blocked requests log exists", blocked_exists, f"Path: {blocked_log}")
    
    if blocked_exists:
        try:
            with open(blocked_log, 'r') as f:
                lines = f.readlines()
                has_entries = len(lines) > 0
                print_test("Blocked log has entries", has_entries, 
                          f"Entries: {len(lines)}")
        except Exception as e:
            print_test("Read blocked log", False, str(e))
    
    return waf_exists and blocked_exists


def generate_report(test_results):
    """Generate test report"""
    print_section("Test Summary - Day 2")
    
    total = len(test_results)
    passed = sum(1 for result in test_results.values() if result)
    failed = total - passed
    
    percentage = (passed / total * 100) if total > 0 else 0
    
    print(f"  Total Tests: {total}")
    print(f"  {Colors.GREEN}Passed: {passed}{Colors.RESET}")
    print(f"  {Colors.RED}Failed: {failed}{Colors.RESET}")
    print(f"  Success Rate: {percentage:.1f}%\n")
    
    if failed == 0:
        print(f"{Colors.GREEN}✓ All Day 2 tests passed!{Colors.RESET}")
        print(f"{Colors.GREEN}✓ Modular detectors working correctly!{Colors.RESET}")
        print(f"{Colors.GREEN}✓ Central WAF engine operational!{Colors.RESET}")
    else:
        print(f"{Colors.YELLOW}⚠ Some tests failed. Please check the issues above.{Colors.RESET}")
    
    return failed == 0


def main():
    """Run all Day 2 tests"""
    print(f"\n{Colors.BLUE}")
    print("╔══════════════════════════════════════════════════════════════════╗")
    print("║     WAF - Day 2 Modular Detectors & Central Engine Tests        ║")
    print("║     SQLi | XSS | Path Traversal Detection                       ║")
    print(f"║     Timestamp: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}                                    ║")
    print("╚══════════════════════════════════════════════════════════════════╝")
    print(f"{Colors.RESET}")
    
    print(f"\n{Colors.YELLOW}Note: Ensure backend and proxy servers are running:{Colors.RESET}")
    print(f"  Backend: python backend_target/app.py")
    print(f"  Proxy: python waf/app.py")
    
    input(f"\n{Colors.YELLOW}Press Enter to start tests...{Colors.RESET}")
    
    test_results = {}
    
    # Run all tests
    test_results['WAF Status'] = test_waf_status()
    test_results['SQL Injection Detection'] = test_sql_injection_attacks()
    test_results['XSS Detection'] = test_xss_attacks()
    test_results['Path Traversal Detection'] = test_path_traversal_attacks()
    test_results['Normal Requests'] = test_normal_requests()
    test_results['POST Attacks'] = test_post_attacks()
    test_results['Detector Info'] = test_detector_info()
    test_results['Logging System'] = test_logging()
    
    # Generate report
    all_passed = generate_report(test_results)
    
    return 0 if all_passed else 1


if __name__ == '__main__':
    sys.exit(main())
