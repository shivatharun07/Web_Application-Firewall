"""
Test Script - Day 1: Environment Setup & Reverse Proxy Foundation

This script tests the basic functionality of the WAF and backend application.

Usage:
    python test_day1.py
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
    print(f"\n{Colors.BLUE}{'='*60}")
    print(f"  {title}")
    print(f"{'='*60}{Colors.RESET}\n")


def print_test(test_name, passed, message=""):
    """Print test result"""
    status = f"{Colors.GREEN}PASS{Colors.RESET}" if passed else f"{Colors.RED}FAIL{Colors.RESET}"
    print(f"  [{status}] {test_name}")
    if message:
        print(f"       {message}")


def test_backend_connection():
    """Test connection to backend server"""
    print_section("Testing Backend Connection")
    
    try:
        response = requests.get('http://127.0.0.1:5000/', timeout=5)
        passed = response.status_code == 200
        print_test("Backend connectivity", passed, f"Status: {response.status_code}")
        return passed
    except requests.exceptions.ConnectionError:
        print_test("Backend connectivity", False, "Could not connect to backend")
        return False
    except Exception as e:
        print_test("Backend connectivity", False, str(e))
        return False


def test_proxy_connection():
    """Test connection to proxy server"""
    print_section("Testing Proxy Connection")
    
    try:
        response = requests.get('http://127.0.0.1:8080/', timeout=5)
        passed = response.status_code == 200
        print_test("Proxy connectivity", passed, f"Status: {response.status_code}")
        return passed
    except requests.exceptions.ConnectionError:
        print_test("Proxy connectivity", False, "Could not connect to proxy")
        return False
    except Exception as e:
        print_test("Proxy connectivity", False, str(e))
        return False


def test_normal_request():
    """Test normal request through proxy"""
    print_section("Testing Normal Request")
    
    try:
        response = requests.get('http://127.0.0.1:8080/', timeout=5)
        passed = response.status_code == 200
        print_test("Normal GET request", passed, f"Status: {response.status_code}")
        
        # Verify response
        if passed:
            data = response.json()
            print_test("Response structure", 'status' in data, f"Response: {data.get('status')}")
        return passed
    except Exception as e:
        print_test("Normal GET request", False, str(e))
        return False


def test_search_endpoint():
    """Test search endpoint without malicious payload"""
    print_section("Testing Search Endpoint")
    
    try:
        params = {'q': 'product'}
        response = requests.get('http://127.0.0.1:8080/search', params=params, timeout=5)
        passed = response.status_code == 200
        print_test("Search endpoint", passed, f"Status: {response.status_code}")
        
        if passed:
            data = response.json()
            print_test("Search response", 'results' in data, f"Query: {data.get('query')}")
        return passed
    except Exception as e:
        print_test("Search endpoint", False, str(e))
        return False


def test_login_endpoint():
    """Test login endpoint"""
    print_section("Testing Login Endpoint")
    
    try:
        payload = {
            "username": "testuser",
            "password": "testpass"
        }
        response = requests.post('http://127.0.0.1:8080/login', json=payload, timeout=5)
        passed = response.status_code == 200
        print_test("Login endpoint", passed, f"Status: {response.status_code}")
        
        if passed:
            data = response.json()
            print_test("Login response", data.get('status') == 'success', f"Status: {data.get('status')}")
        return passed
    except Exception as e:
        print_test("Login endpoint", False, str(e))
        return False


def test_sql_injection_detection():
    """Test SQL injection detection"""
    print_section("Testing SQL Injection Detection")
    
    test_cases = [
        ("' OR 1=1--", "OR 1=1 pattern"),
        ("' OR '1'='1", "OR '1'='1 pattern"),
        ("UNION SELECT 1,2,3", "UNION SELECT pattern"),
        ("'; DROP TABLE users--", "Stacked query pattern"),
        ("' AND SLEEP(5)--", "SLEEP function"),
    ]
    
    passed_count = 0
    for payload, description in test_cases:
        try:
            params = {'q': payload}
            response = requests.get('http://127.0.0.1:8080/search', params=params, timeout=5)
            # SQL injection should return 403
            is_blocked = response.status_code == 403
            print_test(f"SQL Injection blocked - {description}", is_blocked, 
                      f"Status: {response.status_code}")
            if is_blocked:
                passed_count += 1
        except Exception as e:
            print_test(f"SQL Injection test - {description}", False, str(e))
    
    return passed_count == len(test_cases)


def test_request_methods():
    """Test different HTTP methods"""
    print_section("Testing HTTP Methods")
    
    methods_tested = 0
    methods_passed = 0
    
    methods = ['GET', 'POST', 'PUT', 'DELETE', 'PATCH']
    
    for method in methods:
        methods_tested += 1
        try:
            if method == 'GET':
                response = requests.get('http://127.0.0.1:8080/', timeout=5)
            elif method == 'POST':
                response = requests.post('http://127.0.0.1:8080/', json={}, timeout=5)
            elif method == 'PUT':
                response = requests.put('http://127.0.0.1:8080/', json={}, timeout=5)
            elif method == 'DELETE':
                response = requests.delete('http://127.0.0.1:8080/', timeout=5)
            elif method == 'PATCH':
                response = requests.patch('http://127.0.0.1:8080/', json={}, timeout=5)
            
            # Should get response (may not be 200 but should not error)
            print_test(f"HTTP {method} support", True, f"Status: {response.status_code}")
            methods_passed += 1
        except Exception as e:
            print_test(f"HTTP {method} support", False, str(e))
    
    return methods_passed == methods_tested


def test_logging():
    """Test if logging is working"""
    print_section("Testing Logging System")

    project_root = Path(__file__).parent.parent
    logs_dir = project_root / 'logs'

    waf_log = logs_dir / 'waf.log'
    blocked_log = logs_dir / 'waf_blocked.log'

    waf_exists = waf_log.exists()
    print_test("WAF log file exists", waf_exists, f"Path: {waf_log}")

    blocked_exists = blocked_log.exists()
    print_test("Blocked requests log exists", blocked_exists, f"Path: {blocked_log}")

    return waf_exists and blocked_exists


def generate_report(test_results):
    """Generate test report"""
    print_section("Test Summary")
    
    total = len(test_results)
    passed = sum(1 for result in test_results.values() if result)
    failed = total - passed
    
    percentage = (passed / total * 100) if total > 0 else 0
    
    print(f"  Total Tests: {total}")
    print(f"  {Colors.GREEN}Passed: {passed}{Colors.RESET}")
    print(f"  {Colors.RED}Failed: {failed}{Colors.RESET}")
    print(f"  Success Rate: {percentage:.1f}%\n")
    
    if failed == 0:
        print(f"{Colors.GREEN}✓ All tests passed!{Colors.RESET}")
    else:
        print(f"{Colors.YELLOW}⚠ Some tests failed. Please check the issues above.{Colors.RESET}")
    
    return failed == 0


def main():
    """Run all tests"""
    print(f"\n{Colors.BLUE}")
    print("╔════════════════════════════════════════════════════════════╗")
    print("║    WAF - Day 1 Environment Setup & Proxy Foundation Tests  ║")
    print("║    Test Suite - Normal Requests & SQL Injection Detection  ║")
    print(f"║    Timestamp: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}                        ║")
    print("╚════════════════════════════════════════════════════════════╝")
    print(f"{Colors.RESET}")
    
    print(f"\n{Colors.YELLOW}Note: Ensure backend and proxy servers are running:{Colors.RESET}")
    print(f"  Backend: python backend_target/app.py")
    print(f"  Proxy: python waf/app.py")
    
    input(f"\n{Colors.YELLOW}Press Enter to start tests...{Colors.RESET}")
    
    test_results = {}
    
    # Run all tests
    test_results['Backend Connection'] = test_backend_connection()
    test_results['Proxy Connection'] = test_proxy_connection()
    test_results['Normal Request'] = test_normal_request()
    test_results['Search Endpoint'] = test_search_endpoint()
    test_results['Login Endpoint'] = test_login_endpoint()
    test_results['SQL Injection Detection'] = test_sql_injection_detection()
    test_results['HTTP Methods'] = test_request_methods()
    test_results['Logging System'] = test_logging()
    
    # Generate report
    all_passed = generate_report(test_results)
    
    return 0 if all_passed else 1


if __name__ == '__main__':
    sys.exit(main())
