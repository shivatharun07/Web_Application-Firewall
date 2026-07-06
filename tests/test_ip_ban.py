import unittest
import redis
import sys
from pathlib import Path

# Add project root to path
sys.path.insert(0, str(Path(__file__).parent.parent))

from waf.app import app
from waf.detectors.ip_ban import (
    record_attack,
    is_blocked,
    get_blocked_ips,
    unblock_ip,
    get_ipban_stats,
    get_redis_client
)

class TestIPBanSystem(unittest.TestCase):
    def setUp(self):
        # Access redis client and clean up test keys before running each test
        self.r = get_redis_client()
        if self.r:
            # Delete any existing test keys
            self.r.delete("attack_count:127.0.0.9")
            self.r.delete("blocked_ip:127.0.0.9")
            self.r.delete("attack_count:127.0.0.8")
            self.r.delete("blocked_ip:127.0.0.8")
            self.r.delete("total_blocked_ips_count")
        
        self.client = app.test_client()

    def tearDown(self):
        # Clean up keys after each test
        if self.r:
            self.r.delete("attack_count:127.0.0.9")
            self.r.delete("blocked_ip:127.0.0.9")
            self.r.delete("attack_count:127.0.0.8")
            self.r.delete("blocked_ip:127.0.0.8")
            self.r.delete("total_blocked_ips_count")

    def test_redis_connection(self):
        self.assertIsNotNone(self.r, "Redis client must be available")

    def test_record_attack_and_ban(self):
        if not self.r:
            self.skipTest("Redis unavailable")
        
        ip = "127.0.0.9"
        
        # Initially not blocked
        self.assertFalse(is_blocked(ip))
        
        # Record 4 attacks
        for i in range(4):
            record_attack(ip)
            self.assertFalse(is_blocked(ip))
            
        # 5th attack triggers ban
        record_attack(ip)
        self.assertTrue(is_blocked(ip))
        
        # Check TTL
        ttl = self.r.ttl(f"blocked_ip:{ip}")
        self.assertTrue(500 <= ttl <= 600)
        
        # Check blocked list
        blocked = get_blocked_ips()
        ips = [item['ip'] for item in blocked]
        self.assertIn(ip, ips)
        
        # Verify stats
        stats = get_ipban_stats()
        self.assertEqual(stats['active_blocked'], 1)
        self.assertEqual(stats['total_blocked'], 1)
        self.assertEqual(stats['configured_limit'], 5)
        self.assertEqual(stats['block_duration_seconds'], 600)
        
        # Unblock IP
        self.assertTrue(unblock_ip(ip))
        self.assertFalse(is_blocked(ip))

    def test_flask_endpoints(self):
        if not self.r:
            self.skipTest("Redis unavailable")
            
        ip = "127.0.0.8"
        
        # Verify initial stats via API
        response = self.client.get('/waf/ipban/stats')
        self.assertEqual(response.status_code, 200)
        data = response.get_json()
        self.assertIn('total_blocked', data)
        self.assertIn('active_blocked', data)
        
        # Trigger 5 attacks through the app endpoints to ban the IP
        # We make malicious requests (containing SQL injection payloads) with custom X-Forwarded-For header
        for i in range(5):
            response = self.client.get(
                '/?id=%27+OR+1%3D1--', 
                headers={'X-Forwarded-For': ip}
            )
            # Expecting block by SQL Injection detector (status 403)
            self.assertEqual(response.status_code, 403)
                
        # Send 6th request, which should be blocked by the IP Ban System
        response = self.client.get(
            '/?id=%27+OR+1%3D1--', 
            headers={'X-Forwarded-For': ip}
        )
        self.assertEqual(response.status_code, 403)
        data = response.get_json()
        self.assertEqual(data.get('status'), 'blocked')
        self.assertEqual(data.get('detector'), 'IP Ban System')
        self.assertEqual(data.get('message'), 'IP temporarily blocked due to repeated malicious activity')
        
        # Check WAF IP Ban status endpoint
        response = self.client.get('/waf/ipban/status')
        self.assertEqual(response.status_code, 200)
        data = response.get_json()
        self.assertEqual(data.get('status'), 'success')
        blocked_ips = data.get('blocked_ips', [])
        ips = [item['ip'] for item in blocked_ips]
        self.assertIn(ip, ips)
        
        # Manual unblock via API
        response = self.client.post(
            '/waf/ipban/unblock',
            json={"ip": ip}
        )
        self.assertEqual(response.status_code, 200)
        data = response.get_json()
        self.assertEqual(data.get('status'), 'success')
        
        # Request should now pass or hit SQL Injection block (not IP Ban System)
        response = self.client.get(
            '/', 
            headers={'X-Forwarded-For': ip}
        )
        # Verify it is not blocked by IP Ban System
        if response.status_code == 403:
            data = response.get_json()
            self.assertNotEqual(data.get('detector'), 'IP Ban System')

if __name__ == '__main__':
    unittest.main()
