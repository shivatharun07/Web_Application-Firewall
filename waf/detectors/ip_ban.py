"""
Automatic Temporary IP Ban System Detector
Uses Redis integration to record attacks, determine block status, and manage blocked IPs.
"""

import redis
import logging

logger = logging.getLogger(__name__)

def get_redis_client():
    """
    Get the active Redis client, sharing connection with global WAFEngine if possible.
    """
    try:
        from waf.engine import get_waf_engine
        engine = get_waf_engine()
        if engine and engine.redis_available:
            return engine.redis_client
    except (ImportError, AttributeError):
        pass
    
    # Fallback/default: create a new one if not available on engine
    try:
        client = redis.Redis(
            host='localhost',
            port=6379,
            db=0,
            decode_responses=True,
            socket_connect_timeout=5
        )
        client.ping()
        return client
    except Exception as e:
        logger.error(f"IP Ban System: Failed to connect to Redis - {e}")
        return None

def record_attack(ip: str):
    """
    Record an attack from the given IP.
    Increments the attack count. If count >= 5 in the 60s attack window,
    temporarily blocks the IP for 10 minutes (600s).
    """
    r = get_redis_client()
    if not r:
        logger.error(f"IP Ban System: Redis unavailable, cannot record attack for {ip}")
        return
    
    try:
        attack_key = f"attack_count:{ip}"
        blocked_key = f"blocked_ip:{ip}"
        
        # Pipeline for atomic increment and TTL fetch
        pipe = r.pipeline()
        pipe.incr(attack_key)
        pipe.ttl(attack_key)
        count, ttl = pipe.execute()
        
        # If new key (TTL is negative), set expiration to 60 seconds (attack window)
        if ttl < 0:
            r.expire(attack_key, 60)
            
        logger.info(f"IP Ban System: IP {ip} recorded attack count {count}/5")
        
        if count >= 5:
            # Check if already blocked to avoid double-counting in statistics
            is_already_blocked = r.exists(blocked_key)
            if not is_already_blocked:
                r.incr("total_blocked_ips_count")
            
            # Block the IP for 600 seconds (10 minutes)
            r.setex(blocked_key, 600, "1")
            logger.warning(f"IP Ban System: IP {ip} has been blocked for 10 minutes due to repeated malicious requests")
    except Exception as e:
        logger.error(f"IP Ban System: Error recording attack for IP {ip} - {e}")

def is_blocked(ip: str) -> bool:
    """
    Check if the given IP is blocked.
    """
    r = get_redis_client()
    if not r:
        return False
    try:
        blocked_key = f"blocked_ip:{ip}"
        return bool(r.exists(blocked_key))
    except Exception as e:
        logger.error(f"IP Ban System: Error checking block status for IP {ip} - {e}")
        return False

def get_blocked_ips() -> list:
    """
    Get all currently blocked IPs and their remaining TTL.
    """
    r = get_redis_client()
    if not r:
        return []
    try:
        keys = r.keys("blocked_ip:*")
        blocked_list = []
        for key in keys:
            ip = key.replace("blocked_ip:", "")
            ttl = r.ttl(key)
            blocked_list.append({
                "ip": ip,
                "ttl": max(0, ttl) if ttl is not None else 0
            })
        return blocked_list
    except Exception as e:
        logger.error(f"IP Ban System: Error fetching blocked IPs list - {e}")
        return []

def unblock_ip(ip: str) -> bool:
    """
    Manual unblock of an IP by removing block and resetting attack count keys.
    """
    r = get_redis_client()
    if not r:
        return False
    try:
        blocked_key = f"blocked_ip:{ip}"
        attack_key = f"attack_count:{ip}"
        
        pipe = r.pipeline()
        pipe.delete(blocked_key)
        pipe.delete(attack_key)
        res = pipe.execute()
        
        # Check if the blocked key was actually deleted
        deleted_count = res[0]
        if deleted_count:
            logger.info(f"IP Ban System: IP {ip} manually unblocked")
            return True
        return False
    except Exception as e:
        logger.error(f"IP Ban System: Error manually unblocking IP {ip} - {e}")
        return False

def get_ipban_stats() -> dict:
    """
    Retrieve stats for the IP Ban system.
    """
    r = get_redis_client()
    default_stats = {
        "total_blocked": 0,
        "active_blocked": 0,
        "configured_limit": 5,
        "block_duration_seconds": 600
    }
    if not r:
        return default_stats
    try:
        total = r.get("total_blocked_ips_count")
        total_blocked = int(total) if total else 0
        
        active_keys = r.keys("blocked_ip:*")
        active_blocked = len(active_keys)
        
        return {
            "total_blocked": total_blocked,
            "active_blocked": active_blocked,
            "configured_limit": 5,
            "block_duration_seconds": 600
        }
    except Exception as e:
        logger.error(f"IP Ban System: Error getting stats - {e}")
        return default_stats
