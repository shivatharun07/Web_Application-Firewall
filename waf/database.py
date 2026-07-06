import mysql.connector


def get_connection():
    return mysql.connector.connect(
        host="127.0.0.1",
        port=3306,
        user="wafuser",
        password="wafpass",
        database="wafdb"
    )


def log_attack(
    client_ip,
    attack_type,
    method,
    request_path,
    detector,
    pattern,
    action
):
    conn = get_connection()
    cursor = conn.cursor()

    query = """
    INSERT INTO attacks (
        client_ip,
        attack_type,
        method,
        request_path,
        detector,
        pattern_matched,
        action_taken
    )
    VALUES (%s,%s,%s,%s,%s,%s,%s)
    """

    cursor.execute(
        query,
        (
            client_ip,
            attack_type,
            method,
            request_path,
            detector,
            pattern,
            action
        )
    )

    conn.commit()

    cursor.close()
    conn.close()

def get_attack_stats():
    conn = get_connection()
    cursor = conn.cursor(dictionary=True)

    cursor.execute("SELECT COUNT(*) as total FROM attacks")
    total = cursor.fetchone()["total"]

    cursor.execute("""
        SELECT attack_type, COUNT(*) as count
        FROM attacks
        GROUP BY attack_type
    """)

    rows = cursor.fetchall()

    stats = {
        "total_attacks": total
    }

    for row in rows:
        stats[row["attack_type"]] = row["count"]

    cursor.close()
    conn.close()

    return stats
def get_recent_attacks(limit=20):
    conn = get_connection()
    cursor = conn.cursor(dictionary=True)

    cursor.execute("""
        SELECT *
        FROM attacks
        ORDER BY timestamp DESC
        LIMIT %s
    """, (limit,))

    rows = cursor.fetchall()

    cursor.close()
    conn.close()

    return rows


def get_ssrf_stats():
    conn = get_connection()
    cursor = conn.cursor(dictionary=True)

    cursor.execute("SELECT COUNT(*) as total FROM attacks WHERE attack_type = 'SSRF Detection'")
    total = cursor.fetchone()['total']

    cursor.execute("""
        SELECT pattern_matched, COUNT(*) as count
        FROM attacks
        WHERE attack_type = 'SSRF Detection'
        GROUP BY pattern_matched
        ORDER BY count DESC
        LIMIT 20
    """)
    breakdown = cursor.fetchall()

    cursor.execute("""
        SELECT id, client_ip, method, request_path, pattern_matched, timestamp
        FROM attacks
        WHERE attack_type = 'SSRF Detection'
        ORDER BY timestamp DESC
        LIMIT 10
    """)
    recent = cursor.fetchall()

    cursor.close()
    conn.close()
    return {'total_blocked': total, 'breakdown': breakdown, 'recent': recent}


def get_jwt_stats():
    conn = get_connection()
    cursor = conn.cursor(dictionary=True)

    cursor.execute(
        "SELECT COUNT(*) as total FROM attacks WHERE attack_type = 'JWT Security'"
    )
    total = cursor.fetchone()['total']

    cursor.execute("""
        SELECT pattern_matched, COUNT(*) as count
        FROM attacks
        WHERE attack_type = 'JWT Security'
        GROUP BY pattern_matched
        ORDER BY count DESC
        LIMIT 20
    """)
    breakdown = cursor.fetchall()

    cursor.execute("""
        SELECT id, client_ip, method, request_path, pattern_matched, timestamp
        FROM attacks
        WHERE attack_type = 'JWT Security'
        ORDER BY timestamp DESC
        LIMIT 10
    """)
    recent = cursor.fetchall()

    cursor.close()
    conn.close()
    return {'total_blocked': total, 'breakdown': breakdown, 'recent': recent}


def get_apikey_stats():
    conn = get_connection()
    cursor = conn.cursor(dictionary=True)

    cursor.execute(
        "SELECT COUNT(*) as total FROM attacks WHERE attack_type = 'API Key Detection'"
    )
    total = cursor.fetchone()['total']

    cursor.execute("""
        SELECT pattern_matched, COUNT(*) as count
        FROM attacks
        WHERE attack_type = 'API Key Detection'
        GROUP BY pattern_matched
        ORDER BY count DESC
        LIMIT 20
    """)
    breakdown = cursor.fetchall()

    cursor.execute("""
        SELECT id, client_ip, method, request_path, pattern_matched, timestamp
        FROM attacks
        WHERE attack_type = 'API Key Detection'
        ORDER BY timestamp DESC
        LIMIT 10
    """)
    recent = cursor.fetchall()

    cursor.close()
    conn.close()
    return {'total_blocked': total, 'breakdown': breakdown, 'recent': recent}


def get_xxe_stats():
    conn = get_connection()
    cursor = conn.cursor(dictionary=True)

    cursor.execute(
        "SELECT COUNT(*) as total FROM attacks WHERE attack_type = 'XXE Detection'"
    )
    total = cursor.fetchone()['total']

    cursor.execute("""
        SELECT pattern_matched, COUNT(*) as count
        FROM attacks
        WHERE attack_type = 'XXE Detection'
        GROUP BY pattern_matched
        ORDER BY count DESC
        LIMIT 20
    """)
    breakdown = cursor.fetchall()

    cursor.execute("""
        SELECT id, client_ip, method, request_path, pattern_matched, timestamp
        FROM attacks
        WHERE attack_type = 'XXE Detection'
        ORDER BY timestamp DESC
        LIMIT 10
    """)
    recent = cursor.fetchall()

    cursor.close()
    conn.close()
    return {'total_blocked': total, 'breakdown': breakdown, 'recent': recent}


def get_bot_stats():   
    conn = get_connection()
    cursor = conn.cursor(dictionary=True)

    cursor.execute("SELECT COUNT(*) as total FROM attacks WHERE attack_type = 'Bot Detection'")
    total = cursor.fetchone()['total']

    cursor.execute("""
        SELECT pattern_matched, COUNT(*) as count
        FROM attacks
        WHERE attack_type = 'Bot Detection'
        GROUP BY pattern_matched
        ORDER BY count DESC
        LIMIT 20
    """)
    breakdown = cursor.fetchall()

    cursor.execute("""
        SELECT id, client_ip, method, request_path, pattern_matched, timestamp
        FROM attacks
        WHERE attack_type = 'Bot Detection'
        ORDER BY timestamp DESC
        LIMIT 10
    """)
    recent = cursor.fetchall()

    cursor.close()
    conn.close()
    return {'total_blocked': total, 'breakdown': breakdown, 'recent': recent}


def get_upload_scan_stats():    
    conn = get_connection()
    cursor = conn.cursor(dictionary=True)

    # Total blocked uploads
    cursor.execute("""
        SELECT COUNT(*) as total
        FROM attacks
        WHERE attack_type = 'File Upload'
    """)
    total = cursor.fetchone()['total']

    # Breakdown by pattern_matched (e.g. extension vs signature vs keyword)
    cursor.execute("""
        SELECT pattern_matched, COUNT(*) as count
        FROM attacks
        WHERE attack_type = 'File Upload'
        GROUP BY pattern_matched
        ORDER BY count DESC
        LIMIT 20
    """)
    breakdown = cursor.fetchall()

    # Recent 10 upload attacks
    cursor.execute("""
        SELECT id, client_ip, method, request_path, pattern_matched, timestamp
        FROM attacks
        WHERE attack_type = 'File Upload'
        ORDER BY timestamp DESC
        LIMIT 10
    """)
    recent = cursor.fetchall()

    cursor.close()
    conn.close()

    return {
        'total_blocked': total,
        'breakdown':     breakdown,
        'recent':        recent,
    }


def init_honeypot_table():
    conn = get_connection()
    cursor = conn.cursor()
    cursor.execute('''
        CREATE TABLE IF NOT EXISTS honeypot_logs (
            id INT AUTO_INCREMENT PRIMARY KEY,
            ip VARCHAR(50),
            method VARCHAR(20),
            path TEXT,
            user_agent TEXT,
            detection_reason TEXT,
            created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
        )
    ''')
    conn.commit()
    cursor.close()
    conn.close()


def log_honeypot_attack(ip, method, path, user_agent, detection_reason):
    init_honeypot_table()
    conn = get_connection()
    cursor = conn.cursor()
    
    query = """
    INSERT INTO honeypot_logs (ip, method, path, user_agent, detection_reason)
    VALUES (%s, %s, %s, %s, %s)
    """
    cursor.execute(query, (ip, method, path, user_agent, detection_reason))
    conn.commit()
    cursor.close()
    conn.close()


def get_honeypot_stats():
    init_honeypot_table()
    conn = get_connection()
    cursor = conn.cursor(dictionary=True)
    
    # Total blocked
    cursor.execute("SELECT COUNT(*) as total FROM honeypot_logs")
    total = cursor.fetchone()['total']
    
    # Breakdown by detection_reason
    cursor.execute("""
        SELECT detection_reason as pattern_matched, COUNT(*) as count
        FROM honeypot_logs
        GROUP BY detection_reason
        ORDER BY count DESC
        LIMIT 20
    """)
    breakdown = cursor.fetchall()
    
    # Recent attacks
    cursor.execute("""
        SELECT id, ip as client_ip, method, path as request_path, detection_reason as pattern_matched, created_at as timestamp
        FROM honeypot_logs
        ORDER BY created_at DESC
        LIMIT 20
    """)
    recent = cursor.fetchall()
    
    cursor.close()
    conn.close()
    
    return {
        'total_blocked': total,
        'breakdown': breakdown,
        'recent': recent
    }