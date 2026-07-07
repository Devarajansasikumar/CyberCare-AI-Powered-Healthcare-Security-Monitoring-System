from backend.database import Database
from datetime import datetime, timedelta
import re

db = Database()

# SQL Injection patterns
SQL_INJECTION_PATTERNS = [
    r"(\bOR\b|\bAND\b)\s+\d+\s*=\s*\d+",  # OR 1=1, AND 1=1
    r"'\s*(OR|AND)\s+'",  # ' OR '
    r"--",  # SQL comment
    r";.*DROP\s+TABLE",  # DROP TABLE
    r"UNION\s+SELECT",  # UNION SELECT
    r"'\s*;\s*",  # '; 
    r"exec\s*\(",  # exec(
    r"execute\s*\(",  # execute(
    r"xp_cmdshell",  # xp_cmdshell
]

# XSS patterns
XSS_PATTERNS = [
    r"<script[^>]*>.*?</script>",  # <script> tags
    r"javascript:",  # javascript: protocol
    r"onerror\s*=",  # onerror event
    r"onload\s*=",  # onload event
    r"onclick\s*=",  # onclick event
    r"<iframe",  # iframe injection
    r"eval\s*\(",  # eval function
    r"alert\s*\(",  # alert function
]

# Path Traversal patterns
PATH_TRAVERSAL_PATTERNS = [
    r"\.\./",  # ../
    r"\.\.",  # ..
    r"%2e%2e",  # URL encoded ..
    r"\.\.\\",  # ..\
    r"/etc/passwd",  # Linux password file
    r"C:\\Windows",  # Windows system path
]

# Command Injection patterns
COMMAND_INJECTION_PATTERNS = [
    r";\s*rm\s+-rf",  # rm -rf
    r";\s*cat\s+",  # cat command
    r"\|\s*nc\s+",  # netcat
    r"&&\s*",  # command chaining
    r"\|\|",  # command chaining
    r"`.*`",  # backtick execution
    r"\$\(.*\)",  # command substitution
]

def detect_sql_injection(input_data):
    """Detect SQL injection attempts"""
    if not input_data:
        return False, 0
    
    input_str = str(input_data).lower()
    matches = 0
    
    for pattern in SQL_INJECTION_PATTERNS:
        if re.search(pattern, input_str, re.IGNORECASE):
            matches += 1
    
    confidence = min(matches * 30, 100)
    return matches > 0, confidence

def detect_xss(input_data):
    """Detect XSS attempts"""
    if not input_data:
        return False, 0
    
    input_str = str(input_data).lower()
    matches = 0
    
    for pattern in XSS_PATTERNS:
        if re.search(pattern, input_str, re.IGNORECASE):
            matches += 1
    
    confidence = min(matches * 35, 100)
    return matches > 0, confidence

def detect_path_traversal(input_data):
    """Detect path traversal attempts"""
    if not input_data:
        return False, 0
    
    input_str = str(input_data)
    matches = 0
    
    for pattern in PATH_TRAVERSAL_PATTERNS:
        if re.search(pattern, input_str, re.IGNORECASE):
            matches += 1
    
    confidence = min(matches * 40, 100)
    return matches > 0, confidence

def detect_command_injection(input_data):
    """Detect command injection attempts"""
    if not input_data:
        return False, 0
    
    input_str = str(input_data)
    matches = 0
    
    for pattern in COMMAND_INJECTION_PATTERNS:
        if re.search(pattern, input_str, re.IGNORECASE):
            matches += 1
    
    confidence = min(matches * 45, 100)
    return matches > 0, confidence

def detect_brute_force(user_id, username, ip_address):
    """Detect brute force login attempts"""
    # Check failed logins in last 10 minutes
    query = """SELECT COUNT(*) as count FROM login_logs 
               WHERE (username = %s OR ip_address = %s) 
               AND status = 'failed' 
               AND timestamp >= DATE_SUB(NOW(), INTERVAL 10 MINUTE)"""
    result = db.fetch_one(query, (username, ip_address))
    
    failed_count = result['count'] if result else 0
    
    if failed_count >= 5:
        confidence = min(failed_count * 15, 100)
        return True, confidence, {'failed_attempts': failed_count}
    
    return False, 0, {}

def detect_data_exfiltration(user_id, username):
    """Detect mass data download attempts"""
    # Check file downloads in last 5 minutes
    query = """SELECT COUNT(*) as count FROM file_logs 
               WHERE user_id = %s 
               AND action = 'download' 
               AND timestamp >= DATE_SUB(NOW(), INTERVAL 5 MINUTE)"""
    result = db.fetch_one(query, (user_id,))
    
    download_count = result['count'] if result else 0
    
    if download_count >= 10:
        confidence = min(download_count * 8, 100)
        return True, confidence, {'downloads': download_count}
    
    return False, 0, {}

def detect_privilege_escalation(user_id, username, role, attempted_action):
    """Detect privilege escalation attempts"""
    suspicious_actions = [
        'admin', 'root', 'sudo', 'grant', 'revoke', 
        'alter user', 'create user', 'drop user'
    ]
    
    action_lower = str(attempted_action).lower()
    
    for suspicious in suspicious_actions:
        if suspicious in action_lower and role != 'admin':
            return True, 85, {'attempted_action': attempted_action}
    
    return False, 0, {}

def detect_session_hijacking(session_id, user_id, current_ip, current_device):
    """Detect session hijacking attempts"""
    # Get original session info
    query = """SELECT ip_address, device FROM sessions 
               WHERE session_id = %s AND user_id = %s"""
    result = db.fetch_one(query, (session_id, user_id))
    
    if not result:
        return False, 0, {}
    
    original_ip = result['ip_address']
    original_device = result['device']
    
    # Check if IP or device changed
    ip_changed = original_ip != current_ip
    device_changed = original_device != current_device
    
    if ip_changed and device_changed:
        return True, 95, {'ip_changed': True, 'device_changed': True}
    elif ip_changed:
        return True, 70, {'ip_changed': True}
    elif device_changed:
        return True, 60, {'device_changed': True}
    
    return False, 0, {}

def detect_rapid_requests(user_id, username):
    """Detect rapid request patterns (bot behavior)"""
    # Check requests in last 1 minute
    query = """SELECT COUNT(*) as count FROM behavior_logs 
               WHERE user_id = %s 
               AND timestamp >= DATE_SUB(NOW(), INTERVAL 1 MINUTE)"""
    result = db.fetch_one(query, (user_id,))
    
    request_count = result['count'] if result else 0
    
    if request_count >= 30:  # More than 30 requests per minute
        confidence = min(request_count * 2, 100)
        return True, confidence, {'requests_per_minute': request_count}
    
    return False, 0, {}

def log_malicious_activity(user_id, username, ip_address, attack_type, details, confidence, severity):
    """Log detected malicious activity"""
    query = """INSERT INTO malicious_activity_logs 
               (user_id, username, ip_address, attack_type, details, confidence, severity, detected_at) 
               VALUES (%s, %s, %s, %s, %s, %s, %s, NOW())"""
    
    db.execute_query(query, (user_id, username, ip_address, attack_type, 
                             str(details), confidence, severity))
    
    # Also create alert
    alert_query = """INSERT INTO alerts (user_id, username, alert_type, severity, description) 
                     VALUES (%s, %s, %s, %s, %s)"""
    
    description = f"{attack_type.upper()} detected with {confidence}% confidence. Details: {details}"
    db.execute_query(alert_query, (user_id, username, 'malicious_activity', severity, description))

def analyze_request(user_id, username, role, ip_address, request_data, request_url, user_agent, session_id):
    """Comprehensive malicious activity analysis"""
    attacks_detected = []
    
    # 1. SQL Injection Detection
    is_sqli, sqli_conf = detect_sql_injection(request_data)
    if is_sqli:
        attacks_detected.append({
            'type': 'SQL Injection',
            'confidence': sqli_conf,
            'severity': 'critical'
        })
        log_malicious_activity(user_id, username, ip_address, 'sql_injection', 
                              {'payload': str(request_data)[:200]}, sqli_conf, 'critical')
    
    # 2. XSS Detection
    is_xss, xss_conf = detect_xss(request_data)
    if is_xss:
        attacks_detected.append({
            'type': 'Cross-Site Scripting (XSS)',
            'confidence': xss_conf,
            'severity': 'high'
        })
        log_malicious_activity(user_id, username, ip_address, 'xss', 
                              {'payload': str(request_data)[:200]}, xss_conf, 'high')
    
    # 3. Path Traversal Detection
    is_path, path_conf = detect_path_traversal(request_data)
    if is_path:
        attacks_detected.append({
            'type': 'Path Traversal',
            'confidence': path_conf,
            'severity': 'high'
        })
        log_malicious_activity(user_id, username, ip_address, 'path_traversal', 
                              {'payload': str(request_data)[:200]}, path_conf, 'high')
    
    # 4. Command Injection Detection
    is_cmd, cmd_conf = detect_command_injection(request_data)
    if is_cmd:
        attacks_detected.append({
            'type': 'Command Injection',
            'confidence': cmd_conf,
            'severity': 'critical'
        })
        log_malicious_activity(user_id, username, ip_address, 'command_injection', 
                              {'payload': str(request_data)[:200]}, cmd_conf, 'critical')
    
    # 5. Brute Force Detection
    is_brute, brute_conf, brute_details = detect_brute_force(user_id, username, ip_address)
    if is_brute:
        attacks_detected.append({
            'type': 'Brute Force Attack',
            'confidence': brute_conf,
            'severity': 'high',
            'details': brute_details
        })
        log_malicious_activity(user_id, username, ip_address, 'brute_force', 
                              brute_details, brute_conf, 'high')
    
    # 6. Data Exfiltration Detection
    is_exfil, exfil_conf, exfil_details = detect_data_exfiltration(user_id, username)
    if is_exfil:
        attacks_detected.append({
            'type': 'Data Exfiltration',
            'confidence': exfil_conf,
            'severity': 'critical',
            'details': exfil_details
        })
        log_malicious_activity(user_id, username, ip_address, 'data_exfiltration', 
                              exfil_details, exfil_conf, 'critical')
    
    # 7. Privilege Escalation Detection
    is_priv, priv_conf, priv_details = detect_privilege_escalation(user_id, username, role, request_url)
    if is_priv:
        attacks_detected.append({
            'type': 'Privilege Escalation',
            'confidence': priv_conf,
            'severity': 'critical',
            'details': priv_details
        })
        log_malicious_activity(user_id, username, ip_address, 'privilege_escalation', 
                              priv_details, priv_conf, 'critical')
    
    # 8. Session Hijacking Detection
    if session_id:
        is_hijack, hijack_conf, hijack_details = detect_session_hijacking(session_id, user_id, ip_address, user_agent)
        if is_hijack:
            attacks_detected.append({
                'type': 'Session Hijacking',
                'confidence': hijack_conf,
                'severity': 'critical',
                'details': hijack_details
            })
            log_malicious_activity(user_id, username, ip_address, 'session_hijacking', 
                                  hijack_details, hijack_conf, 'critical')
    
    # 9. Rapid Requests (Bot Detection)
    is_rapid, rapid_conf, rapid_details = detect_rapid_requests(user_id, username)
    if is_rapid:
        attacks_detected.append({
            'type': 'Bot/Automated Attack',
            'confidence': rapid_conf,
            'severity': 'medium',
            'details': rapid_details
        })
        log_malicious_activity(user_id, username, ip_address, 'bot_attack', 
                              rapid_details, rapid_conf, 'medium')
    
    return attacks_detected

def get_malicious_activity_stats(hours=24):
    """Get malicious activity statistics"""
    query = """SELECT attack_type, COUNT(*) as count, AVG(confidence) as avg_confidence 
               FROM malicious_activity_logs 
               WHERE detected_at >= DATE_SUB(NOW(), INTERVAL %s HOUR) 
               GROUP BY attack_type"""
    
    results = db.fetch_all(query, (hours,))
    
    stats = {
        'total_attacks': sum(r['count'] for r in results),
        'attack_types': {r['attack_type']: r['count'] for r in results},
        'avg_confidence': {r['attack_type']: round(r['avg_confidence'], 2) for r in results}
    }
    
    return stats

def get_recent_attacks(hours=24, limit=50):
    """Get recent malicious activities"""
    query = """SELECT * FROM malicious_activity_logs 
               WHERE detected_at >= DATE_SUB(NOW(), INTERVAL %s HOUR) 
               ORDER BY detected_at DESC LIMIT %s"""
    
    return db.fetch_all(query, (hours, limit))

def get_top_attackers(hours=24, limit=10):
    """Get users with most malicious activities"""
    query = """SELECT username, ip_address, COUNT(*) as attack_count 
               FROM malicious_activity_logs 
               WHERE detected_at >= DATE_SUB(NOW(), INTERVAL %s HOUR) 
               GROUP BY username, ip_address 
               ORDER BY attack_count DESC LIMIT %s"""
    
    return db.fetch_all(query, (hours, limit))
