"""
CyberCare - Intrusion Detection System (IDS)
Detect and classify cyber attacks using pattern matching and ML logic
"""

from backend.database import Database
from datetime import datetime, timedelta
import re

db = Database()

# Attack pattern signatures
SQL_INJECTION_PATTERNS = [
    r"(\bOR\b|\bAND\b)\s+['\"]?\d+['\"]?\s*=\s*['\"]?\d+['\"]?",
    r"UNION\s+SELECT",
    r"DROP\s+TABLE",
    r"INSERT\s+INTO",
    r"DELETE\s+FROM",
    r"UPDATE\s+.*\s+SET",
    r"--\s*$",
    r";\s*DROP",
    r"'\s*OR\s*'1'\s*=\s*'1",
    r"admin'\s*--",
    r"'\s*OR\s*1=1",
    r"EXEC\s*\(",
    r"EXECUTE\s*\(",
]

XSS_PATTERNS = [
    r"<script[^>]*>.*?</script>",
    r"javascript:",
    r"onerror\s*=",
    r"onload\s*=",
    r"onclick\s*=",
    r"<iframe",
    r"<embed",
    r"<object",
    r"alert\s*\(",
    r"document\.cookie",
    r"document\.write",
]

def detect_sql_injection(payload):
    """
    Detect SQL injection attempts in payload
    Returns: (is_attack, confidence, matched_patterns)
    """
    
    if not payload:
        return False, 0.0, []
    
    payload_lower = payload.lower()
    matched_patterns = []
    
    for pattern in SQL_INJECTION_PATTERNS:
        if re.search(pattern, payload_lower, re.IGNORECASE):
            matched_patterns.append(pattern)
    
    if matched_patterns:
        # Confidence based on number of patterns matched
        confidence = min(100, 40 + (len(matched_patterns) * 15))
        return True, confidence, matched_patterns
    
    return False, 0.0, []

def detect_xss_attack(payload):
    """
    Detect XSS (Cross-Site Scripting) attempts
    Returns: (is_attack, confidence, matched_patterns)
    """
    
    if not payload:
        return False, 0.0, []
    
    payload_lower = payload.lower()
    matched_patterns = []
    
    for pattern in XSS_PATTERNS:
        if re.search(pattern, payload_lower, re.IGNORECASE):
            matched_patterns.append(pattern)
    
    if matched_patterns:
        confidence = min(100, 50 + (len(matched_patterns) * 12))
        return True, confidence, matched_patterns
    
    return False, 0.0, []

def detect_brute_force(user_id, username, ip_address):
    """
    Detect brute force login attempts
    Returns: (is_attack, confidence, details)
    """
    
    # Check failed login attempts in last 10 minutes
    query = """
        SELECT COUNT(*) as count FROM login_logs 
        WHERE username = %s AND status = 'failed' 
        AND timestamp >= DATE_SUB(NOW(), INTERVAL 10 MINUTE)
    """
    result = db.fetch_one(query, (username,))
    failed_count = result['count'] if result else 0
    
    # Check from same IP
    query_ip = """
        SELECT COUNT(*) as count FROM login_logs 
        WHERE ip_address = %s AND status = 'failed' 
        AND timestamp >= DATE_SUB(NOW(), INTERVAL 10 MINUTE)
    """
    result_ip = db.fetch_one(query_ip, (ip_address,))
    ip_failed_count = result_ip['count'] if result_ip else 0
    
    # Brute force detection logic
    if failed_count >= 5 or ip_failed_count >= 10:
        confidence = min(100, 60 + (failed_count * 5))
        details = {
            'failed_attempts': failed_count,
            'ip_failed_attempts': ip_failed_count,
            'time_window': '10 minutes'
        }
        return True, confidence, details
    
    return False, 0.0, {}

def detect_unauthorized_access(user_id, username, role, resource):
    """
    Detect unauthorized access attempts
    Returns: (is_attack, confidence, details)
    """
    
    # Define role-based access rules
    unauthorized = False
    confidence = 0.0
    details = {}
    
    # Patient trying to access admin/doctor resources
    if role == 'patient':
        if any(keyword in resource.lower() for keyword in ['admin', 'manage', 'security', 'all_']):
            unauthorized = True
            confidence = 85.0
            details = {'reason': 'Patient accessing admin/doctor resources'}
    
    # Doctor trying to access admin resources
    elif role == 'doctor':
        if any(keyword in resource.lower() for keyword in ['admin/manage', 'admin/security']):
            unauthorized = True
            confidence = 75.0
            details = {'reason': 'Doctor accessing admin-only resources'}
    
    # Check for suspicious file access patterns
    if 'download' in resource.lower():
        query = """
            SELECT COUNT(*) as count FROM file_logs 
            WHERE user_id = %s AND action = 'download' 
            AND timestamp >= DATE_SUB(NOW(), INTERVAL 5 MINUTE)
        """
        result = db.fetch_one(query, (user_id,))
        recent_downloads = result['count'] if result else 0
        
        if recent_downloads >= 10:
            unauthorized = True
            confidence = max(confidence, 80.0)
            details['reason'] = details.get('reason', '') + f' Rapid downloads: {recent_downloads} in 5 min'
    
    return unauthorized, confidence, details

def detect_session_hijacking(session_id, user_id, current_ip, current_device):
    """
    Detect potential session hijacking
    Returns: (is_attack, confidence, details)
    """
    
    # Get original session info
    query = """
        SELECT ip_address, device FROM sessions 
        WHERE session_id = %s AND user_id = %s
    """
    result = db.fetch_one(query, (session_id, user_id))
    
    if not result:
        return False, 0.0, {}
    
    original_ip = result['ip_address']
    original_device = result['device']
    
    is_hijacking = False
    confidence = 0.0
    details = {}
    
    # Check IP change
    if original_ip != current_ip:
        is_hijacking = True
        confidence += 50.0
        details['ip_changed'] = True
        details['original_ip'] = original_ip
        details['current_ip'] = current_ip
    
    # Check device change
    if original_device != current_device:
        is_hijacking = True
        confidence += 40.0
        details['device_changed'] = True
    
    return is_hijacking, min(100, confidence), details

def detect_data_exfiltration(user_id, username):
    """
    Detect potential data exfiltration attempts
    Returns: (is_attack, confidence, details)
    """
    
    # Check excessive downloads in short time
    query = """
        SELECT COUNT(*) as count FROM file_logs 
        WHERE user_id = %s AND action = 'download' 
        AND timestamp >= DATE_SUB(NOW(), INTERVAL 1 HOUR)
    """
    result = db.fetch_one(query, (user_id,))
    downloads = result['count'] if result else 0
    
    # Check sensitive file access
    query_sensitive = """
        SELECT COUNT(*) as count FROM file_logs 
        WHERE user_id = %s 
        AND timestamp >= DATE_SUB(NOW(), INTERVAL 1 HOUR)
        AND (file_name LIKE '%patient_records%' 
             OR file_name LIKE '%financial%' 
             OR file_name LIKE '%confidential%')
    """
    result_sensitive = db.fetch_one(query_sensitive, (user_id,))
    sensitive_downloads = result_sensitive['count'] if result_sensitive else 0
    
    if downloads >= 20 or sensitive_downloads >= 5:
        confidence = min(100, 50 + (downloads * 2) + (sensitive_downloads * 5))
        details = {
            'total_downloads': downloads,
            'sensitive_downloads': sensitive_downloads,
            'time_window': '1 hour'
        }
        return True, confidence, details
    
    return False, 0.0, {}

def classify_attack_severity(attack_type, confidence):
    """
    Classify attack severity based on type and confidence
    Returns: low, medium, high, critical
    """
    
    # Critical attacks
    if attack_type in ['sql_injection', 'session_hijacking', 'data_exfiltration']:
        if confidence >= 80:
            return 'critical'
        elif confidence >= 60:
            return 'high'
        else:
            return 'medium'
    
    # High-risk attacks
    elif attack_type in ['xss', 'unauthorized_access']:
        if confidence >= 80:
            return 'high'
        elif confidence >= 60:
            return 'medium'
        else:
            return 'low'
    
    # Medium-risk attacks
    elif attack_type == 'brute_force':
        if confidence >= 80:
            return 'high'
        elif confidence >= 60:
            return 'medium'
        else:
            return 'low'
    
    return 'medium'

def log_attack(user_id, username, ip_address, attack_type, payload, confidence, 
               severity, detection_method='rule_based', request_url='', user_agent=''):
    """
    Log detected attack to database
    """
    
    try:
        query = """
            INSERT INTO attack_logs 
            (user_id, username, ip_address, attack_type, attack_vector, payload,
             confidence_score, severity, status, detection_method, request_url, user_agent)
            VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s)
        """
        
        attack_vector = f"{attack_type}_detection"
        status = 'blocked' if severity in ['critical', 'high'] else 'detected'
        
        db.execute_query(query, (
            user_id, username, ip_address, attack_type, attack_vector,
            str(payload)[:500], confidence, severity, status, detection_method,
            request_url, user_agent
        ))
        
        # Create alert
        alert_query = """
            INSERT INTO alerts (user_id, username, alert_type, severity, description)
            VALUES (%s, %s, %s, %s, %s)
        """
        description = f"IDS detected {attack_type.replace('_', ' ').title()} attack. " \
                     f"Confidence: {confidence}%. Status: {status.upper()}."
        db.execute_query(alert_query, (user_id, username, 'suspicious_login', severity, description))
        
        # Create notification for critical/high severity
        if severity in ['critical', 'high']:
            notif_query = """
                INSERT INTO security_notifications
                (user_id, username, notification_type, title, message, severity, category, action_required)
                VALUES (%s, %s, %s, %s, %s, %s, %s, %s)
            """
            title = f"{severity.upper()}: {attack_type.replace('_', ' ').title()} Detected"
            message = f"Attack detected from {ip_address}. Confidence: {confidence}%. Immediate action required."
            db.execute_query(notif_query, (
                user_id, username, 'critical', title, message, severity, 'attack', True
            ))
        
        return True
        
    except Exception as e:
        print(f"Error logging attack: {e}")
        return False

def analyze_request(user_id, username, role, ip_address, request_data, 
                   request_url='', user_agent='', session_id=''):
    """
    Main IDS function - analyze request for attacks
    Returns: List of detected attacks
    """
    
    detected_attacks = []
    
    # 1. Check for SQL Injection
    if request_data:
        is_sqli, confidence, patterns = detect_sql_injection(str(request_data))
        if is_sqli:
            severity = classify_attack_severity('sql_injection', confidence)
            log_attack(user_id, username, ip_address, 'sql_injection', 
                      request_data, confidence, severity, 'rule_based', request_url, user_agent)
            detected_attacks.append({
                'type': 'sql_injection',
                'confidence': confidence,
                'severity': severity,
                'patterns': len(patterns)
            })
    
    # 2. Check for XSS
    if request_data:
        is_xss, confidence, patterns = detect_xss_attack(str(request_data))
        if is_xss:
            severity = classify_attack_severity('xss', confidence)
            log_attack(user_id, username, ip_address, 'xss', 
                      request_data, confidence, severity, 'rule_based', request_url, user_agent)
            detected_attacks.append({
                'type': 'xss',
                'confidence': confidence,
                'severity': severity,
                'patterns': len(patterns)
            })
    
    # 3. Check for Brute Force
    is_brute, confidence, details = detect_brute_force(user_id, username, ip_address)
    if is_brute:
        severity = classify_attack_severity('brute_force', confidence)
        log_attack(user_id, username, ip_address, 'brute_force', 
                  str(details), confidence, severity, 'rule_based', request_url, user_agent)
        detected_attacks.append({
            'type': 'brute_force',
            'confidence': confidence,
            'severity': severity,
            'details': details
        })
    
    # 4. Check for Unauthorized Access
    if request_url:
        is_unauth, confidence, details = detect_unauthorized_access(user_id, username, role, request_url)
        if is_unauth:
            severity = classify_attack_severity('unauthorized_access', confidence)
            log_attack(user_id, username, ip_address, 'unauthorized_access', 
                      str(details), confidence, severity, 'rule_based', request_url, user_agent)
            detected_attacks.append({
                'type': 'unauthorized_access',
                'confidence': confidence,
                'severity': severity,
                'details': details
            })
    
    # 5. Check for Session Hijacking
    if session_id:
        is_hijack, confidence, details = detect_session_hijacking(session_id, user_id, ip_address, user_agent)
        if is_hijack:
            severity = classify_attack_severity('session_hijacking', confidence)
            log_attack(user_id, username, ip_address, 'session_hijacking', 
                      str(details), confidence, severity, 'hybrid', request_url, user_agent)
            detected_attacks.append({
                'type': 'session_hijacking',
                'confidence': confidence,
                'severity': severity,
                'details': details
            })
    
    # 6. Check for Data Exfiltration
    is_exfil, confidence, details = detect_data_exfiltration(user_id, username)
    if is_exfil:
        severity = classify_attack_severity('data_exfiltration', confidence)
        log_attack(user_id, username, ip_address, 'data_exfiltration', 
                  str(details), confidence, severity, 'ml_model', request_url, user_agent)
        detected_attacks.append({
            'type': 'data_exfiltration',
            'confidence': confidence,
            'severity': severity,
            'details': details
        })
    
    return detected_attacks

def get_recent_attacks(hours=24, limit=50):
    """Get recent attack logs"""
    query = """
        SELECT * FROM attack_logs
        WHERE detected_at >= DATE_SUB(NOW(), INTERVAL %s HOUR)
        ORDER BY detected_at DESC
        LIMIT %s
    """
    return db.fetch_all(query, (hours, limit))

def get_attack_statistics(hours=24):
    """Get attack statistics for dashboard"""
    query = """
        SELECT 
            attack_type,
            COUNT(*) as count,
            AVG(confidence_score) as avg_confidence,
            MAX(severity) as max_severity
        FROM attack_logs
        WHERE detected_at >= DATE_SUB(NOW(), INTERVAL %s HOUR)
        GROUP BY attack_type
        ORDER BY count DESC
    """
    return db.fetch_all(query, (hours,))

def get_top_attackers(limit=10):
    """Get IP addresses with most attacks"""
    query = """
        SELECT 
            ip_address,
            COUNT(*) as attack_count,
            GROUP_CONCAT(DISTINCT attack_type) as attack_types
        FROM attack_logs
        WHERE detected_at >= DATE_SUB(NOW(), INTERVAL 24 HOUR)
        GROUP BY ip_address
        ORDER BY attack_count DESC
        LIMIT %s
    """
    return db.fetch_all(query, (limit,))

if __name__ == '__main__':
    print("Intrusion Detection System - Ready")
