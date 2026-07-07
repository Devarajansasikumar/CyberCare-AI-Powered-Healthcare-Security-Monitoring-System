"""
CyberCare - Device Intelligence Module
Track devices, calculate trust scores, detect suspicious devices
"""

from backend.database import Database
from datetime import datetime, timedelta
import hashlib

db = Database()

def generate_device_fingerprint(user_agent, ip_address):
    """
    Generate unique device fingerprint
    """
    fingerprint_string = f"{user_agent}_{ip_address}"
    return hashlib.md5(fingerprint_string.encode()).hexdigest()

def parse_user_agent(user_agent):
    """
    Parse user agent string to extract browser, OS, device type
    """
    if not user_agent:
        return 'Unknown', 'Unknown', 'unknown'
    
    user_agent_lower = user_agent.lower()
    
    # Detect browser
    if 'chrome' in user_agent_lower:
        browser = 'Chrome'
    elif 'firefox' in user_agent_lower:
        browser = 'Firefox'
    elif 'safari' in user_agent_lower:
        browser = 'Safari'
    elif 'edge' in user_agent_lower:
        browser = 'Edge'
    elif 'opera' in user_agent_lower:
        browser = 'Opera'
    else:
        browser = 'Unknown'
    
    # Detect OS
    if 'windows' in user_agent_lower:
        os = 'Windows'
    elif 'mac' in user_agent_lower or 'darwin' in user_agent_lower:
        os = 'macOS'
    elif 'linux' in user_agent_lower:
        os = 'Linux'
    elif 'android' in user_agent_lower:
        os = 'Android'
    elif 'ios' in user_agent_lower or 'iphone' in user_agent_lower or 'ipad' in user_agent_lower:
        os = 'iOS'
    else:
        os = 'Unknown'
    
    # Detect device type
    if 'mobile' in user_agent_lower or 'android' in user_agent_lower or 'iphone' in user_agent_lower:
        device_type = 'mobile'
    elif 'tablet' in user_agent_lower or 'ipad' in user_agent_lower:
        device_type = 'tablet'
    else:
        device_type = 'desktop'
    
    return browser, os, device_type

def calculate_device_trust_score(user_id, device_fingerprint):
    """
    Calculate trust score for a device (0-100)
    Factors: login count, age, suspicious activity
    """
    
    trust_score = 50.0  # Base score
    
    # Get device info
    query = """
        SELECT login_count, suspicious_activity_count, first_seen, last_seen
        FROM device_tracking
        WHERE user_id = %s AND device_fingerprint = %s
    """
    result = db.fetch_one(query, (user_id, device_fingerprint))
    
    if not result:
        return 50.0  # New device gets neutral score
    
    login_count = result['login_count'] or 0
    suspicious_count = result['suspicious_activity_count'] or 0
    first_seen = result['first_seen']
    
    # Factor 1: Login count (more logins = more trust) +30 max
    if login_count >= 50:
        trust_score += 30
    elif login_count >= 20:
        trust_score += 20
    elif login_count >= 10:
        trust_score += 10
    elif login_count >= 5:
        trust_score += 5
    
    # Factor 2: Device age (older = more trust) +20 max
    if first_seen:
        days_old = (datetime.now() - first_seen).days
        if days_old >= 90:
            trust_score += 20
        elif days_old >= 30:
            trust_score += 15
        elif days_old >= 7:
            trust_score += 10
        elif days_old >= 1:
            trust_score += 5
    
    # Factor 3: Suspicious activity (reduces trust) -50 max
    if suspicious_count >= 10:
        trust_score -= 50
    elif suspicious_count >= 5:
        trust_score -= 30
    elif suspicious_count >= 3:
        trust_score -= 20
    elif suspicious_count >= 1:
        trust_score -= 10
    
    return max(0, min(100, trust_score))

def track_device(user_id, username, user_agent, ip_address):
    """
    Track device login and update trust score
    """
    
    try:
        # Generate fingerprint
        fingerprint = generate_device_fingerprint(user_agent, ip_address)
        
        # Parse user agent
        browser, os, device_type = parse_user_agent(user_agent)
        
        # Check if device exists
        query = """
            SELECT id, login_count, suspicious_activity_count 
            FROM device_tracking
            WHERE user_id = %s AND device_fingerprint = %s
        """
        existing = db.fetch_one(query, (user_id, fingerprint))
        
        if existing:
            # Update existing device
            new_login_count = existing['login_count'] + 1
            trust_score = calculate_device_trust_score(user_id, fingerprint)
            
            update_query = """
                UPDATE device_tracking
                SET login_count = %s, trust_score = %s, last_seen = NOW()
                WHERE id = %s
            """
            db.execute_query(update_query, (new_login_count, trust_score, existing['id']))
            
        else:
            # Insert new device
            trust_score = 50.0  # New device starts with neutral score
            
            insert_query = """
                INSERT INTO device_tracking
                (user_id, username, device_fingerprint, browser, os, device_type,
                 ip_address, trust_score, login_count)
                VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s)
            """
            db.execute_query(insert_query, (
                user_id, username, fingerprint, browser, os, device_type,
                ip_address, trust_score, 1
            ))
            
            # Create notification for new device
            notif_query = """
                INSERT INTO security_notifications
                (user_id, username, notification_type, title, message, severity, category)
                VALUES (%s, %s, %s, %s, %s, %s, %s)
            """
            title = "New Device Login Detected"
            message = f"Login from new {device_type} device: {browser} on {os}. IP: {ip_address}"
            db.execute_query(notif_query, (
                user_id, username, 'info', title, message, 'medium', 'login'
            ))
        
        return {
            'fingerprint': fingerprint,
            'browser': browser,
            'os': os,
            'device_type': device_type,
            'trust_score': trust_score
        }
        
    except Exception as e:
        print(f"Device tracking error: {e}")
        return None

def mark_device_suspicious(user_id, device_fingerprint, reason=''):
    """
    Mark a device as suspicious and reduce trust score
    """
    
    try:
        query = """
            UPDATE device_tracking
            SET suspicious_activity_count = suspicious_activity_count + 1,
                status = 'suspicious',
                notes = CONCAT(COALESCE(notes, ''), '\n', %s)
            WHERE user_id = %s AND device_fingerprint = %s
        """
        db.execute_query(query, (f"[{datetime.now()}] {reason}", user_id, device_fingerprint))
        
        # Recalculate trust score
        new_trust = calculate_device_trust_score(user_id, device_fingerprint)
        
        update_trust = """
            UPDATE device_tracking
            SET trust_score = %s
            WHERE user_id = %s AND device_fingerprint = %s
        """
        db.execute_query(update_trust, (new_trust, user_id, device_fingerprint))
        
        return True
        
    except Exception as e:
        print(f"Error marking device suspicious: {e}")
        return False

def block_device(user_id, device_fingerprint, reason=''):
    """
    Block a device from accessing the system
    """
    
    try:
        query = """
            UPDATE device_tracking
            SET status = 'blocked',
                trust_score = 0,
                notes = CONCAT(COALESCE(notes, ''), '\n', %s)
            WHERE user_id = %s AND device_fingerprint = %s
        """
        db.execute_query(query, (f"[{datetime.now()}] BLOCKED: {reason}", user_id, device_fingerprint))
        return True
        
    except Exception as e:
        print(f"Error blocking device: {e}")
        return False

def is_device_trusted(user_id, device_fingerprint):
    """
    Check if device is trusted (trust score >= 70)
    """
    
    query = """
        SELECT trust_score, status FROM device_tracking
        WHERE user_id = %s AND device_fingerprint = %s
    """
    result = db.fetch_one(query, (user_id, device_fingerprint))
    
    if not result:
        return False  # Unknown device
    
    if result['status'] == 'blocked':
        return False
    
    return result['trust_score'] >= 70

def get_user_devices(user_id):
    """
    Get all devices for a user
    """
    query = """
        SELECT * FROM device_tracking
        WHERE user_id = %s
        ORDER BY last_seen DESC
    """
    return db.fetch_all(query, (user_id,))

def get_suspicious_devices(limit=20):
    """
    Get devices marked as suspicious
    """
    query = """
        SELECT * FROM device_tracking
        WHERE status = 'suspicious'
        AND last_seen >= DATE_SUB(NOW(), INTERVAL 7 DAY)
        ORDER BY suspicious_activity_count DESC, last_seen DESC
        LIMIT %s
    """
    return db.fetch_all(query, (limit,))

def detect_multi_location_login(user_id, current_ip):
    """
    Detect if user is logging in from multiple locations rapidly
    """
    
    query = """
        SELECT ip_address, timestamp FROM login_logs
        WHERE user_id = %s
        AND timestamp >= DATE_SUB(NOW(), INTERVAL 1 HOUR)
        AND status = 'success'
        ORDER BY timestamp DESC
        LIMIT 5
    """
    recent_logins = db.fetch_all(query, (user_id,))
    
    if len(recent_logins) >= 2:
        unique_ips = set(login['ip_address'] for login in recent_logins)
        if len(unique_ips) >= 3:
            return True, {
                'unique_ips': len(unique_ips),
                'logins': len(recent_logins),
                'time_window': '1 hour'
            }
    
    return False, {}

def detect_rapid_device_switching(user_id):
    """
    Detect if user is switching devices rapidly
    """
    
    query = """
        SELECT DISTINCT device_fingerprint FROM device_tracking
        WHERE user_id = %s
        AND last_seen >= DATE_SUB(NOW(), INTERVAL 1 HOUR)
    """
    recent_devices = db.fetch_all(query, (user_id,))
    
    if len(recent_devices) >= 3:
        return True, {
            'device_count': len(recent_devices),
            'time_window': '1 hour'
        }
    
    return False, {}

def get_device_statistics():
    """
    Get device statistics for dashboard
    """
    stats = {}
    
    # Total devices
    query = "SELECT COUNT(*) as count FROM device_tracking"
    result = db.fetch_one(query)
    stats['total_devices'] = result['count'] if result else 0
    
    # Trusted devices
    query = "SELECT COUNT(*) as count FROM device_tracking WHERE is_trusted = TRUE"
    result = db.fetch_one(query)
    stats['trusted_devices'] = result['count'] if result else 0
    
    # Suspicious devices
    query = "SELECT COUNT(*) as count FROM device_tracking WHERE status = 'suspicious'"
    result = db.fetch_one(query)
    stats['suspicious_devices'] = result['count'] if result else 0
    
    # Blocked devices
    query = "SELECT COUNT(*) as count FROM device_tracking WHERE status = 'blocked'"
    result = db.fetch_one(query)
    stats['blocked_devices'] = result['count'] if result else 0
    
    # Active devices (last 24h)
    query = "SELECT COUNT(*) as count FROM device_tracking WHERE last_seen >= DATE_SUB(NOW(), INTERVAL 24 HOUR)"
    result = db.fetch_one(query)
    stats['active_devices_24h'] = result['count'] if result else 0
    
    return stats

if __name__ == '__main__':
    print("Device Intelligence Module - Ready")
