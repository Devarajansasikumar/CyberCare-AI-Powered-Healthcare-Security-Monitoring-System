from backend.database import Database
from backend.ml_model import detect_anomaly
from datetime import datetime, timedelta

db = Database()

def create_alert(user_id, username, alert_type, severity, description):
    """Create security alert"""
    query = """
        INSERT INTO alerts (user_id, username, alert_type, severity, description)
        VALUES (%s, %s, %s, %s, %s)
    """
    # Trim username to remove trailing spaces
    username = username.strip() if username else username
    db.execute_query(query, (user_id, username, alert_type, severity, description))

def detect_suspicious_login(user_id, username, ip_address, device):
    """Detect suspicious login patterns"""
    alerts = []
    timestamp = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    
    # Check failed login attempts (last 10 minutes)
    query = """
        SELECT COUNT(*) as count FROM login_logs 
        WHERE username = %s AND status = 'failed' 
        AND timestamp >= DATE_SUB(NOW(), INTERVAL 10 MINUTE)
    """
    failed_count = db.fetch_one(query, (username,))['count']
    
    if failed_count >= 3:
        description = f'[{timestamp}] Multiple failed login attempts detected: {failed_count} attempts in the last 10 minutes from IP {ip_address}. Possible brute force attack.'
        create_alert(user_id, username, 'suspicious_login', 'high', description)
        alerts.append('Multiple failed login attempts detected')
    
    # Check unusual login time (between 11 PM and 5 AM)
    current_hour = datetime.now().hour
    if current_hour >= 23 or current_hour <= 5:
        description = f'[{timestamp}] Login detected during unusual hours: {datetime.now().strftime("%H:%M")}. User typically does not access system during this time.'
        create_alert(user_id, username, 'suspicious_login', 'medium', description)
        alerts.append('Unusual login time detected')
    
    # Check new device
    query = """
        SELECT COUNT(*) as count FROM login_logs 
        WHERE user_id = %s AND device = %s AND status = 'success'
    """
    device_count = db.fetch_one(query, (user_id, device))['count']
    
    if device_count == 1:  # First time login from this device
        description = f'[{timestamp}] First-time login from new device detected. Device: {device[:100]}. IP: {ip_address}'
        create_alert(user_id, username, 'suspicious_login', 'medium', description)
        alerts.append('New device detected')
    
    return alerts

def detect_file_access_violation(user_id, username, role, file_name, action):
    """Detect unauthorized file access"""
    alerts = []
    timestamp = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    
    # Check download rate (last 10 minutes) - ENHANCED
    if action == 'download':
        query = """
            SELECT COUNT(*) as count FROM file_logs 
            WHERE user_id = %s AND action = 'download' 
            AND timestamp >= DATE_SUB(NOW(), INTERVAL 10 MINUTE)
        """
        download_count = db.fetch_one(query, (user_id,))['count']
        
        # Alert if more than 5 downloads in 10 minutes
        if download_count >= 5:
            description = f'[{timestamp}] Excessive file download activity detected: {download_count} files downloaded in 10 minutes. Possible data exfiltration attempt by user {username}.'
            create_alert(user_id, username, 'file_access', 'high', description)
            alerts.append('High download rate detected')
        
        # Check for same file downloaded multiple times
        query_duplicate = """
            SELECT file_name, COUNT(*) as count FROM file_logs 
            WHERE user_id = %s AND action = 'download' AND file_name = %s
            AND timestamp >= DATE_SUB(NOW(), INTERVAL 1 HOUR)
            GROUP BY file_name
        """
        duplicate = db.fetch_one(query_duplicate, (user_id, file_name))
        
        if duplicate and duplicate['count'] >= 3:
            description = f'[{timestamp}] Same file downloaded multiple times: "{file_name}" downloaded {duplicate["count"]} times in 1 hour. Suspicious behavior detected.'
            create_alert(user_id, username, 'file_access', 'medium', description)
            alerts.append('Duplicate file downloads detected')
    
    # Check sensitive file access
    sensitive_files = ['patient_records', 'financial_data', 'admin_config']
    if any(sf in file_name.lower() for sf in sensitive_files):
        if role == 'patient':
            description = f'[{timestamp}] Unauthorized access attempt to sensitive file: {file_name}. User role "{role}" does not have permission to access this resource.'
            create_alert(user_id, username, 'file_access', 'critical', description)
            alerts.append('Unauthorized sensitive file access')
    
    return alerts

def detect_behavior_anomaly(user_id, username):
    """Detect abnormal user behavior using ML"""
    try:
        result = detect_anomaly(user_id)
        timestamp = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        
        if result.get('is_anomaly'):
            features = result.get('features', {})
            description = f"[{timestamp}] Machine learning model detected abnormal behavior pattern. " \
                         f"Login frequency: {features.get('login_frequency')}, " \
                         f"Failed attempts: {features.get('failed_attempts')}, " \
                         f"Downloads: {features.get('downloads')}, " \
                         f"Actions: {features.get('actions')}, " \
                         f"Anomaly score: {result.get('anomaly_score', 0):.3f}"
            
            create_alert(user_id, username, 'behavior_anomaly', 'high', description)
            return ['Abnormal behavior pattern detected by ML model']
        
        return []
    except Exception as e:
        print(f"Behavior anomaly detection error: {e}")
        return []

def detect_data_tampering(user_id, username, table_name, field_name):
    """Detect suspicious data modifications"""
    alerts = []
    timestamp = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    
    # Check modification frequency (last 10 minutes)
    query = """
        SELECT COUNT(*) as count FROM data_modifications 
        WHERE user_id = %s AND timestamp >= DATE_SUB(NOW(), INTERVAL 10 MINUTE)
    """
    mod_count = db.fetch_one(query, (user_id,))['count']
    
    if mod_count >= 20:
        description = f'[{timestamp}] Excessive data modification activity detected: {mod_count} changes in 10 minutes. Possible data tampering or automated attack.'
        create_alert(user_id, username, 'data_tampering', 'critical', description)
        alerts.append('Excessive data modifications detected')
    
    # Check sensitive field modifications
    sensitive_fields = ['password', 'role', 'salary', 'diagnosis']
    if field_name.lower() in sensitive_fields:
        description = f'[{timestamp}] Modification to sensitive field detected: "{field_name}" in table "{table_name}". This action requires additional verification.'
        create_alert(user_id, username, 'data_tampering', 'high', description)
        alerts.append('Sensitive field modification detected')
    
    return alerts

def detect_session_hijacking(session_id, user_id, username, current_ip, current_device):
    """Detect potential session hijacking"""
    alerts = []
    timestamp = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    
    # Get original session info
    query = "SELECT ip_address, device FROM sessions WHERE session_id = %s"
    session_info = db.fetch_one(query, (session_id,))
    
    if session_info:
        original_ip = session_info['ip_address']
        original_device = session_info['device']
        
        # Check IP change
        if original_ip != current_ip:
            description = f'[{timestamp}] Session hijacking detected: IP address changed from {original_ip} to {current_ip}. Session may be compromised.'
            create_alert(user_id, username, 'session_hijacking', 'critical', description)
            alerts.append('Session IP address changed')
        
        # Check device change
        if original_device != current_device:
            description = f'[{timestamp}] Session hijacking detected: Device fingerprint changed. Original: {original_device[:100]}, Current: {current_device[:100]}'
            create_alert(user_id, username, 'session_hijacking', 'critical', description)
            alerts.append('Session device changed')
    
    return alerts

def get_all_alerts(limit=50):
    """Get recent security alerts"""
    query = """
        SELECT * FROM alerts 
        WHERE is_resolved = FALSE 
        ORDER BY timestamp DESC 
        LIMIT %s
    """
    return db.fetch_all(query, (limit,))

def get_suspicious_users():
    """Get users with recent alerts"""
    query = """
        SELECT username, COUNT(*) as alert_count, MAX(severity) as max_severity
        FROM alerts 
        WHERE timestamp >= DATE_SUB(NOW(), INTERVAL 24 HOUR) AND is_resolved = FALSE
        GROUP BY username 
        ORDER BY alert_count DESC
        LIMIT 10
    """
    return db.fetch_all(query)

def get_active_sessions():
    """Get all active sessions"""
    query = """
        SELECT * FROM sessions 
        WHERE is_active = TRUE 
        ORDER BY last_activity DESC
    """
    return db.fetch_all(query)

def force_logout_session(session_id):
    """Force logout a suspicious session"""
    query = "UPDATE sessions SET is_active = FALSE WHERE session_id = %s"
    db.execute_query(query, (session_id,))
