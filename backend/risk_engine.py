"""
CyberCare - Risk Scoring Engine
Calculate user risk scores based on multiple security factors
"""

from backend.database import Database
from datetime import datetime, timedelta
import math

db = Database()

def calculate_login_risk(user_id):
    """
    Calculate risk score based on login patterns (0-100)
    Factors: failed attempts, unusual times, frequency
    """
    
    risk_score = 0.0
    
    # Failed login attempts (last 24h) - Max 40 points
    query = """
        SELECT COUNT(*) as count FROM login_logs 
        WHERE user_id = %s AND status = 'failed' 
        AND timestamp >= DATE_SUB(NOW(), INTERVAL 24 HOUR)
    """
    result = db.fetch_one(query, (user_id,))
    failed_attempts = result['count'] if result else 0
    
    if failed_attempts >= 10:
        risk_score += 40
    elif failed_attempts >= 5:
        risk_score += 30
    elif failed_attempts >= 3:
        risk_score += 20
    elif failed_attempts >= 1:
        risk_score += 10
    
    # Unusual time logins (11 PM - 5 AM) - Max 30 points
    query = """
        SELECT COUNT(*) as count FROM login_logs 
        WHERE user_id = %s 
        AND timestamp >= DATE_SUB(NOW(), INTERVAL 24 HOUR)
        AND (HOUR(timestamp) >= 23 OR HOUR(timestamp) <= 5)
    """
    result = db.fetch_one(query, (user_id,))
    unusual_logins = result['count'] if result else 0
    
    if unusual_logins >= 5:
        risk_score += 30
    elif unusual_logins >= 3:
        risk_score += 20
    elif unusual_logins >= 1:
        risk_score += 10
    
    # Login frequency (excessive logins) - Max 30 points
    query = """
        SELECT COUNT(*) as count FROM login_logs 
        WHERE user_id = %s 
        AND timestamp >= DATE_SUB(NOW(), INTERVAL 24 HOUR)
    """
    result = db.fetch_one(query, (user_id,))
    login_count = result['count'] if result else 0
    
    if login_count >= 20:
        risk_score += 30
    elif login_count >= 15:
        risk_score += 20
    elif login_count >= 10:
        risk_score += 10
    
    return min(100, risk_score)

def calculate_behavior_risk(user_id):
    """
    Calculate risk score based on user behavior (0-100)
    Factors: actions, downloads, data modifications
    """
    
    risk_score = 0.0
    
    # Excessive downloads (last 24h) - Max 40 points
    query = """
        SELECT COUNT(*) as count FROM file_logs 
        WHERE user_id = %s AND action = 'download' 
        AND timestamp >= DATE_SUB(NOW(), INTERVAL 24 HOUR)
    """
    result = db.fetch_one(query, (user_id,))
    downloads = result['count'] if result else 0
    
    if downloads >= 25:
        risk_score += 40
    elif downloads >= 15:
        risk_score += 30
    elif downloads >= 10:
        risk_score += 20
    elif downloads >= 5:
        risk_score += 10
    
    # Excessive actions (last 24h) - Max 30 points
    query = """
        SELECT COUNT(*) as count FROM behavior_logs 
        WHERE user_id = %s 
        AND timestamp >= DATE_SUB(NOW(), INTERVAL 24 HOUR)
    """
    result = db.fetch_one(query, (user_id,))
    actions = result['count'] if result else 0
    
    if actions >= 60:
        risk_score += 30
    elif actions >= 45:
        risk_score += 20
    elif actions >= 30:
        risk_score += 10
    
    # Data modifications (last 24h) - Max 30 points
    query = """
        SELECT COUNT(*) as count FROM data_modifications 
        WHERE user_id = %s 
        AND timestamp >= DATE_SUB(NOW(), INTERVAL 24 HOUR)
    """
    result = db.fetch_one(query, (user_id,))
    modifications = result['count'] if result else 0
    
    if modifications >= 20:
        risk_score += 30
    elif modifications >= 15:
        risk_score += 20
    elif modifications >= 10:
        risk_score += 10
    
    return min(100, risk_score)

def calculate_access_risk(user_id):
    """
    Calculate risk score based on access patterns (0-100)
    Factors: sensitive files, unauthorized access attempts
    """
    
    risk_score = 0.0
    
    # Sensitive file access (last 24h) - Max 50 points
    query = """
        SELECT COUNT(*) as count FROM file_logs 
        WHERE user_id = %s 
        AND timestamp >= DATE_SUB(NOW(), INTERVAL 24 HOUR)
        AND (file_name LIKE '%patient_records%' 
             OR file_name LIKE '%financial%' 
             OR file_name LIKE '%admin%'
             OR file_name LIKE '%sensitive%')
    """
    result = db.fetch_one(query, (user_id,))
    sensitive_access = result['count'] if result else 0
    
    if sensitive_access >= 10:
        risk_score += 50
    elif sensitive_access >= 5:
        risk_score += 35
    elif sensitive_access >= 3:
        risk_score += 20
    elif sensitive_access >= 1:
        risk_score += 10
    
    # Security alerts (last 24h) - Max 50 points
    query = """
        SELECT COUNT(*) as count FROM alerts 
        WHERE user_id = %s 
        AND timestamp >= DATE_SUB(NOW(), INTERVAL 24 HOUR)
    """
    result = db.fetch_one(query, (user_id,))
    alert_count = result['count'] if result else 0
    
    if alert_count >= 20:
        risk_score += 50
    elif alert_count >= 10:
        risk_score += 35
    elif alert_count >= 5:
        risk_score += 20
    elif alert_count >= 1:
        risk_score += 10
    
    return min(100, risk_score)

def calculate_device_risk(user_id):
    """
    Calculate risk score based on device/IP patterns (0-100)
    Factors: IP changes, device changes, new devices
    """
    
    risk_score = 0.0
    
    # IP address changes (last 7 days) - Max 50 points
    query = """
        SELECT COUNT(DISTINCT ip_address) as count FROM login_logs 
        WHERE user_id = %s 
        AND timestamp >= DATE_SUB(NOW(), INTERVAL 7 DAY)
    """
    result = db.fetch_one(query, (user_id,))
    ip_changes = result['count'] if result else 0
    
    if ip_changes >= 5:
        risk_score += 50
    elif ip_changes >= 3:
        risk_score += 30
    elif ip_changes >= 2:
        risk_score += 15
    
    # Device changes (last 7 days) - Max 50 points
    query = """
        SELECT COUNT(DISTINCT device) as count FROM login_logs 
        WHERE user_id = %s 
        AND timestamp >= DATE_SUB(NOW(), INTERVAL 7 DAY)
    """
    result = db.fetch_one(query, (user_id,))
    device_changes = result['count'] if result else 0
    
    if device_changes >= 5:
        risk_score += 50
    elif device_changes >= 3:
        risk_score += 30
    elif device_changes >= 2:
        risk_score += 15
    
    return min(100, risk_score)

def calculate_time_risk(user_id):
    """
    Calculate risk score based on time patterns (0-100)
    Factors: unusual hours, rapid actions, session anomalies
    """
    
    risk_score = 0.0
    
    # Unusual time access (11 PM - 5 AM) - Max 60 points
    query = """
        SELECT COUNT(*) as count FROM behavior_logs 
        WHERE user_id = %s 
        AND timestamp >= DATE_SUB(NOW(), INTERVAL 24 HOUR)
        AND (HOUR(timestamp) >= 23 OR HOUR(timestamp) <= 5)
    """
    result = db.fetch_one(query, (user_id,))
    unusual_time = result['count'] if result else 0
    
    if unusual_time >= 20:
        risk_score += 60
    elif unusual_time >= 10:
        risk_score += 40
    elif unusual_time >= 5:
        risk_score += 20
    
    # Rapid successive actions (potential automation) - Max 40 points
    query = """
        SELECT COUNT(*) as count FROM behavior_logs 
        WHERE user_id = %s 
        AND timestamp >= DATE_SUB(NOW(), INTERVAL 1 HOUR)
    """
    result = db.fetch_one(query, (user_id,))
    rapid_actions = result['count'] if result else 0
    
    if rapid_actions >= 50:
        risk_score += 40
    elif rapid_actions >= 30:
        risk_score += 25
    elif rapid_actions >= 20:
        risk_score += 15
    
    return min(100, risk_score)

def calculate_overall_risk_score(user_id):
    """
    Calculate overall risk score with weighted factors
    Returns: risk_percentage (0-100), breakdown by category
    """
    
    # Calculate individual risk scores
    login_risk = calculate_login_risk(user_id)
    behavior_risk = calculate_behavior_risk(user_id)
    access_risk = calculate_access_risk(user_id)
    device_risk = calculate_device_risk(user_id)
    time_risk = calculate_time_risk(user_id)
    
    # Weighted average (access and behavior are more critical)
    weights = {
        'login': 0.20,
        'behavior': 0.25,
        'access': 0.30,
        'device': 0.15,
        'time': 0.10
    }
    
    overall_risk = (
        login_risk * weights['login'] +
        behavior_risk * weights['behavior'] +
        access_risk * weights['access'] +
        device_risk * weights['device'] +
        time_risk * weights['time']
    )
    
    return {
        'overall_risk': round(overall_risk, 2),
        'login_risk': round(login_risk, 2),
        'behavior_risk': round(behavior_risk, 2),
        'access_risk': round(access_risk, 2),
        'device_risk': round(device_risk, 2),
        'time_risk': round(time_risk, 2)
    }

def determine_threat_level(risk_percentage):
    """
    Determine threat level based on risk percentage
    Returns: NORMAL, LOW, MEDIUM, HIGH, CRITICAL
    """
    
    if risk_percentage >= 80:
        return 'CRITICAL'
    elif risk_percentage >= 60:
        return 'HIGH'
    elif risk_percentage >= 40:
        return 'MEDIUM'
    elif risk_percentage >= 20:
        return 'LOW'
    else:
        return 'NORMAL'

def calculate_confidence_score(risk_scores, metrics):
    """
    Calculate confidence in risk assessment (0-100)
    Based on data availability and consistency
    """
    
    confidence = 50.0  # Base confidence
    
    # More data = higher confidence
    if metrics['total_alerts_24h'] > 0:
        confidence += 10
    if metrics['total_failed_logins_24h'] > 0:
        confidence += 10
    if metrics['total_downloads_24h'] > 0:
        confidence += 10
    
    # Consistent high risk across categories = higher confidence
    high_risk_categories = sum(1 for score in risk_scores.values() if score >= 60)
    confidence += high_risk_categories * 5
    
    return min(100, round(confidence, 2))

def calculate_user_risk(user_id, username):
    """
    Main function to calculate comprehensive user risk
    Returns: Complete risk assessment
    """
    
    try:
        # Calculate risk scores
        risk_scores = calculate_overall_risk_score(user_id)
        risk_percentage = risk_scores['overall_risk']
        
        # Determine threat level
        threat_level = determine_threat_level(risk_percentage)
        
        # Get metrics for confidence calculation
        metrics = get_user_metrics(user_id)
        
        # Calculate confidence
        confidence_score = calculate_confidence_score(risk_scores, metrics)
        
        # Store in database
        query = """
            INSERT INTO risk_scores 
            (user_id, username, risk_percentage, threat_level, confidence_score,
             login_risk_score, behavior_risk_score, access_risk_score,
             device_risk_score, time_risk_score, total_alerts_24h,
             total_failed_logins_24h, total_downloads_24h, total_suspicious_activities)
            VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s)
        """
        db.execute_query(query, (
            user_id, username, risk_percentage, threat_level, confidence_score,
            risk_scores['login_risk'], risk_scores['behavior_risk'],
            risk_scores['access_risk'], risk_scores['device_risk'],
            risk_scores['time_risk'], metrics['total_alerts_24h'],
            metrics['total_failed_logins_24h'], metrics['total_downloads_24h'],
            metrics['total_suspicious_activities']
        ))
        
        # Create notification if high risk
        if threat_level in ['HIGH', 'CRITICAL']:
            notif_query = """
                INSERT INTO security_notifications
                (user_id, username, notification_type, title, message, severity, category)
                VALUES (%s, %s, %s, %s, %s, %s, %s)
            """
            title = f"{threat_level} Risk User Detected"
            message = f"User {username} has been flagged with {risk_percentage}% risk score. " \
                     f"Immediate review recommended."
            severity = 'critical' if threat_level == 'CRITICAL' else 'high'
            db.execute_query(notif_query, (
                user_id, username, 'critical', title, message, severity, 'anomaly'
            ))
        
        return {
            'user_id': user_id,
            'username': username,
            'risk_percentage': risk_percentage,
            'threat_level': threat_level,
            'confidence_score': confidence_score,
            'risk_breakdown': risk_scores,
            'metrics': metrics,
            'timestamp': datetime.now().strftime('%Y-%m-%d %H:%M:%S')
        }
        
    except Exception as e:
        print(f"Risk calculation error: {e}")
        return {
            'user_id': user_id,
            'username': username,
            'risk_percentage': 0.0,
            'threat_level': 'NORMAL',
            'confidence_score': 0.0,
            'error': str(e)
        }

def get_user_metrics(user_id):
    """Get user activity metrics for risk calculation"""
    
    metrics = {}
    
    # Total alerts (24h)
    query = "SELECT COUNT(*) as count FROM alerts WHERE user_id = %s AND timestamp >= DATE_SUB(NOW(), INTERVAL 24 HOUR)"
    result = db.fetch_one(query, (user_id,))
    metrics['total_alerts_24h'] = result['count'] if result else 0
    
    # Failed logins (24h)
    query = "SELECT COUNT(*) as count FROM login_logs WHERE user_id = %s AND status = 'failed' AND timestamp >= DATE_SUB(NOW(), INTERVAL 24 HOUR)"
    result = db.fetch_one(query, (user_id,))
    metrics['total_failed_logins_24h'] = result['count'] if result else 0
    
    # Downloads (24h)
    query = "SELECT COUNT(*) as count FROM file_logs WHERE user_id = %s AND action = 'download' AND timestamp >= DATE_SUB(NOW(), INTERVAL 24 HOUR)"
    result = db.fetch_one(query, (user_id,))
    metrics['total_downloads_24h'] = result['count'] if result else 0
    
    # Suspicious activities (sum of various indicators)
    metrics['total_suspicious_activities'] = (
        metrics['total_alerts_24h'] +
        metrics['total_failed_logins_24h'] +
        (1 if metrics['total_downloads_24h'] >= 10 else 0)
    )
    
    return metrics

def get_risk_history(user_id, days=7):
    """Get risk score history for a user"""
    query = """
        SELECT * FROM risk_scores
        WHERE user_id = %s
        AND calculated_at >= DATE_SUB(NOW(), INTERVAL %s DAY)
        ORDER BY calculated_at DESC
    """
    return db.fetch_all(query, (user_id, days))

def get_highest_risk_users(limit=10):
    """Get users with highest risk scores"""
    query = """
        SELECT user_id, username, risk_percentage, threat_level, 
               confidence_score, calculated_at
        FROM risk_scores
        WHERE calculated_at >= DATE_SUB(NOW(), INTERVAL 24 HOUR)
        ORDER BY risk_percentage DESC, confidence_score DESC
        LIMIT %s
    """
    return db.fetch_all(query, (limit,))

if __name__ == '__main__':
    print("Risk Scoring Engine - Ready")
