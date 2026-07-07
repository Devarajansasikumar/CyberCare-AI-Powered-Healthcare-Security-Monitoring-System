"""
CyberCare - Notification Service
Real-time security notification system
"""

from backend.database import Database
from datetime import datetime, timedelta

db = Database()

def create_notification(user_id, username, notification_type, title, message, 
                       severity='medium', category='other', action_required=False, 
                       action_url='', expires_hours=24):
    """
    Create a new security notification
    
    Args:
        notification_type: alert, warning, info, critical
        severity: low, medium, high, critical
        category: login, access, attack, anomaly, system, other
    """
    
    try:
        expires_at = None
        if expires_hours:
            expires_at = datetime.now() + timedelta(hours=expires_hours)
        
        query = """
            INSERT INTO security_notifications
            (user_id, username, notification_type, title, message, severity, 
             category, action_required, action_url, expires_at)
            VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s)
        """
        
        notification_id = db.execute_query(query, (
            user_id, username, notification_type, title, message, severity,
            category, action_required, action_url, expires_at
        ))
        
        return notification_id
        
    except Exception as e:
        print(f"Error creating notification: {e}")
        return None

def get_user_notifications(user_id, unread_only=False, limit=50):
    """
    Get notifications for a user
    """
    
    if unread_only:
        query = """
            SELECT * FROM security_notifications
            WHERE user_id = %s AND is_read = FALSE AND is_dismissed = FALSE
            AND (expires_at IS NULL OR expires_at > NOW())
            ORDER BY created_at DESC
            LIMIT %s
        """
    else:
        query = """
            SELECT * FROM security_notifications
            WHERE user_id = %s
            AND (expires_at IS NULL OR expires_at > NOW())
            ORDER BY created_at DESC
            LIMIT %s
        """
    
    return db.fetch_all(query, (user_id, limit))

def get_admin_notifications(limit=100):
    """
    Get all notifications for admin dashboard
    """
    
    query = """
        SELECT * FROM security_notifications
        WHERE severity IN ('high', 'critical')
        AND is_dismissed = FALSE
        AND (expires_at IS NULL OR expires_at > NOW())
        ORDER BY created_at DESC
        LIMIT %s
    """
    
    return db.fetch_all(query, (limit,))

def mark_notification_read(notification_id):
    """
    Mark notification as read
    """
    
    try:
        query = """
            UPDATE security_notifications
            SET is_read = TRUE, read_at = NOW()
            WHERE id = %s
        """
        db.execute_query(query, (notification_id,))
        return True
        
    except Exception as e:
        print(f"Error marking notification read: {e}")
        return False

def mark_notification_dismissed(notification_id):
    """
    Dismiss a notification
    """
    
    try:
        query = """
            UPDATE security_notifications
            SET is_dismissed = TRUE, dismissed_at = NOW()
            WHERE id = %s
        """
        db.execute_query(query, (notification_id,))
        return True
        
    except Exception as e:
        print(f"Error dismissing notification: {e}")
        return False

def mark_all_read(user_id):
    """
    Mark all notifications as read for a user
    """
    
    try:
        query = """
            UPDATE security_notifications
            SET is_read = TRUE, read_at = NOW()
            WHERE user_id = %s AND is_read = FALSE
        """
        db.execute_query(query, (user_id,))
        return True
        
    except Exception as e:
        print(f"Error marking all read: {e}")
        return False

def get_unread_count(user_id):
    """
    Get count of unread notifications
    """
    
    query = """
        SELECT COUNT(*) as count FROM security_notifications
        WHERE user_id = %s AND is_read = FALSE AND is_dismissed = FALSE
        AND (expires_at IS NULL OR expires_at > NOW())
    """
    result = db.fetch_one(query, (user_id,))
    return result['count'] if result else 0

def get_notification_statistics():
    """
    Get notification statistics for dashboard
    """
    
    stats = {}
    
    # Total notifications (24h)
    query = "SELECT COUNT(*) as count FROM security_notifications WHERE created_at >= DATE_SUB(NOW(), INTERVAL 24 HOUR)"
    result = db.fetch_one(query)
    stats['total_24h'] = result['count'] if result else 0
    
    # Unread notifications
    query = "SELECT COUNT(*) as count FROM security_notifications WHERE is_read = FALSE"
    result = db.fetch_one(query)
    stats['unread'] = result['count'] if result else 0
    
    # Critical notifications (24h)
    query = "SELECT COUNT(*) as count FROM security_notifications WHERE severity = 'critical' AND created_at >= DATE_SUB(NOW(), INTERVAL 24 HOUR)"
    result = db.fetch_one(query)
    stats['critical_24h'] = result['count'] if result else 0
    
    # By category (24h)
    query = """
        SELECT category, COUNT(*) as count
        FROM security_notifications
        WHERE created_at >= DATE_SUB(NOW(), INTERVAL 24 HOUR)
        GROUP BY category
    """
    stats['by_category'] = db.fetch_all(query)
    
    return stats

def cleanup_expired_notifications():
    """
    Delete expired notifications
    """
    
    try:
        query = """
            DELETE FROM security_notifications
            WHERE expires_at IS NOT NULL AND expires_at < NOW()
        """
        db.execute_query(query)
        return True
        
    except Exception as e:
        print(f"Error cleaning up notifications: {e}")
        return False

# Predefined notification templates
NOTIFICATION_TEMPLATES = {
    'suspicious_login': {
        'type': 'alert',
        'title': 'Suspicious Login Detected',
        'severity': 'high',
        'category': 'login'
    },
    'failed_login': {
        'type': 'warning',
        'title': 'Multiple Failed Login Attempts',
        'severity': 'medium',
        'category': 'login'
    },
    'new_device': {
        'type': 'info',
        'title': 'New Device Login',
        'severity': 'medium',
        'category': 'login'
    },
    'high_risk_user': {
        'type': 'critical',
        'title': 'High Risk User Detected',
        'severity': 'critical',
        'category': 'anomaly'
    },
    'attack_detected': {
        'type': 'critical',
        'title': 'Cyber Attack Detected',
        'severity': 'critical',
        'category': 'attack'
    },
    'data_exfiltration': {
        'type': 'critical',
        'title': 'Potential Data Exfiltration',
        'severity': 'critical',
        'category': 'attack'
    },
    'session_hijacking': {
        'type': 'critical',
        'title': 'Session Hijacking Detected',
        'severity': 'critical',
        'category': 'attack'
    },
    'anomaly_detected': {
        'type': 'alert',
        'title': 'Behavioral Anomaly Detected',
        'severity': 'high',
        'category': 'anomaly'
    }
}

def create_template_notification(user_id, username, template_key, custom_message='', action_url=''):
    """
    Create notification from predefined template
    """
    
    if template_key not in NOTIFICATION_TEMPLATES:
        return None
    
    template = NOTIFICATION_TEMPLATES[template_key]
    
    message = custom_message if custom_message else f"Security event detected for user {username}"
    
    return create_notification(
        user_id=user_id,
        username=username,
        notification_type=template['type'],
        title=template['title'],
        message=message,
        severity=template['severity'],
        category=template['category'],
        action_required=(template['severity'] in ['high', 'critical']),
        action_url=action_url
    )

def broadcast_notification(title, message, severity='medium', category='system'):
    """
    Send notification to all admin users
    """
    
    try:
        # Get all admin users
        query = "SELECT id, username FROM users WHERE role = 'admin'"
        admins = db.fetch_all(query)
        
        for admin in admins:
            create_notification(
                user_id=admin['id'],
                username=admin['username'],
                notification_type='alert',
                title=title,
                message=message,
                severity=severity,
                category=category
            )
        
        return True
        
    except Exception as e:
        print(f"Error broadcasting notification: {e}")
        return False

if __name__ == '__main__':
    print("Notification Service - Ready")
