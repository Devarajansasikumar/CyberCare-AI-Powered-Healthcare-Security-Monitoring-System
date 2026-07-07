"""
CyberCare - Audit Service
Comprehensive audit logging and analysis
"""

from backend.database import Database
from datetime import datetime, timedelta
import csv
import io

db = Database()

def log_audit(user_id, username, role, action_type, action_category, 
              action_description, resource_type='', resource_id='', 
              ip_address='', device='', status='success', severity='low',
              request_url='', request_method='', response_code=200, execution_time_ms=0):
    """
    Log an audit entry
    
    Args:
        action_type: login, logout, create, read, update, delete, download, upload, access, modify, other
        action_category: authentication, user_management, data_access, file_operation, security, system, other
        status: success, failed, blocked, warning
        severity: low, medium, high, critical
    """
    
    try:
        query = """
            INSERT INTO audit_logs
            (user_id, username, role, action_type, action_category, action_description,
             resource_type, resource_id, ip_address, device, status, severity,
             request_url, request_method, response_code, execution_time_ms)
            VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s)
        """
        
        audit_id = db.execute_query(query, (
            user_id, username, role, action_type, action_category, action_description,
            resource_type, resource_id, ip_address, device, status, severity,
            request_url, request_method, response_code, execution_time_ms
        ))
        
        return audit_id
        
    except Exception as e:
        print(f"Error logging audit: {e}")
        return None

def search_audit_logs(filters=None, limit=100, offset=0):
    """
    Search audit logs with filters
    
    Filters:
        - user_id
        - username
        - action_type
        - action_category
        - status
        - severity
        - date_from
        - date_to
        - search_text (searches in action_description)
    """
    
    query = "SELECT * FROM audit_logs WHERE 1=1"
    params = []
    
    if filters:
        if filters.get('user_id'):
            query += " AND user_id = %s"
            params.append(filters['user_id'])
        
        if filters.get('username'):
            query += " AND username LIKE %s"
            params.append(f"%{filters['username']}%")
        
        if filters.get('action_type'):
            query += " AND action_type = %s"
            params.append(filters['action_type'])
        
        if filters.get('action_category'):
            query += " AND action_category = %s"
            params.append(filters['action_category'])
        
        if filters.get('status'):
            query += " AND status = %s"
            params.append(filters['status'])
        
        if filters.get('severity'):
            query += " AND severity = %s"
            params.append(filters['severity'])
        
        if filters.get('date_from'):
            query += " AND created_at >= %s"
            params.append(filters['date_from'])
        
        if filters.get('date_to'):
            query += " AND created_at <= %s"
            params.append(filters['date_to'])
        
        if filters.get('search_text'):
            query += " AND (action_description LIKE %s OR resource_type LIKE %s)"
            search_term = f"%{filters['search_text']}%"
            params.append(search_term)
            params.append(search_term)
    
    query += " ORDER BY created_at DESC LIMIT %s OFFSET %s"
    params.extend([limit, offset])
    
    return db.fetch_all(query, tuple(params))

def get_audit_count(filters=None):
    """
    Get total count of audit logs matching filters
    """
    
    query = "SELECT COUNT(*) as count FROM audit_logs WHERE 1=1"
    params = []
    
    if filters:
        if filters.get('user_id'):
            query += " AND user_id = %s"
            params.append(filters['user_id'])
        
        if filters.get('username'):
            query += " AND username LIKE %s"
            params.append(f"%{filters['username']}%")
        
        if filters.get('action_type'):
            query += " AND action_type = %s"
            params.append(filters['action_type'])
        
        if filters.get('action_category'):
            query += " AND action_category = %s"
            params.append(filters['action_category'])
        
        if filters.get('status'):
            query += " AND status = %s"
            params.append(filters['status'])
        
        if filters.get('severity'):
            query += " AND severity = %s"
            params.append(filters['severity'])
        
        if filters.get('date_from'):
            query += " AND created_at >= %s"
            params.append(filters['date_from'])
        
        if filters.get('date_to'):
            query += " AND created_at <= %s"
            params.append(filters['date_to'])
        
        if filters.get('search_text'):
            query += " AND (action_description LIKE %s OR resource_type LIKE %s)"
            search_term = f"%{filters['search_text']}%"
            params.append(search_term)
            params.append(search_term)
    
    result = db.fetch_one(query, tuple(params))
    return result['count'] if result else 0

def get_user_activity_timeline(user_id, days=7):
    """
    Get activity timeline for a user
    """
    
    query = """
        SELECT * FROM audit_logs
        WHERE user_id = %s
        AND created_at >= DATE_SUB(NOW(), INTERVAL %s DAY)
        ORDER BY created_at DESC
    """
    
    return db.fetch_all(query, (user_id, days))

def get_audit_statistics(hours=24):
    """
    Get audit statistics for dashboard
    """
    
    stats = {}
    
    # Total actions
    query = "SELECT COUNT(*) as count FROM audit_logs WHERE created_at >= DATE_SUB(NOW(), INTERVAL %s HOUR)"
    result = db.fetch_one(query, (hours,))
    stats['total_actions'] = result['count'] if result else 0
    
    # By action type
    query = """
        SELECT action_type, COUNT(*) as count
        FROM audit_logs
        WHERE created_at >= DATE_SUB(NOW(), INTERVAL %s HOUR)
        GROUP BY action_type
        ORDER BY count DESC
    """
    stats['by_action_type'] = db.fetch_all(query, (hours,))
    
    # By status
    query = """
        SELECT status, COUNT(*) as count
        FROM audit_logs
        WHERE created_at >= DATE_SUB(NOW(), INTERVAL %s HOUR)
        GROUP BY status
    """
    stats['by_status'] = db.fetch_all(query, (hours,))
    
    # By severity
    query = """
        SELECT severity, COUNT(*) as count
        FROM audit_logs
        WHERE created_at >= DATE_SUB(NOW(), INTERVAL %s HOUR)
        GROUP BY severity
    """
    stats['by_severity'] = db.fetch_all(query, (hours,))
    
    # Failed actions
    query = "SELECT COUNT(*) as count FROM audit_logs WHERE status = 'failed' AND created_at >= DATE_SUB(NOW(), INTERVAL %s HOUR)"
    result = db.fetch_one(query, (hours,))
    stats['failed_actions'] = result['count'] if result else 0
    
    # Critical actions
    query = "SELECT COUNT(*) as count FROM audit_logs WHERE severity = 'critical' AND created_at >= DATE_SUB(NOW(), INTERVAL %s HOUR)"
    result = db.fetch_one(query, (hours,))
    stats['critical_actions'] = result['count'] if result else 0
    
    return stats

def get_most_active_users(hours=24, limit=10):
    """
    Get most active users by action count
    """
    
    query = """
        SELECT user_id, username, role, COUNT(*) as action_count
        FROM audit_logs
        WHERE created_at >= DATE_SUB(NOW(), INTERVAL %s HOUR)
        GROUP BY user_id, username, role
        ORDER BY action_count DESC
        LIMIT %s
    """
    
    return db.fetch_all(query, (hours, limit))

def get_recent_critical_actions(limit=50):
    """
    Get recent critical severity actions
    """
    
    query = """
        SELECT * FROM audit_logs
        WHERE severity = 'critical'
        ORDER BY created_at DESC
        LIMIT %s
    """
    
    return db.fetch_all(query, (limit,))

def export_audit_logs_csv(filters=None, limit=1000):
    """
    Export audit logs to CSV format
    Returns: CSV string
    """
    
    logs = search_audit_logs(filters, limit=limit)
    
    if not logs:
        return None
    
    # Create CSV in memory
    output = io.StringIO()
    writer = csv.writer(output)
    
    # Write header
    writer.writerow([
        'ID', 'User ID', 'Username', 'Role', 'Action Type', 'Action Category',
        'Description', 'Resource Type', 'Resource ID', 'IP Address', 'Device',
        'Status', 'Severity', 'Request URL', 'Method', 'Response Code',
        'Execution Time (ms)', 'Timestamp'
    ])
    
    # Write data
    for log in logs:
        writer.writerow([
            log['id'],
            log['user_id'],
            log['username'],
            log['role'],
            log['action_type'],
            log['action_category'],
            log['action_description'],
            log['resource_type'],
            log['resource_id'],
            log['ip_address'],
            log['device'][:50] if log['device'] else '',
            log['status'],
            log['severity'],
            log['request_url'],
            log['request_method'],
            log['response_code'],
            log['execution_time_ms'],
            log['created_at']
        ])
    
    return output.getvalue()

def get_action_type_distribution(days=7):
    """
    Get distribution of action types over time
    """
    
    query = """
        SELECT 
            DATE(created_at) as date,
            action_type,
            COUNT(*) as count
        FROM audit_logs
        WHERE created_at >= DATE_SUB(NOW(), INTERVAL %s DAY)
        GROUP BY DATE(created_at), action_type
        ORDER BY date DESC, count DESC
    """
    
    return db.fetch_all(query, (days,))

def get_hourly_activity(hours=24):
    """
    Get hourly activity distribution
    """
    
    query = """
        SELECT 
            HOUR(created_at) as hour,
            COUNT(*) as count
        FROM audit_logs
        WHERE created_at >= DATE_SUB(NOW(), INTERVAL %s HOUR)
        GROUP BY HOUR(created_at)
        ORDER BY hour
    """
    
    return db.fetch_all(query, (hours,))

def cleanup_old_audit_logs(days=90):
    """
    Delete audit logs older than specified days
    """
    
    try:
        query = """
            DELETE FROM audit_logs
            WHERE created_at < DATE_SUB(NOW(), INTERVAL %s DAY)
        """
        db.execute_query(query, (days,))
        return True
        
    except Exception as e:
        print(f"Error cleaning up audit logs: {e}")
        return False

def get_failed_login_attempts(hours=24, limit=50):
    """
    Get recent failed login attempts
    """
    
    query = """
        SELECT * FROM audit_logs
        WHERE action_type = 'login' AND status = 'failed'
        AND created_at >= DATE_SUB(NOW(), INTERVAL %s HOUR)
        ORDER BY created_at DESC
        LIMIT %s
    """
    
    return db.fetch_all(query, (hours, limit))

def get_sensitive_data_access(hours=24, limit=50):
    """
    Get sensitive data access logs
    """
    
    query = """
        SELECT * FROM audit_logs
        WHERE action_category IN ('data_access', 'file_operation')
        AND (action_description LIKE '%sensitive%' 
             OR action_description LIKE '%confidential%'
             OR action_description LIKE '%patient_records%')
        AND created_at >= DATE_SUB(NOW(), INTERVAL %s HOUR)
        ORDER BY created_at DESC
        LIMIT %s
    """
    
    return db.fetch_all(query, (hours, limit))

if __name__ == '__main__':
    print("Audit Service - Ready")
