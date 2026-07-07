from backend.database import Database
from datetime import datetime
from flask import request, session

db = Database()

def log_login(user_id, username, ip_address, device, status):
    query = """
        INSERT INTO login_logs (user_id, username, ip_address, device, status)
        VALUES (%s, %s, %s, %s, %s)
    """
    db.execute_query(query, (user_id, username, ip_address, device, status))

def log_file_access(user_id, username, file_name, action):
    query = """
        INSERT INTO file_logs (user_id, username, file_name, action)
        VALUES (%s, %s, %s, %s)
    """
    db.execute_query(query, (user_id, username, file_name, action))

def log_behavior(user_id, session_id, page_visited, action):
    query = """
        INSERT INTO behavior_logs (user_id, session_id, page_visited, action)
        VALUES (%s, %s, %s, %s)
    """
    db.execute_query(query, (user_id, session_id, page_visited, action))

def log_data_modification(user_id, username, table_name, field_name, old_value, new_value):
    query = """
        INSERT INTO data_modifications (user_id, username, table_name, field_name, old_value, new_value)
        VALUES (%s, %s, %s, %s, %s, %s)
    """
    db.execute_query(query, (user_id, username, table_name, field_name, old_value, new_value))

def create_session_log(session_id, user_id, username, ip_address, device):
    query = """
        INSERT INTO sessions (session_id, user_id, username, ip_address, device)
        VALUES (%s, %s, %s, %s, %s)
        ON DUPLICATE KEY UPDATE last_activity = CURRENT_TIMESTAMP, is_active = TRUE
    """
    db.execute_query(query, (session_id, user_id, username, ip_address, device))

def update_session_activity(session_id):
    query = "UPDATE sessions SET last_activity = CURRENT_TIMESTAMP WHERE session_id = %s"
    db.execute_query(query, (session_id,))

def end_session_log(session_id):
    query = "UPDATE sessions SET is_active = FALSE WHERE session_id = %s"
    db.execute_query(query, (session_id,))

def get_user_agent():
    return request.headers.get('User-Agent', 'Unknown')

def get_ip_address():
    return request.remote_addr or 'Unknown'

def auto_log_request():
    """Automatically log every request"""
    if 'user_id' in session and 'username' in session:
        user_id = session['user_id']
        session_id = session.get('session_id', 'unknown')
        page = request.path
        action = request.method
        
        log_behavior(user_id, session_id, page, action)
        update_session_activity(session_id)
