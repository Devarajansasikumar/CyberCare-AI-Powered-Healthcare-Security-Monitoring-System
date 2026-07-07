from backend.database import Database
from flask import session
import hashlib

db = Database()

def authenticate_user(username, password, role):
    query = "SELECT * FROM users WHERE username = %s AND role = %s"
    user = db.fetch_one(query, (username, role))
    
    if user and user['password'] == password:
        return user
    return None

def create_session(user_id, username, role):
    session['user_id'] = user_id
    session['username'] = username
    session['role'] = role
    session['logged_in'] = True

def clear_session():
    session.clear()

def is_authenticated():
    return session.get('logged_in', False)

def get_current_user():
    if is_authenticated():
        return {
            'user_id': session.get('user_id'),
            'username': session.get('username'),
            'role': session.get('role')
        }
    return None

def require_role(role):
    current_user = get_current_user()
    if not current_user:
        return False
    return current_user['role'] == role
