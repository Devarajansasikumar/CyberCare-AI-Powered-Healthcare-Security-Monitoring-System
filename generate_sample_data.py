from backend.database import Database
from datetime import datetime, timedelta
import random

db = Database()

print("\n[GENERATING] Phase 4 Sample Data...")

# Clear existing data
db.execute_query("DELETE FROM ml_anomaly_logs")
db.execute_query("DELETE FROM attack_logs")
db.execute_query("DELETE FROM risk_scores")
db.execute_query("DELETE FROM notifications")

# Get user IDs
users = db.fetch_all("SELECT id, username FROM users LIMIT 10")

# 1. ML Anomaly Logs (50 records)
print("[1/4] Generating ML anomaly logs...")
risk_levels = ['NORMAL', 'LOW', 'MEDIUM', 'HIGH', 'CRITICAL']
for i in range(50):
    user = random.choice(users)
    risk = random.choice(risk_levels)
    is_anomaly = risk in ['HIGH', 'CRITICAL']
    score = random.uniform(0.3, 0.95) if is_anomaly else random.uniform(0.0, 0.4)
    timestamp = datetime.now() - timedelta(hours=random.randint(0, 48))
    
    db.execute_query("""INSERT INTO ml_anomaly_logs 
        (user_id, username, anomaly_score, is_anomaly, risk_level, 
        feature_login_frequency, feature_failed_attempts, feature_downloads, 
        feature_actions, feature_session_duration, detection_timestamp)
        VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s)""",
        (user['id'], user['username'], score, is_anomaly, risk,
         random.randint(1, 20), random.randint(0, 10), random.randint(0, 30),
         random.randint(5, 80), random.uniform(10, 300), timestamp))

# 2. Attack Logs (30 records)
print("[2/4] Generating attack logs...")
attack_types = ['sql_injection', 'xss', 'brute_force', 'unauthorized_access', 'session_hijacking']
severities = ['low', 'medium', 'high', 'critical']
for i in range(30):
    user = random.choice(users)
    attack = random.choice(attack_types)
    severity = random.choice(severities)
    timestamp = datetime.now() - timedelta(hours=random.randint(0, 48))
    
    db.execute_query("""INSERT INTO attack_logs 
        (user_id, username, ip_address, attack_type, severity, 
        confidence_score, detection_method, detected_at)
        VALUES (%s, %s, %s, %s, %s, %s, %s, %s)""",
        (user['id'], user['username'], f"192.168.1.{random.randint(1,254)}", 
         attack, severity, random.uniform(60, 99), 'hybrid', timestamp))

# 3. Risk Scores (20 records)
print("[3/4] Generating risk scores...")
threat_levels = ['NORMAL', 'LOW', 'MEDIUM', 'HIGH', 'CRITICAL']
for i in range(20):
    user = random.choice(users)
    threat = random.choice(threat_levels)
    risk_pct = {'NORMAL': 10, 'LOW': 30, 'MEDIUM': 50, 'HIGH': 75, 'CRITICAL': 95}[threat]
    timestamp = datetime.now() - timedelta(hours=random.randint(0, 24))
    
    db.execute_query("""INSERT INTO risk_scores 
        (user_id, username, risk_percentage, threat_level, confidence_score,
        login_risk_score, behavior_risk_score, access_risk_score,
        total_alerts_24h, total_failed_logins_24h, calculated_at)
        VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s)""",
        (user['id'], user['username'], risk_pct, threat, random.uniform(70, 95),
         random.uniform(0, 100), random.uniform(0, 100), random.uniform(0, 100),
         random.randint(0, 20), random.randint(0, 10), timestamp))

# 4. Notifications (40 records)
print("[4/4] Generating notifications...")
notif_types = ['alert', 'warning', 'info', 'critical']
categories = ['login', 'access', 'attack', 'anomaly', 'system']
for i in range(40):
    user = random.choice(users)
    severity = random.choice(severities)
    category = random.choice(categories)
    is_read = random.choice([True, False])
    timestamp = datetime.now() - timedelta(hours=random.randint(0, 72))
    
    titles = {
        'login': 'Suspicious Login Detected',
        'access': 'Unauthorized Access Attempt',
        'attack': 'Cyber Attack Detected',
        'anomaly': 'Behavior Anomaly Detected',
        'system': 'System Security Alert'
    }
    
    db.execute_query("""INSERT INTO notifications 
        (user_id, username, title, message, severity, category, 
        is_read, created_at)
        VALUES (%s, %s, %s, %s, %s, %s, %s, %s)""",
        (user['id'], user['username'], titles[category],
         f"Security event detected for {user['username']}", 
         severity, category, is_read, timestamp))

print("\n[SUCCESS] Sample data generated!")
print("- 50 ML anomaly logs")
print("- 30 attack logs")
print("- 20 risk scores")
print("- 40 notifications")
