"""
CyberCare - Advanced ML Anomaly Detection Module
Enhanced ML-based user behavior anomaly detection with 10 features
"""

import pickle
import numpy as np
from sklearn.ensemble import IsolationForest
from backend.database import Database
from datetime import datetime, timedelta

db = Database()

def extract_advanced_features(user_id):
    """
    Extract 10 behavioral features for advanced ML model
    
    Features:
    1. Login frequency (24h)
    2. Failed login attempts (24h)
    3. Downloads (24h)
    4. Actions per session (24h)
    5. Average session duration
    6. IP address changes (7d)
    7. Device changes (7d)
    8. Unusual time access (24h) - logins between 11 PM - 5 AM
    9. Sensitive file access (24h)
    10. Data modifications (24h)
    """
    
    features = {}
    
    # Feature 1: Login frequency (last 24 hours)
    query = """
        SELECT COUNT(*) as count FROM login_logs 
        WHERE user_id = %s AND timestamp >= DATE_SUB(NOW(), INTERVAL 24 HOUR)
    """
    result = db.fetch_one(query, (user_id,))
    features['login_frequency'] = result['count'] if result else 0
    
    # Feature 2: Failed login attempts (last 24 hours)
    query = """
        SELECT COUNT(*) as count FROM login_logs 
        WHERE user_id = %s AND status = 'failed' 
        AND timestamp >= DATE_SUB(NOW(), INTERVAL 24 HOUR)
    """
    result = db.fetch_one(query, (user_id,))
    features['failed_attempts'] = result['count'] if result else 0
    
    # Feature 3: Number of downloads (last 24 hours)
    query = """
        SELECT COUNT(*) as count FROM file_logs 
        WHERE user_id = %s AND action = 'download' 
        AND timestamp >= DATE_SUB(NOW(), INTERVAL 24 HOUR)
    """
    result = db.fetch_one(query, (user_id,))
    features['downloads'] = result['count'] if result else 0
    
    # Feature 4: Actions per session (last 24 hours)
    query = """
        SELECT COUNT(*) as count FROM behavior_logs 
        WHERE user_id = %s AND timestamp >= DATE_SUB(NOW(), INTERVAL 24 HOUR)
    """
    result = db.fetch_one(query, (user_id,))
    features['actions'] = result['count'] if result else 0
    
    # Feature 5: Average session duration (last 7 days)
    query = """
        SELECT AVG(TIMESTAMPDIFF(MINUTE, created_at, last_activity)) as avg_duration 
        FROM sessions 
        WHERE user_id = %s AND created_at >= DATE_SUB(NOW(), INTERVAL 7 DAY)
    """
    result = db.fetch_one(query, (user_id,))
    features['session_duration'] = float(result['avg_duration']) if result and result['avg_duration'] else 0.0
    
    # Feature 6: IP address changes (last 7 days)
    query = """
        SELECT COUNT(DISTINCT ip_address) as count FROM login_logs 
        WHERE user_id = %s AND timestamp >= DATE_SUB(NOW(), INTERVAL 7 DAY)
    """
    result = db.fetch_one(query, (user_id,))
    features['ip_changes'] = result['count'] if result else 0
    
    # Feature 7: Device changes (last 7 days)
    query = """
        SELECT COUNT(DISTINCT device) as count FROM login_logs 
        WHERE user_id = %s AND timestamp >= DATE_SUB(NOW(), INTERVAL 7 DAY)
    """
    result = db.fetch_one(query, (user_id,))
    features['device_changes'] = result['count'] if result else 0
    
    # Feature 8: Unusual time access (11 PM - 5 AM in last 24 hours)
    query = """
        SELECT COUNT(*) as count FROM login_logs 
        WHERE user_id = %s 
        AND timestamp >= DATE_SUB(NOW(), INTERVAL 24 HOUR)
        AND (HOUR(timestamp) >= 23 OR HOUR(timestamp) <= 5)
    """
    result = db.fetch_one(query, (user_id,))
    features['unusual_time_access'] = result['count'] if result else 0
    
    # Feature 9: Sensitive file access (last 24 hours)
    query = """
        SELECT COUNT(*) as count FROM file_logs 
        WHERE user_id = %s 
        AND timestamp >= DATE_SUB(NOW(), INTERVAL 24 HOUR)
        AND (file_name LIKE '%patient_records%' 
             OR file_name LIKE '%financial%' 
             OR file_name LIKE '%admin%')
    """
    result = db.fetch_one(query, (user_id,))
    features['sensitive_file_access'] = result['count'] if result else 0
    
    # Feature 10: Data modifications (last 24 hours)
    query = """
        SELECT COUNT(*) as count FROM data_modifications 
        WHERE user_id = %s AND timestamp >= DATE_SUB(NOW(), INTERVAL 24 HOUR)
    """
    result = db.fetch_one(query, (user_id,))
    features['data_modifications'] = result['count'] if result else 0
    
    return features

def calculate_confidence_score(anomaly_score, features):
    """
    Calculate confidence score based on anomaly score and feature values
    Returns: 0-100 confidence percentage
    """
    
    # Base confidence from anomaly score (0-50%)
    base_confidence = min(50, anomaly_score * 50)
    
    # Additional confidence from feature thresholds (0-50%)
    threshold_confidence = 0
    
    # High downloads
    if features['downloads'] >= 15:
        threshold_confidence += 10
    elif features['downloads'] >= 10:
        threshold_confidence += 5
    
    # Failed attempts
    if features['failed_attempts'] >= 5:
        threshold_confidence += 10
    elif features['failed_attempts'] >= 3:
        threshold_confidence += 5
    
    # Excessive actions
    if features['actions'] >= 50:
        threshold_confidence += 10
    elif features['actions'] >= 35:
        threshold_confidence += 5
    
    # Multiple IP/device changes
    if features['ip_changes'] >= 3 or features['device_changes'] >= 3:
        threshold_confidence += 10
    
    # Unusual time access
    if features['unusual_time_access'] >= 2:
        threshold_confidence += 5
    
    # Sensitive file access
    if features['sensitive_file_access'] >= 5:
        threshold_confidence += 10
    
    total_confidence = min(100, base_confidence + threshold_confidence)
    return round(total_confidence, 2)

def determine_risk_level(anomaly_score, confidence_score, features):
    """
    Determine risk level based on anomaly score, confidence, and features
    Returns: NORMAL, LOW, MEDIUM, HIGH, CRITICAL
    """
    
    # CRITICAL: Very high anomaly score OR extreme feature values
    if (anomaly_score >= 0.8 or confidence_score >= 85 or
        features['downloads'] >= 25 or features['actions'] >= 60 or
        features['failed_attempts'] >= 10 or features['sensitive_file_access'] >= 10):
        return 'CRITICAL'
    
    # HIGH: High anomaly score OR high feature values
    elif (anomaly_score >= 0.6 or confidence_score >= 70 or
          features['downloads'] >= 15 or features['actions'] >= 45 or
          features['failed_attempts'] >= 5 or features['sensitive_file_access'] >= 5):
        return 'HIGH'
    
    # MEDIUM: Medium anomaly score OR moderate feature values
    elif (anomaly_score >= 0.4 or confidence_score >= 50 or
          features['downloads'] >= 10 or features['actions'] >= 30 or
          features['failed_attempts'] >= 3):
        return 'MEDIUM'
    
    # LOW: Low anomaly score but some suspicious activity
    elif (anomaly_score >= 0.2 or confidence_score >= 30 or
          features['downloads'] >= 5 or features['unusual_time_access'] >= 1):
        return 'LOW'
    
    # NORMAL: No significant anomalies
    else:
        return 'NORMAL'

def train_advanced_model():
    """
    Train enhanced Isolation Forest model with 10 features
    """
    
    print("Training advanced ML model with 10 features...")
    
    # Generate training data with normal and anomalous patterns
    normal_data = []
    
    # Normal behavior patterns (100 samples)
    for _ in range(100):
        normal_data.append([
            np.random.randint(1, 5),      # login_freq: 1-5
            np.random.randint(0, 2),      # failed_attempts: 0-1
            np.random.randint(0, 6),      # downloads: 0-5
            np.random.randint(5, 35),     # actions: 5-35
            np.random.uniform(5, 60),     # session_duration: 5-60 min
            np.random.randint(1, 2),      # ip_changes: 1-2
            np.random.randint(1, 2),      # device_changes: 1-2
            np.random.randint(0, 1),      # unusual_time: 0-1
            np.random.randint(0, 3),      # sensitive_files: 0-2
            np.random.randint(0, 5)       # data_mods: 0-5
        ])
    
    # Anomalous behavior patterns (20 samples)
    for _ in range(20):
        normal_data.append([
            np.random.randint(8, 25),     # high login freq
            np.random.randint(3, 12),     # many failures
            np.random.randint(15, 80),    # excessive downloads
            np.random.randint(50, 250),   # excessive actions
            np.random.uniform(90, 300),   # long sessions
            np.random.randint(3, 8),      # many IP changes
            np.random.randint(3, 8),      # many device changes
            np.random.randint(2, 10),     # unusual time access
            np.random.randint(5, 20),     # sensitive file access
            np.random.randint(10, 50)     # many data mods
        ])
    
    X = np.array(normal_data)
    
    # Train Isolation Forest with higher contamination for better detection
    model = IsolationForest(
        contamination=0.15,
        random_state=42,
        n_estimators=100,
        max_samples='auto'
    )
    model.fit(X)
    
    # Save model
    with open('model_advanced.pkl', 'wb') as f:
        pickle.dump(model, f)
    
    # Log model metadata
    query = """
        INSERT INTO ml_model_metadata 
        (model_name, model_version, model_type, training_samples, 
         contamination_rate, feature_count, trained_by, notes)
        VALUES (%s, %s, %s, %s, %s, %s, %s, %s)
    """
    db.execute_query(query, (
        'CyberCare Advanced Anomaly Detector',
        'v2.0',
        'isolation_forest',
        120,
        0.15,
        10,
        'system',
        'Enhanced model with 10 behavioral features'
    ))
    
    print("✅ Advanced model trained and saved as model_advanced.pkl")
    return model

def load_advanced_model():
    """Load trained advanced model"""
    try:
        with open('model_advanced.pkl', 'rb') as f:
            model = pickle.load(f)
        return model
    except FileNotFoundError:
        print("Advanced model not found. Training new model...")
        return train_advanced_model()

def detect_advanced_anomaly(user_id, username):
    """
    Detect anomaly using advanced 10-feature model
    Returns: Detailed anomaly detection result
    """
    
    try:
        # Load model
        model = load_advanced_model()
        
        # Extract features
        features = extract_advanced_features(user_id)
        
        # Prepare feature vector
        feature_vector = [
            features['login_frequency'],
            features['failed_attempts'],
            features['downloads'],
            features['actions'],
            features['session_duration'],
            features['ip_changes'],
            features['device_changes'],
            features['unusual_time_access'],
            features['sensitive_file_access'],
            features['data_modifications']
        ]
        
        X = np.array(feature_vector).reshape(1, -1)
        
        # Predict
        prediction = model.predict(X)[0]
        score = model.score_samples(X)[0]
        
        # Normalize score to 0-1 range (higher = more anomalous)
        normalized_score = max(0, min(1, (-score + 0.5) / 0.5))
        
        is_anomaly = prediction == -1
        
        # Calculate confidence score
        confidence_score = calculate_confidence_score(normalized_score, features)
        
        # Determine risk level
        risk_level = determine_risk_level(normalized_score, confidence_score, features)
        
        # Log to database
        log_query = """
            INSERT INTO ml_anomaly_logs 
            (user_id, username, anomaly_score, is_anomaly, confidence_score, risk_level,
             feature_login_frequency, feature_failed_attempts, feature_downloads,
             feature_actions, feature_session_duration, feature_ip_changes,
             feature_device_changes, feature_unusual_time_access,
             feature_sensitive_file_access, feature_data_modifications, model_version)
            VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s)
        """
        db.execute_query(log_query, (
            user_id, username, normalized_score, is_anomaly, confidence_score, risk_level,
            features['login_frequency'], features['failed_attempts'], features['downloads'],
            features['actions'], features['session_duration'], features['ip_changes'],
            features['device_changes'], features['unusual_time_access'],
            features['sensitive_file_access'], features['data_modifications'], 'v2.0'
        ))
        
        # Create alert if anomaly detected
        if is_anomaly and risk_level in ['HIGH', 'CRITICAL']:
            alert_query = """
                INSERT INTO alerts (user_id, username, alert_type, severity, description)
                VALUES (%s, %s, 'behavior_anomaly', %s, %s)
            """
            severity = 'critical' if risk_level == 'CRITICAL' else 'high'
            description = f"ML model detected {risk_level} risk behavior. Confidence: {confidence_score}%. " \
                         f"Downloads: {features['downloads']}, Actions: {features['actions']}, " \
                         f"Failed logins: {features['failed_attempts']}"
            db.execute_query(alert_query, (user_id, username, severity, description))
        
        result = {
            'user_id': user_id,
            'username': username,
            'is_anomaly': is_anomaly,
            'anomaly_score': round(normalized_score, 4),
            'confidence_score': confidence_score,
            'risk_level': risk_level,
            'features': features,
            'timestamp': datetime.now().strftime('%Y-%m-%d %H:%M:%S')
        }
        
        return result
        
    except Exception as e:
        print(f"Advanced anomaly detection error: {e}")
        return {
            'user_id': user_id,
            'username': username,
            'is_anomaly': False,
            'anomaly_score': 0.0,
            'confidence_score': 0.0,
            'risk_level': 'NORMAL',
            'features': {},
            'error': str(e)
        }

def get_anomaly_history(user_id, days=7):
    """Get anomaly detection history for a user"""
    query = """
        SELECT * FROM ml_anomaly_logs
        WHERE user_id = %s
        AND detection_timestamp >= DATE_SUB(NOW(), INTERVAL %s DAY)
        ORDER BY detection_timestamp DESC
    """
    return db.fetch_all(query, (user_id, days))

def get_high_risk_users(limit=10):
    """Get users with highest risk levels"""
    query = """
        SELECT user_id, username, risk_level, confidence_score, 
               anomaly_score, detection_timestamp
        FROM ml_anomaly_logs
        WHERE detection_timestamp >= DATE_SUB(NOW(), INTERVAL 24 HOUR)
        AND risk_level IN ('HIGH', 'CRITICAL')
        ORDER BY anomaly_score DESC, confidence_score DESC
        LIMIT %s
    """
    return db.fetch_all(query, (limit,))

if __name__ == '__main__':
    # Train model if run directly
    train_advanced_model()
