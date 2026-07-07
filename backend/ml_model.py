import pickle
import numpy as np
from sklearn.ensemble import IsolationForest
from backend.database import Database
from datetime import datetime, timedelta

db = Database()

def extract_user_features(user_id):
    """Extract features for ML model"""
    
    # Login frequency (last 24 hours)
    query = """
        SELECT COUNT(*) as count FROM login_logs 
        WHERE user_id = %s AND timestamp >= DATE_SUB(NOW(), INTERVAL 24 HOUR)
    """
    login_freq = db.fetch_one(query, (user_id,))['count']
    
    # Failed login attempts (last 24 hours)
    query = """
        SELECT COUNT(*) as count FROM login_logs 
        WHERE user_id = %s AND status = 'failed' AND timestamp >= DATE_SUB(NOW(), INTERVAL 24 HOUR)
    """
    failed_attempts = db.fetch_one(query, (user_id,))['count']
    
    # Number of downloads (last 24 hours)
    query = """
        SELECT COUNT(*) as count FROM file_logs 
        WHERE user_id = %s AND action = 'download' AND timestamp >= DATE_SUB(NOW(), INTERVAL 24 HOUR)
    """
    downloads = db.fetch_one(query, (user_id,))['count']
    
    # Actions per session (average)
    query = """
        SELECT COUNT(*) as count FROM behavior_logs 
        WHERE user_id = %s AND timestamp >= DATE_SUB(NOW(), INTERVAL 24 HOUR)
    """
    actions = db.fetch_one(query, (user_id,))['count']
    
    # Session duration (average in minutes)
    query = """
        SELECT AVG(TIMESTAMPDIFF(MINUTE, created_at, last_activity)) as avg_duration 
        FROM sessions 
        WHERE user_id = %s AND created_at >= DATE_SUB(NOW(), INTERVAL 7 DAY)
    """
    result = db.fetch_one(query, (user_id,))
    session_duration = result['avg_duration'] if result['avg_duration'] else 0
    
    return [login_freq, failed_attempts, downloads, actions, float(session_duration)]

def train_model():
    """Train Isolation Forest model with sample data"""
    
    # Generate training data (normal behavior patterns)
    normal_data = []
    
    # Normal patterns: low login freq, no failures, LOW downloads, normal actions, normal duration
    for _ in range(100):
        normal_data.append([
            np.random.randint(1, 5),      # login_freq: 1-5
            np.random.randint(0, 2),      # failed_attempts: 0-1
            np.random.randint(0, 6),      # downloads: 0-5 (STRICTER!)
            np.random.randint(5, 35),     # actions: 5-35 (STRICTER!)
            np.random.uniform(5, 60)      # session_duration: 5-60 min
        ])
    
    # Add anomalous patterns (LOWER THRESHOLDS)
    for _ in range(20):
        normal_data.append([
            np.random.randint(8, 25),     # high login freq
            np.random.randint(3, 12),     # many failures
            np.random.randint(15, 80),    # excessive downloads (LOWER!)
            np.random.randint(50, 250),   # excessive actions (LOWER!)
            np.random.uniform(90, 300)    # long sessions
        ])
    
    X = np.array(normal_data)
    
    # Train Isolation Forest with higher contamination
    model = IsolationForest(contamination=0.15, random_state=42)
    model.fit(X)
    
    # Save model
    with open('model.pkl', 'wb') as f:
        pickle.dump(model, f)
    
    print("Model trained and saved as model.pkl")
    return model

def load_model():
    """Load trained model"""
    try:
        with open('model.pkl', 'rb') as f:
            model = pickle.load(f)
        return model
    except FileNotFoundError:
        print("Model not found. Training new model...")
        return train_model()

def detect_anomaly(user_id):
    """Detect anomaly for a user"""
    try:
        model = load_model()
        features = extract_user_features(user_id)
        
        # Reshape for prediction
        X = np.array(features).reshape(1, -1)
        
        # Predict (-1 for anomaly, 1 for normal)
        prediction = model.predict(X)[0]
        score = model.score_samples(X)[0]
        
        # Normalize score to 0-1 range (higher = more anomalous)
        # Isolation Forest scores are negative, more negative = more anomalous
        normalized_score = max(0, min(1, (-score + 0.5) / 0.5))
        
        result = {
            'user_id': user_id,
            'is_anomaly': prediction == -1,
            'anomaly_score': normalized_score,
            'features': {
                'login_frequency': features[0],
                'failed_attempts': features[1],
                'downloads': features[2],
                'actions': features[3],
                'avg_session_duration': features[4]
            }
        }
        
        return result
    except Exception as e:
        print(f"Anomaly detection error: {e}")
        return {
            'user_id': user_id, 
            'is_anomaly': False, 
            'anomaly_score': 0.0,
            'features': {
                'login_frequency': 0,
                'failed_attempts': 0,
                'downloads': 0,
                'actions': 0,
                'avg_session_duration': 0
            },
            'error': str(e)
        }
