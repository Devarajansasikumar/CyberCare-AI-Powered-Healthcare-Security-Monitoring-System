# CyberCare Configuration File

# Database Configuration
DB_HOST = 'localhost'
DB_USER = 'root'
DB_PASSWORD = 'root'  # Update with your MySQL password
DB_NAME = 'cybercare'

# Flask Configuration
SECRET_KEY = 'cybercare_secret_key_2024'
DEBUG = True
HOST = '0.0.0.0'
PORT = 5000

# Security Thresholds
FAILED_LOGIN_THRESHOLD = 3  # Number of failed attempts to trigger alert
DOWNLOAD_RATE_THRESHOLD = 10  # Downloads in 5 minutes
DATA_MODIFICATION_THRESHOLD = 20  # Modifications in 10 minutes

# ML Model Configuration
ML_MODEL_PATH = 'model.pkl'
ANOMALY_CONTAMINATION = 0.1  # Expected proportion of outliers

# Session Configuration
SESSION_TIMEOUT = 3600  # 1 hour in seconds

# Alert Configuration
AUTO_REFRESH_INTERVAL = 30000  # Dashboard refresh in milliseconds
