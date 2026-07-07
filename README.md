# 🏥 CyberCare - Hospital Management System with AI-Powered Cybersecurity

A full-stack web application for hospital management with integrated machine learning-based cybersecurity monitoring.

## 🔷 Features

### Core Functionality
- **Role-Based Access Control**: Patient, Doctor, and Admin roles
- **Comprehensive Activity Logging**: All user actions are logged automatically
- **ML-Powered Anomaly Detection**: Isolation Forest algorithm detects suspicious behavior
- **Real-Time Security Monitoring**: Admin dashboard with live threat detection

### Security Features
1. **Suspicious Login Detection**
   - Multiple failed login attempts
   - Unusual login times (11 PM - 5 AM)
   - New device detection

2. **File Access Monitoring**
   - High download rate detection
   - Unauthorized sensitive file access
   - Role-based access violations

3. **User Behavior Analysis**
   - ML-based anomaly detection using Isolation Forest
   - Features: login frequency, failed attempts, downloads, actions, session duration

4. **Data Tampering Detection**
   - Excessive modification tracking
   - Sensitive field change monitoring

5. **Session Hijacking Detection**
   - IP address change detection
   - Device change detection
   - Force logout capability

## 🔷 Tech Stack

- **Backend**: Python (Flask)
- **Frontend**: HTML, CSS, JavaScript, Bootstrap 5
- **Database**: MySQL
- **Machine Learning**: Scikit-learn (Isolation Forest)

## 🔷 Installation

### Prerequisites
- Python 3.8+
- MySQL Server
- pip

### Step 1: Install Dependencies

```bash
pip install -r requirements.txt
```

### Step 2: Setup Database

1. Start MySQL server
2. Create database and tables:

```bash
mysql -u root -p < database_schema.sql
```

3. Update database credentials in `backend/database.py`:

```python
self.password = 'your_mysql_password'
```

### Step 3: Train ML Model

```bash
python -c "from backend.ml_model import train_model; train_model()"
```

This will create `model.pkl` in the root directory.

### Step 4: Run Application

```bash
python app.py
```

The application will be available at: `http://localhost:5000`

## 🔷 Default Credentials

### Patient
- Username: `patient1`
- Password: `patient123`

### Doctor
- Username: `dr_smith`
- Password: `doctor123`

### Admin
- Username: `admin`
- Password: `admin123`

## 🔷 Usage

### For Patients
1. Select "Patient" role
2. Login with credentials
3. Access medical records, appointments, prescriptions, and lab results

### For Doctors
1. Select "Doctor" role
2. Login with credentials
3. Manage patient records, appointments, prescriptions, and lab orders

### For Admins
1. Select "Admin" role
2. Login with credentials
3. Access admin dashboard
4. Click "Security Dashboard" to view:
   - Real-time security alerts
   - Suspicious users
   - Active sessions
   - Alert statistics

## 🔷 Security Dashboard Features

### Alert Types
- **Suspicious Login**: Unusual login patterns
- **File Access**: Unauthorized file access
- **Behavior Anomaly**: ML-detected abnormal behavior
- **Data Tampering**: Suspicious data modifications
- **Session Hijacking**: Session security violations

### Severity Levels
- **Critical**: Immediate attention required (red)
- **High**: Serious security concern (orange)
- **Medium**: Moderate risk (yellow)
- **Low**: Minor issue (green)

### Admin Actions
- View all security alerts
- Analyze suspicious users with ML
- Monitor active sessions
- Force logout suspicious sessions
- Train ML model

## 🔷 API Endpoints

### Authentication
- `GET /` - Index page
- `GET /select-role` - Role selection
- `GET /login/<role>` - Login page
- `POST /login/<role>` - Login authentication
- `GET /logout` - Logout

### Dashboards
- `GET /patient/dashboard` - Patient portal
- `GET /doctor/dashboard` - Doctor portal
- `GET /admin/dashboard` - Admin portal
- `GET /admin/security` - Security monitoring dashboard

### Security APIs
- `POST /api/detect_anomaly` - ML anomaly detection
- `GET /api/analyze_behavior/<user_id>` - Analyze user behavior
- `POST /api/force_logout/<session_id>` - Force logout session
- `POST /api/train_model` - Train ML model

### Activity Logging
- `POST /file/access` - Log file access
- `POST /data/modify` - Log data modification

## 🔷 Database Schema

### Tables
1. **users** - User accounts and roles
2. **login_logs** - Login attempts and status
3. **file_logs** - File access history
4. **behavior_logs** - User activity tracking
5. **data_modifications** - Data change history
6. **sessions** - Active session tracking
7. **alerts** - Security alerts

## 🔷 Machine Learning Model

### Algorithm
Isolation Forest (Unsupervised Anomaly Detection)

### Features
1. Login frequency (24h)
2. Failed login attempts (24h)
3. Number of downloads (24h)
4. Actions per session
5. Average session duration

### Training
The model is trained with normal and anomalous behavior patterns. It detects outliers based on user activity features.

### Retraining
Admins can retrain the model from the admin dashboard or via API.

## 🔷 Project Structure

```
CyberCare/
├── app.py                      # Main Flask application
├── requirements.txt            # Python dependencies
├── database_schema.sql         # Database schema
├── model.pkl                   # Trained ML model
├── backend/
│   ├── database.py            # Database connection
│   ├── auth.py                # Authentication logic
│   ├── logger.py              # Activity logging
│   ├── ml_model.py            # ML model training & detection
│   └── security.py            # Security detection logic
└── templates/
    ├── index.html             # Landing page
    ├── role_selection.html    # Role selection
    ├── login.html             # Login page
    ├── patient_dashboard.html # Patient portal
    ├── doctor_dashboard.html  # Doctor portal
    ├── admin_dashboard.html   # Admin portal
    └── security_dashboard.html # Security monitoring

```

## 🔷 Security Features in Action

### Automatic Logging
Every request is automatically logged with:
- User ID and username
- Session ID
- Page visited
- Action performed
- Timestamp

### Real-Time Detection
Security checks run on:
- Every login attempt
- Every file access
- Every data modification
- Every page request

### ML-Based Analysis
The Isolation Forest model continuously analyzes user behavior and flags anomalies based on:
- Unusual activity patterns
- Excessive actions
- Abnormal session behavior

## 🔷 Troubleshooting

### Database Connection Error
- Verify MySQL is running
- Check credentials in `backend/database.py`
- Ensure database `cybercare` exists

### Model Not Found
- Run: `python -c "from backend.ml_model import train_model; train_model()"`

### Port Already in Use
- Change port in `app.py`: `app.run(port=5001)`

## 🔷 Future Enhancements

- Email notifications for critical alerts
- Advanced ML models (LSTM for sequence analysis)
- Two-factor authentication
- Detailed audit reports
- User behavior profiling
- Geolocation-based access control

## 🔷 License

This project is for educational purposes.

## 🔷 Contact

For issues or questions, please refer to the documentation or contact the development team.

---

**CyberCare** - Securing Healthcare with AI 🏥🔒
