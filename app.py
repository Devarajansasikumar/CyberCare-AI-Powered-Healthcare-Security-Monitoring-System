from flask import Flask, render_template, request, redirect, url_for, session, jsonify
from backend.auth import authenticate_user, create_session, clear_session, is_authenticated, get_current_user
from backend.logger import log_login, log_file_access, log_behavior, log_data_modification, create_session_log, end_session_log, get_user_agent, get_ip_address, auto_log_request
from backend.security import detect_suspicious_login, detect_file_access_violation, detect_behavior_anomaly, detect_data_tampering, detect_session_hijacking, get_all_alerts, get_suspicious_users, get_active_sessions, force_logout_session
from backend.ml_model import detect_anomaly, train_model
import uuid

app = Flask(__name__)
app.secret_key = 'cybercare_secret_key_2024'

# Automatic logging middleware
@app.before_request
def before_request():
    if is_authenticated() and request.endpoint not in ['static', 'logout']:
        # Check if user is suspended or blocked
        user = get_current_user()
        if user:
            from backend.database import Database
            from datetime import datetime
            db = Database()
            
            # Check suspension/block status
            check = db.fetch_one("""SELECT is_suspended, suspension_until, is_blocked 
                                   FROM users WHERE id = %s""", (user['user_id'],))
            
            if check:
                # If blocked, force logout
                if check['is_blocked']:
                    clear_session()
                    return redirect(url_for('index'))
                
                # If suspended and suspension is still active, force logout
                if check['is_suspended'] and check['suspension_until']:
                    if check['suspension_until'] > datetime.now():
                        clear_session()
                        return redirect(url_for('index'))
            
            # PHASE 3: Enhanced security checks
            # 1. Check for session hijacking
            if 'session_id' in session:
                from backend.intrusion_detection import detect_session_hijacking
                is_hijack, confidence, details = detect_session_hijacking(
                    session['session_id'], user['user_id'], 
                    get_ip_address(), get_user_agent()
                )
                if is_hijack and confidence >= 80:
                    # Force logout on high-confidence hijacking
                    clear_session()
                    return redirect(url_for('index'))
            
            # 2. Log request to audit
            from backend.audit_service import log_audit
            log_audit(
                user_id=user['user_id'],
                username=user['username'],
                role=user['role'],
                action_type='access',
                action_category='system',
                action_description=f"Accessed {request.endpoint}",
                ip_address=get_ip_address(),
                device=get_user_agent(),
                status='success',
                severity='low',
                request_url=request.url,
                request_method=request.method
            )
            
            # 3. MALICIOUS ACTIVITY DETECTION
            try:
                from backend.malicious_detector import analyze_request
                request_data = ''
                if request.method == 'POST':
                    if request.is_json:
                        request_data = str(request.get_json())
                    else:
                        request_data = str(request.form)
                elif request.method == 'GET':
                    request_data = str(request.args)
                
                attacks = analyze_request(
                    user_id=user['user_id'],
                    username=user['username'],
                    role=user['role'],
                    ip_address=get_ip_address(),
                    request_data=request_data,
                    request_url=request.url,
                    user_agent=get_user_agent(),
                    session_id=session.get('session_id', '')
                )
                
                if attacks:
                    critical = [a for a in attacks if a.get('severity') == 'critical']
                    if critical:
                        db.execute_query("""UPDATE users SET is_blocked = TRUE, 
                                           blocked_reason = %s, blocked_at = NOW() 
                                           WHERE id = %s""", 
                                        (f"Auto-blocked: {critical[0]['type']}", user['user_id']))
                        clear_session()
                        return redirect(url_for('index'))
            except:
                pass
        
        auto_log_request()

# Index page
@app.route('/')
def index():
    return render_template('index.html')

# Role selection
@app.route('/select-role')
def select_role():
    return render_template('role_selection.html')

# Login page
@app.route('/login/<role>', methods=['GET', 'POST'])
def login(role):
    if request.method == 'POST':
        username = request.form.get('username')
        password = request.form.get('password')
        
        ip_address = get_ip_address()
        device = get_user_agent()
        
        from backend.database import Database
        db = Database()
        
        # Check if account is temporarily locked due to failed attempts
        lock_check = db.fetch_one("""SELECT failed_login_attempts, last_failed_login 
                                    FROM users WHERE username = %s AND role = %s""", (username, role))
        
        if lock_check:
            from datetime import datetime, timedelta
            failed_attempts = lock_check['failed_login_attempts'] or 0
            last_failed = lock_check['last_failed_login']
            
            # If 5+ failed attempts, check if 15 minutes have passed
            if failed_attempts >= 5:
                if last_failed and (datetime.now() - last_failed) < timedelta(minutes=15):
                    remaining_time = 15 - int((datetime.now() - last_failed).total_seconds() / 60)
                    return render_template('login.html', role=role, 
                                         error=f'Account temporarily locked. Try again in {remaining_time} minutes.')
                else:
                    # Reset failed attempts after 15 minutes
                    db.execute_query("""UPDATE users SET failed_login_attempts = 0, 
                                       last_failed_login = NULL WHERE username = %s""", (username,))
        
        user = authenticate_user(username, password, role)
        
        if user:
            # Check if user is blocked
            block_check = db.fetch_one("SELECT is_blocked, blocked_reason FROM users WHERE id = %s", (user['id'],))
            if block_check and block_check['is_blocked']:
                return render_template('login.html', role=role, 
                                     error=f'Account blocked: {block_check["blocked_reason"]}')
            
            # Check if user is suspended
            suspend_check = db.fetch_one("""SELECT is_suspended, suspension_until FROM users 
                                           WHERE id = %s""", (user['id'],))
            if suspend_check and suspend_check['is_suspended']:
                from datetime import datetime
                if suspend_check['suspension_until'] and suspend_check['suspension_until'] > datetime.now():
                    return render_template('login.html', role=role, 
                                         error=f'Account suspended until {suspend_check["suspension_until"]}')
                else:
                    # Suspension expired, lift it
                    db.execute_query("UPDATE users SET is_suspended = FALSE, suspension_until = NULL WHERE id = %s", 
                                   (user['id'],))
            
            # Reset failed login attempts on successful login
            db.execute_query("""UPDATE users SET failed_login_attempts = 0, 
                               last_failed_login = NULL WHERE id = %s""", (user['id'],))
            
            # PHASE 3: Track device login
            from backend.device_intelligence import track_device
            track_device(user['id'], username, device, ip_address)
            
            # Log successful login
            log_login(user['id'], username, ip_address, device, 'success')
            
            # Create session
            create_session(user['id'], username, role)
            session_id = str(uuid.uuid4())
            session['session_id'] = session_id
            
            # Create session log
            create_session_log(session_id, user['id'], username, ip_address, device)
            
            # Detect suspicious login
            detect_suspicious_login(user['id'], username, ip_address, device)
            
            # PHASE 3: Run IDS check on login
            from backend.intrusion_detection import detect_brute_force
            is_brute, confidence, details = detect_brute_force(user['id'], username, ip_address)
            if is_brute:
                from backend.intrusion_detection import log_attack
                log_attack(user['id'], username, ip_address, 'brute_force', 
                          str(details), confidence, 'high', 'hybrid', request.url, device)
            
            # Redirect based on role
            if role == 'admin':
                return redirect(url_for('admin_dashboard'))
            elif role == 'doctor':
                return redirect(url_for('doctor_dashboard'))
            elif role == 'lab_technician':
                return redirect(url_for('lab_dashboard'))
            else:
                return redirect(url_for('patient_dashboard'))
        else:
            # Increment failed login attempts
            db.execute_query("""UPDATE users SET failed_login_attempts = COALESCE(failed_login_attempts, 0) + 1,
                               last_failed_login = NOW() WHERE username = %s AND role = %s""", (username, role))
            
            # Check new failed attempt count
            attempt_check = db.fetch_one("SELECT failed_login_attempts FROM users WHERE username = %s AND role = %s", 
                                        (username, role))
            
            if attempt_check:
                attempts = attempt_check['failed_login_attempts'] or 0
                remaining = 5 - attempts
                
                if attempts >= 5:
                    error_msg = 'Too many failed attempts. Account locked for 15 minutes.'
                    # Create security alert
                    user_check = db.fetch_one("SELECT id FROM users WHERE username = %s AND role = %s", (username, role))
                    if user_check:
                        alert_query = """INSERT INTO alerts (user_id, username, alert_type, severity, description) 
                                        VALUES (%s, %s, 'brute_force_attempt', 'high', 
                                        'Account locked after 5 failed login attempts')"""
                        db.execute_query(alert_query, (user_check['id'], username))
                elif attempts >= 3:
                    error_msg = f'Invalid credentials. {remaining} attempts remaining before account lock.'
                else:
                    error_msg = 'Invalid credentials'
            else:
                error_msg = 'Invalid credentials'
            
            # Log failed login
            log_login(None, username, ip_address, device, 'failed')
            return render_template('login.html', role=role, error=error_msg)
    
    return render_template('login.html', role=role)

# Logout
@app.route('/logout')
def logout():
    if 'session_id' in session:
        end_session_log(session['session_id'])
    clear_session()
    return redirect(url_for('index'))

# Patient dashboard
@app.route('/patient/dashboard')
def patient_dashboard():
    if not is_authenticated():
        return redirect(url_for('login', role='patient'))
    
    user = get_current_user()
    if user['role'] != 'patient':
        return redirect(url_for('index'))
    
    return render_template('patient_dashboard.html', user=user)

# Patient medical records
@app.route('/patient/my_records')
def patient_my_records():
    if not is_authenticated():
        return redirect(url_for('login', role='patient'))
    
    user = get_current_user()
    if user['role'] != 'patient':
        return redirect(url_for('index'))
    
    from backend.database import Database
    db = Database()
    
    # Get patient's own medical record
    patient_record = db.fetch_one("SELECT * FROM patient_records WHERE patient_id = %s", (user['user_id'],))
    
    # Get patient's medical files
    files = db.fetch_all("SELECT * FROM patient_files WHERE patient_id = %s ORDER BY upload_date DESC", (user['user_id'],))
    
    return render_template('patient_records.html', user=user, patient_record=patient_record, files=files)

# Patient prescriptions
@app.route('/patient/my_prescriptions')
def patient_my_prescriptions():
    if not is_authenticated():
        return redirect(url_for('login', role='patient'))
    
    user = get_current_user()
    if user['role'] != 'patient':
        return redirect(url_for('index'))
    
    from backend.database import Database
    db = Database()
    
    # Get patient's prescriptions
    prescriptions = db.fetch_all("SELECT * FROM prescriptions WHERE patient_id = %s ORDER BY created_at DESC", (user['user_id'],))
    
    return render_template('patient_prescriptions.html', user=user, prescriptions=prescriptions)

# Patient lab results
@app.route('/patient/my_lab_results')
def patient_my_lab_results():
    if not is_authenticated():
        return redirect(url_for('login', role='patient'))
    
    user = get_current_user()
    if user['role'] != 'patient':
        return redirect(url_for('index'))
    
    from backend.database import Database
    db = Database()
    
    # Get patient's lab orders
    lab_orders = db.fetch_all("SELECT * FROM lab_orders WHERE patient_id = %s ORDER BY created_at DESC", (user['user_id'],))
    
    return render_template('patient_lab_results.html', user=user, lab_orders=lab_orders)

# Patient appointments
@app.route('/patient/my_appointments')
def patient_my_appointments():
    if not is_authenticated():
        return redirect(url_for('login', role='patient'))
    
    user = get_current_user()
    if user['role'] != 'patient':
        return redirect(url_for('index'))
    
    from backend.database import Database
    db = Database()
    
    # Get patient's appointments
    appointments = db.fetch_all("SELECT * FROM appointments WHERE patient_id = %s ORDER BY appointment_date DESC", (user['user_id'],))
    
    return render_template('patient_appointments.html', user=user, appointments=appointments)

# Patient download file
@app.route('/patient/download_file/<int:file_id>')
def patient_download_file(file_id):
    if not is_authenticated():
        return redirect(url_for('login', role='patient'))
    
    user = get_current_user()
    if user['role'] != 'patient':
        return redirect(url_for('index'))
    
    from backend.database import Database
    from flask import flash
    db = Database()
    
    # Get file info and verify it belongs to this patient
    file_info = db.fetch_one("SELECT * FROM patient_files WHERE id = %s AND patient_id = %s", (file_id, user['user_id']))
    
    if file_info:
        # Log file access
        log_file_access(user['user_id'], user['username'], file_info['file_name'], 'download')
        flash(f'File downloaded: {file_info["file_name"]}', 'success')
    else:
        flash('File not found or access denied', 'error')
    
    return redirect(url_for('patient_my_records'))

# Patient download lab result
@app.route('/patient/download_lab_result/<int:order_id>')
def patient_download_lab_result(order_id):
    if not is_authenticated():
        return redirect(url_for('login', role='patient'))
    
    user = get_current_user()
    if user['role'] != 'patient':
        return redirect(url_for('index'))
    
    from backend.database import Database
    from flask import flash
    db = Database()
    
    # Get lab order and verify it belongs to this patient
    order = db.fetch_one("SELECT * FROM lab_orders WHERE id = %s AND patient_id = %s", (order_id, user['user_id']))
    
    if order and order['status'] in ['uploaded', 'verified']:
        # Get lab result file
        result = db.fetch_one("SELECT * FROM lab_results WHERE lab_order_id = %s", (order_id,))
        if result:
            log_file_access(user['user_id'], user['username'], result['uploaded_file'], 'download')
            flash(f'Lab result downloaded: {result["uploaded_file"]}', 'success')
        else:
            flash('Result file not found', 'error')
    else:
        flash('Lab result not available yet', 'error')
    
    return redirect(url_for('patient_my_lab_results'))

# Doctor dashboard
@app.route('/doctor/dashboard')
def doctor_dashboard():
    if not is_authenticated():
        return redirect(url_for('login', role='doctor'))
    
    user = get_current_user()
    if user['role'] != 'doctor':
        return redirect(url_for('index'))
    
    return render_template('doctor_dashboard.html', user=user)

# Disease Prediction Page
@app.route('/doctor/disease_prediction')
def disease_prediction():
    if not is_authenticated():
        return redirect(url_for('login', role='doctor'))
    
    user = get_current_user()
    if user['role'] != 'doctor':
        return redirect(url_for('index'))
    
    return render_template('disease_prediction.html', user=user)

# View patient records
@app.route('/doctor/view_records')
def view_records():
    if not is_authenticated():
        return redirect(url_for('login', role='doctor'))
    
    user = get_current_user()
    if user['role'] != 'doctor':
        return redirect(url_for('index'))
    
    from backend.database import Database
    db = Database()
    # Get doctor's specialization
    doctor_query = "SELECT specialization FROM users WHERE id = %s"
    doctor = db.fetch_one(doctor_query, (user['user_id'],))
    
    if doctor and doctor['specialization']:
        # Filter patients by doctor's specialization
        query = "SELECT * FROM patient_records WHERE specialization = %s ORDER BY last_visit DESC"
        records = db.fetch_all(query, (doctor['specialization'],))
    else:
        records = []
    
    return render_template('view_records.html', records=records)

# View appointments schedule
@app.route('/doctor/view_schedule')
def view_schedule():
    if not is_authenticated():
        return redirect(url_for('login', role='doctor'))
    
    user = get_current_user()
    if user['role'] != 'doctor':
        return redirect(url_for('index'))
    
    from backend.database import Database
    db = Database()
    # Get doctor's appointments
    query = "SELECT * FROM appointments WHERE doctor_id = %s ORDER BY appointment_date DESC, appointment_time DESC"
    appointments = db.fetch_all(query, (user['user_id'],))
    
    return render_template('view_schedule.html', appointments=appointments)

# Schedule appointment
@app.route('/doctor/schedule_appointment', methods=['GET', 'POST'])
def schedule_appointment():
    if not is_authenticated():
        return redirect(url_for('login', role='doctor'))
    
    user = get_current_user()
    if user['role'] != 'doctor':
        return redirect(url_for('index'))
    
    from backend.database import Database
    db = Database()
    
    # Get doctor's specialization
    doctor_query = "SELECT specialization FROM users WHERE id = %s"
    doctor = db.fetch_one(doctor_query, (user['user_id'],))
    
    if request.method == 'POST':
        patient_id = request.form.get('patient_id')
        appointment_date = request.form.get('appointment_date')
        appointment_time = request.form.get('appointment_time')
        purpose = request.form.get('purpose')
        notes = request.form.get('notes', '')
        
        # Get patient name
        patient = db.fetch_one("SELECT username FROM users WHERE id = %s", (patient_id,))
        
        if patient:
            query = """INSERT INTO appointments (patient_id, patient_name, doctor_id, doctor_name, 
                       appointment_date, appointment_time, purpose, notes, status) 
                       VALUES (%s, %s, %s, %s, %s, %s, %s, %s, 'scheduled')"""
            db.execute_query(query, (patient_id, patient['username'], user['user_id'], 
                                    user['username'], appointment_date, appointment_time, purpose, notes))
            
            # Get patients by doctor's specialization
            if doctor and doctor['specialization']:
                patients = db.fetch_all("""SELECT u.id, u.username FROM users u 
                                          JOIN patient_records pr ON u.id = pr.patient_id 
                                          WHERE pr.specialization = %s ORDER BY u.username""", 
                                       (doctor['specialization'],))
            else:
                patients = []
            return render_template('schedule_appointment.html', patients=patients, success=True)
    
    # Get patients by doctor's specialization
    if doctor and doctor['specialization']:
        patients = db.fetch_all("""SELECT u.id, u.username FROM users u 
                                  JOIN patient_records pr ON u.id = pr.patient_id 
                                  WHERE pr.specialization = %s ORDER BY u.username""", 
                               (doctor['specialization'],))
    else:
        patients = []
    return render_template('schedule_appointment.html', patients=patients)

# Update prescription
@app.route('/doctor/update_prescription', methods=['GET', 'POST'])
def update_prescription():
    if not is_authenticated():
        return redirect(url_for('login', role='doctor'))
    
    user = get_current_user()
    if user['role'] != 'doctor':
        return redirect(url_for('index'))
    
    from backend.database import Database
    db = Database()
    
    # Get doctor's specialization
    doctor_query = "SELECT specialization FROM users WHERE id = %s"
    doctor = db.fetch_one(doctor_query, (user['user_id'],))
    
    if request.method == 'POST':
        patient_id = request.form.get('patient_id')
        diagnosis = request.form.get('diagnosis')
        medicines = request.form.get('medicines')
        notes = request.form.get('notes')
        
        # Get patient name
        patient = db.fetch_one("SELECT username FROM users WHERE id = %s", (patient_id,))
        
        if patient:
            query = """INSERT INTO prescriptions (patient_id, patient_name, doctor_id, doctor_name, 
                       diagnosis, medicines, notes) VALUES (%s, %s, %s, %s, %s, %s, %s)"""
            db.execute_query(query, (patient_id, patient['username'], user['user_id'], 
                                    user['username'], diagnosis, medicines, notes))
            
            # Add prescription to patient files
            from datetime import datetime
            file_name = f"Prescription_{user['username']}_{datetime.now().strftime('%Y%m%d_%H%M%S')}.pdf"
            file_query = """INSERT INTO patient_files (patient_id, file_name, file_type, upload_date) 
                           VALUES (%s, %s, 'PDF', NOW())"""
            db.execute_query(file_query, (patient_id, file_name))
            
            # Handle optional patient report upload
            if 'patient_report' in request.files:
                report_file = request.files['patient_report']
                if report_file and report_file.filename:
                    # Get file extension
                    file_ext = report_file.filename.rsplit('.', 1)[1].lower()
                    file_type = 'PDF' if file_ext == 'pdf' else 'Image'
                    report_name = f"Patient_Report_{patient['username']}_{datetime.now().strftime('%Y%m%d_%H%M%S')}.{file_ext}"
                    
                    # Add report to patient files
                    report_query = """INSERT INTO patient_files (patient_id, file_name, file_type, upload_date) 
                                     VALUES (%s, %s, %s, NOW())"""
                    db.execute_query(report_query, (patient_id, report_name, file_type))
            
            # Get patients by doctor's specialization
            if doctor and doctor['specialization']:
                patients = db.fetch_all("""SELECT u.id, u.username FROM users u 
                                          JOIN patient_records pr ON u.id = pr.patient_id 
                                          WHERE pr.specialization = %s ORDER BY u.username""", 
                                       (doctor['specialization'],))
            else:
                patients = []
            return render_template('update_prescription.html', patients=patients, success=True)
    
    # Get patients by doctor's specialization
    if doctor and doctor['specialization']:
        patients = db.fetch_all("""SELECT u.id, u.username FROM users u 
                                  JOIN patient_records pr ON u.id = pr.patient_id 
                                  WHERE pr.specialization = %s ORDER BY u.username""", 
                               (doctor['specialization'],))
    else:
        patients = []
    return render_template('update_prescription.html', patients=patients)

# Order lab tests
@app.route('/doctor/order_tests', methods=['GET', 'POST'])
def order_tests():
    if not is_authenticated():
        return redirect(url_for('login', role='doctor'))
    
    user = get_current_user()
    if user['role'] != 'doctor':
        return redirect(url_for('index'))
    
    from backend.database import Database
    db = Database()
    
    # Get doctor's specialization
    doctor_query = "SELECT specialization FROM users WHERE id = %s"
    doctor = db.fetch_one(doctor_query, (user['user_id'],))
    
    if request.method == 'POST':
        patient_id = request.form.get('patient_id')
        test_type = request.form.get('test_type')
        test_category = request.form.get('test_category')
        priority = request.form.get('priority')
        notes = request.form.get('notes', '')
        
        # Get patient name
        patient = db.fetch_one("SELECT username FROM users WHERE id = %s", (patient_id,))
        
        if patient:
            query = """INSERT INTO lab_orders (patient_id, patient_name, doctor_id, doctor_name, 
                       test_type, test_category, priority, status, notes) 
                       VALUES (%s, %s, %s, %s, %s, %s, %s, 'pending', %s)"""
            db.execute_query(query, (patient_id, patient['username'], user['user_id'], 
                                    user['username'], test_type, test_category, priority, notes))
            
            # Get patients by doctor's specialization
            if doctor and doctor['specialization']:
                patients = db.fetch_all("""SELECT u.id, u.username FROM users u 
                                          JOIN patient_records pr ON u.id = pr.patient_id 
                                          WHERE pr.specialization = %s ORDER BY u.username""", 
                                       (doctor['specialization'],))
            else:
                patients = []
            return render_template('order_tests.html', patients=patients, success=True)
    
    # Get patients by doctor's specialization
    if doctor and doctor['specialization']:
        patients = db.fetch_all("""SELECT u.id, u.username FROM users u 
                                  JOIN patient_records pr ON u.id = pr.patient_id 
                                  WHERE pr.specialization = %s ORDER BY u.username""", 
                               (doctor['specialization'],))
    else:
        patients = []
    return render_template('order_tests.html', patients=patients)

# View patient files
@app.route('/doctor/patient_files/<int:patient_id>')
def patient_files(patient_id):
    if not is_authenticated():
        return redirect(url_for('login', role='doctor'))
    
    user = get_current_user()
    if user['role'] != 'doctor':
        return redirect(url_for('index'))
    
    from backend.database import Database
    db = Database()
    
    # Get patient name
    patient = db.fetch_one("SELECT username FROM users WHERE id = %s", (patient_id,))
    patient_name = patient['username'] if patient else 'Unknown'
    
    # Get patient files
    query = "SELECT * FROM patient_files WHERE patient_id = %s ORDER BY upload_date DESC"
    files = db.fetch_all(query, (patient_id,))
    
    return render_template('patient_files.html', files=files, patient_name=patient_name)

# Download patient file
@app.route('/doctor/download_file/<int:file_id>')
def download_file(file_id):
    if not is_authenticated():
        return redirect(url_for('login', role='doctor'))
    
    user = get_current_user()
    if user['role'] != 'doctor':
        return redirect(url_for('index'))
    
    from backend.database import Database
    db = Database()
    
    # Get file info
    file_info = db.fetch_one("SELECT * FROM patient_files WHERE id = %s", (file_id,))
    
    if file_info:
        # Log file access
        log_file_access(user['user_id'], user['username'], file_info['file_name'], 'download')
        
        # Detect violations
        alerts = detect_file_access_violation(user['user_id'], user['username'], user['role'], 
                                             file_info['file_name'], 'download')
        
        # Simulate file download (in real app, send actual file)
        from flask import flash
        if alerts:
            flash('Security Alert: ' + ', '.join(alerts), 'warning')
        else:
            flash(f'File downloaded: {file_info["file_name"]}', 'success')
        
        return redirect(url_for('patient_files', patient_id=file_info['patient_id']))
    
    return redirect(url_for('view_records'))

# View all prescriptions
@app.route('/doctor/view_all_prescriptions')
def view_all_prescriptions():
    if not is_authenticated():
        return redirect(url_for('login', role='doctor'))
    
    user = get_current_user()
    if user['role'] != 'doctor':
        return redirect(url_for('index'))
    
    from backend.database import Database
    db = Database()
    # Get ALL prescriptions
    query = "SELECT * FROM prescriptions ORDER BY created_at DESC"
    prescriptions = db.fetch_all(query)
    
    return render_template('view_all_prescriptions.html', prescriptions=prescriptions)

# View all lab orders
@app.route('/doctor/view_all_lab_orders')
def view_all_lab_orders():
    if not is_authenticated():
        return redirect(url_for('login', role='doctor'))
    
    user = get_current_user()
    if user['role'] != 'doctor':
        return redirect(url_for('index'))
    
    from backend.database import Database
    db = Database()
    # Get ALL lab orders
    query = "SELECT * FROM lab_orders ORDER BY created_at DESC"
    lab_orders = db.fetch_all(query)
    
    return render_template('view_all_lab_orders.html', lab_orders=lab_orders)

# Lab order details
@app.route('/doctor/lab_order_details/<int:order_id>')
def lab_order_details(order_id):
    if not is_authenticated():
        return redirect(url_for('login', role='doctor'))
    
    user = get_current_user()
    if user['role'] != 'doctor':
        return redirect(url_for('index'))
    
    from backend.database import Database
    db = Database()
    
    # Get lab order details
    order = db.fetch_one("SELECT * FROM lab_orders WHERE id = %s", (order_id,))
    
    if not order:
        return redirect(url_for('view_all_lab_orders'))
    
    # Get lab result if available
    result = db.fetch_one("SELECT * FROM lab_results WHERE lab_order_id = %s", (order_id,))
    
    return render_template('lab_order_details.html', order=order, result=result)

# Lab Technician dashboard
@app.route('/lab/dashboard')
def lab_dashboard():
    if not is_authenticated():
        return redirect(url_for('login', role='lab_technician'))
    
    user = get_current_user()
    if user['role'] != 'lab_technician':
        return redirect(url_for('index'))
    
    from backend.database import Database
    db = Database()
    
    # Get pending orders
    pending_orders = db.fetch_all("SELECT * FROM lab_orders WHERE status = 'pending' ORDER BY priority DESC, created_at ASC")
    
    # Get assigned orders
    assigned_orders = db.fetch_all("""SELECT * FROM lab_orders 
                                      WHERE assigned_lab_technician = %s 
                                      AND status IN ('in_progress', 'uploaded') 
                                      ORDER BY priority DESC""", (user['user_id'],))
    
    # Get completed orders (today)
    completed_orders = db.fetch_all("""SELECT * FROM lab_orders 
                                       WHERE assigned_lab_technician = %s 
                                       AND status IN ('uploaded', 'verified') 
                                       AND DATE(completed_at) = CURDATE() 
                                       ORDER BY completed_at DESC""", (user['user_id'],))
    
    pending_count = len(pending_orders)
    progress_count = len([o for o in assigned_orders if o['status'] == 'in_progress'])
    completed_count = len(completed_orders)
    
    return render_template('lab_dashboard.html', 
                         user=user,
                         pending_orders=pending_orders,
                         assigned_orders=assigned_orders,
                         completed_orders=completed_orders,
                         pending_count=pending_count,
                         progress_count=progress_count,
                         completed_count=completed_count)

# Accept lab order
@app.route('/lab/accept_order/<int:order_id>', methods=['POST'])
def accept_order(order_id):
    if not is_authenticated():
        return jsonify({'error': 'Unauthorized'}), 401
    
    user = get_current_user()
    if user['role'] != 'lab_technician':
        return jsonify({'error': 'Unauthorized'}), 403
    
    from backend.database import Database
    from datetime import datetime, timedelta
    db = Database()
    
    # Update order status
    estimated_time = datetime.now() + timedelta(hours=2)
    query = """UPDATE lab_orders SET status = 'in_progress', 
               assigned_lab_technician = %s, 
               estimated_completion_time = %s,
               updated_at = NOW() 
               WHERE id = %s"""
    db.execute_query(query, (user['user_id'], estimated_time, order_id))
    
    # Log security action
    log_query = """INSERT INTO security_logs (user_id, action, risk_level, ip_address) 
                   VALUES (%s, %s, 'low', %s)"""
    db.execute_query(log_query, (user['user_id'], f'Accepted lab order #{order_id}', get_ip_address()))
    
    return jsonify({'success': True})

# Upload lab result
@app.route('/lab/upload_result/<int:order_id>', methods=['GET', 'POST'])
def upload_result(order_id):
    if not is_authenticated():
        return redirect(url_for('login', role='lab_technician'))
    
    user = get_current_user()
    if user['role'] != 'lab_technician':
        return redirect(url_for('index'))
    
    from backend.database import Database
    import os
    from werkzeug.utils import secure_filename
    db = Database()
    
    # Get order details
    order = db.fetch_one("SELECT * FROM lab_orders WHERE id = %s", (order_id,))
    
    if not order:
        return render_template('upload_result.html', error='Order not found')
    
    if request.method == 'POST':
        remarks = request.form.get('remarks', '')
        
        if 'result_file' in request.files:
            file = request.files['result_file']
            
            if file and file.filename:
                # Validate file
                allowed_extensions = {'pdf', 'png', 'jpg', 'jpeg'}
                file_ext = file.filename.rsplit('.', 1)[1].lower() if '.' in file.filename else ''
                
                if file_ext not in allowed_extensions:
                    return render_template('upload_result.html', order=order, error='Invalid file type')
                
                # Check file size (5MB max)
                file.seek(0, os.SEEK_END)
                file_size = file.tell()
                file.seek(0)
                
                if file_size > 5 * 1024 * 1024:
                    return render_template('upload_result.html', order=order, error='File too large (max 5MB)')
                
                # Generate secure filename
                from datetime import datetime
                filename = f"Lab_Result_{order['test_type'].replace(' ', '_')}_{order['patient_name']}_{datetime.now().strftime('%Y%m%d_%H%M%S')}.{file_ext}"
                filename = secure_filename(filename)
                
                # Create upload directory
                upload_dir = os.path.join('static', 'uploads', 'lab_reports')
                os.makedirs(upload_dir, exist_ok=True)
                
                # Save file
                filepath = os.path.join(upload_dir, filename)
                file.save(filepath)
                
                # Insert into lab_results
                result_query = """INSERT INTO lab_results (lab_order_id, uploaded_file, remarks, uploaded_by) 
                                 VALUES (%s, %s, %s, %s)"""
                db.execute_query(result_query, (order_id, filename, remarks, user['user_id']))
                
                # Update order status
                update_query = """UPDATE lab_orders SET status = 'uploaded', 
                                 completed_at = NOW(), updated_at = NOW() 
                                 WHERE id = %s"""
                db.execute_query(update_query, (order_id,))
                
                # Add to patient files
                file_type = 'PDF' if file_ext == 'pdf' else 'Image'
                patient_file_query = """INSERT INTO patient_files (patient_id, file_name, file_type, upload_date) 
                                       VALUES (%s, %s, %s, NOW())"""
                db.execute_query(patient_file_query, (order['patient_id'], filename, file_type))
                
                # Log security action
                log_query = """INSERT INTO security_logs (user_id, action, risk_level, ip_address) 
                               VALUES (%s, %s, 'low', %s)"""
                db.execute_query(log_query, (user['user_id'], f'Uploaded lab result for order #{order_id}', get_ip_address()))
                
                return redirect(url_for('lab_dashboard'))
    
    return render_template('upload_result.html', order=order)

# Admin dashboard
@app.route('/admin/dashboard')
def admin_dashboard():
    if not is_authenticated():
        return redirect(url_for('login', role='admin'))
    
    user = get_current_user()
    if user['role'] != 'admin':
        return redirect(url_for('index'))
    
    return render_template('admin_dashboard.html', user=user)

# Manage users
@app.route('/admin/manage_users')
def manage_users():
    if not is_authenticated():
        return redirect(url_for('login', role='admin'))
    
    user = get_current_user()
    if user['role'] != 'admin':
        return redirect(url_for('index'))
    
    from backend.database import Database
    db = Database()
    
    # Get all users
    users = db.fetch_all("SELECT * FROM users ORDER BY id DESC")
    
    # Count by role
    admin_count = len([u for u in users if u['role'] == 'admin'])
    doctor_count = len([u for u in users if u['role'] == 'doctor'])
    patient_count = len([u for u in users if u['role'] == 'patient'])
    lab_tech_count = len([u for u in users if u['role'] == 'lab_technician'])
    total_count = len(users)
    
    return render_template('manage_users.html', 
                         users=users,
                         admin_count=admin_count,
                         doctor_count=doctor_count,
                         patient_count=patient_count,
                         lab_tech_count=lab_tech_count,
                         total_count=total_count)

# Admin security dashboard
@app.route('/admin/security')
def admin_security():
    if not is_authenticated():
        return redirect(url_for('login', role='admin'))
    
    user = get_current_user()
    if user['role'] != 'admin':
        return redirect(url_for('index'))
    
    from backend.database import Database
    db = Database()
    
    # Get only latest 50 alerts to prevent page overload
    alerts = get_all_alerts(limit=50)
    suspicious_users = get_suspicious_users()
    active_sessions = get_active_sessions()
    
    # Get failed logins in last 24 hours
    failed_logins_query = """SELECT username, ip_address, device, timestamp 
                            FROM login_logs 
                            WHERE status = 'failed' 
                            AND timestamp >= DATE_SUB(NOW(), INTERVAL 24 HOUR)
                            ORDER BY timestamp DESC
                            LIMIT 50"""
    failed_logins = db.fetch_all(failed_logins_query)
    
    # Get suspended users
    suspended_query = """SELECT username, suspension_until FROM users 
                        WHERE is_suspended = TRUE AND suspension_until > NOW()"""
    suspended_users = db.fetch_all(suspended_query)
    
    # Get blocked users
    blocked_query = """SELECT username, blocked_reason, blocked_at FROM users 
                       WHERE is_blocked = TRUE"""
    blocked_users = db.fetch_all(blocked_query)
    
    return render_template('security_dashboard.html', 
                         user=user, 
                         alerts=alerts, 
                         suspicious_users=suspicious_users,
                         active_sessions=active_sessions,
                         failed_logins=failed_logins,
                         suspended_users=suspended_users,
                         blocked_users=blocked_users)

# System logs page
@app.route('/admin/system_logs')
def system_logs():
    if not is_authenticated():
        return redirect(url_for('login', role='admin'))
    
    user = get_current_user()
    if user['role'] != 'admin':
        return redirect(url_for('index'))
    
    from backend.database import Database
    db = Database()
    
    # Get login logs
    login_logs = db.fetch_all("""SELECT * FROM login_logs 
                                 ORDER BY timestamp DESC LIMIT 100""")
    
    # Get file access logs
    file_logs = db.fetch_all("""SELECT * FROM file_logs 
                                ORDER BY timestamp DESC LIMIT 100""")
    
    # Get behavior logs with username from users table
    behavior_logs = db.fetch_all("""SELECT bl.*, u.username 
                                    FROM behavior_logs bl
                                    LEFT JOIN users u ON bl.user_id = u.id
                                    ORDER BY bl.timestamp DESC LIMIT 100""")
    
    return render_template('system_logs.html',
                         user=user,
                         login_logs=login_logs,
                         file_logs=file_logs,
                         behavior_logs=behavior_logs)

# ML Model Management page
@app.route('/admin/ml_model')
def ml_model_management():
    if not is_authenticated():
        return redirect(url_for('login', role='admin'))
    
    user = get_current_user()
    if user['role'] != 'admin':
        return redirect(url_for('index'))
    
    return render_template('ml_model_management.html', user=user)

# Malicious Activity Monitor page
@app.route('/admin/malicious_activity')
def malicious_activity():
    if not is_authenticated():
        return redirect(url_for('login', role='admin'))
    
    user = get_current_user()
    if user['role'] != 'admin':
        return redirect(url_for('index'))
    
    from backend.malicious_detector import get_malicious_activity_stats, get_recent_attacks, get_top_attackers
    from backend.database import Database
    
    db = Database()
    
    # Get statistics
    stats = get_malicious_activity_stats(hours=24)
    
    # Get recent attacks
    attacks = get_recent_attacks(hours=24, limit=100)
    
    # Get top attackers
    top_attackers = get_top_attackers(hours=24, limit=10)
    
    # Count auto-blocked users
    blocked_query = """SELECT COUNT(*) as count FROM users 
                       WHERE is_blocked = TRUE 
                       AND blocked_reason LIKE 'Auto-blocked:%'"""
    blocked_result = db.fetch_one(blocked_query)
    blocked_count = blocked_result['count'] if blocked_result else 0
    
    return render_template('malicious_activity.html', 
                         user=user,
                         stats=stats,
                         attacks=attacks,
                         top_attackers=top_attackers,
                         blocked_count=blocked_count)

# File access simulation
@app.route('/file/access', methods=['POST'])
def file_access():
    if not is_authenticated():
        return jsonify({'error': 'Unauthorized'}), 401
    
    user = get_current_user()
    file_name = request.json.get('file_name')
    action = request.json.get('action', 'view')
    
    # Log file access
    log_file_access(user['user_id'], user['username'], file_name, action)
    
    # Detect violations
    alerts = detect_file_access_violation(user['user_id'], user['username'], user['role'], file_name, action)
    
    return jsonify({'success': True, 'alerts': alerts})

# Data modification simulation
@app.route('/data/modify', methods=['POST'])
def data_modify():
    if not is_authenticated():
        return jsonify({'error': 'Unauthorized'}), 401
    
    user = get_current_user()
    table_name = request.json.get('table_name')
    field_name = request.json.get('field_name')
    old_value = request.json.get('old_value')
    new_value = request.json.get('new_value')
    
    # Log modification
    log_data_modification(user['user_id'], user['username'], table_name, field_name, old_value, new_value)
    
    # Detect tampering
    alerts = detect_data_tampering(user['user_id'], user['username'], table_name, field_name)
    
    return jsonify({'success': True, 'alerts': alerts})

# ML Anomaly detection API
@app.route('/api/detect_anomaly', methods=['POST'])
def api_detect_anomaly():
    data = request.json
    user_id = data.get('user_id')
    
    if not user_id:
        return jsonify({'error': 'user_id required'}), 400
    
    result = detect_anomaly(user_id)
    return jsonify(result)

# Run behavior analysis
@app.route('/api/analyze_behavior/<int:user_id>')
def analyze_behavior(user_id):
    if not is_authenticated():
        return jsonify({'error': 'Unauthorized'}), 401
    
    user = get_current_user()
    if user['role'] != 'admin':
        return jsonify({'error': 'Admin only'}), 403
    
    from backend.database import Database
    db = Database()
    query = "SELECT username FROM users WHERE id = %s"
    target_user = db.fetch_one(query, (user_id,))
    
    if target_user:
        alerts = detect_behavior_anomaly(user_id, target_user['username'])
        return jsonify({'success': True, 'alerts': alerts})
    
    return jsonify({'error': 'User not found'}), 404

# User analysis page
@app.route('/admin/analyze_user/<username>')
def analyze_user_page(username):
    if not is_authenticated():
        return redirect(url_for('login', role='admin'))
    
    user = get_current_user()
    if user['role'] != 'admin':
        return redirect(url_for('index'))
    
    from backend.database import Database
    db = Database()
    
    # Get user ID
    query = "SELECT id FROM users WHERE username = %s"
    target_user = db.fetch_one(query, (username,))
    
    if not target_user:
        return render_template('user_analysis.html', username=username, error='User not found')
    
    user_id = target_user['id']
    
    # Run ML anomaly detection
    result = detect_anomaly(user_id)
    
    # Get alert count for this user (last 24h)
    alert_query = """SELECT COUNT(*) as count FROM alerts 
                     WHERE user_id = %s 
                     AND timestamp >= DATE_SUB(NOW(), INTERVAL 24 HOUR)"""
    alert_data = db.fetch_one(alert_query, (user_id,))
    alert_count = alert_data['count'] if alert_data else 0
    
    # Determine risk level based on anomaly score, alert count, and metrics
    if result.get('is_anomaly'):
        score = result.get('anomaly_score', 0)
        downloads = result.get('features', {}).get('downloads', 0)
        actions = result.get('features', {}).get('actions', 0)
        
        # CRITICAL: Very high score OR excessive alerts OR excessive downloads
        if score >= 0.8 or alert_count >= 20 or downloads >= 25 or actions >= 60:
            risk_level = 'CRITICAL'
        # HIGH: High score OR many alerts OR high downloads
        elif score >= 0.6 or alert_count >= 10 or downloads >= 15 or actions >= 45:
            risk_level = 'HIGH'
        # MEDIUM: Medium score OR some alerts
        elif score >= 0.4 or alert_count >= 5 or downloads >= 10:
            risk_level = 'MEDIUM'
        else:
            risk_level = 'LOW'
    else:
        # Even if ML says normal, check alert count and metrics
        downloads = result.get('features', {}).get('downloads', 0)
        actions = result.get('features', {}).get('actions', 0)
        
        if alert_count >= 20 or downloads >= 25 or actions >= 60:
            risk_level = 'CRITICAL'
            result['is_anomaly'] = True  # Override ML decision
        elif alert_count >= 10 or downloads >= 15 or actions >= 45:
            risk_level = 'HIGH'
            result['is_anomaly'] = True  # Override ML decision
        elif alert_count >= 5 or downloads >= 10:
            risk_level = 'MEDIUM'
        else:
            risk_level = 'NORMAL'
    
    result['risk_level'] = risk_level
    
    return render_template('user_analysis.html', 
                         username=username, 
                         result=result, 
                         alert_count=alert_count)

# Force logout
@app.route('/api/force_logout/<session_id>', methods=['POST'])
def api_force_logout(session_id):
    if not is_authenticated():
        return jsonify({'error': 'Unauthorized'}), 401
    
    user = get_current_user()
    if user['role'] != 'admin':
        return jsonify({'error': 'Admin only'}), 403
    
    force_logout_session(session_id)
    return jsonify({'success': True, 'message': 'Session terminated'})

# Train ML model endpoint
@app.route('/api/train_model', methods=['POST'])
def api_train_model():
    if not is_authenticated():
        return jsonify({'error': 'Unauthorized'}), 401
    
    user = get_current_user()
    if user['role'] != 'admin':
        return jsonify({'error': 'Admin only'}), 403
    
    try:
        train_model()
        return jsonify({'success': True, 'message': 'Model trained successfully'})
    except Exception as e:
        return jsonify({'error': str(e)}), 500

# Suspend user for 24 hours
@app.route('/api/suspend_user/<username>', methods=['POST'])
def suspend_user(username):
    if not is_authenticated():
        return jsonify({'error': 'Unauthorized'}), 401
    
    user = get_current_user()
    if user['role'] != 'admin':
        return jsonify({'error': 'Admin only'}), 403
    
    from backend.database import Database
    from datetime import datetime, timedelta
    db = Database()
    
    # Get user ID
    query = "SELECT id FROM users WHERE username = %s"
    target_user = db.fetch_one(query, (username,))
    
    if not target_user:
        return jsonify({'error': 'User not found'}), 404
    
    user_id = target_user['id']
    suspension_until = datetime.now() + timedelta(hours=24)
    
    # Suspend user
    update_query = """UPDATE users SET is_suspended = TRUE, suspension_until = %s 
                     WHERE id = %s"""
    db.execute_query(update_query, (suspension_until, user_id))
    
    # Log suspension
    log_query = """INSERT INTO user_suspensions (user_id, username, suspended_by, 
                   suspension_reason, suspension_until) 
                   VALUES (%s, %s, %s, %s, %s)"""
    db.execute_query(log_query, (user_id, username, user['username'], 
                                 'Suspicious activity detected', suspension_until))
    
    # Force logout all sessions
    logout_query = "UPDATE sessions SET is_active = FALSE WHERE username = %s"
    db.execute_query(logout_query, (username,))
    
    return jsonify({'success': True, 'message': f'User suspended until {suspension_until}'})

# Lift suspension
@app.route('/api/unsuspend_user/<username>', methods=['POST'])
def unsuspend_user(username):
    if not is_authenticated():
        return jsonify({'error': 'Unauthorized'}), 401
    
    user = get_current_user()
    if user['role'] != 'admin':
        return jsonify({'error': 'Admin only'}), 403
    
    from backend.database import Database
    db = Database()
    
    # Unsuspend user
    update_query = """UPDATE users SET is_suspended = FALSE, suspension_until = NULL 
                     WHERE username = %s"""
    db.execute_query(update_query, (username,))
    
    # Update suspension log
    log_query = """UPDATE user_suspensions SET status = 'lifted', 
                   unsuspended_at = NOW(), unsuspended_by = %s 
                   WHERE username = %s AND status = 'active'"""
    db.execute_query(log_query, (user['username'], username))
    
    return jsonify({'success': True, 'message': 'Suspension lifted'})

# Permanently block user
@app.route('/api/block_user/<username>', methods=['POST'])
def block_user(username):
    if not is_authenticated():
        return jsonify({'error': 'Unauthorized'}), 401
    
    user = get_current_user()
    if user['role'] != 'admin':
        return jsonify({'error': 'Admin only'}), 403
    
    from backend.database import Database
    from datetime import datetime
    db = Database()
    
    reason = request.json.get('reason', 'Repeated suspicious activity')
    
    # Block user
    update_query = """UPDATE users SET is_blocked = TRUE, blocked_reason = %s, 
                     blocked_at = NOW(), is_suspended = FALSE, suspension_until = NULL 
                     WHERE username = %s"""
    db.execute_query(update_query, (reason, username))
    
    # Force logout all sessions
    logout_query = "UPDATE sessions SET is_active = FALSE WHERE username = %s"
    db.execute_query(logout_query, (username,))
    
    return jsonify({'success': True, 'message': 'User permanently blocked'})

# Unblock user
@app.route('/api/unblock_user/<username>', methods=['POST'])
def unblock_user(username):
    if not is_authenticated():
        return jsonify({'error': 'Unauthorized'}), 401
    
    user = get_current_user()
    if user['role'] != 'admin':
        return jsonify({'error': 'Admin only'}), 403
    
    from backend.database import Database
    db = Database()
    
    # Unblock user - Reset ALL blocking flags
    update_query = """UPDATE users SET 
                     is_blocked = FALSE, 
                     blocked_reason = NULL, 
                     blocked_at = NULL,
                     is_suspended = FALSE,
                     suspension_until = NULL,
                     failed_login_attempts = 0,
                     last_failed_login = NULL
                     WHERE username = %s"""
    db.execute_query(update_query, (username,))
    
    return jsonify({'success': True, 'message': 'User unblocked'})

# Get user statistics
@app.route('/api/user_statistics')
def user_statistics():
    if not is_authenticated():
        return jsonify({'error': 'Unauthorized'}), 401
    
    user = get_current_user()
    if user['role'] != 'admin':
        return jsonify({'error': 'Admin only'}), 403
    
    from backend.database import Database
    db = Database()
    
    stats = {}
    stats['total'] = db.fetch_one("SELECT COUNT(*) as count FROM users")['count']
    stats['active'] = db.fetch_one("SELECT COUNT(*) as count FROM users WHERE is_suspended = FALSE AND is_blocked = FALSE")['count']
    stats['suspended'] = db.fetch_one("SELECT COUNT(*) as count FROM users WHERE is_suspended = TRUE")['count']
    stats['online'] = db.fetch_one("SELECT COUNT(*) as count FROM users WHERE is_online = TRUE")['count']
    stats['high_risk'] = db.fetch_one("SELECT COUNT(*) as count FROM users WHERE risk_level IN ('HIGH', 'CRITICAL')")['count']
    stats['failed_logins'] = db.fetch_one("SELECT COUNT(*) as count FROM login_logs WHERE status = 'failed' AND timestamp >= DATE_SUB(NOW(), INTERVAL 24 HOUR)")['count']
    
    return jsonify(stats)

# Get user details
@app.route('/api/user/<int:user_id>')
def get_user_details(user_id):
    if not is_authenticated():
        return jsonify({'error': 'Unauthorized'}), 401
    
    user = get_current_user()
    if user['role'] != 'admin':
        return jsonify({'error': 'Admin only'}), 403
    
    from backend.database import Database
    db = Database()
    
    user_data = db.fetch_one("SELECT * FROM users WHERE id = %s", (user_id,))
    if not user_data:
        return jsonify({'error': 'User not found'}), 404
    
    # Get recent activities
    activities = db.fetch_all("""SELECT action, timestamp FROM behavior_logs 
                                 WHERE user_id = %s ORDER BY timestamp DESC LIMIT 10""", (user_id,))
    
    # Convert datetime to string
    if user_data.get('created_at'):
        user_data['created_at'] = user_data['created_at'].strftime('%Y-%m-%d %H:%M:%S')
    if user_data.get('last_login'):
        user_data['last_login'] = user_data['last_login'].strftime('%Y-%m-%d %H:%M:%S')
    if user_data.get('last_activity'):
        user_data['last_activity'] = user_data['last_activity'].strftime('%Y-%m-%d %H:%M:%S')
    
    for activity in activities:
        if activity.get('timestamp'):
            activity['timestamp'] = activity['timestamp'].strftime('%Y-%m-%d %H:%M:%S')
    
    user_data['recent_activities'] = activities
    
    return jsonify(user_data)

# Add new user
@app.route('/api/add_user', methods=['POST'])
def add_user():
    if not is_authenticated():
        return jsonify({'error': 'Unauthorized'}), 401
    
    user = get_current_user()
    if user['role'] != 'admin':
        return jsonify({'error': 'Admin only'}), 403
    
    from backend.database import Database
    import hashlib
    db = Database()
    
    data = request.json
    username = data.get('username')
    password = data.get('password')
    full_name = data.get('full_name')
    role = data.get('role')
    department = data.get('department')
    specialization = data.get('specialization')
    email = data.get('email')
    phone = data.get('phone')
    
    # Validate required fields
    if not username or not password or not role:
        return jsonify({'error': 'Username, password, and role are required'}), 400
    
    # Check if username exists
    existing = db.fetch_one("SELECT id FROM users WHERE username = %s", (username,))
    if existing:
        return jsonify({'error': 'Username already exists'}), 400
    
    # Hash password
    hashed_password = hashlib.sha256(password.encode()).hexdigest()
    
    # Insert user
    query = """INSERT INTO users (username, password, role, full_name, department, 
               specialization, email, phone, created_at) 
               VALUES (%s, %s, %s, %s, %s, %s, %s, %s, NOW())"""
    db.execute_query(query, (username, hashed_password, role, full_name, department, 
                            specialization, email, phone))
    
    return jsonify({'success': True, 'message': 'User created successfully'})

# Edit user
@app.route('/api/edit_user/<int:user_id>', methods=['POST'])
def edit_user(user_id):
    if not is_authenticated():
        return jsonify({'error': 'Unauthorized'}), 401
    
    user = get_current_user()
    if user['role'] != 'admin':
        return jsonify({'error': 'Admin only'}), 403
    
    from backend.database import Database
    db = Database()
    
    data = request.json
    full_name = data.get('full_name')
    department = data.get('department')
    specialization = data.get('specialization')
    email = data.get('email')
    phone = data.get('phone')
    role = data.get('role')
    
    # Update user
    query = """UPDATE users SET full_name = %s, department = %s, specialization = %s, 
               email = %s, phone = %s, role = %s WHERE id = %s"""
    db.execute_query(query, (full_name, department, specialization, email, phone, role, user_id))
    
    return jsonify({'success': True, 'message': 'User updated successfully'})

# Reset password
@app.route('/api/reset_password/<int:user_id>', methods=['POST'])
def reset_password(user_id):
    if not is_authenticated():
        return jsonify({'error': 'Unauthorized'}), 401
    
    user = get_current_user()
    if user['role'] != 'admin':
        return jsonify({'error': 'Admin only'}), 403
    
    from backend.database import Database
    import hashlib
    db = Database()
    
    data = request.json
    new_password = data.get('password')
    
    if not new_password:
        return jsonify({'error': 'Password is required'}), 400
    
    # Hash password
    hashed_password = hashlib.sha256(new_password.encode()).hexdigest()
    
    # Update password
    query = "UPDATE users SET password = %s WHERE id = %s"
    db.execute_query(query, (hashed_password, user_id))
    
    return jsonify({'success': True, 'message': 'Password reset successfully'})

# Delete user
@app.route('/api/delete_user/<int:user_id>', methods=['POST'])
def delete_user(user_id):
    if not is_authenticated():
        return jsonify({'error': 'Unauthorized'}), 401
    
    user = get_current_user()
    if user['role'] != 'admin':
        return jsonify({'error': 'Admin only'}), 403
    
    from backend.database import Database
    db = Database()
    
    # Prevent deleting self
    if user_id == user['user_id']:
        return jsonify({'error': 'Cannot delete your own account'}), 400
    
    # Delete user
    query = "DELETE FROM users WHERE id = %s"
    db.execute_query(query, (user_id,))
    
    return jsonify({'success': True, 'message': 'User deleted successfully'})

# ============================================================================
# PHASE 3: NEW ML-BASED CYBERSECURITY API ENDPOINTS
# ============================================================================

# Advanced ML Anomaly Detection
@app.route('/api/ml/analyze_advanced/<int:user_id>', methods=['POST'])
def api_ml_analyze_advanced(user_id):
    if not is_authenticated():
        return jsonify({'error': 'Unauthorized'}), 401
    
    user = get_current_user()
    if user['role'] != 'admin':
        return jsonify({'error': 'Admin only'}), 403
    
    from backend.database import Database
    from backend.ml_advanced import detect_advanced_anomaly
    
    db = Database()
    target_user = db.fetch_one("SELECT username FROM users WHERE id = %s", (user_id,))
    
    if not target_user:
        return jsonify({'error': 'User not found'}), 404
    
    result = detect_advanced_anomaly(user_id, target_user['username'])
    return jsonify(result)

# Calculate Risk Score
@app.route('/api/risk/calculate/<int:user_id>', methods=['POST'])
def api_risk_calculate(user_id):
    if not is_authenticated():
        return jsonify({'error': 'Unauthorized'}), 401
    
    user = get_current_user()
    if user['role'] != 'admin':
        return jsonify({'error': 'Admin only'}), 403
    
    from backend.database import Database
    from backend.risk_engine import calculate_user_risk
    
    db = Database()
    target_user = db.fetch_one("SELECT username FROM users WHERE id = %s", (user_id,))
    
    if not target_user:
        return jsonify({'error': 'User not found'}), 404
    
    result = calculate_user_risk(user_id, target_user['username'])
    return jsonify(result)

# Intrusion Detection
@app.route('/api/ids/analyze', methods=['POST'])
def api_ids_analyze():
    if not is_authenticated():
        return jsonify({'error': 'Unauthorized'}), 401
    
    user = get_current_user()
    from backend.intrusion_detection import analyze_request
    
    data = request.json
    attacks = analyze_request(
        user_id=user['user_id'],
        username=user['username'],
        role=user['role'],
        ip_address=get_ip_address(),
        request_data=data.get('payload', ''),
        request_url=data.get('url', ''),
        user_agent=get_user_agent(),
        session_id=session.get('session_id', '')
    )
    
    return jsonify({'attacks': attacks, 'count': len(attacks)})

# Get Attack Statistics
@app.route('/api/ids/statistics')
def api_ids_statistics():
    if not is_authenticated():
        return jsonify({'error': 'Unauthorized'}), 401
    
    user = get_current_user()
    if user['role'] != 'admin':
        return jsonify({'error': 'Admin only'}), 403
    
    from backend.intrusion_detection import get_attack_statistics, get_recent_attacks
    
    stats = get_attack_statistics(hours=24)
    recent = get_recent_attacks(hours=24, limit=20)
    
    return jsonify({'statistics': stats, 'recent_attacks': recent})

# Device Tracking
@app.route('/api/device/track', methods=['POST'])
def api_device_track():
    if not is_authenticated():
        return jsonify({'error': 'Unauthorized'}), 401
    
    user = get_current_user()
    from backend.device_intelligence import track_device
    
    result = track_device(
        user_id=user['user_id'],
        username=user['username'],
        user_agent=get_user_agent(),
        ip_address=get_ip_address()
    )
    
    return jsonify(result if result else {'error': 'Tracking failed'})

# Get User Devices
@app.route('/api/device/list/<int:user_id>')
def api_device_list(user_id):
    if not is_authenticated():
        return jsonify({'error': 'Unauthorized'}), 401
    
    user = get_current_user()
    if user['role'] != 'admin' and user['user_id'] != user_id:
        return jsonify({'error': 'Unauthorized'}), 403
    
    from backend.device_intelligence import get_user_devices
    devices = get_user_devices(user_id)
    
    # Convert datetime to string
    for device in devices:
        if device.get('first_seen'):
            device['first_seen'] = device['first_seen'].strftime('%Y-%m-%d %H:%M:%S')
        if device.get('last_seen'):
            device['last_seen'] = device['last_seen'].strftime('%Y-%m-%d %H:%M:%S')
    
    return jsonify({'devices': devices})

# Get Notifications
@app.route('/api/notifications/get')
def api_notifications_get():
    if not is_authenticated():
        return jsonify({'error': 'Unauthorized'}), 401
    
    user = get_current_user()
    from backend.notification_service import get_user_notifications, get_unread_count
    
    unread_only = request.args.get('unread_only', 'false').lower() == 'true'
    limit = int(request.args.get('limit', 50))
    
    notifications = get_user_notifications(user['user_id'], unread_only, limit)
    unread_count = get_unread_count(user['user_id'])
    
    # Convert datetime to string and add priority field (use severity as priority)
    for notif in notifications:
        if notif.get('created_at'):
            notif['created_at'] = notif['created_at'].strftime('%Y-%m-%d %H:%M:%S')
        if notif.get('read_at'):
            notif['read_at'] = notif['read_at'].strftime('%Y-%m-%d %H:%M:%S')
        # Add priority field based on severity
        notif['priority'] = notif.get('severity', 'medium')
    
    return jsonify({'notifications': notifications, 'unread_count': unread_count})

# Mark Notification as Read
@app.route('/api/notifications/mark_read/<int:notification_id>', methods=['POST'])
def api_notifications_mark_read(notification_id):
    if not is_authenticated():
        return jsonify({'error': 'Unauthorized'}), 401
    
    from backend.notification_service import mark_notification_read
    success = mark_notification_read(notification_id)
    
    return jsonify({'success': success})

# Mark All Notifications as Read
@app.route('/api/notifications/mark_all_read', methods=['POST'])
def api_notifications_mark_all_read():
    if not is_authenticated():
        return jsonify({'error': 'Unauthorized'}), 401
    
    user = get_current_user()
    from backend.notification_service import mark_all_read
    success = mark_all_read(user['user_id'])
    
    return jsonify({'success': success})

# Audit Log Search
@app.route('/api/audit/search', methods=['POST'])
def api_audit_search():
    if not is_authenticated():
        return jsonify({'error': 'Unauthorized'}), 401
    
    user = get_current_user()
    if user['role'] != 'admin':
        return jsonify({'error': 'Admin only'}), 403
    
    from backend.audit_service import search_audit_logs, get_audit_count
    
    filters = request.json.get('filters', {})
    limit = request.json.get('limit', 100)
    offset = request.json.get('offset', 0)
    
    logs = search_audit_logs(filters, limit, offset)
    total = get_audit_count(filters)
    
    # Convert datetime to string
    for log in logs:
        if log.get('created_at'):
            log['created_at'] = log['created_at'].strftime('%Y-%m-%d %H:%M:%S')
    
    return jsonify({'logs': logs, 'total': total, 'limit': limit, 'offset': offset})

# Audit Statistics
@app.route('/api/audit/statistics')
def api_audit_statistics():
    if not is_authenticated():
        return jsonify({'error': 'Unauthorized'}), 401
    
    user = get_current_user()
    if user['role'] != 'admin':
        return jsonify({'error': 'Admin only'}), 403
    
    from backend.audit_service import get_audit_statistics
    
    hours = int(request.args.get('hours', 24))
    stats = get_audit_statistics(hours)
    
    return jsonify(stats)

# Export Audit Logs
@app.route('/api/audit/export', methods=['POST'])
def api_audit_export():
    if not is_authenticated():
        return jsonify({'error': 'Unauthorized'}), 401
    
    user = get_current_user()
    if user['role'] != 'admin':
        return jsonify({'error': 'Admin only'}), 403
    
    from backend.audit_service import export_audit_logs_csv
    from flask import Response
    
    filters = request.json.get('filters', {})
    limit = request.json.get('limit', 1000)
    
    csv_data = export_audit_logs_csv(filters, limit)
    
    if not csv_data:
        return jsonify({'error': 'No data to export'}), 404
    
    return Response(
        csv_data,
        mimetype='text/csv',
        headers={'Content-Disposition': 'attachment; filename=audit_logs.csv'}
    )

# Get High Risk Users
@app.route('/api/risk/high_risk_users')
def api_risk_high_risk_users():
    if not is_authenticated():
        return jsonify({'error': 'Unauthorized'}), 401
    
    user = get_current_user()
    if user['role'] != 'admin':
        return jsonify({'error': 'Admin only'}), 403
    
    from backend.risk_engine import get_highest_risk_users
    
    limit = int(request.args.get('limit', 10))
    users = get_highest_risk_users(limit)
    
    # Convert datetime to string
    for u in users:
        if u.get('calculated_at'):
            u['calculated_at'] = u['calculated_at'].strftime('%Y-%m-%d %H:%M:%S')
    
    return jsonify({'users': users})

# Get ML Anomaly History
@app.route('/api/ml/anomaly_history/<int:user_id>')
def api_ml_anomaly_history(user_id):
    if not is_authenticated():
        return jsonify({'error': 'Unauthorized'}), 401
    
    user = get_current_user()
    if user['role'] != 'admin':
        return jsonify({'error': 'Admin only'}), 403
    
    from backend.ml_advanced import get_anomaly_history
    
    days = int(request.args.get('days', 7))
    history = get_anomaly_history(user_id, days)
    
    # Convert datetime to string
    for h in history:
        if h.get('detection_timestamp'):
            h['detection_timestamp'] = h['detection_timestamp'].strftime('%Y-%m-%d %H:%M:%S')
    
    return jsonify({'history': history})

# Train Advanced ML Model
@app.route('/api/ml/train_advanced', methods=['POST'])
def api_ml_train_advanced():
    if not is_authenticated():
        return jsonify({'error': 'Unauthorized'}), 401
    
    user = get_current_user()
    if user['role'] != 'admin':
        return jsonify({'error': 'Admin only'}), 403
    
    try:
        from backend.ml_advanced import train_advanced_model
        train_advanced_model()
        return jsonify({'success': True, 'message': 'Advanced ML model trained successfully'})
    except Exception as e:
        return jsonify({'error': str(e)}), 500

# ML Security Dashboard (Phase 4)
@app.route('/admin/ml_security')
def ml_security_dashboard():
    if not is_authenticated():
        return redirect(url_for('login', role='admin'))
    
    user = get_current_user()
    if user['role'] != 'admin':
        return redirect(url_for('index'))
    
    return render_template('ml_security_dashboard.html', user=user)

# Audit Center (Phase 4)
@app.route('/admin/audit_center')
def audit_center():
    if not is_authenticated():
        return redirect(url_for('login', role='admin'))
    
    user = get_current_user()
    if user['role'] != 'admin':
        return redirect(url_for('index'))
    
    return render_template('audit_center.html', user=user)

# Notifications Page (Phase 4)
@app.route('/notifications')
def notifications_page():
    if not is_authenticated():
        return redirect(url_for('index'))
    
    user = get_current_user()
    return render_template('notifications.html', user=user)

# Get Dashboard Analytics
@app.route('/api/analytics/dashboard')
def api_analytics_dashboard():
    if not is_authenticated():
        return jsonify({'error': 'Unauthorized'}), 401
    
    user = get_current_user()
    if user['role'] != 'admin':
        return jsonify({'error': 'Admin only'}), 403
    
    from backend.database import Database
    db = Database()
    
    analytics = {}
    
    # ML Anomalies (24h)
    query = "SELECT COUNT(*) as count FROM ml_anomaly_logs WHERE detection_timestamp >= DATE_SUB(NOW(), INTERVAL 24 HOUR) AND is_anomaly = TRUE"
    result = db.fetch_one(query)
    analytics['ml_anomalies'] = result['count'] if result else 0
    
    # Attacks (24h)
    query = "SELECT COUNT(*) as count FROM attack_logs WHERE detected_at >= DATE_SUB(NOW(), INTERVAL 24 HOUR)"
    result = db.fetch_one(query)
    analytics['total_attacks'] = result['count'] if result else 0
    
    # Attack types breakdown
    query = """SELECT attack_type, COUNT(*) as count FROM attack_logs 
               WHERE detected_at >= DATE_SUB(NOW(), INTERVAL 24 HOUR) 
               GROUP BY attack_type"""
    attack_types_data = db.fetch_all(query)
    analytics['attack_types'] = {row['attack_type']: row['count'] for row in attack_types_data}
    
    # High Risk Users
    query = "SELECT COUNT(*) as count FROM risk_scores WHERE threat_level IN ('HIGH', 'CRITICAL') AND calculated_at >= DATE_SUB(NOW(), INTERVAL 24 HOUR)"
    result = db.fetch_one(query)
    analytics['high_risk_users'] = result['count'] if result else 0
    
    # Risk distribution
    query = """SELECT threat_level, COUNT(*) as count FROM risk_scores 
               WHERE calculated_at >= DATE_SUB(NOW(), INTERVAL 24 HOUR) 
               GROUP BY threat_level"""
    risk_data = db.fetch_all(query)
    analytics['risk_distribution'] = {row['threat_level']: row['count'] for row in risk_data}
    
    # Total devices
    query = "SELECT COUNT(DISTINCT device_fingerprint) as count FROM device_tracking"
    result = db.fetch_one(query)
    analytics['total_devices'] = result['count'] if result else 0
    
    # Active sessions
    query = "SELECT COUNT(*) as count FROM sessions WHERE is_active = TRUE"
    result = db.fetch_one(query)
    analytics['active_sessions'] = result['count'] if result else 0
    
    # Total logins (24h)
    query = "SELECT COUNT(*) as count FROM login_logs WHERE timestamp >= DATE_SUB(NOW(), INTERVAL 24 HOUR)"
    result = db.fetch_one(query)
    analytics['total_logins'] = result['count'] if result else 0
    
    return jsonify(analytics)

# Get ML Anomalies
@app.route('/api/ml/anomalies')
def api_ml_anomalies():
    if not is_authenticated():
        return jsonify({'error': 'Unauthorized'}), 401
    
    user = get_current_user()
    if user['role'] != 'admin':
        return jsonify({'error': 'Admin only'}), 403
    
    from backend.database import Database
    db = Database()
    
    limit = int(request.args.get('limit', 10))
    query = """SELECT user_id, username, anomaly_score, risk_level, detection_timestamp as detected_at 
               FROM ml_anomaly_logs 
               WHERE is_anomaly = TRUE 
               ORDER BY detection_timestamp DESC 
               LIMIT %s"""
    anomalies = db.fetch_all(query, (limit,))
    
    # Convert datetime to string
    for a in anomalies:
        if a.get('detected_at'):
            a['detected_at'] = a['detected_at'].strftime('%Y-%m-%d %H:%M:%S')
    
    return jsonify({'anomalies': anomalies})

# Get Recent Attacks
@app.route('/api/ids/attacks')
def api_ids_attacks():
    if not is_authenticated():
        return jsonify({'error': 'Unauthorized'}), 401
    
    user = get_current_user()
    if user['role'] != 'admin':
        return jsonify({'error': 'Admin only'}), 403
    
    from backend.database import Database
    db = Database()
    
    limit = int(request.args.get('limit', 15))
    query = """SELECT user_id, username, ip_address, attack_type, detected_at 
               FROM attack_logs 
               ORDER BY detected_at DESC 
               LIMIT %s"""
    attacks = db.fetch_all(query, (limit,))
    
    # Convert datetime to string
    for a in attacks:
        if a.get('detected_at'):
            a['detected_at'] = a['detected_at'].strftime('%Y-%m-%d %H:%M:%S')
    
    return jsonify({'attacks': attacks})

# Get Attack Stats
@app.route('/api/ids/stats')
def api_ids_stats():
    if not is_authenticated():
        return jsonify({'error': 'Unauthorized'}), 401
    
    user = get_current_user()
    if user['role'] != 'admin':
        return jsonify({'error': 'Admin only'}), 403
    
    from backend.intrusion_detection import get_attack_statistics
    stats = get_attack_statistics(hours=24)
    
    return jsonify(stats)

# Get Suspicious Devices
@app.route('/api/device/suspicious')
def api_device_suspicious():
    if not is_authenticated():
        return jsonify({'error': 'Unauthorized'}), 401
    
    user = get_current_user()
    if user['role'] != 'admin':
        return jsonify({'error': 'Admin only'}), 403
    
    from backend.device_intelligence import get_suspicious_devices
    devices = get_suspicious_devices(limit=10)
    
    # Convert datetime to string
    for d in devices:
        if d.get('first_seen'):
            d['first_seen'] = d['first_seen'].strftime('%Y-%m-%d %H:%M:%S')
        if d.get('last_seen'):
            d['last_seen'] = d['last_seen'].strftime('%Y-%m-%d %H:%M:%S')
    
    return jsonify({'devices': devices})

# ============================================================================
# PHASE 5: DISEASE PREDICTION SYSTEM API ENDPOINTS
# ============================================================================

# Predict Heart Disease
@app.route('/api/predict/heart_disease', methods=['POST'])
def api_predict_heart_disease():
    if not is_authenticated():
        return jsonify({'error': 'Unauthorized'}), 401
    
    user = get_current_user()
    if user['role'] != 'doctor':
        return jsonify({'error': 'Doctor only'}), 403
    
    from backend.disease_prediction import get_prediction_engine
    engine = get_prediction_engine()
    
    data = request.json
    patient_id = data.get('patient_id')
    patient_data = data.get('patient_data', {})
    notes = data.get('notes', '')
    
    result = engine.predict_heart_disease(patient_data)
    
    if 'error' not in result:
        engine.save_prediction(patient_id, user['user_id'], 'Cardiology', 
                              'Heart Disease', patient_data, result, notes)
        
        # Update patient_records with prediction
        from backend.database import Database
        db = Database()
        db.execute_query("""UPDATE patient_records 
                           SET disease_prediction_score = %s, 
                               disease_risk_level = %s,
                               last_prediction_date = NOW()
                           WHERE patient_id = %s""", 
                        (result.get('confidence', 0), result.get('risk_level', 'Unknown'), patient_id))
    
    return jsonify(result)

# Predict Parkinsons
@app.route('/api/predict/parkinsons', methods=['POST'])
def api_predict_parkinsons():
    if not is_authenticated():
        return jsonify({'error': 'Unauthorized'}), 401
    
    user = get_current_user()
    if user['role'] != 'doctor':
        return jsonify({'error': 'Doctor only'}), 403
    
    from backend.disease_prediction import get_prediction_engine
    engine = get_prediction_engine()
    
    data = request.json
    patient_id = data.get('patient_id')
    patient_data = data.get('patient_data', {})
    notes = data.get('notes', '')
    
    result = engine.predict_parkinsons(patient_data)
    
    if 'error' not in result:
        engine.save_prediction(patient_id, user['user_id'], 'Neurology', 
                              'Parkinsons Disease', patient_data, result, notes)
        
        # Update patient_records with prediction
        from backend.database import Database
        db = Database()
        db.execute_query("""UPDATE patient_records 
                           SET disease_prediction_score = %s, 
                               disease_risk_level = %s,
                               last_prediction_date = NOW()
                           WHERE patient_id = %s""", 
                        (result.get('confidence', 0), result.get('risk_level', 'Unknown'), patient_id))
    
    return jsonify(result)

# Predict Spine Disease
@app.route('/api/predict/spine_disease', methods=['POST'])
def api_predict_spine_disease():
    if not is_authenticated():
        return jsonify({'error': 'Unauthorized'}), 401
    
    user = get_current_user()
    if user['role'] != 'doctor':
        return jsonify({'error': 'Doctor only'}), 403
    
    from backend.disease_prediction import get_prediction_engine
    engine = get_prediction_engine()
    
    data = request.json
    patient_id = data.get('patient_id')
    patient_data = data.get('patient_data', {})
    notes = data.get('notes', '')
    
    result = engine.predict_spine_disease(patient_data)
    
    if 'error' not in result:
        engine.save_prediction(patient_id, user['user_id'], 'Orthopedics', 
                              'Spine Disease', patient_data, result, notes)
        
        # Update patient_records with prediction
        from backend.database import Database
        db = Database()
        db.execute_query("""UPDATE patient_records 
                           SET disease_prediction_score = %s, 
                               disease_risk_level = %s,
                               last_prediction_date = NOW()
                           WHERE patient_id = %s""", 
                        (result.get('confidence', 0), result.get('risk_level', 'Unknown'), patient_id))
    
    return jsonify(result)

# Predict Skin Disease
@app.route('/api/predict/skin_disease', methods=['POST'])
def api_predict_skin_disease():
    if not is_authenticated():
        return jsonify({'error': 'Unauthorized'}), 401
    
    user = get_current_user()
    if user['role'] != 'doctor':
        return jsonify({'error': 'Doctor only'}), 403
    
    from backend.disease_prediction import get_prediction_engine
    engine = get_prediction_engine()
    
    data = request.json
    patient_id = data.get('patient_id')
    patient_data = data.get('patient_data', {})
    notes = data.get('notes', '')
    
    result = engine.predict_skin_disease(patient_data)
    
    if 'error' not in result:
        engine.save_prediction(patient_id, user['user_id'], 'Dermatology', 
                              'Skin Disease', patient_data, result, notes)
        
        # Update patient_records with prediction
        from backend.database import Database
        db = Database()
        db.execute_query("""UPDATE patient_records 
                           SET disease_prediction_score = %s, 
                               disease_risk_level = %s,
                               last_prediction_date = NOW()
                           WHERE patient_id = %s""", 
                        (result.get('confidence', 0), result.get('risk_level', 'Unknown'), patient_id))
    
    return jsonify(result)

# Get Patient Prediction History
@app.route('/api/predictions/patient/<int:patient_id>')
def api_patient_predictions(patient_id):
    if not is_authenticated():
        return jsonify({'error': 'Unauthorized'}), 401
    
    user = get_current_user()
    if user['role'] not in ['doctor', 'patient']:
        return jsonify({'error': 'Access denied'}), 403
    
    if user['role'] == 'patient' and user['user_id'] != patient_id:
        return jsonify({'error': 'Access denied'}), 403
    
    from backend.disease_prediction import get_prediction_engine
    engine = get_prediction_engine()
    
    predictions = engine.get_patient_predictions(patient_id)
    
    for pred in predictions:
        if pred.get('predicted_at'):
            pred['predicted_at'] = pred['predicted_at'].strftime('%Y-%m-%d %H:%M:%S')
    
    return jsonify({'predictions': predictions})

# Auto Predict Disease from Existing Patient Data
@app.route('/api/auto_predict/<int:patient_id>', methods=['POST'])
def api_auto_predict(patient_id):
    if not is_authenticated():
        return jsonify({'error': 'Unauthorized'}), 401
    
    user = get_current_user()
    if user['role'] != 'doctor':
        return jsonify({'error': 'Doctor only'}), 403
    
    from backend.database import Database
    from backend.disease_prediction import get_prediction_engine
    
    db = Database()
    engine = get_prediction_engine()
    
    # Get patient record to know specialization
    patient = db.fetch_one("SELECT * FROM patient_records WHERE patient_id = %s", (patient_id,))
    
    if not patient:
        return jsonify({'error': 'Patient not found'}), 404
    
    # Get patient medical parameters
    params = db.fetch_one("""SELECT * FROM patient_medical_parameters 
                             WHERE patient_id = %s AND specialization = %s""", 
                          (patient_id, patient['specialization']))
    
    if not params:
        return jsonify({'error': 'No medical parameters found. Please add patient medical data first.'}), 404
    
    # Prepare data based on specialization
    specialization = patient['specialization']
    result = None
    
    # Map Pediatrics to Cardiology model (children can have heart conditions)
    if specialization == 'Pediatrics':
        specialization = 'Cardiology'
        patient_data = {
            'age': patient['age'],
            'sex': params['sex'],
            'cp': params['cp'],
            'trestbps': params['trestbps'],
            'chol': params['chol'],
            'fbs': params['fbs'],
            'restecg': params['restecg'],
            'thalach': params['thalach'],
            'exang': params['exang'],
            'oldpeak': float(params['oldpeak']) if params['oldpeak'] else 0,
            'slope': params['slope'],
            'ca': params['ca'],
            'thal': params['thal']
        }
        result = engine.predict_heart_disease(patient_data)
        result['disease'] = 'Pediatric Health Assessment (Heart)'
        
    elif specialization == 'Cardiology':
        patient_data = {
            'age': patient['age'],
            'sex': params['sex'],
            'cp': params['cp'],
            'trestbps': params['trestbps'],
            'chol': params['chol'],
            'fbs': params['fbs'],
            'restecg': params['restecg'],
            'thalach': params['thalach'],
            'exang': params['exang'],
            'oldpeak': float(params['oldpeak']) if params['oldpeak'] else 0,
            'slope': params['slope'],
            'ca': params['ca'],
            'thal': params['thal']
        }
        result = engine.predict_heart_disease(patient_data)
        
    elif specialization == 'Neurology':
        patient_data = {
            'mdvp_fo_hz': float(params['mdvp_fo_hz']) if params['mdvp_fo_hz'] else 0,
            'mdvp_fhi_hz': float(params['mdvp_fhi_hz']) if params['mdvp_fhi_hz'] else 0,
            'mdvp_flo_hz': float(params['mdvp_flo_hz']) if params['mdvp_flo_hz'] else 0,
            'mdvp_jitter_percent': float(params['mdvp_jitter_percent']) if params['mdvp_jitter_percent'] else 0,
            'mdvp_jitter_abs': float(params['mdvp_jitter_abs']) if params['mdvp_jitter_abs'] else 0,
            'mdvp_rap': float(params['mdvp_rap']) if params['mdvp_rap'] else 0,
            'mdvp_ppq': float(params['mdvp_ppq']) if params['mdvp_ppq'] else 0,
            'jitter_ddp': float(params['jitter_ddp']) if params['jitter_ddp'] else 0,
            'mdvp_shimmer': float(params['mdvp_shimmer']) if params['mdvp_shimmer'] else 0,
            'mdvp_shimmer_db': float(params['mdvp_shimmer_db']) if params['mdvp_shimmer_db'] else 0,
            'shimmer_apq3': float(params['shimmer_apq3']) if params['shimmer_apq3'] else 0,
            'shimmer_apq5': float(params['shimmer_apq5']) if params['shimmer_apq5'] else 0,
            'mdvp_apq': float(params['mdvp_apq']) if params['mdvp_apq'] else 0,
            'shimmer_dda': float(params['shimmer_dda']) if params['shimmer_dda'] else 0,
            'nhr': float(params['nhr']) if params['nhr'] else 0,
            'hnr': float(params['hnr']) if params['hnr'] else 0,
            'rpde': float(params['rpde']) if params['rpde'] else 0,
            'dfa': float(params['dfa']) if params['dfa'] else 0,
            'spread1': float(params['spread1']) if params['spread1'] else 0,
            'spread2': float(params['spread2']) if params['spread2'] else 0,
            'd2': float(params['d2']) if params['d2'] else 0,
            'ppe': float(params['ppe']) if params['ppe'] else 0
        }
        result = engine.predict_parkinsons(patient_data)
        
    elif specialization == 'Orthopedics':
        patient_data = {
            'pelvic_incidence': float(params['pelvic_incidence']) if params['pelvic_incidence'] else 0,
            'pelvic_tilt': float(params['pelvic_tilt']) if params['pelvic_tilt'] else 0,
            'lumbar_lordosis_angle': float(params['lumbar_lordosis_angle']) if params['lumbar_lordosis_angle'] else 0,
            'sacral_slope': float(params['sacral_slope']) if params['sacral_slope'] else 0,
            'pelvic_radius': float(params['pelvic_radius']) if params['pelvic_radius'] else 0,
            'degree_spondylolisthesis': float(params['degree_spondylolisthesis']) if params['degree_spondylolisthesis'] else 0
        }
        result = engine.predict_spine_disease(patient_data)
        
    elif specialization == 'Dermatology':
        patient_data = {
            'erythema': params['erythema'],
            'scaling': params['scaling'],
            'definite_borders': params['definite_borders'],
            'itching': params['itching'],
            'koebner_phenomenon': params['koebner_phenomenon'],
            'age': patient['age']
        }
        result = engine.predict_skin_disease(patient_data)
    
    if result and 'error' not in result:
        # Save prediction
        engine.save_prediction(patient_id, user['user_id'], specialization, 
                              result['disease'], patient_data, result, 'Auto-predicted from existing data')
        
        # Update patient_records with prediction
        db.execute_query("""UPDATE patient_records 
                           SET disease_prediction_score = %s, 
                               disease_risk_level = %s,
                               last_prediction_date = NOW()
                           WHERE patient_id = %s""", 
                        (result.get('confidence', 0), result.get('risk_level', 'Unknown'), patient_id))
        
        return jsonify(result)
    else:
        return jsonify({'error': result.get('error', 'Prediction failed')}), 500

# Get Model Info
@app.route('/api/model/info/<disease_type>')
def api_model_info(disease_type):
    if not is_authenticated():
        return jsonify({'error': 'Unauthorized'}), 401
    
    user = get_current_user()
    if user['role'] != 'doctor':
        return jsonify({'error': 'Doctor only'}), 403
    
    from backend.disease_prediction import get_prediction_engine
    engine = get_prediction_engine()
    
    model_info = engine.get_model_info(disease_type)
    
    if model_info and model_info.get('trained_at'):
        model_info['trained_at'] = model_info['trained_at'].strftime('%Y-%m-%d %H:%M:%S')
    
    return jsonify(model_info if model_info else {'error': 'Model not found'})

# Manage Patient Medical Data Page
@app.route('/doctor/manage_medical_data/<int:patient_id>')
def manage_medical_data(patient_id):
    if not is_authenticated():
        return redirect(url_for('login', role='doctor'))
    
    user = get_current_user()
    if user['role'] != 'doctor':
        return redirect(url_for('index'))
    
    from backend.database import Database
    db = Database()
    
    patient = db.fetch_one("SELECT * FROM patient_records WHERE patient_id = %s", (patient_id,))
    
    if not patient:
        return redirect(url_for('view_records'))
    
    return render_template('manage_patient_medical_data.html', patient=patient)

# Get Patient Medical Parameters
@app.route('/api/get_medical_params/<int:patient_id>')
def api_get_medical_params(patient_id):
    if not is_authenticated():
        return jsonify({'error': 'Unauthorized'}), 401
    
    user = get_current_user()
    if user['role'] != 'doctor':
        return jsonify({'error': 'Doctor only'}), 403
    
    from backend.database import Database
    db = Database()
    
    patient = db.fetch_one("SELECT specialization FROM patient_records WHERE patient_id = %s", (patient_id,))
    
    if not patient:
        return jsonify({'error': 'Patient not found'}), 404
    
    params = db.fetch_one("""SELECT * FROM patient_medical_parameters 
                             WHERE patient_id = %s AND specialization = %s""", 
                          (patient_id, patient['specialization']))
    
    return jsonify({'params': params if params else {}})

# Save Patient Medical Parameters
@app.route('/api/save_medical_params', methods=['POST'])
def api_save_medical_params():
    if not is_authenticated():
        return jsonify({'error': 'Unauthorized'}), 401
    
    user = get_current_user()
    if user['role'] != 'doctor':
        return jsonify({'error': 'Doctor only'}), 403
    
    from backend.database import Database
    db = Database()
    
    data = request.json
    patient_id = data.get('patient_id')
    specialization = data.get('specialization')
    params = data.get('params', {})
    
    # Check if record exists
    existing = db.fetch_one("""SELECT id FROM patient_medical_parameters 
                               WHERE patient_id = %s AND specialization = %s""", 
                            (patient_id, specialization))
    
    if existing:
        # Update existing record
        update_fields = []
        update_values = []
        
        for key, value in params.items():
            update_fields.append(f"{key} = %s")
            update_values.append(value)
        
        update_values.extend([user['user_id'], patient_id, specialization])
        
        query = f"""UPDATE patient_medical_parameters 
                   SET {', '.join(update_fields)}, updated_by = %s, last_updated = NOW()
                   WHERE patient_id = %s AND specialization = %s"""
        db.execute_query(query, tuple(update_values))
    else:
        # Insert new record
        fields = ['patient_id', 'specialization', 'updated_by'] + list(params.keys())
        placeholders = ', '.join(['%s'] * len(fields))
        values = [patient_id, specialization, user['user_id']] + list(params.values())
        
        query = f"""INSERT INTO patient_medical_parameters ({', '.join(fields)}) 
                   VALUES ({placeholders})"""
        db.execute_query(query, tuple(values))
    
    return jsonify({'success': True, 'message': 'Medical parameters saved successfully'})

if __name__ == '__main__':
    app.run(debug=True, host='0.0.0.0', port=5000)
