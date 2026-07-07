"""
Demo Script - Simulate Security Scenarios
This script demonstrates various security features by simulating user activities
"""

from backend.database import Database
from backend.logger import log_login, log_file_access, log_behavior, log_data_modification
from backend.security import detect_suspicious_login, detect_file_access_violation, detect_behavior_anomaly, detect_data_tampering
import time

db = Database()

def demo_suspicious_login():
    """Simulate suspicious login attempts"""
    print("\n" + "="*60)
    print("DEMO 1: Suspicious Login Detection")
    print("="*60)
    
    user_id = 3
    username = "patient1"
    ip = "192.168.1.100"
    device = "Mozilla/5.0 (Windows NT 10.0; Win64; x64)"
    
    print("\nSimulating 5 failed login attempts...")
    for i in range(5):
        log_login(user_id, username, ip, device, 'failed')
        print(f"  Failed attempt {i+1} logged")
        time.sleep(0.5)
    
    print("\nDetecting suspicious patterns...")
    alerts = detect_suspicious_login(user_id, username, ip, device)
    
    if alerts:
        print(f"  ⚠️  ALERTS GENERATED: {len(alerts)}")
        for alert in alerts:
            print(f"     - {alert}")
    else:
        print("  ✓ No alerts (threshold not reached)")
    
    print("\n✓ Demo 1 Complete - Check Security Dashboard for alerts")

def demo_file_access_violation():
    """Simulate excessive file downloads"""
    print("\n" + "="*60)
    print("DEMO 2: File Access Monitoring")
    print("="*60)
    
    user_id = 3
    username = "patient1"
    role = "patient"
    
    print("\nSimulating 15 rapid file downloads...")
    for i in range(15):
        log_file_access(user_id, username, f"document_{i}.pdf", 'download')
        print(f"  Download {i+1} logged")
        time.sleep(0.2)
    
    print("\nDetecting violations...")
    alerts = detect_file_access_violation(user_id, username, role, "document_10.pdf", 'download')
    
    if alerts:
        print(f"  ⚠️  ALERTS GENERATED: {len(alerts)}")
        for alert in alerts:
            print(f"     - {alert}")
    else:
        print("  ✓ No alerts")
    
    print("\n✓ Demo 2 Complete - Check Security Dashboard for alerts")

def demo_sensitive_file_access():
    """Simulate unauthorized sensitive file access"""
    print("\n" + "="*60)
    print("DEMO 3: Sensitive File Access Detection")
    print("="*60)
    
    user_id = 3
    username = "patient1"
    role = "patient"
    
    sensitive_files = ["patient_records.pdf", "financial_data.xlsx", "admin_config.json"]
    
    print("\nSimulating patient accessing sensitive files...")
    for file in sensitive_files:
        log_file_access(user_id, username, file, 'view')
        print(f"  Accessing: {file}")
        
        alerts = detect_file_access_violation(user_id, username, role, file, 'view')
        if alerts:
            print(f"     ⚠️  ALERT: {alerts[0]}")
        time.sleep(0.5)
    
    print("\n✓ Demo 3 Complete - Check Security Dashboard for alerts")

def demo_data_tampering():
    """Simulate excessive data modifications"""
    print("\n" + "="*60)
    print("DEMO 4: Data Tampering Detection")
    print("="*60)
    
    user_id = 2
    username = "dr_smith"
    
    print("\nSimulating 25 rapid data modifications...")
    for i in range(25):
        log_data_modification(user_id, username, "patients", "diagnosis", 
                            f"old_value_{i}", f"new_value_{i}")
        print(f"  Modification {i+1} logged")
        time.sleep(0.1)
    
    print("\nDetecting tampering...")
    alerts = detect_data_tampering(user_id, username, "patients", "diagnosis")
    
    if alerts:
        print(f"  ⚠️  ALERTS GENERATED: {len(alerts)}")
        for alert in alerts:
            print(f"     - {alert}")
    else:
        print("  ✓ No alerts")
    
    print("\n✓ Demo 4 Complete - Check Security Dashboard for alerts")

def demo_sensitive_field_modification():
    """Simulate sensitive field modifications"""
    print("\n" + "="*60)
    print("DEMO 5: Sensitive Field Modification Detection")
    print("="*60)
    
    user_id = 2
    username = "dr_smith"
    
    sensitive_fields = [
        ("users", "password", "old_pass", "new_pass"),
        ("users", "role", "patient", "admin"),
        ("employees", "salary", "50000", "150000")
    ]
    
    print("\nSimulating modifications to sensitive fields...")
    for table, field, old_val, new_val in sensitive_fields:
        log_data_modification(user_id, username, table, field, old_val, new_val)
        print(f"  Modifying: {table}.{field}")
        
        alerts = detect_data_tampering(user_id, username, table, field)
        if alerts:
            print(f"     ⚠️  ALERT: {alerts[0]}")
        time.sleep(0.5)
    
    print("\n✓ Demo 5 Complete - Check Security Dashboard for alerts")

def demo_behavior_anomaly():
    """Simulate behavior for ML anomaly detection"""
    print("\n" + "="*60)
    print("DEMO 6: ML-Based Behavior Anomaly Detection")
    print("="*60)
    
    user_id = 3
    username = "patient1"
    
    print("\nGenerating abnormal activity pattern...")
    print("  - Excessive logins")
    print("  - Multiple failed attempts")
    print("  - High download rate")
    print("  - Unusual session activity")
    
    # Create abnormal pattern
    for i in range(20):
        log_login(user_id, username, "192.168.1.100", "Device", 'success')
    
    for i in range(10):
        log_login(user_id, username, "192.168.1.100", "Device", 'failed')
    
    for i in range(50):
        log_file_access(user_id, username, f"file_{i}.pdf", 'download')
    
    for i in range(100):
        log_behavior(user_id, "session_123", f"/page_{i}", "GET")
    
    print("\nRunning ML anomaly detection...")
    alerts = detect_behavior_anomaly(user_id, username)
    
    if alerts:
        print(f"  ⚠️  ML DETECTED ANOMALY!")
        for alert in alerts:
            print(f"     - {alert}")
    else:
        print("  ✓ Behavior appears normal")
    
    print("\n✓ Demo 6 Complete - Check Security Dashboard for ML alerts")

def run_all_demos():
    """Run all demo scenarios"""
    print("\n" + "="*60)
    print("CyberCare Security Features Demo")
    print("="*60)
    print("\nThis script will simulate various security scenarios")
    print("to demonstrate the detection capabilities of CyberCare.")
    print("\nAfter running, check the Admin Security Dashboard to see alerts.")
    
    input("\nPress Enter to start demos...")
    
    try:
        demo_suspicious_login()
        time.sleep(2)
        
        demo_file_access_violation()
        time.sleep(2)
        
        demo_sensitive_file_access()
        time.sleep(2)
        
        demo_data_tampering()
        time.sleep(2)
        
        demo_sensitive_field_modification()
        time.sleep(2)
        
        demo_behavior_anomaly()
        
        print("\n" + "="*60)
        print("All Demos Complete!")
        print("="*60)
        print("\n📊 View Results:")
        print("  1. Login as admin (admin / admin123)")
        print("  2. Go to Security Dashboard")
        print("  3. Review all generated alerts")
        print("\n✓ Multiple security alerts should be visible")
        print("="*60)
        
    except Exception as e:
        print(f"\n❌ Error during demo: {e}")
        print("Please ensure:")
        print("  1. Database is running")
        print("  2. Tables are created")
        print("  3. ML model is trained")

if __name__ == "__main__":
    run_all_demos()
