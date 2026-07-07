-- Verify Balaji Kumar Sample Data
USE cybercare;

-- Get Balaji Kumar's ID
SET @balaji_id = (SELECT id FROM users WHERE username = 'balaji_kumar');

SELECT '========================================' AS '';
SELECT 'BALAJI KUMAR DATA VERIFICATION' AS '';
SELECT '========================================' AS '';

-- Check Patient Record
SELECT '\n1. PATIENT RECORD:' AS '';
SELECT * FROM patient_records WHERE patient_id = @balaji_id;

-- Check Prescriptions
SELECT '\n2. PRESCRIPTIONS:' AS '';
SELECT id, diagnosis, created_at FROM prescriptions WHERE patient_id = @balaji_id ORDER BY created_at DESC;

-- Check Appointments
SELECT '\n3. APPOINTMENTS:' AS '';
SELECT id, appointment_date, appointment_time, purpose, status FROM appointments WHERE patient_id = @balaji_id ORDER BY appointment_date DESC;

-- Check Lab Orders
SELECT '\n4. LAB ORDERS:' AS '';
SELECT id, test_type, test_category, priority, status, created_at FROM lab_orders WHERE patient_id = @balaji_id ORDER BY created_at DESC;

-- Check Lab Results
SELECT '\n5. LAB RESULTS:' AS '';
SELECT lr.id, lo.test_type, lr.uploaded_file, lr.uploaded_at 
FROM lab_results lr
JOIN lab_orders lo ON lr.lab_order_id = lo.id
WHERE lo.patient_id = @balaji_id
ORDER BY lr.uploaded_at DESC;

-- Check Patient Files
SELECT '\n6. PATIENT FILES:' AS '';
SELECT id, file_name, file_type, upload_date FROM patient_files WHERE patient_id = @balaji_id ORDER BY upload_date DESC;

-- Check Medical Parameters
SELECT '\n7. MEDICAL PARAMETERS:' AS '';
SELECT * FROM patient_medical_parameters WHERE patient_id = @balaji_id;

-- Summary Count
SELECT '\n========================================' AS '';
SELECT 'SUMMARY COUNT:' AS '';
SELECT '========================================' AS '';
SELECT 
    (SELECT COUNT(*) FROM prescriptions WHERE patient_id = @balaji_id) AS Prescriptions,
    (SELECT COUNT(*) FROM appointments WHERE patient_id = @balaji_id) AS Appointments,
    (SELECT COUNT(*) FROM lab_orders WHERE patient_id = @balaji_id) AS Lab_Orders,
    (SELECT COUNT(*) FROM lab_results lr JOIN lab_orders lo ON lr.lab_order_id = lo.id WHERE lo.patient_id = @balaji_id) AS Lab_Results,
    (SELECT COUNT(*) FROM patient_files WHERE patient_id = @balaji_id) AS Patient_Files,
    (SELECT COUNT(*) FROM patient_medical_parameters WHERE patient_id = @balaji_id) AS Medical_Parameters;

SELECT '\n✅ Verification Complete!' AS '';
