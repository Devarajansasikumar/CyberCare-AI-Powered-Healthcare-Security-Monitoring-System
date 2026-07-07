-- QUICK FIX: Delete and Re-insert Balaji Kumar Data
USE cybercare;

-- Get Balaji Kumar's ID
SET @balaji_id = (SELECT id FROM users WHERE username = 'balaji_kumar');

-- Delete existing data (if any)
DELETE FROM lab_results WHERE lab_order_id IN (SELECT id FROM lab_orders WHERE patient_id = @balaji_id);
DELETE FROM lab_orders WHERE patient_id = @balaji_id;
DELETE FROM prescriptions WHERE patient_id = @balaji_id;
DELETE FROM appointments WHERE patient_id = @balaji_id;
DELETE FROM patient_files WHERE patient_id = @balaji_id;
DELETE FROM patient_medical_parameters WHERE patient_id = @balaji_id;

SELECT 'Old data deleted. Now run: mysql -u root -p cybercare < sample_data_balaji_kumar.sql' AS Next_Step;
