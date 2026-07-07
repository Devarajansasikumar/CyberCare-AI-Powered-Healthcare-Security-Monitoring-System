-- Add PENDING Lab Orders for Balaji Kumar (for Lab Technician to process)
USE cybercare;

-- Get IDs
SET @balaji_id = (SELECT id FROM users WHERE username = 'balaji_kumar');
SET @ortho_doc_id = (SELECT id FROM users WHERE username = 'dr_murugan');
SET @ortho_doc_name = (SELECT username FROM users WHERE id = @ortho_doc_id);

-- ============================================
-- PENDING LAB ORDERS (Lab Tech can see these)
-- ============================================

-- Pending Order 1 (Urgent - Just ordered today)
INSERT INTO lab_orders (patient_id, patient_name, doctor_id, doctor_name, test_type, test_category, priority, status, notes, created_at)
VALUES (
    @balaji_id,
    'balaji_kumar',
    @ortho_doc_id,
    @ortho_doc_name,
    'CT Scan Lumbar Spine',
    'Radiology',
    'urgent',
    'pending',
    'CT scan required to evaluate nerve compression and plan treatment',
    NOW()
);

-- Pending Order 2 (Routine - Ordered yesterday)
INSERT INTO lab_orders (patient_id, patient_name, doctor_id, doctor_name, test_type, test_category, priority, status, notes, created_at)
VALUES (
    @balaji_id,
    'balaji_kumar',
    @ortho_doc_id,
    @ortho_doc_name,
    'ESR and CRP Test',
    'Pathology',
    'routine',
    'pending',
    'Blood tests to check inflammation markers',
    DATE_SUB(NOW(), INTERVAL 1 DAY)
);

-- Pending Order 3 (Emergency - Ordered 2 hours ago)
INSERT INTO lab_orders (patient_id, patient_name, doctor_id, doctor_name, test_type, test_category, priority, status, notes, created_at)
VALUES (
    @balaji_id,
    'balaji_kumar',
    @ortho_doc_id,
    @ortho_doc_name,
    'Bone Density Scan (DEXA)',
    'Radiology',
    'emergency',
    'pending',
    'Urgent bone density assessment required',
    DATE_SUB(NOW(), INTERVAL 2 HOUR)
);

SELECT 'Pending lab orders created successfully!' AS Status;
SELECT 'Lab technician can now see 3 pending orders' AS Info;
