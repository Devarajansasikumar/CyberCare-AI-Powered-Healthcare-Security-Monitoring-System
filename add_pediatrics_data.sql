-- ============================================================================
-- Add Medical Data for PEDIATRICS Patients
-- Run this in phpMyAdmin SQL tab
-- ============================================================================

USE cybercare;

-- Add medical data for ALL Pediatrics patients
-- We'll use general health parameters suitable for children

INSERT INTO patient_medical_parameters 
(patient_id, specialization, sex, cp, trestbps, chol, fbs, restecg, thalach, exang, oldpeak, slope, ca, thal, updated_by, last_updated)
SELECT 
    pr.patient_id,
    'Pediatrics',
    CASE WHEN pr.patient_id % 2 = 0 THEN 1 ELSE 0 END as sex, -- Alternate male/female
    0 as cp, -- Children typically have no chest pain
    90 + pr.age as trestbps, -- Lower BP for children
    150 + (pr.age * 2) as chol, -- Lower cholesterol for children
    0 as fbs, -- Typically no fasting blood sugar issues
    0 as restecg, -- Normal ECG
    180 - pr.age as thalach, -- Higher heart rate for children
    0 as exang, -- No exercise induced angina
    0 as oldpeak, -- No ST depression
    1 as slope, -- Normal slope
    0 as ca, -- No major vessels
    2 as thal, -- Normal thalassemia
    2 as updated_by,
    NOW() as last_updated
FROM patient_records pr
WHERE pr.specialization = 'Pediatrics'
AND NOT EXISTS (
    SELECT 1 FROM patient_medical_parameters pmp 
    WHERE pmp.patient_id = pr.patient_id 
    AND pmp.specialization = 'Pediatrics'
);

-- Verification
SELECT '✅ Pediatrics patients updated!' as Status;

SELECT 'Total Pediatrics patients with data:' as Info, COUNT(*) as Count 
FROM patient_medical_parameters 
WHERE specialization = 'Pediatrics';

SELECT 'All specializations now:' as Info;
SELECT specialization, COUNT(*) as patient_count 
FROM patient_medical_parameters 
GROUP BY specialization 
ORDER BY specialization;
