-- ============================================================================
-- CyberCare - Add Medical Data for ALL Existing Patients
-- This script will add medical data for ALL patients in your database
-- Run this in phpMyAdmin SQL tab (NOT Import tab)
-- ============================================================================

USE cybercare;

-- First, let's see what patients we have
SELECT 'Current Patients in Database:' as Info;
SELECT patient_id, patient_name, age, specialization FROM patient_records ORDER BY specialization, patient_id;

-- ============================================================================
-- Add medical data for ALL Cardiology patients
-- ============================================================================

-- For each Cardiology patient, add realistic heart disease parameters
INSERT INTO patient_medical_parameters 
(patient_id, specialization, sex, cp, trestbps, chol, fbs, restecg, thalach, exang, oldpeak, slope, ca, thal, updated_by, last_updated)
SELECT 
    pr.patient_id,
    'Cardiology',
    CASE WHEN pr.age % 2 = 0 THEN 1 ELSE 0 END as sex, -- Alternate male/female
    FLOOR(pr.age / 20) as cp, -- Chest pain type based on age
    120 + (pr.age - 30) as trestbps, -- Blood pressure increases with age
    180 + (pr.age * 2) as chol, -- Cholesterol increases with age
    CASE WHEN pr.age > 50 THEN 1 ELSE 0 END as fbs, -- Fasting blood sugar
    CASE WHEN pr.age > 60 THEN 2 WHEN pr.age > 45 THEN 1 ELSE 0 END as restecg,
    200 - pr.age as thalach, -- Max heart rate decreases with age
    CASE WHEN pr.age > 55 THEN 1 ELSE 0 END as exang,
    (pr.age - 30) / 20.0 as oldpeak,
    CASE WHEN pr.age > 60 THEN 2 WHEN pr.age > 45 THEN 1 ELSE 0 END as slope,
    CASE WHEN pr.age > 65 THEN 2 WHEN pr.age > 55 THEN 1 ELSE 0 END as ca,
    CASE WHEN pr.age > 60 THEN 3 ELSE 2 END as thal,
    2 as updated_by,
    NOW() as last_updated
FROM patient_records pr
WHERE pr.specialization = 'Cardiology'
AND NOT EXISTS (
    SELECT 1 FROM patient_medical_parameters pmp 
    WHERE pmp.patient_id = pr.patient_id 
    AND pmp.specialization = 'Cardiology'
);

-- ============================================================================
-- Add medical data for ALL Neurology patients
-- ============================================================================

INSERT INTO patient_medical_parameters 
(patient_id, specialization, mdvp_fo_hz, mdvp_fhi_hz, mdvp_flo_hz, mdvp_jitter_percent, mdvp_jitter_abs,
 mdvp_rap, mdvp_ppq, jitter_ddp, mdvp_shimmer, mdvp_shimmer_db, shimmer_apq3, shimmer_apq5,
 mdvp_apq, shimmer_dda, nhr, hnr, rpde, dfa, spread1, spread2, d2, ppe, updated_by, last_updated)
SELECT 
    pr.patient_id,
    'Neurology',
    115.0 + (pr.age / 10.0) as mdvp_fo_hz,
    140.0 + (pr.age / 5.0) as mdvp_fhi_hz,
    100.0 + (pr.age / 10.0) as mdvp_flo_hz,
    0.008 + (pr.age / 10000.0) as mdvp_jitter_percent,
    0.00007 + (pr.age / 1000000.0) as mdvp_jitter_abs,
    0.004 + (pr.age / 20000.0) as mdvp_rap,
    0.006 + (pr.age / 15000.0) as mdvp_ppq,
    0.012 + (pr.age / 10000.0) as jitter_ddp,
    0.045 + (pr.age / 2000.0) as mdvp_shimmer,
    0.45 + (pr.age / 200.0) as mdvp_shimmer_db,
    0.025 + (pr.age / 3000.0) as shimmer_apq3,
    0.035 + (pr.age / 2500.0) as shimmer_apq5,
    0.032 + (pr.age / 2800.0) as mdvp_apq,
    0.075 + (pr.age / 1500.0) as shimmer_dda,
    0.015 + (pr.age / 5000.0) as nhr,
    21.0 + (pr.age / 10.0) as hnr,
    0.42 + (pr.age / 200.0) as rpde,
    0.80 + (pr.age / 500.0) as dfa,
    -4.5 + (pr.age / 50.0) as spread1,
    0.30 + (pr.age / 300.0) as spread2,
    2.35 + (pr.age / 100.0) as d2,
    0.32 + (pr.age / 200.0) as ppe,
    2 as updated_by,
    NOW() as last_updated
FROM patient_records pr
WHERE pr.specialization = 'Neurology'
AND NOT EXISTS (
    SELECT 1 FROM patient_medical_parameters pmp 
    WHERE pmp.patient_id = pr.patient_id 
    AND pmp.specialization = 'Neurology'
);

-- ============================================================================
-- Add medical data for ALL Orthopedics patients
-- ============================================================================

INSERT INTO patient_medical_parameters 
(patient_id, specialization, pelvic_incidence, pelvic_tilt, lumbar_lordosis_angle,
 sacral_slope, pelvic_radius, degree_spondylolisthesis, updated_by, last_updated)
SELECT 
    pr.patient_id,
    'Orthopedics',
    50.0 + (pr.age / 2.0) as pelvic_incidence,
    15.0 + (pr.age / 5.0) as pelvic_tilt,
    35.0 + (pr.age / 3.0) as lumbar_lordosis_angle,
    35.0 + (pr.age / 4.0) as sacral_slope,
    105.0 + (pr.age / 5.0) as pelvic_radius,
    (pr.age - 35) / 10.0 as degree_spondylolisthesis,
    2 as updated_by,
    NOW() as last_updated
FROM patient_records pr
WHERE pr.specialization = 'Orthopedics'
AND NOT EXISTS (
    SELECT 1 FROM patient_medical_parameters pmp 
    WHERE pmp.patient_id = pr.patient_id 
    AND pmp.specialization = 'Orthopedics'
);

-- ============================================================================
-- Add medical data for ALL Dermatology patients
-- ============================================================================

INSERT INTO patient_medical_parameters 
(patient_id, specialization, erythema, scaling, definite_borders, itching, koebner_phenomenon, updated_by, last_updated)
SELECT 
    pr.patient_id,
    'Dermatology',
    CASE WHEN pr.age > 50 THEN 3 WHEN pr.age > 35 THEN 2 ELSE 1 END as erythema,
    CASE WHEN pr.age > 50 THEN 3 WHEN pr.age > 35 THEN 2 ELSE 1 END as scaling,
    CASE WHEN pr.age > 45 THEN 3 WHEN pr.age > 30 THEN 2 ELSE 1 END as definite_borders,
    CASE WHEN pr.age > 50 THEN 3 WHEN pr.age > 40 THEN 2 ELSE 1 END as itching,
    CASE WHEN pr.age > 55 THEN 1 ELSE 0 END as koebner_phenomenon,
    2 as updated_by,
    NOW() as last_updated
FROM patient_records pr
WHERE pr.specialization = 'Dermatology'
AND NOT EXISTS (
    SELECT 1 FROM patient_medical_parameters pmp 
    WHERE pmp.patient_id = pr.patient_id 
    AND pmp.specialization = 'Dermatology'
);

-- ============================================================================
-- VERIFICATION - Check what was added
-- ============================================================================

SELECT '✅ Medical Data Added Successfully!' as Status;

SELECT 'Total patients with medical data:' as Info, COUNT(*) as Count 
FROM patient_medical_parameters;

SELECT 'Breakdown by specialization:' as Info;
SELECT specialization, COUNT(*) as patient_count 
FROM patient_medical_parameters 
GROUP BY specialization 
ORDER BY specialization;

SELECT 'Patients with medical data:' as Info;
SELECT pmp.patient_id, pr.patient_name, pr.age, pmp.specialization, pmp.last_updated
FROM patient_medical_parameters pmp
JOIN patient_records pr ON pmp.patient_id = pr.patient_id
ORDER BY pmp.specialization, pmp.patient_id;

SELECT 'Patients WITHOUT medical data (if any):' as Info;
SELECT pr.patient_id, pr.patient_name, pr.age, pr.specialization
FROM patient_records pr
WHERE NOT EXISTS (
    SELECT 1 FROM patient_medical_parameters pmp 
    WHERE pmp.patient_id = pr.patient_id
)
ORDER BY pr.specialization, pr.patient_id;

-- ============================================================================
-- SUCCESS!
-- ============================================================================
SELECT '🎉 All patients now have medical data!' as Message;
SELECT '✅ You can now click Predict on ANY patient!' as Action;
