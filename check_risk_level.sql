-- Check if disease_risk_level is being updated after prediction

-- 1. Check the column exists
DESCRIBE patient_records;

-- 2. Check recent predictions and their risk levels
SELECT 
    patient_id,
    patient_name,
    specialization,
    disease_prediction_score,
    disease_risk_level,
    last_prediction_date
FROM patient_records
WHERE last_prediction_date IS NOT NULL
ORDER BY last_prediction_date DESC
LIMIT 10;

-- 3. Check disease_predictions table
SELECT 
    patient_id,
    disease_type,
    prediction_result,
    confidence_score,
    risk_level,
    predicted_at
FROM disease_predictions
ORDER BY predicted_at DESC
LIMIT 10;
