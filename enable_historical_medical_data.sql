-- Modify patient_medical_parameters table to support multiple historical records
-- This allows tracking medical data changes over time

-- Step 1: Add a unique ID column if it doesn't exist
ALTER TABLE patient_medical_parameters 
ADD COLUMN IF NOT EXISTS id INT AUTO_INCREMENT PRIMARY KEY FIRST;

-- Step 2: Add version/record tracking columns
ALTER TABLE patient_medical_parameters 
ADD COLUMN IF NOT EXISTS record_date DATETIME DEFAULT CURRENT_TIMESTAMP,
ADD COLUMN IF NOT EXISTS is_active BOOLEAN DEFAULT TRUE,
ADD COLUMN IF NOT EXISTS notes TEXT;

-- Step 3: Remove the unique constraint on patient_id + specialization (if exists)
-- This allows multiple records per patient
ALTER TABLE patient_medical_parameters 
DROP INDEX IF EXISTS unique_patient_spec;

-- Step 4: Add index for faster queries
ALTER TABLE patient_medical_parameters 
ADD INDEX idx_patient_active (patient_id, specialization, is_active, record_date);

-- Step 5: Mark all existing records as active
UPDATE patient_medical_parameters 
SET is_active = TRUE 
WHERE is_active IS NULL;

-- Verify the changes
DESCRIBE patient_medical_parameters;

-- Show sample data
SELECT 
    id,
    patient_id,
    specialization,
    record_date,
    is_active,
    last_updated
FROM patient_medical_parameters
ORDER BY patient_id, record_date DESC
LIMIT 20;
