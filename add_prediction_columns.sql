-- Add disease prediction columns to patient_records table
USE cybercare;

ALTER TABLE patient_records 
ADD COLUMN disease_prediction_score DECIMAL(5,2) DEFAULT NULL,
ADD COLUMN disease_risk_level VARCHAR(50) DEFAULT NULL,
ADD COLUMN last_prediction_date DATETIME DEFAULT NULL;
