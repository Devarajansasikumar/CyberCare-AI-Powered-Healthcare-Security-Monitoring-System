-- Add missing columns to appointments table

ALTER TABLE appointments 
ADD COLUMN purpose VARCHAR(100) AFTER appointment_time,
ADD COLUMN notes TEXT AFTER purpose;

-- Update existing appointments with default purpose
UPDATE appointments SET purpose = 'Consultation' WHERE purpose IS NULL;
