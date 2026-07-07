-- User Management Enhancement Schema
-- Adds fields for enhanced user management features

-- Add new columns to users table if they don't exist
ALTER TABLE users 
ADD COLUMN IF NOT EXISTS department VARCHAR(100) DEFAULT NULL,
ADD COLUMN IF NOT EXISTS email VARCHAR(255) DEFAULT NULL,
ADD COLUMN IF NOT EXISTS phone VARCHAR(20) DEFAULT NULL,
ADD COLUMN IF NOT EXISTS last_login DATETIME DEFAULT NULL,
ADD COLUMN IF NOT EXISTS last_ip VARCHAR(50) DEFAULT NULL,
ADD COLUMN IF NOT EXISTS failed_login_count INT DEFAULT 0,
ADD COLUMN IF NOT EXISTS risk_level ENUM('LOW', 'MEDIUM', 'HIGH', 'CRITICAL') DEFAULT 'LOW',
ADD COLUMN IF NOT EXISTS is_online BOOLEAN DEFAULT FALSE,
ADD COLUMN IF NOT EXISTS last_activity DATETIME DEFAULT NULL;

-- Update existing users with default departments based on role
UPDATE users SET department = 'Administration' WHERE role = 'admin' AND department IS NULL;
UPDATE users SET department = 'Medical' WHERE role = 'doctor' AND department IS NULL;
UPDATE users SET department = 'Laboratory' WHERE role = 'lab_technician' AND department IS NULL;
UPDATE users SET department = 'Patient Services' WHERE role = 'patient' AND department IS NULL;

-- Create index for faster queries
CREATE INDEX IF NOT EXISTS idx_users_risk_level ON users(risk_level);
CREATE INDEX IF NOT EXISTS idx_users_is_online ON users(is_online);
CREATE INDEX IF NOT EXISTS idx_users_department ON users(department);
