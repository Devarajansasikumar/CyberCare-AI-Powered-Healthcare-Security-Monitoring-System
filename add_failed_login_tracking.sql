-- Add failed login tracking columns to users table

ALTER TABLE users 
ADD COLUMN failed_login_attempts INT DEFAULT 0,
ADD COLUMN last_failed_login DATETIME NULL;

-- Reset all existing failed attempts
UPDATE users SET failed_login_attempts = 0, last_failed_login = NULL;
