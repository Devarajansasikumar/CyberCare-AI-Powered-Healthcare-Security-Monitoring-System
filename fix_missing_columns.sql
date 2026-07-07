-- ============================================================================
-- Fix Missing Columns in Users Table
-- ============================================================================
-- This adds columns needed for Phase 3 features
-- Safe to run - uses IF NOT EXISTS where possible
-- ============================================================================

USE cybercare;

-- Add failed login tracking columns
ALTER TABLE users 
ADD COLUMN IF NOT EXISTS failed_login_attempts INT DEFAULT 0,
ADD COLUMN IF NOT EXISTS last_failed_login TIMESTAMP NULL;

-- Add suspension columns (if not exists)
ALTER TABLE users 
ADD COLUMN IF NOT EXISTS is_suspended BOOLEAN DEFAULT FALSE,
ADD COLUMN IF NOT EXISTS suspension_until TIMESTAMP NULL;

-- Add blocking columns (if not exists)
ALTER TABLE users 
ADD COLUMN IF NOT EXISTS is_blocked BOOLEAN DEFAULT FALSE,
ADD COLUMN IF NOT EXISTS blocked_reason TEXT,
ADD COLUMN IF NOT EXISTS blocked_at TIMESTAMP NULL;

-- Add online status and risk level (optional, for future use)
ALTER TABLE users 
ADD COLUMN IF NOT EXISTS is_online BOOLEAN DEFAULT FALSE,
ADD COLUMN IF NOT EXISTS risk_level ENUM('NORMAL', 'LOW', 'MEDIUM', 'HIGH', 'CRITICAL') DEFAULT 'NORMAL',
ADD COLUMN IF NOT EXISTS last_activity TIMESTAMP NULL;

-- Create user_suspensions table if not exists
CREATE TABLE IF NOT EXISTS user_suspensions (
    id INT AUTO_INCREMENT PRIMARY KEY,
    user_id INT NOT NULL,
    username VARCHAR(100) NOT NULL,
    suspended_by VARCHAR(100),
    suspension_reason TEXT,
    suspension_until TIMESTAMP NULL,
    status ENUM('active', 'lifted', 'expired') DEFAULT 'active',
    unsuspended_at TIMESTAMP NULL,
    unsuspended_by VARCHAR(100),
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    INDEX idx_user_id (user_id),
    INDEX idx_username (username),
    INDEX idx_status (status),
    FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COMMENT='User suspension tracking';

-- Verify columns were added
SELECT 
    COLUMN_NAME, 
    DATA_TYPE, 
    IS_NULLABLE, 
    COLUMN_DEFAULT
FROM information_schema.COLUMNS
WHERE TABLE_SCHEMA = 'cybercare' 
AND TABLE_NAME = 'users'
AND COLUMN_NAME IN (
    'failed_login_attempts', 
    'last_failed_login', 
    'is_suspended', 
    'suspension_until',
    'is_blocked',
    'blocked_reason',
    'blocked_at',
    'is_online',
    'risk_level',
    'last_activity'
);

-- ============================================================================
-- END OF FIX
-- ============================================================================
