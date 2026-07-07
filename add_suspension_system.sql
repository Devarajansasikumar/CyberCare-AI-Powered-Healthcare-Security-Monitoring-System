-- Add suspension and blocking system
USE cybercare;

-- Add columns to users table
ALTER TABLE users ADD COLUMN is_suspended BOOLEAN DEFAULT FALSE;
ALTER TABLE users ADD COLUMN suspension_until DATETIME DEFAULT NULL;
ALTER TABLE users ADD COLUMN is_blocked BOOLEAN DEFAULT FALSE;
ALTER TABLE users ADD COLUMN blocked_reason TEXT DEFAULT NULL;
ALTER TABLE users ADD COLUMN blocked_at DATETIME DEFAULT NULL;

-- Create suspension history table
CREATE TABLE IF NOT EXISTS user_suspensions (
    id INT AUTO_INCREMENT PRIMARY KEY,
    user_id INT NOT NULL,
    username VARCHAR(100) NOT NULL,
    suspended_by VARCHAR(100) NOT NULL,
    suspension_reason TEXT,
    suspended_at DATETIME DEFAULT CURRENT_TIMESTAMP,
    suspension_until DATETIME NOT NULL,
    unsuspended_at DATETIME DEFAULT NULL,
    unsuspended_by VARCHAR(100) DEFAULT NULL,
    status ENUM('active', 'lifted', 'expired') DEFAULT 'active',
    FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
);
