"""
Fix Missing Columns in Users Table
Adds required columns for Phase 3 features
"""

from backend.database import Database

print("=" * 70)
print("🔧 FIXING MISSING COLUMNS IN USERS TABLE")
print("=" * 70)

db = Database()

# List of columns to add
columns_to_add = [
    ("failed_login_attempts", "INT DEFAULT 0"),
    ("last_failed_login", "TIMESTAMP NULL"),
    ("is_suspended", "BOOLEAN DEFAULT FALSE"),
    ("suspension_until", "TIMESTAMP NULL"),
    ("is_blocked", "BOOLEAN DEFAULT FALSE"),
    ("blocked_reason", "TEXT"),
    ("blocked_at", "TIMESTAMP NULL"),
    ("is_online", "BOOLEAN DEFAULT FALSE"),
    ("risk_level", "ENUM('NORMAL', 'LOW', 'MEDIUM', 'HIGH', 'CRITICAL') DEFAULT 'NORMAL'"),
    ("last_activity", "TIMESTAMP NULL")
]

print("\n✅ CHECKING EXISTING COLUMNS...")
print("-" * 70)

# Get existing columns
query = """
    SELECT COLUMN_NAME 
    FROM information_schema.COLUMNS
    WHERE TABLE_SCHEMA = 'cybercare' 
    AND TABLE_NAME = 'users'
"""
existing_columns = db.fetch_all(query)
existing_column_names = [col['COLUMN_NAME'] for col in existing_columns]

print(f"Found {len(existing_column_names)} existing columns in users table")

print("\n✅ ADDING MISSING COLUMNS...")
print("-" * 70)

added_count = 0
skipped_count = 0

for column_name, column_definition in columns_to_add:
    if column_name in existing_column_names:
        print(f"⏭️  {column_name} - Already exists")
        skipped_count += 1
    else:
        try:
            alter_query = f"ALTER TABLE users ADD COLUMN {column_name} {column_definition}"
            db.execute_query(alter_query)
            print(f"✅ {column_name} - Added successfully")
            added_count += 1
        except Exception as e:
            print(f"❌ {column_name} - Error: {e}")

print("\n" + "=" * 70)
print("📋 SUMMARY")
print("=" * 70)
print(f"✅ Columns added: {added_count}")
print(f"⏭️  Columns skipped (already exist): {skipped_count}")
print(f"📊 Total columns checked: {len(columns_to_add)}")

# Create user_suspensions table if not exists
print("\n✅ CHECKING user_suspensions TABLE...")
print("-" * 70)

try:
    create_table_query = """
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
        ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4
    """
    db.execute_query(create_table_query)
    print("✅ user_suspensions table verified/created")
except Exception as e:
    print(f"⚠️  user_suspensions table: {e}")

# Verify the fix
print("\n✅ VERIFYING FIX...")
print("-" * 70)

try:
    # Try to query the columns that were causing errors
    test_query = """
        SELECT failed_login_attempts, last_failed_login, 
               is_suspended, suspension_until, is_blocked
        FROM users LIMIT 1
    """
    result = db.fetch_one(test_query)
    print("✅ All required columns are now accessible")
    print("✅ Database fix successful!")
except Exception as e:
    print(f"❌ Verification failed: {e}")
    print("⚠️  You may need to run the SQL file manually")

print("\n" + "=" * 70)
print("🎉 FIX COMPLETE!")
print("=" * 70)
print("\n📝 NEXT STEPS:")
print("1. Restart Flask app: python app.py")
print("2. Test login again")
print("3. Error should be resolved")
print("\n" + "=" * 70)
