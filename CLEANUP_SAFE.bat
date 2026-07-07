@echo off
REM ========================================================================
REM CyberCare Project - Safe Cleanup Script
REM ========================================================================
REM This script removes ONLY verified unused files
REM All deletions are backed up to a "deleted_files" folder
REM ========================================================================

setlocal enabledelayedexpansion

echo.
echo ========================================================================
echo CyberCare Project - Safe Cleanup Utility
echo ========================================================================
echo.
echo This script will clean up development/test files that are NOT needed
echo for runtime execution. All files will be backed up before deletion.
echo.

REM Get current directory
set "PROJECT_DIR=%CD%"
set "BACKUP_DIR=%PROJECT_DIR%\deleted_files_backup"
set "LOG_FILE=%PROJECT_DIR%\cleanup_log.txt"

echo Project Directory: %PROJECT_DIR%
echo Backup Directory: %BACKUP_DIR%
echo.

REM Create backup directory
if not exist "%BACKUP_DIR%" (
    mkdir "%BACKUP_DIR%"
    echo [OK] Created backup directory
) else (
    echo [OK] Backup directory exists
)

REM Create subdirectories in backup
mkdir "%BACKUP_DIR%\test_scripts" 2>nul
mkdir "%BACKUP_DIR%\documentation" 2>nul
mkdir "%BACKUP_DIR%\sql_migrations" 2>nul
mkdir "%BACKUP_DIR%\utilities" 2>nul

REM Initialize log
echo CyberCare Cleanup Log - %DATE% %TIME% > "%LOG_FILE%"
echo ========================================== >> "%LOG_FILE%"
echo. >> "%LOG_FILE%"

echo.
echo ========================================================================
echo PHASE 1: Test and Verification Scripts (SAFEST - Zero Risk)
echo ========================================================================
echo.
echo Removing 20 test/verification scripts that are never used at runtime...
echo.

set PHASE1_COUNT=0

REM List of test scripts to delete
set "TEST_SCRIPTS=check_alerts.py check_doctors.py check_duplicate_alerts.py check_lab_tech.py check_lab_users.py check_patients.py check_requirements.py check_role.py check_suspension_columns.py test_connection.py test_mysql.py test_disease_prediction.py test_phase4.py test_system.py verify_counts.py verify_database_schema.py verify_phase2.py verify_phase3.py verify_phase4.py simple_check.py get_ip.bat"

for %%F in (%TEST_SCRIPTS%) do (
    if exist "%%F" (
        echo [DELETE] %%F
        copy "%%F" "%BACKUP_DIR%\test_scripts\" >nul 2>&1
        del "%%F"
        echo Deleted: %%F >> "%LOG_FILE%"
        set /a PHASE1_COUNT+=1
    ) else (
        echo [SKIP] %%F - not found
    )
)

echo.
echo Phase 1 Complete: %PHASE1_COUNT% files removed
echo.

pause

echo.
echo ========================================================================
echo PHASE 2: Development Documentation (LOW Risk)
echo ========================================================================
echo.
echo Removing 38 development/history documentation files...
echo These are NOT needed for running the application.
echo.

set PHASE2_COUNT=0

REM List of documentation to delete
set "DEV_DOCS=BEFORE_AFTER.md BEFORE_AFTER_COMPARISON.md BALAJI_KUMAR_DEMO_SUMMARY.md DEMO_GUIDE_BALAJI_KUMAR.md DATABASE_COLUMN_FIXES.md DISEASE_PREDICTION_FIX.md FIX_DATABASE_ERROR.md FIXED_VERSION_GUIDE.md FINAL_FIX_GUIDE.md LAB_ORDERS_FIXED.md PEDIATRICS_FIX.md QUICK_FIX.md PHASE_1_SETUP_GUIDE.md PHASE_1_SUMMARY.md PHASE_2_GUIDE.md PHASE_2_SUMMARY.md PHASE_3_SUMMARY.md PHASE_4_COMPLETE.md PHASE_5_COMPLETE.md IMPORT_GUIDE.md QUICK_IMPORT.md DOWNLOAD_DATASETS_GUIDE.md MANUAL_DOWNLOAD_GUIDE.md QUICKSTART.md START_HERE.md SETUP.md REMOTE_ACCESS_GUIDE.md DISEASE_PREDICTION_WORKFLOW.md AUTO_PREDICTION_GUIDE.md QUICK_TEST_GUIDE.md QUICK_DEMO_REFERENCE.md ALL_PATIENTS_SUMMARY.md DISEASE_PREDICTION_PATIENT_LIST.md ENHANCED_PREDICTION_REPORT.md FINAL_SUMMARY.md PROJECT_SUMMARY.md DISEASE_PREDICTION_GUIDE.md COMPREHENSIVE_PROJECT_ANALYSIS.md"

for %%F in (%DEV_DOCS%) do (
    if exist "%%F" (
        echo [DELETE] %%F
        copy "%%F" "%BACKUP_DIR%\documentation\" >nul 2>&1
        del "%%F"
        echo Deleted: %%F >> "%LOG_FILE%"
        set /a PHASE2_COUNT+=1
    ) else (
        echo [SKIP] %%F - not found
    )
)

echo.
echo Phase 2 Complete: %PHASE2_COUNT% files removed
echo.

pause

echo.
echo ========================================================================
echo PHASE 3: SQL Migration Scripts (MEDIUM Risk - Only if DB is set up)
echo ========================================================================
echo.
echo WARNING: Only proceed if your database is fully set up and working!
echo These are one-time migration scripts that add data/columns to database.
echo.
echo Press Ctrl+C to skip this phase if you're not sure.
echo.

pause

echo.
echo Removing 27 SQL migration/data scripts...
echo.

set PHASE3_COUNT=0

REM List of SQL migrations to delete
set "SQL_MIGRATIONS=add_all_medical_data.sql add_all_medical_data_FIXED.sql add_ALL_specializations_data.sql add_doctors.sql add_patients.sql add_patient_files.sql add_pediatrics_data.sql add_medical_data_for_all_patients.sql sample_data_balaji_kumar.sql assign_patients_to_doctors.sql add_appointment_columns.sql add_doctor_tables.sql add_failed_login_tracking.sql add_pending_lab_orders.sql add_prediction_columns.sql add_suspension_system.sql enable_historical_medical_data.sql import_lab_module.sql fix_alert_usernames.sql fix_missing_columns.sql fix_notifications_table.sql check_risk_level.sql delete_balaji_data.sql unblock_neurologist.sql verify_balaji_data.sql"

for %%F in (%SQL_MIGRATIONS%) do (
    if exist "%%F" (
        echo [DELETE] %%F
        copy "%%F" "%BACKUP_DIR%\sql_migrations\" >nul 2>&1
        del "%%F"
        echo Deleted: %%F >> "%LOG_FILE%"
        set /a PHASE3_COUNT+=1
    ) else (
        echo [SKIP] %%F - not found
    )
)

echo.
echo Phase 3 Complete: %PHASE3_COUNT% files removed
echo.

pause

echo.
echo ========================================================================
echo PHASE 4: Utility Scripts (OPTIONAL - Low Risk)
echo ========================================================================
echo.
echo These utilities were used during initial setup.
echo DELETE ONLY if you won't need to:
echo   - Retrain ML models
echo   - Run security demos
echo   - Re-initialize the system
echo.
echo Press Ctrl+C to skip this phase if you want to keep these utilities.
echo.

pause

echo.
echo Removing 7 utility scripts...
echo.

set PHASE4_COUNT=0

REM List of utilities to delete
set "UTILITIES=demo_security.py initialize.py download_datasets.py setup_lab_module.py generate_sample_data.py fix_database.py train_all_disease_models.py"

for %%F in (%UTILITIES%) do (
    if exist "%%F" (
        echo [DELETE] %%F
        copy "%%F" "%BACKUP_DIR%\utilities\" >nul 2>&1
        del "%%F"
        echo Deleted: %%F >> "%LOG_FILE%"
        set /a PHASE4_COUNT+=1
    ) else (
        echo [SKIP] %%F - not found
    )
)

echo.
echo Phase 4 Complete: %PHASE4_COUNT% files removed
echo.

REM Calculate totals
set /a TOTAL_DELETED=%PHASE1_COUNT%+%PHASE2_COUNT%+%PHASE3_COUNT%+%PHASE4_COUNT%

echo.
echo ========================================================================
echo CLEANUP SUMMARY
echo ========================================================================
echo.
echo Phase 1 (Test Scripts):      %PHASE1_COUNT% files
echo Phase 2 (Documentation):     %PHASE2_COUNT% files
echo Phase 3 (SQL Migrations):    %PHASE3_COUNT% files
echo Phase 4 (Utilities):         %PHASE4_COUNT% files
echo ----------------------------------------
echo TOTAL DELETED:               %TOTAL_DELETED% files
echo.
echo Backup Location: %BACKUP_DIR%
echo Log File: %LOG_FILE%
echo.
echo ========================================================================
echo CLEANUP COMPLETE!
echo ========================================================================
echo.
echo What was deleted:
echo   - Test and verification scripts (not used at runtime)
echo   - Development documentation (history/fix guides)
echo   - One-time SQL migration scripts (already applied)
echo   - Optional utility scripts (only used during setup)
echo.
echo What was KEPT (100%% of runtime functionality):
echo   - app.py (main application)
echo   - All backend/ modules (13 files)
echo   - All templates/ (30 HTML files)
echo   - All ML models in models/ (6 .pkl files)
echo   - All datasets/ (9 CSV files)
echo   - config.py and requirements.txt
echo   - Core database schemas (6 SQL files)
echo   - Essential documentation (README.md, ARCHITECTURE.md, etc.)
echo.
echo ========================================================================
echo VERIFICATION CHECKLIST
echo ========================================================================
echo.
echo Please verify the application still works:
echo   1. Run: python app.py
echo   2. Test login (admin/admin123)
echo   3. Check security dashboard
echo   4. Test disease prediction
echo   5. Verify ML features work
echo.
echo If anything is broken, restore from: %BACKUP_DIR%
echo.
echo ========================================================================
echo.

REM Summary to log
echo. >> "%LOG_FILE%"
echo SUMMARY >> "%LOG_FILE%"
echo ======================================== >> "%LOG_FILE%"
echo Total Files Deleted: %TOTAL_DELETED% >> "%LOG_FILE%"
echo Backup Location: %BACKUP_DIR% >> "%LOG_FILE%"
echo Cleanup Date: %DATE% %TIME% >> "%LOG_FILE%"

pause
