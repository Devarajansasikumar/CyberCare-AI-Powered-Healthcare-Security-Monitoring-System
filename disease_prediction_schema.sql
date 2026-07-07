-- ============================================================================
-- CyberCare - Disease Prediction System Database Schema
-- Phase 5: ML-Based Disease Prediction for Multiple Specializations
-- ============================================================================
-- IMPORTANT: Creates NEW tables only. NO changes to existing tables.
-- ============================================================================

USE cybercare;

-- ============================================================================
-- TABLE 1: Cardiology Medical Data (Heart Disease Prediction)
-- ============================================================================
CREATE TABLE IF NOT EXISTS cardiology_data (
    id INT AUTO_INCREMENT PRIMARY KEY,
    patient_id INT NOT NULL,
    cholesterol INT COMMENT 'Serum cholesterol in mg/dl',
    fasting_blood_sugar BOOLEAN COMMENT 'Fasting blood sugar > 120 mg/dl (1=true, 0=false)',
    resting_ecg INT COMMENT 'Resting ECG results (0=normal, 1=ST-T abnormality, 2=LV hypertrophy)',
    chest_pain_type INT COMMENT 'Chest pain type (1=typical angina, 2=atypical angina, 3=non-anginal, 4=asymptomatic)',
    exercise_angina BOOLEAN COMMENT 'Exercise induced angina (1=yes, 0=no)',
    st_depression DECIMAL(3,1) COMMENT 'ST depression induced by exercise',
    st_slope INT COMMENT 'Slope of peak exercise ST segment (1=upsloping, 2=flat, 3=downsloping)',
    num_major_vessels INT COMMENT 'Number of major vessels colored by fluoroscopy (0-3)',
    thalassemia INT COMMENT 'Thalassemia (3=normal, 6=fixed defect, 7=reversible defect)',
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
    FOREIGN KEY (patient_id) REFERENCES users(id) ON DELETE CASCADE,
    INDEX idx_patient_id (patient_id)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COMMENT='Cardiology-specific medical data for heart disease prediction';

-- ============================================================================
-- TABLE 2: Neurology Medical Data (Parkinson's Disease Prediction)
-- ============================================================================
CREATE TABLE IF NOT EXISTS neurology_data (
    id INT AUTO_INCREMENT PRIMARY KEY,
    patient_id INT NOT NULL,
    voice_jitter DECIMAL(6,5) COMMENT 'MDVP:Jitter(%) - Variation in fundamental frequency',
    voice_shimmer DECIMAL(6,5) COMMENT 'MDVP:Shimmer - Variation in amplitude',
    tremor_frequency DECIMAL(6,3) COMMENT 'Tremor frequency in Hz',
    motor_updrs DECIMAL(5,2) COMMENT 'Motor UPDRS score (Unified Parkinsons Disease Rating Scale)',
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
    FOREIGN KEY (patient_id) REFERENCES users(id) ON DELETE CASCADE,
    INDEX idx_patient_id (patient_id)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COMMENT='Neurology-specific medical data for Parkinsons disease prediction';

-- ============================================================================
-- TABLE 3: Orthopedics Medical Data (Spine Disease Prediction)
-- ============================================================================
CREATE TABLE IF NOT EXISTS orthopedics_data (
    id INT AUTO_INCREMENT PRIMARY KEY,
    patient_id INT NOT NULL,
    pelvic_incidence DECIMAL(5,2) COMMENT 'Pelvic incidence angle in degrees',
    pelvic_tilt DECIMAL(5,2) COMMENT 'Pelvic tilt angle in degrees',
    lumbar_lordosis DECIMAL(5,2) COMMENT 'Lumbar lordosis angle in degrees',
    sacral_slope DECIMAL(5,2) COMMENT 'Sacral slope angle in degrees',
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
    FOREIGN KEY (patient_id) REFERENCES users(id) ON DELETE CASCADE,
    INDEX idx_patient_id (patient_id)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COMMENT='Orthopedics-specific medical data for spine disease prediction';

-- ============================================================================
-- TABLE 4: Pediatrics Medical Data (Thyroid Disease Prediction)
-- ============================================================================
CREATE TABLE IF NOT EXISTS pediatrics_data (
    id INT AUTO_INCREMENT PRIMARY KEY,
    patient_id INT NOT NULL,
    tsh_level DECIMAL(6,3) COMMENT 'TSH (Thyroid Stimulating Hormone) level in mU/L',
    t3_level DECIMAL(6,3) COMMENT 'T3 (Triiodothyronine) level in ng/dL',
    t4_level DECIMAL(6,3) COMMENT 'T4 (Thyroxine) level in ug/dL',
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
    FOREIGN KEY (patient_id) REFERENCES users(id) ON DELETE CASCADE,
    INDEX idx_patient_id (patient_id)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COMMENT='Pediatrics-specific medical data for thyroid disease prediction';

-- ============================================================================
-- TABLE 5: Dermatology Medical Data (Skin Disease Prediction)
-- ============================================================================
CREATE TABLE IF NOT EXISTS dermatology_data (
    id INT AUTO_INCREMENT PRIMARY KEY,
    patient_id INT NOT NULL,
    erythema INT COMMENT 'Erythema score (0-3)',
    scaling INT COMMENT 'Scaling score (0-3)',
    definite_borders INT COMMENT 'Definite borders score (0-3)',
    itching INT COMMENT 'Itching score (0-3)',
    koebner_phenomenon INT COMMENT 'Koebner phenomenon score (0-3)',
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
    FOREIGN KEY (patient_id) REFERENCES users(id) ON DELETE CASCADE,
    INDEX idx_patient_id (patient_id)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COMMENT='Dermatology-specific medical data for skin disease prediction';

-- ============================================================================
-- TABLE 6: Disease Predictions (Results Storage)
-- ============================================================================
CREATE TABLE IF NOT EXISTS disease_predictions (
    id INT AUTO_INCREMENT PRIMARY KEY,
    patient_id INT NOT NULL,
    patient_name VARCHAR(100),
    doctor_id INT NOT NULL,
    doctor_name VARCHAR(100),
    specialization VARCHAR(100) COMMENT 'Doctor specialization',
    disease_type VARCHAR(100) COMMENT 'Type of disease predicted',
    prediction_result VARCHAR(100) COMMENT 'Prediction outcome',
    confidence_score DECIMAL(5,2) COMMENT 'Model confidence percentage',
    risk_level ENUM('LOW', 'MEDIUM', 'HIGH', 'CRITICAL') DEFAULT 'LOW',
    input_features JSON COMMENT 'Input features used for prediction',
    predicted_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    notes TEXT COMMENT 'Doctor notes or recommendations',
    INDEX idx_patient_id (patient_id),
    INDEX idx_doctor_id (doctor_id),
    INDEX idx_specialization (specialization),
    INDEX idx_disease_type (disease_type),
    INDEX idx_predicted_at (predicted_at),
    FOREIGN KEY (patient_id) REFERENCES users(id) ON DELETE CASCADE,
    FOREIGN KEY (doctor_id) REFERENCES users(id) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COMMENT='Disease prediction results from ML models';

-- ============================================================================
-- TABLE 7: Disease Models Metadata
-- ============================================================================
CREATE TABLE IF NOT EXISTS disease_models (
    id INT AUTO_INCREMENT PRIMARY KEY,
    specialization VARCHAR(100) NOT NULL,
    disease_name VARCHAR(100) NOT NULL,
    model_file VARCHAR(255) NOT NULL COMMENT 'Path to .pkl model file',
    algorithm VARCHAR(50) DEFAULT 'Random Forest',
    accuracy DECIMAL(5,2) COMMENT 'Model accuracy percentage',
    precision_score DECIMAL(5,2),
    recall_score DECIMAL(5,2),
    f1_score DECIMAL(5,2),
    features_count INT COMMENT 'Number of features used',
    training_samples INT COMMENT 'Number of samples used for training',
    is_active BOOLEAN DEFAULT TRUE,
    trained_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    INDEX idx_specialization (specialization),
    INDEX idx_is_active (is_active)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COMMENT='ML model metadata and performance metrics';

-- ============================================================================
-- INSERT INITIAL MODEL METADATA
-- ============================================================================
INSERT INTO disease_models (specialization, disease_name, model_file, accuracy, features_count, training_samples) VALUES
('Cardiology', 'Heart Disease', 'models/heart_disease_model.pkl', 87.00, 13, 303),
('Neurology', 'Parkinsons Disease', 'models/parkinsons_model.pkl', 92.00, 6, 195),
('Orthopedics', 'Spine Disease', 'models/spine_disease_model.pkl', 82.00, 6, 310),
('Pediatrics', 'Thyroid Disease', 'models/thyroid_model.pkl', 91.00, 5, 215),
('Dermatology', 'Skin Disease', 'models/dermatology_model.pkl', 96.00, 7, 366)
ON DUPLICATE KEY UPDATE model_file = model_file;

-- ============================================================================
-- VERIFICATION QUERIES
-- ============================================================================
-- SELECT TABLE_NAME, TABLE_ROWS FROM information_schema.TABLES 
-- WHERE TABLE_SCHEMA = 'cybercare' 
-- AND TABLE_NAME IN ('cardiology_data', 'neurology_data', 'orthopedics_data', 
--                    'pediatrics_data', 'dermatology_data', 'disease_predictions', 'disease_models');

-- ============================================================================
-- END OF SCHEMA
-- ============================================================================
