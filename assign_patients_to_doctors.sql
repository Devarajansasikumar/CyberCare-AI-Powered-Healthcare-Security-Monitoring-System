-- Add specialization to doctors and link patients
USE cybercare;

-- Add specialization column to users table for doctors
ALTER TABLE users ADD COLUMN specialization VARCHAR(100) DEFAULT NULL;

-- Update doctors with their specializations
UPDATE users SET specialization = 'Cardiology' WHERE username = 'dr_venkatesh';
UPDATE users SET specialization = 'Neurology' WHERE username = 'dr_lakshmi';
UPDATE users SET specialization = 'Orthopedics' WHERE username = 'dr_murugan';
UPDATE users SET specialization = 'Pediatrics' WHERE username = 'dr_priya';
UPDATE users SET specialization = 'Dermatology' WHERE username = 'dr_karthik';

-- Add specialization column to patient_records
ALTER TABLE patient_records ADD COLUMN specialization VARCHAR(100) DEFAULT NULL;

-- Add doctor_id to patient records
ALTER TABLE patient_records ADD COLUMN doctor_id INT DEFAULT NULL;
ALTER TABLE patient_records ADD FOREIGN KEY (doctor_id) REFERENCES users(id) ON DELETE SET NULL;

-- Assign patients to doctors based on specialization
-- Get doctor IDs
SET @cardio_doc = (SELECT id FROM users WHERE username = 'dr_venkatesh');
SET @neuro_doc = (SELECT id FROM users WHERE username = 'dr_lakshmi');
SET @ortho_doc = (SELECT id FROM users WHERE username = 'dr_murugan');
SET @pedia_doc = (SELECT id FROM users WHERE username = 'dr_priya');
SET @derma_doc = (SELECT id FROM users WHERE username = 'dr_karthik');

-- Insert patient records for Cardiology (25 patients)
INSERT INTO patient_records (patient_id, patient_name, age, disease, last_visit, specialization, doctor_id)
SELECT id, username, FLOOR(25 + RAND() * 50), 'Hypertension', DATE_SUB(CURDATE(), INTERVAL FLOOR(RAND() * 30) DAY), 'Cardiology', @cardio_doc
FROM users WHERE username IN ('rajesh_kumar', 'priya_sharma', 'amit_patel', 'sneha_reddy', 'vikram_singh', 'anjali_mehta', 'suresh_nair', 'kavita_joshi', 'rahul_verma', 'deepika_iyer', 'arun_das', 'pooja_gupta', 'manoj_pillai', 'swati_desai', 'karthik_rao', 'nisha_bhat', 'sanjay_menon', 'ritu_kapoor', 'harish_shetty', 'meera_krishnan', 'naveen_kumar', 'divya_nambiar', 'prakash_hegde', 'lakshmi_menon', 'gopal_krishna');

-- Insert patient records for Neurology (25 patients)
INSERT INTO patient_records (patient_id, patient_name, age, disease, last_visit, specialization, doctor_id)
SELECT id, username, FLOOR(25 + RAND() * 50), 'Migraine', DATE_SUB(CURDATE(), INTERVAL FLOOR(RAND() * 30) DAY), 'Neurology', @neuro_doc
FROM users WHERE username IN ('arjun_pandey', 'shruti_agarwal', 'nikhil_jain', 'ananya_singh', 'rohit_malhotra', 'priyanka_shah', 'vishal_chopra', 'neha_bansal', 'akash_thakur', 'tanvi_kulkarni', 'siddharth_rao', 'isha_saxena', 'varun_bhatt', 'aditi_mishra', 'gaurav_tiwari', 'simran_kaur', 'abhishek_dubey', 'riya_sinha', 'manish_yadav', 'pallavi_joshi', 'sandeep_kumar', 'kritika_sharma', 'ashok_reddy', 'shweta_patel', 'dinesh_nair');

-- Insert patient records for Orthopedics (25 patients)
INSERT INTO patient_records (patient_id, patient_name, age, disease, last_visit, specialization, doctor_id)
SELECT id, username, FLOOR(25 + RAND() * 50), 'Arthritis', DATE_SUB(CURDATE(), INTERVAL FLOOR(RAND() * 30) DAY), 'Orthopedics', @ortho_doc
FROM users WHERE username IN ('ramesh_pillai', 'madhuri_desai', 'sunil_hegde', 'rekha_iyer', 'ajay_menon', 'vandana_bhat', 'praveen_shetty', 'sunita_rao', 'mohan_krishnan', 'geeta_nambiar', 'balaji_kumar', 'usha_menon', 'venkat_das', 'radha_gupta', 'krishna_pillai', 'savita_desai', 'ravi_hegde', 'suma_iyer', 'murali_menon', 'latha_bhat', 'anand_shetty', 'shobha_rao', 'jagdish_krishnan', 'parvati_nambiar', 'srinivas_kumar');

-- Insert patient records for Pediatrics (25 patients)
INSERT INTO patient_records (patient_id, patient_name, age, disease, last_visit, specialization, doctor_id)
SELECT id, username, FLOOR(5 + RAND() * 15), 'Fever', DATE_SUB(CURDATE(), INTERVAL FLOOR(RAND() * 30) DAY), 'Pediatrics', @pedia_doc
FROM users WHERE username IN ('mahesh_menon', 'kamala_das', 'vijay_gupta', 'indira_pillai', 'ashwin_desai', 'vasantha_hegde', 'ganesh_iyer', 'saraswati_menon', 'naresh_bhat', 'durga_shetty', 'santosh_rao', 'padma_krishnan', 'ramakrishna_nambiar', 'sharada_kumar', 'nagesh_menon', 'jayanthi_das', 'subramanian_gupta', 'vimala_pillai', 'raghavan_desai', 'manjula_hegde', 'bhaskar_iyer', 'lalitha_menon', 'chandrasekhar_bhat', 'rukmini_shetty', 'narayana_rao');

-- Insert patient records for Dermatology (25 patients)
INSERT INTO patient_records (patient_id, patient_name, age, disease, last_visit, specialization, doctor_id)
SELECT id, username, FLOOR(25 + RAND() * 50), 'Eczema', DATE_SUB(CURDATE(), INTERVAL FLOOR(RAND() * 30) DAY), 'Dermatology', @derma_doc
FROM users WHERE username IN ('gokul_krishnan', 'yamuna_nambiar', 'murthy_kumar', 'bhavani_menon', 'shankar_das', 'revathi_gupta', 'kiran_pillai', 'sudha_desai', 'ramana_hegde', 'pushpa_iyer', 'venkatesan_menon', 'chitra_bhat', 'gopalan_shetty', 'malathi_rao', 'thyagarajan_krishnan', 'janaki_nambiar', 'parthasarathy_kumar', 'kalyani_menon', 'natarajan_das', 'sujatha_gupta', 'ranganathan_pillai', 'vijaya_desai', 'srinivasan_hegde', 'kamakshi_iyer', 'ramanathan_menon');
