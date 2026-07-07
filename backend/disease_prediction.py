"""
Disease Prediction Engine
Handles ML-based disease predictions for different medical specializations
"""

from backend.database import Database
import pickle
import numpy as np
from datetime import datetime
import os

class DiseasePredictionEngine:
    def __init__(self):
        self.db = Database()
        self.models = {}
        self.load_models()
    
    def load_models(self):
        """Load all trained ML models"""
        model_files = {
            'heart_disease': 'models/heart_disease_model.pkl',
            'parkinsons': 'models/parkinsons_model.pkl',
            'spine_disease': 'models/spine_disease_model.pkl',
            'dermatology': 'models/dermatology_model.pkl'
        }
        
        for disease, filepath in model_files.items():
            if os.path.exists(filepath):
                with open(filepath, 'rb') as f:
                    model_data = pickle.load(f)
                    # Handle both dict and direct model formats
                    if isinstance(model_data, dict):
                        self.models[disease] = model_data.get('model', model_data)
                    else:
                        self.models[disease] = model_data
    
    def predict_heart_disease(self, patient_data):
        """Predict heart disease (Cardiology)"""
        if 'heart_disease' not in self.models:
            return {'error': 'Heart disease model not available'}
        
        # Extract features in correct order
        features = [
            patient_data.get('age', 0),
            patient_data.get('sex', 0),
            patient_data.get('cp', 0),
            patient_data.get('trestbps', 0),
            patient_data.get('chol', 0),
            patient_data.get('fbs', 0),
            patient_data.get('restecg', 0),
            patient_data.get('thalach', 0),
            patient_data.get('exang', 0),
            patient_data.get('oldpeak', 0),
            patient_data.get('slope', 0),
            patient_data.get('ca', 0),
            patient_data.get('thal', 0)
        ]
        
        X = np.array([features])
        prediction = self.models['heart_disease'].predict(X)[0]
        probability = self.models['heart_disease'].predict_proba(X)[0]
        
        return {
            'disease': 'Heart Disease',
            'prediction': int(prediction),
            'result': 'Positive' if prediction == 1 else 'Negative',
            'confidence': float(max(probability) * 100),
            'risk_level': self._calculate_risk_level(max(probability)),
            'probability_positive': float(probability[1] * 100) if len(probability) > 1 else 0,
            'probability_negative': float(probability[0] * 100)
        }
    
    def predict_parkinsons(self, patient_data):
        """Predict Parkinson's disease (Neurology)"""
        if 'parkinsons' not in self.models:
            return {'error': 'Parkinsons model not available'}
        
        # Extract features (22 features)
        features = [
            patient_data.get('mdvp_fo_hz', 0),
            patient_data.get('mdvp_fhi_hz', 0),
            patient_data.get('mdvp_flo_hz', 0),
            patient_data.get('mdvp_jitter_percent', 0),
            patient_data.get('mdvp_jitter_abs', 0),
            patient_data.get('mdvp_rap', 0),
            patient_data.get('mdvp_ppq', 0),
            patient_data.get('jitter_ddp', 0),
            patient_data.get('mdvp_shimmer', 0),
            patient_data.get('mdvp_shimmer_db', 0),
            patient_data.get('shimmer_apq3', 0),
            patient_data.get('shimmer_apq5', 0),
            patient_data.get('mdvp_apq', 0),
            patient_data.get('shimmer_dda', 0),
            patient_data.get('nhr', 0),
            patient_data.get('hnr', 0),
            patient_data.get('rpde', 0),
            patient_data.get('dfa', 0),
            patient_data.get('spread1', 0),
            patient_data.get('spread2', 0),
            patient_data.get('d2', 0),
            patient_data.get('ppe', 0)
        ]
        
        X = np.array([features])
        prediction = self.models['parkinsons'].predict(X)[0]
        probability = self.models['parkinsons'].predict_proba(X)[0]
        
        return {
            'disease': 'Parkinsons Disease',
            'prediction': int(prediction),
            'result': 'Positive' if prediction == 1 else 'Negative',
            'confidence': float(max(probability) * 100),
            'risk_level': self._calculate_risk_level(max(probability)),
            'probability_positive': float(probability[1] * 100) if len(probability) > 1 else 0,
            'probability_negative': float(probability[0] * 100)
        }
    
    def predict_spine_disease(self, patient_data):
        """Predict spine disease (Orthopedics)"""
        if 'spine_disease' not in self.models:
            return {'error': 'Spine disease model not available'}
        
        # Extract features (6 features only)
        features = [
            patient_data.get('pelvic_incidence', 0),
            patient_data.get('pelvic_tilt', 0),
            patient_data.get('lumbar_lordosis_angle', 0),
            patient_data.get('sacral_slope', 0),
            patient_data.get('pelvic_radius', 0),
            patient_data.get('degree_spondylolisthesis', 0)
        ]
        
        X = np.array([features])
        prediction = self.models['spine_disease'].predict(X)[0]
        probability = self.models['spine_disease'].predict_proba(X)[0]
        
        return {
            'disease': 'Spine Disease',
            'prediction': int(prediction),
            'result': 'Abnormal' if prediction == 1 else 'Normal',
            'confidence': float(max(probability) * 100),
            'risk_level': self._calculate_risk_level(max(probability)),
            'probability_abnormal': float(probability[1] * 100) if len(probability) > 1 else 0,
            'probability_normal': float(probability[0] * 100)
        }
    
    def predict_skin_disease(self, patient_data):
        """Predict skin disease (Dermatology)"""
        if 'dermatology' not in self.models:
            return {'error': 'Dermatology model not available'}
        
        # Extract features (6 features only)
        features = [
            patient_data.get('erythema', 0),
            patient_data.get('scaling', 0),
            patient_data.get('definite_borders', 0),
            patient_data.get('itching', 0),
            patient_data.get('koebner_phenomenon', 0),
            patient_data.get('age', 0)
        ]
        
        X = np.array([features])
        prediction = self.models['dermatology'].predict(X)[0]
        probability = self.models['dermatology'].predict_proba(X)[0]
        
        disease_names = {
            1: 'Psoriasis',
            2: 'Seborrheic Dermatitis',
            3: 'Lichen Planus',
            4: 'Pityriasis Rosea',
            5: 'Chronic Dermatitis',
            6: 'Pityriasis Rubra Pilaris'
        }
        
        return {
            'disease': 'Skin Disease',
            'prediction': int(prediction),
            'result': disease_names.get(prediction, 'Unknown'),
            'confidence': float(max(probability) * 100),
            'risk_level': self._calculate_risk_level(max(probability)),
            'probabilities': {disease_names.get(i+1, f'Class {i+1}'): float(prob * 100) 
                            for i, prob in enumerate(probability)}
        }
    
    def _calculate_risk_level(self, confidence):
        """Calculate risk level based on confidence"""
        if confidence >= 0.9:
            return 'Very High'
        elif confidence >= 0.75:
            return 'High'
        elif confidence >= 0.6:
            return 'Moderate'
        elif confidence >= 0.5:
            return 'Low'
        else:
            return 'Very Low'
    
    def save_prediction(self, patient_id, doctor_id, specialization, disease_type, 
                       input_data, prediction_result, notes=''):
        """Save prediction to database"""
        query = """INSERT INTO disease_predictions 
                   (patient_id, doctor_id, specialization, disease_type, 
                    input_data, prediction_result, confidence_score, risk_level, notes)
                   VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s)"""
        
        self.db.execute_query(query, (
            patient_id, doctor_id, specialization, disease_type,
            str(input_data), prediction_result['result'],
            prediction_result.get('confidence', 0),
            prediction_result.get('risk_level', 'Unknown'),
            notes
        ))
    
    def get_patient_predictions(self, patient_id, limit=10):
        """Get prediction history for a patient"""
        query = """SELECT dp.*, u.username as doctor_name 
                   FROM disease_predictions dp
                   LEFT JOIN users u ON dp.doctor_id = u.id
                   WHERE dp.patient_id = %s
                   ORDER BY dp.predicted_at DESC
                   LIMIT %s"""
        return self.db.fetch_all(query, (patient_id, limit))
    
    def get_model_info(self, disease_type):
        """Get ML model information"""
        query = """SELECT * FROM disease_models 
                   WHERE disease_type = %s AND is_active = TRUE
                   ORDER BY trained_at DESC LIMIT 1"""
        return self.db.fetch_one(query, (disease_type,))

# Singleton instance
_engine = None

def get_prediction_engine():
    """Get singleton prediction engine instance"""
    global _engine
    if _engine is None:
        _engine = DiseasePredictionEngine()
    return _engine
