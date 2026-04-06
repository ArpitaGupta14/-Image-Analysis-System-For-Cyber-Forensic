"""
ML Forgery Predictor
Loads the trained model and makes predictions on new images.
"""
import os
import numpy as np

# Feature names - must match training order exactly
FEATURE_NAMES = [
    'ela_mean', 'ela_max', 'ela_std', 'ela_high_pct', 'ela_region_variance',
    'exif_present', 'editing_software', 'thumbnail_mismatch',
    'datetime_inconsistency', 'metadata_completeness', 'gps_present', 'anomaly_count',
    'noise_inconsistency', 'copy_move_score'
]


class ForgeryPredictor:
    """
    Wraps the trained sklearn model for inference.
    """
    def __init__(self, model_path, scaler_path):
        self.model_path = model_path
        self.scaler_path = scaler_path
        self.model = None
        self.scaler = None
        self._load()

    def _load(self):
        """Load model and scaler from disk."""
        try:
            import joblib
            if os.path.exists(self.model_path) and os.path.exists(self.scaler_path):
                self.model = joblib.load(self.model_path)
                self.scaler = joblib.load(self.scaler_path)
                print(f"[ML] Model loaded from {self.model_path}")
            else:
                print(f"[ML] Model not found at {self.model_path} — using rule-based fallback.")
        except Exception as e:
            print(f"[ML] Failed to load model: {e}")

    def is_loaded(self):
        return self.model is not None and self.scaler is not None

    def predict(self, features_dict):
        """
        Predict forgery probability for a feature dict.
        
        Args:
            features_dict: dict with keys matching FEATURE_NAMES
        
        Returns:
            dict with forgery_probability, confidence, feature_importance
        """
        if not self.is_loaded():
            return {'forgery_probability': 0.5, 'confidence': 0.5, 'feature_importance': {}}

        # Build feature vector in correct order
        feature_vector = np.array([
            features_dict.get(name, 0) for name in FEATURE_NAMES
        ]).reshape(1, -1)

        # Scale features
        feature_vector_scaled = self.scaler.transform(feature_vector)

        # Get probability
        proba = self.model.predict_proba(feature_vector_scaled)[0]
        forgery_prob = float(proba[1])  # Class 1 = forged
        confidence = float(max(proba))

        # Feature importance (if Random Forest)
        feature_importance = {}
        if hasattr(self.model, 'feature_importances_'):
            importances = self.model.feature_importances_
            for name, imp in zip(FEATURE_NAMES, importances):
                feature_importance[name] = round(float(imp) * 100, 2)

        return {
            'forgery_probability': forgery_prob,
            'confidence': confidence,
            'feature_importance': feature_importance
        }
