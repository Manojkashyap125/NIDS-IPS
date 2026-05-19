"""
ML-Based Detection Engine for NIDS/IPS Platform
Loads trained model and performs real-time traffic classification.
"""

import os
import numpy as np
import joblib
import traceback


class DetectionEngine:
    """Machine Learning based intrusion detection engine."""

    def __init__(self, model_dir=None):
        self.model = None
        self.scaler = None
        self.label_encoder = None
        self.feature_names = None
        self.is_loaded = False
        self._model_dir = model_dir or os.path.join(
            os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "models"
        )

    def load_model(self):
        """Load trained model and preprocessing artifacts."""
        try:
            model_path = os.path.join(self._model_dir, "trained_model.joblib")
            scaler_path = os.path.join(self._model_dir, "scaler.joblib")
            encoder_path = os.path.join(self._model_dir, "label_encoder.joblib")
            features_path = os.path.join(self._model_dir, "feature_names.joblib")

            if not os.path.exists(model_path):
                print(f"[!] Model not found at {model_path}")
                print("[*] Please run models/train_model.py first")
                return False

            self.model = joblib.load(model_path)
            self.scaler = joblib.load(scaler_path)
            self.label_encoder = joblib.load(encoder_path)
            self.feature_names = joblib.load(features_path)

            self.is_loaded = True
            print(f"[+] Detection engine loaded successfully")
            print(f"    Classes: {list(self.label_encoder.classes_)}")
            print(f"    Features: {len(self.feature_names)}")
            return True

        except Exception as e:
            print(f"[!] Failed to load model: {e}")
            traceback.print_exc()
            self.is_loaded = False
            return False

    def predict(self, features_dict):
        """
        Classify a single flow.

        Args:
            features_dict: Dictionary of feature name -> value

        Returns:
            dict with 'label', 'confidence', 'probabilities'
        """
        if not self.is_loaded:
            return {
                "label": "Unknown",
                "confidence": 0.0,
                "probabilities": {},
                "is_threat": False,
            }

        try:
            # Build feature vector in correct order
            feature_vector = np.array([
                features_dict.get(f, 0) for f in self.feature_names
            ]).reshape(1, -1)

            # Handle inf/nan
            feature_vector = np.nan_to_num(feature_vector, nan=0, posinf=1e10, neginf=-1e10)

            # Scale
            feature_vector_scaled = self.scaler.transform(feature_vector)

            # Predict
            prediction = self.model.predict(feature_vector_scaled)[0]
            probabilities = self.model.predict_proba(feature_vector_scaled)[0]

            label = self.label_encoder.inverse_transform([prediction])[0]
            confidence = float(np.max(probabilities))

            prob_dict = {
                self.label_encoder.inverse_transform([i])[0]: float(p)
                for i, p in enumerate(probabilities)
            }

            return {
                "label": label,
                "confidence": confidence,
                "probabilities": prob_dict,
                "is_threat": label != "BENIGN" and label != "Normal",
            }

        except Exception as e:
            return {
                "label": "Error",
                "confidence": 0.0,
                "probabilities": {},
                "is_threat": False,
                "error": str(e),
            }

    def predict_batch(self, features_list):
        """Classify multiple flows at once."""
        return [self.predict(f) for f in features_list]

    def get_feature_importance(self):
        """Get feature importance from the trained model."""
        if not self.is_loaded or not hasattr(self.model, 'feature_importances_'):
            return {}

        importance = self.model.feature_importances_
        return dict(sorted(
            zip(self.feature_names, importance),
            key=lambda x: x[1],
            reverse=True
        ))

    @property
    def classes(self):
        """Get the class labels."""
        if self.is_loaded:
            return list(self.label_encoder.classes_)
        return []
