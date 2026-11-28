"""
ML prediction module for security configuration analysis.

Loads a trained model and predicts whether a configuration is
secure (0) or insecure (1).
"""

from __future__ import annotations

import pickle
from typing import Any

import numpy as np

from .preprocessing import ConfigPreprocessor


class SecurityPredictor:
    """Predict security status of container configurations."""

    def __init__(self, model_path: str | None = None) -> None:
        self.preprocessor = ConfigPreprocessor()
        self.model: Any = None
        if model_path:
            self.load(model_path)

    def load(self, model_path: str) -> None:
        """Load a trained model from disk."""
        with open(model_path, "rb") as f:
            self.model = pickle.load(f)

    # ------------------------------------------------------------------ #
    # Prediction
    # ------------------------------------------------------------------ #
    def predict(self, config: dict) -> dict:
        """Predict whether a single config is secure or insecure.

        Returns
        -------
        dict with keys: prediction (0/1), label ("secure"/"insecure"),
        confidence (float), features (dict).
        """
        if self.model is None:
            raise RuntimeError("No model loaded. Call load() first.")

        features = self.preprocessor.extract_features(config)
        X = np.array(
            [[features.get(fn, 0.0) for fn in ConfigPreprocessor.FEATURE_NAMES]],
            dtype=np.float64,
        )

        prediction = int(self.model.predict(X)[0])
        label = "insecure" if prediction == 1 else "secure"

        # Confidence from predict_proba if available
        confidence = 0.0
        if hasattr(self.model, "predict_proba"):
            proba = self.model.predict_proba(X)[0]
            confidence = float(max(proba))

        return {
            "prediction": prediction,
            "label": label,
            "confidence": round(confidence, 4),
            "features": features,
        }

    def predict_batch(self, configs: list[dict]) -> list[dict]:
        """Predict for multiple configs."""
        return [self.predict(cfg) for cfg in configs]

    # ------------------------------------------------------------------ #
    # Anomaly scoring (Isolation Forest)
    # ------------------------------------------------------------------ #
    def get_anomaly_score(self, config: dict) -> float:
        """Return the anomaly score (Isolation Forest decision_function).

        More negative → more anomalous.
        """
        if self.model is None:
            raise RuntimeError("No model loaded.")

        features = self.preprocessor.extract_features(config)
        X = np.array(
            [[features.get(fn, 0.0) for fn in ConfigPreprocessor.FEATURE_NAMES]],
            dtype=np.float64,
        )

        if hasattr(self.model, "decision_function"):
            return float(self.model.decision_function(X)[0])
        raise TypeError("Loaded model does not support decision_function (not an anomaly detector).")
