"""
ML model training for security configuration classification.

Supports Decision Tree, Random Forest, Isolation Forest, and K-Means.
"""

from __future__ import annotations

import os
import pickle
from typing import Any

import numpy as np

from sklearn.tree import DecisionTreeClassifier
from sklearn.ensemble import RandomForestClassifier, IsolationForest
from sklearn.cluster import KMeans
from sklearn.model_selection import train_test_split, cross_val_score
from sklearn.metrics import (
    accuracy_score,
    precision_score,
    recall_score,
    f1_score,
    confusion_matrix,
    classification_report,
)


class SecurityMLTrainer:
    """Train and evaluate ML models on configuration data."""

    def __init__(self) -> None:
        self.models: dict[str, Any] = {}
        self.results: dict[str, dict] = {}

    # ------------------------------------------------------------------ #
    # Decision Tree
    # ------------------------------------------------------------------ #
    def train_decision_tree(
        self, X: np.ndarray, y: np.ndarray, test_size: float = 0.2
    ) -> dict:
        """Train a Decision Tree classifier and return metrics."""
        X_train, X_test, y_train, y_test = train_test_split(
            X, y, test_size=test_size, random_state=42, stratify=y
        )
        model = DecisionTreeClassifier(
            max_depth=10, min_samples_split=5, random_state=42
        )
        model.fit(X_train, y_train)
        self.models["decision_tree"] = model

        metrics = self.evaluate_model(model, X_test, y_test)
        metrics["cv_scores"] = cross_val_score(
            model, X, y, cv=min(5, len(y)), scoring="f1"
        ).tolist()
        metrics["cv_mean_f1"] = float(np.mean(metrics["cv_scores"]))
        metrics["feature_importances"] = model.feature_importances_.tolist()
        self.results["decision_tree"] = metrics
        return metrics

    # ------------------------------------------------------------------ #
    # Random Forest
    # ------------------------------------------------------------------ #
    def train_random_forest(
        self, X: np.ndarray, y: np.ndarray, test_size: float = 0.2
    ) -> dict:
        """Train a Random Forest classifier and return metrics."""
        X_train, X_test, y_train, y_test = train_test_split(
            X, y, test_size=test_size, random_state=42, stratify=y
        )
        model = RandomForestClassifier(
            n_estimators=100, max_depth=15, min_samples_split=3,
            random_state=42, n_jobs=-1,
        )
        model.fit(X_train, y_train)
        self.models["random_forest"] = model

        metrics = self.evaluate_model(model, X_test, y_test)
        metrics["cv_scores"] = cross_val_score(
            model, X, y, cv=min(5, len(y)), scoring="f1"
        ).tolist()
        metrics["cv_mean_f1"] = float(np.mean(metrics["cv_scores"]))
        metrics["feature_importances"] = model.feature_importances_.tolist()
        self.results["random_forest"] = metrics
        return metrics

    # ------------------------------------------------------------------ #
    # Isolation Forest (anomaly detection – unsupervised)
    # ------------------------------------------------------------------ #
    def train_isolation_forest(
        self, X: np.ndarray, contamination: float = 0.1
    ) -> dict:
        """Train an Isolation Forest for anomaly detection."""
        model = IsolationForest(
            n_estimators=100, contamination=contamination, random_state=42
        )
        model.fit(X)
        self.models["isolation_forest"] = model

        predictions = model.predict(X)
        anomaly_count = int(np.sum(predictions == -1))
        normal_count = int(np.sum(predictions == 1))
        scores = model.decision_function(X)

        metrics = {
            "total_samples": len(X),
            "anomalies_detected": anomaly_count,
            "normal_samples": normal_count,
            "anomaly_rate": round(anomaly_count / len(X), 4),
            "mean_anomaly_score": float(np.mean(scores)),
            "std_anomaly_score": float(np.std(scores)),
        }
        self.results["isolation_forest"] = metrics
        return metrics

    # ------------------------------------------------------------------ #
    # K-Means clustering
    # ------------------------------------------------------------------ #
    def train_kmeans(
        self, X: np.ndarray, n_clusters: int = 3
    ) -> dict:
        """Cluster configurations with K-Means."""
        model = KMeans(n_clusters=n_clusters, random_state=42, n_init=10)
        model.fit(X)
        self.models["kmeans"] = model

        labels = model.labels_
        inertia = model.inertia_
        cluster_counts = {
            int(c): int(np.sum(labels == c)) for c in range(n_clusters)
        }

        metrics = {
            "n_clusters": n_clusters,
            "inertia": float(inertia),
            "cluster_sizes": cluster_counts,
            "cluster_centers": model.cluster_centers_.tolist(),
        }
        self.results["kmeans"] = metrics
        return metrics

    # ------------------------------------------------------------------ #
    # Evaluation
    # ------------------------------------------------------------------ #
    def evaluate_model(
        self, model: Any, X_test: np.ndarray, y_test: np.ndarray
    ) -> dict:
        """Return precision, recall, f1, accuracy and confusion matrix."""
        y_pred = model.predict(X_test)
        return {
            "accuracy": float(accuracy_score(y_test, y_pred)),
            "precision": float(precision_score(y_test, y_pred, zero_division=0)),
            "recall": float(recall_score(y_test, y_pred, zero_division=0)),
            "f1_score": float(f1_score(y_test, y_pred, zero_division=0)),
            "confusion_matrix": confusion_matrix(y_test, y_pred).tolist(),
            "classification_report": classification_report(
                y_test, y_pred, zero_division=0, output_dict=True
            ),
        }

    # ------------------------------------------------------------------ #
    # Persistence
    # ------------------------------------------------------------------ #
    def save_model(self, model_name: str, path: str) -> None:
        """Save a trained model to disk."""
        model = self.models.get(model_name)
        if model is None:
            raise ValueError(f"Model '{model_name}' not found — train it first.")
        os.makedirs(os.path.dirname(path) or ".", exist_ok=True)
        with open(path, "wb") as f:
            pickle.dump(model, f)

    def load_model(self, path: str) -> Any:
        """Load a model from disk."""
        with open(path, "rb") as f:
            return pickle.load(f)

    # ------------------------------------------------------------------ #
    # Comparison
    # ------------------------------------------------------------------ #
    def compare_models(self) -> dict:
        """Compare all trained supervised models side-by-side."""
        comparison: dict[str, Any] = {}
        for name in ("decision_tree", "random_forest"):
            if name in self.results:
                r = self.results[name]
                comparison[name] = {
                    "accuracy": r.get("accuracy"),
                    "precision": r.get("precision"),
                    "recall": r.get("recall"),
                    "f1_score": r.get("f1_score"),
                    "cv_mean_f1": r.get("cv_mean_f1"),
                }
        if "isolation_forest" in self.results:
            comparison["isolation_forest"] = {
                "anomaly_rate": self.results["isolation_forest"]["anomaly_rate"],
            }
        return comparison
