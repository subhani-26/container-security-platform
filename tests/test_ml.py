"""
Pytest tests for the ML module.
"""

from __future__ import annotations

import json
import os
import pytest
import numpy as np

from ml_module.preprocessing import ConfigPreprocessor
from ml_module.train import SecurityMLTrainer
from ml_module.predict import SecurityPredictor


# ---------------------------------------------------------------------------
# Fixtures
# ---------------------------------------------------------------------------
@pytest.fixture
def preprocessor():
    return ConfigPreprocessor()


@pytest.fixture
def secure_config():
    return {
        "container_name": "secure",
        "image": "nginx",
        "tag": "1.25.3",
        "privileged": False,
        "user": "1000",
        "network_mode": "bridge",
        "capabilities": [],
        "cap_add": [],
        "mounts": [],
        "ports": [{"ContainerPort": 8080}],
        "resource_limits": {"Memory": 536870912},
        "pid_mode": "",
        "read_only_rootfs": True,
    }


@pytest.fixture
def insecure_config():
    return {
        "container_name": "insecure",
        "image": "nginx",
        "tag": "latest",
        "privileged": True,
        "user": "root",
        "network_mode": "host",
        "capabilities": ["SYS_ADMIN", "NET_ADMIN"],
        "cap_add": ["SYS_ADMIN", "NET_ADMIN"],
        "mounts": [{"Source": "/var/run/docker.sock", "Destination": "/var/run/docker.sock"}],
        "ports": [{"ContainerPort": 22}, {"ContainerPort": 80}],
        "resource_limits": {},
        "pid_mode": "host",
        "read_only_rootfs": False,
    }


@pytest.fixture
def sample_dataset(secure_config, insecure_config):
    """Create a small dataset of 20 configs for training."""
    configs = []
    labels = []
    for _ in range(10):
        configs.append(secure_config.copy())
        labels.append(0)
    for _ in range(10):
        configs.append(insecure_config.copy())
        labels.append(1)
    return configs, labels


# ---------------------------------------------------------------------------
# Preprocessing tests
# ---------------------------------------------------------------------------
class TestPreprocessor:
    def test_extract_features_secure(self, preprocessor, secure_config):
        features = preprocessor.extract_features(secure_config)
        assert features["is_privileged"] == 0.0
        assert features["is_root"] == 0.0
        assert features["has_docker_socket"] == 0.0
        assert features["has_host_network"] == 0.0
        assert features["has_resource_limits"] == 1.0
        assert features["image_uses_latest_tag"] == 0.0

    def test_extract_features_insecure(self, preprocessor, insecure_config):
        features = preprocessor.extract_features(insecure_config)
        assert features["is_privileged"] == 1.0
        assert features["is_root"] == 1.0
        assert features["has_docker_socket"] == 1.0
        assert features["has_host_network"] == 1.0
        assert features["has_resource_limits"] == 0.0
        assert features["image_uses_latest_tag"] == 1.0
        assert features["num_dangerous_capabilities"] >= 2

    def test_prepare_dataset(self, preprocessor, sample_dataset):
        configs, labels = sample_dataset
        X, y = preprocessor.prepare_dataset(configs, labels)
        assert X.shape == (20, len(ConfigPreprocessor.FEATURE_NAMES))
        assert y.shape == (20,)
        assert set(y.tolist()) == {0, 1}

    def test_normalize_features(self, preprocessor, sample_dataset):
        configs, labels = sample_dataset
        X, _ = preprocessor.prepare_dataset(configs, labels)
        X_norm = preprocessor.normalize_features(X)
        assert X_norm.shape == X.shape
        # Normalised columns should have ~zero mean
        means = np.abs(X_norm.mean(axis=0))
        assert all(m < 1e-10 for m in means)


# ---------------------------------------------------------------------------
# Training tests
# ---------------------------------------------------------------------------
class TestTrainer:
    def test_train_decision_tree(self, sample_dataset):
        preprocessor = ConfigPreprocessor()
        configs, labels = sample_dataset
        X, y = preprocessor.prepare_dataset(configs, labels)
        trainer = SecurityMLTrainer()
        metrics = trainer.train_decision_tree(X, y)
        assert "accuracy" in metrics
        assert "f1_score" in metrics
        assert metrics["accuracy"] >= 0.0

    def test_train_random_forest(self, sample_dataset):
        preprocessor = ConfigPreprocessor()
        configs, labels = sample_dataset
        X, y = preprocessor.prepare_dataset(configs, labels)
        trainer = SecurityMLTrainer()
        metrics = trainer.train_random_forest(X, y)
        assert "accuracy" in metrics
        assert "feature_importances" in metrics

    def test_train_isolation_forest(self, sample_dataset):
        preprocessor = ConfigPreprocessor()
        configs, labels = sample_dataset
        X, _ = preprocessor.prepare_dataset(configs, labels)
        trainer = SecurityMLTrainer()
        metrics = trainer.train_isolation_forest(X)
        assert "anomalies_detected" in metrics
        assert metrics["total_samples"] == 20

    def test_train_kmeans(self, sample_dataset):
        preprocessor = ConfigPreprocessor()
        configs, labels = sample_dataset
        X, _ = preprocessor.prepare_dataset(configs, labels)
        trainer = SecurityMLTrainer()
        metrics = trainer.train_kmeans(X, n_clusters=2)
        assert metrics["n_clusters"] == 2
        assert sum(metrics["cluster_sizes"].values()) == 20

    def test_compare_models(self, sample_dataset):
        preprocessor = ConfigPreprocessor()
        configs, labels = sample_dataset
        X, y = preprocessor.prepare_dataset(configs, labels)
        trainer = SecurityMLTrainer()
        trainer.train_decision_tree(X, y)
        trainer.train_random_forest(X, y)
        comparison = trainer.compare_models()
        assert "decision_tree" in comparison
        assert "random_forest" in comparison

    def test_save_and_load_model(self, sample_dataset, tmp_path):
        preprocessor = ConfigPreprocessor()
        configs, labels = sample_dataset
        X, y = preprocessor.prepare_dataset(configs, labels)
        trainer = SecurityMLTrainer()
        trainer.train_decision_tree(X, y)
        path = str(tmp_path / "dt_model.pkl")
        trainer.save_model("decision_tree", path)
        assert os.path.exists(path)
        loaded = trainer.load_model(path)
        assert loaded is not None


# ---------------------------------------------------------------------------
# Predictor tests
# ---------------------------------------------------------------------------
class TestPredictor:
    def test_predict(self, sample_dataset, tmp_path, insecure_config, secure_config):
        preprocessor = ConfigPreprocessor()
        configs, labels = sample_dataset
        X, y = preprocessor.prepare_dataset(configs, labels)
        trainer = SecurityMLTrainer()
        trainer.train_random_forest(X, y)
        path = str(tmp_path / "rf_model.pkl")
        trainer.save_model("random_forest", path)

        predictor = SecurityPredictor(model_path=path)
        result = predictor.predict(insecure_config)
        assert "prediction" in result
        assert "label" in result
        assert result["label"] in ("secure", "insecure")

    def test_predict_batch(self, sample_dataset, tmp_path, secure_config, insecure_config):
        preprocessor = ConfigPreprocessor()
        configs, labels = sample_dataset
        X, y = preprocessor.prepare_dataset(configs, labels)
        trainer = SecurityMLTrainer()
        trainer.train_decision_tree(X, y)
        path = str(tmp_path / "dt_model.pkl")
        trainer.save_model("decision_tree", path)

        predictor = SecurityPredictor(model_path=path)
        results = predictor.predict_batch([secure_config, insecure_config])
        assert len(results) == 2
