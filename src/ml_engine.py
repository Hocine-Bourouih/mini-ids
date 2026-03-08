"""Machine Learning engine using Isolation Forest for anomaly detection."""

import logging
import os
from pathlib import Path

import numpy as np
from sklearn.ensemble import IsolationForest
import joblib

from src.analyzer import PacketFeatures

logger = logging.getLogger("mini-ids")


class MLEngine:
    """Isolation Forest-based anomaly detection engine."""

    def __init__(self, config: dict):
        ml_config = config.get("ml_engine", {})
        self.enabled = ml_config.get("enabled", True)
        self.training_threshold = ml_config.get("training_threshold", 500)
        self.retrain_interval = ml_config.get("retrain_interval", 5000)
        self.contamination = ml_config.get("contamination", 0.05)
        self.n_estimators = ml_config.get("n_estimators", 100)
        self.model_path = ml_config.get("model_path", "models/isolation_forest.pkl")

        self.model: IsolationForest | None = None
        self.training_data: list[list[float]] = []
        self.packets_since_train = 0
        self.is_trained = False
        self.stats = {
            "total_predictions": 0,
            "anomalies_detected": 0,
            "training_count": 0,
        }

        # Try to load existing model
        self._load_model()

    def _load_model(self):
        """Load a previously saved model if it exists."""
        if os.path.exists(self.model_path):
            try:
                self.model = joblib.load(self.model_path)
                self.is_trained = True
                logger.info(f"Loaded ML model from {self.model_path}")
            except Exception as e:
                logger.warning(f"Failed to load model: {e}")

    def _save_model(self):
        """Save the current model to disk."""
        if self.model:
            Path(self.model_path).parent.mkdir(parents=True, exist_ok=True)
            joblib.dump(self.model, self.model_path)
            logger.info(f"Saved ML model to {self.model_path}")

    def train(self, force: bool = False):
        """Train the Isolation Forest model on collected data."""
        if not self.enabled:
            return

        if not force and len(self.training_data) < self.training_threshold:
            return

        if len(self.training_data) == 0:
            return

        logger.info(f"Training Isolation Forest on {len(self.training_data)} samples...")

        X = np.array(self.training_data)

        self.model = IsolationForest(
            n_estimators=self.n_estimators,
            contamination=self.contamination,
            random_state=42,
            n_jobs=-1,
        )
        self.model.fit(X)
        self.is_trained = True
        self.packets_since_train = 0
        self.stats["training_count"] += 1

        self._save_model()
        logger.info("ML model training complete.")

    def predict(self, features: PacketFeatures) -> tuple[bool, float]:
        """
        Predict if a packet is anomalous.

        Returns:
            (is_anomaly, anomaly_score)
            - is_anomaly: True if the packet is detected as an anomaly
            - anomaly_score: Score from -1 (anomaly) to 1 (normal)
        """
        if not self.enabled:
            return False, 0.0

        vector = features.to_vector()
        self.training_data.append(vector)
        self.packets_since_train += 1

        # Auto-train when enough data collected
        if not self.is_trained and len(self.training_data) >= self.training_threshold:
            self.train()

        # Auto-retrain periodically
        if self.is_trained and self.packets_since_train >= self.retrain_interval:
            self.train()

        if not self.is_trained or self.model is None:
            return False, 0.0

        X = np.array([vector])
        prediction = self.model.predict(X)[0]
        score = self.model.decision_function(X)[0]

        self.stats["total_predictions"] += 1
        is_anomaly = prediction == -1
        if is_anomaly:
            self.stats["anomalies_detected"] += 1

        return is_anomaly, float(score)

    def get_stats(self) -> dict:
        """Return ML engine statistics."""
        return {
            **self.stats,
            "is_trained": self.is_trained,
            "training_samples": len(self.training_data),
            "packets_since_train": self.packets_since_train,
        }
