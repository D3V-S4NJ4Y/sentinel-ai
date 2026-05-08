"""
SENTINEL-AI Isolation Forest Engine
=====================================
Standalone wrapper for scikit-learn's IsolationForest.

Used as:
  1. Real-time anomaly detection on live flow features
  2. Ensemble voting input (10% weight)
  3. Catch-all for novel attack patterns not in training data

The model is initially trained on benign traffic features and
updated periodically as more traffic accumulates.

Usage:
    engine = IsolationForestEngine(config)
    engine.train(X_benign)    # Train on benign-only traffic
    engine.save()

    # Inference
    score = engine.anomaly_score(features)   # 0.0=normal, 1.0=anomaly
"""

from __future__ import annotations

from pathlib import Path
from typing import TYPE_CHECKING

import numpy as np

from sentinel_ai.core.logger import get_logger

if TYPE_CHECKING:
    from sentinel_ai.core.config import SentinelConfig

log = get_logger(__name__)


class IsolationForestEngine:
    """
    IsolationForest anomaly detector for SENTINEL-AI.

    Args:
        config: Loaded SentinelConfig.
    """

    def __init__(self, config: "SentinelConfig") -> None:
        self._config = config
        self._model = None
        self._model_path = (
            config.project_root / "models" / "isolation_forest" / "model.pkl"
        )
        self._is_fitted: bool = False

    def train(
        self,
        X: np.ndarray,
        contamination: float = 0.1,
    ) -> None:
        """
        Fit the IsolationForest on training data.

        Args:
            X:             Feature array, shape (N, 65).
            contamination: Expected fraction of anomalies (default 10%).
        """
        try:
            from sklearn.ensemble import IsolationForest  # type: ignore[import-untyped]
        except ImportError:
            raise ImportError("Install scikit-learn: pip install scikit-learn>=1.4.0")

        log.info(
            "Training IsolationForest",
            samples=len(X),
            features=X.shape[1],
            contamination=contamination,
        )

        self._model = IsolationForest(
            n_estimators=100,
            max_samples="auto",
            contamination=contamination,
            random_state=42,
            n_jobs=-1,
        )
        self._model.fit(X)
        self._is_fitted = True

        log.info("IsolationForest training complete")

    def save(self) -> None:
        """Save the trained model to disk."""
        if not self._is_fitted:
            raise RuntimeError("Model not fitted. Call train() first.")
        import joblib
        self._model_path.parent.mkdir(parents=True, exist_ok=True)
        joblib.dump(self._model, str(self._model_path))
        log.info("IsolationForest saved", path=str(self._model_path))

    def load(self) -> None:
        """Load a fitted model from disk."""
        import joblib
        if not self._model_path.exists():
            raise FileNotFoundError(
                f"IsolationForest model not found at {self._model_path}"
            )
        self._model = joblib.load(str(self._model_path))
        self._is_fitted = True
        log.info("IsolationForest loaded", path=str(self._model_path))

    def anomaly_score(self, X: np.ndarray) -> float:
        """
        Compute anomaly score for a single sample.

        Returns:
            Float in [0.0, 1.0] where:
              0.0 = definitely normal
              1.0 = definitely anomalous
        """
        if not self._is_fitted:
            return 0.0

        # decision_function: negative = anomaly, positive = normal
        raw = self._model.decision_function(X.reshape(1, -1))[0]  # type: ignore[union-attr]
        # Convert: raw range is roughly [-0.5, 0.5]
        # Flip and normalize to [0, 1]
        score = float(np.clip(-raw + 0.5, 0.0, 1.0))
        return score

    def predict_batch(self, X: np.ndarray) -> np.ndarray:
        """
        Predict anomaly labels for a batch.

        Returns:
            Array of shape (N,) with values: 1 = normal, -1 = anomaly.
        """
        if not self._is_fitted:
            return np.ones(len(X), dtype=int)
        return self._model.predict(X)  # type: ignore[union-attr]

    def partial_fit_update(self, X_new: np.ndarray) -> None:
        """
        Soft update: re-fit on combined old + new data.
        IsolationForest doesn't support true incremental learning,
        so this rebuilds on a sample of accumulated data.

        Note: Expensive operation — call sparingly.
        """
        if not self._is_fitted:
            self.train(X_new)
            return

        # Score existing data to get inliers
        existing_labels = self._model.predict(X_new)  # type: ignore[union-attr]
        inlier_X = X_new[existing_labels == 1]

        # Combine and retrain
        combined = np.vstack([inlier_X, X_new]) if len(inlier_X) > 0 else X_new
        self.train(combined)

    @property
    def is_fitted(self) -> bool:
        return self._is_fitted
