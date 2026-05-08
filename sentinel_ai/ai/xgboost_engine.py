"""
SENTINEL-AI XGBoost Engine
============================
Standalone XGBoost training and inference wrapper.

Provides:
  - Train on CICIDS2017 feature vectors
  - Save / load via joblib
  - class-weighted training for imbalanced data
  - Probability output for ensemble integration

Usage:
    engine = XGBoostEngine(config)
    engine.train(X_train, y_train)
    engine.save()

    # Inference (via ModelManager)
    proba = engine.predict_proba(X)   # → (N, 8) array
"""

from __future__ import annotations

from pathlib import Path
from typing import TYPE_CHECKING, Optional

import numpy as np

from sentinel_ai.core.constants import ATTACK_CLASSES, NUM_CLASSES
from sentinel_ai.core.logger import get_logger

if TYPE_CHECKING:
    from sentinel_ai.core.config import SentinelConfig

log = get_logger(__name__)


class XGBoostEngine:
    """
    XGBoost classifier wrapper for SENTINEL-AI.

    Args:
        config: Loaded SentinelConfig.
    """

    def __init__(self, config: "SentinelConfig") -> None:
        self._config = config
        self._model = None
        self._model_path = config.project_root / "models" / "xgboost" / "model.pkl"

    def train(
        self,
        X_train: np.ndarray,
        y_train: np.ndarray,
        X_val: Optional[np.ndarray] = None,
        y_val: Optional[np.ndarray] = None,
    ) -> dict[str, float]:
        """
        Train the XGBoost classifier.

        Args:
            X_train: Training features, shape (N, 65).
            y_train: Integer labels, shape (N,).
            X_val:   Validation features (optional).
            y_val:   Validation labels (optional).

        Returns:
            Dict with training metrics (accuracy, etc.).
        """
        try:
            from xgboost import XGBClassifier  # type: ignore[import-untyped]
        except ImportError:
            raise ImportError("Install xgboost: pip install xgboost>=2.0.0")

        # Compute class weights for imbalance
        class_weights = self._compute_class_weights(y_train)

        self._model = XGBClassifier(
            n_estimators=500,
            max_depth=8,
            learning_rate=0.1,
            subsample=0.8,
            colsample_bytree=0.8,
            eval_metric="mlogloss",
            random_state=42,
            n_jobs=-1,
            tree_method="hist",
            num_class=NUM_CLASSES,
            objective="multi:softprob",
        )

        eval_set = [(X_val, y_val)] if X_val is not None else None
        sample_weights = np.array([class_weights[int(y)] for y in y_train])

        log.info("Training XGBoost", samples=len(X_train), features=X_train.shape[1])

        self._model.fit(
            X_train,
            y_train,
            sample_weight=sample_weights,
            eval_set=eval_set,
            verbose=False,
        )

        # Compute training accuracy
        y_pred = self._model.predict(X_train)
        accuracy = float(np.mean(y_pred == y_train))

        log.info("XGBoost training complete", train_accuracy=f"{accuracy:.4f}")

        return {"train_accuracy": accuracy}

    def save(self) -> None:
        """Save the trained model to disk."""
        if self._model is None:
            raise RuntimeError("Model not trained. Call train() first.")
        import joblib
        self._model_path.parent.mkdir(parents=True, exist_ok=True)
        joblib.dump(self._model, str(self._model_path))
        log.info("XGBoost model saved", path=str(self._model_path))

    def load(self) -> None:
        """Load a trained model from disk."""
        import joblib
        if not self._model_path.exists():
            raise FileNotFoundError(f"XGBoost model not found at {self._model_path}")
        self._model = joblib.load(str(self._model_path))
        log.info("XGBoost model loaded", path=str(self._model_path))

    def predict_proba(self, X: np.ndarray) -> np.ndarray:
        """
        Predict class probabilities.

        Returns:
            Array of shape (N, 8) with probabilities per class.
        """
        if self._model is None:
            raise RuntimeError("Model not loaded.")
        return self._model.predict_proba(X).astype(np.float32)

    def predict(self, X: np.ndarray) -> tuple[np.ndarray, np.ndarray]:
        """
        Predict classes and confidence.

        Returns:
            Tuple of (class_indices, confidences).
        """
        proba = self.predict_proba(X)
        indices = np.argmax(proba, axis=1)
        confidences = proba[np.arange(len(proba)), indices]
        return indices, confidences

    def _compute_class_weights(self, y: np.ndarray) -> dict[int, float]:
        """Compute inverse-frequency class weights."""
        classes, counts = np.unique(y, return_counts=True)
        total = len(y)
        weights = {}
        for cls, count in zip(classes, counts):
            weights[int(cls)] = total / (len(classes) * count)
        # Default weight 1.0 for any class not in training set
        for i in range(NUM_CLASSES):
            weights.setdefault(i, 1.0)
        return weights

    @property
    def is_trained(self) -> bool:
        return self._model is not None
