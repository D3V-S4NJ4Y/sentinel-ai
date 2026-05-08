"""
SENTINEL-AI Ensemble Predictor
================================
Weighted ensemble voting across CNN+BiLSTM, XGBoost, and Isolation Forest.

Ensemble logic:
  1. Run CNN+BiLSTM → probability vector (8 classes)
  2. Run XGBoost    → probability vector (8 classes)
  3. Run IsoForest  → anomaly score (0–1)
  4. Weighted sum:  score = 0.60*CNN + 0.30*XGB + 0.10*(isoforest as proxy)
  5. Final class = argmax(score), fallback to "anomaly" if below threshold

The result is a PredictionResult dataclass with full context for
the defense engine and dashboard.

Usage:
    predictor = EnsemblePredictor(model_manager, config)
    result = await predictor.predict(feature_vector)
"""

from __future__ import annotations

import time
from dataclasses import dataclass, field
from typing import TYPE_CHECKING, Optional

import numpy as np

from sentinel_ai.core.constants import ATTACK_CLASSES, IDX_TO_CLASS, NUM_CLASSES
from sentinel_ai.core.logger import get_logger

if TYPE_CHECKING:
    from sentinel_ai.ai.model_manager import ModelManager
    from sentinel_ai.core.config import SentinelConfig

log = get_logger(__name__)


# ─────────────────────────────────────────────────────────────────────────────
# Prediction result
# ─────────────────────────────────────────────────────────────────────────────


@dataclass
class PredictionResult:
    """
    Full prediction output from the ensemble.

    All probability values are in [0, 1].
    """

    # Ensemble result
    predicted_class: str = "benign"
    confidence: float = 0.0
    is_threat: bool = False

    # Per-model outputs
    cnn_class: str = "benign"
    cnn_confidence: float = 0.0
    cnn_probabilities: list[float] = field(default_factory=lambda: [0.0] * NUM_CLASSES)

    xgb_class: str = "benign"
    xgb_confidence: float = 0.0

    anomaly_score: float = 0.0         # IsolationForest (0=normal, 1=anomaly)

    # Ensemble scores per class
    ensemble_scores: list[float] = field(default_factory=lambda: [0.0] * NUM_CLASSES)

    # Metadata
    flow_id: str = ""
    src_ip: str = ""
    dst_ip: str = ""
    timestamp: float = field(default_factory=time.time)
    inference_time_ms: float = 0.0

    def to_dict(self) -> dict:
        return {
            "predicted_class": self.predicted_class,
            "confidence": round(self.confidence, 4),
            "is_threat": self.is_threat,
            "cnn_class": self.cnn_class,
            "cnn_confidence": round(self.cnn_confidence, 4),
            "xgb_class": self.xgb_class,
            "xgb_confidence": round(self.xgb_confidence, 4),
            "anomaly_score": round(self.anomaly_score, 4),
            "flow_id": self.flow_id,
            "src_ip": self.src_ip,
            "dst_ip": self.dst_ip,
            "timestamp": self.timestamp,
            "inference_time_ms": round(self.inference_time_ms, 2),
        }


# ─────────────────────────────────────────────────────────────────────────────
# Ensemble predictor
# ─────────────────────────────────────────────────────────────────────────────


class EnsemblePredictor:
    """
    Weighted ensemble combining CNN+BiLSTM, XGBoost, and Isolation Forest.

    Args:
        model_manager: Loaded ModelManager instance.
        config:        Loaded SentinelConfig.
    """

    def __init__(
        self,
        model_manager: "ModelManager",
        config: "SentinelConfig",
    ) -> None:
        self._model_manager = model_manager
        self._config = config
        self._weights = config.ai.ensemble_weights
        self._primary_threshold = config.ai.primary_confidence_threshold
        self._ensemble_threshold = config.ai.ensemble_confidence_threshold

    async def predict(
        self,
        features: np.ndarray,
        flow_id: str = "",
        src_ip: str = "",
        dst_ip: str = "",
    ) -> PredictionResult:
        """
        Run ensemble inference on a feature vector.

        Args:
            features: numpy array of shape (1, 65) — scaled and selected.
            flow_id:  Optional flow correlation ID.
            src_ip:   Source IP for context.
            dst_ip:   Destination IP for context.

        Returns:
            PredictionResult with full ensemble output.
        """
        t_start = time.perf_counter()
        result = PredictionResult(flow_id=flow_id, src_ip=src_ip, dst_ip=dst_ip)

        # ── CNN+BiLSTM ───────────────────────────────────────────────────────
        cnn_proba = np.zeros(NUM_CLASSES, dtype=np.float32)
        if self._model_manager.is_primary_ready:
            try:
                # Use async inference to prevent event loop blocking
                cnn_proba_full = await self._model_manager.predict_cnn_async(features)
                cnn_proba = cnn_proba_full[0]
                cnn_idx = int(np.argmax(cnn_proba))
                result.cnn_class = IDX_TO_CLASS[cnn_idx]
                result.cnn_confidence = float(cnn_proba[cnn_idx])
                result.cnn_probabilities = cnn_proba.tolist()
            except Exception as exc:  # noqa: BLE001
                log.debug("CNN prediction error", error=str(exc))

        # ── XGBoost ──────────────────────────────────────────────────────────
        xgb_proba = np.zeros(NUM_CLASSES, dtype=np.float32)
        if self._model_manager.models_ready.get("xgboost"):
            try:
                # Use async inference to prevent event loop blocking
                xgb_class, xgb_conf = await self._model_manager.predict_xgboost_async(features)
                result.xgb_class = xgb_class
                result.xgb_confidence = xgb_conf
                # Build probability vector for ensemble
                xgb_idx = ATTACK_CLASSES.index(xgb_class)
                xgb_proba[xgb_idx] = xgb_conf
                # Distribute remaining probability
                remaining = (1.0 - xgb_conf) / max(NUM_CLASSES - 1, 1)
                for i in range(NUM_CLASSES):
                    if i != xgb_idx:
                        xgb_proba[i] = remaining
            except Exception as exc:  # noqa: BLE001
                log.debug("XGBoost prediction error", error=str(exc))

        # ── Isolation Forest ─────────────────────────────────────────────────
        anomaly_score = 0.0
        if self._model_manager.models_ready.get("isolation_forest"):
            try:
                # Use async inference to prevent event loop blocking
                anomaly_score = await self._model_manager.predict_isolation_forest_async(features)
                result.anomaly_score = anomaly_score
            except Exception as exc:  # noqa: BLE001
                log.debug("IsoForest prediction error", error=str(exc))

        # ── Weighted ensemble ─────────────────────────────────────────────────
        w_cnn = self._weights.cnn_bilstm
        w_xgb = self._weights.xgboost
        w_iso = self._weights.isolation_forest

        ensemble_scores = (
            w_cnn * cnn_proba
            + w_xgb * xgb_proba
        )

        # Boost non-benign classes if anomaly score is high
        if anomaly_score > self._config.ai.anomaly_threshold:
            # Reduce benign probability, distribute to threats
            benign_idx = ATTACK_CLASSES.index("benign")
            boost = anomaly_score * w_iso
            ensemble_scores[benign_idx] = max(0, ensemble_scores[benign_idx] - boost)
            # Renormalize
            total = ensemble_scores.sum()
            if total > 0:
                ensemble_scores /= total

        result.ensemble_scores = ensemble_scores.tolist()

        # ── Final decision ────────────────────────────────────────────────────
        best_idx = int(np.argmax(ensemble_scores))
        best_conf = float(ensemble_scores[best_idx])
        best_class = IDX_TO_CLASS[best_idx]

        if best_conf < self._ensemble_threshold:
            # Low confidence → flag as anomaly if IsoForest also suspicious
            if anomaly_score > 0.7:
                best_class = "webattack"  # Catch-all for unknown threats
                best_conf = anomaly_score * 0.6

        result.predicted_class = best_class
        result.confidence = best_conf
        result.is_threat = best_class != "benign"

        t_end = time.perf_counter()
        result.inference_time_ms = (t_end - t_start) * 1000

        log.debug(
            "Ensemble prediction",
            predicted=best_class,
            confidence=f"{best_conf:.2%}",
            anomaly=f"{anomaly_score:.2f}",
            ms=f"{result.inference_time_ms:.1f}",
        )

        return result
