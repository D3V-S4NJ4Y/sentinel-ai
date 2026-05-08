"""
SENTINEL-AI Model Manager
===========================
Central registry and loader for all AI/ML models.

Responsibilities:
  1. Load TensorFlow/Keras model from model.h5 (or rebuild + load weights)
  2. Load XGBoost, IsolationForest, River from pickle files
  3. Configure GPU / mixed precision if available
  4. Expose a unified predict() interface per model
  5. Handle graceful fallback when models are not yet available

Model loading priority:
  - CNN+BiLSTM: models/cnn_bilstm_attention/model.h5  (full SavedModel)
  - XGBoost:    models/xgboost/model.pkl
  - IsoForest:  models/isolation_forest/model.pkl
  - River:      models/river/online_model.pkl

Usage:
    mgr = ModelManager(config)
    mgr.load_all()

    proba = mgr.predict_cnn(features)     # → (1, 8) numpy array
    label, conf = mgr.predict_xgboost(features)
"""

from __future__ import annotations

import asyncio
import os
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from typing import TYPE_CHECKING, Optional

import numpy as np

from sentinel_ai.core.constants import ATTACK_CLASSES, IDX_TO_CLASS
from sentinel_ai.core.exceptions import (
    ArtifactNotFoundError,
    ModelLoadError,
    ModelNotFoundError,
)
from sentinel_ai.core.logger import get_logger

if TYPE_CHECKING:
    from sentinel_ai.core.config import SentinelConfig

log = get_logger(__name__)


class ModelManager:
    """
    Unified loader and manager for all SENTINEL-AI inference models.

    Args:
        config: Loaded SentinelConfig.
    """

    def __init__(self, config: "SentinelConfig") -> None:
        self._config = config

        # Model instances
        self._keras_model = None        # TF/Keras CNN+BiLSTM+Attention
        self._xgb_model = None          # XGBoost classifier
        self._isoforest_model = None    # Isolation Forest
        self._river_model = None        # River online learning

        self._models_ready: dict[str, bool] = {
            "cnn_bilstm": False,
            "xgboost": False,
            "isolation_forest": False,
            "river": False,
        }
        
        # Thread pool for async inference (prevents event loop blocking)
        self._executor = ThreadPoolExecutor(
            max_workers=2,
            thread_name_prefix="model-inference"
        )

    # ── Public API ────────────────────────────────────────────────────────────

    def load_all(self) -> None:
        """
        Attempt to load all models. Failures are logged but not raised,
        allowing the system to start with partial model availability.
        """
        self._configure_tensorflow()
        self._load_keras_model()
        self._load_xgboost_model()
        self._load_isolation_forest()
        self._load_river_model()

        ready = [k for k, v in self._models_ready.items() if v]
        not_ready = [k for k, v in self._models_ready.items() if not v]

        log.info(
            "Model loading complete",
            ready=ready,
            not_ready=not_ready,
        )

    def predict_cnn(self, features: np.ndarray) -> np.ndarray:
        """
        Run CNN+BiLSTM+Attention inference (SYNCHRONOUS - use predict_cnn_async for async).

        Args:
            features: numpy array of shape (1, 65) or (N, 65).

        Returns:
            Probability array of shape (N, 8) — one prob per class.

        Raises:
            RuntimeError: If model is not loaded.
        """
        if not self._models_ready["cnn_bilstm"]:
            raise RuntimeError("CNN+BiLSTM model not loaded")

        # Reshape for 3D CNN input: (batch, timesteps, channels)
        if features.ndim == 2:
            x = features[:, :, np.newaxis]   # (N, 65) → (N, 65, 1)
        else:
            x = features

        proba = self._keras_model.predict(x, verbose=0)  # type: ignore[union-attr]
        return proba.astype(np.float32)
    
    async def predict_cnn_async(self, features: np.ndarray) -> np.ndarray:
        """
        Run CNN+BiLSTM+Attention inference asynchronously (NON-BLOCKING).
        
        This method runs inference in a thread pool to prevent blocking
        the asyncio event loop, which is critical for maintaining dashboard
        responsiveness and preventing packet queue overflow.

        Args:
            features: numpy array of shape (1, 65) or (N, 65).

        Returns:
            Probability array of shape (N, 8) — one prob per class.

        Raises:
            RuntimeError: If model is not loaded.
        """
        if not self._models_ready["cnn_bilstm"]:
            raise RuntimeError("CNN+BiLSTM model not loaded")
        
        # Run synchronous predict in thread pool
        loop = asyncio.get_running_loop()
        return await loop.run_in_executor(
            self._executor,
            self.predict_cnn,
            features
        )

    def predict_xgboost(self, features: np.ndarray) -> tuple[str, float]:
        """
        Run XGBoost inference (SYNCHRONOUS - use predict_xgboost_async for async).

        Args:
            features: numpy array of shape (1, 65).

        Returns:
            Tuple of (class_name, confidence).
        """
        if not self._models_ready["xgboost"]:
            return "benign", 0.5

        proba = self._xgb_model.predict_proba(features)  # type: ignore[union-attr]
        class_idx = int(np.argmax(proba[0]))
        confidence = float(proba[0][class_idx])
        return IDX_TO_CLASS[class_idx], confidence
    
    async def predict_xgboost_async(self, features: np.ndarray) -> tuple[str, float]:
        """
        Run XGBoost inference asynchronously (NON-BLOCKING).

        Args:
            features: numpy array of shape (1, 65).

        Returns:
            Tuple of (class_name, confidence).
        """
        if not self._models_ready["xgboost"]:
            return "benign", 0.5
        
        loop = asyncio.get_running_loop()
        return await loop.run_in_executor(
            self._executor,
            self.predict_xgboost,
            features
        )

    def predict_isolation_forest(self, features: np.ndarray) -> float:
        """
        Run Isolation Forest anomaly detection (SYNCHRONOUS - use predict_isolation_forest_async for async).

        Returns:
            Anomaly score (negative = more anomalous). Normalized to [0, 1].
            1.0 = definitely anomalous; 0.0 = normal.
        """
        if not self._models_ready["isolation_forest"]:
            return 0.0

        # decision_function returns: negative = outlier, positive = inlier
        raw_score = self._isoforest_model.decision_function(features)  # type: ignore[union-attr]
        # Convert: more negative → higher anomaly score
        anomaly_score = float(np.clip(-raw_score[0] + 0.5, 0.0, 1.0))
        return anomaly_score
    
    async def predict_isolation_forest_async(self, features: np.ndarray) -> float:
        """
        Run Isolation Forest anomaly detection asynchronously (NON-BLOCKING).

        Returns:
            Anomaly score (negative = more anomalous). Normalized to [0, 1].
            1.0 = definitely anomalous; 0.0 = normal.
        """
        if not self._models_ready["isolation_forest"]:
            return 0.0
        
        loop = asyncio.get_running_loop()
        return await loop.run_in_executor(
            self._executor,
            self.predict_isolation_forest,
            features
        )

    def update_river(self, features: np.ndarray, label: str) -> None:
        """
        Update the River online learning model with a confirmed label.

        Args:
            features: Feature vector (1D or 2D).
            label:    Confirmed attack class name.
        """
        if not self._models_ready["river"]:
            return

        try:
            from river import stream  # type: ignore[import-untyped]

            x_dict = {f"f{i}": float(v) for i, v in enumerate(features.flatten())}
            y = label
            self._river_model.learn_one(x_dict, y)  # type: ignore[union-attr]
        except Exception as exc:  # noqa: BLE001
            log.debug("River update failed", error=str(exc))

    def predict_river(self, features: np.ndarray) -> Optional[tuple[str, float]]:
        """
        Run River online model prediction.

        Returns:
            Tuple of (class_name, confidence) or None if not ready/available.
        """
        if not self._models_ready["river"]:
            return None

        try:
            x_dict = {f"f{i}": float(v) for i, v in enumerate(features.flatten())}
            proba = self._river_model.predict_proba_one(x_dict)  # type: ignore[union-attr]
            if proba:
                best_class = max(proba, key=proba.get)  # type: ignore[arg-type]
                confidence = float(proba[best_class])
                return best_class, confidence
        except Exception as exc:  # noqa: BLE001
            log.debug("River prediction failed", error=str(exc))
        return None

    def save_river_checkpoint(self) -> None:
        """Persist the River online model to disk."""
        if not self._models_ready["river"]:
            return
        try:
            import joblib
            river_path = self._config.project_root / "models" / "river" / "online_model.pkl"
            river_path.parent.mkdir(parents=True, exist_ok=True)
            joblib.dump(self._river_model, str(river_path))
            log.info("River model checkpoint saved", path=str(river_path))
        except Exception as exc:  # noqa: BLE001
            log.warning("Failed to save River checkpoint", error=str(exc))

    # ── Properties ─────────────────────────────────────────────────────────────

    @property
    def models_ready(self) -> dict[str, bool]:
        return self._models_ready.copy()

    @property
    def is_primary_ready(self) -> bool:
        return self._models_ready["cnn_bilstm"]
    
    def shutdown(self) -> None:
        """
        Shutdown the thread pool executor gracefully.
        Call this during system shutdown.
        """
        if self._executor:
            self._executor.shutdown(wait=True)
            log.info("Model inference thread pool shut down")

    # ── Model loaders ─────────────────────────────────────────────────────────

    def _configure_tensorflow(self) -> None:
        """Configure TensorFlow GPU and mixed precision settings."""
        try:
            import tensorflow as tf  # type: ignore[import-untyped]

            # Suppress TF startup warnings
            os.environ.setdefault("TF_CPP_MIN_LOG_LEVEL", "2")

            # GPU memory growth (prevents OOM)
            gpus = tf.config.list_physical_devices("GPU")
            if gpus and self._config.ai.gpu_enabled:
                for gpu in gpus:
                    tf.config.experimental.set_memory_growth(gpu, True)
                log.info("GPU configured", count=len(gpus))

                # Mixed precision (FP16)
                if self._config.ai.mixed_precision:
                    tf.keras.mixed_precision.set_global_policy("mixed_float16")
                    log.info("Mixed precision (FP16) enabled")
            else:
                log.info("Running on CPU (no GPU detected or GPU disabled)")

        except ImportError:
            log.warning("TensorFlow not installed")
        except Exception as exc:  # noqa: BLE001
            log.warning("TF configuration warning", error=str(exc))

    def _load_keras_model(self) -> None:
        """Load the CNN+BiLSTM+Attention model from model.h5."""
        try:
            import tensorflow as tf  # type: ignore[import-untyped]

            model_path = (
                self._config.project_root
                / "models"
                / "cnn_bilstm_attention"
                / "model.h5"
            )

            if not model_path.exists():
                log.warning(
                    "CNN+BiLSTM model not found. Run 'python scripts/export_model.py' first.",
                    path=str(model_path),
                )
                return

            log.info("Loading CNN+BiLSTM+Attention model", path=str(model_path))
            self._keras_model = tf.keras.models.load_model(str(model_path))

            # Warm up with dummy input
            dummy = np.zeros((1, 65, 1), dtype=np.float32)
            self._keras_model.predict(dummy, verbose=0)

            self._models_ready["cnn_bilstm"] = True
            total_params = self._keras_model.count_params()
            log.info(
                "CNN+BiLSTM model loaded",
                params=f"{total_params:,}",
                input_shape=(None, 65, 1),
                output_classes=8,
            )

        except Exception as exc:
            log.error("Failed to load CNN+BiLSTM model", error=str(exc))

    def _load_xgboost_model(self) -> None:
        """Load the XGBoost classifier from model.pkl."""
        try:
            import joblib

            model_path = (
                self._config.project_root / "models" / "xgboost" / "model.pkl"
            )

            if not model_path.exists():
                log.info("XGBoost model not found (optional)", path=str(model_path))
                return

            self._xgb_model = joblib.load(str(model_path))
            self._models_ready["xgboost"] = True
            log.info("XGBoost model loaded", path=str(model_path))

        except Exception as exc:
            log.error("Failed to load XGBoost model", error=str(exc))

    def _load_isolation_forest(self) -> None:
        """Load the Isolation Forest anomaly detector."""
        try:
            import joblib

            model_path = (
                self._config.project_root
                / "models"
                / "isolation_forest"
                / "model.pkl"
            )

            if not model_path.exists():
                # Create and save a default untrained model
                log.info(
                    "Isolation Forest model not found — creating new one",
                    path=str(model_path),
                )
                from sklearn.ensemble import IsolationForest  # type: ignore[import-untyped]

                isoforest = IsolationForest(
                    n_estimators=100,
                    contamination=0.1,
                    random_state=42,
                    n_jobs=-1,
                )
                # Train on zeros as placeholder (will be updated online)
                placeholder = np.zeros((100, 65), dtype=np.float32)
                isoforest.fit(placeholder)
                model_path.parent.mkdir(parents=True, exist_ok=True)
                joblib.dump(isoforest, str(model_path))
                self._isoforest_model = isoforest
            else:
                self._isoforest_model = joblib.load(str(model_path))

            self._models_ready["isolation_forest"] = True
            log.info("Isolation Forest loaded")

        except Exception as exc:
            log.error("Failed to load IsolationForest", error=str(exc))

    def _load_river_model(self) -> None:
        """Load or initialize the River online learning model."""
        try:
            import joblib

            model_path = (
                self._config.project_root / "models" / "river" / "online_model.pkl"
            )

            if model_path.exists():
                self._river_model = joblib.load(str(model_path))
                log.info("River online model loaded from checkpoint")
            else:
                # Initialize a fresh Hoeffding Tree
                try:
                    from river.tree import HoeffdingTreeClassifier  # type: ignore[import-untyped]

                    self._river_model = HoeffdingTreeClassifier(
                        grace_period=200,
                        delta=1e-7,
                        tau=0.05,
                    )
                    model_path.parent.mkdir(parents=True, exist_ok=True)
                    joblib.dump(self._river_model, str(model_path))
                    log.info("River online model initialized (fresh)")
                except ImportError:
                    log.warning("River not installed — online learning disabled")
                    return

            self._models_ready["river"] = True

        except Exception as exc:
            log.error("Failed to load River model", error=str(exc))
