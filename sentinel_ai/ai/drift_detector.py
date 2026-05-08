"""
SENTINEL-AI Drift Detector
============================
Detects concept drift in the incoming feature stream using the
ADWIN (Adaptive Windowing) algorithm via River.

Concept drift = the statistical distribution of live traffic features
has shifted significantly from the training distribution.

When drift is detected:
  1. A DRIFT_DETECTED event is published to the event bus
  2. The dashboard alerts the operator
  3. The River online model is given a higher weight temporarily

Usage:
    detector = DriftDetector(config, event_bus)
    await detector.update(feature_vector, predicted_class)
    is_drifting = detector.is_drifting
"""

from __future__ import annotations

import time
from collections import deque
from typing import TYPE_CHECKING, Optional

import numpy as np

from sentinel_ai.core.events import EventType, SentinelEvent
from sentinel_ai.core.logger import get_logger

if TYPE_CHECKING:
    from sentinel_ai.core.config import SentinelConfig
    from sentinel_ai.core.events import EventBus

log = get_logger(__name__)


class DriftDetector:
    """
    Monitors feature distributions for concept drift using ADWIN + page-hinkley.

    Maintains a sliding window of feature means and checks for significant
    distribution shift using the Page-Hinkley test (simple, lightweight,
    no additional dependencies beyond numpy).

    Args:
        config:     Loaded SentinelConfig.
        event_bus:  System event bus for DRIFT_DETECTED events.
    """

    def __init__(
        self,
        config: "SentinelConfig",
        event_bus: "EventBus",
    ) -> None:
        self._config = config
        self._event_bus = event_bus
        self._window_size = config.ai.drift_window_size
        self._threshold = config.ai.drift_threshold
        self._enabled = config.ai.drift_detection_enabled

        # Rolling window of scalar drift indicator (mean of feature magnitudes)
        self._window: deque[float] = deque(maxlen=self._window_size)

        # Reference statistics (from first N samples)
        self._reference_mean: Optional[float] = None
        self._reference_std: Optional[float] = None
        self._is_calibrated: bool = False
        self._calibration_size = min(500, self._window_size)

        # Page-Hinkley state
        self._ph_sum: float = 0.0
        self._ph_min: float = 0.0
        self._ph_sensitivity: float = 0.005  # delta (sensitivity to change)

        # Drift state
        self._is_drifting: bool = False
        self._drift_count: int = 0
        self._last_drift_time: Optional[float] = None

        # River ADWIN (optional, more accurate)
        self._adwin = None
        self._try_load_adwin()

    def _try_load_adwin(self) -> None:
        """Try to load River's ADWIN detector for more accurate drift detection."""
        try:
            from river.drift import ADWIN  # type: ignore[import-untyped]
            self._adwin = ADWIN()
            log.debug("River ADWIN drift detector loaded")
        except ImportError:
            log.debug("River not available — using Page-Hinkley drift detection")

    async def update(self, features: np.ndarray, prediction: str) -> bool:
        """
        Update the drift detector with a new feature vector.

        Args:
            features:   Feature vector (1D array of shape (65,)).
            prediction: Predicted class for this flow.

        Returns:
            True if drift was just detected, False otherwise.
        """
        if not self._enabled:
            return False

        # Reduce features to a scalar drift indicator
        # (L2 norm of the feature vector — compact representation)
        indicator = float(np.linalg.norm(features.flatten()))
        self._window.append(indicator)

        # Calibrate reference statistics
        if not self._is_calibrated:
            if len(self._window) >= self._calibration_size:
                self._calibrate()
            return False

        # Detect drift
        was_drifting = self._is_drifting
        drift_detected = self._detect(indicator)

        if drift_detected and not was_drifting:
            self._drift_count += 1
            self._last_drift_time = time.time()
            self._is_drifting = True

            log.warning(
                "⚠️ Concept drift detected",
                drift_count=self._drift_count,
                indicator=round(indicator, 4),
                reference_mean=round(self._reference_mean or 0, 4),
            )

            await self._event_bus.publish(
                SentinelEvent(
                    type=EventType.DRIFT_DETECTED,
                    payload={
                        "drift_count": self._drift_count,
                        "indicator": indicator,
                        "reference_mean": self._reference_mean,
                        "timestamp": self._last_drift_time,
                    },
                    source="drift_detector",
                )
            )
            return True

        # Auto-recover after drift window passes
        if self._is_drifting and self._last_drift_time:
            if time.time() - self._last_drift_time > 300:  # 5 min recovery
                self._is_drifting = False
                self._ph_sum = 0.0
                self._ph_min = 0.0
                log.info("Drift recovered — resetting detector")

        return False

    def _calibrate(self) -> None:
        """Set reference statistics from the first calibration_size samples."""
        data = list(self._window)
        self._reference_mean = float(np.mean(data))
        self._reference_std = max(float(np.std(data)), 1e-6)
        self._is_calibrated = True
        log.info(
            "Drift detector calibrated",
            mean=round(self._reference_mean, 4),
            std=round(self._reference_std, 4),
        )

    def _detect(self, indicator: float) -> bool:
        """
        Page-Hinkley test for upward drift.
        Returns True if drift is detected.
        """
        if self._reference_mean is None:
            return False

        # Normalized deviation from reference
        normalized = (indicator - self._reference_mean) / self._reference_std

        # Page-Hinkley update
        self._ph_sum += normalized - self._ph_sensitivity
        self._ph_min = min(self._ph_min, self._ph_sum)

        # Also update ADWIN if available
        if self._adwin is not None:
            try:
                self._adwin.update(abs(normalized))
                if self._adwin.drift_detected:
                    return True
            except Exception:  # noqa: BLE001
                pass

        # PH test: drift if current sum is significantly above minimum
        drift = (self._ph_sum - self._ph_min) > self._threshold
        return drift

    @property
    def is_drifting(self) -> bool:
        """True if concept drift is currently detected."""
        return self._is_drifting

    @property
    def is_calibrated(self) -> bool:
        """True if the reference distribution is established."""
        return self._is_calibrated

    @property
    def drift_count(self) -> int:
        """Total number of drift events detected since startup."""
        return self._drift_count

    def reset(self) -> None:
        """Manually reset the drift detector and recalibrate."""
        self._window.clear()
        self._is_calibrated = False
        self._is_drifting = False
        self._ph_sum = 0.0
        self._ph_min = 0.0
        self._reference_mean = None
        self._reference_std = None
        log.info("Drift detector reset")
