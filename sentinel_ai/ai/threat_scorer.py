"""
SENTINEL-AI Threat Scorer
===========================
Computes a composite threat score (0–10) from a PredictionResult.

Scoring formula:
  score = base_score(attack_type)
        × confidence_weight
        × anomaly_bonus
        × frequency_multiplier(src_ip)

  Where:
    - base_score: per-class score from constants.py (0–10)
    - confidence_weight: linear scaling by model confidence
    - anomaly_bonus: boosts score when IsoForest agrees
    - frequency_multiplier: increases for repeat offenders

Usage:
    scorer = ThreatScorer(config)
    score = scorer.compute(prediction_result)
"""

from __future__ import annotations

import time
from collections import defaultdict, deque
from typing import TYPE_CHECKING

from sentinel_ai.core.constants import ATTACK_SEVERITY, BASE_THREAT_SCORES
from sentinel_ai.core.logger import get_logger

if TYPE_CHECKING:
    from sentinel_ai.ai.ensemble_predictor import PredictionResult
    from sentinel_ai.core.config import SentinelConfig

log = get_logger(__name__)


class ThreatScorer:
    """
    Computes composite threat scores and tracks per-IP threat history.

    Args:
        config: Loaded SentinelConfig.
    """

    def __init__(self, config: "SentinelConfig") -> None:
        self._config = config
        # Per-IP threat history: {ip: deque of (timestamp, score)}
        self._ip_history: defaultdict[str, deque] = defaultdict(
            lambda: deque(maxlen=100)
        )

    def compute(self, result: "PredictionResult") -> float:
        """
        Compute a 0–10 threat score for a prediction result.

        Args:
            result: PredictionResult from EnsemblePredictor.

        Returns:
            Float in [0.0, 10.0] where 0 = benign and 10 = critical threat.
        """
        attack_type = result.predicted_class

        # Base score from attack class
        base = BASE_THREAT_SCORES.get(attack_type, 5.0)

        if attack_type == "benign":
            return 0.0

        # Confidence weighting (higher confidence → higher score)
        # At 100% confidence → full base score; at threshold → ~70% of base
        confidence_weight = result.confidence ** 0.5   # Square root for smoother curve
        score = base * confidence_weight

        # Anomaly bonus: if IsoForest also flags it, boost by up to 10%
        if result.anomaly_score > 0.5:
            anomaly_bonus = 1.0 + (result.anomaly_score - 0.5) * 0.2
            score *= anomaly_bonus

        # Frequency multiplier: repeat offenders get higher scores
        freq_mult = self._frequency_multiplier(result.src_ip)
        score *= freq_mult

        # Clamp to [0, 10]
        score = max(0.0, min(10.0, score))

        # Record this event
        self._ip_history[result.src_ip].append((time.time(), score))

        log.debug(
            "Threat score computed",
            attack=attack_type,
            base=base,
            confidence=f"{result.confidence:.2%}",
            anomaly=f"{result.anomaly_score:.2f}",
            freq_mult=f"{freq_mult:.2f}",
            final_score=f"{score:.2f}",
        )

        return score

    def get_severity(self, score: float) -> str:
        """Map a threat score to a severity label."""
        thresholds = self._config.defense.thresholds
        if score >= thresholds.critical:
            return "CRITICAL"
        if score >= thresholds.high:
            return "HIGH"
        if score >= thresholds.medium:
            return "MEDIUM"
        if score >= thresholds.low:
            return "LOW"
        return "INFO"

    def get_ip_threat_level(self, ip: str, window_seconds: int = 300) -> float:
        """
        Return the average threat score for an IP over the last N seconds.

        Args:
            ip:             IP address to query.
            window_seconds: Time window to consider.

        Returns:
            Average threat score (0–10) or 0.0 if no history.
        """
        history = self._ip_history.get(ip, deque())
        cutoff = time.time() - window_seconds
        recent_scores = [s for ts, s in history if ts >= cutoff]
        return sum(recent_scores) / len(recent_scores) if recent_scores else 0.0

    def _frequency_multiplier(self, ip: str) -> float:
        """
        Return a multiplier based on how often this IP has triggered alerts.

        More recent alerts → higher multiplier (up to 1.5x).
        """
        history = self._ip_history.get(ip, deque())
        if not history:
            return 1.0

        # Count events in last 60 seconds
        recent = sum(1 for ts, _ in history if time.time() - ts <= 60)

        if recent == 0:
            return 1.0
        elif recent < 3:
            return 1.1
        elif recent < 10:
            return 1.25
        else:
            return 1.5
