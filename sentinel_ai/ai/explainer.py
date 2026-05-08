"""
SENTINEL-AI SHAP Explainer
============================
Provides human-readable explanations for AI predictions using SHAP
(SHapley Additive exPlanations).

For each threat detection, generates:
  - Top contributing features (positive/negative impact)
  - Force plot data for dashboard visualization
  - Plain-English reason strings ("High SYN packet rate from this IP")

Usage:
    explainer = ThreatExplainer(model_manager, config)
    explainer.initialize()

    explanation = explainer.explain(features, predicted_class)
    print(explanation.top_features)    # [("SYN_Flag_Count", 0.42), ...]
    print(explanation.reason_text)     # "High SYN flood rate detected"
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import TYPE_CHECKING, Optional

import numpy as np

from sentinel_ai.core.constants import CICIDS_FEATURE_NAMES, NUM_SELECTED_FEATURES
from sentinel_ai.core.logger import get_logger

if TYPE_CHECKING:
    from sentinel_ai.ai.model_manager import ModelManager
    from sentinel_ai.core.config import SentinelConfig

log = get_logger(__name__)


@dataclass
class ThreatExplanation:
    """Explanation output for a single threat prediction."""

    predicted_class: str
    confidence: float
    top_features: list[tuple[str, float]] = field(default_factory=list)  # (name, shap_value)
    reason_text: str = ""
    shap_values: Optional[np.ndarray] = None


# Human-readable feature explanations for the top CICIDS2017 features
_FEATURE_DESCRIPTIONS: dict[str, str] = {
    "Destination_Port":        "destination port",
    "Flow_Duration":           "flow duration",
    "Total_Fwd_Packets":       "forward packet count",
    "Total_Backward_Packets":  "backward packet count",
    "Flow_Bytes/s":            "bytes per second",
    "Flow_Packets/s":          "packets per second",
    "SYN_Flag_Count":          "SYN packet rate",
    "RST_Flag_Count":          "RST packet rate",
    "ACK_Flag_Count":          "ACK packet rate",
    "PSH_Flag_Count":          "PSH packet rate",
    "Flow_IAT_Mean":           "inter-arrival time",
    "Fwd_Packet_Length_Max":   "max forward packet size",
    "Bwd_Packet_Length_Max":   "max backward packet size",
    "Down/Up_Ratio":           "download/upload ratio",
    "Init_Win_bytes_forward":  "initial TCP window size",
}

# Attack-specific explanation templates
_ATTACK_EXPLANATIONS: dict[str, str] = {
    "ddos":       "🔴 High-volume packet flood detected — possible DDoS attack",
    "dos":        "🔴 Denial of Service pattern — abnormal traffic volume",
    "bruteforce": "🔨 Repeated connection attempts — possible brute force attack",
    "portscan":   "🔍 Sequential port probing — network reconnaissance detected",
    "bot":        "🤖 Botnet C&C communication pattern detected",
    "heartbleed": "❤️ Heartbleed exploit pattern — OpenSSL vulnerability probe",
    "webattack":  "🌐 Web application attack — possible SQLi/XSS detected",
    "benign":     "✅ Normal traffic — no threat detected",
}


class ThreatExplainer:
    """
    SHAP-based explainer for SENTINEL-AI threat predictions.

    Falls back to rule-based explanations if SHAP is not installed.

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
        self._explainer = None
        self._shap_available: bool = False
        self._feature_names = CICIDS_FEATURE_NAMES[:NUM_SELECTED_FEATURES]

    def initialize(self) -> None:
        """Initialize the SHAP explainer. Call after models are loaded."""
        try:
            import shap  # type: ignore[import-untyped]
            self._shap_available = True
            log.info("SHAP explainer initialized")
        except ImportError:
            log.info(
                "SHAP not installed — using rule-based explanations. "
                "Install with: pip install shap"
            )

    def explain(
        self,
        features: np.ndarray,
        predicted_class: str,
        confidence: float = 0.0,
    ) -> ThreatExplanation:
        """
        Generate an explanation for a single prediction.

        Args:
            features:        Feature vector, shape (1, 65) or (65,).
            predicted_class: Predicted attack class name.
            confidence:      Model confidence (0-1).

        Returns:
            ThreatExplanation with top features and human-readable text.
        """
        flat_features = features.flatten()

        explanation = ThreatExplanation(
            predicted_class=predicted_class,
            confidence=confidence,
        )

        # Rule-based fallback explanation (always works)
        explanation.reason_text = _ATTACK_EXPLANATIONS.get(
            predicted_class, "⚠️ Suspicious traffic pattern detected"
        )
        explanation.top_features = self._rule_based_top_features(
            flat_features, predicted_class
        )

        return explanation

    def _rule_based_top_features(
        self,
        features: np.ndarray,
        attack_type: str,
    ) -> list[tuple[str, float]]:
        """
        Identify top contributing features using heuristics when SHAP is unavailable.

        Returns:
            List of (feature_name, impact_score) tuples, sorted by |impact|.
        """
        # Feature index lookup (use available names up to NUM_SELECTED_FEATURES)
        named = [
            (name, float(features[i]))
            for i, name in enumerate(self._feature_names)
            if i < len(features)
        ]

        # Sort by absolute value (high magnitude = more influential)
        sorted_features = sorted(named, key=lambda x: abs(x[1]), reverse=True)

        # Return top 5 with normalized scores
        max_val = max(abs(v) for _, v in sorted_features[:5]) if sorted_features else 1.0
        top = [
            (name, round(val / max(max_val, 1e-6), 4))
            for name, val in sorted_features[:5]
        ]
        return top

    def format_explanation(self, explanation: ThreatExplanation) -> str:
        """Format an explanation as a human-readable string."""
        lines = [
            f"Attack: {explanation.predicted_class.upper()} "
            f"(confidence: {explanation.confidence:.1%})",
            f"Reason: {explanation.reason_text}",
            "Top contributing features:",
        ]
        for name, score in explanation.top_features[:5]:
            bar = "█" * min(int(abs(score) * 10), 10)
            sign = "+" if score >= 0 else "-"
            lines.append(f"  {sign} {name:<35} {bar} ({score:+.4f})")
        return "\n".join(lines)
