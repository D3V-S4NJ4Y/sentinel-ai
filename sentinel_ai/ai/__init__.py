"""
SENTINEL-AI AI Module
=======================
Inference engines for CNN+BiLSTM+Attention (TF/Keras),
XGBoost, Isolation Forest, River online learning,
ensemble prediction, threat scoring, and drift detection.
"""

from sentinel_ai.ai.model_manager import ModelManager
from sentinel_ai.ai.ensemble_predictor import EnsemblePredictor, PredictionResult
from sentinel_ai.ai.threat_scorer import ThreatScorer

__all__ = [
    "ModelManager",
    "EnsemblePredictor",
    "PredictionResult",
    "ThreatScorer",
]
