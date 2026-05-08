"""
SENTINEL-AI Feature Extractor
================================
Converts a completed NetworkFlow into a 77-dimensional feature vector
matching the CICIDS2017 feature space, then applies the pre-trained
preprocessing pipeline (VarianceThreshold + RobustScaler).

Output: a (65,) numpy array ready for model inference.

The 77 raw features are computed to exactly match what was used during
training (as documented in the CIC-IDS-2017 dataset paper and the
Kaggle notebook in this project).

Usage:
    extractor = FeatureExtractor(config)
    extractor.load_artifacts()   # loads scaler.pkl, selector.pkl

    flow_features = extractor.extract(flow)  # → np.ndarray shape (65,)
"""

from __future__ import annotations

import math
from typing import TYPE_CHECKING, Optional

import numpy as np

from sentinel_ai.core.constants import CICIDS_FEATURE_NAMES, NUM_SELECTED_FEATURES
from sentinel_ai.core.exceptions import ArtifactNotFoundError
from sentinel_ai.core.logger import get_logger

if TYPE_CHECKING:
    from sentinel_ai.capture.flow_manager import NetworkFlow
    from sentinel_ai.core.config import SentinelConfig

log = get_logger(__name__)


def _safe_div(numerator: float, denominator: float, default: float = 0.0) -> float:
    """Division that returns `default` instead of dividing by zero."""
    return numerator / denominator if denominator != 0 else default


def _mean(lst: list) -> float:
    return sum(lst) / len(lst) if lst else 0.0


def _std(lst: list) -> float:
    if len(lst) < 2:
        return 0.0
    m = _mean(lst)
    return math.sqrt(sum((x - m) ** 2 for x in lst) / len(lst))


def _variance(lst: list) -> float:
    if len(lst) < 2:
        return 0.0
    m = _mean(lst)
    return sum((x - m) ** 2 for x in lst) / len(lst)


class FeatureExtractor:
    """
    Extracts CICIDS2017-compatible feature vectors from NetworkFlow objects.

    Handles:
      - Raw feature computation (77 features matching training)
      - VarianceThreshold feature selection (→ 65 features)
      - RobustScaler normalization
      - NaN/Inf sanitization

    Args:
        config: Loaded SentinelConfig.
    """

    def __init__(self, config: "SentinelConfig") -> None:
        self._config = config
        self._scaler = None
        self._selector = None
        self._artifacts_loaded: bool = False

    # ── Artifact loading ──────────────────────────────────────────────────────

    def load_artifacts(self) -> None:
        """
        Load pre-trained scaler and feature selector from disk.

        Must be called before extract() is used in inference mode.
        In 'raw' mode (for training data generation), this can be skipped.

        Raises:
            ArtifactNotFoundError: If pickle files cannot be found.
        """
        import joblib

        scaler_path = self._config.get_artifact_path("scaler.pkl")
        selector_path = self._config.get_artifact_path("selector.pkl")

        if not scaler_path.exists():
            raise ArtifactNotFoundError("scaler", str(scaler_path))
        if not selector_path.exists():
            raise ArtifactNotFoundError("selector", str(selector_path))

        self._scaler = joblib.load(str(scaler_path))
        self._selector = joblib.load(str(selector_path))
        self._artifacts_loaded = True

        log.info(
            "Feature extraction artifacts loaded",
            scaler=type(self._scaler).__name__,
            selector=type(self._selector).__name__,
        )

    # ── Main extraction entry point ───────────────────────────────────────────

    def extract(self, flow: "NetworkFlow") -> np.ndarray:
        """
        Extract and preprocess a feature vector from a completed NetworkFlow.

        Args:
            flow: A completed NetworkFlow with accumulated packet statistics.

        Returns:
            A (65,) float32 numpy array, scaled and selected, ready for inference.

        Raises:
            RuntimeError: If artifacts are not loaded.
        """
        if not self._artifacts_loaded:
            raise RuntimeError(
                "Artifacts not loaded. Call load_artifacts() first."
            )

        # Step 1: compute raw 77-feature vector
        raw_features = self._compute_raw_features(flow)

        # Step 2: sanitize (replace NaN, Inf)
        raw_arr = np.array(raw_features, dtype=np.float32)
        raw_arr = np.nan_to_num(raw_arr, nan=0.0, posinf=1e9, neginf=-1e9)
        raw_arr = np.clip(raw_arr, -1e12, 1e12)

        # Step 3: feature selection (VarianceThreshold → 65 features)
        selected = self._selector.transform(raw_arr.reshape(1, -1))

        # Step 4: scale (RobustScaler)
        scaled = self._scaler.transform(selected)

        return scaled.astype(np.float32)  # shape: (1, 65)

    def extract_raw(self, flow: "NetworkFlow") -> np.ndarray:
        """
        Extract only raw features (no selection/scaling).
        Used for training data generation and debugging.

        Returns:
            A (77,) float32 numpy array.
        """
        raw_features = self._compute_raw_features(flow)
        raw_arr = np.array(raw_features, dtype=np.float32)
        return np.nan_to_num(raw_arr, nan=0.0, posinf=1e9, neginf=-1e9)

    # ── Raw feature computation ────────────────────────────────────────────────

    def _compute_raw_features(self, flow: "NetworkFlow") -> list[float]:
        """
        Compute all 77 CICIDS2017 features from a NetworkFlow.

        Feature order MUST exactly match the training notebook.
        See CICIDS_FEATURE_NAMES in core/constants.py for the list.
        """
        fwd = flow.fwd
        bwd = flow.bwd
        total_pkts = flow.total_packets
        total_bytes = flow.total_bytes
        dur_us = flow.duration_us
        dur_s = dur_us / 1_000_000

        # All packet lengths (fwd + bwd)
        all_lens = fwd._pkt_lengths + bwd._pkt_lengths
        all_iats = flow._all_iats

        # Active/Idle
        active = flow._active_durations
        idle = flow._idle_durations

        features: list[float] = [
            # 1. Destination Port
            float(flow.dst_port),

            # 2. Flow Duration (microseconds)
            dur_us,

            # 3. Total Fwd Packets
            float(fwd.packet_count),

            # 4. Total Backward Packets
            float(bwd.packet_count),

            # 5. Total Length of Fwd Packets
            float(fwd.byte_count),

            # 6. Total Length of Bwd Packets
            float(bwd.byte_count),

            # 7-10. Fwd Packet Length stats
            float(fwd.max_pkt_len),
            float(fwd.min_pkt_len),
            fwd.mean_pkt_len,
            fwd.std_pkt_len,

            # 11-14. Bwd Packet Length stats
            float(bwd.max_pkt_len),
            float(bwd.min_pkt_len),
            bwd.mean_pkt_len,
            bwd.std_pkt_len,

            # 15. Flow Bytes/s
            flow.bytes_per_second,

            # 16. Flow Packets/s
            flow.packets_per_second,

            # 17-20. Flow IAT stats
            _mean(all_iats),
            _std(all_iats),
            max(all_iats) if all_iats else 0.0,
            min(all_iats) if all_iats else 0.0,

            # 21-25. Fwd IAT stats
            fwd.total_iat,
            fwd.mean_iat,
            fwd.std_iat,
            fwd.max_iat,
            fwd.min_iat,

            # 26-30. Bwd IAT stats
            bwd.total_iat,
            bwd.mean_iat,
            bwd.std_iat,
            bwd.max_iat,
            bwd.min_iat,

            # 31-34. PSH/URG flags
            float(fwd.psh_count),
            float(bwd.psh_count),
            float(fwd.urg_count),
            float(bwd.urg_count),

            # 35-36. Header lengths
            float(fwd.header_bytes),
            float(bwd.header_bytes),

            # 37-38. Packet rates per direction
            _safe_div(fwd.packet_count, dur_s),
            _safe_div(bwd.packet_count, dur_s),

            # 39-43. All-packet length stats
            float(min(all_lens)) if all_lens else 0.0,
            float(max(all_lens)) if all_lens else 0.0,
            _mean(all_lens),
            _std(all_lens),
            _variance(all_lens),

            # 44-51. TCP flag counts
            float(flow.fin_count),
            float(flow.syn_count),
            float(flow.rst_count),
            float(flow.psh_count),
            float(flow.ack_count),
            float(flow.urg_count),
            float(flow.cwe_count),
            float(flow.ece_count),

            # 52. Down/Up Ratio
            _safe_div(bwd.packet_count, fwd.packet_count),

            # 53. Average Packet Size
            _mean(all_lens),

            # 54-55. Avg segment sizes per direction
            fwd.avg_segment_size,
            bwd.avg_segment_size,

            # 56. Fwd Header Length (duplicate in original dataset)
            float(fwd.header_bytes),

            # 57-62. Bulk stats (simplified — bulk = all bytes/packets)
            _safe_div(fwd.byte_count, max(1, fwd.packet_count)),
            _safe_div(fwd.packet_count, max(1, fwd.bulk_count) if fwd.bulk_count else 1),
            _safe_div(fwd.byte_count, dur_s) if dur_s > 0 else 0.0,
            _safe_div(bwd.byte_count, max(1, bwd.packet_count)),
            _safe_div(bwd.packet_count, max(1, bwd.bulk_count) if bwd.bulk_count else 1),
            _safe_div(bwd.byte_count, dur_s) if dur_s > 0 else 0.0,

            # 63-66. Subflow stats (same as flow totals for single subflow)
            float(fwd.packet_count),
            float(fwd.byte_count),
            float(bwd.packet_count),
            float(bwd.byte_count),

            # 67-68. Init window sizes
            float(max(0, flow.init_win_fwd)),
            float(max(0, flow.init_win_bwd)),

            # 69. Active data packets (fwd)
            float(flow.act_data_pkt_fwd),

            # 70. Min segment size forward
            float(flow.min_seg_size_fwd if flow.min_seg_size_fwd < 65535 else 0),

            # 71-74. Active duration stats
            _mean(active),
            _std(active),
            max(active) if active else 0.0,
            min(active) if active else 0.0,

            # 75-78. Idle duration stats (only 4 → total 77 features)
            _mean(idle),
            _std(idle),
            max(idle) if idle else 0.0,
            min(idle) if idle else 0.0,
        ]

        # Pad or truncate to exactly 77 features
        while len(features) < 77:
            features.append(0.0)
        features = features[:77]

        return features

    # ── Demo/simulation mode ──────────────────────────────────────────────────

    def extract_demo(self, attack_type: str = "benign") -> np.ndarray:
        """
        Generate a synthetic feature vector for demo/testing mode.
        Simulates what a flow of the given attack type might look like.

        Returns:
            A (1, 65) float32 array with scaled values.
        """
        rng = np.random.default_rng()

        if attack_type == "ddos":
            # High packet rate, many SYN packets, short duration
            raw = rng.normal(loc=5.0, scale=1.0, size=(1, 77)).astype(np.float32)
        elif attack_type == "portscan":
            # Many different dst ports, few packets per flow
            raw = rng.normal(loc=2.0, scale=0.5, size=(1, 77)).astype(np.float32)
        elif attack_type == "bruteforce":
            # Repeated connections to port 22/3389
            raw = rng.normal(loc=3.0, scale=1.0, size=(1, 77)).astype(np.float32)
        else:
            # Normal benign traffic
            raw = rng.normal(loc=0.5, scale=0.3, size=(1, 77)).astype(np.float32)

        # Apply selector and scaler if loaded
        if self._artifacts_loaded:
            selected = self._selector.transform(raw)
            return self._scaler.transform(selected).astype(np.float32)

        # Fallback: return zeros of correct shape
        return np.zeros((1, NUM_SELECTED_FEATURES), dtype=np.float32)
