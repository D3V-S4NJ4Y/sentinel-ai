"""
SENTINEL-AI Configuration Management
=====================================
Pydantic v2-based hierarchical configuration system.

Loads config from (in priority order):
  1. Environment variables  (SENTINEL_* prefix)
  2. .env file              (.env in project root)
  3. YAML config files      (config/default.yaml + optional overrides)
  4. Built-in defaults      (Pydantic field defaults)

Usage:
    from sentinel_ai.core.config import load_config

    config = load_config()
    print(config.system.name)          # "SENTINEL-AI"
    print(config.capture.interface)    # "auto"
    print(config.ai.primary_model)     # "cnn_bilstm_attention"
"""

from __future__ import annotations

import os
from functools import lru_cache
from pathlib import Path
from typing import Any, Optional

import yaml
from pydantic import BaseModel, Field, field_validator, model_validator
from pydantic_settings import BaseSettings, SettingsConfigDict

from sentinel_ai.core.exceptions import ConfigFileNotFoundError, ConfigValidationError

# ─────────────────────────────────────────────────────────────────────────────
# Sub-configuration models
# ─────────────────────────────────────────────────────────────────────────────


class SystemConfig(BaseModel):
    """Top-level system identification and environment settings."""

    name: str = "SENTINEL-AI"
    version: str = "1.0.0"
    environment: str = Field(
        default="production",
        pattern="^(production|development|testing)$",
    )
    debug: bool = False


class CaptureConfig(BaseModel):
    """Network packet capture configuration."""

    interface: str = "auto"
    bpf_filter: str = "ip"
    packet_timeout: float = Field(default=1.0, gt=0)
    flow_timeout: int = Field(default=120, gt=0)           # seconds
    flow_max_duration: int = Field(default=600, gt=0)      # seconds
    max_packets_per_flow: int = Field(default=1000, gt=0)
    queue_size: int = Field(default=10000, gt=0)           # bounded queue
    batch_size: int = Field(default=64, gt=0)
    enable_pcap_write: bool = False
    pcap_output_dir: str = "logs/pcap"


class EnsembleWeights(BaseModel):
    """Ensemble voting weights — must sum to 1.0."""

    cnn_bilstm: float = Field(default=0.60, ge=0.0, le=1.0)
    xgboost: float = Field(default=0.30, ge=0.0, le=1.0)
    isolation_forest: float = Field(default=0.10, ge=0.0, le=1.0)

    @model_validator(mode="after")
    def weights_must_sum_to_one(self) -> "EnsembleWeights":
        total = self.cnn_bilstm + self.xgboost + self.isolation_forest
        if abs(total - 1.0) > 1e-6:
            raise ValueError(
                f"Ensemble weights must sum to 1.0, got {total:.4f}"
            )
        return self


class AIConfig(BaseModel):
    """AI/ML inference pipeline configuration."""

    primary_model: str = "cnn_bilstm_attention"
    secondary_model: str = "xgboost"
    anomaly_model: str = "isolation_forest"
    online_model: str = "river"

    # Confidence thresholds
    primary_confidence_threshold: float = Field(default=0.70, ge=0.0, le=1.0)
    ensemble_confidence_threshold: float = Field(default=0.65, ge=0.0, le=1.0)
    anomaly_threshold: float = Field(default=0.5, ge=0.0, le=1.0)

    # Ensemble
    ensemble_weights: EnsembleWeights = Field(default_factory=EnsembleWeights)

    # Online learning
    online_learning_enabled: bool = True
    online_update_interval: int = Field(default=1000, gt=0)
    online_checkpoint_interval: int = Field(default=5000, gt=0)

    # Hardware
    gpu_enabled: bool = True
    mixed_precision: bool = True

    # Drift detection
    drift_detection_enabled: bool = True
    drift_window_size: int = Field(default=1000, gt=0)
    drift_threshold: float = Field(default=0.05, gt=0.0)


class ThreatThresholds(BaseModel):
    """Threat severity level thresholds (0-10 scale)."""

    critical: float = Field(default=9.0, ge=0.0, le=10.0)
    high: float = Field(default=7.0, ge=0.0, le=10.0)
    medium: float = Field(default=5.0, ge=0.0, le=10.0)
    low: float = Field(default=3.0, ge=0.0, le=10.0)


class DefenseConfig(BaseModel):
    """Defense engine configuration."""

    mode: str = Field(default="observe", pattern="^(observe|active)$")
    auto_block_enabled: bool = False
    block_duration: int = Field(default=3600, gt=0)
    whitelist: list[str] = Field(
        default=["127.0.0.1", "::1", "192.168.1.1"]
    )
    thresholds: ThreatThresholds = Field(default_factory=ThreatThresholds)
    rate_limit_enabled: bool = True
    rate_limit_per_ip: int = Field(default=1000, gt=0)
    rate_limit_window: int = Field(default=10, gt=0)


class DashboardConfig(BaseModel):
    """TUI dashboard display configuration."""

    refresh_rate: float = Field(default=1.0, gt=0.0)
    max_log_lines: int = Field(default=500, gt=0)
    max_threat_history: int = Field(default=100, gt=0)
    max_packet_display: int = Field(default=50, gt=0)
    enable_demo_mode: bool = False


class StorageConfig(BaseModel):
    """Database and persistence configuration."""

    database_path: str = "logs/sentinel.db"
    max_incident_history: int = Field(default=100000, gt=0)


class RedisConfig(BaseModel):
    """Redis cache / pub-sub configuration."""

    enabled: bool = False
    host: str = "localhost"
    port: int = Field(default=6379, ge=1, le=65535)
    db: int = Field(default=0, ge=0, le=15)
    password: Optional[str] = None
    max_connections: int = Field(default=10, gt=0)


class PathsConfig(BaseModel):
    """Filesystem paths for models, artifacts, and logs."""

    artifacts_dir: str = "artifacts"
    models_dir: str = "models"
    logs_dir: str = "logs"
    reports_dir: str = "logs/reports"


# ─────────────────────────────────────────────────────────────────────────────
# Root configuration model
# ─────────────────────────────────────────────────────────────────────────────


class SentinelConfig(BaseModel):
    """
    Root configuration object for SENTINEL-AI.

    All sub-configurations are nested and validated via Pydantic v2.
    """

    system: SystemConfig = Field(default_factory=SystemConfig)
    capture: CaptureConfig = Field(default_factory=CaptureConfig)
    ai: AIConfig = Field(default_factory=AIConfig)
    defense: DefenseConfig = Field(default_factory=DefenseConfig)
    dashboard: DashboardConfig = Field(default_factory=DashboardConfig)
    storage: StorageConfig = Field(default_factory=StorageConfig)
    redis: RedisConfig = Field(default_factory=RedisConfig)
    paths: PathsConfig = Field(default_factory=PathsConfig)

    # Runtime state (not from config files)
    live_defense: bool = False       # Set by --live-defense CLI flag
    demo_mode: bool = False          # Set by --demo-mode CLI flag
    project_root: Path = Field(default_factory=Path.cwd)

    model_config = {"arbitrary_types_allowed": True}

    def enable_live_defense(self) -> None:
        """Activate real IP blocking and firewall automation."""
        self.live_defense = True
        self.defense.mode = "active"
        self.defense.auto_block_enabled = True

    def get_model_path(self, model_name: str) -> Path:
        """Return the absolute path to a model file."""
        return self.project_root / self.paths.models_dir / model_name

    def get_artifact_path(self, artifact_name: str) -> Path:
        """Return the absolute path to a preprocessing artifact."""
        return self.project_root / self.paths.artifacts_dir / artifact_name


# ─────────────────────────────────────────────────────────────────────────────
# Config loader
# ─────────────────────────────────────────────────────────────────────────────


def _load_yaml(path: Path) -> dict[str, Any]:
    """Load a YAML file and return its contents as a dict."""
    if not path.exists():
        raise ConfigFileNotFoundError(str(path))
    with path.open("r", encoding="utf-8") as fh:
        data = yaml.safe_load(fh)
    return data or {}


def _merge_dicts(base: dict, override: dict) -> dict:
    """Deep-merge two dicts. Values in `override` take precedence."""
    result = base.copy()
    for key, value in override.items():
        if key in result and isinstance(result[key], dict) and isinstance(value, dict):
            result[key] = _merge_dicts(result[key], value)
        else:
            result[key] = value
    return result


def _apply_env_overrides(config_dict: dict[str, Any]) -> dict[str, Any]:
    """
    Apply SENTINEL_* environment variable overrides to the config dict.

    Supports dot-notation mapping:
      SENTINEL_CAPTURE_INTERFACE=eth0  →  config["capture"]["interface"] = "eth0"
      SENTINEL_AI_GPU_ENABLED=false   →  config["ai"]["gpu_enabled"] = False
    """
    prefix = "SENTINEL_"
    for key, value in os.environ.items():
        if not key.startswith(prefix):
            continue
        # Strip prefix and split on underscores to build nested key path
        parts = key[len(prefix):].lower().split("_")
        if len(parts) < 2:
            continue

        # Navigate / create nested dict
        d = config_dict
        for part in parts[:-1]:
            d = d.setdefault(part, {})

        # Type coercion for booleans
        if value.lower() in ("true", "1", "yes"):
            d[parts[-1]] = True
        elif value.lower() in ("false", "0", "no"):
            d[parts[-1]] = False
        else:
            d[parts[-1]] = value

    return config_dict


@lru_cache(maxsize=1)
def load_config(
    config_path: Optional[str] = None,
    project_root: Optional[str] = None,
) -> SentinelConfig:
    """
    Load, merge, and validate the SENTINEL-AI configuration.

    Args:
        config_path:   Path to an optional YAML override file.
        project_root:  Absolute path to the sentinel-ai project root.
                       Defaults to the current working directory.

    Returns:
        A validated SentinelConfig instance.

    Raises:
        ConfigFileNotFoundError: If a required YAML file is missing.
        ConfigValidationError:   If a config value is invalid.
    """
    # Load .env file if present
    from dotenv import load_dotenv
    load_dotenv(verbose=False)

    # Determine project root
    root = Path(project_root) if project_root else Path.cwd()

    # Load base config
    default_yaml = root / "config" / "default.yaml"
    config_dict: dict[str, Any] = {}
    if default_yaml.exists():
        config_dict = _load_yaml(default_yaml)

    # Load optional override YAML
    if config_path:
        override_path = Path(config_path)
        override_dict = _load_yaml(override_path)
        config_dict = _merge_dicts(config_dict, override_dict)

    # Apply environment variable overrides
    config_dict = _apply_env_overrides(config_dict)

    # Build and validate the Pydantic model
    try:
        cfg = SentinelConfig(**config_dict, project_root=root)
    except Exception as exc:
        raise ConfigValidationError(
            field="<multiple>",
            value="<see context>",
            reason=str(exc),
        ) from exc

    # Ensure required directories exist
    for dir_attr in ["logs_dir", "reports_dir", "artifacts_dir"]:
        dir_path = root / getattr(cfg.paths, dir_attr)
        dir_path.mkdir(parents=True, exist_ok=True)

    return cfg


def reload_config(
    config_path: Optional[str] = None,
    project_root: Optional[str] = None,
) -> SentinelConfig:
    """
    Force a reload of the config (bypasses lru_cache).
    Useful for hot-reloading in development mode.
    """
    load_config.cache_clear()
    return load_config(config_path=config_path, project_root=project_root)
