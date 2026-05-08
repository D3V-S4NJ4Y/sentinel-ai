"""
SENTINEL-AI API — Pydantic Schemas
=====================================
All request/response models for the REST API.
Strict validation via Pydantic v2.
"""

from __future__ import annotations

import time
from typing import Any, Optional
from pydantic import BaseModel, Field, field_validator
import ipaddress


# ── System ────────────────────────────────────────────────────────────────────

class SystemStatus(BaseModel):
    """Overall system health response."""
    name: str = "SENTINEL-AI"
    version: str
    uptime_seconds: float
    mode: str                             # "observe" | "active"
    demo_mode: bool
    packets_total: int
    flows_total: int
    threats_total: int
    blocked_ips: int
    models_ready: dict[str, bool]
    drift_detected: bool
    river_updates: int
    cpu_percent: float
    ram_percent: float
    timestamp: float = Field(default_factory=time.time)


class ModelStatus(BaseModel):
    """AI model readiness and performance metrics."""
    cnn_bilstm: bool
    xgboost: bool
    isolation_forest: bool
    river: bool
    last_inference_ms: float
    avg_inference_ms: float
    total_predictions: int
    drift_detected: bool
    drift_count: int
    river_update_count: int


# ── Incidents ─────────────────────────────────────────────────────────────────

class IncidentResponse(BaseModel):
    """Single threat incident."""
    id: Optional[int] = None
    flow_id: str = ""
    src_ip: str
    dst_ip: str = ""
    attack_type: str
    confidence: float
    threat_score: float
    severity: str
    is_blocked: bool
    dry_run: bool
    cnn_class: str = ""
    xgb_class: str = ""
    anomaly_score: float = 0.0
    inference_ms: float = 0.0
    created_at: float


class IncidentListResponse(BaseModel):
    """Paginated list of incidents."""
    total: int
    page: int
    page_size: int
    items: list[IncidentResponse]


class IncidentFilter(BaseModel):
    """Query filter for incident list."""
    attack_type: Optional[str] = None
    min_score: float = 0.0
    max_score: float = 10.0
    severity: Optional[str] = None
    src_ip: Optional[str] = None
    since_hours: int = Field(default=24, ge=1, le=720)
    page: int = Field(default=1, ge=1)
    page_size: int = Field(default=50, ge=1, le=500)


# ── Blocked IPs ───────────────────────────────────────────────────────────────

class BlockedIPResponse(BaseModel):
    """A single blocked IP record."""
    ip: str
    reason: str
    blocked_at: float
    expires_at: Optional[float]
    remaining_seconds: int
    dry_run: bool


class BlockIPRequest(BaseModel):
    """Request to manually block an IP."""
    ip: str
    reason: str = "manual"
    duration: int = Field(default=3600, ge=0, le=604800)  # max 7 days

    @field_validator("ip")
    @classmethod
    def validate_ip(cls, v: str) -> str:
        try:
            ipaddress.ip_address(v)
        except ValueError:
            raise ValueError(f"Invalid IP address: {v}")
        return v


class UnblockIPRequest(BaseModel):
    """Request to manually unblock an IP."""
    ip: str
    reason: str = "manual_unblock"


class BlockedIPListResponse(BaseModel):
    """List of currently blocked IPs."""
    total: int
    items: list[BlockedIPResponse]


# ── Threat Intelligence ───────────────────────────────────────────────────────

class AttackerProfile(BaseModel):
    """Aggregated threat profile for a source IP."""
    ip: str
    total_threats: int
    max_score: float
    avg_score: float
    primary_attack: str
    is_blocked: bool
    first_seen: float
    last_seen: float


class ThreatStats(BaseModel):
    """Attack type distribution and top attacker list."""
    total_threats: int
    threats_last_hour: int
    unique_attackers: int
    attack_distribution: dict[str, int]
    top_attackers: list[AttackerProfile]
    severity_counts: dict[str, int]


class TrafficStats(BaseModel):
    """Real-time traffic statistics."""
    packets_per_sec: float
    flows_per_sec: float
    bytes_per_sec: float
    threats_per_min: float
    protocol_breakdown: dict[str, int]
    top_src_ips: list[tuple[str, int]]
    top_dst_ports: list[tuple[int, int]]
    window_seconds: int


# ── Predictions ───────────────────────────────────────────────────────────────

class PredictionRequest(BaseModel):
    """Manual prediction request (for testing/integration)."""
    features: list[float] = Field(..., min_length=65, max_length=65)
    flow_id: str = ""
    src_ip: str = "0.0.0.0"
    dst_ip: str = "0.0.0.0"


class PredictionResponse(BaseModel):
    """Prediction result from the ensemble."""
    predicted_class: str
    confidence: float
    is_threat: bool
    cnn_class: str
    xgb_class: str
    anomaly_score: float
    ensemble_scores: dict[str, float]
    threat_score: float
    severity: str
    inference_time_ms: float
    explanation: Optional[dict[str, Any]] = None


# ── Auth ──────────────────────────────────────────────────────────────────────

class TokenResponse(BaseModel):
    """JWT token response."""
    access_token: str
    token_type: str = "bearer"
    expires_in: int = 3600


class APIKeyRequest(BaseModel):
    """API key authentication request."""
    api_key: str


# ── Generic ───────────────────────────────────────────────────────────────────

class SuccessResponse(BaseModel):
    success: bool = True
    message: str = "OK"
    data: Optional[Any] = None


class ErrorResponse(BaseModel):
    success: bool = False
    error: str
    detail: Optional[str] = None
    timestamp: float = Field(default_factory=time.time)
