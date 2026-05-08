"""
SENTINEL-AI FastAPI Routes
============================
All REST API endpoints grouped by domain:

  /health            → System health check (no auth)
  /api/v1/status     → Full system status
  /api/v1/models     → AI model health
  /api/v1/incidents  → Threat incident CRUD
  /api/v1/blocks     → IP block management
  /api/v1/threats    → Threat intelligence aggregates
  /api/v1/traffic    → Live traffic statistics
  /api/v1/predict    → On-demand prediction (testing)
  /api/v1/auth       → Token issuance
  /api/v1/reports    → Report export
"""

from __future__ import annotations

import time
from typing import TYPE_CHECKING, Any, Optional

import numpy as np
from fastapi import APIRouter, Depends, HTTPException, Query, status

from sentinel_ai.api.schemas import (
    AttackerProfile,
    BlockedIPListResponse,
    BlockedIPResponse,
    BlockIPRequest,
    ErrorResponse,
    IncidentFilter,
    IncidentListResponse,
    IncidentResponse,
    ModelStatus,
    PredictionRequest,
    PredictionResponse,
    SuccessResponse,
    SystemStatus,
    ThreatStats,
    TokenResponse,
    TrafficStats,
    UnblockIPRequest,
)
from sentinel_ai.api.security import create_access_token, require_auth
from sentinel_ai.core.constants import ATTACK_CLASSES
from sentinel_ai.core.logger import get_logger

if TYPE_CHECKING:
    from sentinel_ai.core.config import SentinelConfig

log = get_logger("api.routes")


def create_router(app_state: dict) -> APIRouter:
    """
    Build the main API router with access to shared app state.

    Args:
        app_state: Dict holding references to orchestrator components
                   (config, db, ip_blocker, predictor, scorer, etc.)

    Returns:
        Configured APIRouter.
    """
    router = APIRouter()

    # ── Health / Status ───────────────────────────────────────────────────────

    @router.get("/health", tags=["System"], summary="Health check (no auth)")
    async def health_check() -> dict:
        return {
            "status": "ok",
            "service": "SENTINEL-AI",
            "timestamp": time.time(),
        }

    @router.get(
        "/api/v1/status",
        response_model=SystemStatus,
        tags=["System"],
        summary="Full system status",
    )
    async def system_status(identity: str = Depends(require_auth)) -> SystemStatus:
        cfg: "SentinelConfig" = app_state["config"]
        orchestrator = app_state.get("orchestrator")

        try:
            import psutil
            cpu = psutil.cpu_percent(interval=None)
            ram = psutil.virtual_memory().percent
        except ImportError:
            cpu, ram = 0.0, 0.0

        stats = orchestrator._stats if orchestrator else {}
        mm = app_state.get("model_manager")

        return SystemStatus(
            version="1.0.0",
            uptime_seconds=time.time() - app_state.get("start_time", time.time()),
            mode="active" if cfg.live_defense else "observe",
            demo_mode=getattr(cfg, "demo_mode", False),
            packets_total=stats.get("packets", 0),
            flows_total=stats.get("flows", 0),
            threats_total=stats.get("threats", 0),
            blocked_ips=app_state.get("ip_blocker", _NullBlocker()).blocked_count,
            models_ready=mm.models_ready if mm else {},
            drift_detected=app_state.get("drift_detected", False),
            river_updates=app_state.get("river_updates", 0),
            cpu_percent=cpu,
            ram_percent=ram,
        )

    @router.get(
        "/api/v1/models",
        response_model=ModelStatus,
        tags=["AI Models"],
        summary="AI model readiness and metrics",
    )
    async def model_status(identity: str = Depends(require_auth)) -> ModelStatus:
        mm = app_state.get("model_manager")
        dd = app_state.get("drift_detector")

        return ModelStatus(
            cnn_bilstm=mm.is_primary_ready if mm else False,
            xgboost=mm.models_ready.get("xgboost", False) if mm else False,
            isolation_forest=mm.models_ready.get("isolation_forest", False) if mm else False,
            river=mm.models_ready.get("river", False) if mm else False,
            last_inference_ms=app_state.get("last_inference_ms", 0.0),
            avg_inference_ms=app_state.get("avg_inference_ms", 0.0),
            total_predictions=app_state.get("total_predictions", 0),
            drift_detected=dd.is_drifting if dd else False,
            drift_count=dd.drift_count if dd else 0,
            river_updates=app_state.get("river_updates", 0),
        )

    # ── Incidents ─────────────────────────────────────────────────────────────

    @router.get(
        "/api/v1/incidents",
        response_model=IncidentListResponse,
        tags=["Incidents"],
        summary="List recent threat incidents",
    )
    async def list_incidents(
        attack_type: Optional[str] = Query(None),
        min_score: float = Query(0.0, ge=0, le=10),
        since_hours: int = Query(24, ge=1, le=720),
        page: int = Query(1, ge=1),
        page_size: int = Query(50, ge=1, le=500),
        identity: str = Depends(require_auth),
    ) -> IncidentListResponse:
        db = app_state.get("database")
        if not db:
            raise HTTPException(503, "Database not available")

        since = time.time() - since_hours * 3600
        incidents = await db.get_recent_incidents(
            limit=page_size * page,
            attack_type=attack_type,
            since=since,
        )

        # Simple pagination
        start = (page - 1) * page_size
        page_incidents = incidents[start : start + page_size]

        items = [
            IncidentResponse(
                id=inc.get("id"),
                flow_id=inc.get("flow_id", ""),
                src_ip=inc.get("src_ip", ""),
                dst_ip=inc.get("dst_ip", ""),
                attack_type=inc.get("attack_type", ""),
                confidence=inc.get("confidence", 0.0),
                threat_score=inc.get("threat_score", 0.0),
                severity=inc.get("severity", "INFO"),
                is_blocked=bool(inc.get("is_blocked", 0)),
                dry_run=bool(inc.get("dry_run", 1)),
                cnn_class=inc.get("cnn_class", ""),
                xgb_class=inc.get("xgb_class", ""),
                anomaly_score=inc.get("anomaly_score", 0.0),
                inference_ms=inc.get("inference_ms", 0.0),
                created_at=inc.get("created_at", 0.0),
            )
            for inc in page_incidents
            if inc.get("threat_score", 0.0) >= min_score
        ]

        return IncidentListResponse(
            total=len(incidents),
            page=page,
            page_size=page_size,
            items=items,
        )

    @router.get(
        "/api/v1/incidents/stats",
        tags=["Incidents"],
        summary="Incident count by attack type",
    )
    async def incident_stats(
        hours: int = Query(1, ge=1, le=168),
        identity: str = Depends(require_auth),
    ) -> dict:
        db = app_state.get("database")
        if not db:
            raise HTTPException(503, "Database not available")
        stats = await db.get_threat_stats(window_seconds=hours * 3600)
        return {"window_hours": hours, "by_attack_type": stats}

    # ── IP Blocking ───────────────────────────────────────────────────────────

    @router.get(
        "/api/v1/blocks",
        response_model=BlockedIPListResponse,
        tags=["Blocked IPs"],
        summary="List currently blocked IPs",
    )
    async def list_blocks(identity: str = Depends(require_auth)) -> BlockedIPListResponse:
        blocker = app_state.get("ip_blocker")
        if not blocker:
            return BlockedIPListResponse(total=0, items=[])

        records = blocker.blocked_ips
        items = [
            BlockedIPResponse(
                ip=rec.ip,
                reason=rec.reason,
                blocked_at=rec.blocked_at,
                expires_at=rec.expires_at if rec.expires_at != float("inf") else None,
                remaining_seconds=rec.remaining_seconds,
                dry_run=rec.dry_run,
            )
            for rec in records.values()
        ]
        return BlockedIPListResponse(total=len(items), items=items)

    @router.post(
        "/api/v1/blocks",
        response_model=SuccessResponse,
        tags=["Blocked IPs"],
        summary="Manually block an IP",
    )
    async def block_ip(
        request: BlockIPRequest,
        identity: str = Depends(require_auth),
    ) -> SuccessResponse:
        blocker = app_state.get("ip_blocker")
        if not blocker:
            raise HTTPException(503, "IP blocker not available")

        try:
            result = await blocker.block_ip(
                request.ip,
                reason=request.reason,
                duration=request.duration,
            )
        except Exception as exc:
            raise HTTPException(400, str(exc))

        cfg = app_state["config"]
        mode = "LIVE" if cfg.live_defense else "SIMULATED"
        return SuccessResponse(
            message=f"IP {request.ip} blocked ({mode})",
            data={"ip": request.ip, "duration": request.duration},
        )

    @router.delete(
        "/api/v1/blocks/{ip}",
        response_model=SuccessResponse,
        tags=["Blocked IPs"],
        summary="Unblock an IP",
    )
    async def unblock_ip(
        ip: str,
        identity: str = Depends(require_auth),
    ) -> SuccessResponse:
        blocker = app_state.get("ip_blocker")
        if not blocker:
            raise HTTPException(503, "IP blocker not available")

        result = await blocker.unblock_ip(ip, reason="api_request")
        if not result:
            raise HTTPException(404, f"IP {ip} is not currently blocked")

        return SuccessResponse(message=f"IP {ip} unblocked")

    # ── Threat Intelligence ───────────────────────────────────────────────────

    @router.get(
        "/api/v1/threats",
        response_model=ThreatStats,
        tags=["Threat Intelligence"],
        summary="Threat statistics and top attackers",
    )
    async def threat_stats(identity: str = Depends(require_auth)) -> ThreatStats:
        intel = app_state.get("threat_intel")
        if not intel:
            return ThreatStats(
                total_threats=0,
                threats_last_hour=0,
                unique_attackers=0,
                attack_distribution={},
                top_attackers=[],
                severity_counts={},
            )

        top = intel.top_ips(n=20)
        return ThreatStats(
            total_threats=intel.total_threats,
            threats_last_hour=intel.threats_last_hour(),
            unique_attackers=len(intel._ip_profiles),
            attack_distribution=intel.attack_distribution(),
            top_attackers=[
                AttackerProfile(
                    ip=p.ip,
                    total_threats=p.total_threats,
                    max_score=round(p.max_score, 2),
                    avg_score=round(p.avg_score, 2),
                    primary_attack=p.primary_attack_type(),
                    is_blocked=p.is_blocked,
                    first_seen=p.first_seen,
                    last_seen=p.last_seen,
                )
                for p in top
            ],
            severity_counts=app_state.get("severity_counts", {}),
        )

    @router.get(
        "/api/v1/traffic",
        response_model=TrafficStats,
        tags=["Traffic"],
        summary="Real-time traffic statistics",
    )
    async def traffic_stats(identity: str = Depends(require_auth)) -> TrafficStats:
        analyzer = app_state.get("traffic_analyzer")
        if not analyzer:
            return TrafficStats(
                packets_per_sec=0.0, flows_per_sec=0.0, bytes_per_sec=0.0,
                threats_per_min=0.0, protocol_breakdown={},
                top_src_ips=[], top_dst_ports=[], window_seconds=60,
            )
        stats = analyzer.get_stats()
        return TrafficStats(
            packets_per_sec=stats.packets_per_sec,
            flows_per_sec=stats.flows_per_sec,
            bytes_per_sec=stats.bytes_per_sec,
            threats_per_min=stats.threats_per_min,
            protocol_breakdown=stats.protocol_breakdown,
            top_src_ips=stats.top_src_ips,
            top_dst_ports=stats.top_dst_ports,
            window_seconds=stats.window_seconds,
        )

    # ── On-demand Prediction ──────────────────────────────────────────────────

    @router.post(
        "/api/v1/predict",
        response_model=PredictionResponse,
        tags=["AI Models"],
        summary="Run on-demand prediction on a feature vector",
    )
    async def predict(
        request: PredictionRequest,
        identity: str = Depends(require_auth),
    ) -> PredictionResponse:
        predictor = app_state.get("predictor")
        scorer = app_state.get("threat_scorer")
        if not predictor:
            raise HTTPException(503, "AI predictor not available")

        features = np.array(request.features, dtype=np.float32).reshape(1, -1)
        result = await predictor.predict(
            features,
            flow_id=request.flow_id,
            src_ip=request.src_ip,
            dst_ip=request.dst_ip,
        )

        threat_score = scorer.compute(result) if scorer else 0.0
        severity = scorer.get_severity(threat_score) if scorer else "INFO"

        ensemble_named = {
            ATTACK_CLASSES[i]: round(result.ensemble_scores[i], 4)
            for i in range(len(result.ensemble_scores))
        }

        return PredictionResponse(
            predicted_class=result.predicted_class,
            confidence=round(result.confidence, 4),
            is_threat=result.is_threat,
            cnn_class=result.cnn_class,
            xgb_class=result.xgb_class,
            anomaly_score=round(result.anomaly_score, 4),
            ensemble_scores=ensemble_named,
            threat_score=round(threat_score, 2),
            severity=severity,
            inference_time_ms=round(result.inference_time_ms, 2),
        )

    # ── Auth ──────────────────────────────────────────────────────────────────

    @router.post(
        "/api/v1/auth/token",
        response_model=TokenResponse,
        tags=["Auth"],
        summary="Get JWT access token using API key",
    )
    async def get_token(api_key: str = Query(...)) -> TokenResponse:
        import os
        if api_key != os.getenv("SENTINEL_API_KEY", "sentinel-dev-key-change-in-production"):
            raise HTTPException(status.HTTP_401_UNAUTHORIZED, "Invalid API key")
        token = create_access_token("api-user")
        return TokenResponse(access_token=token)

    # ── Reports ───────────────────────────────────────────────────────────────

    @router.post(
        "/api/v1/reports/generate",
        tags=["Reports"],
        summary="Generate and save a threat intelligence report",
    )
    async def generate_report(identity: str = Depends(require_auth)) -> SuccessResponse:
        intel = app_state.get("threat_intel")
        analyzer = app_state.get("traffic_analyzer")
        if not intel or not analyzer:
            raise HTTPException(503, "Analytics components not available")

        from sentinel_ai.analytics import ReportGenerator
        gen = ReportGenerator()
        path = gen.generate_threat_report(intel, analyzer)

        return SuccessResponse(
            message="Report generated",
            data={"path": str(path)},
        )

    return router


# ── Null object for missing components ────────────────────────────────────────

class _NullBlocker:
    blocked_count = 0
