"""
SENTINEL-AI FastAPI Application Factory
=========================================
Creates and configures the FastAPI application instance.

Usage (standalone):
    uvicorn sentinel_ai.api.app:app --host 0.0.0.0 --port 8080 --reload

Usage (integrated with orchestrator):
    from sentinel_ai.api.app import create_app
    app = create_app(config, orchestrator, ...)
    # Run via asyncio alongside Textual dashboard
"""

from __future__ import annotations

import time
from contextlib import asynccontextmanager
from typing import TYPE_CHECKING, Any

from fastapi import FastAPI
from fastapi.openapi.utils import get_openapi
from fastapi.responses import JSONResponse

from sentinel_ai.api.middleware import setup_middleware
from sentinel_ai.api.routes import create_router
from sentinel_ai.core.logger import get_logger

if TYPE_CHECKING:
    from sentinel_ai.core.config import SentinelConfig

log = get_logger("api.app")

_APP_STATE: dict[str, Any] = {}


def create_app(
    config: "SentinelConfig | None" = None,
    orchestrator: Any = None,
    **kwargs: Any,
) -> FastAPI:
    """
    Create and configure the FastAPI application.

    Args:
        config:       System config (optional for standalone mode).
        orchestrator: SentinelOrchestrator instance (optional).
        **kwargs:     Additional component references (db, ip_blocker, etc.)

    Returns:
        Configured FastAPI instance ready to serve.
    """
    _APP_STATE["start_time"] = time.time()
    _APP_STATE["config"] = config
    _APP_STATE["orchestrator"] = orchestrator

    # Inject component references from orchestrator if available
    if orchestrator:
        _APP_STATE["database"] = getattr(orchestrator, "_db", None)
        _APP_STATE["ip_blocker"] = getattr(orchestrator, "_ip_blocker", None)
        _APP_STATE["predictor"] = getattr(orchestrator, "_predictor", None)
        _APP_STATE["threat_scorer"] = getattr(orchestrator, "_threat_scorer", None)
        _APP_STATE["model_manager"] = getattr(orchestrator, "_model_manager", None)
        _APP_STATE["drift_detector"] = getattr(orchestrator, "_drift_detector", None)

    # Allow direct component injection via kwargs
    _APP_STATE.update(kwargs)

    @asynccontextmanager
    async def lifespan(app: FastAPI):
        log.info("SENTINEL-AI REST API starting", port=8080)
        yield
        log.info("SENTINEL-AI REST API shutting down")

    app = FastAPI(
        title="SENTINEL-AI REST API",
        description=(
            "Enterprise AI Cyber Defense System — REST API\n\n"
            "Authentication: Use `X-API-Key` header or Bearer JWT token.\n\n"
            "Default dev API key: `sentinel-dev-key-change-in-production`\n"
            "Set `SENTINEL_AUTH_DISABLED=true` to disable auth in development."
        ),
        version="1.0.0",
        docs_url="/docs",
        redoc_url="/redoc",
        openapi_url="/openapi.json",
        lifespan=lifespan,
    )

    # Middleware
    setup_middleware(app)

    # REST Routes
    router = create_router(_APP_STATE)
    app.include_router(router)

    # WebSocket Routes
    from sentinel_ai.api.websocket import create_ws_router
    ws_router = create_ws_router(_APP_STATE)
    app.include_router(ws_router)

    # 404 handler
    @app.exception_handler(404)
    async def not_found(request, exc):
        return JSONResponse(
            status_code=404,
            content={"success": False, "error": "Endpoint not found"},
        )

    # 500 handler
    @app.exception_handler(500)
    async def server_error(request, exc):
        log.error("Unhandled API error", error=str(exc))
        return JSONResponse(
            status_code=500,
            content={"success": False, "error": "Internal server error"},
        )

    log.info("FastAPI app created")
    return app


# ── Standalone entry point ────────────────────────────────────────────────────

# Create a default app instance for uvicorn
app = create_app()


if __name__ == "__main__":
    import uvicorn
    uvicorn.run(
        "sentinel_ai.api.app:app",
        host="0.0.0.0",
        port=8080,
        reload=False,
        log_level="info",
    )
