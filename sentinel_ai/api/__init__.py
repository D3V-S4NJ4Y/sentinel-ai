"""
SENTINEL-AI FastAPI REST API Layer
=====================================
Production-grade REST API for:
  - Real-time incident queries
  - Blocked IP management
  - System statistics
  - Model health & status
  - Threat intelligence export

Security:
  - JWT Bearer token authentication
  - API key support (X-API-Key header)
  - Rate limiting via slowapi
  - CORS configured for dashboard

Usage:
    uvicorn sentinel_ai.api.app:app --host 0.0.0.0 --port 8080
    # or
    python -m sentinel_ai.api.app
"""
from sentinel_ai.api.app import create_app

__all__ = ["create_app"]
