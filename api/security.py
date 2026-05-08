"""
SENTINEL-AI API — Security & Auth
====================================
JWT Bearer token + API key authentication.

Security model:
  - API key (X-API-Key header) — for M2M integrations
  - JWT Bearer token — for user dashboard / web clients
  - Both validated against env-configured secrets

Setup:
  SENTINEL_API_KEY=your-secret-key-here
  SENTINEL_JWT_SECRET=your-jwt-secret-here
"""

from __future__ import annotations

import os
import time
from typing import Optional

from fastapi import Depends, HTTPException, Security, status
from fastapi.security import APIKeyHeader, HTTPAuthorizationCredentials, HTTPBearer

# ── Load secrets from environment ─────────────────────────────────────────────
_API_KEY = os.getenv("SENTINEL_API_KEY", "sentinel-dev-key-change-in-production")
_JWT_SECRET = os.getenv("SENTINEL_JWT_SECRET", "sentinel-jwt-secret-change-me")
_AUTH_DISABLED = os.getenv("SENTINEL_AUTH_DISABLED", "false").lower() == "true"

# ── Security schemes ──────────────────────────────────────────────────────────
_api_key_header = APIKeyHeader(name="X-API-Key", auto_error=False)
_bearer_scheme = HTTPBearer(auto_error=False)


def _verify_api_key(api_key: Optional[str] = Security(_api_key_header)) -> bool:
    """Validate X-API-Key header."""
    if _AUTH_DISABLED:
        return True
    if not api_key or api_key != _API_KEY:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid or missing API key",
            headers={"WWW-Authenticate": "ApiKey"},
        )
    return True


def _verify_jwt(
    credentials: Optional[HTTPAuthorizationCredentials] = Security(_bearer_scheme),
) -> dict:
    """Validate JWT Bearer token."""
    if _AUTH_DISABLED:
        return {"sub": "anonymous", "role": "admin"}

    if not credentials:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Authentication required",
            headers={"WWW-Authenticate": "Bearer"},
        )

    try:
        import jwt  # type: ignore[import-untyped]
        payload = jwt.decode(
            credentials.credentials,
            _JWT_SECRET,
            algorithms=["HS256"],
        )
        return payload
    except Exception:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid or expired token",
            headers={"WWW-Authenticate": "Bearer"},
        )


def require_auth(
    api_key: Optional[str] = Security(_api_key_header),
    credentials: Optional[HTTPAuthorizationCredentials] = Security(_bearer_scheme),
) -> str:
    """
    Flexible auth: accept either API key OR JWT Bearer token.
    Returns the authenticated identity (api-key | jwt-sub).
    """
    if _AUTH_DISABLED:
        return "anonymous"

    # Try API key first
    if api_key and api_key == _API_KEY:
        return "api-key-user"

    # Try JWT
    if credentials:
        try:
            import jwt  # type: ignore[import-untyped]
            payload = jwt.decode(
                credentials.credentials,
                _JWT_SECRET,
                algorithms=["HS256"],
            )
            return payload.get("sub", "jwt-user")
        except Exception:
            pass

    raise HTTPException(
        status_code=status.HTTP_401_UNAUTHORIZED,
        detail="Valid API key (X-API-Key header) or Bearer token required",
        headers={"WWW-Authenticate": "Bearer"},
    )


def create_access_token(subject: str, expires_in: int = 3600) -> str:
    """Create a JWT access token."""
    try:
        import jwt  # type: ignore[import-untyped]
    except ImportError:
        raise ImportError("Install PyJWT: pip install PyJWT")

    payload = {
        "sub": subject,
        "iat": int(time.time()),
        "exp": int(time.time()) + expires_in,
        "role": "admin",
    }
    return jwt.encode(payload, _JWT_SECRET, algorithm="HS256")
