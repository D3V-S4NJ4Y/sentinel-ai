"""
SENTINEL-AI API — Middleware
==============================
FastAPI middleware stack:
  1. Request ID injection (X-Request-ID header)
  2. Structured access logging
  3. Response time header (X-Process-Time)
  4. CORS configuration
  5. Rate limiting (slowapi)
  6. Gzip compression
"""

from __future__ import annotations

import time
import uuid
from typing import Callable

from fastapi import FastAPI, Request, Response
from fastapi.middleware.cors import CORSMiddleware
from fastapi.middleware.gzip import GZipMiddleware
from starlette.middleware.base import BaseHTTPMiddleware

from sentinel_ai.core.logger import get_logger

log = get_logger("api.middleware")


class RequestLoggingMiddleware(BaseHTTPMiddleware):
    """
    Logs every API request with method, path, status code, and timing.
    Injects X-Request-ID and X-Process-Time response headers.
    """

    async def dispatch(self, request: Request, call_next: Callable) -> Response:
        request_id = str(uuid.uuid4())[:8]
        t_start = time.perf_counter()

        # Inject request ID into request state
        request.state.request_id = request_id

        response = await call_next(request)

        elapsed_ms = (time.perf_counter() - t_start) * 1000
        response.headers["X-Request-ID"] = request_id
        response.headers["X-Process-Time"] = f"{elapsed_ms:.2f}ms"

        log.info(
            "API request",
            method=request.method,
            path=request.url.path,
            status=response.status_code,
            ms=round(elapsed_ms, 2),
            request_id=request_id,
        )

        return response


class SecurityHeadersMiddleware(BaseHTTPMiddleware):
    """Injects security headers on all responses."""

    async def dispatch(self, request: Request, call_next: Callable) -> Response:
        response = await call_next(request)
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["X-Frame-Options"] = "DENY"
        response.headers["X-XSS-Protection"] = "1; mode=block"
        response.headers["Referrer-Policy"] = "strict-origin-when-cross-origin"
        return response


def setup_middleware(app: FastAPI, allowed_origins: list[str] | None = None) -> None:
    """
    Register all middleware on the FastAPI app.

    Args:
        app:             FastAPI application instance.
        allowed_origins: CORS allowed origins (default: localhost only).
    """
    # Compression
    app.add_middleware(GZipMiddleware, minimum_size=1000)

    # Security headers
    app.add_middleware(SecurityHeadersMiddleware)

    # Access logging + request ID
    app.add_middleware(RequestLoggingMiddleware)

    # CORS
    origins = allowed_origins or [
        "http://localhost",
        "http://localhost:3000",
        "http://localhost:8080",
        "http://127.0.0.1:3000",
    ]
    app.add_middleware(
        CORSMiddleware,
        allow_origins=origins,
        allow_credentials=True,
        allow_methods=["GET", "POST", "PUT", "DELETE"],
        allow_headers=["*"],
        expose_headers=["X-Request-ID", "X-Process-Time"],
    )
