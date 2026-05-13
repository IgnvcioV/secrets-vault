"""FastAPI application factory.

Responsibilities:
- Create and configure the FastAPI instance.
- Register middleware (request ID, structured logging, security headers).
- Mount all routers.
- Expose ``/health`` and ``/ready`` probes.
- Global exception handler that never leaks internal details.
"""

from __future__ import annotations

import logging
import time
import uuid
from collections.abc import AsyncGenerator
from contextlib import asynccontextmanager

from fastapi import FastAPI, Request, Response, status
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse

from secrets_vault import __version__
from secrets_vault.api.routers import audit, auth, secrets, users
from secrets_vault.api.schemas import HealthResponse, ReadyResponse
from secrets_vault.config import get_settings

logger = logging.getLogger(__name__)


# ---------------------------------------------------------------------------
# Lifespan
# ---------------------------------------------------------------------------


@asynccontextmanager
async def lifespan(app: FastAPI) -> AsyncGenerator[None, None]:
    """Application startup / shutdown hooks."""
    settings = get_settings()
    logger.info(
        "secrets-vault starting env=%s debug=%s",
        settings.app_env,
        settings.app_debug,
    )
    yield
    logger.info("secrets-vault shutting down")


# ---------------------------------------------------------------------------
# App factory
# ---------------------------------------------------------------------------


def create_app() -> FastAPI:
    """Construct and return the configured FastAPI application."""
    settings = get_settings()

    application = FastAPI(
        title="secrets-vault",
        description=(
            "Self-hosted secrets manager with AES-256-GCM encryption, "
            "RBAC, and full audit trail."
        ),
        version=__version__,
        docs_url="/docs" if not settings.is_production else None,
        redoc_url="/redoc" if not settings.is_production else None,
        openapi_url="/openapi.json" if not settings.is_production else None,
        lifespan=lifespan,
    )

    # ---- CORS ----------------------------------------------------------------
    application.add_middleware(
        CORSMiddleware,
        allow_origins=["*"] if settings.app_env == "development" else [],
        allow_credentials=True,
        allow_methods=["*"],
        allow_headers=["*"],
    )

    # ---- Request ID + latency logging ----------------------------------------
    @application.middleware("http")
    async def _request_middleware(request: Request, call_next: object) -> Response:
        request_id = str(uuid.uuid4())
        start = time.perf_counter()
        response: Response = await call_next(request)  # type: ignore[operator]
        latency_ms = (time.perf_counter() - start) * 1000
        response.headers["X-Request-Id"] = request_id
        # Security headers
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["X-Frame-Options"] = "DENY"
        response.headers["Referrer-Policy"] = "strict-origin-when-cross-origin"
        logger.info(
            "request method=%s path=%s status=%d latency_ms=%.1f request_id=%s",
            request.method,
            request.url.path,
            response.status_code,
            latency_ms,
            request_id,
        )
        return response

    # ---- Global exception handler --------------------------------------------
    @application.exception_handler(Exception)
    async def _unhandled_exception(request: Request, exc: Exception) -> JSONResponse:
        logger.exception("Unhandled exception on %s %s", request.method, request.url.path)
        return JSONResponse(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            content={"detail": "An unexpected error occurred. Please try again later."},
        )

    # ---- Routers -------------------------------------------------------------
    application.include_router(auth.router)
    application.include_router(secrets.router)
    application.include_router(users.router)
    application.include_router(audit.router)

    # ---- Health probes -------------------------------------------------------
    @application.get("/health", response_model=HealthResponse, tags=["ops"])
    def health() -> HealthResponse:
        """Liveness probe — always returns 200 if the process is up."""
        return HealthResponse(status="ok", version=__version__)

    @application.get("/ready", response_model=ReadyResponse, tags=["ops"])
    def ready() -> ReadyResponse:
        """Readiness probe — verifies database connectivity."""
        from sqlalchemy import text

        from secrets_vault.db.session import engine

        try:
            with engine.connect() as conn:
                conn.execute(text("SELECT 1"))
            db_status = "ok"
        except Exception:
            logger.exception("Readiness check failed")
            db_status = "error"

        overall = "ok" if db_status == "ok" else "degraded"
        return ReadyResponse(status=overall, db=db_status)

    return application


app = create_app()
