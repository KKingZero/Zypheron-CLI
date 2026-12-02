"""Main FastAPI application for Zypheron API.

Entry point for the API server with:
- Database initialization
- CORS middleware
- Router registration
- WebSocket support for real-time scan updates
- Health check endpoint
"""

import asyncio
import hmac
import json
import logging
import os
import structlog
from contextlib import asynccontextmanager
from typing import AsyncGenerator

from fastapi import Depends, FastAPI, HTTPException, Request, WebSocket, WebSocketDisconnect
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse
from sqlalchemy.ext.asyncio import AsyncSession

from prometheus_client import generate_latest, CONTENT_TYPE_LATEST

from app.core.config import get_settings
from app.core.database import close_db, get_db, init_db
from app.core.redis_client import close_redis_client, get_redis_client
from app.middleware.metrics import MetricsMiddleware
from app.middleware.rate_limiter import RateLimitMiddleware
from app.middleware.token_check import add_token_quota_middleware
from app.routers import (
    ai_proxy_router,
    auth_router,
    byok_router,
    devices_router,
    firms_router,
    license_router,
    sync_router,
    teams_router,
    tokens_router,
)
from app.routers.webhooks import router as webhooks_router
from app.websocket.events import create_connected_event, create_error_event
from app.websocket.manager import scan_manager

settings = get_settings()

# Configure structlog for the entire application.
# Uses JSON rendering in production for log aggregation tools (Datadog, ELK, etc.)
# and colored console output in development for readability.
_is_production = settings.environment not in ("development", "testing")

structlog.configure(
    processors=[
        structlog.contextvars.merge_contextvars,
        structlog.stdlib.add_log_level,
        structlog.stdlib.add_logger_name,
        structlog.processors.TimeStamper(fmt="iso"),
        structlog.processors.StackInfoRenderer(),
        structlog.processors.format_exc_info,
        structlog.processors.UnicodeDecoder(),
        structlog.dev.ConsoleRenderer()
        if not _is_production
        else structlog.processors.JSONRenderer(),
    ],
    wrapper_class=structlog.stdlib.BoundLogger,
    context_class=dict,
    logger_factory=structlog.stdlib.LoggerFactory(),
    cache_logger_on_first_use=True,
)

# Also configure stdlib logging to route through structlog so that third-party
# libraries (uvicorn, sqlalchemy, etc.) emit structured logs in the same format.
logging.basicConfig(
    format="%(message)s",
    level=logging.INFO if not settings.debug else logging.DEBUG,
)

logger = structlog.get_logger()


@asynccontextmanager
async def lifespan(app: FastAPI) -> AsyncGenerator[None, None]:
    """Application lifespan manager.

    Handles startup and shutdown events:
    - Startup: Initialize database tables and Redis connection
    - Shutdown: Close database and Redis connections

    Args:
        app: FastAPI application instance

    Yields:
        None during application runtime
    """
    # SECURITY (H-07): require ENVIRONMENT to be set explicitly. The Settings
    # default is "development", which enables permissive CORS (allow_origins=*)
    # and accepts the public default JWT secret. A deployment that forgets to set
    # ENVIRONMENT would silently inherit those unsafe defaults, so fail loud.
    if not any(k.lower() == "environment" for k in os.environ):
        raise RuntimeError(
            "ENVIRONMENT is not set. Set ENVIRONMENT=development|staging|production "
            "explicitly before starting. Refusing to run with implicit "
            "'development' defaults (wildcard CORS + public JWT secret)."
        )

    # Startup: Initialize database
    print("🚀 Initializing database...")
    await init_db()
    print("✅ Database initialized")

    # Startup: Initialize Redis connection (if enabled or URL provided)
    if settings.redis_enabled or settings.redis_url:
        print("🚀 Initializing Redis connection...")
        try:
            await get_redis_client()
            print("✅ Redis connection established")
        except Exception as e:
            print(f"⚠️  Redis connection failed: {e}")
            print("⚠️  Rate limiting will be disabled")

    yield

    # Shutdown: Close Redis connections
    if settings.redis_enabled or settings.redis_url:
        print("🔄 Closing Redis connections...")
        await close_redis_client()
        print("✅ Redis connections closed")

    # Shutdown: Close database connections
    print("🔄 Closing database connections...")
    await close_db()
    print("✅ Database connections closed")


# Interactive docs stay on for local development and tests. Production does not
# publish /docs, /redoc, or the OpenAPI document.
_public_docs = settings.environment != "production"

# Create FastAPI application
app = FastAPI(
    title=settings.app_name,
    version=settings.app_version,
    description="Zypheron API - AI-powered vulnerability scanning and security analysis",
    lifespan=lifespan,
    debug=settings.debug,
    docs_url="/docs" if _public_docs else None,
    redoc_url="/redoc" if _public_docs else None,
    openapi_url="/openapi.json" if _public_docs else None,
)


# Configure CORS middleware
# Allow all origins ONLY in explicit development mode
# SECURITY: environment defaults to "development" — ensure ENVIRONMENT=production in prod
if settings.environment == "development":
    logger.warning("CORS: allowing all origins (development mode)")
allowed_origins = ["*"] if settings.environment == "development" else settings.cors_allowed_origins

app.add_middleware(
    CORSMiddleware,
    allow_origins=allowed_origins,
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

# Add rate limiting middleware (before routers)
# This should be added after CORS but before route handlers
app.add_middleware(RateLimitMiddleware)

# SECURITY (C-02): register the token-quota middleware. It was previously
# defined but never wired into the app, so quota was never enforced at this
# layer. Quota-service errors return 503. A genuine over-quota result is 429.
add_token_quota_middleware(app)

# Add Prometheus metrics middleware
app.add_middleware(MetricsMiddleware)


# Register routers
app.include_router(auth_router)
app.include_router(devices_router)
app.include_router(license_router)
app.include_router(tokens_router)
app.include_router(ai_proxy_router)
app.include_router(byok_router)
app.include_router(teams_router)
app.include_router(sync_router)
app.include_router(firms_router)
app.include_router(webhooks_router)


def metrics_token_matches(presented: str, expected: str | None) -> bool:
    """Constant-time compare of a presented metrics bearer token."""
    if not expected or not presented:
        return False
    return hmac.compare_digest(presented, expected)


def client_may_scrape_metrics(host: str | None, token_valid: bool) -> bool:
    """Allow a metrics scrape.

    A valid bearer token is enough from any peer. Without a token, only
    loopback is accepted. Docker bridge addresses such as 172.17.0.1 are not
    loopback and must present the token.
    """
    if token_valid:
        return True
    return (host or "") in {"127.0.0.1", "::1"}


# Prometheus metrics endpoint (restricted access)
@app.get("/metrics", tags=["Monitoring"], include_in_schema=False)
async def metrics_endpoint(request: Request):
    """Prometheus metrics scrape endpoint.

    Loopback may scrape without a token. Every other peer needs
    METRICS_SECRET_TOKEN.
    """
    from fastapi.responses import Response

    client_ip = request.client.host if request.client else ""
    presented = ""
    auth_header = request.headers.get("authorization", "")
    if auth_header.startswith("Bearer "):
        presented = auth_header[7:].strip()
    token_valid = metrics_token_matches(presented, settings.metrics_secret_token)

    if not client_may_scrape_metrics(client_ip, token_valid):
        raise HTTPException(status_code=404)

    return Response(
        content=generate_latest(),
        media_type=CONTENT_TYPE_LATEST,
    )


# Health check endpoint with component checks
@app.get("/health", tags=["Health"])
async def health_check() -> dict:
    """Health check endpoint with component status.

    Returns:
        Dictionary with status, version, and component health
    """
    components = {}

    # Database check. Status only — never the exception text.
    try:
        from app.core.database import async_session_maker
        async with async_session_maker() as session:
            from sqlalchemy import text
            await session.execute(text("SELECT 1"))
        components["database"] = "healthy"
    except Exception:
        components["database"] = "unhealthy"

    # Redis check
    try:
        redis_client = await get_redis_client()
        if redis_client and redis_client.is_available:
            components["redis"] = "healthy"
        else:
            components["redis"] = "unavailable"
    except Exception:
        components["redis"] = "unavailable"

    try:
        from app.services.cache import get_cache_service
        cache = get_cache_service()
        await cache.get_stats()
        components["cache"] = "healthy"
    except Exception:
        components["cache"] = "unavailable"

    overall = "healthy" if components.get("database") == "healthy" else "degraded"

    return {
        "status": overall,
        "service": settings.app_name,
        "version": settings.app_version,
        "components": components,
    }


# Root endpoint
@app.get("/", tags=["Root"])
async def root() -> dict:
    """Root endpoint with API information.

    Returns:
        Dictionary with API metadata and links
    """
    body = {
        "service": settings.app_name,
        "version": settings.app_version,
        "health": "/health",
        "message": "Welcome to Zypheron API - AI-powered vulnerability scanning",
    }
    if _public_docs:
        body["docs"] = "/docs"
    return body


_WS_AUTH_FRAME_LIMIT = 8192
_WS_AUTH_TIMEOUT_SECONDS = 10


async def _reject_websocket(
    websocket: WebSocket,
    *,
    already_accepted: bool,
    message: str,
    code: int,
) -> None:
    """Send a close frame. Accept first only when the handshake is still open."""
    if not already_accepted:
        await websocket.accept()
    await scan_manager.send_event(websocket, create_error_event(message, code))
    await websocket.close(code=code, reason=message)


async def _websocket_access_token(websocket: WebSocket) -> tuple[str | None, bool]:
    """Read a credential from Authorization or the first client frame.

    Query-string tokens are ignored. Returns (token, already_accepted).
    """
    header = websocket.headers.get("authorization", "")
    if header.lower().startswith("bearer "):
        token = header[7:].strip()
        if token:
            return token, False

    await websocket.accept()
    try:
        raw = await asyncio.wait_for(
            websocket.receive_text(),
            timeout=_WS_AUTH_TIMEOUT_SECONDS,
        )
    except (asyncio.TimeoutError, WebSocketDisconnect):
        return None, True

    if len(raw) > _WS_AUTH_FRAME_LIMIT:
        logger.warning("WebSocket auth frame exceeded size cap")
        return None, True
    try:
        payload = json.loads(raw)
    except json.JSONDecodeError:
        logger.warning("WebSocket auth frame was not JSON (length=%s)", len(raw))
        return None, True
    if not isinstance(payload, dict) or payload.get("command") != "auth":
        logger.warning("WebSocket auth frame missing auth command")
        return None, True
    token = payload.get("token")
    if not isinstance(token, str) or not token.strip():
        return None, True
    return token.strip(), True


# WebSocket endpoint for real-time scan updates
@app.websocket("/ws/scans/{user_id}")
async def websocket_scan_updates(
    websocket: WebSocket,
    user_id: int,
    db: AsyncSession = Depends(get_db),
) -> None:
    """WebSocket endpoint for authenticated real-time vulnerability scan updates.

    Provides real-time streaming of scan events to CLI clients with full
    authentication and license validation.

    Authentication:
    - Authorization: Bearer header, or a first frame {"command":"auth","token":"..."}
    - Query-string tokens are ignored
    - Validates token and verifies user_id matches
    - Checks for active license and websocket_streaming feature

    Protocol:
    - Client connects: /ws/scans/{user_id}
    - Server validates and sends connected event
    - Client sends commands:
      - {"command": "subscribe", "scan_id": "uuid"} - Subscribe to scan
      - {"command": "unsubscribe", "scan_id": "uuid"} - Unsubscribe
      - {"command": "ping"} - Keep-alive ping
    - Server broadcasts scan events:
      - {"event": "scan_started", "data": {...}}
      - {"event": "scan_progress", "data": {"percent": 50, ...}}
      - {"event": "finding", "data": {"vulnerability": {...}}}
      - {"event": "scan_completed", "data": {...}}

    Rate Limiting:
    - Free tier: 100 messages/minute
    - Starter: 200 messages/minute
    - Pro: 500 messages/minute
    - Enterprise: 1000 messages/minute

    Error Codes:
    - 4001: Authentication failed
    - 4002: License validation failed
    - 4003: Rate limit exceeded

    Args:
        websocket: WebSocket connection
        user_id: User identifier for authentication verification
        db: Database session

    Example:
        const ws = new WebSocket('ws://localhost:8000/ws/scans/123');
        ws.onopen = () => {
            ws.send(JSON.stringify({ command: 'auth', token: jwt }));
        };
    """
    token, already_accepted = await _websocket_access_token(websocket)
    if not token:
        logger.warning("WebSocket authentication failed for user_id=%s", user_id)
        await _reject_websocket(
            websocket,
            already_accepted=already_accepted,
            message="Authentication failed",
            code=4001,
        )
        return

    auth_result = await scan_manager.authenticate(token, db)

    if not auth_result:
        logger.warning("WebSocket authentication failed for user_id=%s", user_id)
        await _reject_websocket(
            websocket,
            already_accepted=already_accepted,
            message="Authentication failed",
            code=4001,
        )
        return

    user, license = auth_result

    if user.id != user_id:
        logger.warning("WebSocket user_id mismatch for path user_id=%s", user_id)
        await _reject_websocket(
            websocket,
            already_accepted=already_accepted,
            message="User ID mismatch",
            code=4001,
        )
        return

    is_valid, error_msg = scan_manager.validate_license_feature(license)
    if not is_valid:
        logger.warning("WebSocket license validation failed for user %s", user_id)
        await _reject_websocket(
            websocket,
            already_accepted=already_accepted,
            message=error_msg or "License validation failed",
            code=4002,
        )
        return

    connection_id = await scan_manager.connect(
        websocket,
        user,
        license,
        already_accepted=already_accepted,
    )

    # Send connected event
    await scan_manager.send_event(
        websocket,
        create_connected_event(user.id, connection_id),
    )

    try:
        # Message handling loop
        while True:
            # Receive message from client
            data = await websocket.receive_text()

            # Check rate limit
            if not scan_manager.check_rate_limit(user.id, license.tier):
                logger.warning(f"Rate limit exceeded for user {user.id}")
                await scan_manager.send_event(
                    websocket,
                    create_error_event("Rate limit exceeded", 4003),
                )
                # Optionally close connection on rate limit
                # await websocket.close(code=4003, reason="Rate limit exceeded")
                continue

            # Parse and handle command
            try:
                command_data = json.loads(data)
                await scan_manager.handle_client_command(
                    websocket,
                    user.id,
                    command_data,
                )
            except json.JSONDecodeError:
                logger.warning(
                    "Invalid JSON from user %s (length=%s)",
                    user.id,
                    len(data),
                )
                await scan_manager.send_event(
                    websocket,
                    create_error_event("Invalid JSON format"),
                )

    except WebSocketDisconnect:
        scan_manager.disconnect(websocket, user.id)
        logger.info("WebSocket disconnected for user %s", user.id)
    except Exception as exc:
        logger.error(
            "WebSocket error for user %s (%s)",
            user.id,
            type(exc).__name__,
        )
        scan_manager.disconnect(websocket, user.id)


# Exception handlers
@app.exception_handler(404)
async def not_found_handler(request, exc) -> JSONResponse:
    """Custom 404 handler.

    Args:
        request: FastAPI request object
        exc: Exception that was raised

    Returns:
        JSON response with error details
    """
    # Routes raise 404 with specific details ("Invalid device code...") that
    # clients rely on; only unmatched routes get the generic body.
    detail = getattr(exc, "detail", None)
    if detail and detail != "Not Found":
        return JSONResponse(status_code=404, content={"detail": detail})

    return JSONResponse(
        status_code=404,
        content={
            "error": "Not Found",
            "message": "The requested resource was not found",
        },
    )


@app.exception_handler(500)
async def internal_error_handler(request, exc) -> JSONResponse:
    """Custom 500 handler.

    Args:
        request: FastAPI request object
        exc: Exception that was raised

    Returns:
        JSON response with error details
    """
    return JSONResponse(
        status_code=500,
        content={
            "error": "Internal Server Error",
            "message": "An unexpected error occurred",
            "detail": str(exc) if settings.debug else None,
        },
    )


if __name__ == "__main__":
    import uvicorn

    uvicorn.run(
        "app.main:app",
        host=settings.host,
        port=settings.port,
        reload=settings.debug,
        log_level="info" if settings.debug else "warning",
    )
