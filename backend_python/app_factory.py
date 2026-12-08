"""
SOC Copilot - Production FastAPI Application Factory
Creates an application instance with security middleware, route registration,
and a health endpoint that is suitable for deployment and observability.
"""
from __future__ import annotations

from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware
from fastapi.middleware.gzip import GZipMiddleware
from starlette.middleware.base import BaseHTTPMiddleware

from backend_python.config import config
from backend_python.logger import logger
from backend_python.api.routes.health import router as health_router
from backend_python.api.routes.auth import router as auth_router
from backend_python.api.routes.incidents import router as incidents_router
from backend_python.api.routes.agent_status import router as agent_status_router
from backend_python.api.routes.endpoints import router as endpoints_router
from backend_python.api.routes.download_protection import router as download_protection_router


class SecurityHeadersMiddleware(BaseHTTPMiddleware):
    """Attach simple security headers to every response."""

    async def dispatch(self, request, call_next):
        response = await call_next(request)
        response.headers.setdefault("X-Content-Type-Options", "nosniff")
        response.headers.setdefault("X-Frame-Options", "DENY")
        response.headers.setdefault("Referrer-Policy", "no-referrer")
        response.headers.setdefault("X-XSS-Protection", "1; mode=block")
        return response


def create_app() -> FastAPI:
    """Create a FastAPI app instance with enterprise defaults."""
    app = FastAPI(
        title="SOC Copilot",
        version="1.0.0",
        description="AI-powered SOC investigation platform with LangGraph orchestration.",
        docs_url="/docs",
        redoc_url="/redoc",
        openapi_url="/openapi.json",
    )

    app.add_middleware(
        CORSMiddleware,
        allow_origins=["*"] if config.NODE_ENV == "development" else ["http://localhost:3000"],
        allow_credentials=True,
        allow_methods=["*"],
        allow_headers=["*"],
    )
    app.add_middleware(GZipMiddleware, minimum_size=1024)
    app.add_middleware(SecurityHeadersMiddleware)

    @app.get("/")
    async def root() -> dict[str, str]:
        return {
            "service": "SOC Copilot",
            "status": "ok",
            "api_version": "1.0.0",
        }

    app.include_router(health_router, prefix="/api")
    app.include_router(auth_router)
    app.include_router(incidents_router)
    app.include_router(agent_status_router)
    app.include_router(endpoints_router)
    app.include_router(download_protection_router)

    logger.info(
        "APP_FACTORY",
        "SOC Copilot FastAPI application initialized",
        {"environment": config.NODE_ENV, "host": config.HOST, "port": config.PORT},
    )

    return app
