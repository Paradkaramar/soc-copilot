"""
SOC Copilot - Shared API dependencies
Centralizes authentication, role enforcement, and rate limiting for the
enterprise incident API surface.
"""
from __future__ import annotations

from collections import defaultdict
from datetime import datetime, timezone
from typing import Callable, Iterable

from fastapi import Depends, HTTPException, Request, status
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer

from backend_python.auth import get_current_user, verify_token
from backend_python.config import config
from backend_python.logger import logger

security = HTTPBearer(auto_error=False)

_request_counters: dict[str, dict[str, object]] = defaultdict(dict)


def get_request_ip(request: Request) -> str:
    """Normalize client identity for rate-limit accounting."""
    forwarded = request.headers.get("x-forwarded-for")
    if forwarded:
        return forwarded.split(",")[0].strip()
    return request.client.host if request.client else "unknown"


def rate_limit(max_requests: int = 100) -> Callable[[Request], None]:
    """Per-client throttling dependency for the API layer."""

    def _dependency(request: Request) -> None:
        client_ip = get_request_ip(request)
        now = int(datetime.now(timezone.utc).timestamp() * 1000)
        window_ms = config.RATE_LIMIT_WINDOW_MS
        bucket = _request_counters[client_ip]
        reset_at = int(bucket.get("reset_at", 0))
        count = int(bucket.get("count", 0))

        if now > reset_at:
            bucket["reset_at"] = now + window_ms
            bucket["count"] = 1
            return

        bucket["count"] = count + 1
        if count + 1 > max_requests:
            logger.security(
                "API_RATE_LIMIT",
                f"Rate limit exceeded for client {client_ip}",
                audit_id=f"rate-limit-{client_ip}",
                context={"client_ip": client_ip, "count": count + 1},
            )
            raise HTTPException(
                status_code=status.HTTP_429_TOO_MANY_REQUESTS,
                detail="Rate limit exceeded.",
            )

    return _dependency


def require_roles(*allowed_roles: str):
    """Dependency factory enforcing RBAC checks for incident endpoints."""

    def _dependency(current_user: dict = Depends(get_current_user)) -> dict:
        user_role = str(current_user.get("role", "")).lower()
        allowed = {role.lower() for role in allowed_roles}
        if user_role not in allowed and "*" not in allowed:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="Insufficient privilege to access this resource.",
            )
        return current_user

    return _dependency
