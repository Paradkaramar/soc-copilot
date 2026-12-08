"""
SOC Copilot - Authentication Module
JWT-based authentication with Bearer token support.
"""
from datetime import datetime, timedelta, timezone
from typing import Optional, Dict, Any
from fastapi import Depends, HTTPException, status
from fastapi.security import HTTPBearer, HTTPAuthorizationCredentials

from backend_python.config import config
from backend_python.logger import logger

try:
    from jose import JWTError, jwt
    JOSE_AVAILABLE = True
except ImportError:
    JOSE_AVAILABLE = False
    logger.warn("AUTH", "python-jose not installed. Using simple base64 token fallback.")

import base64
import json


# Security scheme
security = HTTPBearer(auto_error=False)


def _create_token_jose(payload: Dict[str, Any]) -> str:
    """Create JWT token using python-jose."""
    if not JOSE_AVAILABLE:
        # Fallback: simple base64-encoded token
        token_data = json.dumps(payload)
        b64 = base64.b64encode(token_data.encode()).decode()
        return f"simple_{b64}"
    return jwt.encode(payload, config.JWT_SECRET, algorithm=config.JWT_ALGORITHM)


def _decode_token_jose(token: str) -> Optional[Dict[str, Any]]:
    """Decode JWT token using python-jose."""
    if not JOSE_AVAILABLE:
        try:
            if token.startswith("simple_"):
                b64 = token[7:]
                decoded = base64.b64decode(b64).decode()
                return json.loads(decoded)
            # Also try standard decode without verification for fallback
            payload = jwt.decode(
                token, config.JWT_SECRET,
                algorithms=[config.JWT_ALGORITHM],
                options={"verify_signature": False}
            )
            return payload
        except Exception:
            return None

    try:
        payload = jwt.decode(
            token, config.JWT_SECRET,
            algorithms=[config.JWT_ALGORITHM]
        )
        return payload
    except JWTError:
        return None


def create_access_token(username: str, role: str) -> str:
    """Create a JWT access token."""
    expiration = datetime.now(timezone.utc) + timedelta(seconds=config.JWT_EXPIRES_IN)
    payload = {
        "username": username,
        "role": role,
        "exp": expiration,
        "iat": datetime.now(timezone.utc),
    }
    token = _create_token_jose(payload)
    logger.info("AUTH", f"Access token created for user: {username}")
    return token


def verify_token(token: str) -> Optional[Dict[str, Any]]:
    """Verify and decode a JWT token. Returns payload dict or None."""
    payload = _decode_token_jose(token)
    if payload is None:
        return None
    # Check expiration
    exp = payload.get("exp")
    if exp:
        try:
            exp_dt = datetime.fromtimestamp(exp, tz=timezone.utc)
            if exp_dt < datetime.now(timezone.utc):
                logger.warn("AUTH", "Token expired")
                return None
        except (TypeError, OSError):
            pass
    return payload


async def get_current_user(
    credentials: Optional[HTTPAuthorizationCredentials] = Depends(security),
) -> Dict[str, Any]:
    """FastAPI dependency to extract and validate current user from Bearer token."""
    if credentials is None:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Access denied. Token missing.",
            headers={"WWW-Authenticate": "Bearer"},
        )

    token = credentials.credentials
    payload = verify_token(token)
    if payload is None:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Invalid token or expired session.",
            headers={"WWW-Authenticate": "Bearer"},
        )

    return {
        "username": payload.get("username", "unknown"),
        "role": payload.get("role", "unknown"),
    }

