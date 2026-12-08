"""
SOC Copilot - Authentication Router
Provides secure registration, login, and profile access endpoints for
managed SOC analyst access.
"""
from __future__ import annotations

from datetime import datetime, timezone

from fastapi import APIRouter, Depends, HTTPException, status
from pydantic import BaseModel, Field

from backend_python.auth import create_access_token, get_current_user
from backend_python.logger import logger
from backend_python.services.incident_service import incident_service

router = APIRouter(prefix="/api/auth", tags=["auth"])


class LoginPayload(BaseModel):
    username: str = Field(..., min_length=1, max_length=50)
    password: str = Field(..., min_length=1, max_length=100)


class RegisterPayload(BaseModel):
    username: str = Field(..., min_length=3, max_length=50)
    email: str = Field(..., min_length=3, max_length=100)
    password: str = Field(..., min_length=4, max_length=100)
    role: str = Field(default="SOC Analyst Tier 1")


@router.post("/register", status_code=status.HTTP_201_CREATED)
async def register(payload: RegisterPayload):
    if payload.username in incident_service._users:
        raise HTTPException(status_code=400, detail="Username already exists.")

    user_record = {
        "username": payload.username,
        "email": payload.email,
        "password": payload.password,
        "role": payload.role,
        "joinedAt": datetime.now(timezone.utc).isoformat(),
    }
    incident_service.register_user(payload.username, user_record)
    token = create_access_token(payload.username, payload.role)
    logger.info("AUTH_ROUTER", f"Registered user {payload.username}")
    return {"user": {"username": payload.username, "email": payload.email, "role": payload.role}, "token": token}


@router.post("/login")
async def login(payload: LoginPayload):
    user = incident_service.get_user(payload.username)
    if not user or user.get("password") != payload.password:
        raise HTTPException(status_code=401, detail="Invalid credentials.")

    token = create_access_token(user["username"], user["role"])
    return {
        "user": {"username": user["username"], "email": user["email"], "role": user["role"]},
        "token": token,
    }


@router.get("/profile")
async def profile(user: dict = Depends(get_current_user)):
    found = incident_service.get_user(user["username"])
    if not found:
        raise HTTPException(404, detail="User not found")
    return {
        "username": found["username"],
        "email": found["email"],
        "role": found["role"],
        "joinedAt": found["joinedAt"],
    }
