"""
SOC Copilot - Pydantic Schemas / Models for API validation and serialization.
"""
from datetime import datetime
from typing import Optional, List, Dict, Any, Literal
from pydantic import BaseModel, Field, EmailStr, field_validator
import re


# =============================================================================
# Authentication Schemas
# =============================================================================

class LoginRequest(BaseModel):
    username: str = Field(..., min_length=1, max_length=50)
    password: str = Field(..., min_length=1, max_length=100)


class RegisterRequest(BaseModel):
    username: str = Field(..., min_length=3, max_length=50, pattern=r'^[a-zA-Z0-9_]+$')
    email: str = Field(..., max_length=100)
    password: str = Field(..., min_length=4, max_length=100)
    role: Optional[str] = Field(default="SOC Analyst Tier 1", max_length=50)


class UserResponse(BaseModel):
    username: str
    email: str
    role: str
    joined_at: str = ""


class AuthResponse(BaseModel):
    user: UserResponse
    token: str


# =============================================================================
# Incident Schemas
# =============================================================================

class LogPayload(BaseModel):
    title: str = Field(..., min_length=1, max_length=500, description="Incident title")
    raw_logs: str = Field(..., min_length=1, description="Raw log text content")


class ApprovePayload(BaseModel):
    action: str = Field(..., min_length=1)
    approved: bool
    analyst: str = Field(..., min_length=1)


class StepPayload(BaseModel):
    nextNode: Optional[str] = Field(default=None, description="Optional specific agent node to execute")


class ChatPayload(BaseModel):
    message: str = Field(..., min_length=1)


# =============================================================================
# Agent State Schemas (for incident state)
# =============================================================================

class IOCEntrySchema(BaseModel):
    type: Literal["IP", "Hash", "Domain", "URL", "Registry", "Process", "Command"]
    value: str
    source: str = ""
    reputation: Literal["malicious", "suspicious", "clean", "unknown"] = "unknown"
    enrichment_data: Optional[Dict[str, Any]] = None
    findings: str = ""


class MITREMappingSchema(BaseModel):
    tactic: str
    technique: str
    subtechnique: Optional[str] = None
    evidence: str = ""
    confidence: int = Field(default=0, ge=0, le=100)


class HypothesisSchema(BaseModel):
    statement: str
    status: Literal["active", "validated", "rejected"] = "active"
    evidence: List[str] = []
    reasoning: str = ""


class TimelineEventSchema(BaseModel):
    timestamp: str = ""
    event: str = ""
    severity: str = "LOW"
    source: str = ""
    details: str = ""


class AttackStageSchema(BaseModel):
    stage: Literal[
        "Initial Access", "Execution", "Persistence", "Privilege Escalation",
        "Defense Evasion", "Credential Access", "Discovery", "Lateral Movement",
        "Collection", "Exfiltration", "Impact"
    ]
    confidence: int = Field(default=0, ge=0, le=100)
    evidence: List[str] = []
    reasoning: str = ""
    affectedAssets: List[str] = []
    iocs: List[str] = []
    recommendations: List[str] = []


class PredictionEntrySchema(BaseModel):
    action: str
    probability: float = Field(default=0.0, ge=0.0, le=1.0)
    mitreTactic: str = ""
    reasoning: str = ""
    preventionSigmaQuery: Optional[str] = None


class DetectionRuleSchema(BaseModel):
    type: Literal["Sigma", "YARA", "KQL", "Splunk", "Elastic", "Suricata"]
    name: str
    content: str
    description: str = ""


class ApprovalEntrySchema(BaseModel):
    approved: bool
    analyst: str
    timestamp: str = ""


class AuditTrailEntrySchema(BaseModel):
    timestamp: str = ""
    agent: str = ""
    action: str = ""
    details: str = ""


class IncidentStateSchema(BaseModel):
    id: str
    title: str
    description: str = ""
    raw_logs: str = ""
    status: Literal["new", "triaging", "enriching", "investigating", "generating_report", "completed", "waiting_approval"] = "new"
    current_agent: str = "Supervisor"
    logs_analyzed: int = 0
    risk_score: int = Field(default=0, ge=0, le=100)
    confidence_score: int = Field(default=0, ge=0, le=100)

    triage_details: Optional[Dict[str, Any]] = None
    iocs: List[IOCEntrySchema] = []
    mitre_mappings: List[MITREMappingSchema] = []
    hypotheses: List[HypothesisSchema] = []
    timeline: List[TimelineEventSchema] = []
    attack_story: Optional[List[AttackStageSchema]] = None
    predictions: Optional[List[PredictionEntrySchema]] = None
    detection_rules: Optional[List[DetectionRuleSchema]] = None

    approvals_required: List[str] = []
    approvals_granted: Dict[str, ApprovalEntrySchema] = {}

    audit_trail: List[AuditTrailEntrySchema] = []

    class Config:
        extra = "allow"


# =============================================================================
# Health/Success Responses
# =============================================================================

class HealthResponse(BaseModel):
    status: str = "ok"
    timestamp: str = ""
    environment: str = "development"
    api_version: str = "1.0.0"
    gemini_connected: bool = False


class ErrorResponse(BaseModel):
    error: str
    message: Optional[str] = None

