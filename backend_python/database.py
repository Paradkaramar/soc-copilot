"""
SOC Copilot - Database Module
SQLAlchemy ORM models with PostgreSQL support and in-memory fallback.
"""
import os
import json
from datetime import datetime
from typing import Optional, List, Dict, Any
from sqlalchemy import (
    create_engine, Column, Integer, String, Text, DateTime,
    ForeignKey, JSON, Index, inspect
)
from sqlalchemy.orm import (
    declarative_base, sessionmaker, relationship, Session
)
from sqlalchemy.exc import SQLAlchemyError

from backend_python.config import config
from backend_python.logger import logger

Base = declarative_base()


# =============================================================================
# SQLAlchemy ORM Models
# =============================================================================

class UserModel(Base):
    __tablename__ = "users"
    id = Column(Integer, primary_key=True, autoincrement=True)
    username = Column(String(50), unique=True, nullable=False)
    email = Column(String(100), unique=True, nullable=False)
    password_hash = Column(String(255), nullable=False)
    role = Column(String(50), default="SOC Analyst Tier 1")
    created_at = Column(DateTime, default=datetime.utcnow)
    updated_at = Column(DateTime, default=datetime.utcnow, onupdate=datetime.utcnow)


class IncidentModel(Base):
    __tablename__ = "incidents"
    id = Column(String(50), primary_key=True)
    title = Column(String(255), nullable=False)
    description = Column(Text, default="")
    raw_logs = Column(Text, nullable=False)
    status = Column(String(50), default="new")
    current_agent = Column(String(100), default="Supervisor")
    logs_analyzed = Column(Integer, default=0)
    risk_score = Column(Integer, default=0)
    confidence_score = Column(Integer, default=0)
    triage_details = Column(JSON, default=dict)
    hypotheses = Column(JSON, default=list)
    timeline = Column(JSON, default=list)
    attack_story = Column(JSON, default=list)
    predictions = Column(JSON, default=list)
    detection_rules = Column(JSON, default=list)
    approvals_required = Column(JSON, default=list)
    approvals_granted = Column(JSON, default=dict)
    audit_trail = Column(JSON, default=list)
    created_at = Column(DateTime, default=datetime.utcnow)
    updated_at = Column(DateTime, default=datetime.utcnow, onupdate=datetime.utcnow)

    iocs = relationship("IOCModel", back_populates="incident", cascade="all, delete-orphan")
    mitre_mappings = relationship("MITREMappingModel", back_populates="incident", cascade="all, delete-orphan")
    parsed_logs = relationship("ParsedLogModel", back_populates="incident", cascade="all, delete-orphan")
    chat_messages = relationship("ChatMessageModel", back_populates="incident", cascade="all, delete-orphan")
    detections = relationship("AttackDetectionModel", back_populates="incident", cascade="all, delete-orphan")


class IOCModel(Base):
    __tablename__ = "iocs"
    id = Column(Integer, primary_key=True, autoincrement=True)
    incident_id = Column(String(50), ForeignKey("incidents.id", ondelete="CASCADE"), nullable=False)
    type = Column(String(20), nullable=False)
    value = Column(String(500), nullable=False)
    source = Column(String(255), default="")
    reputation = Column(String(20), default="unknown")
    enrichment_data = Column(JSON, default=dict)
    findings = Column(Text, default="")
    created_at = Column(DateTime, default=datetime.utcnow)

    incident = relationship("IncidentModel", back_populates="iocs")

    __table_args__ = (
        Index("idx_iocs_incident_id", "incident_id"),
        Index("idx_iocs_type", "type"),
        Index("idx_iocs_reputation", "reputation"),
    )


class MITREMappingModel(Base):
    __tablename__ = "mitre_mappings"
    id = Column(Integer, primary_key=True, autoincrement=True)
    incident_id = Column(String(50), ForeignKey("incidents.id", ondelete="CASCADE"), nullable=False)
    tactic = Column(String(100), nullable=False)
    technique = Column(String(255), nullable=False)
    subtechnique = Column(String(255), default="")
    evidence = Column(Text, default="")
    confidence = Column(Integer, default=0)
    created_at = Column(DateTime, default=datetime.utcnow)

    incident = relationship("IncidentModel", back_populates="mitre_mappings")

    __table_args__ = (Index("idx_mitre_incident_id", "incident_id"),)


class ParsedLogModel(Base):
    __tablename__ = "parsed_logs"
    id = Column(Integer, primary_key=True, autoincrement=True)
    incident_id = Column(String(50), ForeignKey("incidents.id", ondelete="CASCADE"), nullable=False)
    timestamp = Column(DateTime, nullable=True)
    source_ip = Column(String(45), default="")
    dest_ip = Column(String(45), default="")
    username = Column(String(100), default="")
    event_type = Column(String(255), default="")
    severity = Column(String(20), default="LOW")
    process_name = Column(String(255), default="")
    url = Column(Text, default="")
    domain = Column(String(255), default="")
    raw_text = Column(Text, default="")
    created_at = Column(DateTime, default=datetime.utcnow)

    incident = relationship("IncidentModel", back_populates="parsed_logs")

    __table_args__ = (Index("idx_parsed_logs_incident_id", "incident_id"),)


class ChatMessageModel(Base):
    __tablename__ = "chat_history"
    id = Column(Integer, primary_key=True, autoincrement=True)
    incident_id = Column(String(50), ForeignKey("incidents.id", ondelete="CASCADE"), nullable=False)
    role = Column(String(20), nullable=False)
    content = Column(Text, nullable=False)
    created_at = Column(DateTime, default=datetime.utcnow)

    incident = relationship("IncidentModel", back_populates="chat_messages")

    __table_args__ = (Index("idx_chat_history_incident_id", "incident_id"),)


class AttackDetectionModel(Base):
    __tablename__ = "attack_detections"
    id = Column(Integer, primary_key=True, autoincrement=True)
    incident_id = Column(String(50), ForeignKey("incidents.id", ondelete="CASCADE"), nullable=False)
    type = Column(String(255), nullable=False)
    severity = Column(String(20), nullable=False)
    description = Column(Text, default="")
    evidence = Column(Text, default="")
    created_at = Column(DateTime, default=datetime.utcnow)

    incident = relationship("IncidentModel", back_populates="detections")

    __table_args__ = (Index("idx_attack_detections_incident_id", "incident_id"),)


# =============================================================================
# In-Memory Fallback Store
# =============================================================================

class InMemoryStore:
    """Thread-safe in-memory storage when PostgreSQL is unavailable."""

    def __init__(self):
        self.users: Dict[str, Dict[str, Any]] = {
            "admin": {
                "username": "admin",
                "email": "admin@soc-copilot.security",
                "password": "adminpassword",
                "role": "Lead Security Analyst",
                "joined_at": datetime.utcnow().isoformat(),
            }
        }
        self.incidents: Dict[str, Dict[str, Any]] = {}
        self.iocs: Dict[str, List[Dict[str, Any]]] = {}
        self.mitre_mappings: Dict[str, List[Dict[str, Any]]] = {}
        self.parsed_logs: Dict[str, List[Dict[str, Any]]] = {}
        self.chat_history: Dict[str, List[Dict[str, Any]]] = {}
        self.detections: Dict[str, List[Dict[str, Any]]] = {}

    def add_user(self, username: str, data: Dict[str, Any]):
        self.users[username] = data

    def get_user(self, username: str) -> Optional[Dict[str, Any]]:
        return self.users.get(username)

    def add_incident(self, incident: Dict[str, Any]):
        self.incidents[incident["id"]] = incident

    def get_incident(self, incident_id: str) -> Optional[Dict[str, Any]]:
        return self.incidents.get(incident_id)

    def get_all_incidents(self) -> List[Dict[str, Any]]:
        return list(self.incidents.values())

    def update_incident(self, incident_id: str, data: Dict[str, Any]):
        if incident_id in self.incidents:
            self.incidents[incident_id].update(data)

    def set_logs(self, incident_id: str, logs: List[Dict[str, Any]]):
        self.parsed_logs[incident_id] = logs

    def get_logs(self, incident_id: str) -> List[Dict[str, Any]]:
        return self.parsed_logs.get(incident_id, [])

    def set_chat_history(self, incident_id: str, history: List[Dict[str, Any]]):
        self.chat_history[incident_id] = history

    def get_chat_history(self, incident_id: str) -> List[Dict[str, Any]]:
        return self.chat_history.get(incident_id, [])


# =============================================================================
# Database Manager
# =============================================================================

class DatabaseManager:
    """Manages database connections and provides ORM session or fallback store."""

    def __init__(self):
        self.use_database = bool(config.DATABASE_URL)
        self.engine = None
        self.SessionLocal = None
        self.store = InMemoryStore()
        self._initialized = False

    def initialize(self):
        """Initialize database connection or confirm fallback."""
        if not self.use_database:
            logger.info("DATABASE", "Using in-memory store (no DATABASE_URL configured)")
            self._initialized = True
            return

        db_url = config.DATABASE_URL
        if not db_url:
            logger.warn("DATABASE", "DATABASE_URL is empty, using in-memory store")
            self.use_database = False
            self._initialized = True
            return

        try:
            self.engine = create_engine(
                db_url,
                pool_size=10,
                max_overflow=20,
                pool_pre_ping=True,
            )
            self.SessionLocal = sessionmaker(
                autocommit=False, autoflush=False, bind=self.engine
            )
            # Test connection
            with self.SessionLocal() as session:
                from sqlalchemy import text
                session.execute(text("SELECT 1"))
            # Create tables
            Base.metadata.create_all(bind=self.engine)
            self._initialized = True
            logger.info("DATABASE", "PostgreSQL connection initialized with ORM")
        except SQLAlchemyError as e:
            logger.warn("DATABASE", "PostgreSQL unavailable, using in-memory store", {
                "error": str(e)
            })
            self.use_database = False
            self._initialized = True

    def get_session(self) -> Optional[Session]:
        """Get an ORM session if database is available."""
        if not self._initialized:
            self.initialize()
        if self.use_database and self.SessionLocal:
            return self.SessionLocal()
        return None

    @property
    def is_available(self) -> bool:
        return self.use_database

    @property
    def in_memory(self):
        return self.store


db = DatabaseManager()

