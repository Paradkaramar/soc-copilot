-- SOC Copilot PostgreSQL Database Schema
-- Run this script to initialize the database

-- Enable UUID extension
CREATE EXTENSION IF NOT EXISTS "uuid-ossp";

-- Users table
CREATE TABLE IF NOT EXISTS users (
    id SERIAL PRIMARY KEY,
    username VARCHAR(50) UNIQUE NOT NULL,
    email VARCHAR(100) UNIQUE NOT NULL,
    password_hash VARCHAR(255) NOT NULL,
    role VARCHAR(50) DEFAULT 'SOC Analyst Tier 1',
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
);

-- Incidents table
CREATE TABLE IF NOT EXISTS incidents (
    id VARCHAR(50) PRIMARY KEY,
    title VARCHAR(255) NOT NULL,
    description TEXT,
    raw_logs TEXT NOT NULL,
    status VARCHAR(50) DEFAULT 'new',
    current_agent VARCHAR(100),
    logs_analyzed INTEGER DEFAULT 0,
    risk_score INTEGER DEFAULT 0,
    confidence_score INTEGER DEFAULT 0,
    triage_details JSONB,
    hypotheses JSONB DEFAULT '[]',
    timeline JSONB DEFAULT '[]',
    attack_story JSONB DEFAULT '[]',
    predictions JSONB DEFAULT '[]',
    detection_rules JSONB DEFAULT '[]',
    approvals_required JSONB DEFAULT '[]',
    approvals_granted JSONB DEFAULT '{}',
    audit_trail JSONB DEFAULT '[]',
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
);

-- IOCs table
CREATE TABLE IF NOT EXISTS iocs (
    id SERIAL PRIMARY KEY,
    incident_id VARCHAR(50) REFERENCES incidents(id) ON DELETE CASCADE,
    type VARCHAR(20) NOT NULL,
    value VARCHAR(500) NOT NULL,
    source VARCHAR(255),
    reputation VARCHAR(20) DEFAULT 'unknown',
    enrichment_data JSONB DEFAULT '{}',
    findings TEXT,
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
);

-- MITRE Mappings table
CREATE TABLE IF NOT EXISTS mitre_mappings (
    id SERIAL PRIMARY KEY,
    incident_id VARCHAR(50) REFERENCES incidents(id) ON DELETE CASCADE,
    tactic VARCHAR(100) NOT NULL,
    technique VARCHAR(255) NOT NULL,
    subtechnique VARCHAR(255),
    evidence TEXT,
    confidence INTEGER DEFAULT 0,
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
);

-- Parsed logs table
CREATE TABLE IF NOT EXISTS parsed_logs (
    id SERIAL PRIMARY KEY,
    incident_id VARCHAR(50) REFERENCES incidents(id) ON DELETE CASCADE,
    timestamp TIMESTAMP,
    source_ip VARCHAR(45),
    dest_ip VARCHAR(45),
    username VARCHAR(100),
    event_type VARCHAR(255),
    severity VARCHAR(20),
    process_name VARCHAR(255),
    url TEXT,
    domain VARCHAR(255),
    raw_text TEXT,
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
);

-- Chat history table
CREATE TABLE IF NOT EXISTS chat_history (
    id SERIAL PRIMARY KEY,
    incident_id VARCHAR(50) REFERENCES incidents(id) ON DELETE CASCADE,
    role VARCHAR(20) NOT NULL,
    content TEXT NOT NULL,
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
);

-- Attack detections table
CREATE TABLE IF NOT EXISTS attack_detections (
    id SERIAL PRIMARY KEY,
    incident_id VARCHAR(50) REFERENCES incidents(id) ON DELETE CASCADE,
    type VARCHAR(255) NOT NULL,
    severity VARCHAR(20) NOT NULL,
    description TEXT,
    evidence TEXT,
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
);

-- Reports table
CREATE TABLE IF NOT EXISTS reports (
    id SERIAL PRIMARY KEY,
    incident_id VARCHAR(50) REFERENCES incidents(id) ON DELETE CASCADE,
    report_type VARCHAR(50) NOT NULL,
    content TEXT,
    file_path VARCHAR(500),
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
);

-- Create indexes for performance
CREATE INDEX IF NOT EXISTS idx_incidents_status ON incidents(status);
CREATE INDEX IF NOT EXISTS idx_incidents_created_at ON incidents(created_at);
CREATE INDEX IF NOT EXISTS idx_iocs_incident_id ON iocs(incident_id);
CREATE INDEX IF NOT EXISTS idx_iocs_type ON iocs(type);
CREATE INDEX IF NOT EXISTS idx_iocs_reputation ON iocs(reputation);
CREATE INDEX IF NOT EXISTS idx_mitre_incident_id ON mitre_mappings(incident_id);
CREATE INDEX IF NOT EXISTS idx_parsed_logs_incident_id ON parsed_logs(incident_id);
CREATE INDEX IF NOT EXISTS idx_chat_history_incident_id ON chat_history(incident_id);
CREATE INDEX IF NOT EXISTS idx_attack_detections_incident_id ON attack_detections(incident_id);

-- Insert default admin user (password: adminpassword)
INSERT INTO users (username, email, password_hash, role)
VALUES ('admin', 'admin@soc-copilot.security', 'adminpassword', 'Lead Security Analyst')
ON CONFLICT (username) DO NOTHING;
