"""
SOC Copilot - Environment Configuration Module
Loads all configuration from environment variables with secure defaults.
"""
import os
from typing import Optional
from dotenv import load_dotenv

from backend_python.logger import logger

# Load environment variables from .env file
load_dotenv()


class ServerConfig:
    """Immutable server configuration container."""

    # Server
    PORT: int = int(os.getenv("PORT", "3000"))
    HOST: str = os.getenv("HOST", "0.0.0.0")
    NODE_ENV: str = os.getenv("NODE_ENV", "development")
    DEBUG: bool = os.getenv("DEBUG", "false").lower() == "true"

    # Database
    DATABASE_URL: Optional[str] = os.getenv("DATABASE_URL")
    DATABASE_HOST: str = os.getenv("DATABASE_HOST", "localhost")
    DATABASE_PORT: int = int(os.getenv("DATABASE_PORT", "5432"))
    DATABASE_NAME: str = os.getenv("DATABASE_NAME", "soc_copilot")
    DATABASE_USER: str = os.getenv("DATABASE_USER", "soc_copilot")
    DATABASE_PASSWORD: str = os.getenv(
        "DATABASE_PASSWORD", "soc_copilot_secure_2026"
    )

    # AI / LLM APIs
    GEMINI_API_KEY: Optional[str] = os.getenv("GEMINI_API_KEY")
    GROK_API_KEY: Optional[str] = os.getenv("GROK_API_KEY")

    # Threat Intelligence APIs
    VIRUSTOTAL_API_KEY: Optional[str] = os.getenv("VIRUSTOTAL_API_KEY")
    ABUSEIPDB_API_KEY: Optional[str] = os.getenv("ABUSEIPDB_API_KEY")
    ALIENVAULT_OTX_API_KEY: Optional[str] = os.getenv("ALIENVAULT_OTX_API_KEY")
    IPINFO_API_KEY: Optional[str] = os.getenv("IPINFO_API_KEY")
    URLSCAN_API_KEY: Optional[str] = os.getenv("URLSCAN_API_KEY")

    # JWT
    JWT_SECRET: str = os.getenv(
        "JWT_SECRET", "soc-copilot-fallback-super-secret-key-2026"
    )
    JWT_ALGORITHM: str = "HS256"
    JWT_EXPIRES_IN: int = 3600  # 1 hour in seconds

    # Rate Limiting
    RATE_LIMIT_MAX: int = int(os.getenv("RATE_LIMIT_MAX", "500"))
    RATE_LIMIT_WINDOW_MS: int = int(
        os.getenv("RATE_LIMIT_WINDOW_MS", str(15 * 60 * 1000))
    )  # 15 minutes

    @classmethod
    def log_config(cls):
        """Log the effective configuration (without secrets)."""
        logger.info("CONFIG", "Configuration loaded successfully", {
            "NODE_ENV": cls.NODE_ENV,
            "PORT": cls.PORT,
            "HOST": cls.HOST,
            "HAS_GEMINI_KEY": bool(cls.GEMINI_API_KEY),
            "HAS_GROK_KEY": bool(cls.GROK_API_KEY),
            "HAS_VIRUSTOTAL_KEY": bool(cls.VIRUSTOTAL_API_KEY),
            "HAS_ABUSEIPDB_KEY": bool(cls.ABUSEIPDB_API_KEY),
            "HAS_IPINFO_KEY": bool(cls.IPINFO_API_KEY),
            "HAS_URLSCAN_KEY": bool(cls.URLSCAN_API_KEY),
            "HAS_ALIENVAULT_KEY": bool(cls.ALIENVAULT_OTX_API_KEY),
            "HAS_DATABASE_URL": bool(cls.DATABASE_URL),
        })


config = ServerConfig()

