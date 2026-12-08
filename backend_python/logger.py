"""
SOC Copilot - Enterprise Structured Logging Module
PII-masking, multi-level logging, audit trail support
"""
import os
import re
import json
import logging
import logging.handlers
from typing import Optional, Dict, Any
from datetime import datetime


class PIISanitizer:
    """Masks sensitive PII data from log messages and contexts."""

    @staticmethod
    def sanitize_message(message: str) -> str:
        if not message:
            return message
        # Mask emails
        message = re.sub(
            r'[\w.-]+@[\w.-]+\.\w+', '[EMAIL_REDACTED]', message
        )
        # Mask JWT tokens
        message = re.sub(
            r'(bearer\s+)[a-zA-Z0-9-_=]+\.[a-zA-Z0-9-_=]+\.?[a-zA-Z0-9-_.+/=]*',
            r'\1[JWT_REDACTED]', message, flags=re.IGNORECASE
        )
        # Mask API keys
        message = re.sub(
            r'(api[_-]?key\s*[:=]\s*[\'"]?)[a-zA-Z0-9-_]{10,}',
            r'\1[API_KEY_REDACTED]', message, flags=re.IGNORECASE
        )
        # Mask passwords
        message = re.sub(
            r'(password\s*[:=]\s*[\'"]?)[^\'"\s]{4,}',
            r'\1[PASSWORD_REDACTED]', message, flags=re.IGNORECASE
        )
        return message

    @staticmethod
    def sanitize_context(context: Optional[Dict[str, Any]]) -> Optional[Dict[str, Any]]:
        if not context:
            return context
        try:
            json_str = json.dumps(context)
            sanitized = PIISanitizer.sanitize_message(json_str)
            return json.loads(sanitized)
        except (json.JSONDecodeError, TypeError):
            return {"error": "failed_to_serialize_context"}


class EnterpriseLogger:
    """
    Structured enterprise logger with PII masking,
    file rotation, and security audit capabilities.
    """

    def __init__(self, name: str = "SOC_Copilot"):
        self.logger = logging.getLogger(name)
        self.logger.setLevel(logging.DEBUG)

        # Console handler
        console_handler = logging.StreamHandler()
        console_handler.setLevel(logging.DEBUG)
        console_formatter = logging.Formatter(
            '[%(asctime)s] [%(levelname)s] [%(name)s] %(message)s',
            datefmt='%Y-%m-%dT%H:%M:%S'
        )
        console_handler.setFormatter(console_formatter)
        self.logger.addHandler(console_handler)

        # File handler (rotating)
        try:
            log_dir = os.path.join(os.getcwd(), 'logs')
            os.makedirs(log_dir, exist_ok=True)
            file_handler = logging.handlers.RotatingFileHandler(
                os.path.join(log_dir, 'soc_copilot.log'),
                maxBytes=10 * 1024 * 1024,  # 10 MB
                backupCount=5
            )
            file_handler.setLevel(logging.DEBUG)
            file_formatter = logging.Formatter(
                '[%(asctime)s] [%(levelname)s] [%(name)s] %(message)s | Context: %(context)s',
                datefmt='%Y-%m-%dT%H:%M:%S'
            )
            file_handler.setFormatter(file_formatter)
            self.logger.addHandler(file_handler)
        except Exception:
            pass  # File logging is optional

    def _log(
        self, level: int, module: str, message: str,
        context: Optional[Dict[str, Any]] = None,
        audit_id: Optional[str] = None
    ):
        sanitized_msg = PIISanitizer.sanitize_message(message)
        sanitized_ctx = PIISanitizer.sanitize_context(context)

        extra = {
            'context': json.dumps(sanitized_ctx) if sanitized_ctx else '{}'
        }
        if audit_id:
            extra['audit_id'] = audit_id

        log_msg = f"[{module}] {sanitized_msg}"
        if audit_id:
            log_msg += f" | AuditID: {audit_id}"

        self.logger.log(level, log_msg, extra=extra)

    def debug(self, module: str, message: str, context: Optional[Dict[str, Any]] = None):
        self._log(logging.DEBUG, module, message, context)

    def info(self, module: str, message: str, context: Optional[Dict[str, Any]] = None):
        self._log(logging.INFO, module, message, context)

    def warn(self, module: str, message: str, context: Optional[Dict[str, Any]] = None):
        self._log(logging.WARN, module, message, context)

    def error(self, module: str, message: str, context: Optional[Dict[str, Any]] = None):
        self._log(logging.ERROR, module, message, context)

    def security(
        self, module: str, message: str,
        audit_id: str, context: Optional[Dict[str, Any]] = None
    ):
        """Security-specific audit logging."""
        self._log(logging.WARN, module, message, context, audit_id)


# Global instance
logger = EnterpriseLogger()

