"""
SOC Copilot - AI Engine Module
Provides a Grok-backed production path for model dispatch and a safe deterministic fallback.
"""
from typing import Optional

import json

from backend_python.config import config
from backend_python.logger import logger


async def query_ai_engine(
    prompt: str,
    system_instruction: Optional[str] = None,
    is_json: bool = False,
) -> str:
    """
    Query the Grok API when a key is configured and gracefully fall back to a
    deterministic response when the model layer is unavailable.
    """
    if config.GROK_API_KEY:
        try:
            logger.info("AI_ENGINE", "Dispatching to Grok API")
            messages = []
            if system_instruction:
                messages.append({"role": "system", "content": system_instruction})
            messages.append({"role": "user", "content": prompt})

            body = {
                "model": "grok-2-latest",
                "messages": messages,
                "temperature": 0.1,
            }
            if is_json:
                body["response_format"] = {"type": "json_object"}

            import httpx

            async with httpx.AsyncClient(timeout=60.0) as client:
                resp = await client.post(
                    "https://api.x.ai/v1/chat/completions",
                    headers={
                        "Content-Type": "application/json",
                        "Authorization": f"Bearer {config.GROK_API_KEY}",
                    },
                    json=body,
                )
                if resp.status_code == 200:
                    data = resp.json()
                    text = data.get("choices", [{}])[0].get("message", {}).get("content")
                    if text:
                        logger.info("AI_ENGINE", "Response received from Grok")
                        return text.strip()
                else:
                    logger.warn("AI_ENGINE", f"Grok returned {resp.status_code}, using fallback")
        except Exception as exc:
            logger.warn("AI_ENGINE", f"Grok failed: {exc}, using deterministic fallback")

    logger.warn("AI_ENGINE", "No AI endpoints available, using deterministic fallback")
    if is_json:
        return json.dumps({
            "classification": "SEC-HIGH",
            "severity": "HIGH",
            "reasoning": "Local deterministic fallback - AI endpoints unavailable.",
            "risk_score": 85,
        })
    return (
        "Local Sandbox Agent Fallback: Core intelligence engine offline. "
        "Operating on pre-configured localized rule templates."
    )
