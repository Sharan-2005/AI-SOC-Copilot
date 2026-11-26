import json
import logging
import time
from typing import Dict, Any, Optional, List

from app.config import settings

logger = logging.getLogger("ai.gemini_client")

DEFAULT_CURRENT_MODEL = "gemini-3.8-flash"
FALLBACK_CURRENT_MODEL = "gemini-3.5-flash-lite"
DEPRECATED_PREFIXES = ("gemini-2.5-", "gemini-2.0-", "gemini-1.5-", "gemini-1.0-")


def resolve_gemini_model() -> str:
    """
    Returns an active, non-deprecated Gemini model name.
    Automatically upgrades legacy model names (e.g. gemini-2.5-*) to gemini-3.8-flash.
    """
    configured = (settings.GEMINI_MODEL or "").strip()
    if not configured:
        return DEFAULT_CURRENT_MODEL
    lower = configured.lower()
    if any(lower.startswith(prefix) for prefix in DEPRECATED_PREFIXES):
        return DEFAULT_CURRENT_MODEL
    return configured


def _classify_gemini_error(exc: Exception) -> Dict[str, Any]:
    """Maps SDK/network exceptions to standard SOC health states without leaking secrets."""
    msg = str(exc) or type(exc).__name__
    lower = msg.lower()
    if "429" in lower or "rate" in lower or "quota" in lower or "resource_exhausted" in lower:
        return {
            "status": "RATE LIMITED",
            "available": False,
            "error": "Gemini API rate limit or quota exceeded. Please retry shortly.",
        }
    if "401" in lower or "403" in lower or "api_key_invalid" in lower or "permission" in lower or "unauthenticated" in lower:
        return {
            "status": "DEGRADED",
            "available": False,
            "error": "Gemini API authentication failed. Verify GEMINI_API_KEY configuration.",
        }
    if "timeout" in lower or "timed out" in lower or "connect" in lower or "network" in lower or "dns" in lower:
        return {
            "status": "OFFLINE",
            "available": False,
            "error": "Gemini API is currently unreachable (timeout or network unavailable).",
        }
    return {
        "status": "DEGRADED",
        "available": False,
        "error": f"Gemini API error ({type(exc).__name__}).",
    }


class GeminiClientService:
    """
    Google Gemini API client built on the official `google-genai` Interactions SDK.
    Handles structured JSON responses, read-only grounded prompts, fast failover
    between current models when rate-limited, timeouts, and live health checks.
    """

    def __init__(self):
        self._last_health_check: Optional[Dict[str, Any]] = None
        self._last_health_ts: float = 0.0
        self._health_cache_ttl: float = 300.0  # 5 minutes

    @property
    def is_configured(self) -> bool:
        return bool((settings.GEMINI_API_KEY or "").strip())

    def _get_client(self):
        from google import genai
        from google.genai import types
        api_key = (settings.GEMINI_API_KEY or "").strip()
        if not api_key:
            raise ValueError("GEMINI_API_KEY is not configured.")
        return genai.Client(
            api_key=api_key,
            http_options=types.HttpOptions(
                retry_options=types.HttpRetryOptions(attempts=1)
            ),
        )

    def _candidate_models(self) -> List[str]:
        primary = resolve_gemini_model()
        if primary != FALLBACK_CURRENT_MODEL:
            return [primary, FALLBACK_CURRENT_MODEL]
        return [primary]

    def generate_structured_json(
        self,
        system_instruction: str,
        prompt: str,
        json_schema: Dict[str, Any],
    ) -> Dict[str, Any]:
        """
        Invokes Gemini Interactions API expecting a strict JSON object matching `json_schema`.
        Returns: {"ok": bool, "status": str, "model": str, "data": dict|None, "error": str|None}
        """
        models = self._candidate_models()
        if not self.is_configured:
            return {
                "ok": False,
                "status": "NOT CONFIGURED",
                "model": models[0],
                "data": None,
                "error": "GEMINI_API_KEY is not configured.",
            }

        client = self._get_client()
        last_status = "DEGRADED"
        last_error = "Gemini API unavailable."
        last_model = models[0]

        for model in models:
            last_model = model
            try:
                interaction = client.interactions.create(
                    model=model,
                    system_instruction=system_instruction,
                    input=prompt,
                    store=False,
                    timeout=settings.GEMINI_TIMEOUT_SECONDS,
                    response_format={
                        "type": "text",
                        "mime_type": "application/json",
                        "schema": json_schema,
                    },
                )
                raw_text = (getattr(interaction, "output_text", None) or "").strip()
                if not raw_text:
                    last_status = "DEGRADED"
                    last_error = "Gemini returned an empty response."
                    continue
                if raw_text.startswith("```"):
                    raw_text = raw_text.strip("`")
                    if raw_text.lower().startswith("json"):
                        raw_text = raw_text[4:].strip()
                parsed = json.loads(raw_text)
                return {
                    "ok": True,
                    "status": "ONLINE",
                    "model": model,
                    "data": parsed,
                    "error": None,
                }
            except json.JSONDecodeError:
                logger.warning(f"Gemini ({model}) returned invalid JSON")
                last_status = "DEGRADED"
                last_error = "Gemini returned malformed JSON output."
            except Exception as exc:
                classified = _classify_gemini_error(exc)
                logger.warning(f"Gemini ({model}) failed [{classified['status']}]: {type(exc).__name__}")
                last_status = classified["status"]
                last_error = classified["error"]
                if classified["status"] in ("OFFLINE", "DEGRADED") and "authentication" in last_error.lower():
                    break

        return {
            "ok": False,
            "status": last_status,
            "model": last_model,
            "data": None,
            "error": last_error,
        }

    def check_health(self, probe: bool = False) -> Dict[str, Any]:
        """
        Verifies live Gemini API connectivity without leaking secrets or wasting quota.
        """
        models = self._candidate_models()
        if not self.is_configured:
            return {
                "status": "NOT CONFIGURED",
                "configured": False,
                "connected": False,
                "model": models[0],
                "message": "GEMINI_API_KEY is not configured.",
            }

        now = time.monotonic()
        if not probe and self._last_health_check and (now - self._last_health_ts) < self._health_cache_ttl:
            return self._last_health_check

        client = self._get_client()
        result: Optional[Dict[str, Any]] = None

        for model in models:
            try:
                interaction = client.interactions.create(
                    model=model,
                    input="Reply with OK.",
                    store=False,
                    timeout=8.0,
                )
                text = (getattr(interaction, "output_text", None) or "").strip()
                if text:
                    result = {
                        "status": "ONLINE",
                        "configured": True,
                        "connected": True,
                        "model": model,
                        "message": f"Gemini API connected ({model}).",
                    }
                    break
                result = {
                    "status": "DEGRADED",
                    "configured": True,
                    "connected": False,
                    "model": model,
                    "message": "Gemini API returned empty probe response.",
                }
            except Exception as exc:
                classified = _classify_gemini_error(exc)
                result = {
                    "status": classified["status"],
                    "configured": True,
                    "connected": False,
                    "model": model,
                    "message": classified["error"],
                }
                if classified["status"] in ("OFFLINE",) or "authentication" in classified["error"].lower():
                    break

        self._last_health_check = result
        self._last_health_ts = now
        return result


gemini_client_service = GeminiClientService()
