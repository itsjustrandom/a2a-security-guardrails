"""Python SDK facade."""

from __future__ import annotations

import random
import time
from typing import Any

from .constants import ENFORCEMENT_ACTIONS
from .engine import SecurityEngine
from .types import EngineResult, SecurityResult
from .utils import apply_redactions

DEFAULT_OPTIONS = {
    "apply_redactions": True,
    "redaction_text": "[REDACTED]",
}


def _ensure_request_id(payload: dict[str, Any], prefix: str) -> str:
    request_id = payload.get("requestId")
    if isinstance(request_id, str) and request_id.strip():
        return request_id
    return f"{prefix}-{int(time.time() * 1000)}-{random.randint(0, 9999)}"


class SecuritySdk:
    def __init__(self, engine: SecurityEngine | None = None, options: dict[str, Any] | None = None):
        self.engine = engine or SecurityEngine()
        self.options = {**DEFAULT_OPTIONS, **(options or {})}

    def secure_input(self, payload: dict[str, Any] | None = None) -> SecurityResult:
        request = dict(payload or {})
        request["requestId"] = _ensure_request_id(request, "sdk-input")
        return self._map_result(self.engine.analyze_input(request), request)

    def secure_output(self, payload: dict[str, Any] | None = None) -> SecurityResult:
        request = dict(payload or {})
        request["requestId"] = _ensure_request_id(request, "sdk-output")
        return self._map_result(self.engine.analyze_output(request), request)

    def secure_tool_call(self, payload: dict[str, Any] | None = None) -> SecurityResult:
        request = dict(payload or {})
        request["requestId"] = _ensure_request_id(request, "sdk-tool")
        return self._map_result(self.engine.analyze_tool(request), request)

    def secure_usage(self, payload: dict[str, Any] | None = None) -> SecurityResult:
        request = dict(payload or {})
        request["requestId"] = _ensure_request_id(request, "sdk-usage")
        return self._map_result(self.engine.analyze_usage(request), request)

    def _map_result(self, engine_result: EngineResult, payload: dict[str, Any]) -> SecurityResult:
        action = engine_result.decision.action
        redactions = engine_result.decision.redactions or []
        should_block = action == ENFORCEMENT_ACTIONS["BLOCK"]
        should_require_approval = action == ENFORCEMENT_ACTIONS["REQUIRE_APPROVAL"]
        sanitized = None
        if self.options["apply_redactions"] and redactions:
            sanitized = apply_redactions(payload, redactions, self.options["redaction_text"])
        return SecurityResult(
            action=action,
            can_proceed=not should_block and not should_require_approval,
            should_block=should_block,
            should_require_approval=should_require_approval,
            should_modify=action in {ENFORCEMENT_ACTIONS["MODIFY"], ENFORCEMENT_ACTIONS["REDACT"]},
            decision=engine_result.decision,
            signals=engine_result.signals,
            analyzer_results=engine_result.analyzer_results,
            redactions=redactions,
            sanitized_payload=sanitized,
        )


def create_security_sdk(config: dict[str, Any] | None = None) -> SecuritySdk:
    config = config or {}
    return SecuritySdk(engine=config.get("engine"), options=config.get("options"))
