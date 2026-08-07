"""Security engine orchestration for the Python SDK."""

from __future__ import annotations

from datetime import datetime, timezone
from typing import Any

from .detectors import analyze_output, analyze_pii, analyze_prompt, analyze_tool, analyze_usage
from .policy import DefaultPolicyEngine
from .types import AnalyzerResult, EngineResult


class SecurityEngine:
    def __init__(self, policy_engine: DefaultPolicyEngine | None = None):
        self.policy_engine = policy_engine or DefaultPolicyEngine()

    def analyze(self, context: dict[str, Any]) -> EngineResult:
        analyzer_results: list[AnalyzerResult] = [
            analyze_prompt(context),
            analyze_pii(context),
            analyze_output(context),
            analyze_tool(context),
            analyze_usage(context),
        ]
        signals = [signal for result in analyzer_results for signal in result.signals]
        decision = self.policy_engine.evaluate(context, signals)
        return EngineResult(decision=decision, signals=signals, analyzer_results=analyzer_results)

    def analyze_input(self, context: dict[str, Any]) -> EngineResult:
        return self.analyze(self._with_stage(context, "input"))

    def analyze_output(self, context: dict[str, Any]) -> EngineResult:
        return self.analyze(self._with_stage(context, "output"))

    def analyze_tool(self, context: dict[str, Any]) -> EngineResult:
        return self.analyze(self._with_stage(context, "tool"))

    def analyze_usage(self, context: dict[str, Any]) -> EngineResult:
        return self.analyze(self._with_stage(context, "usage"))

    def _with_stage(self, context: dict[str, Any], stage: str) -> dict[str, Any]:
        request = dict(context or {})
        request["stage"] = stage
        request.setdefault("timestamp", datetime.now(timezone.utc).isoformat())
        return request
