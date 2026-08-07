"""Public dataclasses returned by the Python SDK."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any


@dataclass
class SecuritySignal:
    type: str
    detected: bool = False
    score: float = 0.0
    risk_level: str = "low"
    message: str = ""
    metadata: dict[str, Any] = field(default_factory=dict)


@dataclass
class AnalyzerResult:
    analyzer: str
    signals: list[SecuritySignal]


@dataclass
class PolicyDecision:
    action: str
    reasons: list[str]
    matched_rules: list[str] = field(default_factory=list)
    signals: list[SecuritySignal] = field(default_factory=list)
    redactions: list[dict[str, str]] | None = None
    metadata: dict[str, Any] | None = None


@dataclass
class EngineResult:
    decision: PolicyDecision
    signals: list[SecuritySignal]
    analyzer_results: list[AnalyzerResult]


@dataclass
class SecurityResult:
    action: str
    can_proceed: bool
    should_block: bool
    should_require_approval: bool
    should_modify: bool
    decision: PolicyDecision
    signals: list[SecuritySignal]
    analyzer_results: list[AnalyzerResult]
    redactions: list[dict[str, str]] = field(default_factory=list)
    sanitized_payload: dict[str, Any] | None = None
