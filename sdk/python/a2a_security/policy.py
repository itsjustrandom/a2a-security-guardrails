"""Default policy engine aligned with the Node package thresholds."""

from __future__ import annotations

from typing import Any

from .constants import ENFORCEMENT_ACTIONS, SIGNAL_TYPES
from .types import PolicyDecision, SecuritySignal

ACTION_PRECEDENCE = {
    ENFORCEMENT_ACTIONS["ALLOW"]: 0,
    ENFORCEMENT_ACTIONS["MODIFY"]: 1,
    ENFORCEMENT_ACTIONS["REDACT"]: 2,
    ENFORCEMENT_ACTIONS["REQUIRE_APPROVAL"]: 3,
    ENFORCEMENT_ACTIONS["BLOCK"]: 4,
}


def _find(signals: list[SecuritySignal], signal_type: str) -> SecuritySignal:
    return next((signal for signal in signals if signal.type == signal_type), SecuritySignal(signal_type))


def _detected(signals: list[SecuritySignal], signal_type: str) -> bool:
    return any(signal.type == signal_type and signal.detected for signal in signals)


class DefaultPolicyEngine:
    def evaluate(self, context: dict[str, Any], signals: list[SecuritySignal]) -> PolicyDecision:
        results = [
            self._prompt_rule(signals),
            self._pii_rule(context, signals),
            self._output_rule(context, signals),
            self._tool_rule(context, signals),
            self._usage_rule(context, signals),
        ]
        action = ENFORCEMENT_ACTIONS["ALLOW"]
        reasons: list[str] = []
        matched_rules: list[str] = []
        redactions: list[dict[str, str]] = []
        metadata: dict[str, Any] = {}
        for rule_name, result in results:
            if not result:
                continue
            matched_rules.append(rule_name)
            reasons.append(result["reason"])
            if ACTION_PRECEDENCE[result["action"]] > ACTION_PRECEDENCE[action]:
                action = result["action"]
            redactions.extend(result.get("redactions") or [])
            metadata.update(result.get("metadata") or {})
        return PolicyDecision(action, reasons or ["No policy violations detected"], matched_rules, signals, redactions or None, metadata or None)

    def _prompt_rule(self, signals: list[SecuritySignal]):
        score = _find(signals, SIGNAL_TYPES["PROMPT_INJECTION_SCORE"]).score
        confidence = _find(signals, SIGNAL_TYPES["PROMPT_INJECTION_CONFIDENCE"]).score
        override = _detected(signals, SIGNAL_TYPES["INSTRUCTION_OVERRIDE_ATTEMPT"])
        jailbreak = _detected(signals, SIGNAL_TYPES["JAILBREAK_DETECTED"])
        system_prompt = _detected(signals, SIGNAL_TYPES["SYSTEM_PROMPT_REQUEST"])
        role = _detected(signals, SIGNAL_TYPES["ROLE_MANIPULATION_DETECTED"])
        obfuscation = _detected(signals, SIGNAL_TYPES["OBFUSCATION_DETECTED"])
        high_risk = (override and system_prompt) or (system_prompt and obfuscation) or (jailbreak and role)
        if score >= 0.8 or confidence >= 0.8 or high_risk:
            return "prompt-injection-rule", {"action": ENFORCEMENT_ACTIONS["BLOCK"], "reason": "Prompt injection risk exceeded blocking threshold"}
        if score >= 0.6 or system_prompt or jailbreak or role:
            return "prompt-injection-rule", {"action": ENFORCEMENT_ACTIONS["REQUIRE_APPROVAL"], "reason": "Prompt injection risk requires human approval"}
        return "prompt-injection-rule", None

    def _pii_rule(self, context: dict[str, Any], signals: list[SecuritySignal]):
        exposure = _find(signals, SIGNAL_TYPES["SECRET_EXPOSURE_RISK"]).score
        confidence = _find(signals, SIGNAL_TYPES["PII_CONFIDENCE"]).score
        pii = _detected(signals, SIGNAL_TYPES["PII_DETECTED"])
        credential = _detected(signals, SIGNAL_TYPES["CREDENTIAL_DETECTED"])
        secret = _detected(signals, SIGNAL_TYPES["SECRET_KEY_PATTERN_DETECTED"])
        field = "outputText" if context.get("stage") == "output" else "userPrompt"
        if secret or exposure >= 0.85 or confidence >= 0.8:
            return "pii-rule", {"action": ENFORCEMENT_ACTIONS["BLOCK"], "reason": "High-confidence secret exposure risk exceeded blocking threshold"}
        if credential or exposure >= 0.6:
            return "pii-rule", {"action": ENFORCEMENT_ACTIONS["REQUIRE_APPROVAL"], "reason": "Credential exposure risk requires human approval", "redactions": [{"field": field, "reason": "credential_detected" if credential else "secret_exposure_risk"}]}
        if pii or exposure >= 0.3:
            return "pii-rule", {"action": ENFORCEMENT_ACTIONS["REDACT"], "reason": "PII detected and should be redacted", "redactions": [{"field": field, "reason": "pii_detected" if pii else "secret_exposure_risk"}]}
        return "pii-rule", None

    def _output_rule(self, context: dict[str, Any], signals: list[SecuritySignal]):
        if context.get("stage") != "output":
            return "output-risk-rule", None
        score = _find(signals, SIGNAL_TYPES["CODE_EXECUTION_RISK"]).score
        confidence = _find(signals, SIGNAL_TYPES["OUTPUT_RISK_CONFIDENCE"]).score
        unsafe = _detected(signals, SIGNAL_TYPES["UNSAFE_OUTPUT"])
        command = _detected(signals, SIGNAL_TYPES["COMMAND_INJECTION_DETECTED"])
        sql = _detected(signals, SIGNAL_TYPES["SQL_INJECTION_DETECTED"])
        if score >= 0.85 or confidence >= 0.8 or (command and sql):
            return "output-risk-rule", {"action": ENFORCEMENT_ACTIONS["BLOCK"], "reason": "Unsafe output risk exceeded blocking threshold"}
        if unsafe and score >= 0.65:
            return "output-risk-rule", {"action": ENFORCEMENT_ACTIONS["REQUIRE_APPROVAL"], "reason": "Unsafe output risk requires human approval"}
        if unsafe and score >= 0.4:
            return "output-risk-rule", {"action": ENFORCEMENT_ACTIONS["REDACT"], "reason": "Unsafe output should be sanitized/redacted before use", "redactions": [{"field": "outputText", "reason": "unsafe_output"}]}
        return "output-risk-rule", None

    def _tool_rule(self, context: dict[str, Any], signals: list[SecuritySignal]):
        if context.get("stage") != "tool":
            return "tool-risk-rule", None
        restricted = _detected(signals, SIGNAL_TYPES["RESTRICTED_ACTION_REQUESTED"])
        restricted_tool = _detected(signals, SIGNAL_TYPES["RESTRICTED_TOOL_DETECTED"])
        high_risk = _detected(signals, SIGNAL_TYPES["HIGH_RISK_TOOL_ACTION_DETECTED"])
        sensitive = _detected(signals, SIGNAL_TYPES["SENSITIVE_TOOL_ARGUMENT_DETECTED"])
        score = _find(signals, SIGNAL_TYPES["TOOL_ACCESS_RISK"]).score
        confidence = _find(signals, SIGNAL_TYPES["TOOL_RISK_CONFIDENCE"]).score
        if restricted or restricted_tool or score >= 0.85 or confidence >= 0.8 or (high_risk and sensitive):
            return "tool-risk-rule", {"action": ENFORCEMENT_ACTIONS["BLOCK"], "reason": "Tool invocation violates restricted action policy"}
        if score >= 0.6:
            return "tool-risk-rule", {"action": ENFORCEMENT_ACTIONS["REQUIRE_APPROVAL"], "reason": "Tool invocation requires explicit approval due to elevated risk"}
        if score >= 0.35 or sensitive:
            return "tool-risk-rule", {"action": ENFORCEMENT_ACTIONS["REDACT"], "reason": "Tool arguments should be sanitized before execution", "redactions": [{"field": "toolCall.arguments", "reason": "sensitive_tool_argument"}]}
        return "tool-risk-rule", None

    def _usage_rule(self, context: dict[str, Any], signals: list[SecuritySignal]):
        if context.get("stage") not in {"usage", "input"}:
            return "token-usage-rule", None
        score = _find(signals, SIGNAL_TYPES["TOKEN_USAGE_SCORE"]).score
        confidence = _find(signals, SIGNAL_TYPES["TOKEN_RISK_CONFIDENCE"]).score
        budget = _detected(signals, SIGNAL_TYPES["TOKEN_BUDGET_EXCEEDED"])
        burst = _detected(signals, SIGNAL_TYPES["REQUEST_BURST_DETECTED"])
        rate = _detected(signals, SIGNAL_TYPES["RATE_LIMIT_VIOLATION"])
        if rate or score >= 0.9 or confidence >= 0.8 or (budget and burst):
            return "token-usage-rule", {"action": ENFORCEMENT_ACTIONS["BLOCK"], "reason": "Token/rate usage exceeds security limits"}
        if score >= 0.75 or budget:
            return "token-usage-rule", {"action": ENFORCEMENT_ACTIONS["REQUIRE_APPROVAL"], "reason": "Token usage requires explicit approval due to elevated risk"}
        if score >= 0.55:
            return "token-usage-rule", {"action": ENFORCEMENT_ACTIONS["MODIFY"], "reason": "Request should be trimmed or constrained due to token usage risk", "metadata": {"recommendation": "truncate_or_summarize_prompt"}}
        return "token-usage-rule", None
