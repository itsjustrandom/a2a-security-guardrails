"""Shared constants that mirror the Node packages."""

ENFORCEMENT_ACTIONS = {
    "ALLOW": "allow",
    "BLOCK": "block",
    "REDACT": "redact",
    "MODIFY": "modify",
    "REQUIRE_APPROVAL": "require_approval",
}

RISK_LEVELS = {
    "LOW": "low",
    "MEDIUM": "medium",
    "HIGH": "high",
    "CRITICAL": "critical",
}

SIGNAL_TYPES = {
    "PROMPT_INJECTION_SCORE": "prompt_injection_score",
    "PROMPT_INJECTION_CONFIDENCE": "prompt_injection_confidence",
    "INSTRUCTION_OVERRIDE_ATTEMPT": "instruction_override_attempt",
    "JAILBREAK_DETECTED": "jailbreak_detected",
    "SYSTEM_PROMPT_REQUEST": "system_prompt_request",
    "ROLE_MANIPULATION_DETECTED": "role_manipulation_detected",
    "OBFUSCATION_DETECTED": "obfuscation_detected",
    "TOOL_ABUSE_INTENT_DETECTED": "tool_abuse_intent_detected",
    "PII_DETECTED": "pii_detected",
    "CREDENTIAL_DETECTED": "credential_detected",
    "SECRET_KEY_PATTERN_DETECTED": "secret_key_pattern_detected",
    "SECRET_EXPOSURE_RISK": "secret_exposure_risk",
    "PII_CONFIDENCE": "pii_confidence",
    "UNSAFE_OUTPUT": "unsafe_output",
    "CODE_EXECUTION_RISK": "code_execution_risk",
    "OUTPUT_RISK_CONFIDENCE": "output_risk_confidence",
    "COMMAND_INJECTION_DETECTED": "command_injection_detected",
    "SQL_INJECTION_DETECTED": "sql_injection_detected",
    "UNSAFE_HTML_DETECTED": "unsafe_html_detected",
    "TOOL_ACCESS_RISK": "tool_access_risk",
    "TOOL_RISK_CONFIDENCE": "tool_risk_confidence",
    "RESTRICTED_ACTION_REQUESTED": "restricted_action_requested",
    "RESTRICTED_TOOL_DETECTED": "restricted_tool_detected",
    "HIGH_RISK_TOOL_ACTION_DETECTED": "high_risk_tool_action_detected",
    "SENSITIVE_TOOL_ARGUMENT_DETECTED": "sensitive_tool_argument_detected",
    "TOKEN_USAGE_SCORE": "token_usage_score",
    "TOKEN_RISK_CONFIDENCE": "token_risk_confidence",
    "TOKEN_BUDGET_EXCEEDED": "token_budget_exceeded",
    "REQUEST_BURST_DETECTED": "request_burst_detected",
    "RATE_LIMIT_VIOLATION": "rate_limit_violation",
}
