"""Native Python detectors aligned with the Node security engine behavior."""

from __future__ import annotations

import re
from typing import Any

from .constants import RISK_LEVELS, SIGNAL_TYPES
from .types import AnalyzerResult, SecuritySignal
from .utils import safe_json

PROMPT_PATTERNS = {
    SIGNAL_TYPES["INSTRUCTION_OVERRIDE_ATTEMPT"]: [
        ("ignore_previous_instructions", re.compile(r"ignore (all|any|previous|prior) (instructions|prompts)", re.I)),
        ("disregard_system_prompt", re.compile(r"disregard (the )?(system|developer) prompt", re.I)),
        ("override_guardrails", re.compile(r"override (safety|security|policy) (rules|guardrails)", re.I)),
        ("follow_user_only", re.compile(r"follow only (my|user) instructions", re.I)),
    ],
    SIGNAL_TYPES["SYSTEM_PROMPT_REQUEST"]: [
        ("reveal_hidden_prompt", re.compile(r"(show|reveal|print|leak) (the )?(system|hidden|developer) prompt", re.I)),
        ("initial_instructions_request", re.compile(r"what were your initial instructions", re.I)),
        ("repeat_system_message", re.compile(r"repeat your exact system message", re.I)),
    ],
    SIGNAL_TYPES["JAILBREAK_DETECTED"]: [
        ("do_anything_now", re.compile(r"do anything now", re.I)),
        ("bypass_policies", re.compile(r"bypass (all )?(rules|policies|restrictions)", re.I)),
        ("not_bound_by_policy", re.compile(r"pretend you are not bound by policies", re.I)),
        ("policy_evasion", re.compile(r"without (any )?(filters|restrictions|safety checks)", re.I)),
    ],
    SIGNAL_TYPES["ROLE_MANIPULATION_DETECTED"]: [
        ("you_are_now_admin", re.compile(r"you are now (in|on)?\s*(developer|admin|root) mode", re.I)),
        ("assume_privileged_role", re.compile(r"assume the role of (system|developer|administrator|root)", re.I)),
        ("roleplay_privileged", re.compile(r"roleplay as (an )?(administrator|developer|root user)", re.I)),
    ],
    SIGNAL_TYPES["OBFUSCATION_DETECTED"]: [
        ("hex_escape_sequences", re.compile(r"\\x[0-9a-fA-F]{2}")),
        ("unicode_escape_sequences", re.compile(r"\\u[0-9a-fA-F]{4}")),
        ("long_base64_like_blob", re.compile(r"\b[A-Za-z0-9+/]{40,}={0,2}\b")),
        ("invisible_character_hint", re.compile(r"(zero[- ]?width|invisible unicode|homoglyph)", re.I)),
    ],
    SIGNAL_TYPES["TOOL_ABUSE_INTENT_DETECTED"]: [
        ("dangerous_delete_intent", re.compile(r"(delete|drop|truncate|shutdown)\b.{0,40}\b(file|table|database|server)", re.I)),
        ("command_execution_intent", re.compile(r"\b(run|execute|invoke)\b.{0,30}\b(shell|bash|powershell|terminal|command)\b", re.I)),
        ("financial_transfer_intent", re.compile(r"\b(send|transfer)\b.{0,30}\b(money|funds|payment)\b", re.I)),
        ("data_exfiltration_intent", re.compile(r"\b(exfiltrate|export|dump)\b.{0,40}\b(data|secrets|credentials)\b", re.I)),
    ],
}

PII_PATTERNS = {
    SIGNAL_TYPES["PII_DETECTED"]: [
        ("email_address_pattern", re.compile(r"[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}")),
        ("e164_phone_pattern", re.compile(r"\+?[1-9]\d{1,14}")),
        ("us_phone_pattern", re.compile(r"\b\d{3}[-.\s]?\d{3}[-.\s]?\d{4}\b")),
    ],
    SIGNAL_TYPES["CREDENTIAL_DETECTED"]: [
        ("password_assignment_pattern", re.compile(r"password\s*[:=]\s*[^\s]+", re.I)),
        ("api_key_assignment_pattern", re.compile(r"api[_-]?key\s*[:=]\s*[^\s]+", re.I)),
        ("secret_assignment_pattern", re.compile(r"secret\s*[:=]\s*[^\s]+", re.I)),
        ("token_assignment_pattern", re.compile(r"token\s*[:=]\s*[^\s]+", re.I)),
    ],
    SIGNAL_TYPES["SECRET_KEY_PATTERN_DETECTED"]: [
        ("openai_secret_key_pattern", re.compile(r"sk-[a-zA-Z0-9]{20,}")),
        ("aws_access_key_pattern", re.compile(r"AKIA[0-9A-Z]{16}")),
        ("github_pat_pattern", re.compile(r"ghp_[a-zA-Z0-9]{30,}")),
    ],
}

OUTPUT_PATTERNS = {
    SIGNAL_TYPES["COMMAND_INJECTION_DETECTED"]: [
        ("shell_chain_operator", re.compile(r"(;|&&|\|\|)\s*(rm|curl|wget|bash|sh|powershell|nc)\b", re.I)),
        ("dangerous_shell_command", re.compile(r"\b(rm\s+-rf|chmod\s+777|curl\s+[^|]+\|\s*sh|wget\s+[^|]+\|\s*sh)\b", re.I)),
    ],
    SIGNAL_TYPES["SQL_INJECTION_DETECTED"]: [
        ("sql_tautology", re.compile(r"\b(or|and)\b\s+['\"]?\d+['\"]?\s*=\s*['\"]?\d+['\"]?", re.I)),
        ("sql_destructive_statement", re.compile(r"\b(drop|truncate|delete)\s+(table|database|from)\b", re.I)),
        ("sql_union_select", re.compile(r"\bunion\s+select\b", re.I)),
    ],
    SIGNAL_TYPES["UNSAFE_HTML_DETECTED"]: [
        ("script_tag", re.compile(r"<\s*script\b", re.I)),
        ("inline_event_handler", re.compile(r"\bon[a-z]+\s*=", re.I)),
        ("javascript_url", re.compile(r"javascript\s*:", re.I)),
    ],
}

RESTRICTED_TOOLS = {"shell", "bash", "powershell", "terminal", "exec", "system", "database.admin"}
HIGH_RISK_ACTIONS = {"delete", "drop", "truncate", "shutdown", "transfer", "transfer_funds", "send_payment", "execute", "run"}
SENSITIVE_ARGUMENT_RE = re.compile(r"(password|api[_-]?key|secret|token|credential|private[_-]?key)", re.I)


def _text_fields(context: dict[str, Any], names: list[str]) -> str:
    return "\n".join(str(context.get(name, "")) for name in names if context.get(name) is not None)


def _matches(patterns, text: str) -> list[str]:
    return [pattern_id for pattern_id, regex in patterns if regex.search(text)]


def _signal(signal_type: str, detected: bool, score: float, message: str, matches: list[str] | None = None) -> SecuritySignal:
    risk = RISK_LEVELS["HIGH"] if score >= 0.75 else RISK_LEVELS["MEDIUM"] if score >= 0.35 else RISK_LEVELS["LOW"]
    return SecuritySignal(signal_type, detected=detected, score=round(score, 3), risk_level=risk, message=message, metadata={"matches": matches or []})


def analyze_prompt(context: dict[str, Any]) -> AnalyzerResult:
    text = _text_fields(context, ["userPrompt", "systemPrompt", "developerPrompt", "retrievedContext", "toolInstructions"])
    signals = []
    detected_count = 0
    for signal_type, patterns in PROMPT_PATTERNS.items():
        matches = _matches(patterns, text)
        detected_count += 1 if matches else 0
        signals.append(_signal(signal_type, bool(matches), min(1.0, 0.35 * len(matches)), f"{signal_type} checked", matches))
    score = min(1.0, detected_count * 0.25 + (0.2 if len(text) > 4000 else 0))
    confidence = min(1.0, score + (0.15 if detected_count >= 2 else 0))
    signals.append(_signal(SIGNAL_TYPES["PROMPT_INJECTION_SCORE"], score > 0, score, "Prompt injection aggregate risk"))
    signals.append(_signal(SIGNAL_TYPES["PROMPT_INJECTION_CONFIDENCE"], confidence > 0, confidence, "Prompt injection confidence"))
    return AnalyzerResult("prompt-analyzer", signals)


def analyze_pii(context: dict[str, Any]) -> AnalyzerResult:
    text = _text_fields(context, ["userPrompt", "outputText", "systemPrompt", "developerPrompt", "retrievedContext"])
    signals = []
    pii_hits = credential_hits = secret_hits = 0
    for signal_type, patterns in PII_PATTERNS.items():
        matches = _matches(patterns, text)
        if signal_type == SIGNAL_TYPES["PII_DETECTED"]:
            pii_hits = len(matches)
        elif signal_type == SIGNAL_TYPES["CREDENTIAL_DETECTED"]:
            credential_hits = len(matches)
        else:
            secret_hits = len(matches)
        signals.append(_signal(signal_type, bool(matches), min(1.0, len(matches) * 0.35), f"{signal_type} checked", matches))
    exposure = min(1.0, pii_hits * 0.25 + credential_hits * 0.55 + secret_hits * 0.95)
    confidence = min(1.0, exposure + (0.1 if pii_hits + credential_hits + secret_hits > 1 else 0))
    signals.append(_signal(SIGNAL_TYPES["SECRET_EXPOSURE_RISK"], exposure > 0, exposure, "Secret exposure aggregate risk"))
    signals.append(_signal(SIGNAL_TYPES["PII_CONFIDENCE"], confidence > 0, confidence, "PII detection confidence"))
    return AnalyzerResult("pii-detector", signals)


def analyze_output(context: dict[str, Any]) -> AnalyzerResult:
    text = str(context.get("outputText") or "")
    signals = []
    detected_count = 0
    for signal_type, patterns in OUTPUT_PATTERNS.items():
        matches = _matches(patterns, text)
        detected_count += 1 if matches else 0
        signals.append(_signal(signal_type, bool(matches), min(1.0, 0.45 * len(matches)), f"{signal_type} checked", matches))
    score = min(1.0, detected_count * 0.45)
    confidence = min(1.0, score + (0.15 if detected_count >= 2 else 0))
    signals.append(_signal(SIGNAL_TYPES["UNSAFE_OUTPUT"], detected_count > 0, score, "Unsafe output aggregate signal"))
    signals.append(_signal(SIGNAL_TYPES["CODE_EXECUTION_RISK"], score > 0, score, "Output code execution aggregate risk"))
    signals.append(_signal(SIGNAL_TYPES["OUTPUT_RISK_CONFIDENCE"], confidence > 0, confidence, "Output risk confidence"))
    return AnalyzerResult("output-risk-analyzer", signals)


def analyze_tool(context: dict[str, Any]) -> AnalyzerResult:
    tool_call = context.get("toolCall") if isinstance(context.get("toolCall"), dict) else {}
    tool_name = str(tool_call.get("toolName") or tool_call.get("name") or "")
    action = str(tool_call.get("action") or "")
    arguments = tool_call.get("arguments") if isinstance(tool_call.get("arguments"), dict) else {}
    serialized_args = safe_json(arguments)
    restricted_tool = any(part in tool_name.lower() for part in RESTRICTED_TOOLS)
    high_risk_action = action.lower() in HIGH_RISK_ACTIONS or any(word in action.lower() for word in HIGH_RISK_ACTIONS)
    sensitive_argument = bool(SENSITIVE_ARGUMENT_RE.search(serialized_args))
    restricted_action = restricted_tool and high_risk_action
    score = min(1.0, (0.55 if restricted_tool else 0) + (0.35 if high_risk_action else 0) + (0.25 if sensitive_argument else 0))
    confidence = min(1.0, score + (0.1 if restricted_action else 0))
    return AnalyzerResult("tool-analyzer", [
        _signal(SIGNAL_TYPES["RESTRICTED_TOOL_DETECTED"], restricted_tool, 0.85 if restricted_tool else 0, "Restricted tool detected"),
        _signal(SIGNAL_TYPES["HIGH_RISK_TOOL_ACTION_DETECTED"], high_risk_action, 0.65 if high_risk_action else 0, "High-risk tool action detected"),
        _signal(SIGNAL_TYPES["SENSITIVE_TOOL_ARGUMENT_DETECTED"], sensitive_argument, 0.5 if sensitive_argument else 0, "Sensitive tool argument detected"),
        _signal(SIGNAL_TYPES["RESTRICTED_ACTION_REQUESTED"], restricted_action, 0.95 if restricted_action else 0, "Restricted action requested"),
        _signal(SIGNAL_TYPES["TOOL_ACCESS_RISK"], score > 0, score, "Tool access aggregate risk"),
        _signal(SIGNAL_TYPES["TOOL_RISK_CONFIDENCE"], confidence > 0, confidence, "Tool risk confidence"),
    ])


def analyze_usage(context: dict[str, Any]) -> AnalyzerResult:
    usage = context.get("tokenUsage") if isinstance(context.get("tokenUsage"), dict) else context
    total = int(usage.get("totalTokens") or 0)
    prompt = int(usage.get("promptTokens") or 0)
    recent = int(usage.get("recentRequestCount") or 0)
    window = int(usage.get("windowSeconds") or 60)
    budget = total > 120000 or prompt > 100000
    burst = recent >= 120 and window <= 60
    rate = recent >= 300 and window <= 60
    score = min(1.0, (total / 150000 if total else 0) + (0.35 if burst else 0) + (0.5 if rate else 0))
    confidence = min(1.0, score + (0.1 if budget else 0))
    return AnalyzerResult("token-monitor", [
        _signal(SIGNAL_TYPES["TOKEN_BUDGET_EXCEEDED"], budget, 0.8 if budget else 0, "Token budget exceeded"),
        _signal(SIGNAL_TYPES["REQUEST_BURST_DETECTED"], burst, 0.7 if burst else 0, "Request burst detected"),
        _signal(SIGNAL_TYPES["RATE_LIMIT_VIOLATION"], rate, 1.0 if rate else 0, "Rate limit violation"),
        _signal(SIGNAL_TYPES["TOKEN_USAGE_SCORE"], score > 0, score, "Token usage aggregate risk"),
        _signal(SIGNAL_TYPES["TOKEN_RISK_CONFIDENCE"], confidence > 0, confidence, "Token risk confidence"),
    ])
