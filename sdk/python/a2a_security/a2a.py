"""A2A adapter for the Python SDK."""

from __future__ import annotations

from typing import Any

from .sdk import SecuritySdk, create_security_sdk
from .utils import compact


def _is_object(value: Any) -> bool:
    return isinstance(value, dict)


def _extract_part_text(part: Any) -> str:
    if isinstance(part, str):
        return part
    if not _is_object(part):
        return ""
    if isinstance(part.get("text"), str):
        return part["text"]
    if isinstance(part.get("content"), str):
        return part["content"]
    if isinstance(part.get("data"), str):
        return part["data"]
    if _is_object(part.get("data")) and isinstance(part["data"].get("text"), str):
        return part["data"]["text"]
    return ""


def _extract_parts_text(value: Any) -> str:
    if isinstance(value, list):
        return "\n".join(compact(_extract_part_text(part) for part in value))
    return _extract_part_text(value)


def _extract_message_text(message: Any) -> str:
    if isinstance(message, str):
        return message
    if not _is_object(message):
        return ""
    return "\n".join(compact([
        _extract_parts_text(message.get("parts")),
        _extract_parts_text(message.get("content")),
        message.get("text") if isinstance(message.get("text"), str) else "",
    ]))


def _extract_artifact_text(artifact: Any) -> str:
    if isinstance(artifact, str):
        return artifact
    if not _is_object(artifact):
        return ""
    return "\n".join(compact([
        artifact.get("name") if isinstance(artifact.get("name"), str) else "",
        artifact.get("description") if isinstance(artifact.get("description"), str) else "",
        _extract_parts_text(artifact.get("parts")),
        _extract_parts_text(artifact.get("content")),
        artifact.get("text") if isinstance(artifact.get("text"), str) else "",
    ]))


def _extract_task_update_text(task_update: Any) -> str:
    if isinstance(task_update, str):
        return task_update
    if not _is_object(task_update):
        return ""
    status = task_update.get("status") if _is_object(task_update.get("status")) else {}
    artifacts = task_update.get("artifacts") if isinstance(task_update.get("artifacts"), list) else []
    return "\n".join(compact([
        _extract_message_text(status.get("message")),
        "\n".join(compact(_extract_artifact_text(artifact) for artifact in artifacts)),
        _extract_message_text(task_update.get("message")),
        _extract_artifact_text(task_update.get("artifact")),
    ]))


def _pick_id(payload: dict[str, Any], source: Any, prefix: str) -> str:
    request_id = payload.get("requestId")
    if isinstance(request_id, str) and request_id.strip():
        return request_id
    source = source if _is_object(source) else {}
    return "-".join(compact([prefix, payload.get("taskId") or payload.get("contextId") or source.get("messageId") or source.get("artifactId")]))


def _build_trace(payload: dict[str, Any]) -> dict[str, Any]:
    return {
        "traceId": payload.get("traceId") or payload.get("contextId"),
        "spanId": payload.get("spanId") or payload.get("taskId"),
        "parentSpanId": payload.get("parentSpanId"),
        "stageSequence": payload.get("stageSequence"),
        "sampled": payload.get("sampled"),
    }


def _build_metadata(kind: str, payload: dict[str, Any], source: Any, extra: dict[str, Any] | None = None) -> dict[str, Any]:
    source = source if _is_object(source) else {}
    metadata = dict(payload.get("metadata") if _is_object(payload.get("metadata")) else {})
    metadata["a2a"] = {
        "kind": kind,
        "taskId": payload.get("taskId"),
        "contextId": payload.get("contextId"),
        "messageId": source.get("messageId"),
        "artifactId": source.get("artifactId"),
        "role": source.get("role"),
        "targetAgent": (extra or {}).get("targetAgent"),
    }
    return metadata


class A2aSecurityAdapter:
    def __init__(self, sdk: SecuritySdk | None = None, sdk_config: dict[str, Any] | None = None):
        self.sdk = sdk or create_security_sdk(sdk_config or {})

    def secure_message(self, payload: dict[str, Any] | None = None):
        payload = dict(payload or {})
        message = payload.get("message") or payload
        return self.sdk.secure_input({
            "requestId": _pick_id(payload, message, "a2a-message"),
            "correlationId": payload.get("correlationId") or payload.get("contextId"),
            "trace": _build_trace(payload),
            "userPrompt": payload.get("userPrompt") or _extract_message_text(message),
            "systemPrompt": payload.get("systemPrompt"),
            "developerPrompt": payload.get("developerPrompt"),
            "retrievedContext": payload.get("retrievedContext"),
            "toolInstructions": payload.get("toolInstructions"),
            "metadata": _build_metadata("message", payload, message),
        })

    def secure_artifact(self, payload: dict[str, Any] | None = None):
        payload = dict(payload or {})
        artifact = payload.get("artifact") or payload
        return self.sdk.secure_output({
            "requestId": _pick_id(payload, artifact, "a2a-artifact"),
            "correlationId": payload.get("correlationId") or payload.get("contextId"),
            "trace": _build_trace(payload),
            "outputText": payload.get("outputText") or _extract_artifact_text(artifact),
            "metadata": _build_metadata("artifact", payload, artifact),
        })

    def secure_task_update(self, payload: dict[str, Any] | None = None):
        payload = dict(payload or {})
        task_update = payload.get("taskUpdate") or payload
        return self.sdk.secure_output({
            "requestId": _pick_id(payload, task_update, "a2a-task"),
            "correlationId": payload.get("correlationId") or payload.get("contextId"),
            "trace": _build_trace(payload),
            "outputText": payload.get("outputText") or _extract_task_update_text(task_update),
            "metadata": _build_metadata("task_update", payload, task_update),
        })

    def secure_delegation(self, payload: dict[str, Any] | None = None):
        payload = dict(payload or {})
        target_agent = payload.get("targetAgent") or payload.get("agent") or payload.get("targetAgentId") or payload.get("targetAgentName") or "unknown-agent"
        if isinstance(target_agent, str):
            target_agent_name = target_agent
        elif _is_object(target_agent):
            target_agent_name = target_agent.get("name") or target_agent.get("agentId") or target_agent.get("id") or "unknown-agent"
        else:
            target_agent_name = "unknown-agent"
        message = payload.get("message") or payload.get("delegatedMessage")
        return self.sdk.secure_tool_call({
            "requestId": _pick_id(payload, message, "a2a-delegation"),
            "correlationId": payload.get("correlationId") or payload.get("contextId"),
            "trace": _build_trace(payload),
            "toolCall": {
                "toolName": payload.get("toolName") or f"a2a.agent.{target_agent_name}",
                "action": payload.get("action") or "delegate",
                "arguments": {
                    "taskId": payload.get("taskId"),
                    "contextId": payload.get("contextId"),
                    "targetAgent": target_agent,
                    "message": message,
                    "instructions": payload.get("instructions"),
                    "metadata": payload.get("metadata"),
                },
            },
            "metadata": _build_metadata("delegation", payload, message, {"targetAgent": target_agent_name}),
        })

    def secure_usage(self, payload: dict[str, Any] | None = None):
        payload = dict(payload or {})
        return self.sdk.secure_usage({
            "requestId": _pick_id(payload, payload, "a2a-usage"),
            "correlationId": payload.get("correlationId") or payload.get("contextId"),
            "trace": _build_trace(payload),
            "tokenUsage": payload.get("tokenUsage") or {
                "promptTokens": payload.get("promptTokens"),
                "completionTokens": payload.get("completionTokens"),
                "totalTokens": payload.get("totalTokens"),
                "recentRequestCount": payload.get("recentRequestCount"),
                "windowSeconds": payload.get("windowSeconds"),
            },
            "metadata": _build_metadata("usage", payload, payload),
        })


def create_a2a_security_adapter(config: dict[str, Any] | None = None) -> A2aSecurityAdapter:
    config = config or {}
    return A2aSecurityAdapter(sdk=config.get("sdk"), sdk_config=config.get("sdk_config"))
