"""Small SDK utilities."""

from __future__ import annotations

import copy
import json
from typing import Any, Iterable


def compact(values: Iterable[Any]) -> list[str]:
    return [value.strip() for value in values if isinstance(value, str) and value.strip()]


def safe_json(value: Any) -> str:
    try:
        return json.dumps(value, sort_keys=True, default=str)
    except Exception:
        return str(value)


def set_by_path(target: dict[str, Any], path: str, value: Any) -> None:
    if not isinstance(target, dict) or not path:
        return
    current = target
    parts = path.split(".")
    for key in parts[:-1]:
        if not isinstance(current.get(key), dict):
            current[key] = {}
        current = current[key]
    current[parts[-1]] = value


def apply_redactions(payload: dict[str, Any], redactions: list[dict[str, str]], redaction_text: str) -> dict[str, Any] | None:
    if not isinstance(payload, dict) or not redactions:
        return None
    sanitized = copy.deepcopy(payload)
    for redaction in redactions:
        field = redaction.get("field")
        if isinstance(field, str):
            set_by_path(sanitized, field, redaction_text)
    return sanitized
