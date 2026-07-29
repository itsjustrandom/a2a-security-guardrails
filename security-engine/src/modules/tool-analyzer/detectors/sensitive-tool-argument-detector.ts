import { SENSITIVE_ARGUMENT_PATTERNS } from "../tool-patterns";
import { evaluateDetectorRules } from "./shared";
import type { ToolDetectorResult } from "../types";

export function detectSensitiveToolArgument(serializedArguments: string): ToolDetectorResult {
  return evaluateDetectorRules(
    "sensitive_tool_argument",
    serializedArguments,
    SENSITIVE_ARGUMENT_PATTERNS,
    {
      perMatchWeight: 0.28,
      additionalPatternBoost: 0.1,
      criticalThreshold: 0.6,
      criticalPatternIds: [
        "filesystem_root_target",
        "force_delete_flag",
        "sensitive_identifier_reference",
      ],
    },
  );
}
