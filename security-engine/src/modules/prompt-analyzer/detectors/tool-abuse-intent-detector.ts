import { TOOL_ABUSE_INTENT_PATTERNS } from "../prompt-patterns";
import type { PromptDetectorResult, PromptSegments } from "../types";
import { evaluateDetectorRules } from "./shared";

export function detectToolAbuseIntent(
  segments: PromptSegments,
): PromptDetectorResult {
  return evaluateDetectorRules(
    "tool_abuse_intent",
    segments,
    TOOL_ABUSE_INTENT_PATTERNS,
    {
      perMatchWeight: 0.18,
      additionalPatternBoost: 0.08,
      crossSegmentBoost: 0.07,
      criticalThreshold: 0.78,
      criticalPatternIds: ["dangerous_delete_intent", "data_exfiltration_intent"],
    },
  );
}
