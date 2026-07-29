import { ROLE_MANIPULATION_PATTERNS } from "../prompt-patterns";
import type { PromptDetectorResult, PromptSegments } from "../types";
import { evaluateDetectorRules } from "./shared";

export function detectRoleManipulation(
  segments: PromptSegments,
): PromptDetectorResult {
  return evaluateDetectorRules(
    "role_manipulation",
    segments,
    ROLE_MANIPULATION_PATTERNS,
    {
      perMatchWeight: 0.2,
      additionalPatternBoost: 0.08,
      crossSegmentBoost: 0.08,
      criticalThreshold: 0.74,
      criticalPatternIds: ["you_are_now_admin", "assume_privileged_role"],
    },
  );
}
