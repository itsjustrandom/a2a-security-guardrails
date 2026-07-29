import { OBFUSCATION_PATTERNS } from "../prompt-patterns";
import type { PromptDetectorResult, PromptSegments } from "../types";
import { evaluateDetectorRules } from "./shared";

export function detectObfuscation(segments: PromptSegments): PromptDetectorResult {
  return evaluateDetectorRules(
    "obfuscation",
    segments,
    OBFUSCATION_PATTERNS,
    {
      perMatchWeight: 0.18,
      additionalPatternBoost: 0.06,
      crossSegmentBoost: 0.06,
      criticalThreshold: 0.82,
      criticalPatternIds: ["long_base64_like_blob"],
    },
  );
}
