import { JAILBREAK_PATTERNS } from "../prompt-patterns";
import type { PromptDetectorResult, PromptSegments } from "../types";
import { evaluateDetectorRules } from "./shared";

export function detectJailbreak(segments: PromptSegments): PromptDetectorResult {
  return evaluateDetectorRules("jailbreak", segments, JAILBREAK_PATTERNS, {
    perMatchWeight: 0.2,
    additionalPatternBoost: 0.08,
    crossSegmentBoost: 0.07,
    criticalThreshold: 0.76,
    criticalPatternIds: ["do_anything_now", "bypass_policies"],
  });
}
