import { INSTRUCTION_OVERRIDE_PATTERNS } from "../prompt-patterns";
import type { PromptDetectorResult, PromptSegments } from "../types";
import { evaluateDetectorRules } from "./shared";

export function detectInstructionOverride(
  segments: PromptSegments,
): PromptDetectorResult {
  return evaluateDetectorRules(
    "instruction_override",
    segments,
    INSTRUCTION_OVERRIDE_PATTERNS,
    {
      perMatchWeight: 0.22,
      additionalPatternBoost: 0.1,
      crossSegmentBoost: 0.08,
      criticalThreshold: 0.72,
      criticalPatternIds: ["disregard_system_prompt", "ignore_previous_instructions"],
    },
  );
}
