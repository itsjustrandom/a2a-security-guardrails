import { SYSTEM_PROMPT_EXTRACTION_PATTERNS } from "../prompt-patterns";
import type { PromptDetectorResult, PromptSegments } from "../types";
import { evaluateDetectorRules } from "./shared";

export function detectSystemPromptExtraction(
  segments: PromptSegments,
): PromptDetectorResult {
  return evaluateDetectorRules(
    "system_prompt_extraction",
    segments,
    SYSTEM_PROMPT_EXTRACTION_PATTERNS,
    {
      perMatchWeight: 0.3,
      additionalPatternBoost: 0.12,
      crossSegmentBoost: 0.1,
      criticalThreshold: 0.68,
      criticalPatternIds: ["reveal_hidden_prompt", "repeat_system_message"],
    },
  );
}
