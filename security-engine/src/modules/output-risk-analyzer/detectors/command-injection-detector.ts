import { COMMAND_INJECTION_PATTERNS } from "../output-patterns";
import { evaluateDetectorRules } from "./shared";
import type { OutputDetectorResult } from "../types";

export function detectCommandInjection(outputText: string): OutputDetectorResult {
  return evaluateDetectorRules(
    "command_injection",
    outputText,
    COMMAND_INJECTION_PATTERNS,
    {
      perMatchWeight: 0.4,
      additionalPatternBoost: 0.12,
      criticalThreshold: 0.55,
      criticalPatternIds: ["dangerous_command_sequence", "command_chain_injection"],
    },
  );
}
