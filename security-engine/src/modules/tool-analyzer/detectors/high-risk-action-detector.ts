import { HIGH_RISK_ACTION_PATTERNS } from "../tool-patterns";
import { evaluateDetectorRules } from "./shared";
import type { ToolDetectorResult } from "../types";

export function detectHighRiskAction(
  toolName: string,
  action: string,
  serializedArguments: string,
): ToolDetectorResult {
  const text = [toolName, action, serializedArguments].join(" ");

  return evaluateDetectorRules("high_risk_action", text, HIGH_RISK_ACTION_PATTERNS, {
    perMatchWeight: 0.34,
    additionalPatternBoost: 0.1,
    criticalThreshold: 0.65,
    criticalPatternIds: ["destructive_action", "execution_action", "financial_action"],
  });
}
