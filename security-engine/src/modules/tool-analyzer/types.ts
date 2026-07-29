import type { SecurityContext } from "../../core/types/security-context";

export interface ToolPatternRule {
  id: string;
  regex: RegExp;
}

export interface ToolInvocation {
  toolName: string;
  action: string;
  serializedArguments: string;
}

export type ToolDetectorName =
  | "restricted_tool"
  | "high_risk_action"
  | "sensitive_tool_argument";

export interface ToolMatchedPatternEvidence {
  patternId: string;
  totalMatches: number;
}

export interface ToolDetectorResult {
  detector: ToolDetectorName;
  detected: boolean;
  score: number;
  totalMatches: number;
  matchedPatterns: ToolMatchedPatternEvidence[];
  critical: boolean;
}

export type ToolRiskConfidence = "low" | "medium" | "high";

export interface ToolRiskScore {
  baseScore: number;
  boostedScore: number;
  confidence: ToolRiskConfidence;
  detectedDetectors: number;
  boostersApplied: string[];
  criticalDetectors: ToolDetectorName[];
}

export function buildToolInvocation(context: SecurityContext): ToolInvocation | null {
  if (!context.toolCall) {
    return null;
  }

  return {
    toolName: context.toolCall.toolName ?? "",
    action: context.toolCall.action ?? "",
    serializedArguments: JSON.stringify(context.toolCall.arguments ?? {}),
  };
}
