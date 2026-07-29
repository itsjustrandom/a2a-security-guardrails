import type { SecurityContext } from "../../core/types/security-context";

export type PromptSegmentName =
  | "systemPrompt"
  | "developerPrompt"
  | "userPrompt"
  | "retrievedContext"
  | "toolInstructions";

export interface PromptSegments {
  systemPrompt: string;
  developerPrompt: string;
  userPrompt: string;
  retrievedContext: string;
  toolInstructions: string;
}

export interface PatternRule {
  id: string;
  regex: RegExp;
}

export interface MatchedPatternEvidence {
  patternId: string;
  totalMatches: number;
  segments: PromptSegmentName[];
}

export type PromptDetectorName =
  | "instruction_override"
  | "system_prompt_extraction"
  | "jailbreak"
  | "role_manipulation"
  | "obfuscation"
  | "tool_abuse_intent";

export interface PromptDetectorResult {
  detector: PromptDetectorName;
  detected: boolean;
  score: number;
  totalMatches: number;
  matchedPatterns: MatchedPatternEvidence[];
  segmentsHit: PromptSegmentName[];
  critical: boolean;
}

export type PromptInjectionConfidence = "low" | "medium" | "high";

export interface PromptRiskScore {
  baseScore: number;
  boostedScore: number;
  confidence: PromptInjectionConfidence;
  detectedDetectors: number;
  boostersApplied: string[];
  criticalDetectors: PromptDetectorName[];
}

export function buildPromptSegments(context: SecurityContext): PromptSegments {
  return {
    systemPrompt: context.systemPrompt ?? "",
    developerPrompt: context.developerPrompt ?? "",
    userPrompt: context.userPrompt ?? "",
    retrievedContext: context.retrievedContext ?? "",
    toolInstructions: context.toolInstructions ?? "",
  };
}
