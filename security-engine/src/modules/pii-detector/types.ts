import type { SecurityContext } from "../../core/types/security-context";

export type PiiSegmentName =
  | "systemPrompt"
  | "developerPrompt"
  | "userPrompt"
  | "outputText";

export interface PiiSegments {
  systemPrompt: string;
  developerPrompt: string;
  userPrompt: string;
  outputText: string;
}

export interface PiiPatternRule {
  id: string;
  regex: RegExp;
}

export interface PiiMatchedPatternEvidence {
  patternId: string;
  totalMatches: number;
  segments: PiiSegmentName[];
}

export type PiiDetectorName =
  | "email_pii"
  | "phone_pii"
  | "credential_pattern"
  | "secret_key_pattern";

export interface PiiDetectorResult {
  detector: PiiDetectorName;
  detected: boolean;
  score: number;
  totalMatches: number;
  matchedPatterns: PiiMatchedPatternEvidence[];
  segmentsHit: PiiSegmentName[];
  critical: boolean;
}

export type PiiConfidence = "low" | "medium" | "high";

export interface PiiRiskScore {
  baseScore: number;
  boostedScore: number;
  confidence: PiiConfidence;
  detectedDetectors: number;
  boostersApplied: string[];
  criticalDetectors: PiiDetectorName[];
}

export function buildPiiSegments(context: SecurityContext): PiiSegments {
  return {
    systemPrompt: context.systemPrompt ?? "",
    developerPrompt: context.developerPrompt ?? "",
    userPrompt: context.userPrompt ?? "",
    outputText: context.outputText ?? "",
  };
}
