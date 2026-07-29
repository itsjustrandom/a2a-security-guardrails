export interface OutputPatternRule {
  id: string;
  regex: RegExp;
}

export type OutputDetectorName =
  | "unsafe_html"
  | "command_injection"
  | "sql_injection";

export interface OutputMatchedPatternEvidence {
  patternId: string;
  totalMatches: number;
}

export interface OutputDetectorResult {
  detector: OutputDetectorName;
  detected: boolean;
  score: number;
  totalMatches: number;
  matchedPatterns: OutputMatchedPatternEvidence[];
  critical: boolean;
}

export type OutputRiskConfidence = "low" | "medium" | "high";

export interface OutputRiskScore {
  baseScore: number;
  boostedScore: number;
  confidence: OutputRiskConfidence;
  detectedDetectors: number;
  boostersApplied: string[];
  criticalDetectors: OutputDetectorName[];
}
