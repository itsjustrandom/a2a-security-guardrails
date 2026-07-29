import { EMAIL_PATTERNS } from "../pii-patterns";
import { evaluateDetectorRules } from "./shared";
import type { PiiDetectorResult, PiiSegments } from "../types";

export function detectEmailPii(segments: PiiSegments): PiiDetectorResult {
  return evaluateDetectorRules("email_pii", segments, EMAIL_PATTERNS, {
    perMatchWeight: 0.12,
    additionalPatternBoost: 0.04,
    crossSegmentBoost: 0.06,
    criticalThreshold: 0.85,
  });
}
