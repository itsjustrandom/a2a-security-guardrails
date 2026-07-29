import { PHONE_PATTERNS } from "../pii-patterns";
import { evaluateDetectorRules } from "./shared";
import type { PiiDetectorResult, PiiSegments } from "../types";

export function detectPhonePii(segments: PiiSegments): PiiDetectorResult {
  return evaluateDetectorRules("phone_pii", segments, PHONE_PATTERNS, {
    perMatchWeight: 0.12,
    additionalPatternBoost: 0.04,
    crossSegmentBoost: 0.06,
    criticalThreshold: 0.85,
  });
}
