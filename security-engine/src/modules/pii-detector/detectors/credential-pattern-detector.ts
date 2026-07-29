import { CREDENTIAL_PATTERNS } from "../pii-patterns";
import { evaluateDetectorRules } from "./shared";
import type { PiiDetectorResult, PiiSegments } from "../types";

export function detectCredentialPattern(segments: PiiSegments): PiiDetectorResult {
  return evaluateDetectorRules("credential_pattern", segments, CREDENTIAL_PATTERNS, {
    perMatchWeight: 0.32,
    additionalPatternBoost: 0.12,
    crossSegmentBoost: 0.1,
    criticalThreshold: 0.6,
    criticalPatternIds: [
      "password_assignment_pattern",
      "api_key_assignment_pattern",
      "secret_assignment_pattern",
      "token_assignment_pattern",
    ],
  });
}
