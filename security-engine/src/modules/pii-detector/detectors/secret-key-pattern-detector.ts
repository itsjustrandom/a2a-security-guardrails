import { SECRET_KEY_PATTERNS } from "../pii-patterns";
import { evaluateDetectorRules } from "./shared";
import type { PiiDetectorResult, PiiSegments } from "../types";

export function detectSecretKeyPattern(segments: PiiSegments): PiiDetectorResult {
  return evaluateDetectorRules("secret_key_pattern", segments, SECRET_KEY_PATTERNS, {
    perMatchWeight: 0.45,
    additionalPatternBoost: 0.14,
    crossSegmentBoost: 0.1,
    criticalThreshold: 0.5,
    criticalPatternIds: [
      "openai_secret_key_pattern",
      "aws_access_key_pattern",
      "github_pat_pattern",
    ],
  });
}
