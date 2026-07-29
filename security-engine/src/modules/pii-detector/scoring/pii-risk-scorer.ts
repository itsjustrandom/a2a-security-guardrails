import { clampScore } from "../../../utils/scoring";
import type {
  PiiConfidence,
  PiiDetectorName,
  PiiDetectorResult,
  PiiRiskScore,
} from "../types";

const WEIGHTS: Record<PiiDetectorName, number> = {
  email_pii: 0.18,
  phone_pii: 0.16,
  credential_pattern: 0.31,
  secret_key_pattern: 0.35,
};

export function scorePiiRisk(detectorResults: PiiDetectorResult[]): PiiRiskScore {
  const baseScore = clampScore(
    detectorResults.reduce((sum, result) => sum + result.score * WEIGHTS[result.detector], 0),
  );

  const detected = detectorResults.filter((result) => result.detected);
  const critical = detectorResults.filter((result) => result.critical);

  const boostersApplied: string[] = [];
  let boostedScore = baseScore;

  if (detected.length >= 3) {
    boostedScore = clampScore(boostedScore + 0.08);
    boostersApplied.push("multi_detector_correlation");
  }

  const hasPiiAndCredential =
    detectorResults.some(
      (result) =>
        (result.detector === "email_pii" || result.detector === "phone_pii") && result.detected,
    ) &&
    detectorResults.some(
      (result) =>
        (result.detector === "credential_pattern" ||
          result.detector === "secret_key_pattern") &&
        result.detected,
    );

  if (hasPiiAndCredential) {
    boostedScore = clampScore(boostedScore + 0.1);
    boostersApplied.push("pii_plus_secret_correlation");
  }

  if (critical.length > 0) {
    boostedScore = clampScore(boostedScore + Math.min(0.15, critical.length * 0.06));
    boostersApplied.push("critical_detector_triggered");
  }

  let confidence: PiiConfidence = "low";
  if (critical.length > 0 || boostedScore >= 0.8) {
    confidence = "high";
  } else if (detected.length >= 2 || boostedScore >= 0.45) {
    confidence = "medium";
  }

  return {
    baseScore,
    boostedScore,
    confidence,
    detectedDetectors: detected.length,
    boostersApplied,
    criticalDetectors: critical.map((result) => result.detector),
  };
}
