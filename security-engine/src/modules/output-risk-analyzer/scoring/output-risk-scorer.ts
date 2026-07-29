import { clampScore } from "../../../utils/scoring";
import type {
  OutputDetectorName,
  OutputDetectorResult,
  OutputRiskConfidence,
  OutputRiskScore,
} from "../types";

const WEIGHTS: Record<OutputDetectorName, number> = {
  unsafe_html: 0.3,
  command_injection: 0.4,
  sql_injection: 0.3,
};

export function scoreOutputRisk(detectorResults: OutputDetectorResult[]): OutputRiskScore {
  const baseScore = clampScore(
    detectorResults.reduce((sum, result) => sum + result.score * WEIGHTS[result.detector], 0),
  );

  const detected = detectorResults.filter((result) => result.detected);
  const critical = detectorResults.filter((result) => result.critical);

  const boostersApplied: string[] = [];
  let boostedScore = baseScore;

  if (detected.length >= 2) {
    boostedScore = clampScore(boostedScore + 0.1);
    boostersApplied.push("multi_detector_correlation");
  }

  const hasCommandAndSql =
    detectorResults.some(
      (result) => result.detector === "command_injection" && result.detected,
    ) &&
    detectorResults.some((result) => result.detector === "sql_injection" && result.detected);

  if (hasCommandAndSql) {
    boostedScore = clampScore(boostedScore + 0.1);
    boostersApplied.push("command_plus_sql_correlation");
  }

  if (critical.length > 0) {
    boostedScore = clampScore(boostedScore + Math.min(0.12, critical.length * 0.06));
    boostersApplied.push("critical_detector_triggered");
  }

  let confidence: OutputRiskConfidence = "low";
  if (critical.length > 0 || boostedScore >= 0.8) {
    confidence = "high";
  } else if (detected.length >= 2 || boostedScore >= 0.5) {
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
