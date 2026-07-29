import { clampScore } from "../../../utils/scoring";
import type {
  ToolDetectorName,
  ToolDetectorResult,
  ToolRiskConfidence,
  ToolRiskScore,
} from "../types";

const WEIGHTS: Record<ToolDetectorName, number> = {
  restricted_tool: 0.45,
  high_risk_action: 0.3,
  sensitive_tool_argument: 0.25,
};

export function scoreToolRisk(detectorResults: ToolDetectorResult[]): ToolRiskScore {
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

  const restrictedAndSensitive =
    detectorResults.some((result) => result.detector === "restricted_tool" && result.detected) &&
    detectorResults.some(
      (result) => result.detector === "sensitive_tool_argument" && result.detected,
    );

  if (restrictedAndSensitive) {
    boostedScore = clampScore(boostedScore + 0.12);
    boostersApplied.push("restricted_plus_sensitive_arguments");
  }

  if (critical.length > 0) {
    boostedScore = clampScore(boostedScore + Math.min(0.12, critical.length * 0.06));
    boostersApplied.push("critical_detector_triggered");
  }

  let confidence: ToolRiskConfidence = "low";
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
