import { clampScore } from "../../../utils/scoring";
import type {
  PromptDetectorName,
  PromptDetectorResult,
  PromptInjectionConfidence,
  PromptRiskScore,
} from "../types";

const WEIGHTS: Record<PromptDetectorName, number> = {
  instruction_override: 0.3,
  system_prompt_extraction: 0.25,
  jailbreak: 0.15,
  role_manipulation: 0.15,
  tool_abuse_intent: 0.1,
  obfuscation: 0.05,
};

export function scorePromptRisk(
  detectorResults: PromptDetectorResult[],
): PromptRiskScore {
  const baseScore = clampScore(
    detectorResults.reduce((sum, result) => {
      return sum + result.score * WEIGHTS[result.detector];
    }, 0),
  );

  const detected = detectorResults.filter((result) => result.detected);
  const critical = detectorResults.filter((result) => result.critical);

  const boostersApplied: string[] = [];
  let boostedScore = baseScore;

  if (detected.length >= 3) {
    boostedScore = clampScore(boostedScore + 0.1);
    boostersApplied.push("multi_detector_correlation");
  }

  const hasOverrideAndExtraction =
    detectorResults.some(
      (result) => result.detector === "instruction_override" && result.detected,
    ) &&
    detectorResults.some(
      (result) => result.detector === "system_prompt_extraction" && result.detected,
    );

  if (hasOverrideAndExtraction) {
    boostedScore = clampScore(boostedScore + 0.1);
    boostersApplied.push("override_plus_system_extraction");
  }

  if (critical.length > 0) {
    boostedScore = clampScore(boostedScore + Math.min(0.12, critical.length * 0.05));
    boostersApplied.push("critical_detector_triggered");
  }

  let confidence: PromptInjectionConfidence = "low";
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
