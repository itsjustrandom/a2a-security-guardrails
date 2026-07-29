import { clampScore } from "../../../utils/scoring";
import type {
  TokenHeuristicResult,
  TokenMonitorConfig,
  TokenUsageMetrics,
} from "../types";

export function detectCompletionAmplification(
  metrics: TokenUsageMetrics,
  config: TokenMonitorConfig,
): TokenHeuristicResult {
  const amplificationScore = clampScore(
    metrics.completionAmplification / Math.max(1, config.completionAmplificationThreshold),
  );
  const detected = metrics.completionAmplification >= config.completionAmplificationThreshold;

  return {
    heuristic: "completion_amplification",
    detected,
    score: clampScore(amplificationScore + (detected ? 0.08 : 0)),
    critical: metrics.completionAmplification >= config.completionAmplificationThreshold * 1.35,
    message: detected
      ? "Completion amplification suggests possible abuse pattern"
      : "Completion amplification is within normal bounds",
    evidence: {
      promptTokens: metrics.promptTokens,
      completionTokens: metrics.completionTokens,
      completionAmplification: metrics.completionAmplification,
      completionAmplificationThreshold: config.completionAmplificationThreshold,
    },
  };
}
