import { clampScore } from "../../../utils/scoring";
import type {
  TokenHeuristicResult,
  TokenMonitorConfig,
  TokenUsageMetrics,
} from "../types";

export function detectPromptTokenSpike(
  metrics: TokenUsageMetrics,
  config: TokenMonitorConfig,
): TokenHeuristicResult {
  const detected = metrics.promptRatio >= config.promptSpikeThreshold;

  return {
    heuristic: "prompt_token_spike",
    detected,
    score: clampScore(metrics.promptRatio + (detected ? 0.08 : 0)),
    critical: metrics.promptRatio >= 1,
    message: detected
      ? "Prompt token usage is approaching configured budget"
      : "Prompt token usage is within normal range",
    evidence: {
      promptTokens: metrics.promptTokens,
      promptRatio: metrics.promptRatio,
      promptSpikeThreshold: config.promptSpikeThreshold,
      maxPromptTokens: config.maxPromptTokens,
    },
  };
}
