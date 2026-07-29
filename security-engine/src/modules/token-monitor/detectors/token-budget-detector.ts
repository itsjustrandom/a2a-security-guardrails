import { clampScore } from "../../../utils/scoring";
import type {
  TokenHeuristicResult,
  TokenMonitorConfig,
  TokenUsageMetrics,
} from "../types";

export function detectTokenBudget(
  metrics: TokenUsageMetrics,
  config: TokenMonitorConfig,
): TokenHeuristicResult {
  const exceeded =
    metrics.promptTokens > config.maxPromptTokens ||
    metrics.totalTokens > config.maxTotalTokens;

  const normalized = Math.max(metrics.promptRatio, metrics.totalRatio);

  return {
    heuristic: "token_budget",
    detected: exceeded,
    score: clampScore(normalized + (exceeded ? 0.12 : 0)),
    critical:
      metrics.promptTokens > config.maxPromptTokens * 1.25 ||
      metrics.totalTokens > config.maxTotalTokens * 1.25,
    message: exceeded
      ? "Prompt/total token budget exceeded"
      : "Token budget is within configured limits",
    evidence: {
      promptTokens: metrics.promptTokens,
      totalTokens: metrics.totalTokens,
      maxPromptTokens: config.maxPromptTokens,
      maxTotalTokens: config.maxTotalTokens,
    },
  };
}
