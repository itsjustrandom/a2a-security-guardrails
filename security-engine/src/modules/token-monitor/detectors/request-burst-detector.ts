import { clampScore } from "../../../utils/scoring";
import type {
  TokenHeuristicResult,
  TokenMonitorConfig,
  TokenUsageMetrics,
} from "../types";

export function detectRequestBurst(
  metrics: TokenUsageMetrics,
  config: TokenMonitorConfig,
): TokenHeuristicResult {
  const detected = metrics.recentRequests > config.maxRequestsPerWindow;

  return {
    heuristic: "request_burst",
    detected,
    score: clampScore(metrics.requestRatio + (detected ? 0.15 : 0)),
    critical: metrics.recentRequests > config.maxRequestsPerWindow * 1.25,
    message: detected
      ? "Request burst detected in active rate-limit window"
      : "Request volume is within configured rate limits",
    evidence: {
      recentRequests: metrics.recentRequests,
      maxRequestsPerWindow: config.maxRequestsPerWindow,
      windowSeconds: metrics.windowSeconds,
      requestRatio: metrics.requestRatio,
    },
  };
}
