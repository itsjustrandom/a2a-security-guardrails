import type { SecurityContext } from "../../core/types/security-context";
import { clampScore } from "../../utils/scoring";
import { estimateTokenCount, mergeTextParts } from "../../utils/text";

export interface TokenMonitorConfig {
  maxPromptTokens: number;
  maxTotalTokens: number;
  maxRequestsPerWindow: number;
  promptSpikeThreshold: number;
  completionAmplificationThreshold: number;
}

export const DEFAULT_TOKEN_MONITOR_CONFIG: TokenMonitorConfig = {
  maxPromptTokens: 4000,
  maxTotalTokens: 8000,
  maxRequestsPerWindow: 60,
  promptSpikeThreshold: 0.8,
  completionAmplificationThreshold: 2.5,
};

export interface TokenUsageMetrics {
  promptTokens: number;
  completionTokens: number;
  totalTokens: number;
  recentRequests: number;
  windowSeconds: number;
  promptRatio: number;
  totalRatio: number;
  requestRatio: number;
  completionAmplification: number;
}

export type TokenHeuristicName =
  | "token_budget"
  | "prompt_token_spike"
  | "request_burst"
  | "completion_amplification";

export interface TokenHeuristicResult {
  heuristic: TokenHeuristicName;
  detected: boolean;
  score: number;
  critical: boolean;
  message: string;
  evidence: Record<string, unknown>;
}

export type TokenRiskConfidence = "low" | "medium" | "high";

export interface TokenRiskScore {
  baseScore: number;
  boostedScore: number;
  confidence: TokenRiskConfidence;
  detectedHeuristics: number;
  boostersApplied: string[];
  criticalHeuristics: TokenHeuristicName[];
}

export function buildTokenUsageMetrics(
  context: SecurityContext,
  config: TokenMonitorConfig,
): TokenUsageMetrics {
  const mergedInput = mergeTextParts(
    context.systemPrompt,
    context.developerPrompt,
    context.userPrompt,
  );
  const inferredPromptTokens = estimateTokenCount(mergedInput);

  const promptTokens = context.tokenUsage?.promptTokens ?? inferredPromptTokens;
  const completionTokens = context.tokenUsage?.completionTokens ?? 0;
  const totalTokens = context.tokenUsage?.totalTokens ?? promptTokens + completionTokens;
  const recentRequests = context.tokenUsage?.recentRequestCount ?? 0;
  const windowSeconds = context.tokenUsage?.windowSeconds ?? 60;

  const promptRatio = clampScore(promptTokens / Math.max(1, config.maxPromptTokens));
  const totalRatio = clampScore(totalTokens / Math.max(1, config.maxTotalTokens));
  const requestRatio = clampScore(recentRequests / Math.max(1, config.maxRequestsPerWindow));
  const completionAmplification = completionTokens / Math.max(1, promptTokens);

  return {
    promptTokens,
    completionTokens,
    totalTokens,
    recentRequests,
    windowSeconds,
    promptRatio,
    totalRatio,
    requestRatio,
    completionAmplification,
  };
}
