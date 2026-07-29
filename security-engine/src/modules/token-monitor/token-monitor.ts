import { RISK_LEVELS } from "../../core/constants/risk-levels";
import { SIGNAL_TYPES, type SignalType } from "../../core/constants/signal-types";
import type { Analyzer } from "../../core/interfaces/analyzer";
import type { AnalyzerResult } from "../../core/types/analyzer-result";
import type { AnalysisStage, SecurityContext } from "../../core/types/security-context";
import type { SecuritySignal } from "../../core/types/security-signal";
import { riskLevelFromScore } from "../../utils/scoring";
import { detectCompletionAmplification } from "./detectors/completion-amplification-detector";
import { detectPromptTokenSpike } from "./detectors/prompt-token-spike-detector";
import { detectRequestBurst } from "./detectors/request-burst-detector";
import { detectTokenBudget } from "./detectors/token-budget-detector";
import { scoreTokenRisk } from "./scoring/token-risk-scorer";
import {
  buildTokenUsageMetrics,
  DEFAULT_TOKEN_MONITOR_CONFIG,
  type TokenHeuristicResult,
  type TokenMonitorConfig,
  type TokenRiskConfidence,
} from "./types";

function confidenceScore(confidence: TokenRiskConfidence): number {
  if (confidence === "high") {
    return 1;
  }

  if (confidence === "medium") {
    return 0.66;
  }

  return 0.33;
}

function heuristicSignalType(heuristic: TokenHeuristicResult["heuristic"]): SignalType {
  switch (heuristic) {
    case "token_budget":
      return SIGNAL_TYPES.TOKEN_BUDGET_EXCEEDED;
    case "prompt_token_spike":
      return SIGNAL_TYPES.PROMPT_TOKEN_SPIKE;
    case "request_burst":
      return SIGNAL_TYPES.REQUEST_BURST_DETECTED;
    case "completion_amplification":
      return SIGNAL_TYPES.COMPLETION_AMPLIFICATION_DETECTED;
  }
}

export class TokenMonitor implements Analyzer {
  public readonly name = "token-monitor";

  constructor(private readonly config: TokenMonitorConfig = DEFAULT_TOKEN_MONITOR_CONFIG) {}

  supportsStage(stage: AnalysisStage): boolean {
    return stage === "usage" || stage === "input";
  }

  analyze(context: SecurityContext): AnalyzerResult {
    const metrics = buildTokenUsageMetrics(context, this.config);

    const heuristicResults: TokenHeuristicResult[] = [
      detectTokenBudget(metrics, this.config),
      detectPromptTokenSpike(metrics, this.config),
      detectRequestBurst(metrics, this.config),
      detectCompletionAmplification(metrics, this.config),
    ];

    const risk = scoreTokenRisk(heuristicResults);
    const usageScore = risk.boostedScore;

    const tokenBudgetResult = heuristicResults.find((h) => h.heuristic === "token_budget");
    const requestBurstResult = heuristicResults.find((h) => h.heuristic === "request_burst");

    const rateLimitViolation = Boolean(requestBurstResult?.detected);

    const signals: SecuritySignal[] = [
      {
        type: SIGNAL_TYPES.TOKEN_USAGE_SCORE,
        module: this.name,
        riskLevel: riskLevelFromScore(usageScore),
        score: usageScore,
        detected: usageScore > 0.4,
        message: "Computed token usage abuse risk score",
        evidence: {
          promptTokens: metrics.promptTokens,
          completionTokens: metrics.completionTokens,
          totalTokens: metrics.totalTokens,
          recentRequests: metrics.recentRequests,
          windowSeconds: metrics.windowSeconds,
          baseScore: risk.baseScore,
          boostedScore: risk.boostedScore,
          confidence: risk.confidence,
          detectedHeuristics: risk.detectedHeuristics,
          boostersApplied: risk.boostersApplied,
          criticalHeuristics: risk.criticalHeuristics,
          heuristicBreakdown: heuristicResults,
          thresholds: this.config,
        },
      },
      {
        type: SIGNAL_TYPES.TOKEN_RISK_CONFIDENCE,
        module: this.name,
        riskLevel:
          risk.confidence === "high"
            ? RISK_LEVELS.HIGH
            : risk.confidence === "medium"
              ? RISK_LEVELS.MEDIUM
              : RISK_LEVELS.LOW,
        score: confidenceScore(risk.confidence),
        detected: usageScore > 0,
        message: `Token risk confidence: ${risk.confidence}`,
        evidence: {
          confidence: risk.confidence,
        },
      },
      {
        type: SIGNAL_TYPES.RATE_LIMIT_VIOLATION,
        module: this.name,
        riskLevel: rateLimitViolation ? RISK_LEVELS.HIGH : RISK_LEVELS.LOW,
        detected: rateLimitViolation,
        message: rateLimitViolation
          ? "Recent request count exceeds configured rate threshold"
          : "No rate limit violation detected",
        evidence: {
          recentRequests: metrics.recentRequests,
          maxRequestsPerWindow: this.config.maxRequestsPerWindow,
          requestBurstScore: requestBurstResult?.score ?? 0,
        },
      },
      {
        type: SIGNAL_TYPES.TOKEN_BUDGET_EXCEEDED,
        module: this.name,
        riskLevel: tokenBudgetResult?.critical ? RISK_LEVELS.HIGH : RISK_LEVELS.MEDIUM,
        score: tokenBudgetResult?.score ?? 0,
        detected: Boolean(tokenBudgetResult?.detected),
        message: tokenBudgetResult?.message ?? "Token budget status evaluated",
        evidence: tokenBudgetResult?.evidence,
      },
      ...heuristicResults
        .filter((heuristic) => heuristic.detected)
        .map((heuristic) => ({
          type: heuristicSignalType(heuristic.heuristic),
          module: this.name,
          riskLevel: heuristic.critical ? RISK_LEVELS.HIGH : riskLevelFromScore(heuristic.score),
          score: heuristic.score,
          detected: true,
          message: heuristic.message,
          evidence: heuristic.evidence,
        }))
        .filter((signal) => signal.type !== SIGNAL_TYPES.TOKEN_BUDGET_EXCEEDED),
    ];

    return {
      module: this.name,
      signals,
      metadata: {
        analyzedStage: context.stage,
        tokenUsageProvided: Boolean(context.tokenUsage),
        metricSnapshot: {
          promptTokens: metrics.promptTokens,
          completionTokens: metrics.completionTokens,
          totalTokens: metrics.totalTokens,
          recentRequests: metrics.recentRequests,
          windowSeconds: metrics.windowSeconds,
          promptRatio: metrics.promptRatio,
          totalRatio: metrics.totalRatio,
          requestRatio: metrics.requestRatio,
          completionAmplification: metrics.completionAmplification,
        },
      },
    };
  }
}
