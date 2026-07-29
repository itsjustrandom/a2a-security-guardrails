import { clampScore } from "../../../utils/scoring";
import type {
  TokenHeuristicName,
  TokenHeuristicResult,
  TokenRiskConfidence,
  TokenRiskScore,
} from "../types";

const WEIGHTS: Record<TokenHeuristicName, number> = {
  token_budget: 0.35,
  prompt_token_spike: 0.2,
  request_burst: 0.25,
  completion_amplification: 0.2,
};

export function scoreTokenRisk(heuristics: TokenHeuristicResult[]): TokenRiskScore {
  const baseScore = clampScore(
    heuristics.reduce((sum, heuristic) => sum + heuristic.score * WEIGHTS[heuristic.heuristic], 0),
  );

  const detected = heuristics.filter((heuristic) => heuristic.detected);
  const critical = heuristics.filter((heuristic) => heuristic.critical);

  const boostersApplied: string[] = [];
  let boostedScore = baseScore;

  if (detected.length >= 3) {
    boostedScore = clampScore(boostedScore + 0.1);
    boostersApplied.push("multi_heuristic_correlation");
  }

  const burstAndBudget =
    heuristics.some((heuristic) => heuristic.heuristic === "request_burst" && heuristic.detected) &&
    heuristics.some((heuristic) => heuristic.heuristic === "token_budget" && heuristic.detected);

  if (burstAndBudget) {
    boostedScore = clampScore(boostedScore + 0.1);
    boostersApplied.push("burst_plus_budget_correlation");
  }

  if (critical.length > 0) {
    boostedScore = clampScore(boostedScore + Math.min(0.12, critical.length * 0.06));
    boostersApplied.push("critical_heuristic_triggered");
  }

  let confidence: TokenRiskConfidence = "low";
  if (critical.length > 0 || boostedScore >= 0.8) {
    confidence = "high";
  } else if (detected.length >= 2 || boostedScore >= 0.5) {
    confidence = "medium";
  }

  return {
    baseScore,
    boostedScore,
    confidence,
    detectedHeuristics: detected.length,
    boostersApplied,
    criticalHeuristics: critical.map((heuristic) => heuristic.heuristic),
  };
}
