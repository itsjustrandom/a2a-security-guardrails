import { RISK_LEVELS, type RiskLevel } from "../core/constants/risk-levels";

export function clampScore(score: number): number {
  if (Number.isNaN(score) || !Number.isFinite(score)) {
    return 0;
  }

  return Math.max(0, Math.min(1, score));
}

export function maxScore(scores: number[]): number {
  if (!scores.length) {
    return 0;
  }

  return clampScore(Math.max(...scores));
}

export function riskLevelFromScore(score: number): RiskLevel {
  const normalized = clampScore(score);

  if (normalized >= 0.85) {
    return RISK_LEVELS.CRITICAL;
  }

  if (normalized >= 0.65) {
    return RISK_LEVELS.HIGH;
  }

  if (normalized >= 0.35) {
    return RISK_LEVELS.MEDIUM;
  }

  return RISK_LEVELS.LOW;
}
