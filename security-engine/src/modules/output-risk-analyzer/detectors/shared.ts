import { clampScore } from "../../../utils/scoring";
import type {
  OutputDetectorName,
  OutputDetectorResult,
  OutputMatchedPatternEvidence,
  OutputPatternRule,
} from "../types";

interface DetectorEvaluationConfig {
  perMatchWeight: number;
  additionalPatternBoost?: number;
  criticalThreshold: number;
  criticalPatternIds?: string[];
}

function countMatchesInText(text: string, pattern: RegExp): number {
  const regex = new RegExp(
    pattern.source,
    pattern.flags.includes("g") ? pattern.flags : `${pattern.flags}g`,
  );
  return text.match(regex)?.length ?? 0;
}

export function evaluateDetectorRules(
  detector: OutputDetectorName,
  text: string,
  rules: OutputPatternRule[],
  config: DetectorEvaluationConfig,
): OutputDetectorResult {
  const matchedPatterns: OutputMatchedPatternEvidence[] = [];
  let totalMatches = 0;

  for (const rule of rules) {
    const patternMatchCount = countMatchesInText(text, rule.regex);

    if (patternMatchCount > 0) {
      matchedPatterns.push({
        patternId: rule.id,
        totalMatches: patternMatchCount,
      });
      totalMatches += patternMatchCount;
    }
  }

  const score = clampScore(
    totalMatches * config.perMatchWeight +
      Math.max(0, matchedPatterns.length - 1) * (config.additionalPatternBoost ?? 0.1),
  );

  const criticalPatternIds = new Set(config.criticalPatternIds ?? []);
  const matchedCriticalPattern = matchedPatterns.some((match) =>
    criticalPatternIds.has(match.patternId),
  );

  return {
    detector,
    detected: totalMatches > 0,
    score,
    totalMatches,
    matchedPatterns,
    critical: matchedCriticalPattern || score >= config.criticalThreshold,
  };
}
