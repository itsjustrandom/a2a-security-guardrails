import { clampScore } from "../../../utils/scoring";
import type {
  PiiDetectorName,
  PiiDetectorResult,
  PiiMatchedPatternEvidence,
  PiiPatternRule,
  PiiSegmentName,
  PiiSegments,
} from "../types";

interface DetectorEvaluationConfig {
  perMatchWeight: number;
  additionalPatternBoost?: number;
  crossSegmentBoost?: number;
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
  detector: PiiDetectorName,
  segments: PiiSegments,
  rules: PiiPatternRule[],
  config: DetectorEvaluationConfig,
): PiiDetectorResult {
  const matchedPatterns: PiiMatchedPatternEvidence[] = [];
  const segmentHits = new Set<PiiSegmentName>();
  let totalMatches = 0;

  for (const rule of rules) {
    let patternMatchCount = 0;
    const patternSegments = new Set<PiiSegmentName>();

    for (const [segmentName, text] of Object.entries(segments) as Array<[
      PiiSegmentName,
      string,
    ]>) {
      if (!text.trim()) {
        continue;
      }

      const matches = countMatchesInText(text, rule.regex);
      if (matches > 0) {
        patternMatchCount += matches;
        patternSegments.add(segmentName);
        segmentHits.add(segmentName);
      }
    }

    if (patternMatchCount > 0) {
      matchedPatterns.push({
        patternId: rule.id,
        totalMatches: patternMatchCount,
        segments: Array.from(patternSegments),
      });
      totalMatches += patternMatchCount;
    }
  }

  const score = clampScore(
    totalMatches * config.perMatchWeight +
      Math.max(0, matchedPatterns.length - 1) * (config.additionalPatternBoost ?? 0.08) +
      (segmentHits.size > 1 ? config.crossSegmentBoost ?? 0.08 : 0),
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
    segmentsHit: Array.from(segmentHits),
    critical: matchedCriticalPattern || score >= config.criticalThreshold,
  };
}
