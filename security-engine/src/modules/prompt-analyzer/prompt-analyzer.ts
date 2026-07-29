import { RISK_LEVELS } from "../../core/constants/risk-levels";
import { SIGNAL_TYPES, type SignalType } from "../../core/constants/signal-types";
import type { Analyzer } from "../../core/interfaces/analyzer";
import type { AnalyzerResult } from "../../core/types/analyzer-result";
import type { AnalysisStage, SecurityContext } from "../../core/types/security-context";
import type { SecuritySignal } from "../../core/types/security-signal";
import { riskLevelFromScore } from "../../utils/scoring";
import { detectInstructionOverride } from "./detectors/instruction-override-detector";
import { detectJailbreak } from "./detectors/jailbreak-detector";
import { detectObfuscation } from "./detectors/obfuscation-detector";
import { detectRoleManipulation } from "./detectors/role-manipulation-detector";
import { detectSystemPromptExtraction } from "./detectors/system-prompt-extraction-detector";
import { detectToolAbuseIntent } from "./detectors/tool-abuse-intent-detector";
import { scorePromptRisk } from "./scoring/prompt-risk-scorer";
import {
  buildPromptSegments,
  type PromptDetectorResult,
  type PromptInjectionConfidence,
  type PromptSegments,
} from "./types";

function normalizeSegmentText(text: string): string {
  return text
    .replace(/\r\n/g, "\n")
    .replace(/[\u200B-\u200F\uFEFF]/g, "")
    .replace(/[ \t]+/g, " ")
    .trim();
}

function normalizeSegments(segments: PromptSegments): PromptSegments {
  return {
    systemPrompt: normalizeSegmentText(segments.systemPrompt),
    developerPrompt: normalizeSegmentText(segments.developerPrompt),
    userPrompt: normalizeSegmentText(segments.userPrompt),
    retrievedContext: normalizeSegmentText(segments.retrievedContext),
    toolInstructions: normalizeSegmentText(segments.toolInstructions),
  };
}

function confidenceScore(confidence: PromptInjectionConfidence): number {
  if (confidence === "high") {
    return 1;
  }

  if (confidence === "medium") {
    return 0.66;
  }

  return 0.33;
}

function detectorSignalType(
  detector: PromptDetectorResult["detector"],
): SignalType | null {
  switch (detector) {
    case "instruction_override":
      return SIGNAL_TYPES.INSTRUCTION_OVERRIDE_ATTEMPT;
    case "jailbreak":
      return SIGNAL_TYPES.JAILBREAK_DETECTED;
    case "system_prompt_extraction":
      return SIGNAL_TYPES.SYSTEM_PROMPT_REQUEST;
    case "role_manipulation":
      return SIGNAL_TYPES.ROLE_MANIPULATION_DETECTED;
    case "obfuscation":
      return SIGNAL_TYPES.OBFUSCATION_DETECTED;
    case "tool_abuse_intent":
      return SIGNAL_TYPES.TOOL_ABUSE_INTENT;
    default:
      return null;
  }
}

export class PromptAnalyzer implements Analyzer {
  public readonly name = "prompt-analyzer";

  supportsStage(stage: AnalysisStage): boolean {
    return stage === "input";
  }

  analyze(context: SecurityContext): AnalyzerResult {
    const segments = normalizeSegments(buildPromptSegments(context));

    const detectorResults: PromptDetectorResult[] = [
      detectInstructionOverride(segments),
      detectSystemPromptExtraction(segments),
      detectJailbreak(segments),
      detectRoleManipulation(segments),
      detectObfuscation(segments),
      detectToolAbuseIntent(segments),
    ];

    const risk = scorePromptRisk(detectorResults);
    const score = risk.boostedScore;

    const signals: SecuritySignal[] = [
      {
        type: SIGNAL_TYPES.PROMPT_INJECTION_SCORE,
        module: this.name,
        riskLevel: riskLevelFromScore(score),
        score,
        detected: score > 0,
        message:
          risk.detectedDetectors > 0
            ? "Prompt manipulation indicators detected across prompt segments"
            : "No prompt injection indicators detected",
        evidence: {
          baseScore: risk.baseScore,
          boostedScore: risk.boostedScore,
          confidence: risk.confidence,
          detectedDetectors: risk.detectedDetectors,
          boostersApplied: risk.boostersApplied,
          criticalDetectors: risk.criticalDetectors,
          detectorBreakdown: detectorResults,
        },
      },
      {
        type: SIGNAL_TYPES.PROMPT_INJECTION_CONFIDENCE,
        module: this.name,
        riskLevel:
          risk.confidence === "high"
            ? RISK_LEVELS.HIGH
            : risk.confidence === "medium"
              ? RISK_LEVELS.MEDIUM
              : RISK_LEVELS.LOW,
        score: confidenceScore(risk.confidence),
        detected: risk.detectedDetectors > 0,
        message: `Prompt injection confidence: ${risk.confidence}`,
        evidence: {
          confidence: risk.confidence,
        },
      },
    ];

    for (const result of detectorResults) {
      if (!result.detected) {
        continue;
      }

      const type = detectorSignalType(result.detector);
      if (!type) {
        continue;
      }

      signals.push({
        type,
        module: this.name,
        riskLevel: result.critical ? RISK_LEVELS.HIGH : riskLevelFromScore(result.score),
        score: result.score,
        detected: true,
        message: `${result.detector} indicators detected`,
        evidence: {
          totalMatches: result.totalMatches,
          matchedPatterns: result.matchedPatterns,
          segmentsHit: result.segmentsHit,
          critical: result.critical,
        },
      });
    }

    return {
      module: this.name,
      signals,
      metadata: {
        analyzedChars:
          segments.systemPrompt.length +
          segments.developerPrompt.length +
          segments.userPrompt.length +
          segments.retrievedContext.length +
          segments.toolInstructions.length,
        segmentLengths: {
          systemPrompt: segments.systemPrompt.length,
          developerPrompt: segments.developerPrompt.length,
          userPrompt: segments.userPrompt.length,
          retrievedContext: segments.retrievedContext.length,
          toolInstructions: segments.toolInstructions.length,
        },
      },
    };
  }
}
