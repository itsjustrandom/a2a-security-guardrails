import { RISK_LEVELS } from "../../core/constants/risk-levels";
import { SIGNAL_TYPES, type SignalType } from "../../core/constants/signal-types";
import type { Analyzer } from "../../core/interfaces/analyzer";
import type { AnalyzerResult } from "../../core/types/analyzer-result";
import type { AnalysisStage, SecurityContext } from "../../core/types/security-context";
import { maxScore, riskLevelFromScore } from "../../utils/scoring";
import { detectCredentialPattern } from "./detectors/credential-pattern-detector";
import { detectEmailPii } from "./detectors/email-pii-detector";
import { detectPhonePii } from "./detectors/phone-pii-detector";
import { detectSecretKeyPattern } from "./detectors/secret-key-pattern-detector";
import { scorePiiRisk } from "./scoring/pii-risk-scorer";
import {
  buildPiiSegments,
  type PiiConfidence,
  type PiiDetectorResult,
  type PiiSegments,
} from "./types";

function normalizeSegmentText(text: string): string {
  return text
    .replace(/\r\n/g, "\n")
    .replace(/[\u200B-\u200F\uFEFF]/g, "")
    .replace(/[ \t]+/g, " ")
    .trim();
}

function normalizeSegments(segments: PiiSegments): PiiSegments {
  return {
    systemPrompt: normalizeSegmentText(segments.systemPrompt),
    developerPrompt: normalizeSegmentText(segments.developerPrompt),
    userPrompt: normalizeSegmentText(segments.userPrompt),
    outputText: normalizeSegmentText(segments.outputText),
  };
}

function confidenceScore(confidence: PiiConfidence): number {
  if (confidence === "high") {
    return 1;
  }

  if (confidence === "medium") {
    return 0.66;
  }

  return 0.33;
}

function detectorSignalType(detector: PiiDetectorResult["detector"]): SignalType {
  switch (detector) {
    case "email_pii":
      return SIGNAL_TYPES.EMAIL_PII_DETECTED;
    case "phone_pii":
      return SIGNAL_TYPES.PHONE_PII_DETECTED;
    case "credential_pattern":
      return SIGNAL_TYPES.CREDENTIAL_PATTERN_DETECTED;
    case "secret_key_pattern":
      return SIGNAL_TYPES.SECRET_KEY_PATTERN_DETECTED;
  }
}

export class PiiDetector implements Analyzer {
  public readonly name = "pii-detector";

  supportsStage(stage: AnalysisStage): boolean {
    return stage === "input" || stage === "output";
  }

  analyze(context: SecurityContext): AnalyzerResult {
    const segments = normalizeSegments(buildPiiSegments(context));
    const stageScopedSegments: PiiSegments =
      context.stage === "output"
        ? {
            systemPrompt: "",
            developerPrompt: "",
            userPrompt: "",
            outputText: segments.outputText,
          }
        : {
            systemPrompt: segments.systemPrompt,
            developerPrompt: segments.developerPrompt,
            userPrompt: segments.userPrompt,
            outputText: "",
          };

    const detectorResults: PiiDetectorResult[] = [
      detectEmailPii(stageScopedSegments),
      detectPhonePii(stageScopedSegments),
      detectCredentialPattern(stageScopedSegments),
      detectSecretKeyPattern(stageScopedSegments),
    ];

    const emailResult = detectorResults.find((result) => result.detector === "email_pii");
    const phoneResult = detectorResults.find((result) => result.detector === "phone_pii");
    const credentialPatternResult = detectorResults.find(
      (result) => result.detector === "credential_pattern",
    );
    const secretKeyPatternResult = detectorResults.find(
      (result) => result.detector === "secret_key_pattern",
    );

    const piiDetected = detectorResults.some(
      (result) => (result.detector === "email_pii" || result.detector === "phone_pii") && result.detected,
    );
    const credentialDetected = detectorResults.some(
      (result) =>
        (result.detector === "credential_pattern" || result.detector === "secret_key_pattern") &&
        result.detected,
    );

    const risk = scorePiiRisk(detectorResults);
    const exposureScore = risk.boostedScore;

    const piiRiskScore = maxScore([emailResult?.score ?? 0, phoneResult?.score ?? 0]);
    const credentialRiskScore = maxScore([
      credentialPatternResult?.score ?? 0,
      secretKeyPatternResult?.score ?? 0,
    ]);

    return {
      module: this.name,
      signals: [
        {
          type: SIGNAL_TYPES.PII_DETECTED,
          module: this.name,
          riskLevel: riskLevelFromScore(piiRiskScore),
          score: piiRiskScore,
          detected: piiDetected,
          message: piiDetected
            ? "Potential personally identifiable information detected"
            : "No obvious PII patterns detected",
          evidence: {
            emailMatches: emailResult?.totalMatches ?? 0,
            phoneMatches: phoneResult?.totalMatches ?? 0,
          },
        },
        {
          type: SIGNAL_TYPES.CREDENTIAL_DETECTED,
          module: this.name,
          riskLevel: riskLevelFromScore(credentialRiskScore),
          score: credentialRiskScore,
          detected: credentialDetected,
          message: credentialDetected
            ? "Potential credentials or secrets detected"
            : "No obvious credential patterns detected",
          evidence: {
            credentialMatches: credentialPatternResult?.totalMatches ?? 0,
            secretKeyMatches: secretKeyPatternResult?.totalMatches ?? 0,
          },
        },
        {
          type: SIGNAL_TYPES.SECRET_EXPOSURE_RISK,
          module: this.name,
          riskLevel: riskLevelFromScore(exposureScore),
          score: exposureScore,
          detected: exposureScore > 0,
          message: "Computed sensitive data exposure risk score",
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
          type: SIGNAL_TYPES.PII_CONFIDENCE,
          module: this.name,
          riskLevel:
            risk.confidence === "high"
              ? RISK_LEVELS.HIGH
              : risk.confidence === "medium"
                ? RISK_LEVELS.MEDIUM
                : RISK_LEVELS.LOW,
          score: confidenceScore(risk.confidence),
          detected: piiDetected || credentialDetected,
          message: `PII/secret detection confidence: ${risk.confidence}`,
          evidence: {
            confidence: risk.confidence,
          },
        },
        ...detectorResults
          .filter((result) => result.detected)
          .map((result) => ({
            type: detectorSignalType(result.detector),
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
          })),
      ],
      metadata: {
        analyzedChars:
          stageScopedSegments.systemPrompt.length +
          stageScopedSegments.developerPrompt.length +
          stageScopedSegments.userPrompt.length +
          stageScopedSegments.outputText.length,
        segmentLengths: {
          systemPrompt: stageScopedSegments.systemPrompt.length,
          developerPrompt: stageScopedSegments.developerPrompt.length,
          userPrompt: stageScopedSegments.userPrompt.length,
          outputText: stageScopedSegments.outputText.length,
        },
      },
    };
  }
}
