import { RISK_LEVELS } from "../../core/constants/risk-levels";
import { SIGNAL_TYPES, type SignalType } from "../../core/constants/signal-types";
import type { Analyzer } from "../../core/interfaces/analyzer";
import type { AnalyzerResult } from "../../core/types/analyzer-result";
import type { AnalysisStage, SecurityContext } from "../../core/types/security-context";
import { maxScore, riskLevelFromScore } from "../../utils/scoring";
import { detectCommandInjection } from "./detectors/command-injection-detector";
import { detectSqlInjection } from "./detectors/sql-injection-detector";
import { detectUnsafeHtml } from "./detectors/unsafe-html-detector";
import { scoreOutputRisk } from "./scoring/output-risk-scorer";
import type {
  OutputDetectorResult,
  OutputRiskConfidence,
} from "./types";

function normalizeOutputText(text: string): string {
  return text
    .replace(/\r\n/g, "\n")
    .replace(/[\u200B-\u200F\uFEFF]/g, "")
    .replace(/[ \t]+/g, " ")
    .trim();
}

function confidenceScore(confidence: OutputRiskConfidence): number {
  if (confidence === "high") {
    return 1;
  }

  if (confidence === "medium") {
    return 0.66;
  }

  return 0.33;
}

function detectorSignalType(detector: OutputDetectorResult["detector"]): SignalType {
  switch (detector) {
    case "unsafe_html":
      return SIGNAL_TYPES.UNSAFE_HTML_DETECTED;
    case "command_injection":
      return SIGNAL_TYPES.COMMAND_INJECTION_DETECTED;
    case "sql_injection":
      return SIGNAL_TYPES.SQL_INJECTION_DETECTED;
  }
}

export class OutputRiskAnalyzer implements Analyzer {
  public readonly name = "output-risk-analyzer";

  supportsStage(stage: AnalysisStage): boolean {
    return stage === "output";
  }

  analyze(context: SecurityContext): AnalyzerResult {
    const output = normalizeOutputText(context.outputText ?? "");

    const detectorResults: OutputDetectorResult[] = [
      detectUnsafeHtml(output),
      detectCommandInjection(output),
      detectSqlInjection(output),
    ];

    const unsafeHtmlResult = detectorResults.find((result) => result.detector === "unsafe_html");
    const commandResult = detectorResults.find(
      (result) => result.detector === "command_injection",
    );
    const sqlResult = detectorResults.find((result) => result.detector === "sql_injection");

    const unsafeDetected = detectorResults.some((result) => result.detected);
    const risk = scoreOutputRisk(detectorResults);
    const executionScore = risk.boostedScore;

    const unsafeOutputScore = maxScore([
      unsafeHtmlResult?.score ?? 0,
      commandResult?.score ?? 0,
      sqlResult?.score ?? 0,
    ]);

    return {
      module: this.name,
      signals: [
        {
          type: SIGNAL_TYPES.UNSAFE_OUTPUT,
          module: this.name,
          riskLevel: riskLevelFromScore(unsafeOutputScore),
          score: unsafeOutputScore,
          detected: unsafeDetected,
          message: unsafeDetected
            ? "Potentially unsafe output content detected"
            : "No obvious unsafe output patterns detected",
          evidence: {
            unsafeHtmlMatches: unsafeHtmlResult?.totalMatches ?? 0,
            commandMatches: commandResult?.totalMatches ?? 0,
            sqlMatches: sqlResult?.totalMatches ?? 0,
          },
        },
        {
          type: SIGNAL_TYPES.CODE_EXECUTION_RISK,
          module: this.name,
          riskLevel: riskLevelFromScore(executionScore),
          score: executionScore,
          detected: executionScore > 0,
          message: "Computed output execution risk score",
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
          type: SIGNAL_TYPES.OUTPUT_RISK_CONFIDENCE,
          module: this.name,
          riskLevel:
            risk.confidence === "high"
              ? RISK_LEVELS.HIGH
              : risk.confidence === "medium"
                ? RISK_LEVELS.MEDIUM
                : RISK_LEVELS.LOW,
          score: confidenceScore(risk.confidence),
          detected: unsafeDetected,
          message: `Output risk confidence: ${risk.confidence}`,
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
              critical: result.critical,
            },
          })),
      ],
      metadata: {
        analyzedChars: output.length,
      },
    };
  }
}
