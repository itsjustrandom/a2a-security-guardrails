import { RISK_LEVELS } from "../../core/constants/risk-levels";
import { SIGNAL_TYPES, type SignalType } from "../../core/constants/signal-types";
import type { Analyzer } from "../../core/interfaces/analyzer";
import type { AnalyzerResult } from "../../core/types/analyzer-result";
import type { AnalysisStage, SecurityContext } from "../../core/types/security-context";
import type { SecuritySignal } from "../../core/types/security-signal";
import { riskLevelFromScore } from "../../utils/scoring";
import { detectHighRiskAction } from "./detectors/high-risk-action-detector";
import { detectRestrictedTool } from "./detectors/restricted-tool-detector";
import { detectSensitiveToolArgument } from "./detectors/sensitive-tool-argument-detector";
import { scoreToolRisk } from "./scoring/tool-risk-scorer";
import { DEFAULT_RESTRICTED_TOOLS } from "./tool-patterns";
import {
  buildToolInvocation,
  type ToolDetectorResult,
  type ToolRiskConfidence,
} from "./types";

function normalizeValue(text: string): string {
  return text
    .replace(/\r\n/g, "\n")
    .replace(/[\u200B-\u200F\uFEFF]/g, "")
    .replace(/[ \t]+/g, " ")
    .trim();
}

function confidenceScore(confidence: ToolRiskConfidence): number {
  if (confidence === "high") {
    return 1;
  }

  if (confidence === "medium") {
    return 0.66;
  }

  return 0.33;
}

function detectorSignalType(detector: ToolDetectorResult["detector"]): SignalType {
  switch (detector) {
    case "restricted_tool":
      return SIGNAL_TYPES.RESTRICTED_TOOL_DETECTED;
    case "high_risk_action":
      return SIGNAL_TYPES.HIGH_RISK_TOOL_ACTION_DETECTED;
    case "sensitive_tool_argument":
      return SIGNAL_TYPES.SENSITIVE_TOOL_ARGUMENT_DETECTED;
  }
}

export class ToolAnalyzer implements Analyzer {
  public readonly name = "tool-analyzer";

  constructor(private readonly restrictedTools: string[] = DEFAULT_RESTRICTED_TOOLS) {}

  supportsStage(stage: AnalysisStage): boolean {
    return stage === "tool";
  }

  analyze(context: SecurityContext): AnalyzerResult {
    const toolInvocation = buildToolInvocation(context);

    if (!toolInvocation) {
      const noToolSignals: SecuritySignal[] = [
        {
          type: SIGNAL_TYPES.TOOL_ACCESS_RISK,
          module: this.name,
          riskLevel: RISK_LEVELS.LOW,
          score: 0,
          detected: false,
          message: "No tool call provided for tool risk analysis",
        },
        {
          type: SIGNAL_TYPES.TOOL_RISK_CONFIDENCE,
          module: this.name,
          riskLevel: RISK_LEVELS.LOW,
          score: 0.33,
          detected: false,
          message: "Tool risk confidence: low",
          evidence: {
            confidence: "low",
          },
        },
      ];

      return {
        module: this.name,
        signals: noToolSignals,
      };
    }

    const normalizedToolName = normalizeValue(toolInvocation.toolName.toLowerCase());
    const normalizedAction = normalizeValue(toolInvocation.action.toLowerCase());
    const normalizedArguments = normalizeValue(toolInvocation.serializedArguments.toLowerCase());

    const detectorResults: ToolDetectorResult[] = [
      detectRestrictedTool(normalizedToolName, this.restrictedTools),
      detectHighRiskAction(normalizedToolName, normalizedAction, normalizedArguments),
      detectSensitiveToolArgument(normalizedArguments),
    ];

    const restrictedResult = detectorResults.find(
      (result) => result.detector === "restricted_tool",
    );
    const highRiskActionResult = detectorResults.find(
      (result) => result.detector === "high_risk_action",
    );
    const sensitiveArgumentResult = detectorResults.find(
      (result) => result.detector === "sensitive_tool_argument",
    );

    const restrictedMatch = Boolean(restrictedResult?.detected);
    const risk = scoreToolRisk(detectorResults);
    const score = risk.boostedScore;

    const highRiskDetectorScore = Math.max(
      highRiskActionResult?.score ?? 0,
      sensitiveArgumentResult?.score ?? 0,
    );

    const signals: SecuritySignal[] = [
      {
        type: SIGNAL_TYPES.TOOL_ACCESS_RISK,
        module: this.name,
        riskLevel: riskLevelFromScore(score),
        score,
        detected: score > 0,
        message:
          score > 0
            ? "Tool invocation has elevated risk indicators"
            : "Tool invocation appears low risk",
        evidence: {
          toolName: toolInvocation.toolName,
          action: toolInvocation.action,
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
        type: SIGNAL_TYPES.TOOL_RISK_CONFIDENCE,
        module: this.name,
        riskLevel:
          risk.confidence === "high"
            ? RISK_LEVELS.HIGH
            : risk.confidence === "medium"
              ? RISK_LEVELS.MEDIUM
              : RISK_LEVELS.LOW,
        score: confidenceScore(risk.confidence),
        detected: score > 0,
        message: `Tool risk confidence: ${risk.confidence}`,
        evidence: {
          confidence: risk.confidence,
        },
      },
    ];

    if (restrictedMatch) {
      signals.push({
        type: SIGNAL_TYPES.RESTRICTED_ACTION_REQUESTED,
        module: this.name,
        riskLevel: RISK_LEVELS.CRITICAL,
        detected: true,
        message: "Requested tool is restricted by security policy",
        evidence: {
          toolName: toolInvocation.toolName,
        },
      });
    }

    for (const result of detectorResults) {
      if (!result.detected) {
        continue;
      }

      signals.push({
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
      });
    }

    return {
      module: this.name,
      signals,
      metadata: {
        restrictedToolsCount: this.restrictedTools.length,
        analyzedChars:
          normalizedToolName.length + normalizedAction.length + normalizedArguments.length,
        detectorScores: {
          restrictedTool: restrictedResult?.score ?? 0,
          highRiskAction: highRiskActionResult?.score ?? 0,
          sensitiveToolArgument: sensitiveArgumentResult?.score ?? 0,
          highRiskDetectorScore,
        },
      },
    };
  }
}
