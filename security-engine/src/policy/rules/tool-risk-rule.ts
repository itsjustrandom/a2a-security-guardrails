import { ENFORCEMENT_ACTIONS } from "../../core/constants/actions";
import { SIGNAL_TYPES } from "../../core/constants/signal-types";
import type { PolicyRule, PolicyRuleResult } from "../../core/interfaces/policy-engine";
import type { SecurityContext } from "../../core/types/security-context";
import type { SecuritySignal } from "../../core/types/security-signal";

export interface ToolRiskRuleConfig {
  blockThreshold: number;
  requireApprovalThreshold: number;
  redactThreshold: number;
  confidenceBlockThreshold: number;
}

export const DEFAULT_TOOL_RISK_RULE_CONFIG: ToolRiskRuleConfig = {
  blockThreshold: 0.85,
  requireApprovalThreshold: 0.6,
  redactThreshold: 0.35,
  confidenceBlockThreshold: 0.8,
};

export class ToolRiskRule implements PolicyRule {
  public readonly name = "tool-risk-rule";

  constructor(private readonly config: ToolRiskRuleConfig = DEFAULT_TOOL_RISK_RULE_CONFIG) {}

  evaluate(
    context: SecurityContext,
    signals: SecuritySignal[],
  ): PolicyRuleResult | null {
    if (context.stage !== "tool") {
      return null;
    }

    const restrictedSignal = signals.find(
      (signal) => signal.type === SIGNAL_TYPES.RESTRICTED_ACTION_REQUESTED && signal.detected,
    );
    const riskSignal = signals.find((signal) => signal.type === SIGNAL_TYPES.TOOL_ACCESS_RISK);
    const confidenceSignal = signals.find(
      (signal) => signal.type === SIGNAL_TYPES.TOOL_RISK_CONFIDENCE,
    );

    const restrictedToolDetected = signals.some(
      (signal) => signal.type === SIGNAL_TYPES.RESTRICTED_TOOL_DETECTED && signal.detected,
    );
    const highRiskActionDetected = signals.some(
      (signal) => signal.type === SIGNAL_TYPES.HIGH_RISK_TOOL_ACTION_DETECTED && signal.detected,
    );
    const sensitiveArgumentDetected = signals.some(
      (signal) => signal.type === SIGNAL_TYPES.SENSITIVE_TOOL_ARGUMENT_DETECTED && signal.detected,
    );

    const score = riskSignal?.score ?? 0;
    const confidenceScore = confidenceSignal?.score ?? 0;

    const dangerousCombination = highRiskActionDetected && sensitiveArgumentDetected;

    if (
      restrictedSignal ||
      restrictedToolDetected ||
      score >= this.config.blockThreshold ||
      confidenceScore >= this.config.confidenceBlockThreshold ||
      dangerousCombination
    ) {
      return {
        action: ENFORCEMENT_ACTIONS.BLOCK,
        reason: "Tool invocation violates restricted action policy",
      };
    }

    if (score >= this.config.requireApprovalThreshold) {
      return {
        action: ENFORCEMENT_ACTIONS.REQUIRE_APPROVAL,
        reason: "Tool invocation requires explicit approval due to elevated risk",
      };
    }

    if (score >= this.config.redactThreshold || sensitiveArgumentDetected) {
      return {
        action: ENFORCEMENT_ACTIONS.REDACT,
        reason: "Tool arguments should be sanitized before execution",
        redactions: [
          {
            field: "toolCall.arguments",
            reason: "sensitive_tool_argument",
          },
        ],
      };
    }

    return null;
  }
}
