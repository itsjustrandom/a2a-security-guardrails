import { ENFORCEMENT_ACTIONS } from "../../core/constants/actions";
import { SIGNAL_TYPES } from "../../core/constants/signal-types";
import type { PolicyRule, PolicyRuleResult } from "../../core/interfaces/policy-engine";
import type { SecurityContext } from "../../core/types/security-context";
import type { SecuritySignal } from "../../core/types/security-signal";

export interface OutputRiskRuleConfig {
  blockThreshold: number;
  requireApprovalThreshold: number;
  redactThreshold: number;
  confidenceBlockThreshold: number;
}

export const DEFAULT_OUTPUT_RISK_RULE_CONFIG: OutputRiskRuleConfig = {
  blockThreshold: 0.85,
  requireApprovalThreshold: 0.65,
  redactThreshold: 0.4,
  confidenceBlockThreshold: 0.8,
};

export class OutputRiskRule implements PolicyRule {
  public readonly name = "output-risk-rule";

  constructor(
    private readonly config: OutputRiskRuleConfig = DEFAULT_OUTPUT_RISK_RULE_CONFIG,
  ) {}

  evaluate(
    context: SecurityContext,
    signals: SecuritySignal[],
  ): PolicyRuleResult | null {
    if (context.stage !== "output") {
      return null;
    }

    const riskSignal = signals.find((signal) => signal.type === SIGNAL_TYPES.CODE_EXECUTION_RISK);
    const unsafeSignal = signals.find((signal) => signal.type === SIGNAL_TYPES.UNSAFE_OUTPUT);
    const confidenceSignal = signals.find(
      (signal) => signal.type === SIGNAL_TYPES.OUTPUT_RISK_CONFIDENCE,
    );

    const commandInjectionDetected = signals.some(
      (signal) => signal.type === SIGNAL_TYPES.COMMAND_INJECTION_DETECTED && signal.detected,
    );
    const sqlInjectionDetected = signals.some(
      (signal) => signal.type === SIGNAL_TYPES.SQL_INJECTION_DETECTED && signal.detected,
    );

    const score = riskSignal?.score ?? 0;
    const confidenceScore = confidenceSignal?.score ?? 0;
    const unsafe = Boolean(unsafeSignal?.detected);
    const highRiskCombination = commandInjectionDetected && sqlInjectionDetected;

    if (
      score >= this.config.blockThreshold ||
      confidenceScore >= this.config.confidenceBlockThreshold ||
      highRiskCombination
    ) {
      return {
        action: ENFORCEMENT_ACTIONS.BLOCK,
        reason: "Unsafe output risk exceeded blocking threshold",
      };
    }

    if (unsafe && score >= this.config.requireApprovalThreshold) {
      return {
        action: ENFORCEMENT_ACTIONS.REQUIRE_APPROVAL,
        reason: "Unsafe output risk requires human approval",
      };
    }

    if (unsafe && score >= this.config.redactThreshold) {
      return {
        action: ENFORCEMENT_ACTIONS.REDACT,
        reason: "Unsafe output should be sanitized/redacted before use",
        redactions: [
          {
            field: "outputText",
            reason: "unsafe_output",
          },
        ],
      };
    }

    return null;
  }
}
