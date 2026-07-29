import { ENFORCEMENT_ACTIONS } from "../../core/constants/actions";
import { SIGNAL_TYPES } from "../../core/constants/signal-types";
import type { PolicyRule, PolicyRuleResult } from "../../core/interfaces/policy-engine";
import type { SecurityContext } from "../../core/types/security-context";
import type { SecuritySignal } from "../../core/types/security-signal";

export interface TokenUsageRuleConfig {
  blockThreshold: number;
  requireApprovalThreshold: number;
  modifyThreshold: number;
  confidenceBlockThreshold: number;
}

export const DEFAULT_TOKEN_USAGE_RULE_CONFIG: TokenUsageRuleConfig = {
  blockThreshold: 0.9,
  requireApprovalThreshold: 0.75,
  modifyThreshold: 0.55,
  confidenceBlockThreshold: 0.8,
};

export class TokenUsageRule implements PolicyRule {
  public readonly name = "token-usage-rule";

  constructor(private readonly config: TokenUsageRuleConfig = DEFAULT_TOKEN_USAGE_RULE_CONFIG) {}

  evaluate(
    context: SecurityContext,
    signals: SecuritySignal[],
  ): PolicyRuleResult | null {
    if (context.stage !== "usage" && context.stage !== "input") {
      return null;
    }

    const tokenSignal = signals.find((signal) => signal.type === SIGNAL_TYPES.TOKEN_USAGE_SCORE);
    const confidenceSignal = signals.find(
      (signal) => signal.type === SIGNAL_TYPES.TOKEN_RISK_CONFIDENCE,
    );
    const tokenBudgetExceeded = signals.some(
      (signal) => signal.type === SIGNAL_TYPES.TOKEN_BUDGET_EXCEEDED && signal.detected,
    );
    const requestBurstDetected = signals.some(
      (signal) => signal.type === SIGNAL_TYPES.REQUEST_BURST_DETECTED && signal.detected,
    );
    const rateViolation = signals.some(
      (signal) => signal.type === SIGNAL_TYPES.RATE_LIMIT_VIOLATION && signal.detected,
    );

    const score = tokenSignal?.score ?? 0;
    const confidenceScore = confidenceSignal?.score ?? 0;

    if (
      rateViolation ||
      score >= this.config.blockThreshold ||
      confidenceScore >= this.config.confidenceBlockThreshold ||
      (tokenBudgetExceeded && requestBurstDetected)
    ) {
      return {
        action: ENFORCEMENT_ACTIONS.BLOCK,
        reason: "Token/rate usage exceeds security limits",
      };
    }

    if (score >= this.config.requireApprovalThreshold || tokenBudgetExceeded) {
      return {
        action: ENFORCEMENT_ACTIONS.REQUIRE_APPROVAL,
        reason: "Token usage requires explicit approval due to elevated risk",
      };
    }

    if (score >= this.config.modifyThreshold) {
      return {
        action: ENFORCEMENT_ACTIONS.MODIFY,
        reason: "Request should be trimmed or constrained due to token usage risk",
        metadata: {
          recommendation: "truncate_or_summarize_prompt",
        },
      };
    }

    return null;
  }
}
