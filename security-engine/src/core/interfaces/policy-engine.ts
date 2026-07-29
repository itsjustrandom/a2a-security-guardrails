import type { EnforcementAction } from "../constants/actions";
import type { SecurityContext } from "../types/security-context";
import type { PolicyDecision } from "../types/policy-decision";
import type { SecuritySignal } from "../types/security-signal";

export interface PolicyRuleResult {
  action: EnforcementAction;
  reason: string;
  redactions?: Array<{
    field: string;
    reason: string;
  }>;
  metadata?: Record<string, unknown>;
}

export interface PolicyRule {
  readonly name: string;
  evaluate(
    context: SecurityContext,
    signals: SecuritySignal[],
  ): PolicyRuleResult | null;
}

export interface PolicyEngine {
  evaluate(context: SecurityContext, signals: SecuritySignal[]): PolicyDecision;
}
