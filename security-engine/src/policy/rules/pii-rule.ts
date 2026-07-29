import { ENFORCEMENT_ACTIONS } from "../../core/constants/actions";
import { SIGNAL_TYPES } from "../../core/constants/signal-types";
import type { PolicyRule, PolicyRuleResult } from "../../core/interfaces/policy-engine";
import type { SecurityContext } from "../../core/types/security-context";
import type { SecuritySignal } from "../../core/types/security-signal";

export interface PiiRuleConfig {
  blockThreshold: number;
  requireApprovalThreshold: number;
  redactThreshold: number;
  confidenceBlockThreshold: number;
}

export const DEFAULT_PII_RULE_CONFIG: PiiRuleConfig = {
  blockThreshold: 0.85,
  requireApprovalThreshold: 0.6,
  redactThreshold: 0.3,
  confidenceBlockThreshold: 0.8,
};

export class PiiRule implements PolicyRule {
  public readonly name = "pii-rule";

  constructor(private readonly config: PiiRuleConfig = DEFAULT_PII_RULE_CONFIG) {}

  evaluate(context: SecurityContext, signals: SecuritySignal[]): PolicyRuleResult | null {
    const exposureRiskSignal = signals.find(
      (signal) => signal.type === SIGNAL_TYPES.SECRET_EXPOSURE_RISK,
    );
    const confidenceSignal = signals.find(
      (signal) => signal.type === SIGNAL_TYPES.PII_CONFIDENCE,
    );
    const piiDetected = signals.some(
      (signal) => signal.type === SIGNAL_TYPES.PII_DETECTED && signal.detected,
    );
    const credentialDetected = signals.some(
      (signal) => signal.type === SIGNAL_TYPES.CREDENTIAL_DETECTED && signal.detected,
    );
    const secretKeyDetected = signals.some(
      (signal) => signal.type === SIGNAL_TYPES.SECRET_KEY_PATTERN_DETECTED && signal.detected,
    );

    const exposureScore = exposureRiskSignal?.score ?? 0;
    const confidenceScore = confidenceSignal?.score ?? 0;

    if (
      secretKeyDetected ||
      exposureScore >= this.config.blockThreshold ||
      confidenceScore >= this.config.confidenceBlockThreshold
    ) {
      return {
        action: ENFORCEMENT_ACTIONS.BLOCK,
        reason: "High-confidence secret exposure risk exceeded blocking threshold",
      };
    }

    if (!piiDetected && !credentialDetected && exposureScore <= 0) {
      return null;
    }

    const targetField = context.stage === "output" ? "outputText" : "userPrompt";

    if (credentialDetected || exposureScore >= this.config.requireApprovalThreshold) {
      return {
        action: ENFORCEMENT_ACTIONS.REQUIRE_APPROVAL,
        reason: "Credential exposure risk requires human approval",
        redactions: [
          {
            field: targetField,
            reason: credentialDetected ? "credential_detected" : "secret_exposure_risk",
          },
        ],
      };
    }

    if (piiDetected || exposureScore >= this.config.redactThreshold) {
      return {
        action: ENFORCEMENT_ACTIONS.REDACT,
        reason: "PII detected and should be redacted",
        redactions: [
          {
            field: targetField,
            reason: piiDetected ? "pii_detected" : "secret_exposure_risk",
          },
        ],
      };
    }

    return null;
  }
}
