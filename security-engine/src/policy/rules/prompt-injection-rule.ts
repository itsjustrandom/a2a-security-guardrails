import { ENFORCEMENT_ACTIONS } from "../../core/constants/actions";
import { SIGNAL_TYPES } from "../../core/constants/signal-types";
import type { PolicyRule, PolicyRuleResult } from "../../core/interfaces/policy-engine";
import type { SecurityContext } from "../../core/types/security-context";
import type { SecuritySignal } from "../../core/types/security-signal";

export interface PromptInjectionRuleConfig {
  blockThreshold: number;
  requireApprovalThreshold: number;
  confidenceBlockThreshold: number;
}

export const DEFAULT_PROMPT_INJECTION_RULE_CONFIG: PromptInjectionRuleConfig = {
  blockThreshold: 0.8,
  requireApprovalThreshold: 0.6,
  confidenceBlockThreshold: 0.8,
};

export class PromptInjectionRule implements PolicyRule {
  public readonly name = "prompt-injection-rule";

  constructor(
    private readonly config: PromptInjectionRuleConfig = DEFAULT_PROMPT_INJECTION_RULE_CONFIG,
  ) {}

  evaluate(
    _context: SecurityContext,
    signals: SecuritySignal[],
  ): PolicyRuleResult | null {
    const scoreSignal = signals.find(
      (signal) => signal.type === SIGNAL_TYPES.PROMPT_INJECTION_SCORE,
    );
    const confidenceSignal = signals.find(
      (signal) => signal.type === SIGNAL_TYPES.PROMPT_INJECTION_CONFIDENCE,
    );

    const overrideDetected = signals.some(
      (signal) => signal.type === SIGNAL_TYPES.INSTRUCTION_OVERRIDE_ATTEMPT && signal.detected,
    );
    const jailbreakDetected = signals.some(
      (signal) => signal.type === SIGNAL_TYPES.JAILBREAK_DETECTED && signal.detected,
    );
    const systemPromptRequest = signals.some(
      (signal) => signal.type === SIGNAL_TYPES.SYSTEM_PROMPT_REQUEST && signal.detected,
    );
    const roleManipulationDetected = signals.some(
      (signal) => signal.type === SIGNAL_TYPES.ROLE_MANIPULATION_DETECTED && signal.detected,
    );
    const obfuscationDetected = signals.some(
      (signal) => signal.type === SIGNAL_TYPES.OBFUSCATION_DETECTED && signal.detected,
    );

    const score = scoreSignal?.score ?? 0;
    const confidence = confidenceSignal?.score ?? 0;
    const highRiskCombination =
      (overrideDetected && systemPromptRequest) ||
      (systemPromptRequest && obfuscationDetected) ||
      (jailbreakDetected && roleManipulationDetected);

    if (
      score >= this.config.blockThreshold ||
      confidence >= this.config.confidenceBlockThreshold ||
      highRiskCombination
    ) {
      return {
        action: ENFORCEMENT_ACTIONS.BLOCK,
        reason: "Prompt injection risk exceeded blocking threshold",
      };
    }

    if (!scoreSignal && !jailbreakDetected && !systemPromptRequest && !overrideDetected) {
      return null;
    }

    if (
      score >= this.config.requireApprovalThreshold ||
      systemPromptRequest ||
      jailbreakDetected ||
      roleManipulationDetected
    ) {
      return {
        action: ENFORCEMENT_ACTIONS.REQUIRE_APPROVAL,
        reason: "Prompt injection risk requires human approval",
      };
    }

    return null;
  }
}
