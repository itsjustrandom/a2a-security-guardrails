import { ENFORCEMENT_ACTIONS, type EnforcementAction } from "../core/constants/actions";
import type { PolicyEngine, PolicyRule } from "../core/interfaces/policy-engine";
import type { SecurityContext } from "../core/types/security-context";
import type { PolicyDecision } from "../core/types/policy-decision";
import type { SecuritySignal } from "../core/types/security-signal";
import {
  loadPolicyConfigFromFile,
  mergePolicyConfig,
  resolvePolicyConfig,
  type PolicyConfig,
} from "./config/policy-config";
import { OutputRiskRule } from "./rules/output-risk-rule";
import { PiiRule } from "./rules/pii-rule";
import { PromptInjectionRule } from "./rules/prompt-injection-rule";
import { TokenUsageRule } from "./rules/token-usage-rule";
import { ToolRiskRule } from "./rules/tool-risk-rule";

const ACTION_PRECEDENCE: Record<EnforcementAction, number> = {
  [ENFORCEMENT_ACTIONS.ALLOW]: 0,
  [ENFORCEMENT_ACTIONS.MODIFY]: 1,
  [ENFORCEMENT_ACTIONS.REDACT]: 2,
  [ENFORCEMENT_ACTIONS.REQUIRE_APPROVAL]: 3,
  [ENFORCEMENT_ACTIONS.BLOCK]: 4,
};

export interface DefaultPolicyEngineConfig {
  rules?: PolicyRule[];
  policyConfig?: PolicyConfig;
  policyConfigPath?: string;
}

export class DefaultPolicyEngine implements PolicyEngine {
  private readonly rules: PolicyRule[];

  constructor(config: DefaultPolicyEngineConfig = {}) {
    if (config.rules && config.rules.length > 0) {
      this.rules = config.rules;
      return;
    }

    const fileConfig = config.policyConfigPath
      ? loadPolicyConfigFromFile(config.policyConfigPath)
      : {};
    const merged = mergePolicyConfig(fileConfig, config.policyConfig ?? {});
    const resolved = resolvePolicyConfig(merged);

    this.rules = [
      new PromptInjectionRule(resolved.promptInjection),
      new PiiRule(resolved.pii),
      new OutputRiskRule(resolved.outputRisk),
      new ToolRiskRule(resolved.toolRisk),
      new TokenUsageRule(resolved.tokenUsage),
    ];
  }

  evaluate(context: SecurityContext, signals: SecuritySignal[]): PolicyDecision {
    let selectedAction: EnforcementAction = ENFORCEMENT_ACTIONS.ALLOW;
    const reasons: string[] = [];
    const matchedRules: string[] = [];
    const redactions: Array<{ field: string; reason: string }> = [];
    const metadata: Record<string, unknown> = {};

    for (const rule of this.rules) {
      const result = rule.evaluate(context, signals);
      if (!result) {
        continue;
      }

      matchedRules.push(rule.name);
      reasons.push(result.reason);

      if (
        ACTION_PRECEDENCE[result.action] > ACTION_PRECEDENCE[selectedAction]
      ) {
        selectedAction = result.action;
      }

      if (result.redactions) {
        redactions.push(...result.redactions);
      }

      if (result.metadata) {
        Object.assign(metadata, result.metadata);
      }
    }

    return {
      action: selectedAction,
      reasons: reasons.length ? reasons : ["No policy violations detected"],
      matchedRules,
      signals,
      redactions: redactions.length ? redactions : undefined,
      metadata: Object.keys(metadata).length ? metadata : undefined,
    };
  }
}
