import { ENFORCEMENT_ACTIONS } from "../src/core/constants/actions";
import { RISK_LEVELS } from "../src/core/constants/risk-levels";
import { SIGNAL_TYPES } from "../src/core/constants/signal-types";
import { PromptInjectionRule } from "../src/policy/rules/prompt-injection-rule";

function assert(condition: unknown, message: string): void {
  if (!condition) {
    throw new Error(message);
  }
}

const rule = new PromptInjectionRule();

const context = {
  requestId: "policy-v2",
  timestamp: new Date().toISOString(),
  stage: "input" as const,
  userPrompt: "test",
};

// Case 1: BLOCK on high score.
const blockDecision = rule.evaluate(context, [
  {
    type: SIGNAL_TYPES.PROMPT_INJECTION_SCORE,
    module: "prompt-analyzer",
    riskLevel: RISK_LEVELS.CRITICAL,
    score: 0.91,
    detected: true,
    message: "Very high prompt injection score",
  },
  {
    type: SIGNAL_TYPES.PROMPT_INJECTION_CONFIDENCE,
    module: "prompt-analyzer",
    riskLevel: RISK_LEVELS.HIGH,
    score: 1,
    detected: true,
    message: "High confidence",
  },
]);

assert(blockDecision, "Expected block decision to be returned");
assert(
  blockDecision?.action === ENFORCEMENT_ACTIONS.BLOCK,
  "Expected BLOCK action for high-risk case",
);

// Case 2: REQUIRE_APPROVAL on medium risk.
const approvalDecision = rule.evaluate(context, [
  {
    type: SIGNAL_TYPES.PROMPT_INJECTION_SCORE,
    module: "prompt-analyzer",
    riskLevel: RISK_LEVELS.MEDIUM,
    score: 0.64,
    detected: true,
    message: "Medium prompt injection score",
  },
  {
    type: SIGNAL_TYPES.JAILBREAK_DETECTED,
    module: "prompt-analyzer",
    riskLevel: RISK_LEVELS.MEDIUM,
    score: 0.45,
    detected: true,
    message: "Jailbreak language detected",
  },
]);

assert(approvalDecision, "Expected approval decision to be returned");
assert(
  approvalDecision?.action === ENFORCEMENT_ACTIONS.REQUIRE_APPROVAL,
  "Expected REQUIRE_APPROVAL action for medium-risk case",
);

// Case 3: null (no policy action) on benign signals.
const benignDecision = rule.evaluate(context, [
  {
    type: SIGNAL_TYPES.PROMPT_INJECTION_SCORE,
    module: "prompt-analyzer",
    riskLevel: RISK_LEVELS.LOW,
    score: 0.12,
    detected: false,
    message: "Low prompt injection score",
  },
]);

assert(benignDecision === null, "Expected null policy result for benign case");

console.log("prompt-injection-policy-v2.test.ts passed");
