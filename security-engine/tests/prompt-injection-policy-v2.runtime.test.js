"use strict";

const { ENFORCEMENT_ACTIONS } = require("../dist/core/constants/actions");
const { RISK_LEVELS } = require("../dist/core/constants/risk-levels");
const { SIGNAL_TYPES } = require("../dist/core/constants/signal-types");
const {
  PromptInjectionRule,
} = require("../dist/policy/rules/prompt-injection-rule");

function assert(condition, message) {
  if (!condition) {
    throw new Error(message);
  }
}

const rule = new PromptInjectionRule();
const context = {
  requestId: "policy-v2",
  timestamp: new Date().toISOString(),
  stage: "input",
  userPrompt: "test",
};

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

assert(blockDecision, "Expected block decision");
assert(
  blockDecision.action === ENFORCEMENT_ACTIONS.BLOCK,
  "Expected BLOCK action for high-risk policy case",
);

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

assert(approvalDecision, "Expected approval decision");
assert(
  approvalDecision.action === ENFORCEMENT_ACTIONS.REQUIRE_APPROVAL,
  "Expected REQUIRE_APPROVAL action for medium-risk policy case",
);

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

assert(benignDecision === null, "Expected null result for benign policy case");

console.log("prompt-injection-policy-v2.runtime.test.js passed");
