"use strict";

const path = require("node:path");
const { ENFORCEMENT_ACTIONS } = require("../dist/core/constants/actions");
const { RISK_LEVELS } = require("../dist/core/constants/risk-levels");
const { SIGNAL_TYPES } = require("../dist/core/constants/signal-types");
const { DefaultPolicyEngine } = require("../dist/policy/default-policy-engine");

function assert(condition, message) {
  if (!condition) {
    throw new Error(message);
  }
}

const configPath = path.resolve(__dirname, "fixtures", "policy-config.json");
const yamlConfigPath = path.resolve(__dirname, "fixtures", "policy-config.yaml");

const policyEngine = new DefaultPolicyEngine({
  policyConfigPath: configPath,
});

const yamlPolicyEngine = new DefaultPolicyEngine({
  policyConfigPath: yamlConfigPath,
});

const context = {
  requestId: "policy-config-runtime",
  timestamp: new Date().toISOString(),
  stage: "input",
  userPrompt: "test",
};

const approvalDecision = policyEngine.evaluate(context, [
  {
    type: SIGNAL_TYPES.PROMPT_INJECTION_SCORE,
    module: "prompt-analyzer",
    riskLevel: RISK_LEVELS.MEDIUM,
    score: 0.52,
    detected: true,
    message: "Moderate score",
  },
]);

assert(approvalDecision, "Expected approval decision from config override");
assert(
  approvalDecision.action === ENFORCEMENT_ACTIONS.REQUIRE_APPROVAL,
  "Expected REQUIRE_APPROVAL from configured threshold",
);

const usageContext = {
  requestId: "policy-config-runtime-usage",
  timestamp: new Date().toISOString(),
  stage: "usage",
};

const modifyDecision = policyEngine.evaluate(usageContext, [
  {
    type: SIGNAL_TYPES.TOKEN_USAGE_SCORE,
    module: "token-monitor",
    riskLevel: RISK_LEVELS.MEDIUM,
    score: 0.47,
    detected: true,
    message: "Moderate token usage",
  },
]);

assert(modifyDecision, "Expected modify decision from configured token thresholds");
assert(
  modifyDecision.action === ENFORCEMENT_ACTIONS.MODIFY,
  "Expected MODIFY from configured token modify threshold",
);

const yamlApprovalDecision = yamlPolicyEngine.evaluate(context, [
  {
    type: SIGNAL_TYPES.PROMPT_INJECTION_SCORE,
    module: "prompt-analyzer",
    riskLevel: RISK_LEVELS.MEDIUM,
    score: 0.57,
    detected: true,
    message: "Moderate score",
  },
]);

assert(yamlApprovalDecision, "Expected YAML-backed approval decision");
assert(
  yamlApprovalDecision.action === ENFORCEMENT_ACTIONS.REQUIRE_APPROVAL,
  "Expected REQUIRE_APPROVAL from YAML config threshold",
);

const overrideEngine = new DefaultPolicyEngine({
  policyConfigPath: yamlConfigPath,
  policyConfig: {
    promptInjection: {
      requireApprovalThreshold: 0.65,
    },
  },
});

const overriddenDecision = overrideEngine.evaluate(context, [
  {
    type: SIGNAL_TYPES.PROMPT_INJECTION_SCORE,
    module: "prompt-analyzer",
    riskLevel: RISK_LEVELS.MEDIUM,
    score: 0.57,
    detected: true,
    message: "Moderate score",
  },
]);

assert(
  overriddenDecision.action === ENFORCEMENT_ACTIONS.ALLOW,
  "Expected in-code policyConfig override to take precedence over file config",
);

console.log("policy-config.runtime.test.js passed");
