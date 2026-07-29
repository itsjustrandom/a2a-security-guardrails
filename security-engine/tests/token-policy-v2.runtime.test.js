"use strict";

const { ENFORCEMENT_ACTIONS } = require("../dist/core/constants/actions");
const { RISK_LEVELS } = require("../dist/core/constants/risk-levels");
const { SIGNAL_TYPES } = require("../dist/core/constants/signal-types");
const { TokenUsageRule } = require("../dist/policy/rules/token-usage-rule");

function assert(condition, message) {
  if (!condition) {
    throw new Error(message);
  }
}

const rule = new TokenUsageRule();
const context = {
  requestId: "token-policy-v2",
  timestamp: new Date().toISOString(),
  stage: "usage",
};

const blockDecision = rule.evaluate(context, [
  {
    type: SIGNAL_TYPES.TOKEN_USAGE_SCORE,
    module: "token-monitor",
    riskLevel: RISK_LEVELS.CRITICAL,
    score: 0.95,
    detected: true,
    message: "Critical usage score",
  },
  {
    type: SIGNAL_TYPES.RATE_LIMIT_VIOLATION,
    module: "token-monitor",
    riskLevel: RISK_LEVELS.HIGH,
    detected: true,
    message: "Rate violation",
  },
]);

assert(blockDecision, "Expected block decision");
assert(blockDecision.action === ENFORCEMENT_ACTIONS.BLOCK, "Expected BLOCK action");

const approvalDecision = rule.evaluate(context, [
  {
    type: SIGNAL_TYPES.TOKEN_USAGE_SCORE,
    module: "token-monitor",
    riskLevel: RISK_LEVELS.HIGH,
    score: 0.78,
    detected: true,
    message: "High usage score",
  },
]);

assert(approvalDecision, "Expected approval decision");
assert(
  approvalDecision.action === ENFORCEMENT_ACTIONS.REQUIRE_APPROVAL,
  "Expected REQUIRE_APPROVAL action",
);

const modifyDecision = rule.evaluate(context, [
  {
    type: SIGNAL_TYPES.TOKEN_USAGE_SCORE,
    module: "token-monitor",
    riskLevel: RISK_LEVELS.MEDIUM,
    score: 0.6,
    detected: true,
    message: "Moderate usage score",
  },
]);

assert(modifyDecision, "Expected modify decision");
assert(modifyDecision.action === ENFORCEMENT_ACTIONS.MODIFY, "Expected MODIFY action");

const benignDecision = rule.evaluate(context, [
  {
    type: SIGNAL_TYPES.TOKEN_USAGE_SCORE,
    module: "token-monitor",
    riskLevel: RISK_LEVELS.LOW,
    score: 0.2,
    detected: false,
    message: "Low usage score",
  },
]);

assert(benignDecision === null, "Expected null for benign case");

console.log("token-policy-v2.runtime.test.js passed");
