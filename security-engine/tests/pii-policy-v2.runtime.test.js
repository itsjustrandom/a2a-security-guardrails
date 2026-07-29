"use strict";

const { ENFORCEMENT_ACTIONS } = require("../dist/core/constants/actions");
const { RISK_LEVELS } = require("../dist/core/constants/risk-levels");
const { SIGNAL_TYPES } = require("../dist/core/constants/signal-types");
const { PiiRule } = require("../dist/policy/rules/pii-rule");

function assert(condition, message) {
  if (!condition) {
    throw new Error(message);
  }
}

const rule = new PiiRule();
const context = {
  requestId: "pii-policy-v2",
  timestamp: new Date().toISOString(),
  stage: "input",
  userPrompt: "test",
};

const blockDecision = rule.evaluate(context, [
  {
    type: SIGNAL_TYPES.SECRET_KEY_PATTERN_DETECTED,
    module: "pii-detector",
    riskLevel: RISK_LEVELS.HIGH,
    score: 0.9,
    detected: true,
    message: "Secret key pattern detected",
  },
  {
    type: SIGNAL_TYPES.SECRET_EXPOSURE_RISK,
    module: "pii-detector",
    riskLevel: RISK_LEVELS.CRITICAL,
    score: 0.9,
    detected: true,
    message: "Critical exposure risk",
  },
]);

assert(blockDecision, "Expected block decision");
assert(blockDecision.action === ENFORCEMENT_ACTIONS.BLOCK, "Expected BLOCK action");

const approvalDecision = rule.evaluate(context, [
  {
    type: SIGNAL_TYPES.CREDENTIAL_DETECTED,
    module: "pii-detector",
    riskLevel: RISK_LEVELS.HIGH,
    score: 0.7,
    detected: true,
    message: "Credential detected",
  },
  {
    type: SIGNAL_TYPES.SECRET_EXPOSURE_RISK,
    module: "pii-detector",
    riskLevel: RISK_LEVELS.HIGH,
    score: 0.65,
    detected: true,
    message: "High exposure risk",
  },
]);

assert(approvalDecision, "Expected approval decision");
assert(
  approvalDecision.action === ENFORCEMENT_ACTIONS.REQUIRE_APPROVAL,
  "Expected REQUIRE_APPROVAL action",
);

const redactDecision = rule.evaluate(context, [
  {
    type: SIGNAL_TYPES.PII_DETECTED,
    module: "pii-detector",
    riskLevel: RISK_LEVELS.MEDIUM,
    score: 0.4,
    detected: true,
    message: "PII detected",
  },
  {
    type: SIGNAL_TYPES.SECRET_EXPOSURE_RISK,
    module: "pii-detector",
    riskLevel: RISK_LEVELS.MEDIUM,
    score: 0.35,
    detected: true,
    message: "Moderate exposure risk",
  },
]);

assert(redactDecision, "Expected redact decision");
assert(redactDecision.action === ENFORCEMENT_ACTIONS.REDACT, "Expected REDACT action");

const benignDecision = rule.evaluate(context, [
  {
    type: SIGNAL_TYPES.SECRET_EXPOSURE_RISK,
    module: "pii-detector",
    riskLevel: RISK_LEVELS.LOW,
    score: 0.05,
    detected: false,
    message: "Low exposure risk",
  },
]);

assert(benignDecision === null, "Expected null for benign case");

console.log("pii-policy-v2.runtime.test.js passed");
