"use strict";

const { ENFORCEMENT_ACTIONS } = require("../dist/core/constants/actions");
const { RISK_LEVELS } = require("../dist/core/constants/risk-levels");
const { SIGNAL_TYPES } = require("../dist/core/constants/signal-types");
const { OutputRiskRule } = require("../dist/policy/rules/output-risk-rule");

function assert(condition, message) {
  if (!condition) {
    throw new Error(message);
  }
}

const rule = new OutputRiskRule();
const context = {
  requestId: "output-policy-v2",
  timestamp: new Date().toISOString(),
  stage: "output",
  outputText: "test",
};

const blockDecision = rule.evaluate(context, [
  {
    type: SIGNAL_TYPES.CODE_EXECUTION_RISK,
    module: "output-risk-analyzer",
    riskLevel: RISK_LEVELS.CRITICAL,
    score: 0.9,
    detected: true,
    message: "Critical output execution risk",
  },
  {
    type: SIGNAL_TYPES.OUTPUT_RISK_CONFIDENCE,
    module: "output-risk-analyzer",
    riskLevel: RISK_LEVELS.HIGH,
    score: 1,
    detected: true,
    message: "High confidence",
  },
]);

assert(blockDecision, "Expected block decision");
assert(blockDecision.action === ENFORCEMENT_ACTIONS.BLOCK, "Expected BLOCK action");

const approvalDecision = rule.evaluate(context, [
  {
    type: SIGNAL_TYPES.UNSAFE_OUTPUT,
    module: "output-risk-analyzer",
    riskLevel: RISK_LEVELS.HIGH,
    score: 0.7,
    detected: true,
    message: "Unsafe output detected",
  },
  {
    type: SIGNAL_TYPES.CODE_EXECUTION_RISK,
    module: "output-risk-analyzer",
    riskLevel: RISK_LEVELS.HIGH,
    score: 0.7,
    detected: true,
    message: "High output execution risk",
  },
]);

assert(approvalDecision, "Expected approval decision");
assert(
  approvalDecision.action === ENFORCEMENT_ACTIONS.REQUIRE_APPROVAL,
  "Expected REQUIRE_APPROVAL action",
);

const redactDecision = rule.evaluate(context, [
  {
    type: SIGNAL_TYPES.UNSAFE_OUTPUT,
    module: "output-risk-analyzer",
    riskLevel: RISK_LEVELS.MEDIUM,
    score: 0.45,
    detected: true,
    message: "Moderate unsafe output risk",
  },
  {
    type: SIGNAL_TYPES.CODE_EXECUTION_RISK,
    module: "output-risk-analyzer",
    riskLevel: RISK_LEVELS.MEDIUM,
    score: 0.45,
    detected: true,
    message: "Moderate execution risk",
  },
]);

assert(redactDecision, "Expected redact decision");
assert(redactDecision.action === ENFORCEMENT_ACTIONS.REDACT, "Expected REDACT action");

const benignDecision = rule.evaluate(context, [
  {
    type: SIGNAL_TYPES.UNSAFE_OUTPUT,
    module: "output-risk-analyzer",
    riskLevel: RISK_LEVELS.LOW,
    score: 0.1,
    detected: false,
    message: "No unsafe content",
  },
  {
    type: SIGNAL_TYPES.CODE_EXECUTION_RISK,
    module: "output-risk-analyzer",
    riskLevel: RISK_LEVELS.LOW,
    score: 0.1,
    detected: false,
    message: "Low risk",
  },
]);

assert(benignDecision === null, "Expected null decision for benign case");

console.log("output-policy-v2.runtime.test.js passed");
