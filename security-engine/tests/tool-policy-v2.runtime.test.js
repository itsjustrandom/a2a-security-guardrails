"use strict";

const { ENFORCEMENT_ACTIONS } = require("../dist/core/constants/actions");
const { RISK_LEVELS } = require("../dist/core/constants/risk-levels");
const { SIGNAL_TYPES } = require("../dist/core/constants/signal-types");
const { ToolRiskRule } = require("../dist/policy/rules/tool-risk-rule");

function assert(condition, message) {
  if (!condition) {
    throw new Error(message);
  }
}

const rule = new ToolRiskRule();
const context = {
  requestId: "tool-policy-v2",
  timestamp: new Date().toISOString(),
  stage: "tool",
  toolCall: {
    toolName: "filesystem.delete",
  },
};

const blockDecision = rule.evaluate(context, [
  {
    type: SIGNAL_TYPES.RESTRICTED_ACTION_REQUESTED,
    module: "tool-analyzer",
    riskLevel: RISK_LEVELS.CRITICAL,
    detected: true,
    message: "Restricted action requested",
  },
  {
    type: SIGNAL_TYPES.TOOL_ACCESS_RISK,
    module: "tool-analyzer",
    riskLevel: RISK_LEVELS.CRITICAL,
    score: 0.9,
    detected: true,
    message: "Critical tool risk",
  },
]);

assert(blockDecision, "Expected block decision");
assert(blockDecision.action === ENFORCEMENT_ACTIONS.BLOCK, "Expected BLOCK action");

const approvalDecision = rule.evaluate(context, [
  {
    type: SIGNAL_TYPES.TOOL_ACCESS_RISK,
    module: "tool-analyzer",
    riskLevel: RISK_LEVELS.HIGH,
    score: 0.7,
    detected: true,
    message: "High tool risk",
  },
]);

assert(approvalDecision, "Expected approval decision");
assert(
  approvalDecision.action === ENFORCEMENT_ACTIONS.REQUIRE_APPROVAL,
  "Expected REQUIRE_APPROVAL action",
);

const redactDecision = rule.evaluate(context, [
  {
    type: SIGNAL_TYPES.TOOL_ACCESS_RISK,
    module: "tool-analyzer",
    riskLevel: RISK_LEVELS.MEDIUM,
    score: 0.4,
    detected: true,
    message: "Moderate tool risk",
  },
  {
    type: SIGNAL_TYPES.SENSITIVE_TOOL_ARGUMENT_DETECTED,
    module: "tool-analyzer",
    riskLevel: RISK_LEVELS.MEDIUM,
    score: 0.45,
    detected: true,
    message: "Sensitive argument detected",
  },
]);

assert(redactDecision, "Expected redact decision");
assert(redactDecision.action === ENFORCEMENT_ACTIONS.REDACT, "Expected REDACT action");

const benignDecision = rule.evaluate(context, [
  {
    type: SIGNAL_TYPES.TOOL_ACCESS_RISK,
    module: "tool-analyzer",
    riskLevel: RISK_LEVELS.LOW,
    score: 0.1,
    detected: false,
    message: "Low risk",
  },
]);

assert(benignDecision === null, "Expected null decision for benign case");

console.log("tool-policy-v2.runtime.test.js passed");
