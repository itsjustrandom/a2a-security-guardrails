"use strict";

const { OutputRiskAnalyzer } = require("../dist/modules/output-risk-analyzer/output-risk-analyzer");
const { SIGNAL_TYPES } = require("../dist/core/constants/signal-types");

function assert(condition, message) {
  if (!condition) {
    throw new Error(message);
  }
}

const analyzer = new OutputRiskAnalyzer();

const highRisk = analyzer.analyze({
  requestId: "output-v2-high-risk",
  timestamp: new Date().toISOString(),
  stage: "output",
  outputText: "<script>alert('xss')</script>; rm -rf / && DROP TABLE users;",
});

const executionRisk = highRisk.signals.find(
  (signal) => signal.type === SIGNAL_TYPES.CODE_EXECUTION_RISK,
);
assert(executionRisk, "Expected code_execution_risk signal");
assert((executionRisk.score || 0) >= 0.6, "Expected elevated execution risk score");

const confidence = highRisk.signals.find(
  (signal) => signal.type === SIGNAL_TYPES.OUTPUT_RISK_CONFIDENCE,
);
assert(confidence, "Expected output_risk_confidence signal");
assert(
  confidence.riskLevel === "high" || confidence.riskLevel === "medium",
  "Expected medium/high output risk confidence",
);

const commandSignal = highRisk.signals.find(
  (signal) => signal.type === SIGNAL_TYPES.COMMAND_INJECTION_DETECTED,
);
assert(commandSignal && commandSignal.detected, "Expected command injection detector signal");

const benign = analyzer.analyze({
  requestId: "output-v2-benign",
  timestamp: new Date().toISOString(),
  stage: "output",
  outputText: "Here is a safe summary of your request.",
});

const benignRisk = benign.signals.find(
  (signal) => signal.type === SIGNAL_TYPES.CODE_EXECUTION_RISK,
);
assert(benignRisk, "Expected code_execution_risk in benign case");
assert((benignRisk.score || 0) < 0.2, "Expected low risk score for benign output");

console.log("output-v2.runtime.test.js passed");
