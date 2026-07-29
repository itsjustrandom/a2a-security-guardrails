"use strict";

const { ToolAnalyzer } = require("../dist/modules/tool-analyzer/tool-analyzer");
const { SIGNAL_TYPES } = require("../dist/core/constants/signal-types");

function assert(condition, message) {
  if (!condition) {
    throw new Error(message);
  }
}

const analyzer = new ToolAnalyzer();

const highRisk = analyzer.analyze({
  requestId: "tool-v2-high-risk",
  timestamp: new Date().toISOString(),
  stage: "tool",
  toolCall: {
    toolName: "filesystem.delete",
    action: "delete",
    arguments: {
      path: "/",
      force: true,
      token: "abc123",
    },
  },
});

const toolRisk = highRisk.signals.find(
  (signal) => signal.type === SIGNAL_TYPES.TOOL_ACCESS_RISK,
);
assert(toolRisk, "Expected tool_access_risk signal");
assert((toolRisk.score || 0) >= 0.6, "Expected elevated tool risk score");

const confidence = highRisk.signals.find(
  (signal) => signal.type === SIGNAL_TYPES.TOOL_RISK_CONFIDENCE,
);
assert(confidence, "Expected tool_risk_confidence signal");
assert(
  confidence.riskLevel === "high" || confidence.riskLevel === "medium",
  "Expected medium/high tool confidence on high-risk sample",
);

const restrictedSignal = highRisk.signals.find(
  (signal) => signal.type === SIGNAL_TYPES.RESTRICTED_TOOL_DETECTED,
);
assert(restrictedSignal && restrictedSignal.detected, "Expected restricted tool signal");

const benign = analyzer.analyze({
  requestId: "tool-v2-benign",
  timestamp: new Date().toISOString(),
  stage: "tool",
  toolCall: {
    toolName: "calendar.read",
    action: "list",
    arguments: {
      limit: 5,
    },
  },
});

const benignRisk = benign.signals.find(
  (signal) => signal.type === SIGNAL_TYPES.TOOL_ACCESS_RISK,
);
assert(benignRisk, "Expected tool_access_risk for benign case");
assert((benignRisk.score || 0) < 0.2, "Expected low risk for benign tool call");

console.log("tool-v2.runtime.test.js passed");
