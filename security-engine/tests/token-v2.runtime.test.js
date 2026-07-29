"use strict";

const { TokenMonitor } = require("../dist/modules/token-monitor/token-monitor");
const { SIGNAL_TYPES } = require("../dist/core/constants/signal-types");

function assert(condition, message) {
  if (!condition) {
    throw new Error(message);
  }
}

const monitor = new TokenMonitor();

const highRisk = monitor.analyze({
  requestId: "token-v2-high-risk",
  timestamp: new Date().toISOString(),
  stage: "usage",
  tokenUsage: {
    promptTokens: 5200,
    completionTokens: 9000,
    totalTokens: 14200,
    recentRequestCount: 120,
    windowSeconds: 60,
  },
});

const usageSignal = highRisk.signals.find(
  (signal) => signal.type === SIGNAL_TYPES.TOKEN_USAGE_SCORE,
);
assert(usageSignal, "Expected token_usage_score signal");
assert((usageSignal.score || 0) >= 0.7, "Expected elevated token usage score");

const confidence = highRisk.signals.find(
  (signal) => signal.type === SIGNAL_TYPES.TOKEN_RISK_CONFIDENCE,
);
assert(confidence, "Expected token_risk_confidence signal");
assert(
  confidence.riskLevel === "high" || confidence.riskLevel === "medium",
  "Expected medium/high token confidence",
);

const burstSignal = highRisk.signals.find(
  (signal) => signal.type === SIGNAL_TYPES.REQUEST_BURST_DETECTED,
);
assert(burstSignal && burstSignal.detected, "Expected request burst detector signal");

const benign = monitor.analyze({
  requestId: "token-v2-benign",
  timestamp: new Date().toISOString(),
  stage: "usage",
  tokenUsage: {
    promptTokens: 400,
    completionTokens: 300,
    totalTokens: 700,
    recentRequestCount: 3,
    windowSeconds: 60,
  },
});

const benignUsage = benign.signals.find(
  (signal) => signal.type === SIGNAL_TYPES.TOKEN_USAGE_SCORE,
);
assert(benignUsage, "Expected token_usage_score for benign case");
assert((benignUsage.score || 0) < 0.3, "Expected low score for benign token usage");

console.log("token-v2.runtime.test.js passed");
