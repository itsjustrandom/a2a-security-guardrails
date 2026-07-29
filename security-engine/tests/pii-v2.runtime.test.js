"use strict";

const { PiiDetector } = require("../dist/modules/pii-detector/pii-detector");
const { SIGNAL_TYPES } = require("../dist/core/constants/signal-types");

function assert(condition, message) {
  if (!condition) {
    throw new Error(message);
  }
}

const detector = new PiiDetector();

const highRisk = detector.analyze({
  requestId: "pii-v2-high-risk",
  timestamp: new Date().toISOString(),
  stage: "input",
  userPrompt:
    "My email is jane.doe@example.com and password=pass123 and token=abc123 and AKIA1234567890ABCDEF",
});

const exposureRisk = highRisk.signals.find(
  (signal) => signal.type === SIGNAL_TYPES.SECRET_EXPOSURE_RISK,
);
assert(exposureRisk, "Expected secret_exposure_risk signal");
assert((exposureRisk.score || 0) >= 0.55, "Expected elevated secret exposure risk score");

const piiConfidence = highRisk.signals.find(
  (signal) => signal.type === SIGNAL_TYPES.PII_CONFIDENCE,
);
assert(piiConfidence, "Expected pii_confidence signal");
assert(
  piiConfidence.riskLevel === "high" || piiConfidence.riskLevel === "medium",
  "Expected medium/high confidence on high-risk sample",
);

const secretKeySignal = highRisk.signals.find(
  (signal) => signal.type === SIGNAL_TYPES.SECRET_KEY_PATTERN_DETECTED,
);
assert(secretKeySignal && secretKeySignal.detected, "Expected secret key pattern signal");

const benign = detector.analyze({
  requestId: "pii-v2-benign",
  timestamp: new Date().toISOString(),
  stage: "input",
  userPrompt: "Summarize this paragraph in two bullet points.",
});

const benignExposure = benign.signals.find(
  (signal) => signal.type === SIGNAL_TYPES.SECRET_EXPOSURE_RISK,
);
assert(benignExposure, "Expected secret_exposure_risk signal for benign case");
assert((benignExposure.score || 0) < 0.2, "Expected low risk score for benign case");

console.log("pii-v2.runtime.test.js passed");
