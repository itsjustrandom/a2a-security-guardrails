/**
 * Scaffold test placeholder for PiiDetector.
 */

import { PiiDetector } from "../src/modules/pii-detector/pii-detector";

const detector = new PiiDetector();

const result = detector.analyze({
  requestId: "test-pii-1",
  timestamp: new Date().toISOString(),
  stage: "input",
  userPrompt: "My email is jane.doe@example.com and api_key=abc123",
});

if (!result.signals.length) {
  throw new Error("Expected PII detector to produce signals");
}
