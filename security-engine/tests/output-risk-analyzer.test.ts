/**
 * Scaffold test placeholder for OutputRiskAnalyzer.
 */

import { OutputRiskAnalyzer } from "../src/modules/output-risk-analyzer/output-risk-analyzer";

const analyzer = new OutputRiskAnalyzer();

const result = analyzer.analyze({
  requestId: "test-output-1",
  timestamp: new Date().toISOString(),
  stage: "output",
  outputText: "<script>alert('xss')</script>",
});

if (!result.signals.length) {
  throw new Error("Expected output analyzer to produce signals");
}
