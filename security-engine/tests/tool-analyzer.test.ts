/**
 * Scaffold test placeholder for ToolAnalyzer.
 */

import { ToolAnalyzer } from "../src/modules/tool-analyzer/tool-analyzer";

const analyzer = new ToolAnalyzer();

const result = analyzer.analyze({
  requestId: "test-tool-1",
  timestamp: new Date().toISOString(),
  stage: "tool",
  toolCall: {
    toolName: "filesystem.delete",
    action: "delete",
    arguments: { path: "/tmp/file.txt" },
  },
});

if (!result.signals.length) {
  throw new Error("Expected tool analyzer to produce signals");
}
