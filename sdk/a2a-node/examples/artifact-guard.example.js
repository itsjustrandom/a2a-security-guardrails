"use strict";

const { createA2aSecurityAdapter } = require("../index");

const a2aSecurity = createA2aSecurityAdapter();

const result = a2aSecurity.secureArtifact({
  taskId: "task-123",
  contextId: "ctx-123",
  artifact: {
    artifactId: "artifact-123",
    name: "agent-answer",
    parts: [{ kind: "text", text: "The user's email is alice@example.com" }],
  },
});

if (result.shouldModify) {
  console.log("A2A artifact needs modification", result.action, result.redactions);
}
