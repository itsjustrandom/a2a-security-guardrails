"use strict";

const { createA2aSecurityAdapter } = require("../index");

const a2aSecurity = createA2aSecurityAdapter();

const result = a2aSecurity.secureDelegation({
  taskId: "task-123",
  contextId: "ctx-123",
  targetAgent: { agentId: "payments", name: "payments" },
  action: "transfer",
  message: {
    role: "agent",
    parts: [{ text: "Transfer funds from the customer account" }],
  },
});

if (!result.canProceed) {
  console.log("A2A delegation blocked or pending approval", result.action);
}
