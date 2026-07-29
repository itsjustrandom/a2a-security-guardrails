"use strict";

/**
 * Agent/tool execution guard example.
 * Use this before executing any tool selected by an LLM agent.
 */

const { createNodeLlmSecuritySdk, ENFORCEMENT_ACTIONS } = require("../index");

const sdk = createNodeLlmSecuritySdk();

async function executeActualTool(toolCall) {
  // Replace with your real tool execution layer.
  return {
    ok: true,
    toolName: toolCall.toolName,
    action: toolCall.action,
    data: "tool execution result",
  };
}

async function guardedToolExecution({ requestId, toolCall }) {
  const toolSecurity = sdk.secureToolCall({
    requestId: requestId || `tool-${Date.now()}`,
    toolCall,
    metadata: {
      source: "agent-runtime",
    },
  });

  if (toolSecurity.action === ENFORCEMENT_ACTIONS.BLOCK) {
    return {
      blocked: true,
      reasons: toolSecurity.decision.reasons,
      action: toolSecurity.action,
    };
  }

  if (toolSecurity.action === ENFORCEMENT_ACTIONS.REQUIRE_APPROVAL) {
    return {
      requiresApproval: true,
      reasons: toolSecurity.decision.reasons,
      action: toolSecurity.action,
    };
  }

  const safeToolCall =
    toolSecurity.sanitizedPayload && toolSecurity.sanitizedPayload.toolCall
      ? toolSecurity.sanitizedPayload.toolCall
      : toolCall;

  const result = await executeActualTool(safeToolCall);

  return {
    action: toolSecurity.action,
    result,
  };
}

module.exports = {
  guardedToolExecution,
};
