"use strict";

/**
 * Next.js App Router style example.
 * File location in a Next app would be similar to:
 * app/api/chat/route.ts (translated to TS as needed)
 */

const { createNodeLlmSecuritySdk, ENFORCEMENT_ACTIONS } = require("../index");

const sdk = createNodeLlmSecuritySdk();

async function callYourLlmProvider({ userPrompt }) {
  // Replace with real provider call.
  return `Model response for: ${userPrompt}`;
}

async function handleChatRequest(body) {
  const requestId = body.requestId || `next-${Date.now()}`;

  const inputSecurity = sdk.secureInput({
    requestId,
    userPrompt: body.userPrompt || "",
    systemPrompt: body.systemPrompt,
    metadata: {
      route: "app/api/chat/route",
    },
  });

  if (inputSecurity.action === ENFORCEMENT_ACTIONS.BLOCK) {
    return {
      status: 403,
      body: {
        blocked: true,
        stage: "input",
        reasons: inputSecurity.decision.reasons,
      },
    };
  }

  if (inputSecurity.action === ENFORCEMENT_ACTIONS.REQUIRE_APPROVAL) {
    return {
      status: 202,
      body: {
        requiresApproval: true,
        stage: "input",
        reasons: inputSecurity.decision.reasons,
      },
    };
  }

  const outputText = await callYourLlmProvider({
    userPrompt: body.userPrompt || "",
  });

  const outputSecurity = sdk.secureOutput({
    requestId,
    outputText,
  });

  if (outputSecurity.action === ENFORCEMENT_ACTIONS.BLOCK) {
    return {
      status: 422,
      body: {
        blocked: true,
        stage: "output",
        reasons: outputSecurity.decision.reasons,
      },
    };
  }

  const safeOutput =
    outputSecurity.sanitizedPayload && outputSecurity.sanitizedPayload.outputText
      ? outputSecurity.sanitizedPayload.outputText
      : outputText;

  return {
    status: 200,
    body: {
      requestId,
      action: outputSecurity.action,
      output: safeOutput,
    },
  };
}

module.exports = {
  handleChatRequest,
};
