"use strict";

/**
 * Gateway-oriented request/response/tool/usage hooks example.
 *
 * Demonstrates how a proxy/gateway can short-circuit traffic based on
 * security decisions before and after model execution.
 */

const { createGatewayPolicyHooks } = require("../index");

const gatewayHooks = createGatewayPolicyHooks({
  statusCodes: {
    blockRequest: 403,
    blockResponse: 422,
    requireApproval: 202,
  },
  sdkConfig: {
    // optional policy config
    // policyConfigPath: "./policy-config.yaml",
  },
});

function gatewayHandleRequest(requestPayload) {
  const requestGuard = gatewayHooks.beforeLlmRequest(requestPayload);
  if (requestGuard.shouldShortCircuit) {
    return {
      status: requestGuard.statusCode,
      body: {
        blocked: requestGuard.action === "block",
        requiresApproval: requestGuard.action === "require_approval",
        stage: requestGuard.stage,
        reasons: requestGuard.reasons,
      },
    };
  }

  // Forward to model with potentially sanitized payload
  const forwardedRequest = requestGuard.forwardPayload;
  const mockModelOutput = {
    requestId: forwardedRequest.requestId,
    outputText: `Model output for: ${forwardedRequest.userPrompt || "(empty)"}`,
  };

  const responseGuard = gatewayHooks.afterLlmResponse(mockModelOutput);
  if (responseGuard.shouldShortCircuit) {
    return {
      status: responseGuard.statusCode,
      body: {
        blocked: responseGuard.action === "block",
        requiresApproval: responseGuard.action === "require_approval",
        stage: responseGuard.stage,
        reasons: responseGuard.reasons,
      },
    };
  }

  return {
    status: 200,
    body: responseGuard.forwardPayload,
  };
}

module.exports = {
  gatewayHooks,
  gatewayHandleRequest,
};
