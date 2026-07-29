"use strict";

let enginePackage;
try {
  enginePackage = require("@a2a-security/core");
} catch (_error) {
  // Local monorepo fallback before npm publish/install
  enginePackage = require("../../security-engine/dist");
}

const { ENFORCEMENT_ACTIONS, LlmSecurityEngine } = enginePackage;

const DEFAULT_OPTIONS = {
  applyRedactions: true,
  redactionText: "[REDACTED]",
};

const DEFAULT_GATEWAY_STATUS_CODES = {
  blockRequest: 403,
  blockResponse: 422,
  requireApproval: 202,
};

function deepClone(value) {
  if (value === undefined) {
    return undefined;
  }

  return JSON.parse(JSON.stringify(value));
}

function setByPath(target, path, value) {
  if (!target || typeof target !== "object" || !path) {
    return;
  }

  const parts = path.split(".");
  let current = target;

  for (let index = 0; index < parts.length - 1; index += 1) {
    const key = parts[index];
    if (!(key in current) || current[key] === null || typeof current[key] !== "object") {
      current[key] = {};
    }

    current = current[key];
  }

  current[parts[parts.length - 1]] = value;
}

function applyRedactions(payload, redactions, redactionText) {
  if (!payload || !Array.isArray(redactions) || redactions.length === 0) {
    return undefined;
  }

  const sanitized = deepClone(payload);
  for (const redaction of redactions) {
    if (!redaction || typeof redaction.field !== "string") {
      continue;
    }

    setByPath(sanitized, redaction.field, redactionText);
  }

  return sanitized;
}

function ensureRequestId(payload, prefix) {
  if (payload && typeof payload.requestId === "string" && payload.requestId.trim()) {
    return payload.requestId;
  }

  return `${prefix}-${Date.now()}-${Math.floor(Math.random() * 10000)}`;
}

function mapResult(engineResult, payload, options) {
  const action = engineResult.decision.action;
  const redactions = engineResult.decision.redactions || [];
  const shouldBlock = action === ENFORCEMENT_ACTIONS.BLOCK;
  const shouldRequireApproval = action === ENFORCEMENT_ACTIONS.REQUIRE_APPROVAL;
  const canProceed = !shouldBlock && !shouldRequireApproval;

  return {
    action,
    canProceed,
    shouldBlock,
    shouldRequireApproval,
    shouldModify:
      action === ENFORCEMENT_ACTIONS.MODIFY || action === ENFORCEMENT_ACTIONS.REDACT,
    decision: engineResult.decision,
    signals: engineResult.signals,
    analyzerResults: engineResult.analyzerResults,
    redactions,
    sanitizedPayload:
      options.applyRedactions && redactions.length
        ? applyRedactions(payload, redactions, options.redactionText)
        : undefined,
  };
}

function toGatewayDecision(stage, securityResult, payload, options = {}) {
  const statusCodes = {
    ...DEFAULT_GATEWAY_STATUS_CODES,
    ...(options.statusCodes || {}),
  };

  if (securityResult.action === ENFORCEMENT_ACTIONS.BLOCK) {
    return {
      stage,
      action: securityResult.action,
      allowForward: false,
      shouldShortCircuit: true,
      statusCode:
        stage === "response" ? statusCodes.blockResponse : statusCodes.blockRequest,
      reasons: securityResult.decision.reasons,
      securityResult,
    };
  }

  if (securityResult.action === ENFORCEMENT_ACTIONS.REQUIRE_APPROVAL) {
    return {
      stage,
      action: securityResult.action,
      allowForward: false,
      shouldShortCircuit: true,
      statusCode: statusCodes.requireApproval,
      reasons: securityResult.decision.reasons,
      securityResult,
    };
  }

  return {
    stage,
    action: securityResult.action,
    allowForward: true,
    shouldShortCircuit: false,
    statusCode: 200,
    reasons: securityResult.decision.reasons,
    forwardPayload: securityResult.sanitizedPayload || payload,
    securityResult,
  };
}

class NodeLlmSecuritySdk {
  constructor(config = {}) {
    this.options = {
      ...DEFAULT_OPTIONS,
      ...(config.options || {}),
    };

    this.engine =
      config.engine ||
      new LlmSecurityEngine({
        analyzers: config.analyzers,
        policyEngine: config.policyEngine,
        policyConfig: config.policyConfig,
        policyConfigPath: config.policyConfigPath,
        eventLogger: config.eventLogger,
      });
  }

  secureInput(payload = {}) {
    const request = {
      ...payload,
      requestId: ensureRequestId(payload, "sdk-input"),
    };

    return mapResult(this.engine.analyzeInput(request), request, this.options);
  }

  secureOutput(payload = {}) {
    const request = {
      ...payload,
      requestId: ensureRequestId(payload, "sdk-output"),
    };

    return mapResult(this.engine.analyzeOutput(request), request, this.options);
  }

  secureToolCall(payload = {}) {
    const request = {
      ...payload,
      requestId: ensureRequestId(payload, "sdk-tool"),
    };

    return mapResult(this.engine.analyzeTool(request), request, this.options);
  }

  secureUsage(payload = {}) {
    const request = {
      ...payload,
      requestId: ensureRequestId(payload, "sdk-usage"),
    };

    return mapResult(this.engine.analyzeUsage(request), request, this.options);
  }
}

function createNodeLlmSecuritySdk(config = {}) {
  return new NodeLlmSecuritySdk(config);
}

function createGatewayPolicyHooks(config = {}) {
  const sdk = config.sdk || createNodeLlmSecuritySdk(config.sdkConfig || {});

  return {
    sdk,
    beforeLlmRequest(payload = {}) {
      const result = sdk.secureInput(payload);
      return toGatewayDecision("request", result, payload, config);
    },
    afterLlmResponse(payload = {}) {
      const result = sdk.secureOutput(payload);
      return toGatewayDecision("response", result, payload, config);
    },
    beforeToolExecution(payload = {}) {
      const result = sdk.secureToolCall(payload);
      return toGatewayDecision("tool", result, payload, config);
    },
    onUsage(payload = {}) {
      const result = sdk.secureUsage(payload);
      return toGatewayDecision("usage", result, payload, config);
    },
  };
}

module.exports = {
  NodeLlmSecuritySdk,
  createNodeLlmSecuritySdk,
  createGatewayPolicyHooks,
  ENFORCEMENT_ACTIONS,
};
