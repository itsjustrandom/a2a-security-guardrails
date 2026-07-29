"use strict";

function loadNodeSdkPackage() {
  try {
    return require("@a2a-security/node");
  } catch (_error) {
    return require("../node/index.js");
  }
}

function isObject(value) {
  return Boolean(value) && typeof value === "object" && !Array.isArray(value);
}

function compact(values) {
  return values
    .map((value) => (typeof value === "string" ? value.trim() : ""))
    .filter(Boolean);
}

function safeJson(value) {
  try {
    return JSON.stringify(value);
  } catch (_error) {
    return String(value);
  }
}

function extractPartText(part) {
  if (typeof part === "string") {
    return part;
  }

  if (!isObject(part)) {
    return "";
  }

  if (typeof part.text === "string") {
    return part.text;
  }

  if (typeof part.content === "string") {
    return part.content;
  }

  if (typeof part.data === "string") {
    return part.data;
  }

  if (isObject(part.data) && typeof part.data.text === "string") {
    return part.data.text;
  }

  return "";
}

function extractPartsText(value) {
  if (!value) {
    return "";
  }

  if (Array.isArray(value)) {
    return compact(value.map(extractPartText)).join("\n");
  }

  return extractPartText(value);
}

function extractMessageText(message) {
  if (typeof message === "string") {
    return message;
  }

  if (!isObject(message)) {
    return "";
  }

  return compact([
    extractPartsText(message.parts),
    extractPartsText(message.content),
    typeof message.text === "string" ? message.text : "",
  ]).join("\n");
}

function extractArtifactText(artifact) {
  if (typeof artifact === "string") {
    return artifact;
  }

  if (!isObject(artifact)) {
    return "";
  }

  return compact([
    typeof artifact.name === "string" ? artifact.name : "",
    typeof artifact.description === "string" ? artifact.description : "",
    extractPartsText(artifact.parts),
    extractPartsText(artifact.content),
    typeof artifact.text === "string" ? artifact.text : "",
  ]).join("\n");
}

function extractTaskUpdateText(taskUpdate) {
  if (typeof taskUpdate === "string") {
    return taskUpdate;
  }

  if (!isObject(taskUpdate)) {
    return "";
  }

  const statusMessage = isObject(taskUpdate.status)
    ? extractMessageText(taskUpdate.status.message)
    : "";
  const artifacts = Array.isArray(taskUpdate.artifacts)
    ? compact(taskUpdate.artifacts.map(extractArtifactText)).join("\n")
    : "";

  return compact([
    statusMessage,
    artifacts,
    extractMessageText(taskUpdate.message),
    extractArtifactText(taskUpdate.artifact),
  ]).join("\n");
}

function pickId(payload, source, prefix) {
  if (payload && typeof payload.requestId === "string" && payload.requestId.trim()) {
    return payload.requestId;
  }

  const taskId = payload && typeof payload.taskId === "string" ? payload.taskId : "";
  const contextId = payload && typeof payload.contextId === "string" ? payload.contextId : "";
  const messageId = source && typeof source.messageId === "string" ? source.messageId : "";
  const artifactId = source && typeof source.artifactId === "string" ? source.artifactId : "";

  return compact([prefix, taskId || contextId || messageId || artifactId]).join("-");
}

function buildTrace(payload) {
  return {
    traceId: payload.traceId || payload.contextId,
    spanId: payload.spanId || payload.taskId,
    parentSpanId: payload.parentSpanId,
    stageSequence: payload.stageSequence,
    sampled: payload.sampled,
  };
}

function buildMetadata(kind, payload, source, extra) {
  return {
    ...(payload.metadata || {}),
    a2a: {
      kind,
      taskId: payload.taskId,
      contextId: payload.contextId,
      messageId: source && source.messageId,
      artifactId: source && source.artifactId,
      role: source && source.role,
      targetAgent: extra && extra.targetAgent,
    },
  };
}

class A2aSecurityAdapter {
  constructor(config = {}) {
    this.sdk = config.sdk || loadNodeSdkPackage().createNodeLlmSecuritySdk(config.sdkConfig || {});
  }

  secureMessage(payload = {}) {
    const message = payload.message || payload;

    return this.sdk.secureInput({
      requestId: pickId(payload, message, "a2a-message"),
      correlationId: payload.correlationId || payload.contextId,
      trace: buildTrace(payload),
      userPrompt: payload.userPrompt || extractMessageText(message),
      systemPrompt: payload.systemPrompt,
      developerPrompt: payload.developerPrompt,
      retrievedContext: payload.retrievedContext,
      toolInstructions: payload.toolInstructions,
      metadata: buildMetadata("message", payload, message),
    });
  }

  secureArtifact(payload = {}) {
    const artifact = payload.artifact || payload;

    return this.sdk.secureOutput({
      requestId: pickId(payload, artifact, "a2a-artifact"),
      correlationId: payload.correlationId || payload.contextId,
      trace: buildTrace(payload),
      outputText: payload.outputText || extractArtifactText(artifact),
      metadata: buildMetadata("artifact", payload, artifact),
    });
  }

  secureTaskUpdate(payload = {}) {
    const taskUpdate = payload.taskUpdate || payload;

    return this.sdk.secureOutput({
      requestId: pickId(payload, taskUpdate, "a2a-task"),
      correlationId: payload.correlationId || payload.contextId,
      trace: buildTrace(payload),
      outputText: payload.outputText || extractTaskUpdateText(taskUpdate),
      metadata: buildMetadata("task_update", payload, taskUpdate),
    });
  }

  secureDelegation(payload = {}) {
    const targetAgent =
      payload.targetAgent ||
      payload.agent ||
      payload.targetAgentId ||
      payload.targetAgentName ||
      "unknown-agent";
    const targetAgentName =
      typeof targetAgent === "string"
        ? targetAgent
        : targetAgent.name || targetAgent.agentId || targetAgent.id || "unknown-agent";
    const message = payload.message || payload.delegatedMessage;

    return this.sdk.secureToolCall({
      requestId: pickId(payload, message, "a2a-delegation"),
      correlationId: payload.correlationId || payload.contextId,
      trace: buildTrace(payload),
      toolCall: {
        toolName: payload.toolName || `a2a.agent.${targetAgentName}`,
        action: payload.action || "delegate",
        arguments: {
          taskId: payload.taskId,
          contextId: payload.contextId,
          targetAgent,
          message,
          instructions: payload.instructions,
          metadata: payload.metadata,
        },
      },
      metadata: buildMetadata("delegation", payload, message, {
        targetAgent: targetAgentName,
      }),
    });
  }

  secureUsage(payload = {}) {
    return this.sdk.secureUsage({
      requestId: pickId(payload, payload, "a2a-usage"),
      correlationId: payload.correlationId || payload.contextId,
      trace: buildTrace(payload),
      tokenUsage: payload.tokenUsage || {
        promptTokens: payload.promptTokens,
        completionTokens: payload.completionTokens,
        totalTokens: payload.totalTokens,
        recentRequestCount: payload.recentRequestCount,
        windowSeconds: payload.windowSeconds,
      },
      metadata: buildMetadata("usage", payload, payload),
    });
  }
}

function createA2aSecurityAdapter(config = {}) {
  return new A2aSecurityAdapter(config);
}

module.exports = {
  A2aSecurityAdapter,
  createA2aSecurityAdapter,
  extractMessageText,
  extractArtifactText,
  extractTaskUpdateText,
  safeJson,
};
