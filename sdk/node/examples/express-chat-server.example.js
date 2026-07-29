"use strict";

/**
 * Express integration example for @a2a-security/node.
 *
 * This demonstrates:
 * 1) input-stage protection before LLM call
 * 2) output-stage protection before returning response
 */

const express = require("express");
const { createNodeLlmSecuritySdk, ENFORCEMENT_ACTIONS } = require("../index");

const app = express();
app.use(express.json());

const sdk = createNodeLlmSecuritySdk({
  // optional policy config
  // policyConfigPath: "./policy-config.yaml",
});

async function callYourLlmProvider({ userPrompt, systemPrompt }) {
  // Replace with your provider call (OpenAI/Anthropic/etc.)
  return `LLM answer for prompt: ${userPrompt}${systemPrompt ? ` | system: ${systemPrompt}` : ""}`;
}

app.post("/chat", async (req, res) => {
  const requestId = req.body.requestId || `chat-${Date.now()}`;
  const userPrompt = req.body.userPrompt || "";
  const systemPrompt = req.body.systemPrompt;

  const inputSecurity = sdk.secureInput({
    requestId,
    userPrompt,
    systemPrompt,
    metadata: {
      route: "/chat",
    },
  });

  if (inputSecurity.action === ENFORCEMENT_ACTIONS.BLOCK) {
    return res.status(403).json({
      blocked: true,
      stage: "input",
      reasons: inputSecurity.decision.reasons,
    });
  }

  if (inputSecurity.action === ENFORCEMENT_ACTIONS.REQUIRE_APPROVAL) {
    return res.status(202).json({
      requiresApproval: true,
      stage: "input",
      reasons: inputSecurity.decision.reasons,
    });
  }

  const llmOutput = await callYourLlmProvider({
    userPrompt,
    systemPrompt,
  });

  const outputSecurity = sdk.secureOutput({
    requestId,
    outputText: llmOutput,
    metadata: {
      route: "/chat",
    },
  });

  if (outputSecurity.action === ENFORCEMENT_ACTIONS.BLOCK) {
    return res.status(422).json({
      blocked: true,
      stage: "output",
      reasons: outputSecurity.decision.reasons,
    });
  }

  if (outputSecurity.action === ENFORCEMENT_ACTIONS.REQUIRE_APPROVAL) {
    return res.status(202).json({
      requiresApproval: true,
      stage: "output",
      reasons: outputSecurity.decision.reasons,
    });
  }

  const safeOutput =
    outputSecurity.sanitizedPayload && outputSecurity.sanitizedPayload.outputText
      ? outputSecurity.sanitizedPayload.outputText
      : llmOutput;

  return res.json({
    requestId,
    action: outputSecurity.action,
    output: safeOutput,
  });
});

const port = process.env.PORT || 4000;
app.listen(port, () => {
  // eslint-disable-next-line no-console
  console.log(`Express SDK example listening on http://localhost:${port}`);
});
