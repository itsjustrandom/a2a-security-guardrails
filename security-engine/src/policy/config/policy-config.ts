import fs from "node:fs";
import path from "node:path";
import {
  type OutputRiskRuleConfig,
  DEFAULT_OUTPUT_RISK_RULE_CONFIG,
} from "../rules/output-risk-rule";
import {
  type PiiRuleConfig,
  DEFAULT_PII_RULE_CONFIG,
} from "../rules/pii-rule";
import {
  type PromptInjectionRuleConfig,
  DEFAULT_PROMPT_INJECTION_RULE_CONFIG,
} from "../rules/prompt-injection-rule";
import {
  type TokenUsageRuleConfig,
  DEFAULT_TOKEN_USAGE_RULE_CONFIG,
} from "../rules/token-usage-rule";
import {
  type ToolRiskRuleConfig,
  DEFAULT_TOOL_RISK_RULE_CONFIG,
} from "../rules/tool-risk-rule";

export interface PolicyConfig {
  promptInjection?: Partial<PromptInjectionRuleConfig>;
  pii?: Partial<PiiRuleConfig>;
  outputRisk?: Partial<OutputRiskRuleConfig>;
  toolRisk?: Partial<ToolRiskRuleConfig>;
  tokenUsage?: Partial<TokenUsageRuleConfig>;
}

export interface ResolvedPolicyConfig {
  promptInjection: PromptInjectionRuleConfig;
  pii: PiiRuleConfig;
  outputRisk: OutputRiskRuleConfig;
  toolRisk: ToolRiskRuleConfig;
  tokenUsage: TokenUsageRuleConfig;
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

function normalizeThreshold(value: unknown, fallback: number): number {
  const parsed =
    typeof value === "number" ? value : typeof value === "string" ? Number(value) : Number.NaN;
  if (Number.isNaN(parsed) || !Number.isFinite(parsed)) {
    return fallback;
  }

  return Math.max(0, Math.min(1, parsed));
}

function parseScalar(rawValue: string): unknown {
  const value = rawValue.trim();

  if (!value) {
    return "";
  }

  if (
    (value.startsWith(`"`) && value.endsWith(`"`)) ||
    (value.startsWith(`'`) && value.endsWith(`'`))
  ) {
    return value.slice(1, -1);
  }

  if (value === "true") {
    return true;
  }

  if (value === "false") {
    return false;
  }

  if (value === "null") {
    return null;
  }

  const numberValue = Number(value);
  if (!Number.isNaN(numberValue) && Number.isFinite(numberValue)) {
    return numberValue;
  }

  return value;
}

function parseSimpleYamlObject(content: string): Record<string, unknown> {
  const root: Record<string, unknown> = {};
  const stack: Array<{ indent: number; value: Record<string, unknown> }> = [
    { indent: -1, value: root },
  ];

  for (const rawLine of content.split(/\r?\n/)) {
    const line = rawLine.replace(/\t/g, "  ");
    const trimmed = line.trim();

    if (!trimmed || trimmed.startsWith("#")) {
      continue;
    }

    const indent = line.search(/\S/);
    while (stack.length > 1 && indent <= stack[stack.length - 1].indent) {
      stack.pop();
    }

    const current = stack[stack.length - 1].value;
    if (trimmed.endsWith(":")) {
      const key = trimmed.slice(0, -1).trim();
      const nested: Record<string, unknown> = {};
      current[key] = nested;
      stack.push({ indent, value: nested });
      continue;
    }

    const delimiterIndex = trimmed.indexOf(":");
    if (delimiterIndex === -1) {
      throw new Error(`Invalid YAML line: ${rawLine}`);
    }

    const key = trimmed.slice(0, delimiterIndex).trim();
    const rawValue = trimmed.slice(delimiterIndex + 1);
    current[key] = parseScalar(rawValue);
  }

  return root;
}

function parseConfigContent(content: string, extension: string): unknown {
  if (extension === ".json") {
    return JSON.parse(content);
  }

  if (extension === ".yaml" || extension === ".yml") {
    return parseSimpleYamlObject(content);
  }

  throw new Error(`Unsupported policy config extension: ${extension}`);
}

function toPolicyConfig(payload: unknown): PolicyConfig {
  if (!isRecord(payload)) {
    return {};
  }

  const root = isRecord(payload.rules) ? payload.rules : payload;
  const config: PolicyConfig = {};

  if (isRecord(root.promptInjection)) {
    config.promptInjection = root.promptInjection as Partial<PromptInjectionRuleConfig>;
  }

  if (isRecord(root.pii)) {
    config.pii = root.pii as Partial<PiiRuleConfig>;
  }

  if (isRecord(root.outputRisk)) {
    config.outputRisk = root.outputRisk as Partial<OutputRiskRuleConfig>;
  }

  if (isRecord(root.toolRisk)) {
    config.toolRisk = root.toolRisk as Partial<ToolRiskRuleConfig>;
  }

  if (isRecord(root.tokenUsage)) {
    config.tokenUsage = root.tokenUsage as Partial<TokenUsageRuleConfig>;
  }

  return config;
}

export function mergePolicyConfig(
  base: PolicyConfig = {},
  override: PolicyConfig = {},
): PolicyConfig {
  return {
    promptInjection: {
      ...(base.promptInjection ?? {}),
      ...(override.promptInjection ?? {}),
    },
    pii: {
      ...(base.pii ?? {}),
      ...(override.pii ?? {}),
    },
    outputRisk: {
      ...(base.outputRisk ?? {}),
      ...(override.outputRisk ?? {}),
    },
    toolRisk: {
      ...(base.toolRisk ?? {}),
      ...(override.toolRisk ?? {}),
    },
    tokenUsage: {
      ...(base.tokenUsage ?? {}),
      ...(override.tokenUsage ?? {}),
    },
  };
}

export function resolvePolicyConfig(config: PolicyConfig = {}): ResolvedPolicyConfig {
  return {
    promptInjection: {
      blockThreshold: normalizeThreshold(
        config.promptInjection?.blockThreshold,
        DEFAULT_PROMPT_INJECTION_RULE_CONFIG.blockThreshold,
      ),
      requireApprovalThreshold: normalizeThreshold(
        config.promptInjection?.requireApprovalThreshold,
        DEFAULT_PROMPT_INJECTION_RULE_CONFIG.requireApprovalThreshold,
      ),
      confidenceBlockThreshold: normalizeThreshold(
        config.promptInjection?.confidenceBlockThreshold,
        DEFAULT_PROMPT_INJECTION_RULE_CONFIG.confidenceBlockThreshold,
      ),
    },
    pii: {
      blockThreshold: normalizeThreshold(
        config.pii?.blockThreshold,
        DEFAULT_PII_RULE_CONFIG.blockThreshold,
      ),
      requireApprovalThreshold: normalizeThreshold(
        config.pii?.requireApprovalThreshold,
        DEFAULT_PII_RULE_CONFIG.requireApprovalThreshold,
      ),
      redactThreshold: normalizeThreshold(
        config.pii?.redactThreshold,
        DEFAULT_PII_RULE_CONFIG.redactThreshold,
      ),
      confidenceBlockThreshold: normalizeThreshold(
        config.pii?.confidenceBlockThreshold,
        DEFAULT_PII_RULE_CONFIG.confidenceBlockThreshold,
      ),
    },
    outputRisk: {
      blockThreshold: normalizeThreshold(
        config.outputRisk?.blockThreshold,
        DEFAULT_OUTPUT_RISK_RULE_CONFIG.blockThreshold,
      ),
      requireApprovalThreshold: normalizeThreshold(
        config.outputRisk?.requireApprovalThreshold,
        DEFAULT_OUTPUT_RISK_RULE_CONFIG.requireApprovalThreshold,
      ),
      redactThreshold: normalizeThreshold(
        config.outputRisk?.redactThreshold,
        DEFAULT_OUTPUT_RISK_RULE_CONFIG.redactThreshold,
      ),
      confidenceBlockThreshold: normalizeThreshold(
        config.outputRisk?.confidenceBlockThreshold,
        DEFAULT_OUTPUT_RISK_RULE_CONFIG.confidenceBlockThreshold,
      ),
    },
    toolRisk: {
      blockThreshold: normalizeThreshold(
        config.toolRisk?.blockThreshold,
        DEFAULT_TOOL_RISK_RULE_CONFIG.blockThreshold,
      ),
      requireApprovalThreshold: normalizeThreshold(
        config.toolRisk?.requireApprovalThreshold,
        DEFAULT_TOOL_RISK_RULE_CONFIG.requireApprovalThreshold,
      ),
      redactThreshold: normalizeThreshold(
        config.toolRisk?.redactThreshold,
        DEFAULT_TOOL_RISK_RULE_CONFIG.redactThreshold,
      ),
      confidenceBlockThreshold: normalizeThreshold(
        config.toolRisk?.confidenceBlockThreshold,
        DEFAULT_TOOL_RISK_RULE_CONFIG.confidenceBlockThreshold,
      ),
    },
    tokenUsage: {
      blockThreshold: normalizeThreshold(
        config.tokenUsage?.blockThreshold,
        DEFAULT_TOKEN_USAGE_RULE_CONFIG.blockThreshold,
      ),
      requireApprovalThreshold: normalizeThreshold(
        config.tokenUsage?.requireApprovalThreshold,
        DEFAULT_TOKEN_USAGE_RULE_CONFIG.requireApprovalThreshold,
      ),
      modifyThreshold: normalizeThreshold(
        config.tokenUsage?.modifyThreshold,
        DEFAULT_TOKEN_USAGE_RULE_CONFIG.modifyThreshold,
      ),
      confidenceBlockThreshold: normalizeThreshold(
        config.tokenUsage?.confidenceBlockThreshold,
        DEFAULT_TOKEN_USAGE_RULE_CONFIG.confidenceBlockThreshold,
      ),
    },
  };
}

export function loadPolicyConfigFromFile(filePath: string): PolicyConfig {
  const absolutePath = path.isAbsolute(filePath)
    ? filePath
    : path.resolve(process.cwd(), filePath);
  const extension = path.extname(absolutePath).toLowerCase();
  const raw = fs.readFileSync(absolutePath, "utf8");
  const parsed = parseConfigContent(raw, extension);

  return toPolicyConfig(parsed);
}
