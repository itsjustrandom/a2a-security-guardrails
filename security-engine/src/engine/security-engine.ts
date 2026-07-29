import type { Analyzer } from "../core/interfaces/analyzer";
import type { EventExporter } from "../core/interfaces/event-exporter";
import type { EventLogger } from "../core/interfaces/event-logger";
import type { PolicyEngine } from "../core/interfaces/policy-engine";
import type { EngineResult } from "../core/types/engine-result";
import type { SecurityContext } from "../core/types/security-context";
import { buildSecurityEvent } from "../events/security-event";
import { OutputRiskAnalyzer } from "../modules/output-risk-analyzer/output-risk-analyzer";
import { PiiDetector } from "../modules/pii-detector/pii-detector";
import { PromptAnalyzer } from "../modules/prompt-analyzer/prompt-analyzer";
import { TokenMonitor } from "../modules/token-monitor/token-monitor";
import { ToolAnalyzer } from "../modules/tool-analyzer/tool-analyzer";
import type { PolicyConfig } from "../policy/config/policy-config";
import { DefaultPolicyEngine } from "../policy/default-policy-engine";
import { runAnalyzerPipeline } from "./pipeline";

export interface LlmSecurityEngineConfig {
  analyzers?: Analyzer[];
  policyEngine?: PolicyEngine;
  policyConfig?: PolicyConfig;
  policyConfigPath?: string;
  eventLogger?: EventLogger;
  eventExporter?: EventExporter;
}

type StageContextInput = Omit<SecurityContext, "stage" | "timestamp"> & {
  timestamp?: string;
};

export class LlmSecurityEngine {
  private readonly analyzers: Analyzer[];

  private readonly policyEngine: PolicyEngine;

  private readonly eventLogger?: EventLogger;

  private readonly eventExporter?: EventExporter;

  constructor(config: LlmSecurityEngineConfig = {}) {
    this.analyzers =
      config.analyzers ??
      [
        new PromptAnalyzer(),
        new PiiDetector(),
        new OutputRiskAnalyzer(),
        new ToolAnalyzer(),
        new TokenMonitor(),
      ];
    this.policyEngine =
      config.policyEngine ??
      new DefaultPolicyEngine({
        policyConfig: config.policyConfig,
        policyConfigPath: config.policyConfigPath,
      });
    this.eventLogger = config.eventLogger;
    this.eventExporter = config.eventExporter;
  }

  analyze(context: SecurityContext): EngineResult {
    const analyzerResults = runAnalyzerPipeline(this.analyzers, context);
    const signals = analyzerResults.flatMap((result) => result.signals);
    const decision = this.policyEngine.evaluate(context, signals);

    if (this.eventLogger || this.eventExporter) {
      const securityEvent = buildSecurityEvent(context, decision);

      if (this.eventLogger) {
        this.eventLogger.log(securityEvent);
      }

      if (this.eventExporter) {
        this.eventExporter.export(securityEvent);
      }
    }

    return {
      decision,
      signals,
      analyzerResults,
    };
  }

  analyzeInput(context: StageContextInput): EngineResult {
    return this.analyze({
      ...context,
      stage: "input",
      timestamp: context.timestamp ?? new Date().toISOString(),
    });
  }

  analyzeOutput(context: StageContextInput): EngineResult {
    return this.analyze({
      ...context,
      stage: "output",
      timestamp: context.timestamp ?? new Date().toISOString(),
    });
  }

  analyzeTool(context: StageContextInput): EngineResult {
    return this.analyze({
      ...context,
      stage: "tool",
      timestamp: context.timestamp ?? new Date().toISOString(),
    });
  }

  analyzeUsage(context: StageContextInput): EngineResult {
    return this.analyze({
      ...context,
      stage: "usage",
      timestamp: context.timestamp ?? new Date().toISOString(),
    });
  }
}
