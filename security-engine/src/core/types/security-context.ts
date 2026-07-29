export type AnalysisStage = "input" | "output" | "tool" | "usage";

export interface TokenUsageContext {
  promptTokens?: number;
  completionTokens?: number;
  totalTokens?: number;
  recentRequestCount?: number;
  windowSeconds?: number;
}

export interface ToolCallContext {
  toolName: string;
  action?: string;
  arguments?: unknown;
}

export interface SecurityTraceContext {
  traceId?: string;
  parentSpanId?: string;
  spanId?: string;
  stageSequence?: number;
  sampled?: boolean;
}

export interface SecurityContext {
  requestId: string;
  timestamp: string;
  stage: AnalysisStage;
  correlationId?: string;
  trace?: SecurityTraceContext;
  userPrompt?: string;
  systemPrompt?: string;
  developerPrompt?: string;
  retrievedContext?: string;
  toolInstructions?: string;
  outputText?: string;
  toolCall?: ToolCallContext;
  tokenUsage?: TokenUsageContext;
  metadata?: Record<string, unknown>;
}
