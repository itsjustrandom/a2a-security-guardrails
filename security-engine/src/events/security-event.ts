import type { PolicyDecision } from "../core/types/policy-decision";
import { RISK_LEVELS, type RiskLevel } from "../core/constants/risk-levels";
import type { SecurityContext } from "../core/types/security-context";
import type { SecuritySignal } from "../core/types/security-signal";

export interface SecurityEventTrace {
  traceId: string;
  parentSpanId?: string;
  spanId: string;
  stageSequence?: number;
  sampled: boolean;
}

export interface SecuritySignalSummary {
  totalSignals: number;
  detectedSignals: number;
  evidenceSignals: number;
  byRiskLevel: Record<RiskLevel, number>;
  byModule: Record<string, number>;
  byType: Record<string, number>;
}

export interface SecurityEvent {
  eventId: string;
  requestId: string;
  correlationId: string;
  timestamp: string;
  stage: SecurityContext["stage"];
  decision: PolicyDecision["action"];
  matchedRules: string[];
  reasons: string[];
  signals: SecuritySignal[];
  signalSummary: SecuritySignalSummary;
  trace: SecurityEventTrace;
  metadata?: Record<string, unknown>;
}

function summarizeSignals(signals: SecuritySignal[]): SecuritySignalSummary {
  const byRiskLevel: Record<RiskLevel, number> = {
    [RISK_LEVELS.LOW]: 0,
    [RISK_LEVELS.MEDIUM]: 0,
    [RISK_LEVELS.HIGH]: 0,
    [RISK_LEVELS.CRITICAL]: 0,
  };

  const byModule: Record<string, number> = {};
  const byType: Record<string, number> = {};
  let detectedSignals = 0;
  let evidenceSignals = 0;

  for (const signal of signals) {
    byRiskLevel[signal.riskLevel] += 1;
    byModule[signal.module] = (byModule[signal.module] ?? 0) + 1;
    byType[signal.type] = (byType[signal.type] ?? 0) + 1;

    if (signal.detected) {
      detectedSignals += 1;
    }

    if (signal.evidence && Object.keys(signal.evidence).length > 0) {
      evidenceSignals += 1;
    }
  }

  return {
    totalSignals: signals.length,
    detectedSignals,
    evidenceSignals,
    byRiskLevel,
    byModule,
    byType,
  };
}

function buildTrace(context: SecurityContext, fallbackTraceId: string): SecurityEventTrace {
  return {
    traceId: context.trace?.traceId ?? fallbackTraceId,
    parentSpanId: context.trace?.parentSpanId,
    spanId:
      context.trace?.spanId ??
      `${context.stage}-${Date.now()}-${Math.random().toString(36).slice(2, 8)}`,
    stageSequence: context.trace?.stageSequence,
    sampled: context.trace?.sampled ?? true,
  };
}

export function buildSecurityEvent(
  context: SecurityContext,
  decision: PolicyDecision,
): SecurityEvent {
  const correlationId = context.correlationId ?? context.requestId;
  const trace = buildTrace(context, correlationId);

  return {
    eventId: `${context.requestId}:${context.stage}:${Date.now()}`,
    requestId: context.requestId,
    correlationId,
    timestamp: new Date().toISOString(),
    stage: context.stage,
    decision: decision.action,
    matchedRules: decision.matchedRules,
    reasons: decision.reasons,
    signals: decision.signals,
    signalSummary: summarizeSignals(decision.signals),
    trace,
    metadata: {
      ...context.metadata,
      ...(decision.metadata ?? {}),
    },
  };
}
