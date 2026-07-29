import type { AnalyzerResult } from "./analyzer-result";
import type { PolicyDecision } from "./policy-decision";
import type { SecuritySignal } from "./security-signal";

export interface EngineResult {
  decision: PolicyDecision;
  signals: SecuritySignal[];
  analyzerResults: AnalyzerResult[];
}
