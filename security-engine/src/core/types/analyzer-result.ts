import type { SecuritySignal } from "./security-signal";

export interface AnalyzerResult {
  module: string;
  signals: SecuritySignal[];
  metadata?: Record<string, unknown>;
}
