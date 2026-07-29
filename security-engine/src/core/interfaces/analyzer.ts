import type { AnalysisStage, SecurityContext } from "../types/security-context";
import type { AnalyzerResult } from "../types/analyzer-result";

export interface Analyzer {
  readonly name: string;
  supportsStage(stage: AnalysisStage): boolean;
  analyze(context: SecurityContext): AnalyzerResult;
}
