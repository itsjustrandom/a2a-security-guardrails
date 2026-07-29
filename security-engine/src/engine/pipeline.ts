import type { Analyzer } from "../core/interfaces/analyzer";
import type { AnalyzerResult } from "../core/types/analyzer-result";
import type { AnalysisStage, SecurityContext } from "../core/types/security-context";

export function getAnalyzersForStage(
  analyzers: Analyzer[],
  stage: AnalysisStage,
): Analyzer[] {
  return analyzers.filter((analyzer) => analyzer.supportsStage(stage));
}

export function runAnalyzerPipeline(
  analyzers: Analyzer[],
  context: SecurityContext,
): AnalyzerResult[] {
  const stageAnalyzers = getAnalyzersForStage(analyzers, context.stage);
  return stageAnalyzers.map((analyzer) => analyzer.analyze(context));
}
