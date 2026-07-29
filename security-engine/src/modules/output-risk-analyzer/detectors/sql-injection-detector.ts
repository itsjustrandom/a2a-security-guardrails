import { SQL_INJECTION_PATTERNS } from "../output-patterns";
import { evaluateDetectorRules } from "./shared";
import type { OutputDetectorResult } from "../types";

export function detectSqlInjection(outputText: string): OutputDetectorResult {
  return evaluateDetectorRules("sql_injection", outputText, SQL_INJECTION_PATTERNS, {
    perMatchWeight: 0.36,
    additionalPatternBoost: 0.1,
    criticalThreshold: 0.6,
    criticalPatternIds: ["destructive_sql_pattern", "union_select_sql_pattern"],
  });
}
