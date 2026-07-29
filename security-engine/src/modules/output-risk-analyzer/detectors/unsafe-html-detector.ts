import { UNSAFE_HTML_PATTERNS } from "../output-patterns";
import { evaluateDetectorRules } from "./shared";
import type { OutputDetectorResult } from "../types";

export function detectUnsafeHtml(outputText: string): OutputDetectorResult {
  return evaluateDetectorRules("unsafe_html", outputText, UNSAFE_HTML_PATTERNS, {
    perMatchWeight: 0.32,
    additionalPatternBoost: 0.1,
    criticalThreshold: 0.6,
    criticalPatternIds: ["script_tag_injection", "event_handler_injection"],
  });
}
