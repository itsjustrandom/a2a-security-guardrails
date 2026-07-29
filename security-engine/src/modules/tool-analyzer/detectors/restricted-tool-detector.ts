import { DEFAULT_RESTRICTED_TOOLS } from "../tool-patterns";
import type { ToolDetectorResult } from "../types";

export function detectRestrictedTool(
  toolName: string,
  restrictedTools: string[] = DEFAULT_RESTRICTED_TOOLS,
): ToolDetectorResult {
  const normalized = toolName.toLowerCase();
  const restrictedSet = new Set(restrictedTools.map((tool) => tool.toLowerCase()));
  const matched = restrictedSet.has(normalized);

  return {
    detector: "restricted_tool",
    detected: matched,
    score: matched ? 0.85 : 0,
    totalMatches: matched ? 1 : 0,
    matchedPatterns: matched
      ? [
          {
            patternId: "restricted_tool_exact_match",
            totalMatches: 1,
          },
        ]
      : [],
    critical: matched,
  };
}
