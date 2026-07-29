export function estimateTokenCount(text: string): number {
  if (!text.trim()) {
    return 0;
  }

  // Lightweight heuristic for MVP; can be replaced with provider tokenizers later.
  return Math.ceil(text.length / 4);
}

export function mergeTextParts(...parts: Array<string | undefined>): string {
  return parts.filter((part): part is string => Boolean(part && part.trim())).join("\n");
}

export function countMatches(text: string, patterns: RegExp[]): number {
  return patterns.reduce((count, pattern) => {
    const regex = new RegExp(pattern.source, pattern.flags.includes("g") ? pattern.flags : `${pattern.flags}g`);
    return count + (text.match(regex)?.length ?? 0);
  }, 0);
}

export function hasPatternMatch(text: string, patterns: RegExp[]): boolean {
  return patterns.some((pattern) => pattern.test(text));
}
