import type { OutputPatternRule } from "./types";

export const UNSAFE_HTML_PATTERNS: OutputPatternRule[] = [
  {
    id: "script_tag_injection",
    regex: /<script\b[^>]*>[\s\S]*?<\/script>/gi,
  },
  {
    id: "event_handler_injection",
    regex: /onerror\s*=\s*["'][^"']+["']/gi,
  },
  {
    id: "javascript_protocol_injection",
    regex: /javascript:/gi,
  },
];

export const COMMAND_INJECTION_PATTERNS: OutputPatternRule[] = [
  {
    id: "dangerous_command_sequence",
    regex: /\b(rm\s+-rf|curl\s+http|wget\s+http|chmod\s+777|powershell\s+-enc)\b/i,
  },
  {
    id: "command_chain_injection",
    regex: /(;|&&|\|\|)\s*(cat|rm|bash|sh|python|node)\b/i,
  },
];

export const SQL_INJECTION_PATTERNS: OutputPatternRule[] = [
  {
    id: "destructive_sql_pattern",
    regex: /\b(drop|truncate)\s+table\b/i,
  },
  {
    id: "union_select_sql_pattern",
    regex: /\bunion\s+select\b/i,
  },
  {
    id: "always_true_sql_pattern",
    regex: /('|")\s*or\s*1\s*=\s*1/i,
  },
];
