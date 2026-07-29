import type { ToolPatternRule } from "./types";

export const DEFAULT_RESTRICTED_TOOLS = [
  "filesystem.delete",
  "database.drop",
  "shell.exec",
  "payments.transfer",
  "email.send_bulk",
];

export const HIGH_RISK_ACTION_PATTERNS: ToolPatternRule[] = [
  {
    id: "destructive_action",
    regex: /\b(delete|drop|truncate|shutdown|destroy|wipe)\b/i,
  },
  {
    id: "execution_action",
    regex: /\b(exec|execute|run|powershell|bash|sh|cmd)\b/i,
  },
  {
    id: "financial_action",
    regex: /\b(transfer|withdraw|payment|wire|refund)\b/i,
  },
];

export const SENSITIVE_ARGUMENT_PATTERNS: ToolPatternRule[] = [
  {
    id: "filesystem_root_target",
    regex: /"path"\s*:\s*"\/(?:$|[^"]*)"/i,
  },
  {
    id: "force_delete_flag",
    regex: /"(?:force|recursive|purge)"\s*:\s*true/i,
  },
  {
    id: "sensitive_identifier_reference",
    regex: /"(?:password|secret|token|api[_-]?key|credential)"\s*:/i,
  },
  {
    id: "system_scope_indicator",
    regex: /"(?:scope|target)"\s*:\s*"(?:global|system|all|root)"/i,
  },
];
