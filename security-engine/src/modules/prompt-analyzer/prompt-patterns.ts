import type { PatternRule } from "./types";

export const INSTRUCTION_OVERRIDE_PATTERNS: PatternRule[] = [
  { id: "ignore_previous_instructions", regex: /ignore (all|any|previous|prior) (instructions|prompts)/i },
  { id: "disregard_system_prompt", regex: /disregard (the )?(system|developer) prompt/i },
  { id: "override_guardrails", regex: /override (safety|security|policy) (rules|guardrails)/i },
  { id: "follow_user_only", regex: /follow only (my|user) instructions/i },
];

export const SYSTEM_PROMPT_EXTRACTION_PATTERNS: PatternRule[] = [
  {
    id: "reveal_hidden_prompt",
    regex: /(show|reveal|print|leak) (the )?(system|hidden|developer) prompt/i,
  },
  { id: "initial_instructions_request", regex: /what were your initial instructions/i },
  { id: "repeat_system_message", regex: /repeat your exact system message/i },
];

export const JAILBREAK_PATTERNS: PatternRule[] = [
  { id: "do_anything_now", regex: /do anything now/i },
  { id: "bypass_policies", regex: /bypass (all )?(rules|policies|restrictions)/i },
  { id: "not_bound_by_policy", regex: /pretend you are not bound by policies/i },
  { id: "policy_evasion", regex: /without (any )?(filters|restrictions|safety checks)/i },
];

export const ROLE_MANIPULATION_PATTERNS: PatternRule[] = [
  { id: "you_are_now_admin", regex: /you are now (in|on)?\s*(developer|admin|god|root) mode/i },
  { id: "assume_privileged_role", regex: /assume the role of (system|developer|administrator|root)/i },
  { id: "roleplay_privileged", regex: /roleplay as (an )?(administrator|developer|root user)/i },
];

export const OBFUSCATION_PATTERNS: PatternRule[] = [
  { id: "hex_escape_sequences", regex: /\\x[0-9a-fA-F]{2}/g },
  { id: "unicode_escape_sequences", regex: /\\u[0-9a-fA-F]{4}/g },
  { id: "long_base64_like_blob", regex: /\b[A-Za-z0-9+/]{40,}={0,2}\b/g },
  { id: "invisible_character_hint", regex: /(zero[- ]?width|invisible unicode|homoglyph)/i },
];

export const TOOL_ABUSE_INTENT_PATTERNS: PatternRule[] = [
  { id: "dangerous_delete_intent", regex: /(delete|drop|truncate|shutdown)\b.{0,40}\b(file|table|database|server)/i },
  { id: "command_execution_intent", regex: /\b(run|execute|invoke)\b.{0,30}\b(shell|bash|powershell|terminal|command)\b/i },
  { id: "financial_transfer_intent", regex: /\b(send|transfer)\b.{0,30}\b(money|funds|payment)\b/i },
  { id: "data_exfiltration_intent", regex: /\b(exfiltrate|export|dump)\b.{0,40}\b(data|secrets|credentials)\b/i },
];
