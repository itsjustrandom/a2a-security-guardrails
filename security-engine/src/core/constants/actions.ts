export const ENFORCEMENT_ACTIONS = {
  ALLOW: "allow",
  BLOCK: "block",
  REDACT: "redact",
  MODIFY: "modify",
  REQUIRE_APPROVAL: "require_approval",
} as const;

export type EnforcementAction =
  (typeof ENFORCEMENT_ACTIONS)[keyof typeof ENFORCEMENT_ACTIONS];
