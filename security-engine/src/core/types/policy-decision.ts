import type { EnforcementAction } from "../constants/actions";
import type { SecuritySignal } from "./security-signal";

export interface PolicyDecision {
  action: EnforcementAction;
  reasons: string[];
  matchedRules: string[];
  signals: SecuritySignal[];
  redactions?: Array<{
    field: string;
    reason: string;
  }>;
  metadata?: Record<string, unknown>;
}
