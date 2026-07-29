import type { RiskLevel } from "../constants/risk-levels";
import type { SignalType } from "../constants/signal-types";

export interface SecuritySignal {
  type: SignalType;
  module: string;
  riskLevel: RiskLevel;
  score?: number;
  detected: boolean;
  message: string;
  evidence?: Record<string, unknown>;
}
