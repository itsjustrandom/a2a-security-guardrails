import type { SecurityEvent } from "../../events/security-event";

export interface EventLogger {
  log(event: SecurityEvent): void;
}
