import type { SecurityEvent } from "../../events/security-event";

export interface EventExporter {
  export(event: SecurityEvent): void;
}
