import type { EventLogger } from "../core/interfaces/event-logger";
import type { SecurityEvent } from "./security-event";

export class ConsoleEventLogger implements EventLogger {
  log(event: SecurityEvent): void {
    // Minimal logging sink for scaffold. Replace with platform/event bus sink later.
    // eslint-disable-next-line no-console
    console.info("[security-event]", JSON.stringify(event));
  }
}
