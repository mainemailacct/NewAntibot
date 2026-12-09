import { connect, type NatsConnection } from "nats";

/** Connect to NATS (fails fast after one attempt). */
export function connectNats(url: string): Promise<NatsConnection> {
  return connect({ servers: url, maxReconnectAttempts: 3, timeout: 3000 });
}
