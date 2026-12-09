import { createClient } from "@clickhouse/client";

export interface ClickHouseOptions {
  url: string;
  database: string;
  username: string;
  password: string;
}

/** Create a ClickHouse HTTP client. */
export function createClickHouse(opts: ClickHouseOptions) {
  return createClient({
    url: opts.url,
    database: opts.database,
    username: opts.username,
    password: opts.password,
    request_timeout: 10_000,
  });
}
