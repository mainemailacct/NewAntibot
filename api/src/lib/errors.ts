/** Application error rendered as `{"error":{code,message,details}}` by the global handler. */
export class ApiError extends Error {
  constructor(
    public readonly statusCode: number,
    public readonly code: string,
    message: string,
    public readonly details: Record<string, unknown> = {},
  ) {
    super(message);
    this.name = "ApiError";
  }
}

export const badRequest = (msg: string, code = "bad_request", details = {}) =>
  new ApiError(400, code, msg, details);
export const unauthorized = (msg = "Authentication required") =>
  new ApiError(401, "unauthorized", msg);
export const forbidden = (msg = "Insufficient role", code = "forbidden") =>
  new ApiError(403, code, msg);
export const notFound = (msg = "Not found") => new ApiError(404, "not_found", msg);
export const conflict = (msg = "Already exists", code = "conflict") =>
  new ApiError(409, code, msg);
export const unprocessable = (msg: string, code = "unprocessable", details = {}) =>
  new ApiError(422, code, msg, details);

/** True for a Postgres unique-violation (SQLSTATE 23505), optionally on a given constraint. */
export function isUniqueViolation(err: unknown, constraint?: string): boolean {
  const e = err as { code?: string; constraint_name?: string; cause?: unknown } | null;
  if (!e || typeof e !== "object") return false;
  if (e.code === "23505") return constraint ? e.constraint_name === constraint : true;
  return e.cause ? isUniqueViolation(e.cause, constraint) : false;
}
