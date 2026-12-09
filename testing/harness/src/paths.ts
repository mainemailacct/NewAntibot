import { resolve } from "node:path";
import { fileURLToPath } from "node:url";

/** testing/harness directory. */
export const HARNESS_ROOT_FOR_TEST = resolve(fileURLToPath(new URL("..", import.meta.url)));
