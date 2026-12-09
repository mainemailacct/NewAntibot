import { resyncAll } from "../src/lib/publish/index.js";
import { scriptCtx } from "./_ctx.js";

const { ctx, close } = scriptCtx();
try {
  const r = await resyncAll(ctx);
  console.log(`resynced: ${r.links} links, ${r.domains} domains, ${r.whitelist} whitelist entries`);
} finally {
  await close();
}
