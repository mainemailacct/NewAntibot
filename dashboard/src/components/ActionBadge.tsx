import { actionColor, actionLabel, categoryColor, categoryLabel } from "@/lib/palette";
import { Badge } from "./ui";

/** `outcome` refines BLOCK: a bot served the 404 page (bot action "notfound") reads "404 (bot)", a cloaked verified agent reads "Cloaked". */
export function ActionBadge({ action, outcome }: { action: string; outcome?: string }) {
  if (action === "BLOCK" && outcome === "bot_404") return <Badge color={actionColor(action)}>404 (bot)</Badge>;
  if (action === "BLOCK" && outcome === "cloaked") return <Badge color={actionColor(action)}>Cloaked</Badge>;
  return <Badge color={actionColor(action)}>{actionLabel(action)}</Badge>;
}

export function CategoryBadge({ category }: { category: string }) {
  if (!category) return <span className="text-muted">—</span>;
  return <Badge color={categoryColor(category)}>{categoryLabel(category)}</Badge>;
}
