import { render, screen } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { useState } from "react";
import { describe, expect, it } from "vitest";
import { defaultValues, type LinkFormValues } from "@/lib/linkForm";
import { ActionBadge } from "./ActionBadge";
import { ProtectionFields } from "./LinkFormSections";

function Harness() {
  const [v, setV] = useState<LinkFormValues>(defaultValues);
  return <ProtectionFields values={v} errors={{}} onChange={(p) => setV((cur) => ({ ...cur, ...p }))} full />;
}

describe("bot action 404 option (architecture 18.1)", () => {
  it("offers 'Show a 404 page', explains it, and does not show the 403 warning", async () => {
    const user = userEvent.setup();
    render(<Harness />);
    const select = screen.getByLabelText("When a bot is detected");
    expect(screen.getByRole("option", { name: "Show a 404 page" })).toBeInTheDocument();
    expect(screen.queryByText(/same response as a link that does not exist/)).not.toBeInTheDocument();
    await user.selectOptions(select, "notfound");
    expect(select).toHaveValue("notfound");
    expect(screen.getByText("Bots see the same response as a link that does not exist.")).toBeInTheDocument();
    expect(screen.queryByText(/Returning 403 is not recommended/)).not.toBeInTheDocument();
    await user.selectOptions(select, "block");
    expect(screen.getByText(/Returning 403 is not recommended/)).toBeInTheDocument();
  });

  it("labels a bot_404 outcome '404 (bot)'", () => {
    render(<ActionBadge action="BLOCK" outcome="bot_404" />);
    expect(screen.getByText("404 (bot)")).toBeInTheDocument();
  });

  it("labels a cloaked outcome 'Cloaked'", () => {
    render(<ActionBadge action="BLOCK" outcome="cloaked" />);
    expect(screen.getByText("Cloaked")).toBeInTheDocument();
  });

  it("keeps 'Blocked' for other BLOCK outcomes", () => {
    render(<ActionBadge action="BLOCK" outcome="block" />);
    expect(screen.getByText("Blocked")).toBeInTheDocument();
  });
});
