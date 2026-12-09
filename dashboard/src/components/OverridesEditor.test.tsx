import { render, screen, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { useState } from "react";
import { describe, expect, it, vi } from "vitest";
import type { SignalDef } from "@/lib/types";
import { toOverrides, type LinkFormValues } from "@/lib/linkForm";
import { OverridesEditor } from "./OverridesEditor";

const defs: SignalDef[] = [
  { id: "l3.auto.webdriver", layer: 3, defaultWeight: 5, category: "headless", description: "navigator.webdriver is set", veto: "bot" },
  { id: "l5.tz.geo_mismatch", layer: 5, defaultWeight: 0.8, category: "", description: "Timezone does not match IP country", veto: "none" },
];
vi.mock("@/lib/catalog", () => ({ useCatalog: () => ({ defs, byId: new Map(defs.map((d) => [d.id, d])), loading: false, error: false }) }));

type V = Pick<LinkFormValues, "overrideWeights" | "overrideDisabled">;

function Harness({ initial, spy }: { initial: V; spy: (v: V) => void }) {
  const [v, setV] = useState<V>(initial);
  spy(v);
  return <OverridesEditor value={v} onChange={(p) => setV((cur) => ({ ...cur, ...p }))} />;
}

describe("OverridesEditor", () => {
  it("searches the catalogue, sets a weight, edits it and resets", async () => {
    let last: V = { overrideWeights: [], overrideDisabled: [] };
    const user = userEvent.setup();
    render(<Harness initial={last} spy={(v) => (last = v)} />);
    expect(screen.getByText(/No overrides/)).toBeInTheDocument();

    await user.type(screen.getByLabelText("Search signals"), "timezone");
    const results = within(screen.getByRole("list", { name: "Matching signals" }));
    expect(results.getByText("l5.tz.geo_mismatch")).toBeInTheDocument();
    await user.click(results.getByRole("button", { name: "Set weight for l5.tz.geo_mismatch" }));
    const input = screen.getByLabelText("Weight for l5.tz.geo_mismatch");
    expect(input).toHaveValue(0.8);

    await user.clear(input);
    await user.type(input, "7");
    expect(screen.getByRole("alert")).toHaveTextContent("between -5 and 5");
    await user.clear(input);
    await user.type(input, "1.5");
    expect(screen.queryByRole("alert")).not.toBeInTheDocument();
    expect(toOverrides(last)).toEqual({ weights: { "l5.tz.geo_mismatch": 1.5 } });

    await user.click(screen.getByRole("button", { name: "Reset all overrides" }));
    expect(toOverrides(last)).toEqual({});
  });

  it("disables and restores a signal", async () => {
    let last: V = { overrideWeights: [{ id: "l3.auto.webdriver", weight: "5" }], overrideDisabled: [] };
    const user = userEvent.setup();
    render(<Harness initial={last} spy={(v) => (last = v)} />);
    await user.click(screen.getByRole("button", { name: "Disable l3.auto.webdriver" }));
    expect(toOverrides(last)).toEqual({ disabled: ["l3.auto.webdriver"] });
    expect(screen.getByText("Disabled")).toBeInTheDocument();
    await user.click(screen.getByRole("button", { name: "Restore l3.auto.webdriver" }));
    expect(toOverrides(last)).toEqual({});
  });

  it("shows an empty search result", async () => {
    const user = userEvent.setup();
    render(<Harness initial={{ overrideWeights: [], overrideDisabled: [] }} spy={() => undefined} />);
    await user.type(screen.getByLabelText("Search signals"), "zzzz");
    expect(screen.getByText(/No signal matches/)).toBeInTheDocument();
  });
});
