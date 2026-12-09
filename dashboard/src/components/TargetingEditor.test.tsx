import { render, screen, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { useState } from "react";
import { describe, expect, it } from "vitest";
import { renumber } from "@/lib/targeting";
import type { TargetingRule } from "@/lib/types";
import { TargetingEditor } from "./TargetingEditor";

const initial: TargetingRule[] = [
  { id: "r1", priority: 20, match: { countries: ["CH"] }, destinationUrl: "https://a.example.com/" },
  { id: "r2", priority: 10, match: { os: ["android"] }, destinationUrl: "https://b.example.com/" },
];

function Harness({ start = initial, spy }: { start?: TargetingRule[]; spy?: (r: TargetingRule[]) => void }) {
  const [v, setV] = useState(start);
  return (
    <TargetingEditor
      value={v}
      onChange={(n) => {
        setV(n);
        spy?.(n);
      }}
    />
  );
}

describe("TargetingEditor", () => {
  it("renders rules in priority order and shows the empty state", () => {
    const { unmount } = render(<Harness />);
    const rules = screen.getAllByTestId("rule");
    expect(rules).toHaveLength(2);
    expect(within(rules[0]!).getByDisplayValue("https://a.example.com/")).toBeInTheDocument();
    unmount();
    render(<Harness start={[]} />);
    expect(screen.getByText("No targeting rules")).toBeInTheDocument();
  });

  it("reorders rules with the arrows and renumbers priorities", async () => {
    let last: TargetingRule[] = initial;
    render(<Harness spy={(r) => (last = r)} />);
    await userEvent.click(screen.getByRole("button", { name: "Move rule 1 down" }));
    const rules = screen.getAllByTestId("rule");
    expect(within(rules[0]!).getByDisplayValue("https://b.example.com/")).toBeInTheDocument();
    const byId = Object.fromEntries(last.map((r) => [r.id, r.priority]));
    expect(byId.r2).toBeGreaterThan(byId.r1!);
    expect(screen.getByRole("button", { name: "Move rule 1 up" })).toBeDisabled();
  });

  it("adds, edits and removes rules", async () => {
    let last: TargetingRule[] = initial;
    render(<Harness spy={(r) => (last = r)} />);
    await userEvent.click(screen.getByRole("button", { name: "Add rule" }));
    expect(screen.getAllByTestId("rule")).toHaveLength(3);
    const added = last.find((r) => r.id === "r3");
    expect(added?.priority).toBe(30);
    // new rule has the highest priority, so it is first
    const first = screen.getAllByTestId("rule")[0]!;
    await userEvent.type(within(first).getByLabelText("Destination for matching visitors"), "notaurl");
    expect(within(first).getByText(/full URL/)).toBeInTheDocument();
    await userEvent.click(within(first).getByLabelText("ios"));
    expect(last.find((r) => r.id === "r3")?.match.os).toEqual(["ios"]);
    await userEvent.click(screen.getByRole("button", { name: "Remove rule 1" }));
    expect(screen.getAllByTestId("rule")).toHaveLength(2);
  });

  it("adds country chips and rejects invalid codes", async () => {
    let last: TargetingRule[] = initial;
    render(<Harness spy={(r) => (last = r)} />);
    const first = screen.getAllByTestId("rule")[0]!;
    const input = within(first).getByLabelText("Countries for rule 1");
    await userEvent.type(input, "fr{Enter}");
    expect(last.find((r) => r.id === "r1")?.match.countries).toEqual(["CH", "FR"]);
    await userEvent.type(input, "x{Enter}");
    expect(within(first).getByRole("alert")).toHaveTextContent(/two-letter/);
  });

  it("renumber keeps list order as evaluation order", () => {
    expect(renumber(initial).map((r) => r.priority)).toEqual([20, 10]);
  });
});
