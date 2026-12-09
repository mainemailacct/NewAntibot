import { render, screen } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { describe, expect, it, vi } from "vitest";
import { exportUrl } from "./ExportButtons";
import { KpiTile } from "./KpiTile";
import { RecoveryCodes } from "./RecoveryCodes";

describe("KpiTile", () => {
  it("exposes the definition through an accessible tooltip", () => {
    render(<KpiTile label="Unresolved" value="42" help="Never reported back within 60 seconds." />);
    const btn = screen.getByRole("button", { name: "About Unresolved" });
    expect(btn).toHaveAccessibleDescription("Never reported back within 60 seconds.");
    expect(screen.getByRole("tooltip")).toHaveTextContent("60 seconds");
    expect(screen.getByTestId("kpi-Unresolved")).toHaveTextContent("42");
  });
});

describe("RecoveryCodes", () => {
  it("lists the codes once with copy, download and a done action", async () => {
    const done = vi.fn();
    const codes = Array.from({ length: 10 }, (_, i) => `aaaa-bbbb-cccc-${String(i).padStart(4, "0")}`);
    render(<RecoveryCodes codes={codes} onDone={done} />);
    expect(screen.getAllByRole("listitem")).toHaveLength(10);
    expect(screen.getByRole("button", { name: /Copy all codes/ })).toBeInTheDocument();
    expect(screen.getByRole("button", { name: "Download .txt" })).toBeInTheDocument();
    await userEvent.click(screen.getByRole("button", { name: "I have saved them" }));
    expect(done).toHaveBeenCalledOnce();
  });
});

describe("exportUrl", () => {
  it("carries the format, range and link filter", () => {
    expect(exportUrl("csv", { from: "2026-11-01T00:00:00.000Z", to: "2026-11-02T00:00:00.000Z" }, "l1")).toBe(
      "/api/analytics/export?format=csv&from=2026-11-01T00%3A00%3A00.000Z&to=2026-11-02T00%3A00%3A00.000Z&linkId=l1",
    );
  });
});
