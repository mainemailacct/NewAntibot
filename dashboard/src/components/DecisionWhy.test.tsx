import { render, screen, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { beforeEach, describe, expect, it, vi } from "vitest";
import { layerTotals, topReason, groupByLayer } from "@/lib/signals";
import type { DecisionLogEntry, DecisionSignal, SignalDef } from "@/lib/types";
import { DecisionWhy, shortHash } from "./DecisionWhy";

const post = vi.fn();
vi.mock("@/lib/api", async (orig) => ({ ...(await orig<typeof import("@/lib/api")>()), api: { POST: (...a: unknown[]) => post(...a) } }));

const sig = (id: string, layer: number, points: number, score = 1): DecisionSignal => ({ id, layer, score, conf: 0.9, weight: points, points });

const entry: DecisionLogEntry = {
  event_id: "e1",
  event_type: "decision",
  ts: "2026-11-24T10:00:00Z",
  request_id: "r1",
  link_id: "l1",
  action: "DECEIVE",
  outcome: "decoy",
  risk: 91.3,
  category: "datacenter",
  is_human: false,
  mode: "balanced",
  degraded: ["l1tcp"],
  signals: [sig("l1.asn.residential", 1, -0.5), sig("l1.asn.datacenter", 1, 2.4), sig("l2.ua.automation_tool", 2, 3.1), sig("l2.secfetch.missing", 2, 0, 0)],
};

const twoPhase: DecisionLogEntry = {
  ...entry,
  event_id: "e2",
  request_id: "r2",
  action: "DECEIVE",
  risk: 96.2,
  phase: "sensor",
  sensor_ms: 842,
  sensor_build: "b7c1",
  device_hash: "9f8e7d6c5b4a39281716",
  sensor_event_id: "e3",
  request_action: "CHALLENGE",
  request_risk: 55.5,
  request_signals: [sig("l1.asn.datacenter", 1, 2.4), sig("l2.headers.order_mismatch", 2, 0.9)],
  sensor_signals: [sig("l3.auto.webdriver", 3, 4.5), sig("l5.tz.geo_mismatch", 5, 0.8), sig("l4.device.good_history", 4, -0.6)],
  signals: [sig("l1.asn.datacenter", 1, 2.4), sig("l2.headers.order_mismatch", 2, 0.9), sig("l3.auto.webdriver", 3, 4.5), sig("l5.tz.geo_mismatch", 5, 0.8), sig("l4.device.good_history", 4, -0.6)],
};

const catalog = new Map<string, SignalDef>([
  ["l3.auto.webdriver", { id: "l3.auto.webdriver", layer: 3, defaultWeight: 5, category: "headless", description: "navigator.webdriver is set", veto: "bot" }],
]);

beforeEach(() => post.mockReset());

describe("DecisionWhy", () => {
  it("single phase: lists signals by layer sorted by absolute points, omits zero-point signals", () => {
    render(<DecisionWhy entry={entry} />);
    const req = within(screen.getByTestId("phase-request"));
    // grouped by layer (L1: +2.40, -0.50; L2: +3.10), each group sorted by absolute points
    expect(req.getAllByTestId("signal-points").map((n) => n.textContent)).toEqual(["+2.40", "−0.50", "+3.10"]);
    expect(req.getByText("Automation tool user agent")).toBeInTheDocument();
    expect(req.queryByText("Missing Sec-Fetch headers")).not.toBeInTheDocument();
    expect(within(screen.getByTestId("phase-sensor")).getByTestId("sensor-missing")).toBeInTheDocument();
  });

  it("shows layer totals, final risk, action and degraded collectors", () => {
    render(<DecisionWhy entry={entry} />);
    expect(screen.getAllByTestId("layer-total").map((n) => n.textContent)).toEqual(["+1.90", "+3.10"]);
    expect(screen.getByTestId("why-risk")).toHaveTextContent("91.3 / 100");
    expect(screen.getByTestId("why-action")).toHaveTextContent("Deceived");
    expect(within(screen.getByTestId("decision-why")).getByText(/Degraded collectors/)).toHaveTextContent("l1tcp");
  });

  it("handles decisions without contributing signals", () => {
    render(<DecisionWhy entry={{ ...entry, signals: [], degraded: [] }} />);
    expect(screen.getByText("No signal contributed in this phase.")).toBeInTheDocument();
  });

  it("two phases: request and sensor sections with layer labels, vetoes, device hash and sensor time", () => {
    render(<DecisionWhy entry={twoPhase} catalog={catalog} />);
    const req = within(screen.getByTestId("phase-request"));
    const sen = within(screen.getByTestId("phase-sensor"));
    expect(req.getByText("Challenged")).toBeInTheDocument();
    expect(req.getByText("risk 55.5")).toBeInTheDocument();
    expect(req.getByText("L1 Network")).toBeInTheDocument();
    expect(req.queryByText("WebDriver automation flag")).not.toBeInTheDocument();
    expect(sen.getByText("L3 Browser")).toBeInTheDocument();
    expect(sen.getByText("L4 Device")).toBeInTheDocument();
    expect(sen.getByText("L5 Consistency")).toBeInTheDocument();
    expect(sen.getByText("WebDriver automation flag")).toBeInTheDocument();
    expect(sen.getByText("Veto: bot")).toBeInTheDocument();
    expect(sen.getByTestId("sensor-ms")).toHaveTextContent("842 ms");
    expect(sen.getByTestId("device-hash")).toHaveTextContent("9f8e7d6c…1716");
    expect(screen.getByTestId("why-vetoes")).toHaveTextContent("WebDriver automation flag");
    expect(screen.getByTestId("why-action")).toHaveTextContent("Deceived");
  });

  it("submits a label for the request and shows the result", async () => {
    post.mockResolvedValue({ data: { requestId: "r2", label: "bot", source: "manual", ts: "2026-11-24T10:01:00Z" }, response: new Response() });
    const user = userEvent.setup();
    render(<DecisionWhy entry={twoPhase} />);
    await user.click(screen.getByRole("radio", { name: "Bot" }));
    await user.type(screen.getByLabelText("Note (optional)"), "confirmed click farm");
    await user.click(screen.getByRole("button", { name: "Save label" }));
    expect(post).toHaveBeenCalledWith("/analytics/labels", { body: { requestId: "r2", label: "bot", source: "manual", note: "confirmed click farm" } });
    expect(await screen.findByRole("status")).toHaveTextContent("Labelled as Bot.");
  });

  it("shows the API error when labelling fails and hides the form for viewers", async () => {
    post.mockResolvedValue({ error: { error: { code: "not_found", message: "Request not found" } }, response: new Response(null, { status: 404 }) });
    const user = userEvent.setup();
    const { rerender } = render(<DecisionWhy entry={twoPhase} />);
    await user.click(screen.getByRole("button", { name: "Save label" }));
    expect(await screen.findByRole("alert")).toHaveTextContent("Request not found");
    rerender(<DecisionWhy entry={twoPhase} canLabel={false} />);
    expect(screen.queryByRole("button", { name: "Save label" })).not.toBeInTheDocument();
    expect(screen.getByText(/Viewers cannot label/)).toBeInTheDocument();
  });

  it("derives layer totals, groups, the top reason and short hashes", () => {
    expect(layerTotals(entry.signals).map((l) => [l.layer, Number(l.points.toFixed(2))])).toEqual([[1, 1.9], [2, 3.1]]);
    expect(groupByLayer(entry.signals).map((g) => [g.layer, g.signals.length])).toEqual([[1, 2], [2, 1]]);
    expect(topReason(entry)).toBe("Automation tool user agent");
    expect(topReason({ action: "WHITELIST", signals: [] })).toBe("Whitelisted address");
    expect(shortHash("abcd")).toBe("abcd");
  });
});
