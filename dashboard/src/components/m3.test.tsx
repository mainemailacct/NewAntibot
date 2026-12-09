import { render, screen, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { useState } from "react";
import { describe, expect, it, vi } from "vitest";
import { emptyChannel, emptyRule } from "@/lib/alerts";
import { defaultValues, type LinkFormValues } from "@/lib/linkForm";
import type { AlertChannel, DecisionLogEntry, DecisionSignal, Model, Overview } from "@/lib/types";
import { M3Kpis } from "./AnalyticsPanel";
import { AlertChannelForm } from "./AlertChannelForm";
import { AlertRuleForm } from "./AlertRuleForm";
import { ConversionStatsView } from "./ConversionStatsView";
import { PhaseChips, RowFacts } from "./DecisionLog";
import { DecisionWhy } from "./DecisionWhy";
import { ProtectionFields } from "./LinkFormSections";
import { ModelActivateDialog } from "./ModelActivateDialog";
import { CanaryField, TrackingFields } from "./TrackingFields";

function Harness({ shortUrl, initial }: { shortUrl?: string; initial?: Partial<LinkFormValues> }) {
  const [v, setV] = useState<LinkFormValues>({ ...defaultValues, ...initial });
  return (
    <>
      <ProtectionFields values={v} errors={{}} onChange={(p) => setV((x) => ({ ...x, ...p }))} />
      <TrackingFields values={v} errors={{}} onChange={(p) => setV((x) => ({ ...x, ...p }))} shortUrl={shortUrl} />
      <CanaryField values={v} onChange={(p) => setV((x) => ({ ...x, ...p }))} />
    </>
  );
}

describe("link form: challenge type, tracking, canary", () => {
  it("explains each challenge type and the interactive requirement", async () => {
    const user = userEvent.setup();
    render(<Harness />);
    const select = screen.getByLabelText("Challenge type");
    expect(screen.getByText(/proof-of-work in the background/)).toBeInTheDocument();
    await user.selectOptions(select, "interactive");
    expect(screen.getByText(/then a short puzzle/)).toBeInTheDocument();
    expect(screen.getByText(/AB_INTERACTIVE_ENABLED=1/)).toBeInTheDocument();
    await user.selectOptions(select, "invisible");
    expect(screen.queryByText(/AB_INTERACTIVE_ENABLED/)).not.toBeInTheDocument();
  });

  it("permissive never shows the puzzle", async () => {
    const user = userEvent.setup();
    render(<Harness initial={{ mode: "permissive", challengeType: "interactive" }} />);
    expect(screen.getByText(/Permissive links never show the puzzle/)).toBeInTheDocument();
    expect(screen.queryByText(/AB_INTERACTIVE_ENABLED/)).not.toBeInTheDocument();
    await user.click(screen.getByRole("radio", { name: "Strict" }));
    expect(screen.getByText(/AB_INTERACTIVE_ENABLED=1/)).toBeInTheDocument();
  });

  it("shows the canary warning only when the toggle is on", async () => {
    const user = userEvent.setup();
    render(<Harness />);
    expect(screen.queryByText(/Every click on this link is treated as a bot/)).not.toBeInTheDocument();
    await user.click(screen.getByLabelText("Canary link"));
    expect(screen.getByText(/Every click on this link is treated as a bot/)).toBeInTheDocument();
  });

  it("shows the beacon snippet with the parameter name, the CSP and the privacy hint", async () => {
    const user = userEvent.setup();
    render(<Harness shortUrl="https://go.example.test/abc" />);
    expect(screen.queryByTestId("beacon-snippet")).not.toBeInTheDocument();
    await user.click(screen.getByLabelText("Landing-page beacon"));
    expect(screen.getByTestId("beacon-snippet")).toHaveTextContent('<script src="https://go.example.test/__ab/b.js" async data-param="ab_cid"></script>');
    expect(screen.getByTestId("beacon-csp")).toHaveTextContent("script-src https://go.example.test; connect-src https://go.example.test");
    expect(screen.getByTestId("beacon-privacy")).toHaveTextContent(/No raw coordinates/);
    const input = screen.getByLabelText("Click id parameter name");
    await user.clear(input);
    await user.type(input, "cid");
    expect(screen.getByTestId("beacon-snippet")).toHaveTextContent('data-param="cid"');
  });

  it("without a link the snippet carries a placeholder host", async () => {
    const user = userEvent.setup();
    render(<Harness />);
    await user.click(screen.getByLabelText("Landing-page beacon"));
    expect(screen.getByTestId("beacon-snippet")).toHaveTextContent("https://YOUR-EDGE-HOST/__ab/b.js");
  });
});

describe("AlertRuleForm", () => {
  const channels = [{ id: "c1", type: "webhook", name: "Ops webhook", enabled: true, secretSet: true, createdAt: "2026-11-01T00:00:00Z" }] as AlertChannel[];
  it("validates, switches thresholds with the type and submits numbers", async () => {
    const user = userEvent.setup();
    const onSubmit = vi.fn().mockResolvedValue(undefined);
    render(<AlertRuleForm initial={emptyRule()} channels={channels} links={[]} onSubmit={onSubmit} onCancel={() => undefined} />);
    await user.click(screen.getByRole("button", { name: "Create rule" }));
    expect(screen.getByText("Required")).toBeInTheDocument();
    expect(onSubmit).not.toHaveBeenCalled();
    await user.type(screen.getByLabelText("Name"), "Honeypots");
    await user.selectOptions(screen.getByLabelText("Type"), "honeypot_hits");
    expect(screen.getByLabelText("Count")).toHaveValue(10);
    expect(screen.queryByLabelText("Bot rate")).not.toBeInTheDocument();
    await user.clear(screen.getByLabelText("Count"));
    await user.type(screen.getByLabelText("Count"), "0");
    await user.click(screen.getByRole("button", { name: "Create rule" }));
    expect(screen.getByText("At least 1")).toBeInTheDocument();
    await user.clear(screen.getByLabelText("Count"));
    await user.type(screen.getByLabelText("Count"), "5");
    await user.click(screen.getByLabelText("Ops webhook (webhook)"));
    await user.click(screen.getByRole("button", { name: "Create rule" }));
    expect(onSubmit).toHaveBeenCalledTimes(1);
    expect(onSubmit.mock.calls[0]![0]).toMatchObject({ name: "Honeypots", type: "honeypot_hits", threshold: { count: "5" }, channelIds: ["c1"], enabled: true });
  });

  it("shows server errors and keeps the form open", async () => {
    const user = userEvent.setup();
    render(<AlertRuleForm initial={{ ...emptyRule(), name: "x" }} channels={[]} links={[]} onSubmit={() => Promise.reject({ status: 400, code: "bad_request", message: "Threshold rejected", details: {} })} onCancel={() => undefined} />);
    expect(screen.getByText(/No channels yet/)).toBeInTheDocument();
    await user.click(screen.getByRole("button", { name: "Create rule" }));
    expect(await screen.findByRole("alert")).toHaveTextContent("Threshold rejected");
  });
});

describe("AlertChannelForm", () => {
  it("webhook: requires an https URL and a long enough secret", async () => {
    const user = userEvent.setup();
    const onSubmit = vi.fn().mockResolvedValue(undefined);
    render(<AlertChannelForm initial={emptyChannel()} onSubmit={onSubmit} onCancel={() => undefined} />);
    await user.click(screen.getByRole("button", { name: "Add channel" }));
    expect(screen.getAllByText("Required")).toHaveLength(2);
    await user.type(screen.getByLabelText("Name"), "Ops");
    await user.type(screen.getByLabelText("Webhook URL"), "http://hooks.example.com/x");
    await user.type(screen.getByLabelText("Signing secret"), "short");
    await user.click(screen.getByRole("button", { name: "Add channel" }));
    expect(screen.getByText("Webhook URLs must use HTTPS")).toBeInTheDocument();
    expect(screen.getByText(/At least 16 characters, or leave empty/)).toBeInTheDocument();
    expect(onSubmit).not.toHaveBeenCalled();
    await user.clear(screen.getByLabelText("Webhook URL"));
    await user.type(screen.getByLabelText("Webhook URL"), "https://hooks.example.com/x");
    await user.clear(screen.getByLabelText("Signing secret"));
    await user.click(screen.getByRole("button", { name: "Add channel" }));
    expect(onSubmit).toHaveBeenCalledWith(expect.objectContaining({ type: "webhook", url: "https://hooks.example.com/x", secret: "" }));
  });

  it("telegram: token and chat id, masked token, secrets never prefilled when editing", async () => {
    const user = userEvent.setup();
    const onSubmit = vi.fn().mockResolvedValue(undefined);
    const { rerender } = render(<AlertChannelForm initial={emptyChannel()} onSubmit={onSubmit} onCancel={() => undefined} />);
    await user.selectOptions(screen.getByLabelText("Type"), "telegram");
    expect(screen.getByLabelText("Bot token")).toHaveAttribute("type", "password");
    await user.type(screen.getByLabelText("Name"), "On-call");
    await user.click(screen.getByRole("button", { name: "Add channel" }));
    expect(screen.getAllByText("Required")).toHaveLength(2);
    await user.type(screen.getByLabelText("Bot token"), "123456:ABCdefGHIjkl");
    await user.type(screen.getByLabelText("Chat id"), "-1001234567890");
    await user.click(screen.getByRole("button", { name: "Add channel" }));
    expect(onSubmit).toHaveBeenCalledWith(expect.objectContaining({ type: "telegram", botToken: "123456:ABCdefGHIjkl", chatId: "-1001234567890" }));
    rerender(<AlertChannelForm key="edit" editing secretSet initial={{ ...emptyChannel(), type: "telegram", name: "On-call", chatId: "-100" }} onSubmit={onSubmit} onCancel={() => undefined} />);
    expect(screen.getByLabelText("Bot token")).toHaveValue("");
    expect(screen.getByText(/A token is stored/)).toBeInTheDocument();
  });
});

describe("ModelActivateDialog", () => {
  const model = { version: "20261120-0900-abc1234", sha256: "a".repeat(64), file: "model.json", createdAt: "2026-11-20T09:00:00Z", active: false, mode: null, activeOrgs: [], deployable: true } as Model;
  it("asks for confirmation before activating and passes the organisations", async () => {
    const user = userEvent.setup();
    const onActivate = vi.fn().mockResolvedValue(undefined);
    render(<ModelActivateDialog model={model} onClose={() => undefined} onActivate={onActivate} />);
    await user.click(screen.getByRole("radio", { name: "Active" }));
    await user.type(screen.getByLabelText("Organisations"), "org-1, org-2");
    await user.click(screen.getByRole("button", { name: "Continue" }));
    expect(onActivate).not.toHaveBeenCalled();
    const confirm = screen.getByTestId("activate-confirm");
    expect(confirm).toHaveTextContent(/active for 2 organisations \(org-1, org-2\)/);
    await user.click(within(confirm).getByRole("button", { name: "Confirm: activate" }));
    expect(onActivate).toHaveBeenCalledWith(model.version, "active", ["org-1", "org-2"]);
  });

  it("shadow sends no organisations; an undeployable model cannot go active", async () => {
    const user = userEvent.setup();
    const onActivate = vi.fn().mockResolvedValue(undefined);
    const { unmount } = render(<ModelActivateDialog model={model} onClose={() => undefined} onActivate={onActivate} />);
    await user.click(screen.getByRole("button", { name: "Continue" }));
    await user.click(screen.getByRole("button", { name: "Confirm: run in shadow" }));
    expect(onActivate).toHaveBeenCalledWith(model.version, "shadow", undefined);
    unmount();
    render(<ModelActivateDialog model={{ ...model, deployable: false }} onClose={() => undefined} onActivate={onActivate} />);
    await user.click(screen.getByRole("radio", { name: "Active" }));
    await user.click(screen.getByRole("button", { name: "Continue" }));
    expect(screen.getByRole("alert")).toHaveTextContent(/not deployable/);
    expect(screen.queryByTestId("activate-confirm")).not.toBeInTheDocument();
  });

  it("shows a server error and returns to the form", async () => {
    const user = userEvent.setup();
    render(<ModelActivateDialog model={model} onClose={() => undefined} onActivate={() => Promise.reject({ status: 422, code: "model_integrity", message: "Model files do not match meta.json", details: {} })} />);
    await user.click(screen.getByRole("button", { name: "Continue" }));
    await user.click(screen.getByRole("button", { name: "Confirm: run in shadow" }));
    expect(await screen.findByRole("alert")).toHaveTextContent("do not match");
  });
});

const sig = (id: string, layer: number, points: number): DecisionSignal => ({ id, layer, score: 1, conf: 0.9, weight: points, points });
const base: DecisionLogEntry = {
  event_id: "e1",
  event_type: "challenge_pass",
  ts: "2026-11-24T10:00:00Z",
  request_id: "r1",
  link_id: "l1",
  action: "ALLOW",
  outcome: "destination",
  risk: 14,
  category: "",
  is_human: true,
  mode: "balanced",
  phase: "challenge",
  kid: "Zk3x9QmPaLw0Vb12cdEfGh",
  pow_ms: 820,
  model_version: "20261120-0900-abc1234",
  model_log_odds: 0.82,
  model_applied: false,
  request_action: "CHALLENGE",
  request_risk: 55,
  request_signals: [sig("l1.proxy.velocity", 1, 1.2)],
  sensor_event_id: "e0",
  sensor_signals: [sig("l6.pointer.linear", 6, 0.9)],
  challenge_event_id: "e1",
  challenge_signals: [sig("l7.pow.solved", 7, 0), sig("l6.input.natural", 6, -1.1), sig("l7.pow.too_fast", 7, 0.7)],
  signals: [sig("l1.proxy.velocity", 1, 1.2), sig("l6.pointer.linear", 6, 0.9), sig("l6.input.natural", 6, -1.1), sig("l7.pow.solved", 7, 0), sig("l7.pow.too_fast", 7, 0.7), sig("l8.honeypot.hit", 8, 0)],
  phases: [
    { ts: "2026-11-24T10:00:00Z", event_id: "e-1", event_type: "decision", phase: "request", action: "CHALLENGE", outcome: "sensor", risk: 55 },
    { ts: "2026-11-24T10:00:01Z", event_id: "e0", event_type: "decision", phase: "sensor", action: "CHALLENGE", outcome: "pow", risk: 52 },
    { ts: "2026-11-24T10:00:03Z", event_id: "e1", event_type: "challenge_pass", phase: "challenge", action: "ALLOW", outcome: "destination", risk: 14 },
    { ts: "2026-11-24T10:00:09Z", event_id: "e9", event_type: "behavior", phase: "beacon", action: "ALLOW", outcome: "destination", risk: 8 },
  ],
  beacon: { event_id: "e9", ts: "2026-11-24T10:00:09Z", risk: 8, signals: [sig("l6.input.natural", 6, -0.8)] },
  honeypot_hits: 1,
};

describe("DecisionWhy: M3 phases", () => {
  it("shows the challenge phase with PoW result, elapsed time, puzzle and L6/L7 signals", () => {
    render(<DecisionWhy entry={base} />);
    const chal = within(screen.getByTestId("phase-challenge"));
    expect(chal.getByTestId("pow-result")).toHaveTextContent("Solved");
    expect(chal.getByTestId("pow-result")).toHaveTextContent("Solved implausibly fast");
    expect(chal.getByTestId("pow-ms")).toHaveTextContent("820 ms");
    expect(chal.getByTestId("pow-bits")).toHaveTextContent("n/a");
    expect(chal.getByTestId("puzzle-result")).toHaveTextContent("Not Shown");
    expect(chal.getByText("L6 Behavior")).toBeInTheDocument();
    expect(chal.getByText("L7 Challenge")).toBeInTheDocument();
    expect(chal.getByText("Natural human input")).toBeInTheDocument();
    expect(within(screen.getByTestId("phase-sensor")).getByTestId("kid")).toHaveTextContent("Zk3x9QmPaLw0Vb12cdEfGh");
    expect(screen.getAllByTestId("timeline-item")).toHaveLength(4);
    expect(screen.getByTestId("honeypot-note")).toHaveTextContent("honeypot link was followed");
  });

  it("shows the post-hoc beacon verdict without touching the final verdict", () => {
    render(<DecisionWhy entry={base} />);
    const b = within(screen.getByTestId("phase-beacon"));
    expect(b.getByText("behaviour score 8.0")).toBeInTheDocument();
    expect(b.getByText(/never changes the verdict/)).toBeInTheDocument();
    expect(screen.getByTestId("why-action")).toHaveTextContent("Allowed");
  });

  it("shadow model: 'would have added', not part of the total", () => {
    render(<DecisionWhy entry={base} />);
    expect(screen.getByTestId("ml-model-value")).toHaveTextContent("would have added +0.82");
    expect(screen.getByText(/ran in shadow/)).toBeInTheDocument();
    // total = 1.2 + 0.9 - 1.1 + 0 + 0.7 + 0
    expect(screen.getByText("Total log-odds").nextSibling).toHaveTextContent("+1.70");
  });

  it("applied model adds to the total, and an ml.model signal is not duplicated as a layer", () => {
    render(<DecisionWhy entry={{ ...base, model_applied: true }} />);
    expect(screen.getByTestId("ml-model-value")).toHaveTextContent("+0.82");
    expect(screen.getByText("Total log-odds").nextSibling).toHaveTextContent("+2.52");
    const withSignal = { ...base, model_applied: true, signals: [...base.signals, { id: "ml.model", layer: 0, score: 1, conf: 1, weight: 1, points: 0.82 }] };
    render(<DecisionWhy entry={withSignal} />);
    expect(screen.queryByText("L0 Layer")).not.toBeInTheDocument();
  });

  it("failed PoW and no model/beacon/challenge on an M2 entry", () => {
    const failed = { ...base, challenge_signals: [sig("l7.pow.failed", 7, 3)], signals: [sig("l7.pow.failed", 7, 3)], beacon: null, model_version: "", model_log_odds: 0 };
    const { unmount } = render(<DecisionWhy entry={failed} />);
    expect(screen.getByTestId("pow-result")).toHaveTextContent("Failed");
    expect(screen.queryByTestId("phase-beacon")).not.toBeInTheDocument();
    expect(screen.queryByTestId("ml-model")).not.toBeInTheDocument();
    unmount();
    render(<DecisionWhy entry={{ event_id: "m2", event_type: "decision", ts: base.ts, request_id: "r", link_id: "l", action: "ALLOW", outcome: "destination", risk: 3, category: "", is_human: true, signals: [] }} />);
    expect(screen.queryByTestId("phase-challenge")).not.toBeInTheDocument();
    expect(screen.queryByTestId("phase-beacon")).not.toBeInTheDocument();
  });
});

describe("decision log row", () => {
  it("lists every phase, kid, pow_ms and the model adjustment", () => {
    render(
      <>
        <PhaseChips entry={base} />
        <RowFacts entry={base} />
      </>,
    );
    expect(within(screen.getByTestId("phase-chips")).getAllByRole("listitem").map((l) => l.textContent)).toEqual(["Request", "Sensor", "Challenge", "Beacon"]);
    expect(screen.getByTestId("row-facts")).toHaveTextContent("kid Zk3x9QmP · PoW 820 ms · model +0.82 (shadow)");
  });
  it("renders nothing extra for an M2 entry", () => {
    const m2 = { ...base, kid: "", pow_ms: 0, model_version: "", model_log_odds: 0, phases: undefined };
    render(<RowFacts entry={m2} />);
    expect(screen.queryByTestId("row-facts")).not.toBeInTheDocument();
  });
});

describe("M3 KPIs and conversion view", () => {
  const overview = {
    from: "a",
    to: "b",
    totals: { clicks: 1000, human: 800, bots: 150, challenged: 40, whitelisted: 5, verifiedAgents: 5, unresolved: 3, sensorChecked: 600, challengeServed: 50, challengePassed: 40, challengePassRate: 0.8, honeypotHits: 7, canaryHits: 2, clickQuality: { beacons: 120, mean: 71.2, p50: 74, p90: 92, buckets: [{ from: 0, to: 50, count: 10 }, { from: 50, to: null, count: 110 }] } },
    botsByCategory: {},
    humanRate: 0.8,
  } as unknown as Overview;

  it("shows pass rate, honeypot, canary and click quality", () => {
    render(<M3Kpis overview={overview} />);
    expect(screen.getByTestId("kpi-Challenge pass rate")).toHaveTextContent("80%");
    expect(screen.getByText("40 passed of 50 served")).toBeInTheDocument();
    expect(screen.getByTestId("kpi-Honeypot hits")).toHaveTextContent("7");
    expect(screen.getByTestId("kpi-Canary hits")).toHaveTextContent("2");
    expect(screen.getByTestId("kpi-Click quality")).toHaveTextContent("71");
    expect(screen.getByTestId("click-quality-buckets")).toBeInTheDocument();
  });

  it("hides click quality when it is null and handles a missing pass rate", () => {
    const t = { ...overview.totals, clickQuality: null, challengeServed: 0, challengePassRate: 0 };
    render(<M3Kpis overview={{ ...overview, totals: t } as Overview} />);
    expect(screen.queryByText("Click quality")).not.toBeInTheDocument();
    expect(screen.queryByTestId("click-quality-buckets")).not.toBeInTheDocument();
    expect(screen.getByTestId("kpi-Challenge pass rate")).toHaveTextContent("n/a");
    expect(screen.getByText("no challenge page served")).toBeInTheDocument();
  });

  it("conversions: rate by verdict, per link and the bot conversion list", () => {
    render(
      <ConversionStatsView
        linkName={(id) => (id === "l1" ? "Spring" : id)}
        stats={{
          totals: { clicks: 1000, conversions: 50, value: 1234.5, botConversions: 2 },
          byVerdict: [
            { verdict: "bot", clicks: 200, conversions: 2, conversionRate: 0.01, value: 80 },
            { verdict: "human", clicks: 790, conversions: 48, conversionRate: 0.0608, value: 1154.5 },
          ],
          byLink: [{ linkId: "l1", clicks: 1000, conversions: 50, value: 1234.5, botConversions: 2 }],
          botConversionList: [{ requestId: "req-1", linkId: "l1", conversionId: "order-7", value: 40, currency: "CHF", ts: "2026-11-24T10:00:00Z", source: "pixel" }],
        }}
      />,
    );
    expect(screen.getByTestId("kpi-Bot conversions")).toHaveTextContent("2");
    expect(screen.getByTestId("kpi-Value")).toHaveTextContent("1,234.50");
    const rows = screen.getAllByTestId(/^verdict-/).map((r) => r.getAttribute("data-testid"));
    expect(rows).toEqual(["verdict-human", "verdict-bot"]);
    expect(within(screen.getByTestId("verdict-human")).getByText("6.1%")).toBeInTheDocument();
    expect(screen.getByTestId("bot-conversion")).toHaveTextContent("order-7");
    expect(screen.getAllByRole("cell", { name: "Spring" })).toHaveLength(2);
  });

  it("conversions empty state", () => {
    render(<ConversionStatsView stats={{ totals: { clicks: 0, conversions: 0, value: 0, botConversions: 0 }, byVerdict: [], botConversionList: [] }} />);
    expect(screen.getByText("No data")).toBeInTheDocument();
    expect(screen.getByText("No bot conversions")).toBeInTheDocument();
  });
});
