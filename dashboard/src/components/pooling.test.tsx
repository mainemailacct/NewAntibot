import { render, screen, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { beforeAll, describe, expect, it, vi } from "vitest";
import { PoolingSettings } from "./PoolingSettings";

// jsdom has no modal <dialog> support.
beforeAll(() => {
  const proto = HTMLDialogElement.prototype;
  proto.showModal = function (this: HTMLDialogElement) {
    this.setAttribute("open", "");
  };
  proto.close = function (this: HTMLDialogElement) {
    this.removeAttribute("open");
  };
});

describe("PoolingSettings", () => {
  it("shows the privacy explanation and the three modes with the current one selected", () => {
    render(<PoolingSettings value="consume" canEdit onSave={vi.fn()} />);
    expect(screen.getByTestId("pooling-privacy")).toHaveTextContent(/No raw IP addresses, no IP hashes, no device hashes/);
    expect(screen.getByRole("radio", { name: /Use the pool only/ })).toBeChecked();
    expect(screen.getByRole("radio", { name: /Use the pool and contribute/ })).not.toBeChecked();
    expect(screen.getByRole("radio", { name: /^Off/ })).toBeInTheDocument();
    expect(screen.getByRole("button", { name: "Save pooling setting" })).toBeDisabled();
  });

  it("contribute needs an explicit confirmation; cancel saves nothing", async () => {
    const user = userEvent.setup();
    const onSave = vi.fn().mockResolvedValue(undefined);
    render(<PoolingSettings value="consume" canEdit onSave={onSave} />);
    await user.click(screen.getByRole("radio", { name: /Use the pool and contribute/ }));
    await user.click(screen.getByRole("button", { name: "Save pooling setting" }));
    const dlg = await screen.findByRole("dialog", { name: "Contribute to the pool?" });
    expect(within(dlg).getByTestId("pooling-privacy")).toBeInTheDocument();
    expect(onSave).not.toHaveBeenCalled();
    await user.click(within(dlg).getByRole("button", { name: "Cancel" }));
    expect(onSave).not.toHaveBeenCalled();
    await user.click(screen.getByRole("button", { name: "Save pooling setting" }));
    await user.click(within(await screen.findByRole("dialog")).getByRole("button", { name: "Yes, contribute" }));
    expect(onSave).toHaveBeenCalledWith("contribute");
    expect(await screen.findByRole("status")).toHaveTextContent("Saved");
  });

  it("off and consume save without a confirmation; errors are shown", async () => {
    const user = userEvent.setup();
    const onSave = vi.fn().mockRejectedValue(new Error("boom"));
    render(<PoolingSettings value="contribute" canEdit onSave={onSave} />);
    await user.click(screen.getByRole("radio", { name: /^Off/ }));
    await user.click(screen.getByRole("button", { name: "Save pooling setting" }));
    expect(onSave).toHaveBeenCalledWith("off");
    expect(await screen.findByRole("alert")).toHaveTextContent(/Something went wrong/);
  });

  it("is read-only for members", () => {
    render(<PoolingSettings value="consume" canEdit={false} onSave={vi.fn()} />);
    expect(screen.getByRole("radio", { name: /Use the pool and contribute/ })).toBeDisabled();
    expect(screen.queryByRole("button", { name: "Save pooling setting" })).not.toBeInTheDocument();
    expect(screen.getByText(/Only owners and admins/)).toBeInTheDocument();
  });
});
