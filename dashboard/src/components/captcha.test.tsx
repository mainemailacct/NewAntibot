import { render, screen } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { describe, expect, it, vi } from "vitest";
import { CaptchaSettings } from "./CaptchaSettings";
import { ProtectionFields } from "./LinkFormSections";
import { defaultValues } from "@/lib/linkForm";

const none = { provider: "none", siteKey: null, secretSet: false, minScore: 0.5, useForInteractive: true } as const;

describe("CaptchaSettings", () => {
  it("shows the privacy notice and hides the key fields for provider none", () => {
    render(<CaptchaSettings value={none} canEdit onSave={vi.fn()} />);
    expect(screen.getByTestId("captcha-privacy")).toHaveTextContent(/receives the visitor's IP address/);
    expect(screen.queryByLabelText("Site key")).not.toBeInTheDocument();
  });

  it("needs a site key and a secret, sends the secret once and clears it", async () => {
    const user = userEvent.setup();
    const onSave = vi.fn().mockResolvedValue(undefined);
    render(<CaptchaSettings value={none} canEdit onSave={onSave} />);
    await user.selectOptions(screen.getByLabelText("Provider"), "turnstile");
    const save = screen.getByRole("button", { name: "Save CAPTCHA setting" });
    expect(save).toBeDisabled();
    await user.type(screen.getByLabelText("Site key"), "SK");
    expect(save).toBeDisabled();
    const secret = screen.getByLabelText("Secret key");
    expect(secret).toHaveAttribute("type", "password");
    await user.type(secret, "SECRET");
    await user.click(save);
    expect(onSave).toHaveBeenCalledWith({ provider: "turnstile", useForInteractive: true, siteKey: "SK", secret: "SECRET" });
    expect(await screen.findByRole("status")).toHaveTextContent("Saved");
    expect(screen.getByLabelText("Secret key")).toHaveValue("");
  });

  it("with a stored secret the secret may stay empty and is never shown; v3 validates the score", async () => {
    const user = userEvent.setup();
    const onSave = vi.fn().mockResolvedValue(undefined);
    render(<CaptchaSettings value={{ provider: "recaptcha_v3", siteKey: "SK", secretSet: true, minScore: 0.7, useForInteractive: false }} canEdit onSave={onSave} />);
    expect(screen.getByLabelText("Secret key")).toHaveValue("");
    expect(screen.getByLabelText("Minimum score (0 to 1)")).toHaveValue("0.7");
    await user.clear(screen.getByLabelText("Minimum score (0 to 1)"));
    await user.type(screen.getByLabelText("Minimum score (0 to 1)"), "1.5");
    expect(screen.getByRole("button", { name: "Save CAPTCHA setting" })).toBeDisabled();
    await user.clear(screen.getByLabelText("Minimum score (0 to 1)"));
    await user.type(screen.getByLabelText("Minimum score (0 to 1)"), "0.6");
    await user.click(screen.getByRole("button", { name: "Save CAPTCHA setting" }));
    expect(onSave).toHaveBeenCalledWith({ provider: "recaptcha_v3", useForInteractive: false, siteKey: "SK", minScore: 0.6 });
  });

  it("choosing none sends no keys; errors are shown; members are read-only", async () => {
    const user = userEvent.setup();
    const onSave = vi.fn().mockRejectedValue(new Error("boom"));
    const { unmount } = render(<CaptchaSettings value={{ provider: "hcaptcha", siteKey: "S", secretSet: true, minScore: 0.5, useForInteractive: true }} canEdit onSave={onSave} />);
    await user.selectOptions(screen.getByLabelText("Provider"), "none");
    await user.click(screen.getByRole("button", { name: "Save CAPTCHA setting" }));
    expect(onSave).toHaveBeenCalledWith({ provider: "none", useForInteractive: true });
    expect(await screen.findByRole("alert")).toBeInTheDocument();
    unmount();
    render(<CaptchaSettings value={none} canEdit={false} onSave={vi.fn()} />);
    expect(screen.getByLabelText("Provider")).toBeDisabled();
    expect(screen.queryByRole("button", { name: "Save CAPTCHA setting" })).not.toBeInTheDocument();
  });
});

describe("link form External CAPTCHA option", () => {
  it("is disabled with a hint when the org has no provider", () => {
    render(<ProtectionFields values={{ ...defaultValues, challengeType: "pow" }} errors={{}} onChange={vi.fn()} captchaAvailable={false} />);
    expect(screen.getByRole("option", { name: /External CAPTCHA/ })).toBeDisabled();
    expect(screen.getByRole("option", { name: /External CAPTCHA/ })).toHaveTextContent(/set a provider/);
  });

  it("is selectable with a provider, and a selected captcha link without one shows the fallback hint", () => {
    const { rerender } = render(<ProtectionFields values={{ ...defaultValues, challengeType: "pow" }} errors={{}} onChange={vi.fn()} captchaAvailable />);
    expect(screen.getByRole("option", { name: "External CAPTCHA" })).toBeEnabled();
    rerender(<ProtectionFields values={{ ...defaultValues, challengeType: "captcha" }} errors={{}} onChange={vi.fn()} captchaAvailable={false} />);
    expect(screen.getByText(/has no CAPTCHA provider yet/)).toHaveTextContent(/behaves like proof of work/);
  });
});
