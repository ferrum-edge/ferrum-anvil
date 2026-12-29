// Settings → unlock passphrase: a keychain profile is converted, a passphrase
// profile changes its passphrase, and neither is offered before the profile's
// mode is known. Native dialogs acknowledge replacement recovery before
// commit, and a keychain entry the store kept is listed.
import { cleanup, fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import { vi } from "vitest";

const invoke = vi.fn();
vi.mock("@tauri-apps/api/core", () => ({ invoke: (cmd: string, args?: unknown) => invoke(cmd, args) }));
vi.mock("@tauri-apps/api/event", () => ({ listen: vi.fn(async () => () => {}) }));

import { SettingsDialog } from "./Dialogs";
import type { AppSettings } from "./generated/contracts";

const settings = {
  schema_version: 1,
  defaults: {},
  theme: "system",
  history: { enabled: true, keep_response_bodies: false, max_age_days: 30, max_total_bytes: 64 * 1024 * 1024 },
  lock: { idle_minutes: 15, lock_on_os_lock: true },
  redaction_names: [],
  check_for_updates: false,
} as unknown as AppSettings;

type Profile = { profile_id: string; display_name: string; protection: "passphrase" | "os_keychain"; leftover_keychain_entry?: { service: string; account: string } | null };

function backend(overrides: Record<string, (args: unknown) => unknown>) {
  invoke.mockImplementation(async (cmd: string, args?: unknown) => {
    if (overrides[cmd]) return overrides[cmd](args);
    if (cmd === "settings_get") return settings;
    if (cmd === "system_info") return null;
    if (cmd === "login_providers") return [];
    if (cmd === "profiles_list") return [];
    throw new Error(`unexpected command ${cmd}`);
  });
}

const status = (protection: "passphrase" | "os_keychain") => ({ state: "unlocked", profile: "Local", protection, version: "0.1.0" });

afterEach(() => {
  cleanup();
  invoke.mockReset();
});

describe("failures", () => {
  it("opens to say why the settings could not be read", async () => {
    backend({
      settings_get: () => {
        throw "LOCKED";
      },
    });
    render(<SettingsDialog onClose={() => {}} onSaved={() => {}} />);
    expect((await screen.findByRole("alert")).textContent).toBe("The settings could not be read: LOCKED");
  });

  it("says history was not cleared when the backend refuses", async () => {
    backend({
      history_clear: () => {
        throw "storage error";
      },
    });
    render(<SettingsDialog onClose={() => {}} onSaved={() => {}} />);
    fireEvent.click(await screen.findByRole("button", { name: "Clear all history" }));
    expect(await screen.findByText("History was not cleared: storage error")).toBeTruthy();
    expect(screen.queryByText("History cleared.")).toBeNull();
  });
});

describe("history limits", () => {
  const saved = () => invoke.mock.calls.filter(([cmd]) => cmd === "settings_save").map(([, args]) => (args as { settings: AppSettings }).settings);
  const show = async (history: Partial<AppSettings["history"]> = {}) => {
    backend({ settings_save: () => null, settings_get: () => ({ ...settings, history: { ...settings.history, ...history } }) });
    render(<SettingsDialog onClose={() => {}} onSaved={() => {}} />);
    const days = (await screen.findByLabelText("History retention (days)")) as HTMLInputElement;
    const cap = screen.getByLabelText("History size cap (MB)") as HTMLInputElement;
    return { days, cap, save: screen.getByRole("button", { name: "Save" }) as HTMLButtonElement };
  };

  it("does not save an emptied limit as 0, which deletes all history", async () => {
    const { days, save } = await show();
    for (const text of ["", "-1", "1.5", "forever", "4294967296"]) {
      fireEvent.change(days, { target: { value: text } });
      expect(save.disabled).toBe(true);
      expect(screen.getByRole("alert").textContent).toContain("Enter whole numbers for the history retention");
    }
    fireEvent.change(days, { target: { value: "90" } });
    expect(screen.queryByRole("alert")).toBeNull();
    fireEvent.click(save);
    await waitFor(() => expect(saved().map((s) => s.history)).toEqual([{ ...settings.history, max_age_days: 90 }]));
    expect(screen.queryByRole("dialog", { name: "Keep no history" })).toBeNull();
  });

  it.each([
    ["History retention (days)", { max_age_days: 0 }],
    ["History size cap (MB)", { max_total_bytes: 0 }],
  ])("saves 0 for %s only once the deletion is confirmed", async (label, change) => {
    const { save } = await show();
    fireEvent.change(screen.getByLabelText(label), { target: { value: "0" } });
    expect(screen.getByRole("alert").textContent).toContain("deletes all recorded history of every workspace");
    fireEvent.click(save);
    let prompt = await screen.findByRole("dialog", { name: "Keep no history" });
    expect(prompt.textContent).toContain("deletes all recorded history of every workspace");
    fireEvent.click(within(prompt).getByRole("button", { name: "Cancel" }));
    await waitFor(() => expect(document.activeElement).toBe(save));
    expect(saved()).toEqual([]);

    fireEvent.click(save);
    prompt = await screen.findByRole("dialog", { name: "Keep no history" });
    fireEvent.click(within(prompt).getByRole("button", { name: "Save and keep no history" }));
    await waitFor(() => expect(saved().map((s) => s.history)).toEqual([{ ...settings.history, ...change }]));
  });

  it("saves another setting beside any limit already stored", async () => {
    const stored = { max_age_days: 4294967295, max_total_bytes: 300 };
    const { days, cap, save } = await show(stored);
    expect([days.value, cap.value]).toEqual(["4294967295", "1"]);
    fireEvent.change(screen.getByLabelText("Theme"), { target: { value: "dark" } });
    expect(save.disabled).toBe(false);
    fireEvent.click(save);
    await waitFor(() => expect(saved()).toEqual([{ ...settings, theme: "dark", history: { ...settings.history, ...stored } }]));
  });

  it("leaves a stored size cap alone until it is edited", async () => {
    const keeps = () => invoke.mock.calls.filter(([cmd]) => cmd === "settings_save").map(([, args]) => (args as { keepSizeCap: boolean }).keepSizeCap);
    // More than a number holds exactly, and more than the field accepts.
    const { cap, save } = await show({ max_total_bytes: 2 ** 64 });
    expect(cap.value).toBe("17592186044416");
    fireEvent.change(screen.getByLabelText("Theme"), { target: { value: "dark" } });
    expect(save.disabled).toBe(false);
    fireEvent.click(save);
    await waitFor(() => expect(keeps()).toEqual([true]));

    fireEvent.change(cap, { target: { value: "17592186044415" } });
    expect(save.disabled).toBe(true);
    fireEvent.change(cap, { target: { value: "64" } });
    fireEvent.click(save);
    await waitFor(() => expect(keeps()).toEqual([true, false]));
    expect(saved()[1].history.max_total_bytes).toBe(64 * 1024 * 1024);
  });
});

async function fillPassphrase() {
  const field = await screen.findByLabelText("New passphrase");
  fireEvent.change(field, { target: { value: "new passphrase 1" } });
  fireEvent.change(screen.getByLabelText("Repeat passphrase"), { target: { value: "new passphrase 1" } });
  // The passphrase box has its own Save, apart from the dialog's.
  fireEvent.click(within(field.closest("fieldset")!).getByRole("button", { name: "Save" }));
}

describe("unlock passphrase", () => {
  it("offers nothing until the profile's mode is known, then converts a keychain profile", async () => {
    // The reply exists before the component asks: the section mounts after the
    // settings load, and its mount effect may run after the pending button is
    // already on screen, so the test must not depend on when app_status is invoked.
    let resolveStatus: (s: unknown) => void = () => {};
    const statusReply = new Promise((resolve) => (resolveStatus = resolve));
    backend({
      app_status: () => statusReply,
      profile_convert_to_passphrase: () => ({ keychain_entry_removed: true }),
    });
    render(<SettingsDialog onClose={vi.fn()} onSaved={vi.fn()} />);
    const pending = (await screen.findByRole("button", { name: "Unlock passphrase…" })) as HTMLButtonElement;
    expect(pending.disabled).toBe(true);
    expect(screen.queryByRole("button", { name: /Change unlock passphrase/ })).toBeNull();

    resolveStatus(status("os_keychain"));
    fireEvent.click(await screen.findByRole("button", { name: "Require an unlock passphrase…" }));
    await fillPassphrase();
    await waitFor(() => expect(invoke).toHaveBeenCalledWith("profile_convert_to_passphrase", { newPassphrase: "new passphrase 1" }));
    expect(invoke).not.toHaveBeenCalledWith("profile_change_passphrase", expect.anything());
    await screen.findByText("Passphrase set. The OS keychain no longer opens this profile.");
    expect(screen.queryByLabelText("Recovery key")).toBeNull();
  });

  it("offers a retry, never a passphrase change, when the mode cannot be read", async () => {
    let calls = 0;
    backend({
      app_status: () => {
        calls += 1;
        if (calls === 1) throw "backend unavailable";
        return status("os_keychain");
      },
    });
    render(<SettingsDialog onClose={vi.fn()} onSaved={vi.fn()} />);
    await screen.findByText(/Could not read how this profile is protected: backend unavailable/);
    expect((screen.getByRole("button", { name: "Unlock passphrase…" }) as HTMLButtonElement).disabled).toBe(true);
    expect(screen.queryByRole("button", { name: /Change unlock passphrase/ })).toBeNull();

    fireEvent.click(screen.getByRole("button", { name: "Retry" }));
    expect(await screen.findByRole("button", { name: "Require an unlock passphrase…" })).toBeTruthy();
    expect(screen.queryByText(/Could not read how this profile is protected/)).toBeNull();
  });

  it("changes the passphrase of a passphrase profile", async () => {
    backend({ app_status: () => status("passphrase"), profile_change_passphrase: () => null });
    render(<SettingsDialog onClose={vi.fn()} onSaved={vi.fn()} />);
    fireEvent.click(await screen.findByRole("button", { name: "Change unlock passphrase…" }));
    await fillPassphrase();
    await screen.findByText("Encryption key rotated. Reopen with the new passphrase or the replacement recovery key saved in the native dialog.");
    expect(invoke).toHaveBeenCalledWith("profile_change_passphrase", { newPassphrase: "new passphrase 1" });
    expect(invoke).not.toHaveBeenCalledWith("profile_convert_to_passphrase", expect.anything());
  });

  it("reports native refusal without presenting an unsaved replacement", async () => {
    backend({ app_status: () => status("os_keychain"), profile_convert_to_passphrase: () => { throw "NOT_CONFIRMED"; } });
    render(<SettingsDialog onClose={vi.fn()} onSaved={vi.fn()} />);
    fireEvent.click(await screen.findByRole("button", { name: "Require an unlock passphrase…" }));
    await fillPassphrase();
    await screen.findByText(/NOT_CONFIRMED|not confirmed|declined/i);
    expect(screen.queryByLabelText("Recovery key")).toBeNull();
  });

  it("lists a keychain entry the credential store kept", async () => {
    const converted: Profile = { profile_id: "k1", display_name: "Local", protection: "passphrase" };
    let profiles: Profile[] = [converted];
    backend({
      app_status: () => status("os_keychain"),
      profiles_list: () => profiles,
      profile_convert_to_passphrase: () => {
        profiles = [{ ...converted, leftover_keychain_entry: { service: "com.ferrumedge.anvil", account: "profile-k1" } }];
        return { keychain_entry_removed: false };
      },
    });
    render(<SettingsDialog onClose={vi.fn()} onSaved={vi.fn()} />);
    fireEvent.click(await screen.findByRole("button", { name: "Require an unlock passphrase…" }));
    expect(screen.queryByText(/is still waiting to be removed/)).toBeNull();
    await fillPassphrase();
    await screen.findByText(/its old entry could not be removed yet and removal is retried at each unlock/);
    const note = await screen.findByText(/The old OS keychain entry of “Local” is still waiting to be removed/);
    expect(note.textContent).toMatch(/profile-k1/);
    expect(note.textContent).toMatch(/com\.ferrumedge\.anvil/);
  });

  it("shows a pending removal when Settings opens", async () => {
    backend({
      app_status: () => status("passphrase"),
      profiles_list: () => [{ profile_id: "k1", display_name: "Local", protection: "passphrase", leftover_keychain_entry: { service: "com.ferrumedge.anvil", account: "profile-k1" } }],
    });
    render(<SettingsDialog onClose={vi.fn()} onSaved={vi.fn()} />);
    const note = await screen.findByText(/The old OS keychain entry of “Local” is still waiting to be removed/);
    expect(note.textContent).toMatch(/retries removing it at each unlock until it is gone/);
  });
});

describe("storage", () => {
  it("reads nothing until asked, removes damaged revisions through the backend, and keeps one a newer Anvil may have written", async () => {
    let revisions = [
      { id: "rev-1", updated_at: 0, cause: "damaged" },
      { id: "rev-2", updated_at: 0, cause: "damaged" },
      { id: "rev-3", updated_at: 0, cause: "unknown_format" },
    ];
    let confirmed = false;
    backend({
      app_status: () => status("passphrase"),
      storage_cleanup_last: () => ({
        ran_at: "2026-01-01T00:00:00Z",
        result: { orphaned_revisions: 0, released_attachments: 0, undecodable: revisions.map((r) => ({ kind: "revision", id: r.id })) },
      }),
      storage_undecodable_revisions: () => revisions,
      storage_revisions_remove: (args) => {
        // The backend asks in its own native dialog; declined the first time.
        if (!confirmed) {
          confirmed = true;
          throw "NOT_CONFIRMED";
        }
        const ids = (args as { revisionIds: string[] }).revisionIds;
        revisions = revisions.filter((r) => !ids.includes(r.id));
        return { removed: ids, checkpoint: "before-removing-revisions.db" };
      },
    });
    render(<SettingsDialog onClose={vi.fn()} onSaved={vi.fn()} />);
    const check = await screen.findByRole("button", { name: "Check storage" });
    // Finding them decrypts every revision: not each time Settings opens.
    expect(invoke).not.toHaveBeenCalledWith("storage_undecodable_revisions", undefined);
    fireEvent.click(check);
    expect(await screen.findByText(/3 stored revision\(s\) do not decode/)).toBeTruthy();
    // One a newer Anvil may have written offers no removal.
    expect(screen.queryByRole("button", { name: "Remove revision rev-3" })).toBeNull();
    expect(screen.getByText(/written by a newer Anvil, or in a format this version cannot read: kept/)).toBeTruthy();

    fireEvent.click(screen.getByRole("button", { name: "Remove revision rev-1" }));
    await waitFor(() => expect(invoke).toHaveBeenCalledWith("storage_revisions_remove", { revisionIds: ["rev-1"] }));
    expect(await screen.findByText("Not done: it was not confirmed in the system dialog.")).toBeTruthy();

    fireEvent.click(screen.getByRole("button", { name: "Remove all 2 damaged…" }));
    await waitFor(() => expect(invoke).toHaveBeenCalledWith("storage_revisions_remove", { revisionIds: ["rev-1", "rev-2"] }));
    expect(await screen.findByText("Removed 2 damaged revision(s). The checkpoint before-removing-revisions.db keeps them.")).toBeTruthy();
    expect(screen.queryByRole("button", { name: /Remove revision/ })).toBeNull();
    expect(screen.getByText(/1 stored revision\(s\) do not decode/)).toBeTruthy();
  });
});

describe("sign-in providers", () => {
  const unavailable = (id: string, display_name: string) => ({
    id,
    display_name,
    availability: { status: "unavailable", reason: "requires registered OAuth client id / redirect URI / broker (owner action)" },
    native_flow: `${display_name} flow`,
    owner_actions: [`Register a ${display_name} app (owner step).`],
    needs_broker: true,
    test_only: false,
  });

  it("shows no providers section when the build has no available provider", async () => {
    backend({ login_providers: () => [unavailable("google", "Google"), unavailable("github", "GitHub"), unavailable("facebook", "Facebook")] });
    render(<SettingsDialog onClose={vi.fn()} onSaved={vi.fn()} />);
    expect(await screen.findByRole("heading", { name: "Privacy" })).toBeTruthy();
    await waitFor(() => expect(invoke).toHaveBeenCalledWith("login_providers", undefined));
    // Let the reply render before checking that nothing did.
    await new Promise((r) => setTimeout(r, 0));
    expect(screen.queryByText("Sign-in providers (optional, identity only)")).toBeNull();
    for (const text of ["Google", "GitHub", "Facebook", "unavailable", /owner step/]) expect(screen.queryByText(text)).toBeNull();
  });

  it("lists only the providers the build can use, without owner setup steps", async () => {
    backend({
      login_providers: () => [
        unavailable("google", "Google"),
        { id: "mock", display_name: "Mock", availability: { status: "available" }, native_flow: "Loopback PKCE", owner_actions: [], needs_broker: false, test_only: true },
      ],
    });
    render(<SettingsDialog onClose={vi.fn()} onSaved={vi.fn()} />);
    expect(await screen.findByText("Sign-in providers (optional, identity only)")).toBeTruthy();
    expect(screen.getByText("Mock")).toBeTruthy();
    expect(screen.getByText("available (test build)")).toBeTruthy();
    expect(screen.getByText("Loopback PKCE")).toBeTruthy();
    expect(screen.queryByText("Google")).toBeNull();
    expect(screen.queryByText(/owner step/)).toBeNull();
  });
});
