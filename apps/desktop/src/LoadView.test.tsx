// Renderer tests for per-protocol load (LOAD-013): the plan editor names the
// load unit or shows the typed refusal (and then cannot start a run), and
// reports show protocol denominators with honest wording — sent and received
// datagrams stay separate, a round trip exists only when defined, and a
// distribution without samples shows "—", never 0 µs. The view keeps its
// editor, confirmation and unsaved drafts to the workspace that owns them: a
// switch never shows, saves or starts the previous workspace's plan, a live
// run keeps its Stop control, and switching back restores the unsaved draft.
// A new plan cannot be discarded while its save is on its way, and one
// discarded as its save lands is not reopened. A linked dataset shows the hosts
// of the plan's requests beside Choose new location…. jsdom only.
import { act, cleanup, fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import { useState } from "react";
import { vi } from "vitest";

const invoke = vi.fn();
vi.mock("@tauri-apps/api/core", () => ({ invoke: (cmd: string, args?: unknown) => invoke(cmd, args) }));
vi.mock("@tauri-apps/api/event", () => ({ listen: vi.fn(async () => () => {}) }));

import { listen } from "@tauri-apps/api/event";
import type { JmxExportOutcome, LoadPlanCheck, LoadPreflight } from "./api";
import type { Dataset, LatencySummary, LoadPlan, LoadReport, ProtocolLoadMetrics, RequestCounts, UnitSemantics } from "./generated/contracts";
import { JmeterExportDialog, JtlImportDialog, LoadView, PlanEditor, ProtocolCards, ProtocolPanel, ReportView, UnitBox, freshJtlName, jmeterCommand, quotePowerShell } from "./LoadView";

const notify = vi.fn();

afterEach(() => {
  cleanup();
  invoke.mockReset();
  notify.mockReset();
});

const none: LatencySummary = { count: 0, min_us: 0, max_us: 0, mean_us: 0, p50_us: 0, p90_us: 0, p95_us: 0, p99_us: 0 };
const some: LatencySummary = { count: 6, min_us: 800, max_us: 4_000, mean_us: 1_200, p50_us: 1_000, p90_us: 2_000, p95_us: 3_000, p99_us: 4_000 };

function sem(one: string, many: string): UnitSemantics {
  return {
    unit_singular: one,
    unit_plural: many,
    completed_means: `a ${one} ran to its end`,
    success_means: "completed and assertions passed",
    latency_means: "time to first response",
    connection_mode_means: `Each ${one} uses its own socket.`,
  };
}

function udp(silent: boolean): ProtocolLoadMetrics {
  return {
    version: 1,
    unit: "udp_exchange",
    semantics: sem("exchange", "exchanges"),
    datagram: {
      datagrams_sent: 24,
      datagrams_received: silent ? 0 : 12,
      exchanges_with_response: silent ? 0 : 6,
      exchanges_silent: silent ? 6 : 0,
      repeated_payloads: 0,
      echoed_payloads: silent ? 0 : 12,
      icmp_unreachable_exchanges: 0,
      time_to_first_datagram: silent ? none : some,
    },
  };
}

const units = (patch: Partial<RequestCounts> = {}): RequestCounts => ({
  started: 6,
  completed: 6,
  transport_failures: 0,
  timeouts: 0,
  canceled: 0,
  in_flight_at_end: 0,
  application_failures: 0,
  assertion_failures: 0,
  connections_opened: 6,
  connections_reused: 0,
  ...patch,
});

describe("UnitBox", () => {
  it("names the load unit and its definitions", () => {
    const check: LoadPlanCheck = { unit: "websocket_session", unit_label: "WebSocket sessions", semantics: sem("session", "sessions"), protocols: [] };
    render(<UnitBox check={check} />);
    const box = screen.getByTestId("load-unit");
    expect(box.textContent).toContain("Load unit: WebSocket sessions");
    expect(box.textContent).toContain("every count, rate and latency is per session");
    expect(within(box).getByText(/Completed: a session ran to its end/)).toBeTruthy();
  });

  it("shows a typed refusal as an alert", () => {
    const check: LoadPlanCheck = {
      refusal: { code: "mixed_unit_kinds", message: "a load plan measures one kind of unit" },
      protocols: [],
    };
    render(<UnitBox check={check} />);
    const alert = screen.getByRole("alert");
    expect(alert.textContent).toContain("Not supported for load");
    expect(alert.textContent).toContain("mixed_unit_kinds");
  });
});

describe("ProtocolPanel", () => {
  it("keeps sent and received datagrams separate and labels the ratio as an observation", () => {
    render(<ProtocolPanel p={udp(false)} requests={units()} />);
    const t = screen.getByTestId("datagram-summary").textContent ?? "";
    expect(t).toContain("Datagrams sent24");
    expect(t).toContain("Datagrams received12");
    expect(t).toContain("Received per sent (observed ratio, not a delivery rate)0.500");
    expect(screen.getByText(/nothing here claims delivery or loss/)).toBeTruthy();
    expect(screen.queryByText(/delivered/i)).toBeNull();
  });

  it("shows no latency for silent exchanges (— rather than 0 µs)", () => {
    render(<ProtocolPanel p={udp(true)} requests={units()} />);
    expect(screen.getByTestId("datagram-summary").textContent).toContain("Exchanges with no response observed6");
    const row = screen.getByText("Time to first response").closest("tr")!;
    expect(row.textContent).toContain("—");
    expect(row.textContent).not.toContain("0 µs");
  });

  it("claims no WebSocket round trip unless the request defines one", () => {
    const p: ProtocolLoadMetrics = {
      version: 1,
      unit: "websocket_session",
      semantics: sem("session", "sessions"),
      websocket: {
        opened: 4,
        handshake_rejected: 1,
        not_opened: 1,
        closed_cleanly: 4,
        messages_sent: 4,
        messages_received: 4,
        rtt_defined: false,
        rtt_pairs: 0,
        rtt: none,
        rtt_unpaired_sessions: 0,
        close_codes: [{ closed_by: "client", code: 1000, count: 4 }],
      },
    };
    render(<ProtocolPanel p={p} requests={units()} />);
    expect(screen.getByTestId("ws-no-rtt").textContent).toContain("not defined");
    const t = screen.getByTestId("ws-summary").textContent ?? "";
    expect(t).toContain("Handshake rejected (server answered another status)1");
    expect(t).toContain("Closed by client (stop condition or close), code 10004");
    expect(screen.queryByText(/Round trip \(/)).toBeNull();
  });

  it("names gRPC status codes and keeps a missing status apart from codes", () => {
    const p: ProtocolLoadMetrics = {
      version: 1,
      unit: "grpc_call",
      semantics: sem("call", "calls"),
      grpc: { status_codes: [[0, 15], [5, 5], [7, 5], [-1, 2]], ok: 15, non_ok: 12, missing_status: 5, protocol_fallback_attempts: 0 },
    };
    render(<ProtocolPanel p={p} requests={units({ started: 32, completed: 27, transport_failures: 5, application_failures: 12 })} />);
    const codes = screen.getByTestId("grpc-codes").textContent ?? "";
    expect(codes).toContain("7 PERMISSION_DENIED5");
    expect(codes).toContain("0 OK15");
    expect(codes).toContain("-1 invalid: any code outside 0–162");
    expect(screen.getByTestId("grpc-summary").textContent).toContain("Response without a terminal status (incomplete, never success)5");
  });

  it("shows messages sent for client and bidirectional gRPC streams only", () => {
    const p: ProtocolLoadMetrics = {
      version: 1,
      unit: "grpc_bidi_stream",
      semantics: sem("stream", "streams"),
      grpc: { status_codes: [[0, 10]], ok: 10, non_ok: 0, missing_status: 0, protocol_fallback_attempts: 0 },
      stream: { opened: 10, messages_sent: 30, messages_received: 30, with_messages: 10, time_to_first_message: some },
    };
    render(<ProtocolPanel p={p} requests={units({ started: 10, completed: 10 })} />);
    expect(screen.getByTestId("protocol-panel").textContent).toContain("Messages sent (scripted, before the half-close)30");
    cleanup();
    render(<ProtocolPanel p={{ ...p, unit: "grpc_stream", stream: { ...p.stream!, messages_sent: null } }} requests={units({ started: 10, completed: 10 })} />);
    expect(screen.getByTestId("protocol-panel").textContent).not.toContain("Messages sent");
  });

  it("counts one tunnel per exchange and keeps refusals as the proxy's answer", () => {
    const p = udp(false);
    p.datagram!.tunnels = { kind: "connect_udp", attempted: 9, established: 6, refused: 2, failed: 0, timed_out: 0, canceled: 1, setup: some };
    render(<ProtocolPanel p={p} requests={units({ started: 9, completed: 6, transport_failures: 2, canceled: 1 })} />);
    const t = screen.getByTestId("datagram-summary").textContent ?? "";
    expect(t).toContain("MASQUE (CONNECT-UDP) tunnels attempted (one per exchange)9");
    expect(t).toContain("Established / refused by the proxy / failed / timed out / canceled6 / 2 / 0 / 0 / 1");
    expect(screen.getByText(/Tunnel setup \(established\)/)).toBeTruthy();
    expect(screen.getByText(/a refused tunnel is the proxy's answer, not a claim about the target/)).toBeTruthy();
    cleanup();
    render(<ProtocolCards p={p} />);
    expect(screen.getByTestId("protocol-cards").textContent).toContain("2 refused by the proxy");
    cleanup();
    // Tunnels canceled when the run stopped are counted, and are not failures.
    const stopped = udp(false);
    stopped.datagram!.tunnels = { kind: "hbone", attempted: 5, established: 3, refused: 0, failed: 0, timed_out: 0, canceled: 2, setup: some };
    render(<ProtocolCards p={stopped} />);
    const cards = screen.getByTestId("protocol-cards");
    expect(cards.textContent).toContain("2 canceled when the run stopped");
    expect(cards.querySelector(".bad")).toBeNull();
  });

  it("live cards call received datagrams a separate count, not deliveries", () => {
    render(<ProtocolCards p={udp(false)} />);
    expect(screen.getByTestId("protocol-cards").textContent).toContain("a separate count, not deliveries");
  });
});

function plan(): LoadPlan {
  return {
    id: "plan-1",
    workspace_id: "ws-1",
    name: "Sockets",
    workload: { model: "iterations", iterations: 10, concurrency: 2 },
    chain: ["req-ws", "req-http"],
    mix: [],
    connection_mode: "persistent",
    warmup_secs: 0,
    seed: 1,
    trusted: true,
    created_at: "2026-09-26T00:00:00Z",
    updated_at: "2026-09-26T00:00:00Z",
  };
}

const editorProps = {
  workspaceId: "ws-1",
  requests: [
    { id: "req-ws", label: "Socket", method: "GET" },
    { id: "req-http", label: "Echo", method: "GET" },
  ],
  environments: [],
  datasets: [],
  onDatasetsChanged: () => {},
  onSaved: () => {},
  onDeleted: () => {},
  onStarted: () => {},
};

describe("PlanEditor", () => {
  it("disables Run and shows the refusal for a mixed-protocol plan", async () => {
    invoke.mockImplementation(async (cmd: string) => {
      if (cmd === "load_plan_check")
        return {
          refusal: { code: "mixed_unit_kinds", message: "this one mixes WebSocket sessions with HTTP requests" },
          protocols: [
            ["req-ws", "web_socket"],
            ["req-http", "http"],
          ],
        } satisfies LoadPlanCheck;
      throw new Error(`unexpected ${cmd}`);
    });
    render(<PlanEditor plan={plan()} {...editorProps} />);
    const alert = await screen.findByRole("alert");
    expect(alert.textContent).toContain("mixes WebSocket sessions with HTTP requests");
    expect((screen.getByRole("button", { name: "Run…" }) as HTMLButtonElement).disabled).toBe(true);
    expect(screen.getByText("WebSocket")).toBeTruthy();
    expect(screen.getByText("HTTP")).toBeTruthy();
  });

  it("names the unit for a single-protocol plan and keeps Run enabled", async () => {
    invoke.mockImplementation(async (cmd: string, args?: unknown) => {
      if (cmd === "load_plan_check") {
        const chain = (args as { plan: LoadPlan }).plan.chain ?? [];
        return { unit: "websocket_session", unit_label: "WebSocket sessions", semantics: sem("session", "sessions"), protocols: chain.map((id) => [id, "web_socket"]) } satisfies LoadPlanCheck;
      }
      throw new Error(`unexpected ${cmd}`);
    });
    const p = { ...plan(), chain: ["req-ws"] };
    render(<PlanEditor plan={p} {...editorProps} />);
    expect((await screen.findByTestId("load-unit")).textContent).toContain("Load unit: WebSocket sessions");
    expect((screen.getByRole("button", { name: "Run…" }) as HTMLButtonElement).disabled).toBe(false);
    // Removing the request clears the unit (nothing to measure).
    fireEvent.click(screen.getByRole("button", { name: "Remove" }));
    await waitFor(() => expect(screen.queryByTestId("load-unit")).toBeNull());
  });

  it("labels a mix without searching the requests for every step on each edit", async () => {
    invoke.mockImplementation(async (cmd: string) => {
      if (cmd === "load_plan_check") return { protocols: [["req-49", "grpc"]] } satisfies LoadPlanCheck;
      throw new Error(`unexpected ${cmd}`);
    });
    let reads = 0;
    const requests = Array.from({ length: 50 }, (_, i) => ({
      get id() {
        reads += 1;
        return `req-${i}`;
      },
      label: `Request ${i}`,
      method: "GET",
    }));
    const mix = [...Array.from({ length: 30 }, () => "req-49"), "gone"].map((request_id) => ({ request_id, weight: 1 }));
    render(<PlanEditor plan={{ ...plan(), chain: [], mix }} {...editorProps} requests={requests} />);
    await waitFor(() => expect(screen.getAllByText("gRPC")).toHaveLength(30));

    reads = 0;
    fireEvent.change(screen.getAllByLabelText("Weight")[0], { target: { value: "5" } });
    // Only the request picker reads the ids; one search per step would read 1500 more.
    expect(reads).toBeLessThan(requests.length * 5);
    const names = [...document.querySelectorAll(".step-row .step-name")].map((x) => x.textContent);
    expect(names).toEqual([...Array.from({ length: 30 }, () => "Request 49"), "(missing request)"]);
    expect((screen.getAllByLabelText("Weight")[0] as HTMLInputElement).value).toBe("5");
  });

  it("refuses to save, run or delete a plan of another workspace", async () => {
    invoke.mockImplementation(async (cmd: string) => {
      throw new Error(`unexpected ${cmd}`);
    });
    render(<PlanEditor plan={{ ...plan(), chain: [] }} {...editorProps} workspaceId="ws-2" />);
    for (const name of ["Save", "Run…", "Delete plan"]) {
      const b = screen.getByRole("button", { name }) as HTMLButtonElement;
      expect(b.disabled).toBe(true);
      fireEvent.click(b);
    }
    await act(async () => {});
    expect(invoke).not.toHaveBeenCalled();
  });
});

// ------------------------------------------------------------ workspace scoping

function sampleReport(): LoadReport {
  return {
    run_id: "run-1",
    schema_version: 1,
    engine: "anvil-native",
    engine_version: "x",
    plan: plan(),
    request_revisions: [],
    started_at: "2026-09-26T00:00:00Z",
    finished_at: "2026-09-26T00:00:05Z",
    completion: "completed",
    partial: false,
    warmup_included_in_metrics: false,
    destination_summary: ["udp://127.0.0.1:9"],
    counts: { scheduled: 6, started: 6, dropped: 0, completed: 6, transport_failures: 0, application_failures: 0, assertion_failures: 0, timeouts: 0, canceled: 0, in_flight_at_end: 0 },
    achieved_rate_per_sec: 1.2,
    latency_success: none,
    latency_failure: none,
    histogram_success_b64: "",
    status_distribution: [],
    failure_categories: [],
    timeline: [],
    bytes_sent: 10,
    bytes_received: 0,
    generator: { peak_cpu_percent: null, peak_rss_bytes: null, max_schedule_lag_us: 0, p99_schedule_lag_us: 0, target_not_achieved: false, notes: [] },
    notes: [],
    requests: units(),
    protocol_metrics: udp(true),
  } as unknown as LoadReport;
}

function deferred<T>() {
  let resolve!: (v: T) => void;
  const promise = new Promise<T>((res) => {
    resolve = res;
  });
  return { promise, resolve };
}

const loadPlan = (id: string, ws: string, name: string): LoadPlan => ({ ...plan(), id, workspace_id: ws, name, chain: [] });

const preflight: LoadPreflight = {
  destinations: ["http://a.test"],
  workload: "10 iterations",
  max_duration_secs: 0,
  peak_target: 2,
  dataset_rows: null,
  trusted: true,
  warnings: [],
  unit: "http_request",
  unit_label: "HTTP requests",
  semantics: sem("request", "requests"),
};

let plans: Record<string, LoadPlan[] | Promise<LoadPlan[]>>;

function backend(overrides: Record<string, (args: Record<string, unknown>) => unknown> = {}) {
  plans = { A: [loadPlan("pa", "A", "Plan A")], B: [] };
  invoke.mockImplementation(async (cmd: string, args: Record<string, unknown> = {}) => {
    if (overrides[cmd]) return overrides[cmd](args);
    switch (cmd) {
      case "load_plans":
        return plans[args.workspaceId as string] ?? [];
      case "load_reports":
      case "datasets_list":
        return [];
      default:
        throw new Error(`unexpected command ${cmd}`);
    }
  });
}

/** A save that stores the plan in its workspace's list, as the backend does. */
const saveInto = (a: Record<string, unknown>) => {
  const p = a.plan as LoadPlan;
  const own = plans[p.workspace_id] as LoadPlan[];
  plans[p.workspace_id] = [...own.filter((x) => x.id !== p.id), p];
  return p;
};

const calls = (cmd: string) => invoke.mock.calls.filter((c) => c[0] === cmd).map((c) => c[1] as Record<string, unknown>);
const button = (name: string) => screen.getByRole("button", { name }) as HTMLButtonElement;
const planName = () => screen.getByLabelText("Plan name") as HTMLInputElement;
const sidebar = () => screen.getByRole("complementary", { name: "Load plans and reports" });
const view = (ws: string) => <LoadView workspaceId={ws} tree={[]} environments={[]} notify={notify} />;

/** Waits until workspace `ws`'s lists were requested and answered. */
async function listed(ws: string) {
  await waitFor(() => expect(calls("load_plans").some((c) => c.workspaceId === ws)).toBe(true));
  await act(async () => {});
}

describe("LoadView workspace switch", () => {
  it("clears discarded plan ids when switching workspaces", async () => {
    const save = deferred<void>();
    const uuid = vi.spyOn(crypto, "randomUUID").mockReturnValue("00000000-0000-4000-8000-000000000001");
    let reportPresent = true;
    backend({
      load_plan_save: async (a) => {
        await save.promise;
        return saveInto(a);
      },
      load_reports: (a) =>
        a.workspaceId === "B" && reportPresent
          ? [
              {
                run_id: "run-b",
                plan_id: "pb",
                plan_name: "Report B",
                started_at: "2026-09-26T00:00:00Z",
                completion: "completed",
                partial: false,
                achieved_rate_per_sec: 1,
                started: 1,
                failures: 0,
                p95_us: null,
                unit: "http_request",
              },
            ]
          : [],
      load_report: () => sampleReport(),
      load_report_delete: () => {
        reportPresent = false;
      },
    });
    try {
      // A new plan discarded in A: its id is marked discarded.
      const r = render(view("A"));
      await screen.findByText("Plan A");
      fireEvent.click(button("New"));
      fireEvent.change(planName(), { target: { value: "Draft A" } });
      fireEvent.click(button("Discard"));

      // In B a new plan gets the same id, and is saved.
      plans.B = [loadPlan("pb", "B", "Plan B")];
      r.rerender(view("B"));
      await screen.findByText("Plan B");
      fireEvent.click(button("New"));
      fireEvent.change(planName(), { target: { value: "Draft B" } });
      fireEvent.click(button("Save"));
      await waitFor(() => expect(calls("load_plan_save")).toHaveLength(1));
      expect((calls("load_plan_save")[0].plan as LoadPlan).id).toBe("00000000-0000-4000-8000-000000000001");

      // Nothing is selected when the save lands, so only the discarded set decides.
      fireEvent.click(await screen.findByText("Report B"));
      fireEvent.click(await screen.findByRole("button", { name: "Delete" }));
      await waitFor(() => expect(calls("load_report_delete")).toHaveLength(1));
      await screen.findByText("Test under load with the same requests you send by hand.");
      expect(screen.queryByText("Report B")).toBeNull();
      expect(screen.queryByLabelText("Plan name")).toBeNull();

      // Not discarded in B: the saved plan is selected.
      await act(async () => save.resolve());
      await waitFor(() => expect(planName().value).toBe("Draft B"));
      expect(screen.queryByText("unsaved")).toBeNull();
    } finally {
      uuid.mockRestore();
    }
  });

  it("drops A's plan editor on a switch to an empty B, and saves nothing into A from B", async () => {
    backend({ load_plan_save: saveInto });
    const r = render(view("A"));
    fireEvent.click(await screen.findByText("Plan A"));
    expect(planName().value).toBe("Plan A");

    r.rerender(view("B"));
    await listed("B");
    expect(screen.getByText("No plans yet.")).toBeTruthy();
    expect(screen.queryByLabelText("Plan name")).toBeNull();
    expect(screen.queryByRole("button", { name: "Save" })).toBeNull();
    expect(screen.queryByRole("button", { name: "Run…" })).toBeNull();

    // A plan made in B is saved into B.
    fireEvent.click(button("New load plan"));
    fireEvent.click(button("Save"));
    await waitFor(() => expect(calls("load_plan_save")).toHaveLength(1));
    expect(calls("load_plan_save").map((c) => (c.plan as LoadPlan).workspace_id)).toEqual(["B"]);
  });

  it("keeps A's unsaved edit out of B and restores it on the way back to A", async () => {
    backend({ load_plan_save: saveInto });
    plans.B = [loadPlan("pb", "B", "Plan B")];
    const r = render(view("A"));
    fireEvent.click(await screen.findByText("Plan A"));
    fireEvent.change(planName(), { target: { value: "Edited A" } });
    expect(screen.getAllByText("unsaved")).toHaveLength(2);
    // The row names the edit, as the editor does.
    expect(screen.getByText("Edited A")).toBeTruthy();
    expect(screen.queryByText("Plan A")).toBeNull();

    r.rerender(view("B"));
    await screen.findByText("Plan B");
    expect(screen.queryByText("unsaved")).toBeNull();
    expect(screen.queryByLabelText("Plan name")).toBeNull();
    fireEvent.click(screen.getByText("Plan B"));
    expect(planName().value).toBe("Plan B");
    expect(screen.queryByText("unsaved")).toBeNull();

    r.rerender(view("A"));
    await screen.findByText("Edited A");
    expect(screen.queryByLabelText("Plan name")).toBeNull();
    expect(screen.getAllByText("unsaved")).toHaveLength(1);
    fireEvent.click(screen.getByText("Edited A"));
    expect(planName().value).toBe("Edited A");
    expect(screen.getAllByText("unsaved")).toHaveLength(2);
    expect(calls("load_plan_save")).toHaveLength(0);

    fireEvent.click(button("Save"));
    await waitFor(() => expect(screen.queryByText("unsaved")).toBeNull());
    expect(calls("load_plan_save").map((c) => c.plan as LoadPlan)).toMatchObject([{ id: "pa", workspace_id: "A", name: "Edited A" }]);
    expect(planName().value).toBe("Edited A");
  });

  it("keeps an unsaved new plan in its own workspace", async () => {
    backend();
    const r = render(view("A"));
    await screen.findByText("Plan A");
    fireEvent.click(button("New"));
    fireEvent.change(planName(), { target: { value: "Draft A" } });
    expect(screen.getByText("Draft A")).toBeTruthy();

    r.rerender(view("B"));
    await listed("B");
    expect(screen.getByText("No plans yet.")).toBeTruthy();
    expect(screen.queryByText("Draft A")).toBeNull();
    expect(screen.queryByLabelText("Plan name")).toBeNull();

    r.rerender(view("A"));
    fireEvent.click(await screen.findByText("Draft A"));
    expect(planName().value).toBe("Draft A");
    expect(screen.getAllByText("unsaved")).toHaveLength(2);
  });

  it("drops an untouched new plan when something else is selected or the workspace switches", async () => {
    backend();
    const r = render(view("A"));
    await screen.findByText("Plan A");
    fireEvent.click(button("New"));
    expect(planName().value).toBe("New load plan");
    expect(within(sidebar()).getAllByText("New load plan")).toHaveLength(1);

    fireEvent.click(screen.getByText("Plan A"));
    expect(planName().value).toBe("Plan A");
    expect(within(sidebar()).queryByText("New load plan")).toBeNull();
    expect(screen.queryByText("unsaved")).toBeNull();

    fireEvent.click(button("New"));
    r.rerender(view("B"));
    await listed("B");
    r.rerender(view("A"));
    await screen.findByText("Plan A");
    await act(async () => {});
    expect(within(sidebar()).queryByText("New load plan")).toBeNull();
    expect(screen.queryByText("unsaved")).toBeNull();
    expect(calls("load_plan_delete")).toHaveLength(0);
  });

  it("discards an unsaved new plan locally, and deletes a saved one", async () => {
    backend({ load_plan_delete: () => undefined });
    render(view("A"));
    await screen.findByText("Plan A");

    // Untouched.
    fireEvent.click(button("New"));
    expect(screen.queryByRole("button", { name: "Delete plan" })).toBeNull();
    fireEvent.click(button("Discard"));
    expect(screen.queryByLabelText("Plan name")).toBeNull();
    expect(within(sidebar()).queryByText("New load plan")).toBeNull();

    // Edited: kept as a draft until discarded.
    fireEvent.click(button("New"));
    fireEvent.change(planName(), { target: { value: "Draft A" } });
    fireEvent.click(screen.getByText("Plan A"));
    fireEvent.click(screen.getByText("Draft A"));
    expect(planName().value).toBe("Draft A");
    fireEvent.click(button("Discard"));
    expect(screen.queryByLabelText("Plan name")).toBeNull();
    expect(within(sidebar()).queryByText("Draft A")).toBeNull();
    expect(screen.queryByText("unsaved")).toBeNull();
    await act(async () => {});
    expect(calls("load_plan_delete")).toHaveLength(0);

    // A saved plan has Delete, not Discard.
    fireEvent.click(screen.getByText("Plan A"));
    expect(screen.queryByRole("button", { name: "Discard" })).toBeNull();
    plans.A = [];
    fireEvent.click(button("Delete plan"));
    await waitFor(() => expect(calls("load_plan_delete")).toEqual([{ planId: "pa" }]));
  });

  it("keeps the plan and its unsaved edit open when the delete is refused (#515)", async () => {
    backend({
      load_plan_delete: () => {
        throw "the store could not be written";
      },
    });
    render(view("A"));
    fireEvent.click(await screen.findByText("Plan A"));
    fireEvent.change(planName(), { target: { value: "Edited A" } });
    fireEvent.click(button("Delete plan"));
    expect(await screen.findByText("the store could not be written")).toBeTruthy();
    expect(calls("load_plan_delete")).toEqual([{ planId: "pa" }]);
    expect(planName().value).toBe("Edited A");
  });

  it("cannot discard a new plan while its save or Run… is on its way", async () => {
    let save = deferred<void>();
    backend({
      load_plan_save: async (a) => {
        await save.promise;
        return saveInto(a);
      },
      // The confirmation is not under test.
      load_preflight: () => new Promise(() => {}),
    });
    render(view("A"));
    await screen.findByText("Plan A");
    fireEvent.click(button("New"));
    fireEvent.change(planName(), { target: { value: "Draft A" } });
    expect(button("Discard").disabled).toBe(false);

    fireEvent.click(button("Save"));
    await waitFor(() => expect(calls("load_plan_save")).toHaveLength(1));
    expect(button("Discard").disabled).toBe(true);
    fireEvent.click(button("Discard"));
    expect(planName().value).toBe("Draft A");

    // The save lands: the plan is saved and stays selected, with Delete instead of Discard.
    await act(async () => save.resolve());
    await waitFor(() => expect(screen.queryByRole("button", { name: "Discard" })).toBeNull());
    expect(planName().value).toBe("Draft A");
    expect(button("Delete plan")).toBeTruthy();

    // Run… saves too.
    save = deferred<void>();
    fireEvent.click(button("New"));
    fireEvent.click(button("Run…"));
    await waitFor(() => expect(calls("load_plan_save")).toHaveLength(2));
    expect(button("Discard").disabled).toBe(true);
    await act(async () => save.resolve());
  });

  it("keeps Discard unavailable after the save answers while the list reloads", async () => {
    let held: ReturnType<typeof deferred<void>> | null = null;
    backend({
      load_plan_save: saveInto,
      load_plans: async (a) => {
        if (held) await held.promise;
        return plans[a.workspaceId as string] ?? [];
      },
    });
    render(view("A"));
    await screen.findByText("Plan A");
    fireEvent.click(button("New"));
    fireEvent.change(planName(), { target: { value: "Draft A" } });

    held = deferred<void>();
    const reply = held;
    fireEvent.click(button("Save"));
    await waitFor(() => expect(calls("load_plan_save")).toHaveLength(1));
    await waitFor(() => expect(calls("load_plans").length).toBeGreaterThan(1));
    await waitFor(() => expect(screen.queryByRole("button", { name: "Discard" })).toBeNull());
    expect(button("Delete plan")).toBeTruthy();
    expect(planName().value).toBe("Draft A");

    held = null;
    await act(async () => reply.resolve());
    await act(async () => {});
    expect(await within(sidebar()).findByText("Draft A")).toBeTruthy();
    expect(planName().value).toBe("Draft A");
  });

  it("keeps another plan selected meanwhile when a save lands", async () => {
    const save = deferred<void>();
    backend({
      load_plan_save: async (a) => {
        await save.promise;
        return saveInto(a);
      },
    });
    plans.A = [loadPlan("pa", "A", "Plan A"), loadPlan("pb", "A", "Plan B")];
    render(view("A"));
    fireEvent.click(await screen.findByText("Plan A"));
    fireEvent.change(planName(), { target: { value: "Edited A" } });
    fireEvent.click(button("Save"));
    await waitFor(() => expect(calls("load_plan_save")).toHaveLength(1));

    fireEvent.click(screen.getByText("Plan B"));
    expect(planName().value).toBe("Plan B");
    await act(async () => save.resolve());
    await waitFor(() => expect(within(sidebar()).queryByText("unsaved")).toBeNull());
    await act(async () => {});
    // Saved, but the selection made meanwhile stays.
    expect(planName().value).toBe("Plan B");
    expect(within(sidebar()).getByText("Edited A")).toBeTruthy();
  });

  it("keeps B's selection when a report delete from A completes after the switch", async () => {
    const del = deferred<void>();
    backend({
      load_reports: (a) =>
        a.workspaceId === "A"
          ? [{ run_id: "run-1", plan_id: "pa", plan_name: "Run of A", started_at: "2026-09-26T00:00:00Z", completion: "completed", partial: false, achieved_rate_per_sec: 1, started: 6, failures: 0, p95_us: null, unit: "http_request" }]
          : [],
      load_report: () => sampleReport(),
      load_report_delete: () => del.promise,
    });
    plans.B = [loadPlan("pb", "B", "Plan B")];
    const r = render(view("A"));
    fireEvent.click(await screen.findByText("Run of A"));
    fireEvent.click(await screen.findByRole("button", { name: "Delete" }));
    await waitFor(() => expect(calls("load_report_delete")).toEqual([{ runId: "run-1" }]));

    r.rerender(view("B"));
    fireEvent.click(await screen.findByText("Plan B"));
    await act(async () => del.resolve());
    await act(async () => {});
    expect(planName().value).toBe("Plan B");
  });

  it("closes a pending run confirmation and never starts A's plan from B", async () => {
    backend({ load_plan_save: saveInto, load_preflight: () => preflight, load_run_start: () => "key-1" });
    const r = render(view("A"));
    fireEvent.click(await screen.findByText("Plan A"));
    fireEvent.click(button("Run…"));
    await screen.findByText("Confirm load run");
    fireEvent.click(screen.getByLabelText(/I own these destinations/));

    r.rerender(view("B"));
    expect(screen.queryByText("Confirm load run")).toBeNull();
    expect(screen.queryByRole("button", { name: "Start load" })).toBeNull();
    await listed("B");
    expect(screen.queryByText("Confirm load run")).toBeNull();
    expect(calls("load_run_start")).toHaveLength(0);

    // Back in A the confirmation is not reopened: it asks again.
    r.rerender(view("A"));
    await screen.findByText("Plan A");
    expect(screen.queryByText("Confirm load run")).toBeNull();
  });

  it("shows no stale list or editor while B's lists load, nor after A's late reply", async () => {
    backend();
    const aLate = deferred<LoadPlan[]>();
    const bLists = deferred<LoadPlan[]>();
    const r = render(view("A"));
    fireEvent.click(await screen.findByText("Plan A"));

    plans.B = bLists.promise;
    r.rerender(view("B"));
    expect(screen.queryByText("Plan A")).toBeNull();
    expect(screen.queryByLabelText("Plan name")).toBeNull();

    plans.A = aLate.promise;
    r.rerender(view("A"));
    r.rerender(view("B"));
    await act(async () => bLists.resolve([loadPlan("pb", "B", "Plan B")]));
    await screen.findByText("Plan B");
    await act(async () => aLate.resolve([loadPlan("pa", "A", "Plan A")]));
    expect(screen.queryByText("Plan A")).toBeNull();
    expect(screen.getByText("Plan B")).toBeTruthy();
    expect(screen.queryByLabelText("Plan name")).toBeNull();
  });

  it("keeps a live run's Stop control", async () => {
    backend({ load_plan_save: saveInto, load_preflight: () => preflight, load_run_start: () => "key-1", load_run_cancel: () => true });
    const r = render(view("A"));
    fireEvent.click(await screen.findByText("Plan A"));
    fireEvent.click(button("Run…"));
    await screen.findByText("Confirm load run");
    fireEvent.click(screen.getByLabelText(/I own these destinations/));
    fireEvent.click(button("Start load"));
    await screen.findByRole("button", { name: "Stop run" });

    r.rerender(view("B"));
    await listed("B");
    fireEvent.click(button("Stop run"));
    await waitFor(() => expect(calls("load_run_cancel")).toEqual([{ runKey: "key-1" }]));
  });
});

describe("PlanEditor dataset linked file", () => {
  const OLD = "/data/rows.csv";
  const NEW = "/home/me/moved/rows.csv";
  const DATASET = { kind: "dataset", id: "ds-1" };

  function dataset(path: string): Dataset {
    return {
      id: "ds-1",
      schema_version: 1,
      created_at: "2026-09-26T00:00:00Z",
      updated_at: "2026-09-26T00:00:00Z",
      workspace_id: "ws-1",
      name: "rows",
      format: "csv",
      attachment: { kind: "linked_file", path },
    };
  }

  /** The load view's datasets: `onDatasetsChanged` reloads them, which then name what `saved` holds. */
  function Editor({ saved, reloaded }: { saved: { path: string }; reloaded: () => void }) {
    const [datasets, setDatasets] = useState([dataset(OLD)]);
    return (
      <PlanEditor
        plan={{ ...plan(), chain: ["req-http"], dataset_id: "ds-1" }}
        {...editorProps}
        datasets={datasets}
        onDatasetsChanged={async () => {
          reloaded();
          setDatasets([dataset(saved.path)]);
        }}
      />
    );
  }

  function backend(choose: (s: { status: unknown[]; saved: { path: string } }) => unknown) {
    const state = { status: [{ path: OLD, state: "invalid", problem: "the file is no longer at this path" }] as unknown[], saved: { path: OLD } };
    invoke.mockImplementation(async (cmd: string) => {
      if (cmd === "linked_file_status") return state.status;
      if (cmd === "file_choose") return choose(state);
      // The plan's unit check is not under test.
      if (cmd === "load_plan_check") return new Promise(() => {});
      throw new Error(`unexpected ${cmd}`);
    });
    return state;
  }

  const calls = (cmd: string) => invoke.mock.calls.filter(([c]) => c === cmd).map(([, args]) => args);
  const relocateButton = () => screen.queryByRole("button", { name: /Choose new location…/ });

  it("relocates the dataset's file in the dialog, then reloads the datasets", async () => {
    const reloaded = vi.fn();
    const state = backend((s) => {
      s.saved.path = NEW;
      s.status = [{ path: NEW, state: "bound" }];
      return [{ token: "t", file_name: "rows.csv", path: NEW }];
    });
    render(<Editor saved={state.saved} reloaded={reloaded} />);
    expect((await screen.findByTestId("linked-file-state")).textContent).toBe("Missing or changed");
    fireEvent.click(relocateButton()!);
    await waitFor(() => expect(screen.getByTestId("linked-file").textContent).toContain(NEW));
    await waitFor(() => expect(screen.getByTestId("linked-file-state").textContent).toBe("Chosen on this device"));
    expect(calls("file_choose")).toEqual([{ purpose: "linked_file_relocate", options: { multiple: false }, referrer: DATASET, oldPath: OLD }]);
    expect(reloaded).toHaveBeenCalledTimes(1);
    expect(relocateButton()).toBeNull();
    expect(screen.queryByRole("alert")).toBeNull();
  });

  it("shows the hosts of the plan's requests beside Choose new location…, never their paths", async () => {
    backend(() => []);
    const requests = [
      { id: "req-ws", label: "Socket", method: "GET", url: "wss://ws.example.test/feed?token=secret" },
      { id: "req-http", label: "Echo", method: "POST", url: "https://api.example.test:8443/private/upload" },
      { id: "req-other", label: "Other", method: "GET", url: "https://unused.example.test/" },
    ];
    render(<PlanEditor {...editorProps} plan={{ ...plan(), dataset_id: "ds-1" }} requests={requests} datasets={[dataset(OLD)]} />);
    await screen.findByTestId("linked-file-state");
    const text = screen.getByTestId("linked-file").textContent ?? "";
    expect(text).toContain("It is used for requests to ws.example.test, api.example.test:8443.");
    expect(relocateButton()!.title).toContain("It is used for requests to ws.example.test, api.example.test:8443.");
    for (const hidden of ["unused.example.test", "token", "secret", "private", "upload"]) {
      expect(text).not.toContain(hidden);
      expect(relocateButton()!.title).not.toContain(hidden);
    }
  });

  it("reloads nothing when the dialog is cancelled", async () => {
    const reloaded = vi.fn();
    const state = backend(() => []);
    render(<Editor saved={state.saved} reloaded={reloaded} />);
    expect((await screen.findByTestId("linked-file-state")).textContent).toBe("Missing or changed");
    fireEvent.click(relocateButton()!);
    await waitFor(() => expect(calls("file_choose")).toHaveLength(1));
    await waitFor(() => expect((relocateButton() as HTMLButtonElement).disabled).toBe(false));
    expect(calls("file_choose")[0]).toEqual({ purpose: "linked_file_relocate", options: { multiple: false }, referrer: DATASET, oldPath: OLD });
    expect(reloaded).not.toHaveBeenCalled();
    expect(calls("linked_file_status")).toHaveLength(1);
    expect(screen.getByTestId("linked-file").textContent).toContain(OLD);
    expect(screen.getByTestId("linked-file-state").textContent).toBe("Missing or changed");
  });
});

describe("PlanEditor dataset delete", () => {
  const stored: Dataset = {
    id: "ds-1",
    schema_version: 1,
    created_at: "2026-09-26T00:00:00Z",
    updated_at: "2026-09-26T00:00:00Z",
    workspace_id: "ws-1",
    name: "rows",
    format: "csv",
    attachment: { kind: "stored", sha256: "ab", size: 3, file_name: "rows.csv" },
  };

  /** The load view's datasets: a reload after the delete lists none. */
  function Editor({ onChange, reloaded }: { onChange: (p: LoadPlan) => void; reloaded: () => void }) {
    const [datasets, setDatasets] = useState([stored]);
    return (
      <PlanEditor
        {...editorProps}
        plan={{ ...plan(), chain: ["req-http"], dataset_id: "ds-1" }}
        datasets={datasets}
        onChange={onChange}
        onDatasetsChanged={async () => {
          reloaded();
          setDatasets([]);
        }}
      />
    );
  }

  function backend(remove: () => unknown) {
    invoke.mockImplementation(async (cmd: string) => {
      if (cmd === "dataset_delete") return remove();
      // The plan's unit check is not under test.
      if (cmd === "load_plan_check") return new Promise(() => {});
      throw new Error(`unexpected ${cmd}`);
    });
  }

  const calls = (cmd: string) => invoke.mock.calls.filter(([c]) => c === cmd).map(([, args]) => args);
  const select = () => screen.getByLabelText("Dataset (one row per iteration)") as HTMLSelectElement;

  it("deletes the selected dataset only once confirmed, and the plan no longer names it", async () => {
    backend(() => undefined);
    const onChange = vi.fn();
    const reloaded = vi.fn();
    render(<Editor onChange={onChange} reloaded={reloaded} />);
    expect(select().value).toBe("ds-1");

    fireEvent.click(screen.getByRole("button", { name: "Delete dataset…" }));
    expect(screen.getByText(/Delete the dataset “rows” from this workspace\?/)).toBeTruthy();
    fireEvent.click(screen.getByRole("button", { name: "Cancel" }));
    await act(async () => {});
    expect(calls("dataset_delete")).toHaveLength(0);

    fireEvent.click(screen.getByRole("button", { name: "Delete dataset…" }));
    fireEvent.click(screen.getByRole("button", { name: "Delete" }));
    await waitFor(() => expect(calls("dataset_delete")).toEqual([{ datasetId: "ds-1" }]));
    await waitFor(() => expect(reloaded).toHaveBeenCalledTimes(1));
    expect(onChange).toHaveBeenLastCalledWith(expect.objectContaining({ dataset_id: null }));
    expect(select().value).toBe("");
    expect(screen.queryByRole("button", { name: "Delete dataset…" })).toBeNull();
  });

  it("keeps the dataset selected and says why when the delete is refused", async () => {
    backend(() => {
      throw "the store could not be written";
    });
    const onChange = vi.fn();
    const reloaded = vi.fn();
    render(<Editor onChange={onChange} reloaded={reloaded} />);
    fireEvent.click(screen.getByRole("button", { name: "Delete dataset…" }));
    fireEvent.click(screen.getByRole("button", { name: "Delete" }));
    expect(await screen.findByText("the store could not be written")).toBeTruthy();
    expect(select().value).toBe("ds-1");
    expect(onChange).not.toHaveBeenCalled();
    expect(reloaded).not.toHaveBeenCalled();
  });
});

describe("ReportView", () => {
  it("says why a report could not be read instead of loading forever", async () => {
    invoke.mockImplementation(async (cmd: string) => {
      if (cmd === "load_report") throw "LOCKED";
      throw new Error(`unexpected ${cmd}`);
    });
    render(<ReportView runId="run-1" reports={[]} notify={() => {}} onDeleted={() => {}} />);
    expect((await screen.findByRole("alert")).textContent).toBe("The report could not be read: LOCKED");
    expect(screen.queryByText("Loading report…")).toBeNull();
  });

  it("counts exchanges, not requests, and shows the protocol panel", async () => {
    const report = sampleReport();
    invoke.mockImplementation(async (cmd: string) => {
      if (cmd === "load_report") return report;
      throw new Error(`unexpected ${cmd}`);
    });
    render(<ReportView runId="run-1" reports={[]} notify={() => {}} onDeleted={() => {}} />);
    expect(await screen.findByText("Exchanges completed")).toBeTruthy();
    expect(screen.getByTestId("protocol-panel").textContent).toContain("Load unit: exchanges");
    const successRow = screen.getByText("Successful exchanges").closest("tr")!;
    expect(successRow.textContent).toContain("— (no samples)");
  });

  it("shows start lag only for an open workload, never 0 µs for a run without a schedule", async () => {
    const iterations = sampleReport();
    const open: LoadReport = {
      ...sampleReport(),
      run_id: "run-2",
      plan: { ...plan(), workload: { model: "open_arrival_rate", stages: [{ duration_secs: 5, target: 10 }], max_in_flight: 4 } },
      generator: { ...iterations.generator, p99_schedule_lag_us: 300, max_schedule_lag_us: 900 },
    };
    invoke.mockImplementation(async (cmd: string, args: Record<string, unknown> = {}) => {
      if (cmd === "load_report") return args.runId === "run-2" ? open : iterations;
      throw new Error(`unexpected ${cmd}`);
    });
    const lagRow = async () => (await screen.findByText("Schedule lag p99 / max")).closest("tr")!.textContent;
    const r = render(<ReportView runId="run-1" reports={[]} notify={() => {}} onDeleted={() => {}} />);
    expect(await lagRow()).toBe("Schedule lag p99 / maxnot measured (no arrival schedule)");
    r.unmount();
    render(<ReportView runId="run-2" reports={[]} notify={() => {}} onDeleted={() => {}} />);
    expect(await lagRow()).toBe("Schedule lag p99 / max300 µs / 900 µs");
  });
});

describe("PlanEditor save", () => {
  it("keeps a name typed while the save is on its way, and the next Save sends it", async () => {
    const first = deferred<LoadPlan>();
    const saves: LoadPlan[] = [];
    invoke.mockImplementation(async (cmd: string, args: Record<string, unknown> = {}) => {
      if (cmd === "load_plan_save") {
        const sent = args.plan as LoadPlan;
        saves.push(sent);
        return saves.length === 1 ? first.promise : sent;
      }
      throw new Error(`unexpected ${cmd}`);
    });
    render(<PlanEditor plan={{ ...plan(), chain: [] }} {...editorProps} />);
    fireEvent.change(planName(), { target: { value: "Saved name" } });
    fireEvent.click(button("Save"));
    await waitFor(() => expect(saves).toHaveLength(1));
    fireEvent.change(planName(), { target: { value: "Newer name" } });
    await act(async () => first.resolve({ ...saves[0], updated_at: "2026-09-27T00:00:00Z" }));
    expect(planName().value).toBe("Newer name");

    fireEvent.click(button("Save"));
    await waitFor(() => expect(saves).toHaveLength(2));
    // The newer edit, with the stored metadata of the first save.
    expect(saves[1]).toMatchObject({ name: "Newer name", updated_at: "2026-09-27T00:00:00Z" });
  });
});

describe("PlanEditor numbers", () => {
  it("keeps a decimal point and an emptied field while typing (#514)", async () => {
    const saves: LoadPlan[] = [];
    invoke.mockImplementation(async (cmd: string, args: Record<string, unknown> = {}) => {
      if (cmd === "load_plan_save") {
        saves.push(args.plan as LoadPlan);
        return args.plan;
      }
      throw new Error(`unexpected ${cmd}`);
    });
    render(<PlanEditor plan={{ ...plan(), chain: [], abort: { max_failure_permille: 200, window_secs: 10 } }} {...editorProps} />);
    const field = screen.getByLabelText("Max failures (%)") as HTMLInputElement;
    expect(field.value).toBe("20");
    for (const typed of ["", "1", "12", "12.", "12.5"]) {
      fireEvent.change(field, { target: { value: typed } });
      expect(field.value).toBe(typed);
    }
    fireEvent.click(button("Save"));
    await waitFor(() => expect(saves).toHaveLength(1));
    expect(saves[0].abort).toEqual({ max_failure_permille: 125, window_secs: 10 });
  });
});

describe("LoadView save", () => {
  it("keeps an edit typed during a save unsaved, and its own save clears it", async () => {
    const first = deferred<void>();
    let n = 0;
    backend({
      load_plan_save: async (a) => {
        n++;
        if (n === 1) await first.promise;
        return { ...saveInto(a), updated_at: `2026-09-2${6 + n}T00:00:00Z` };
      },
    });
    render(view("A"));
    fireEvent.click(await screen.findByText("Plan A"));
    fireEvent.change(planName(), { target: { value: "Saved name" } });
    fireEvent.click(button("Save"));
    await waitFor(() => expect(calls("load_plan_save")).toHaveLength(1));
    fireEvent.change(planName(), { target: { value: "Newer name" } });
    await act(async () => first.resolve());
    await act(async () => {});
    expect(planName().value).toBe("Newer name");
    // Still unsaved, in the editor and in the list.
    expect(screen.getAllByText("unsaved")).toHaveLength(2);

    fireEvent.click(button("Save"));
    await waitFor(() => expect(calls("load_plan_save")).toHaveLength(2));
    expect(calls("load_plan_save")[1].plan).toMatchObject({ name: "Newer name", updated_at: "2026-09-27T00:00:00Z" });
    await waitFor(() => expect(screen.queryByText("unsaved")).toBeNull());
    expect(planName().value).toBe("Newer name");
  });
});

describe("LoadView overlapping reloads", () => {
  it("ignores an earlier reload that answers after a later save's reload", async () => {
    const gate = deferred<void>();
    let hold: Promise<void> | null = null;
    backend({
      load_plan_save: (a) => saveInto(a),
      load_plans: async (a) => {
        // The snapshot is taken when the read starts, as the backend does.
        const snapshot = plans[a.workspaceId as string] ?? [];
        const wait = hold;
        hold = null;
        if (wait) await wait;
        return snapshot;
      },
    });
    render(view("A"));
    fireEvent.click(await screen.findByText("Plan A"));
    const listed = calls("load_plans").length;

    // Save v1; its list reload starts with the v1 snapshot and is held.
    fireEvent.change(planName(), { target: { value: "v1" } });
    hold = gate.promise;
    fireEvent.click(button("Save"));
    await waitFor(() => expect(calls("load_plans")).toHaveLength(listed + 1));
    expect(hold).toBeNull();

    // Save v2 while that reload is still on its way; its reload answers first.
    fireEvent.change(planName(), { target: { value: "v2" } });
    fireEvent.click(button("Save"));
    await waitFor(() => expect(calls("load_plan_save")).toHaveLength(2));
    await waitFor(() => expect(screen.queryByText("unsaved")).toBeNull());
    expect(within(sidebar()).getByText("v2")).toBeTruthy();

    // The held v1 reload answers last: the list keeps v2, and reselecting
    // the plan shows v2, not the restored v1.
    await act(async () => gate.resolve());
    await act(async () => {});
    expect(within(sidebar()).getByText("v2")).toBeTruthy();
    expect(within(sidebar()).queryByText("v1")).toBeNull();
    expect(planName().value).toBe("v2");
  });
});

describe("LoadView save while the plan is reselected", () => {
  it("keeps an edit made in a new editor after selecting away and back during the save", async () => {
    const first = deferred<void>();
    let n = 0;
    backend({
      load_plan_save: async (a) => {
        n++;
        if (n === 1) await first.promise;
        return { ...saveInto(a), updated_at: `2026-09-2${6 + n}T00:00:00Z` };
      },
    });
    plans.A = [loadPlan("pa", "A", "Plan A"), loadPlan("pa2", "A", "Plan A2")];
    render(view("A"));
    fireEvent.click(await screen.findByText("Plan A"));
    fireEvent.change(planName(), { target: { value: "v1" } });
    fireEvent.click(button("Save"));
    await waitFor(() => expect(calls("load_plan_save")).toHaveLength(1));
    fireEvent.change(planName(), { target: { value: "v2" } });
    fireEvent.click(screen.getByText("Plan A2"));
    expect(planName().value).toBe("Plan A2");
    fireEvent.click(screen.getByText("v2"));
    expect(planName().value).toBe("v2");
    fireEvent.change(planName(), { target: { value: "v3" } });
    await act(async () => first.resolve());
    await act(async () => {});
    expect(planName().value).toBe("v3");
    expect(screen.getAllByText("unsaved")).toHaveLength(2);

    fireEvent.click(button("Save"));
    await waitFor(() => expect(calls("load_plan_save")).toHaveLength(2));
    expect((calls("load_plan_save")[1].plan as LoadPlan).name).toBe("v3");
    await waitFor(() => expect(screen.queryByText("unsaved")).toBeNull());
    // Away and back: the saved plan, not an older edit.
    fireEvent.click(screen.getByText("Plan A2"));
    fireEvent.click(screen.getByText("v3"));
    expect(planName().value).toBe("v3");
  });
});

describe("LoadView run start", () => {
  const handlers = new Map<string, (ev: { payload: unknown }) => void>();
  const listenMock = listen as unknown as ReturnType<typeof vi.fn>;
  const emit = (name: string, payload: unknown) => act(() => handlers.get(name)?.({ payload }));
  beforeEach(() => {
    listenMock.mockImplementation(async (name: string, cb: (ev: { payload: unknown }) => void) => {
      handlers.set(name, cb);
      return () => {};
    });
  });
  afterEach(() => {
    handlers.clear();
    listenMock.mockImplementation(async () => () => {});
  });

  async function confirm() {
    render(view("A"));
    fireEvent.click(await screen.findByText("Plan A"));
    fireEvent.click(button("Run…"));
    await screen.findByText("Confirm load run");
    fireEvent.click(screen.getByLabelText(/I own these destinations/));
  }

  it("starts one run on a double click and keeps its Stop control until that run finishes", async () => {
    const start = deferred<string>();
    backend({ load_plan_save: saveInto, load_preflight: () => preflight, load_run_start: () => start.promise, load_run_cancel: () => true });
    await confirm();
    fireEvent.click(button("Start load"));
    fireEvent.click(button("Start load"));
    await waitFor(() => expect(calls("load_run_start")).toHaveLength(1));
    expect(button("Start load").disabled).toBe(true);
    await act(async () => start.resolve("key-1"));
    expect(calls("load_run_start")).toHaveLength(1);
    expect(screen.getAllByRole("button", { name: "Stop run" })).toHaveLength(1);

    // Another run's completion leaves this one's Stop control.
    emit("load-finished", { run_key: "key-other", run_id: null });
    expect(screen.getAllByRole("button", { name: "Stop run" })).toHaveLength(1);
    fireEvent.click(button("Stop run"));
    await waitFor(() => expect(calls("load_run_cancel")).toEqual([{ runKey: "key-1" }]));
    emit("load-finished", { run_key: "key-1", run_id: null });
    await waitFor(() => expect(screen.queryByRole("button", { name: "Stop run" })).toBeNull());
  });

  it("does not show a run that finished before its start reply arrived", async () => {
    const start = deferred<string>();
    backend({ load_plan_save: saveInto, load_preflight: () => preflight, load_run_start: () => start.promise });
    await confirm();
    fireEvent.click(button("Start load"));
    await waitFor(() => expect(calls("load_run_start")).toHaveLength(1));
    // Progress, the finish and the start reply all arrive before React renders.
    await act(async () => {
      handlers.get("load-progress")?.({ payload: { run_key: "key-1", progress: { timeline_from: 0, timeline_delta: [] } } });
      handlers.get("load-finished")?.({ payload: { run_key: "key-1", run_id: null } });
      start.resolve("key-1");
    });
    await act(async () => {});
    expect(screen.queryByRole("button", { name: "Stop run" })).toBeNull();
    expect(screen.queryByText("Confirm load run")).toBeNull();
  });
});

// ------------------------------------------------------------ JMeter adapter (LOAD-012)

describe("LOAD-012 JMeter adapter", () => {
  const httpCheck = (args?: unknown): LoadPlanCheck => {
    const chain = (args as { plan: LoadPlan }).plan.chain ?? [];
    return { unit: "http_request", unit_label: "HTTP requests", semantics: sem("request", "requests"), protocols: chain.map((id) => [id, "http"]) };
  };
  const exported = {
    report: {
      plan_id: "plan-1",
      plan_name: "Sockets",
      jmeter_version: "5.6.3",
      adapter_version: "anvil-jmeter/1.0.0",
      mapping: [{ anvil: "HTTP request (HTTP/1.1)", jmeter: "HTTP Request sampler" }],
      differences: ["Dataset rows: JMeter hands rows to threads in the order they ask."],
      secret_properties: [{ name: "anvil.secret.var.token", purpose: "variable 'token' (workspace)" }],
      jmeter_properties: [["httpsampler.max_redirects", "10"]],
      dataset: null,
      thread_groups: 1,
      expected_samples: 20,
      secrets_written: false,
    },
    refused: [],
    written: ["Sockets.jmx"],
  };

  it("LOAD-012 saves the plan, exports it and lists differences and the secret properties", async () => {
    invoke.mockImplementation(async (cmd: string, args?: unknown) => {
      switch (cmd) {
        case "load_plan_check":
          return httpCheck(args);
        case "load_plan_save":
          return (args as { plan: LoadPlan }).plan;
        case "file_choose":
          return [{ token: "fg-jmx", file_name: "Sockets.jmx" }];
        case "load_export_jmx":
          return exported;
        default:
          throw new Error(`unexpected ${cmd}`);
      }
    });
    render(<PlanEditor plan={plan()} {...editorProps} />);
    fireEvent.click(screen.getByRole("button", { name: "Export to JMeter…" }));
    fireEvent.click(await screen.findByRole("button", { name: "Choose file and export…" }));
    const done = await screen.findByTestId("jmx-exported");
    expect(calls("load_plan_save")).toHaveLength(1);
    expect(calls("file_choose")).toEqual([{ purpose: "jmeter_export", options: { file_name: "Sockets.jmx", filters: [{ name: "JMeter test plan", extensions: ["jmx"] }], multiple: false } }]);
    expect(calls("load_export_jmx")).toEqual([{ planId: "plan-1", grant: "fg-jmx", secretsGrant: null, replaceDataset: false }]);
    expect(done.textContent).toContain("Exported to Sockets.jmx");
    const cmd = screen.getByTestId("jmx-command").textContent ?? "";
    expect(cmd).toMatch(/^jmeter -n -t 'Sockets\.jmx' -l 'Sockets-results-\d{8}-\d{6}-[0-9a-f-]{16,36}\.jtl' '-Jhttpsampler\.max_redirects=10'$/);
    expect(done.textContent).toContain("anvil.secret.var.token");
    expect(screen.getByTestId("jmx-differences").textContent).toContain("Dataset rows");
  });

  it("LOAD-012 asks for the secrets file only when the user chooses to write it", async () => {
    let n = 0;
    invoke.mockImplementation(async (cmd: string, args?: unknown) => {
      switch (cmd) {
        case "load_plan_check":
          return httpCheck(args);
        case "load_plan_save":
          return (args as { plan: LoadPlan }).plan;
        case "file_choose":
          return [{ token: n++ === 0 ? "fg-jmx" : "fg-secrets", file_name: "x" }];
        case "load_export_jmx":
          return { ...exported, report: { ...exported.report, secrets_written: true }, written: ["Sockets.jmx", "Sockets.secrets.properties"] };
        default:
          throw new Error(`unexpected ${cmd}`);
      }
    });
    render(<PlanEditor plan={plan()} {...editorProps} />);
    fireEvent.click(screen.getByRole("button", { name: "Export to JMeter…" }));
    fireEvent.click(await screen.findByRole("checkbox", { name: /secrets to a separate properties file/ }));
    fireEvent.click(screen.getByRole("checkbox", { name: /Replace the dataset file/ }));
    fireEvent.click(screen.getByRole("button", { name: "Choose file and export…" }));
    await screen.findByTestId("jmx-exported");
    expect(calls("file_choose").map((c) => c.purpose)).toEqual(["jmeter_export", "jmeter_secrets_export"]);
    expect(calls("load_export_jmx")).toEqual([{ planId: "plan-1", grant: "fg-jmx", secretsGrant: "fg-secrets", replaceDataset: true }]);
    // The secrets file can be in another folder: a quoted placeholder for its full path.
    expect(screen.getByTestId("jmx-command").textContent).toContain("-q '<full path of Sockets.secrets.properties>'");
  });

  it("LOAD-012 shows every refusal (strict TLS among them) and that nothing was written", async () => {
    invoke.mockImplementation(async (cmd: string, args?: unknown) => {
      switch (cmd) {
        case "load_plan_check":
          return httpCheck(args);
        case "load_plan_save":
          return (args as { plan: LoadPlan }).plan;
        case "file_choose":
          return [{ token: "fg-jmx", file_name: "Sockets.jmx" }];
        case "load_export_jmx":
          return {
            report: null,
            refused: [
              { request: "Echo", code: "strict_tls", message: "JMeter's HTTP samplers accept any certificate" },
              { request: null, code: "abort_rule", message: "the plan has an abort rule" },
            ],
            written: [],
          };
        default:
          throw new Error(`unexpected ${cmd}`);
      }
    });
    render(<PlanEditor plan={plan()} {...editorProps} />);
    fireEvent.click(screen.getByRole("button", { name: "Export to JMeter…" }));
    fireEvent.click(await screen.findByRole("button", { name: "Choose file and export…" }));
    const refused = await screen.findByTestId("jmx-refused");
    expect(refused.textContent).toContain("nothing was written");
    expect(refused.textContent).toContain("Echo: JMeter's HTTP samplers accept any certificate (strict_tls)");
    expect(refused.textContent).toContain("(abort_rule)");
    expect(screen.queryByTestId("jmx-exported")).toBeNull();
  });

  it("LOAD-012 does not export a plan of another workspace", async () => {
    invoke.mockImplementation(async (cmd: string) => {
      throw new Error(`unexpected ${cmd}`);
    });
    render(<PlanEditor plan={{ ...plan(), chain: [] }} {...editorProps} workspaceId="ws-2" />);
    const b = screen.getByRole("button", { name: "Export to JMeter…" }) as HTMLButtonElement;
    expect(b.disabled).toBe(true);
    fireEvent.click(b);
    await act(async () => {});
    expect(invoke).not.toHaveBeenCalled();
  });

  it("LOAD-012 imports JMeter results for a plan and opens the report", async () => {
    let imported = false;
    backend({
      file_choose: () => [{ token: "fg-jtl", file_name: "results.jtl" }],
      load_import_jtl: () => {
        imported = true;
        return "run-j";
      },
      load_reports: () =>
        imported
          ? [
              {
                run_id: "run-j",
                plan_id: "pa",
                plan_name: "Plan A",
                started_at: "2026-09-26T00:00:00Z",
                completion: "completed",
                partial: false,
                achieved_rate_per_sec: 4,
                started: 20,
                failures: 5,
                p95_us: 2000,
                unit: "http_request",
              },
            ]
          : [],
      load_report: () => ({ ...sampleReport(), run_id: "run-j", engine: "apache-jmeter", engine_version: "jmeter/5.6.3+jtl-csv", plan: loadPlan("pa", "A", "Plan A") }),
    });
    render(view("A"));
    await screen.findByText("Plan A");
    fireEvent.click(button("Import"));
    fireEvent.change(screen.getByRole("combobox"), { target: { value: "pa" } });
    fireEvent.click(button("Choose results file…"));
    await waitFor(() => expect(calls("load_import_jtl")).toEqual([{ workspaceId: "A", grant: "fg-jtl", planId: "pa", jmeterVersion: null }]));
    expect(calls("file_choose")[0].purpose).toBe("jtl_import");
    expect(await screen.findByText("imported from JMeter")).toBeTruthy();
    expect(notify).toHaveBeenCalledWith("JMeter results imported as a report.");
  });

  it("LOAD-012 cancels in-flight JTL import on unmount across both file picker and import awaits", async () => {
    // 1. Unmount while file picker is pending -> load_import_jtl must never be called.
    let resolvePicker!: (v: unknown) => void;
    backend({
      file_choose: () => new Promise((r) => { resolvePicker = r; }),
      load_import_jtl: () => "run-should-not-run",
    });
    const onImported = vi.fn();
    const first = render(<JtlImportDialog workspaceId="A" plans={[loadPlan("pa", "A", "Plan A")]} onClose={vi.fn()} onImported={onImported} />);
    fireEvent.click(button("Choose results file…"));
    await act(async () => {});
    first.unmount();
    resolvePicker([{ token: "fg-jtl", file_name: "results.jtl" }]);
    await act(async () => {});
    expect(calls("load_import_jtl")).toEqual([]);
    expect(onImported).not.toHaveBeenCalled();

    // 2. Unmount while load_import_jtl is pending -> onImported must never be called.
    let resolveImport!: (v: unknown) => void;
    backend({
      file_choose: () => [{ token: "fg-jtl-2", file_name: "results2.jtl" }],
      load_import_jtl: () => new Promise((r) => { resolveImport = r; }),
    });
    const second = render(<JtlImportDialog workspaceId="A" plans={[loadPlan("pa", "A", "Plan A")]} onClose={vi.fn()} onImported={onImported} />);
    fireEvent.click(button("Choose results file…"));
    await waitFor(() => expect(calls("load_import_jtl")).toHaveLength(1));
    second.unmount();
    resolveImport("run-late");
    await act(async () => {});
    expect(onImported).not.toHaveBeenCalled();
  });

  it("LOAD-012 cancels in-flight JMX export on unmount across save and file picker awaits", async () => {
    // 1. Unmount while save() is pending -> file picker must never open.
    let resolveSave!: (p: LoadPlan | null) => void;
    backend({
      file_choose: () => [{ token: "fg-jmx", file_name: "plan.jmx" }],
      load_export_jmx: () => ({ written: ["plan.jmx"], refused: [], report: null }),
    });
    const first = render(
      <JmeterExportDialog
        workspaceId="A"
        planName="Plan A"
        save={() => new Promise<LoadPlan | null>((r) => { resolveSave = r; })}
        onClose={vi.fn()}
      />,
    );
    fireEvent.click(button("Choose file and export…"));
    await act(async () => {});
    first.unmount();
    resolveSave(loadPlan("pa", "A", "Plan A"));
    await act(async () => {});
    expect(calls("file_choose")).toEqual([]);
    expect(calls("load_export_jmx")).toEqual([]);

    // 2. Unmount while file picker is pending -> load_export_jmx must never be called.
    let resolvePicker!: (v: unknown) => void;
    backend({
      file_choose: () => new Promise((r) => { resolvePicker = r; }),
      load_export_jmx: () => ({ written: ["plan.jmx"], refused: [], report: null }),
    });
    const second = render(
      <JmeterExportDialog
        workspaceId="A"
        planName="Plan A"
        save={async () => loadPlan("pa", "A", "Plan A")}
        onClose={vi.fn()}
      />,
    );
    fireEvent.click(button("Choose file and export…"));
    await waitFor(() => expect(calls("file_choose")).toHaveLength(1));
    second.unmount();
    resolvePicker([{ token: "fg-jmx", file_name: "plan.jmx" }]);
    await act(async () => {});
    expect(calls("load_export_jmx")).toEqual([]);
  });

  it("LOAD-012 displays plan save errors inside the JMX export dialog and clears prior refusals on retry", async () => {
    let attempt = 0;
    backend({
      file_choose: () => [{ token: "fg-jmx", file_name: "plan.jmx" }],
      load_export_jmx: (): JmxExportOutcome => ({
        written: [],
        refused: [{ code: "strict_tls", request: "Get", message: "strict TLS is refused" }],
        report: null,
      }),
    });
    render(
      <JmeterExportDialog
        workspaceId="A"
        planName="Plan A"
        save={async () => {
          attempt += 1;
          if (attempt === 1) return loadPlan("pa", "A", "Plan A");
          throw new Error("plan name cannot be blank");
        }}
        onClose={vi.fn()}
      />,
    );
    fireEvent.click(button("Choose file and export…"));
    expect((await screen.findByRole("alert")).textContent).toContain("strict TLS is refused");
    fireEvent.click(button("Choose file and export…"));
    await waitFor(() => {
      const alerts = screen.getAllByRole("alert");
      expect(alerts).toHaveLength(1);
      expect(alerts[0].textContent).toContain("plan name cannot be blank");
    });
  });
});

describe("LOAD-012 jmeterCommand", () => {
  it("LOAD-012 quotes file names verbatim for POSIX sh and PowerShell without expanding $ expressions", () => {
    const o = {
      report: { secrets_written: true, jmeter_properties: [] as [string, string][] },
      refused: [],
      written: ["Checkout $HOME 'run'.jmx", 'odd "$(whoami)" `x` \'s\'.properties'],
    } as unknown as Parameters<typeof jmeterCommand>[0];
    const posix = jmeterCommand(o, "checkout-results-20261128-000000.jtl", "posix");
    expect(posix).toBe(
      `jmeter -n -t 'Checkout $HOME '\\''run'\\''.jmx' -l 'checkout-results-20261128-000000.jtl' -q '<full path of odd "$(whoami)" \`x\` '\\''s'\\''.properties>'`,
    );
    const pwshBin =
      "& java -jar $(if ($env:JMETER_HOME) { Join-Path $env:JMETER_HOME 'bin\\ApacheJMeter.jar' } else { Join-Path (Split-Path -Parent (Get-Command jmeter -ErrorAction Stop).Source) 'ApacheJMeter.jar' })";
    const pwsh = jmeterCommand(o, "checkout-results-20261128-000000.jtl", "powershell");
    expect(pwsh).toBe(
      `${pwshBin} -n -t 'Checkout $HOME ''run''.jmx' -l 'checkout-results-20261128-000000.jtl' -q '<full path of odd "$(whoami)" \`x\` ''s''.properties>'`,
    );
    const meta = {
      report: { secrets_written: false, jmeter_properties: [] as [string, string][] },
      refused: [],
      written: ["a & %TEMP% ^ !x!.jmx"],
    } as unknown as Parameters<typeof jmeterCommand>[0];
    expect(jmeterCommand(meta, "r.jtl", "powershell")).toBe(
      `${pwshBin} -n -t 'a & %TEMP% ^ !x!.jmx' -l 'r.jtl'`,
    );
    // PowerShell also treats typographic single quotes as string delimiters.
    expect(quotePowerShell("a\u2018b\u2019c\u201ad\u201be")).toBe("'a\u2018\u2018b\u2019\u2019c\u201a\u201ad\u201b\u201be'");
    // Two exports of the same stem in the same second produce distinct JTL names.
    const same = new Date("2026-11-28T12:00:00Z");
    expect(freshJtlName("plan.jmx", same)).not.toBe(freshJtlName("plan.jmx", same));
    // Fallback when crypto.randomUUID is unavailable still yields a fixed 16-hex-digit suffix
    // even for short binary fractions like Math.random() === 0.5.
    const origCrypto = globalThis.crypto;
    const randSpy = vi.spyOn(Math, "random").mockReturnValue(0.5);
    try {
      Object.defineProperty(globalThis, "crypto", { value: {}, configurable: true });
      expect(freshJtlName("plan.jmx", same)).toBe("plan-results-20261128-120000-8000000080000000.jtl");
    } finally {
      randSpy.mockRestore();
      Object.defineProperty(globalThis, "crypto", { value: origCrypto, configurable: true });
    }
  });
});
