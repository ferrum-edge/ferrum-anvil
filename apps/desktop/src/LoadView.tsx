// Load testing: plan editor, explicit preflight confirmation, live progress
// from the worker process, saved reports and run comparison. Every plan
// measures one load unit (HTTP requests, gRPC calls or streams, SSE streams,
// WebSocket sessions, TCP or UDP/DTLS exchanges, MCP sessions); the editor shows which one,
// or the typed refusal, before anything can run (LOAD-013).
import { useEffect, useLayoutEffect, useMemo, useRef, useState } from "react";
import {
  api,
  onLoadFinished,
  onLoadProgress,
  type Dataset,
  type FileGrant,
  type JmxExportOutcome,
  type LoadComparison,
  type LoadPlan,
  type LoadPlanCheck,
  type LoadPreflight,
  type LoadProgress,
  type LoadReport,
  type LoadReportSummary,
  type TreeNode,
} from "./api";
import type {
  ClosedCount,
  Environment,
  LatencySummary,
  LoadUnitKind,
  Protocol,
  ProtocolLoadMetrics,
  RequestCounts,
  Stage,
  TimeBucket,
  TunnelKind,
  WeightedStep,
  Workload,
} from "./generated/contracts";

/// Plan with its optional list fields normalized for editing.
type EditPlan = LoadPlan & { chain: string[]; mix: WeightedStep[] };
import { Modal, SidebarResizer, firstByKey, fmtAgo, fmtBytes, fmtUs, humanize, uid } from "./ui";
import { Icon } from "./icons";
import { LinkedFileBinding } from "./LinkedFile";

const UNIT_WORDS: Record<LoadUnitKind, [string, string]> = {
  http_request: ["request", "requests"],
  grpc_call: ["call", "calls"],
  grpc_stream: ["stream", "streams"],
  grpc_client_stream: ["call", "calls"],
  grpc_bidi_stream: ["stream", "streams"],
  sse_stream: ["stream", "streams"],
  websocket_session: ["session", "sessions"],
  tcp_exchange: ["exchange", "exchanges"],
  udp_exchange: ["exchange", "exchanges"],
  dtls_exchange: ["exchange", "exchanges"],
  mcp_session: ["session", "sessions"],
};

const PROTOCOL_LABEL: Record<Protocol, string> = { http: "HTTP", web_socket: "WebSocket", grpc: "gRPC", sse: "SSE", tcp: "TCP", udp: "UDP", mcp: "MCP" };

const GRPC_CODES = [
  "OK",
  "CANCELLED",
  "UNKNOWN",
  "INVALID_ARGUMENT",
  "DEADLINE_EXCEEDED",
  "NOT_FOUND",
  "ALREADY_EXISTS",
  "PERMISSION_DENIED",
  "RESOURCE_EXHAUSTED",
  "FAILED_PRECONDITION",
  "ABORTED",
  "OUT_OF_RANGE",
  "UNIMPLEMENTED",
  "INTERNAL",
  "UNAVAILABLE",
  "DATA_LOSS",
  "UNAUTHENTICATED",
];

/** Singular and plural unit nouns ("request"/"requests" for reports without protocol metrics). */
export function unitWords(p?: ProtocolLoadMetrics | null): [string, string] {
  return p ? [p.semantics.unit_singular, p.semantics.unit_plural] : ["request", "requests"];
}

const cap = (s: string) => s.charAt(0).toUpperCase() + s.slice(1);

const NO_UNITS: RequestCounts = {
  started: 0,
  completed: 0,
  transport_failures: 0,
  timeouts: 0,
  canceled: 0,
  in_flight_at_end: 0,
  application_failures: 0,
  assertion_failures: 0,
  connections_opened: 0,
  connections_reused: 0,
};

/** A percentile only exists when there were samples: never "0 µs". */
function pct(l: LatencySummary | undefined, v: number | undefined): string {
  return !l || l.count === 0 ? "—" : fmtUs(v);
}

function closedText(c: ClosedCount["closed_by"]): string {
  switch (c) {
    case "peer":
      return "peer";
    case "client":
      return "client (stop condition or close)";
    case "abnormal":
      return "abnormal (no close handshake)";
    case "timeout":
      return "timeout (idle or deadline)";
    default:
      return "not closed";
  }
}

/** The report counts close codes outside 1000–4999, and any past the first
 * 16 distinct ones, under code 0 (anvil-load `WS_CLOSE_OTHER`). */
function closeCodeText(code: ClosedCount["code"]): string {
  if (code == null) return "";
  return code === 0 ? ", other codes" : `, code ${code}`;
}

function flatten(nodes: TreeNode[], path: string[] = []): { id: string; label: string; method: string; url?: string | null }[] {
  return nodes.flatMap((n) =>
    n.kind === "folder" ? flatten(n.children, [...path, n.name]) : [{ id: n.id, label: [...path, n.name].join(" / "), method: n.method ?? "GET", url: n.url }],
  );
}

function newPlan(workspaceId: string): LoadPlan {
  const now = new Date().toISOString();
  return {
    id: uid(),
    workspace_id: workspaceId,
    name: "New load plan",
    workload: { model: "closed_virtual_users", stages: [{ duration_secs: 30, target: 10 }], think_time_ms: 0 },
    chain: [],
    mix: [],
    connection_mode: "persistent",
    warmup_secs: 0,
    seed: 1,
    trusted: true,
    created_at: now,
    updated_at: now,
  };
}

type Sel = { kind: "plan"; id: string } | { kind: "report"; id: string } | null;
/** An unsaved plan edit; `created` marks a new plan that was never saved. */
type PlanDraft = { plan: LoadPlan; created: boolean };
/** Unsaved plan edits by workspace id, then plan id. */
type Drafts = Record<string, Record<string, PlanDraft>>;

/** What the backend sets on a save; an edit never changes it. */
function storedMeta(p: LoadPlan): Pick<LoadPlan, "trusted" | "created_at" | "updated_at"> {
  return { trusted: p.trusted, created_at: p.created_at, updated_at: p.updated_at };
}

/** Whether two edits of a plan are the same edit (stored metadata aside). */
function sameEdit(a: LoadPlan, b: LoadPlan): boolean {
  const content = (p: LoadPlan) => JSON.stringify({ ...p, trusted: null, created_at: null, updated_at: null });
  return content(a) === content(b);
}

/** The plan with its list fields normalized; an already normalized plan is returned as is. */
function editable(plan: LoadPlan): EditPlan {
  return plan.chain && plan.mix ? (plan as EditPlan) : { ...plan, chain: plan.chain ?? [], mix: plan.mix ?? [] };
}

/**
 * Stays mounted (only hidden) while another view is shown: the worker keeps
 * running, and this view holds its only live progress and Stop control.
 */
export function LoadView(props: {
  workspaceId: string;
  tree: TreeNode[];
  environments: Environment[];
  notify: (m: string) => void;
  hidden?: boolean;
  onLiveChange?: (live: boolean) => void;
}) {
  const [plans, setPlans] = useState<LoadPlan[]>([]);
  const [reports, setReports] = useState<LoadReportSummary[]>([]);
  const [datasets, setDatasets] = useState<Dataset[]>([]);
  const [sel, setSel] = useState<Sel>(null);
  const [jtlDlg, setJtlDlg] = useState(false);
  // Unsaved plan edits and new plans, kept in memory for the session (never
  // written to disk). Only the shown workspace's drafts are read, so a switch
  // hides them and switching back restores them.
  const [drafts, setDrafts] = useState<Drafts>({});
  // A new plan that was not edited yet: it gets a draft on its first edit and
  // is dropped when something else is selected or the workspace switches.
  const [fresh, setFresh] = useState<LoadPlan | null>(null);
  // Every accepted run until it finishes, each with its own Stop control.
  const [lives, setLives] = useState<Live[]>([]);
  const live = lives.length > 0;
  // Kept in step with every start and finish event as it arrives (not when
  // React applies the update): runs shown as live, and runs that finished
  // before their start reply arrived, which are never shown.
  const liveKeys = useRef(new Set<string>());
  const finishedEarly = useRef(new Set<string>());
  // New plans discarded here: a save of one that was already on its way
  // still lands, but never selects the plan again.
  const discarded = useRef(new Set<string>());
  // Selection and lists belong to one workspace: reset them in the render that
  // switches, so no editor, confirmation or action of the previous workspace
  // stays on screen. A live run (and its Stop control) is kept, and so are the
  // previous workspace's drafts.
  const [shownWs, setShownWs] = useState(props.workspaceId);
  if (shownWs !== props.workspaceId) {
    setShownWs(props.workspaceId);
    discarded.current.clear();
    setSel(null);
    setFresh(null);
    setJtlDlg(false);
    setPlans([]);
    setReports([]);
    setDatasets([]);
  }
  const requests = useMemo(() => flatten(props.tree), [props.tree]);

  const wsRef = useRef(props.workspaceId);
  wsRef.current = props.workspaceId;
  // Only the latest reload may apply its lists: reloads overlap (a save's
  // reload is still running when the next save starts its own), and an
  // earlier one that answers late holds older plans than a later one.
  const reloadSeq = useRef(0);
  /** The workspace's reports, or null when superseded, the workspace changed or the lists could not be read (said). */
  const reload = async () => {
    const w = props.workspaceId;
    const seq = ++reloadSeq.current;
    let p: LoadPlan[], r: LoadReportSummary[], d: Dataset[];
    try {
      [p, r, d] = await Promise.all([api.loadPlans(w), api.loadReports(w), api.datasets(w)]);
    } catch (e) {
      if (w === wsRef.current && seq === reloadSeq.current) props.notify(`Could not read the load plans and reports: ${String((e as Error).message)}`);
      return null;
    }
    if (w !== wsRef.current || seq !== reloadSeq.current) return null;
    setPlans(p);
    setReports(r);
    setDatasets(d);
    // An edit of a saved plan the workspace no longer has is dropped; a new plan's is kept.
    setDrafts((all) => {
      const own = all[w];
      const keep = ([id, x]: [string, PlanDraft]) => x.created || p.some((y) => y.id === id);
      if (!own || Object.entries(own).every(keep)) return all;
      return { ...all, [w]: Object.fromEntries(Object.entries(own).filter(keep)) };
    });
    return r;
  };
  // The run listeners outlive renders: read the current workspace and callbacks.
  const current = useRef({ reload, notify: props.notify });
  current.current = { reload, notify: props.notify };
  useEffect(() => {
    void reload();
  }, [props.workspaceId]);
  useEffect(() => {
    props.onLiveChange?.(live);
  }, [live]);

  useEffect(() => {
    const a = onLoadProgress((e) =>
      setLives((ls) =>
        ls.map((l) => {
          if (l.runKey !== e.run_key) return l;
          const tl = [...l.timeline];
          e.progress.timeline_delta.forEach((b, i) => (tl[e.progress.timeline_from + i] = b));
          return { ...l, progress: e.progress, timeline: tl };
        }),
      ),
    );
    const b = onLoadFinished((e) => {
      if (!liveKeys.current.delete(e.run_key)) finishedEarly.current.add(e.run_key);
      setLives((ls) => ls.filter((l) => l.runKey !== e.run_key));
      if (e.error) current.current.notify(`Load run ended without a saved report: ${e.error}`);
      // A run started in another workspace saves its report there: do not select it here.
      void current.current.reload().then((r) => e.run_id && r?.some((x) => x.run_id === e.run_id) && setSel({ kind: "report", id: e.run_id }));
    });
    return () => {
      void a.then((f) => f());
      void b.then((f) => f());
    };
  }, []);

  const wsDrafts = drafts[props.workspaceId] ?? {};
  // Only a plan of the shown workspace is ever offered for editing: its
  // unsaved edit, else the saved copy from the workspace's list.
  const shownFresh = fresh && fresh.workspace_id === props.workspaceId && sel?.kind === "plan" && sel.id === fresh.id ? fresh : undefined;
  const selFound = sel?.kind === "plan" ? (wsDrafts[sel.id]?.plan ?? plans.find((p) => p.id === sel.id) ?? shownFresh) : undefined;
  const selPlan = selFound?.workspace_id === props.workspaceId ? selFound : undefined;
  const newDrafts = Object.values(wsDrafts).filter((d) => d.created && !plans.some((p) => p.id === d.plan.id));
  const newPlans = [...newDrafts.map((d) => d.plan), ...(shownFresh && !wsDrafts[shownFresh.id] && !plans.some((p) => p.id === shownFresh.id) ? [shownFresh] : [])];
  // A plan that was never saved: it is discarded locally, there is nothing to delete.
  const selNew = !!selPlan && newPlans.some((p) => p.id === selPlan.id);
  /** Records an edit of a plan in workspace `ws`; `created` defaults to the draft's current flag. */
  const editDraft = (ws: string, plan: LoadPlan, created?: boolean) =>
    setDrafts((d) => ({ ...d, [ws]: { ...d[ws], [plan.id]: { plan, created: created ?? d[ws]?.[plan.id]?.created ?? false } } }));
  /** Drops a draft of workspace `ws`; `only` drops it only while it is still that edit. */
  const dropDraft = (ws: string, id: string, only?: LoadPlan) =>
    setDrafts((d) => {
      const own = d[ws];
      if (!own?.[id] || (only && !sameEdit(own[id].plan, only))) return d;
      return { ...d, [ws]: Object.fromEntries(Object.entries(own).filter(([k]) => k !== id)) };
    });
  /** Selects `s`; an untouched new plan is dropped unless it is the one selected. */
  const select = (s: Sel) => {
    setSel(s);
    setFresh((f) => (f && s?.kind === "plan" && s.id === f.id ? f : null));
  };
  const createPlan = () => {
    const p = newPlan(props.workspaceId);
    setFresh(p);
    setSel({ kind: "plan", id: p.id });
  };

  return (
    <div className="main" style={props.hidden ? { display: "none" } : undefined}>
      <aside className="sidebar" aria-label="Load plans and reports">
        <div className="side-body">
          <div className="side-section-head">
            <span>Load plans</span>
            <button
              className="btn ghost small"
              title="New load plan"
              onClick={createPlan}
            >
              <Icon name="plus" size={14} />
              New
            </button>
          </div>
          {plans.length === 0 && newPlans.length === 0 && <div className="side-empty">No plans yet.</div>}
          {[...plans, ...newPlans].map((p) => (
            <div
              key={p.id}
              className={`tree-row${sel?.kind === "plan" && sel.id === p.id ? " selected" : ""}`}
              role="button"
              tabIndex={0}
              onClick={() => select({ kind: "plan", id: p.id })}
              onKeyDown={(e) => e.key === "Enter" && select({ kind: "plan", id: p.id })}
            >
              <Icon name="zap" size={14} className="row-icon" />
              <span className="name">{wsDrafts[p.id]?.plan.name ?? p.name}</span>
              {!p.trusted && <span className="badge warn">imported</span>}
              {(wsDrafts[p.id] || p === shownFresh) && <span className="badge neutral">unsaved</span>}
            </div>
          ))}
          <div className="side-section-head">
            <span>Reports</span>
            <button className="btn ghost small" title="Import JMeter results (a JTL file) as a report" onClick={() => setJtlDlg(true)}>
              <Icon name="download" size={14} />
              Import
            </button>
          </div>
          {reports.length === 0 && <div className="side-empty">No runs yet.</div>}
          {reports.map((r) => (
            <div
              key={r.run_id}
              className={`hist-row${sel?.kind === "report" && sel.id === r.run_id ? " selected" : ""}`}
              role="button"
              tabIndex={0}
              title={`${r.plan_name} — ${new Date(r.started_at).toLocaleString()}`}
              onClick={() => select({ kind: "report", id: r.run_id })}
              onKeyDown={(e) => e.key === "Enter" && select({ kind: "report", id: r.run_id })}
            >
              <div className="hist-line">
                <span className="hist-title">{r.plan_name}</span>
                <span className={`badge ${r.completion === "completed" && !r.partial ? "ok" : "warn"}`}>{r.partial ? "partial" : "done"}</span>
              </div>
              <div className="hist-line">
                <span className="hist-meta">
                  {r.achieved_rate_per_sec.toFixed(1)} iterations/s · p95 {r.p95_us === null ? "— (no successes)" : fmtUs(r.p95_us)} · {r.failures} failed {UNIT_WORDS[r.unit]?.[1] ?? "units"}
                </span>
                <span className="hist-when">{fmtAgo(Date.parse(r.started_at))}</span>
              </div>
            </div>
          ))}
        </div>
      </aside>
      {jtlDlg && (
        <JtlImportDialog
          key={props.workspaceId}
          workspaceId={props.workspaceId}
          plans={plans}
          onClose={() => setJtlDlg(false)}
          onImported={async (ws, runId) => {
            if (ws !== wsRef.current) return;
            setJtlDlg(false);
            props.notify("JMeter results imported as a report.");
            const r = await reload();
            if (ws === wsRef.current && r?.some((x) => x.run_id === runId)) select({ kind: "report", id: runId });
          }}
        />
      )}
      <SidebarResizer />
      <section className="work single">
        <div className="pane">
          {lives.map((l) => (
            <LivePanel key={l.runKey} live={l} onCancel={() => void api.loadRunCancel(l.runKey).catch((e) => props.notify(`Could not stop the run: ${String((e as Error).message)}`))} />
          ))}
          {!live && selPlan && (
            <PlanEditor
              key={`${props.workspaceId}/${selPlan.id}`}
              workspaceId={props.workspaceId}
              plan={selPlan}
              unsaved={!!wsDrafts[selPlan.id] || selPlan === shownFresh}
              onChange={(p) => {
                // The first edit of a new plan keeps it as a draft.
                const first = selPlan === shownFresh;
                editDraft(props.workspaceId, p, first || undefined);
                if (first) setFresh(null);
              }}
              requests={requests}
              environments={props.environments}
              datasets={datasets}
              onDatasetsChanged={reload}
              onSaved={async (p, sent) => {
                props.notify("Plan saved.");
                // The save response acknowledges this plan before its list
                // reload finishes. It is no longer a new plan, so Discard
                // must disappear during that window too.
                // A draft edited since the save keeps that edit, with the
                // saved copy's stored metadata.
                setDrafts((all) => {
                  const own = all[p.workspace_id];
                  const draft = own?.[p.id];
                  if (!draft) return all;
                  const edited = !sameEdit(draft.plan, sent);
                  if (!draft.created && !edited) return all;
                  const plan = edited ? { ...draft.plan, ...storedMeta(p) } : draft.plan;
                  return {
                    ...all,
                    [p.workspace_id]: {
                      ...own,
                      [p.id]: { plan, created: false },
                    },
                  };
                });
                // Saved, even if another workspace is shown now: once the list
                // is fresh, drop this render's workspace draft unless it was
                // edited again while the save was pending.
                const listed = await reload();
                dropDraft(p.workspace_id, p.id, sent);
                setFresh((f) => (f?.id === p.id ? null : f));
                // Switched workspace meanwhile: do not select it in another workspace's view.
                // Discarded meanwhile: it is saved, but not reopened.
                if (listed === null || discarded.current.has(p.id)) return;
                // Another plan or report selected meanwhile: keep that selection.
                setSel((s) => (s === null || (s.kind === "plan" && s.id === p.id) ? { kind: "plan", id: p.id } : s));
              }}
              onDeleted={async () => {
                dropDraft(props.workspaceId, selPlan.id);
                if ((await reload()) === null) return;
                setSel(null);
              }}
              onDiscard={
                selNew
                  ? () => {
                      discarded.current.add(selPlan.id);
                      dropDraft(props.workspaceId, selPlan.id);
                      select(null);
                    }
                  : undefined
              }
              onStarted={(runKey, name) => {
                if (finishedEarly.current.delete(runKey) || liveKeys.current.has(runKey)) return;
                liveKeys.current.add(runKey);
                setLives((ls) => [...ls, { runKey, planName: name, progress: null, timeline: [] }]);
              }}
            />
          )}
          {!live && sel?.kind === "report" && <ReportView key={sel.id} runId={sel.id} reports={reports} notify={props.notify} onDeleted={async () => { if ((await reload()) === null) return; setSel(null); }} />}
          {!live && (!sel || (sel.kind === "plan" && !selPlan)) && (
            <div className="empty">
              <div>
                <span className="empty-icon">
                  <Icon name="zap" size={22} />
                </span>
                <div className="big">Test under load with the same requests you send by hand.</div>
                <div className="sub">Every iteration uses the same preparation, auth signing and TLS rules as Send. Runs execute in a separate worker process.</div>
                <button className="btn primary" onClick={createPlan}>
                  <Icon name="plus" size={15} />
                  New load plan
                </button>
              </div>
            </div>
          )}
        </div>
      </section>
    </div>
  );
}

// ------------------------------------------------------------ plan editor

export function PlanEditor(props: {
  /** The shown workspace: a plan of another one is never saved or started from here. */
  workspaceId: string;
  plan: LoadPlan;
  /** The plan carries edits that are not saved yet. */
  unsaved?: boolean;
  /** Every edit, so the view can keep it across a workspace switch. */
  onChange?: (p: EditPlan) => void;
  /** `url` is the request's saved URL, whose host is shown beside a linked dataset's Choose new location…. */
  requests: { id: string; label: string; method: string; url?: string | null }[];
  environments: Environment[];
  datasets: Dataset[];
  onDatasetsChanged: () => void | Promise<unknown>;
  /** `sent` is the edit that was saved. */
  onSaved: (p: LoadPlan, sent: EditPlan) => void;
  onDeleted: () => void;
  /** Set for a plan that was never saved: it is discarded here instead of deleted. */
  onDiscard?: () => void;
  onStarted: (runKey: string, name: string) => void;
}) {
  const [p, setEdit] = useState<EditPlan>(() => editable(props.plan));
  const setP = (next: EditPlan) => {
    setEdit(next);
    props.onChange?.(next);
  };
  const [err, setErr] = useState<string | null>(null);
  const [pick, setPick] = useState("");
  const [preflight, setPreflight] = useState<LoadPreflight | null>(null);
  const [ack, setAck] = useState(false);
  const [datasetDlg, setDatasetDlg] = useState(false);
  const [deletingDataset, setDeletingDataset] = useState<Dataset | null>(null);
  const [check, setCheck] = useState<LoadPlanCheck | null>(null);
  const [jmxDlg, setJmxDlg] = useState(false);
  // A save, or a Run… (its save and preflight), is on its way: a new plan cannot be discarded meanwhile.
  const [saving, setSaving] = useState(false);
  // A Start load is on its way: a second one would start a second worker.
  const starting = useRef(false);
  const [startPending, setStartPending] = useState(false);
  const useMix = p.mix.length > 0;
  const dataset = props.datasets.find((d) => d.id === p.dataset_id);
  const requestKey = JSON.stringify([p.chain, p.mix.map((m) => m.request_id), p.connection_mode]);
  // What the plan measures (or why it is refused), re-checked as requests change. Nothing is sent.
  useEffect(() => {
    if (p.chain.length === 0 && p.mix.length === 0) {
      setCheck(null);
      return;
    }
    let stale = false;
    const t = setTimeout(() => {
      api
        .loadPlanCheck(p)
        .then((c) => !stale && setCheck(c))
        .catch(() => !stale && setCheck(null));
    }, 150);
    return () => {
      stale = true;
      clearTimeout(t);
    };
  }, [requestKey]);
  const protocols = useMemo(() => firstByKey(check?.protocols ?? []), [check]);
  const requestsById = useMemo(() => firstByKey(props.requests.map((r) => [r.id, r])), [props.requests]);
  const refused = !!check?.refusal;
  const w = p.workload;
  const setW = (workload: Workload) => setP({ ...p, workload });
  const label = (id: string) => requestsById.get(id)?.label ?? "(missing request)";

  const otherWorkspace = p.workspace_id !== props.workspaceId;
  const saveIt = async (rethrow = false): Promise<LoadPlan | null> => {
    setErr(null);
    if (otherWorkspace) {
      const msg = "This plan belongs to another workspace; switch back to it to save or run the plan.";
      setErr(msg);
      if (rethrow) throw new Error(msg);
      return null;
    }
    try {
      const sent = p;
      const saved = await api.saveLoadPlan(sent);
      // Edits typed while the save was on its way stay: only an unchanged
      // editor takes the saved copy; otherwise the edit takes just its stored
      // metadata. The view does the same to its draft (`onSaved`), whether or
      // not this editor is still shown.
      setEdit((cur) => (cur === sent ? editable(saved) : { ...cur, ...storedMeta(saved) }));
      props.onSaved(saved, sent);
      return saved;
    } catch (e) {
      const msg = String((e as Error).message);
      setErr(msg);
      if (rethrow) throw new Error(msg);
      return null;
    }
  };
  const whileSaving = async (work: () => Promise<unknown>) => {
    setSaving(true);
    try {
      await work();
    } finally {
      setSaving(false);
    }
  };

  return (
    <div className="page narrow">
      <div className="page-head">
        <input className="field title-input grow" aria-label="Plan name" value={p.name} onChange={(e) => setP({ ...p, name: e.target.value })} />
        <div className="page-actions">
          {props.unsaved && <span className="badge neutral">unsaved</span>}
          <button className="btn" disabled={otherWorkspace} title={otherWorkspace ? "This plan belongs to another workspace." : undefined} onClick={() => void whileSaving(saveIt)}>
            Save
          </button>
          <button
            className="btn primary"
            disabled={refused || otherWorkspace}
            title={refused ? "This plan cannot be load tested; see the refusal below." : undefined}
            onClick={() =>
              void whileSaving(async () => {
                const saved = await saveIt();
                if (!saved) return;
                try {
                  setAck(false);
                  setPreflight(await api.loadPreflight(saved.id));
                } catch (e) {
                  setErr(String((e as Error).message));
                }
              })
            }
          >
            <Icon name="play" size={12} />
            Run…
          </button>
          <button
            className="btn"
            disabled={otherWorkspace}
            title={otherWorkspace ? "This plan belongs to another workspace." : "Save the plan and write it as an Apache JMeter test plan (nothing is sent)"}
            onClick={() => setJmxDlg(true)}
          >
            Export to JMeter…
          </button>
          {props.onDiscard ? (
            <button
              className="btn ghost danger"
              title={saving ? "Wait until the plan is saved." : "Discard this unsaved plan"}
              disabled={saving}
              onClick={props.onDiscard}
            >
              Discard
            </button>
          ) : (
            <button
              className="btn ghost danger icon-btn"
              aria-label="Delete plan"
              title="Delete plan"
              disabled={otherWorkspace}
              onClick={async () => {
                if (otherWorkspace) return;
                setErr(null);
                try {
                  await api.deleteLoadPlan(p.id);
                } catch (e) {
                  // The plan is still stored: keep it, and its unsaved edits, open.
                  setErr(String((e as Error).message));
                  return;
                }
                props.onDeleted();
              }}
            >
              <Icon name="trash" />
            </button>
          )}
        </div>
      </div>
      {!p.trusted && <div className="warn-box">This plan was imported. Review it and save it before it can run.</div>}
      {err && <div className="bad-box">{err}</div>}

      <fieldset className="box">
        <legend>Requests</legend>
        <label className="check">
          <input
            type="checkbox"
            checked={useMix}
            onChange={(e) =>
              setP(e.target.checked ? { ...p, mix: p.chain.map((request_id) => ({ request_id, weight: 1 })), chain: [] } : { ...p, chain: p.mix.map((m) => m.request_id), mix: [] })
            }
          />
          Weighted mix (one request per iteration) instead of a sequential chain
        </label>
        {(useMix ? p.mix.length : p.chain.length) > 0 && (
          <div className="step-list">
            {!useMix &&
              p.chain.map((id, i) => (
                <div className="step-row" key={`${id}-${i}`}>
                  <span className="step-n">{i + 1}</span>
                  <ProtocolBadge protocol={protocols.get(id)} />
                  <span className="step-name">{label(id)}</span>
                  <button className="btn ghost small icon-btn" aria-label="Move up" title="Move up" disabled={i === 0} onClick={() => setP({ ...p, chain: swap(p.chain, i, i - 1) })}>
                    <Icon name="arrowUp" size={14} />
                  </button>
                  <button className="btn ghost small icon-btn" aria-label="Move down" title="Move down" disabled={i === p.chain.length - 1} onClick={() => setP({ ...p, chain: swap(p.chain, i, i + 1) })}>
                    <Icon name="arrowDown" size={14} />
                  </button>
                  <button className="btn ghost small icon-btn" aria-label="Remove" title="Remove" onClick={() => setP({ ...p, chain: p.chain.filter((_, j) => j !== i) })}>
                    <Icon name="x" size={14} />
                  </button>
                </div>
              ))}
            {useMix &&
              p.mix.map((m, i) => (
                <div className="step-row" key={`${m.request_id}-${i}`}>
                  <ProtocolBadge protocol={protocols.get(m.request_id)} />
                  <span className="step-name">{label(m.request_id)}</span>
                  <label className="lbl inline">
                    Weight
                    <input className="field mono tiny" value={m.weight ?? 1} onChange={(e) => setP({ ...p, mix: p.mix.map((x, j) => (j === i ? { ...x, weight: Number(e.target.value) || 0 } : x)) })} />
                  </label>
                  <button className="btn ghost small icon-btn" aria-label="Remove" title="Remove" onClick={() => setP({ ...p, mix: p.mix.filter((_, j) => j !== i) })}>
                    <Icon name="x" size={14} />
                  </button>
                </div>
              ))}
          </div>
        )}
        <div className="row nowrap">
          <select className="field grow" aria-label="Add request" value={pick} onChange={(e) => setPick(e.target.value)}>
            <option value="">Choose a saved request…</option>
            {props.requests.map((r) => (
              <option key={r.id} value={r.id}>
                {r.method} {r.label}
              </option>
            ))}
          </select>
          <button
            className="btn"
            disabled={!pick}
            onClick={() => {
              setP(useMix ? { ...p, mix: [...p.mix, { request_id: pick, weight: 1 }] } : { ...p, chain: [...p.chain, pick] });
              setPick("");
            }}
          >
            <Icon name="plus" size={14} />
            Add
          </button>
        </div>
        <p className="hint">Values extracted by earlier steps are available to later steps of the same iteration. Auth signatures, nonces and JWTs are generated fresh for every send.</p>
        <UnitBox check={check} />
      </fieldset>

      <fieldset className="box">
        <legend>Workload</legend>
        <div className="fields">
          <label className="lbl">
            Model
            <select
              className="field"
              value={w.model}
              onChange={(e) => {
                const m = e.target.value as Workload["model"];
                setW(
                  m === "closed_virtual_users"
                    ? { model: m, stages: [{ duration_secs: 30, target: 10 }], think_time_ms: 0 }
                    : m === "open_arrival_rate"
                      ? { model: m, stages: [{ duration_secs: 30, target: 50 }], max_in_flight: 200 }
                      : { model: m, iterations: 100, concurrency: 10 },
                );
              }}
            >
              <option value="closed_virtual_users">Closed — fixed virtual users</option>
              <option value="open_arrival_rate">Open — target arrival rate</option>
              <option value="iterations">Fixed number of iterations</option>
            </select>
          </label>
          {w.model === "closed_virtual_users" && <Num label="Think time (ms)" value={w.think_time_ms ?? 0} onChange={(v) => setW({ ...w, think_time_ms: v })} />}
          {w.model === "open_arrival_rate" && <Num label="Max in flight" value={w.max_in_flight} onChange={(v) => setW({ ...w, max_in_flight: v })} />}
          {w.model === "iterations" && (
            <>
              <Num label="Iterations" value={w.iterations} onChange={(v) => setW({ ...w, iterations: v })} />
              <Num label="Concurrency" value={w.concurrency} onChange={(v) => setW({ ...w, concurrency: v })} />
            </>
          )}
          <Num label="Warmup (s, excluded)" value={p.warmup_secs ?? 0} onChange={(v) => setP({ ...p, warmup_secs: v })} />
          <label className="lbl">
            Connections
            <select className="field" value={p.connection_mode ?? "persistent"} onChange={(e) => setP({ ...p, connection_mode: e.target.value as "persistent" })}>
              <option value="persistent">Reuse per virtual user</option>
              <option value="fresh">New connection per iteration</option>
            </select>
          </label>
        </div>
        {w.model !== "iterations" && (
          <StagesEditor stages={w.stages} unit={w.model === "open_arrival_rate" ? "arrivals/s" : "virtual users"} onChange={(stages) => setW({ ...w, stages })} />
        )}
        <p className="hint">
          {w.model === "closed_virtual_users"
            ? "Closed workloads slow down when responses slow down, so they understate overload. Use an open workload to hold a rate."
            : w.model === "open_arrival_rate"
              ? "Arrivals are scheduled independently of responses. Arrivals beyond the in-flight cap are dropped and counted, never queued."
              : "Runs a fixed number of iterations as fast as the concurrency allows."}
        </p>
      </fieldset>

      <fieldset className="box">
        <legend>Data and limits</legend>
        <div className="fields">
          <label className="lbl">
            Environment
            <select className="field" value={p.environment_id ?? ""} onChange={(e) => setP({ ...p, environment_id: e.target.value || null })}>
              <option value="">None</option>
              {props.environments.map((e) => (
                <option key={e.id} value={e.id}>
                  {e.name}
                </option>
              ))}
            </select>
          </label>
          <label className="lbl">
            Dataset (one row per iteration)
            <select className="field" value={p.dataset_id ?? ""} onChange={(e) => setP({ ...p, dataset_id: e.target.value || null })}>
              <option value="">None</option>
              {props.datasets.map((d) => (
                <option key={d.id} value={d.id}>
                  {d.name} ({d.format})
                </option>
              ))}
            </select>
          </label>
          <button className="btn" onClick={() => setDatasetDlg(true)}>
            <Icon name="file" size={14} />
            Add dataset…
          </button>
          {dataset && (
            <button className="btn ghost danger" disabled={otherWorkspace} onClick={() => setDeletingDataset(dataset)}>
              <Icon name="trash" size={14} />
              Delete dataset…
            </button>
          )}
        </div>
        {dataset?.attachment.kind === "linked_file" && (
          <LinkedFileBinding
            referrer={{ kind: "dataset", id: dataset.id }}
            path={dataset.attachment.path}
            urls={[...p.chain, ...p.mix.map((m) => m.request_id)].map((id) => requestsById.get(id)?.url)}
            onRelocated={async () => {
              // The saved dataset now names the new path: reload it so this shows that path.
              await props.onDatasetsChanged();
            }}
          />
        )}
        <label className="check">
          <input
            type="checkbox"
            checked={!!p.abort}
            onChange={(e) => setP({ ...p, abort: e.target.checked ? { max_failure_permille: 200, window_secs: 10 } : null })}
          />
          Abort when failures exceed a rate
        </label>
        {p.abort && (
          <div className="fields">
            <Num label="Max failures (%)" value={p.abort.max_failure_permille / 10} onChange={(v) => setP({ ...p, abort: { ...p.abort!, max_failure_permille: Math.round(v * 10) } })} />
            <Num label="Window (s)" value={p.abort.window_secs} onChange={(v) => setP({ ...p, abort: { ...p.abort!, window_secs: v } })} />
          </div>
        )}
      </fieldset>

      {deletingDataset && (
        <Modal
          title="Delete dataset"
          onClose={() => setDeletingDataset(null)}
          footer={
            <>
              <button className="btn" onClick={() => setDeletingDataset(null)}>
                Cancel
              </button>
              <button
                className="btn danger"
                onClick={async () => {
                  const d = deletingDataset;
                  setDeletingDataset(null);
                  setErr(null);
                  try {
                    await api.deleteDataset(d.id);
                  } catch (e) {
                    setErr(String((e as Error).message));
                    return;
                  }
                  if (p.dataset_id === d.id) setP({ ...p, dataset_id: null });
                  await props.onDatasetsChanged();
                }}
              >
                Delete
              </button>
            </>
          }
        >
          <p>
            Delete the dataset “{deletingDataset.name}” from this workspace? Its stored data is removed; a linked file stays where it is. Other load plans and
            scenarios that use it cannot run until they name another dataset.
          </p>
        </Modal>
      )}

      {datasetDlg && (
        <DatasetDialog
          workspaceId={p.workspace_id}
          onClose={() => setDatasetDlg(false)}
          onAdded={(d) => {
            setDatasetDlg(false);
            props.onDatasetsChanged();
            setP({ ...p, dataset_id: d.id });
          }}
        />
      )}

      {jmxDlg && (
        <JmeterExportDialog key={p.workspace_id} workspaceId={p.workspace_id} planName={p.name} save={() => saveIt(true)} onClose={() => setJmxDlg(false)} />
      )}

      {preflight && (
        <Modal
          title="Confirm load run"
          onClose={() => setPreflight(null)}
          footer={
            <>
              <button className="btn" onClick={() => setPreflight(null)}>
                Cancel
              </button>
              <button
                className="btn primary"
                disabled={!ack || otherWorkspace || startPending}
                onClick={async () => {
                  if (otherWorkspace || starting.current) return;
                  starting.current = true;
                  setStartPending(true);
                  const name = p.name;
                  try {
                    const key = await api.loadRunStart(p.id, true);
                    setPreflight(null);
                    props.onStarted(key, name);
                  } catch (e) {
                    setErr(String((e as Error).message));
                    setPreflight(null);
                  } finally {
                    starting.current = false;
                    setStartPending(false);
                  }
                }}
              >
                <Icon name="play" size={12} />
                Start load
              </button>
            </>
          }
        >
          <table className="grid">
            <tbody>
              <tr>
                <td className="k">Destinations</td>
                <td className="v">
                  {preflight.destinations.map((d) => (
                    <div key={d}>{d}</div>
                  ))}
                </td>
              </tr>
              <tr>
                <td className="k">Load unit</td>
                <td className="v">
                  <div>{preflight.unit_label}</div>
                  <div className="faint">{preflight.semantics.completed_means}</div>
                </td>
              </tr>
              <tr>
                <td className="k">Workload</td>
                <td className="v">{preflight.workload}</td>
              </tr>
              <tr>
                <td className="k">Planned duration</td>
                <td className="v">{preflight.max_duration_secs ? `${preflight.max_duration_secs} s` : "until the iterations finish"}</td>
              </tr>
              {preflight.dataset_rows != null && (
                <tr>
                  <td className="k">Dataset rows</td>
                  <td className="v">{preflight.dataset_rows}</td>
                </tr>
              )}
            </tbody>
          </table>
          {preflight.warnings.map((w) => (
            <div className="warn-box" key={w}>
              {w}
            </div>
          ))}
          <label className="check top ack">
            <input type="checkbox" checked={ack} onChange={(e) => setAck(e.target.checked)} />
            <span>I own these destinations or am authorized to load-test them, and I accept that this run sends real traffic.</span>
          </label>
        </Modal>
      )}
    </div>
  );
}

function ProtocolBadge({ protocol }: { protocol?: Protocol }) {
  return protocol ? <span className="badge">{PROTOCOL_LABEL[protocol]}</span> : null;
}

/** The plan's load unit and its definitions, or the typed refusal (LOAD-013). */
export function UnitBox({ check }: { check: LoadPlanCheck | null }) {
  if (!check) return null;
  if (check.refusal) {
    return (
      <div className="bad-box" role="alert" data-testid="load-refusal">
        <b>Not supported for load</b> <span className="mono">({check.refusal.code})</span>: {check.refusal.message}
      </div>
    );
  }
  if (!check.unit || !check.semantics) return null;
  const s = check.semantics;
  return (
    <div className="ok-box" data-testid="load-unit">
      <b>Load unit: {check.unit_label}</b> — every count, rate and latency is per {s.unit_singular}.
      <ul>
        <li>Completed: {s.completed_means}</li>
        <li>Success: {s.success_means}</li>
        <li>Latency: {s.latency_means}</li>
        <li>Connections: {s.connection_mode_means}</li>
      </ul>
    </div>
  );
}

function swap<T>(a: T[], i: number, j: number): T[] {
  const b = [...a];
  [b[i], b[j]] = [b[j], b[i]];
  return b;
}

function StagesEditor(props: { stages: Stage[]; unit: string; onChange: (s: Stage[]) => void }) {
  return (
    <div className="col">
      {props.stages.map((s, i) => (
        <div className="stage-row" key={i}>
          <span className="stage-n">Stage {i + 1}</span>
          <Num label="Duration (s)" value={s.duration_secs} onChange={(v) => props.onChange(props.stages.map((x, j) => (j === i ? { ...x, duration_secs: v } : x)))} />
          <Num label={`Ramp to (${props.unit})`} value={s.target} onChange={(v) => props.onChange(props.stages.map((x, j) => (j === i ? { ...x, target: v } : x)))} />
          <button className="btn ghost icon-btn end" aria-label="Remove stage" title="Remove stage" disabled={props.stages.length === 1} onClick={() => props.onChange(props.stages.filter((_, j) => j !== i))}>
            <Icon name="x" />
          </button>
        </div>
      ))}
      <button className="btn small start" onClick={() => props.onChange([...props.stages, { ...props.stages[props.stages.length - 1] }])}>
        <Icon name="plus" size={14} />
        Stage (ramp, step or spike)
      </button>
    </div>
  );
}

/** A number field that keeps the text as typed ("12.", or empty while retyping). */
function Num(props: { label: string; value: number; onChange: (v: number) => void }) {
  const [text, setText] = useState(String(props.value));
  // The text follows the value only when the value changes from elsewhere.
  useEffect(() => {
    if ((Number(text) || 0) !== props.value) setText(String(props.value));
  }, [props.value, text]);
  return (
    <label className="lbl">
      {props.label}
      <input
        className="field mono num"
        inputMode="numeric"
        value={text}
        onChange={(e) => {
          setText(e.target.value);
          props.onChange(Number(e.target.value) || 0);
        }}
      />
    </label>
  );
}

function DatasetDialog(props: { workspaceId: string; onClose: () => void; onAdded: (d: Dataset) => void }) {
  const [file, setFile] = useState<FileGrant | null>(null);
  const [name, setName] = useState("");
  const [sensitive, setSensitive] = useState("");
  const [err, setErr] = useState<string | null>(null);
  return (
    <Modal
      title="Add dataset"
      onClose={props.onClose}
      footer={
        <button
          className="btn primary"
          disabled={!file || !name.trim()}
          onClick={async () => {
            try {
              props.onAdded(await api.addDataset(props.workspaceId, file!.token, name.trim(), sensitive.split(",").map((s) => s.trim()).filter(Boolean)));
            } catch (e) {
              setErr(String((e as Error).message));
            }
          }}
        >
          Add
        </button>
      }
    >
      <div className="row nowrap">
        <button
          className="btn"
          data-autofocus
          onClick={async () => {
            try {
              const f = await api.chooseFile("dataset", { filters: [{ name: "CSV or JSON", extensions: ["csv", "json"] }] });
              if (f) {
                setFile(f);
                if (!name) setName(f.file_name);
              }
            } catch (e) {
              setErr(String((e as Error).message));
            }
          }}
        >
          <Icon name="file" size={14} />
          Choose CSV/JSON…
        </button>
        <span className={`path-chip grow${file ? "" : " none"}`} title={file?.file_name}>
          {file?.file_name ?? "No file selected"}
        </span>
      </div>
      <label className="lbl">
        Name
        <input className="field" value={name} onChange={(e) => setName(e.target.value)} />
      </label>
      <label className="lbl">
        Sensitive columns (comma-separated; masked and redacted from reports)
        <input className="field mono" value={sensitive} onChange={(e) => setSensitive(e.target.value)} />
      </label>
      <p className="hint">The file is copied into encrypted storage. Columns become variables named after the header, e.g. {"{{user_id}}"}.</p>
      {err && <div className="bad-box">{err}</div>}
    </Modal>
  );
}

// ------------------------------------------------------------- live run

type Live = { runKey: string; planName: string; progress: LoadProgress | null; timeline: TimeBucket[] };

/** The Apache JMeter release exported plans target (`anvil_jmeter::JMETER_VERSION`). */
const JMETER_VERSION = "5.6.3";

export type JmeterShell = "posix" | "powershell";

/** Quote `s` verbatim for POSIX `sh` (`'...'`, no `$` or backtick expansion). */
export const quotePosix = (s: string) => `'${s.replace(/'/g, "'\\''")}'`;

/**
 * Quote `s` verbatim for Windows PowerShell (`'...'`, no `$` or backtick
 * expansion). PowerShell treats ASCII and Unicode typographic apostrophes as
 * single-quote delimiters, so all five are doubled.
 */
export const quotePowerShell = (s: string) => `'${s.replace(/['\u2018\u2019\u201a\u201b]/g, "$&$&")}'`;

export function defaultJmeterShell(): JmeterShell {
  return typeof navigator !== "undefined" && /\bwin/i.test(navigator.platform || navigator.userAgent || "") ? "powershell" : "posix";
}

/** Fresh per-run result filename so repeated JMeter runs never append to an earlier file. */
export function freshJtlName(planFile = "plan.jmx", now = new Date(), nonce?: string): string {
  const stem = planFile.replace(/\.jmx$/i, "").replace(/[^A-Za-z0-9_-]+/g, "-").replace(/^-+|-+$/g, "").slice(0, 32) || "results";
  const pad = (n: number) => String(n).padStart(2, "0");
  const stamp = `${now.getUTCFullYear()}${pad(now.getUTCMonth() + 1)}${pad(now.getUTCDate())}-${pad(now.getUTCHours())}${pad(now.getUTCMinutes())}${pad(now.getUTCSeconds())}`;
  const randomHex32 = () => Math.floor(Math.random() * 0x1_0000_0000).toString(16).padStart(8, "0");
  const unique =
    nonce ??
    (typeof globalThis.crypto?.randomUUID === "function"
      ? globalThis.crypto.randomUUID()
      : `${randomHex32()}${randomHex32()}`);
  return `${stem}-results-${stamp}-${unique}.jtl`;
}

/**
 * The command that runs an exported plan, from the folder the plan was saved in.
 * Uses verbatim single-quote escaping for the labeled shell (POSIX `sh` on
 * macOS/Linux, PowerShell on Windows) so `$` and backticks in file names are
 * never expanded, and a fresh `.jtl` file name so runs are never combined.
 * The renderer never learns where the files were saved, so the secrets file
 * (which can be in another folder) is named by a placeholder for its full path.
 */
export function jmeterCommand(
  o: JmxExportOutcome,
  resultsFile = freshJtlName(o.written[0] ?? "plan.jmx"),
  shell: JmeterShell = defaultJmeterShell(),
): string {
  const quote = shell === "powershell" ? quotePowerShell : quotePosix;
  const r = o.report;
  // On Windows, invoke java with ApacheJMeter.jar directly so jmeter.bat never
  // re-parses single-quoted filenames through cmd.exe; fall back to the jar
  // beside `jmeter` on PATH when JMETER_HOME is unset.
  const bin =
    shell === "powershell"
      ? "& java -jar $(if ($env:JMETER_HOME) { Join-Path $env:JMETER_HOME 'bin\\ApacheJMeter.jar' } else { Join-Path (Split-Path -Parent (Get-Command jmeter -ErrorAction Stop).Source) 'ApacheJMeter.jar' })"
      : "jmeter";
  let cmd = `${bin} -n -t ${quote(o.written[0] ?? "plan.jmx")} -l ${quote(resultsFile)}`;
  if (r?.secrets_written && o.written.length > 1) cmd += ` -q ${quote(`<full path of ${o.written[o.written.length - 1]}>`)}`;
  for (const [k, v] of r?.jmeter_properties ?? []) cmd += ` ${quote(`-J${k}=${v}`)}`;
  return cmd;
}

/**
 * Export to JMeter… (LOAD-012): saves the plan, asks where to write the test
 * plan (and, only when chosen, the owner-only secrets file), and shows what
 * was written and what differs, or every reason the plan was refused.
 */
export function JmeterExportDialog(props: { workspaceId?: string; planName: string; save: () => Promise<LoadPlan | null>; onClose: () => void }) {
  const [secrets, setSecrets] = useState(false);
  const [replaceDataset, setReplaceDataset] = useState(false);
  const [busy, setBusy] = useState(false);
  const [err, setErr] = useState<string | null>(null);
  const [outcome, setOutcome] = useState<JmxExportOutcome | null>(null);
  const [resultsFile, setResultsFile] = useState<string>("results.jtl");
  const opRef = useRef(0);
  useLayoutEffect(() => {
    opRef.current += 1;
    return () => {
      opRef.current += 1;
    };
  }, [props.workspaceId]);
  const shell = defaultJmeterShell();
  const base = props.planName.replace(NON_FILE_NAME_CHARS, "_") || "plan";
  const run = async () => {
    const op = ++opRef.current;
    setErr(null);
    setOutcome(null);
    setBusy(true);
    try {
      const saved = await props.save();
      if (!saved || opRef.current !== op) return;
      const file = await api.chooseFile("jmeter_export", { file_name: `${base}.jmx`, filters: [{ name: "JMeter test plan", extensions: ["jmx"] }] });
      if (!file || opRef.current !== op) return;
      let secretsFile: FileGrant | null = null;
      if (secrets) {
        secretsFile = await api.chooseFile("jmeter_secrets_export", { file_name: `${base}.secrets.properties` });
        if (!secretsFile || opRef.current !== op) return;
      }
      const res = await api.exportJmx(saved.id, file.token, secretsFile?.token ?? null, replaceDataset);
      if (opRef.current !== op) return;
      setResultsFile(freshJtlName(res.written[0] ?? `${base}.jmx`));
      setOutcome(res);
    } catch (e) {
      if (opRef.current === op) setErr(String((e as Error).message));
    } finally {
      if (opRef.current === op) setBusy(false);
    }
  };
  const report = outcome?.report;
  return (
    <Modal
      title="Export to JMeter"
      wide
      onClose={props.onClose}
      footer={
        <>
          <button className="btn" onClick={props.onClose}>
            Close
          </button>
          {!report && (
            <button className="btn primary" disabled={busy} onClick={() => void run()}>
              Choose file and export…
            </button>
          )}
        </>
      }
    >
      {!report && (
        <>
          <p>
            Saves the plan and writes it as an Apache JMeter {JMETER_VERSION} test plan (.jmx) for <code>jmeter -n</code>, with its dataset beside it. Nothing
            is sent. Settings JMeter cannot reproduce are refused or listed. A request Anvil sends with certificate verification is refused, because JMeter
            accepts any certificate.
          </p>
          <label className="check top">
            <input type="checkbox" checked={secrets} onChange={(e) => setSecrets(e.target.checked)} />
            <span>
              Also write the plan&apos;s secrets to a separate properties file that only you can read, for <code>jmeter -q</code>. Without it the test plan
              names the properties and stops before any traffic until they are set. Not available on Windows, where a new file inherits its folder&apos;s
              access.
            </span>
          </label>
          <label className="check top">
            <input type="checkbox" checked={replaceDataset} onChange={(e) => setReplaceDataset(e.target.checked)} />
            <span>Replace the dataset file beside the test plan (&lt;name&gt;.dataset.csv) if one already exists.</span>
          </label>
        </>
      )}
      {err && (
        <div className="bad-box" role="alert">
          {err}
        </div>
      )}
      {outcome && outcome.refused.length > 0 && (
        <div className="bad-box" role="alert" data-testid="jmx-refused">
          <div>The plan cannot be exported to JMeter; nothing was written:</div>
          <ul>
            {outcome.refused.map((r, i) => (
              <li key={i}>
                {r.request ? `${r.request}: ` : ""}
                {r.message} ({r.code})
              </li>
            ))}
          </ul>
        </div>
      )}
      {outcome && report && (
        <div data-testid="jmx-exported">
          <p>Exported to {outcome.written.join(", ")}.</p>
          <p>
            Run ({shell === "powershell" ? "PowerShell" : "POSIX sh"}), in the folder you saved {outcome.written[0]} in:{" "}
            <code data-testid="jmx-command">{jmeterCommand(outcome, resultsFile, shell)}</code>. Then import{" "}
            <code>{resultsFile}</code> with Import under Reports.
          </p>
          {report.secret_properties.length > 0 && (
            <div className={report.secrets_written ? "faint" : "warn-box"}>
              {report.secrets_written
                ? "The secrets file holds the values of these properties; keep it private and delete it after the run:"
                : "Set these properties (for example in a file passed with -q), or the test plan stops before any traffic:"}
              <ul>
                {report.secret_properties.map((p) => (
                  <li key={p.name}>
                    <code>{p.name}</code> ({p.purpose})
                  </li>
                ))}
              </ul>
            </div>
          )}
          {report.differences.length > 0 && (
            <>
              <p className="hint">What JMeter does differently:</p>
              <ul data-testid="jmx-differences">
                {report.differences.map((d) => (
                  <li key={d}>{d}</li>
                ))}
              </ul>
            </>
          )}
        </div>
      )}
    </Modal>
  );
}

/** Import JMeter results… (LOAD-012): a JTL file becomes a report of the workspace, optionally of the plan it was exported from. */
export function JtlImportDialog(props: {
  workspaceId: string;
  plans: LoadPlan[];
  onClose: () => void;
  onImported: (workspaceId: string, runId: string) => void;
}) {
  const [planId, setPlanId] = useState("");
  const [version, setVersion] = useState("");
  const [busy, setBusy] = useState(false);
  const [err, setErr] = useState<string | null>(null);
  const opRef = useRef(0);
  useLayoutEffect(() => {
    opRef.current += 1;
    return () => {
      opRef.current += 1;
    };
  }, [props.workspaceId]);
  const choose = async () => {
    const ws = props.workspaceId;
    const op = ++opRef.current;
    setErr(null);
    setBusy(true);
    try {
      const f = await api.chooseFile("jtl_import", { filters: [{ name: "JMeter results", extensions: ["jtl", "csv", "xml"] }] });
      if (!f || opRef.current !== op) return;
      const runId = await api.importJtl(ws, f.token, planId || null, version.trim() || null);
      if (opRef.current !== op) return;
      props.onImported(ws, runId);
    } catch (e) {
      if (opRef.current === op) setErr(String((e as Error).message));
    } finally {
      if (opRef.current === op) setBusy(false);
    }
  };
  return (
    <Modal
      title="Import JMeter results"
      onClose={props.onClose}
      footer={
        <>
          <button className="btn" onClick={props.onClose}>
            Cancel
          </button>
          <button className="btn primary" disabled={busy} onClick={() => void choose()}>
            Choose results file…
          </button>
        </>
      }
    >
      <p>
        A JMeter result file (CSV or XML JTL) becomes a load report. Each sample counts as one HTTP request. With the plan it was exported from, the report
        compares with that plan&apos;s Anvil runs. The comparison names the different engine and withholds latency deltas.
      </p>
      <label className="lbl">
        Exported from plan
        <select className="field" value={planId} onChange={(e) => setPlanId(e.target.value)}>
          <option value="">(none)</option>
          {props.plans.map((p) => (
            <option key={p.id} value={p.id}>
              {p.name}
            </option>
          ))}
        </select>
      </label>
      <label className="lbl">
        JMeter version (optional)
        <input className="field" value={version} placeholder={JMETER_VERSION} onChange={(e) => setVersion(e.target.value)} />
      </label>
      {err && (
        <div className="bad-box" role="alert">
          {err}
        </div>
      )}
    </Modal>
  );
}

function LivePanel(props: { live: Live; onCancel: () => void }) {
  const p = props.live.progress;
  const c = p?.snapshot.counts;
  const u = p?.snapshot.requests;
  const [, many] = unitWords(p?.snapshot.protocol);
  return (
    <div className="page">
      <div className="page-head">
        <div className="page-titles">
          <div className="page-title">
            <h2>{props.live.planName}</h2>
            <span className="badge accent">
              <span className="live-dot" />
              {p ? humanize(p.phase) : "starting worker…"}
            </span>
          </div>
          <div className="page-meta">{p ? `${p.elapsed_secs.toFixed(0)} s elapsed` : "Waiting for the worker process…"}</div>
        </div>
        <div className="page-actions">
          <button className="btn" onClick={props.onCancel}>
            <Icon name="stop" size={12} />
            Stop run
          </button>
        </div>
      </div>
      <div className="progress" />
      {p && c && (
        <>
          <div className="cards">
            <Card label="Achieved rate (iterations/s)" value={`${p.snapshot.achieved_rate_per_sec.toFixed(1)}/s`} sub={p.snapshot.offered_rate_per_sec != null ? `offered ${p.snapshot.offered_rate_per_sec.toFixed(1)}/s` : undefined} />
            <Card label="In flight" value={String(p.in_flight)} />
            <Card label="Iterations started" value={String(c.started)} sub={c.dropped ? `${c.dropped} dropped` : undefined} />
            {u && <Card label={`${cap(many)} completed`} value={String(u.completed)} sub={`${u.started} started`} />}
            {u && (
              // Distinct failed units: the failure-latency distribution holds
              // one entry per failed non-timeout unit (assertion-only failures
              // included), so this never double-counts the overlapping
              // application/assertion subsets.
              <Card label={`Failed ${many}`} value={String(p.snapshot.latency_failure.count + u.timeouts)} bad={p.snapshot.latency_failure.count + u.timeouts > 0} />
            )}
            {p.snapshot.latency_success.count === 0 ? (
              <Card label="p95 (success)" value="—" sub={`no successful ${many} yet`} />
            ) : (
              <Card label="p95 (success)" value={fmtUs(p.snapshot.latency_success.p95_us)} sub={`p99 ${fmtUs(p.snapshot.latency_success.p99_us)}`} />
            )}
          </div>
          {p.snapshot.protocol && <ProtocolCards p={p.snapshot.protocol} />}
          <Timeline buckets={props.live.timeline.filter(Boolean)} />
        </>
      )}
      <p className="hint">Traffic runs in a separate worker process. Stopping lets in-flight requests drain briefly, then produces a partial report.</p>
    </div>
  );
}

function Card(props: { label: string; value: string; sub?: string; bad?: boolean }) {
  return (
    <div className={`card${props.bad ? " bad" : ""}`}>
      <div className="card-label" title={props.label}>
        {props.label}
      </div>
      <div className="card-value">{props.value}</div>
      {props.sub && (
        <div className="card-sub" title={props.sub}>
          {props.sub}
        </div>
      )}
    </div>
  );
}

function Timeline({ buckets }: { buckets: TimeBucket[] }) {
  if (buckets.length < 2) return <div className="empty-note">The timeline appears after the first seconds of measurement.</div>;
  const W = 760;
  const H = 150;
  const top = 8;
  const bottom = H - 18;
  const maxRate = Math.max(1, ...buckets.map((b) => b.started));
  const maxP99 = Math.max(1, ...buckets.map((b) => b.p99_us));
  const x = (i: number) => (i / (buckets.length - 1)) * (W - 16) + 8;
  const y = (v: number, max: number) => bottom - (v / max) * (bottom - top);
  const line = (f: (b: TimeBucket) => number, max: number) => buckets.map((b, i) => `${x(i)},${y(f(b), max)}`).join(" ");
  const failed = buckets.some((b) => b.failures > 0);
  return (
    <figure className="chart">
      <svg viewBox={`0 0 ${W} ${H}`} width="100%" role="img" aria-label="Started per second and p99 latency over time">
        {[0.25, 0.5, 0.75, 1].map((f) => (
          <line key={f} x1="8" x2={W - 8} y1={y(f, 1)} y2={y(f, 1)} stroke="var(--border)" strokeWidth="1" />
        ))}
        <line x1="8" x2={W - 8} y1={bottom} y2={bottom} stroke="var(--border-strong)" strokeWidth="1" />
        <polyline fill="none" stroke="var(--blue)" strokeWidth="2" strokeLinejoin="round" points={line((b) => b.started, maxRate)} />
        <polyline fill="none" stroke="var(--accent)" strokeWidth="1.5" strokeDasharray="4 3" strokeLinejoin="round" points={line((b) => b.p99_us, maxP99)} />
        {buckets.map((b, i) => (b.failures > 0 ? <circle key={i} cx={x(i)} cy={H - 8} r="3" fill="var(--bad)" /> : null))}
      </svg>
      <figcaption className="chart-legend">
        <span>
          <i className="sw-rate" />
          Started per second (max {maxRate})
        </span>
        <span>
          <i className="dashed sw-p99" />
          p99 latency (max {fmtUs(maxP99)})
        </span>
        {failed && (
          <span>
            <i className="dot sw-fail" />
            Seconds with failures
          </span>
        )}
      </figcaption>
    </figure>
  );
}

// --------------------------------------------------------------- report

const NON_FILE_NAME_CHARS = /[^\w.-]+/g;

export function ReportView(props: { runId: string; reports: LoadReportSummary[]; notify: (m: string) => void; onDeleted: () => void }) {
  const [r, setR] = useState<LoadReport | null>(null);
  const [cmpWith, setCmpWith] = useState("");
  const [cmp, setCmp] = useState<LoadComparison | null>(null);
  const [err, setErr] = useState<string | null>(null);
  useEffect(() => {
    let alive = true;
    setErr(null);
    api.loadReport(props.runId).then(
      (x) => alive && setR(x),
      (e) => alive && setErr(String((e as Error).message)),
    );
    return () => {
      alive = false;
    };
  }, [props.runId]);
  if (!r)
    return err ? (
      <div className="bad-box" role="alert">
        The report could not be read: {err}
      </div>
    ) : (
      <div className="faint">Loading report…</div>
    );
  const c = r.counts;
  const u = r.requests ?? NO_UNITS;
  const [, many] = unitWords(r.protocol_metrics);
  const exportAs = async (format: "json" | "csv" | "timeline_csv" | "html") => {
    const ext = format === "html" ? "html" : format === "json" ? "json" : "csv";
    try {
      const file = await api.chooseFile("load_report_export", {
        file_name: `anvil-load-${r.plan.name.replace(NON_FILE_NAME_CHARS, "_")}-${r.started_at.slice(0, 10)}.${format === "timeline_csv" ? "timeline.csv" : ext}`,
      });
      if (!file) return;
      const n = await api.exportLoadReport(r.run_id, format, file.token);
      props.notify(`Exported ${fmtBytes(n)} to ${file.file_name}`);
    } catch (e) {
      props.notify(`Export failed: ${String((e as Error).message)}`);
    }
  };
  return (
    <div className="page">
      <div className="page-head">
        <div className="page-titles">
          <div className="page-title">
            <h2>{r.plan.name}</h2>
            <span className={`badge ${r.completion === "completed" && !r.partial ? "ok" : "warn"}`}>{humanize(r.completion)}</span>
            {r.partial && <span className="badge warn">partial report</span>}
            {r.engine === "apache-jmeter" && <span className="badge neutral">imported from JMeter</span>}
          </div>
          <div className="page-meta">
            {new Date(r.started_at).toLocaleString()} → {new Date(r.finished_at).toLocaleTimeString()}
            {r.workload_label ? ` · ${r.workload_label}` : ""}
          </div>
          <div className="page-meta">
            <Icon name="globe" size={12} /> {r.destination_summary.join(", ")}
          </div>
        </div>
        <div className="page-actions">
          <div className="btn-group" role="group" aria-label="Export report">
            <button className="btn small" title="Export as HTML" onClick={() => void exportAs("html")}>
              <Icon name="upload" size={13} />
              HTML
            </button>
            <button className="btn small" title="Export as JSON" onClick={() => void exportAs("json")}>
              JSON
            </button>
            <button className="btn small" title="Export as CSV" onClick={() => void exportAs("csv")}>
              CSV
            </button>
            <button className="btn small" title="Export the per-second timeline as CSV" onClick={() => void exportAs("timeline_csv")}>
              Timeline CSV
            </button>
          </div>
          <button
            className="btn small ghost danger"
            onClick={async () => {
              try {
                await api.deleteLoadReport(r.run_id);
              } catch (e) {
                props.notify(String((e as Error).message));
                return;
              }
              props.onDeleted();
            }}
          >
            <Icon name="trash" size={13} />
            Delete
          </button>
        </div>
      </div>
      <div className="cards">
        <Card label="Achieved rate (iterations/s)" value={`${r.achieved_rate_per_sec.toFixed(1)}/s`} sub={r.offered_rate_per_sec != null ? `offered ${r.offered_rate_per_sec.toFixed(1)}/s` : undefined} />
        <Card label="Iterations started" value={String(c.started)} sub={c.dropped ? `${c.dropped} dropped (in-flight cap)` : undefined} />
        <Card label={`${cap(many)} started`} value={String(u.started)} />
        <Card label={`${cap(many)} completed`} value={String(u.completed)} />
        <Card label="Transport failures" value={String(u.transport_failures)} bad={u.transport_failures > 0} />
        <Card label="Timeouts" value={String(u.timeouts)} bad={u.timeouts > 0} />
        <Card label="Application failures" value={String(u.application_failures)} bad={u.application_failures > 0} />
        <Card label="Assertion failures" value={String(u.assertion_failures)} bad={u.assertion_failures > 0} />
      </div>
      {r.protocol_metrics && <ProtocolPanel p={r.protocol_metrics} requests={u} />}
      <h4 className="section-title">Latency</h4>
      <table className="grid metrics">
        <thead>
          <tr>
            <th>Distribution</th>
            <th>count</th>
            <th>p50</th>
            <th>p90</th>
            <th>p95</th>
            <th>p99</th>
            <th>max</th>
          </tr>
        </thead>
        <tbody>
          {[
            [`Successful ${many}`, r.latency_success],
            [`Failed ${many} (to failure point)`, r.latency_failure],
          ].map(([name, l]) => {
            const L = l as LoadReport["latency_success"];
            return (
              <tr key={name as string}>
                <td>{name as string}</td>
                <td className="v">{L.count}</td>
                {L.count === 0 ? (
                  <td className="v faint" colSpan={5}>
                    — (no samples)
                  </td>
                ) : (
                  <>
                    <td className="v">{fmtUs(L.p50_us)}</td>
                    <td className="v">{fmtUs(L.p90_us)}</td>
                    <td className="v">{fmtUs(L.p95_us)}</td>
                    <td className="v">{fmtUs(L.p99_us)}</td>
                    <td className="v">{fmtUs(L.max_us)}</td>
                  </>
                )}
              </tr>
            );
          })}
        </tbody>
      </table>
      <p className="hint">
        {r.protocol_metrics ? `${r.protocol_metrics.semantics.latency_means} ` : ""}Timeouts are censored (their true latency is unknown) and excluded from both distributions; they are counted above. Percentiles cover
        successful {many} only and come from merged HDR histograms, never averaged.
      </p>
      <h4 className="section-title">Timeline</h4>
      <Timeline buckets={r.timeline} />
      <div className="split-2">
        <div className="col">
          <h4 className="section-title">Status codes</h4>
          {r.status_distribution.length === 0 && <div className="faint small-text">No responses.</div>}
          <table className="grid metrics compact">
            <tbody>
              {r.status_distribution.map(([code, n]) => (
                <tr key={String(code)}>
                  <td>
                    <span className={`status-pill s${String(code)[0]}`}>{String(code)}</span>
                  </td>
                  <td className="v">{String(n)}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
        <div className="col">
          <h4 className="section-title">Failure categories (redacted samples)</h4>
          {r.failure_categories.length === 0 && <div className="faint small-text">None.</div>}
          {r.failure_categories.map((f) => (
            <details key={f.category} className="failure-cat">
              <summary>
                {humanize(f.category)} <span className="badge bad">{f.count}</span>
              </summary>
              <ul className="plain-list">
                {f.examples.map((x, i) => (
                  <li key={i} className="mono">
                    {x}
                  </li>
                ))}
              </ul>
            </details>
          ))}
        </div>
      </div>
      <details>
        <summary>Load generator health</summary>
        <table className="grid">
          <tbody>
            <tr>
              <td className="k">Peak CPU</td>
              <td className="v">{r.generator.peak_cpu_percent != null ? `${r.generator.peak_cpu_percent.toFixed(0)}%` : "not measured"}</td>
            </tr>
            <tr>
              <td className="k">Peak memory</td>
              <td className="v">{fmtBytes(r.generator.peak_rss_bytes)}</td>
            </tr>
            <tr>
              <td className="k">Schedule lag p99 / max</td>
              {/* Only an open workload schedules arrivals; elsewhere the lag fields hold no measurement. */}
              {r.plan.workload.model === "open_arrival_rate" ? (
                <td className="v">
                  {fmtUs(r.generator.p99_schedule_lag_us)} / {fmtUs(r.generator.max_schedule_lag_us)}
                </td>
              ) : (
                <td className="v faint">not measured (no arrival schedule)</td>
              )}
            </tr>
            <tr>
              <td className="k">Bytes sent / received</td>
              <td className="v">
                {fmtBytes(r.bytes_sent)} / {fmtBytes(r.bytes_received)}
              </td>
            </tr>
          </tbody>
        </table>
      </details>
      {r.notes.length > 0 && (
        <div className="col">
          {r.notes.map((n, i) => (
            <div className="warn-box" key={i}>
              {n}
            </div>
          ))}
        </div>
      )}
      <div className="row nowrap compare-row">
        <select className="field grow" aria-label="Compare with" value={cmpWith} onChange={(e) => setCmpWith(e.target.value)}>
          <option value="">Compare with another run…</option>
          {props.reports
            .filter((x) => x.run_id !== r.run_id)
            .map((x) => (
              <option key={x.run_id} value={x.run_id}>
                {x.plan_name} · {new Date(x.started_at).toLocaleString()}
              </option>
            ))}
        </select>
        <button
          className="btn"
          disabled={!cmpWith}
          onClick={async () => {
            try {
              setCmp(await api.compareLoadReports(r.run_id, cmpWith));
            } catch (e) {
              props.notify(`Could not compare the runs: ${String((e as Error).message)}`);
            }
          }}
        >
          Compare
        </button>
      </div>
      {cmp && (
        <div className={cmp.compatible ? "ok-box" : "warn-box"}>
          <div>{cmp.summary}</div>
          {cmp.differences.length > 0 && (
            <ul>
              {cmp.differences.map((d, i) => (
                <li key={i}>
                  <b>{d.aspect}</b>: {d.a} → {d.b} — {d.explanation}
                </li>
              ))}
            </ul>
          )}
        </div>
      )}
    </div>
  );
}

// ------------------------------------------------------------ protocol

function Rows(props: { rows: [string, string][]; testid?: string }) {
  return (
    <table className="grid" data-testid={props.testid}>
      <tbody>
        {props.rows.map(([k, v]) => (
          <tr key={k}>
            <td className="k">{k}</td>
            <td className="v">{v}</td>
          </tr>
        ))}
      </tbody>
    </table>
  );
}

function LatencyRows(props: { rows: [string, LatencySummary][] }) {
  return (
    <table className="grid metrics">
      <thead>
        <tr>
          <th>Distribution</th>
          <th>count</th>
          <th>p50</th>
          <th>p90</th>
          <th>p99</th>
          <th>max</th>
        </tr>
      </thead>
      <tbody>
        {props.rows.map(([name, l]) => (
          <tr key={name}>
            <td>{name}</td>
            <td className="v">{l.count}</td>
            <td className="v">{pct(l, l.p50_us)}</td>
            <td className="v">{pct(l, l.p90_us)}</td>
            <td className="v">{pct(l, l.p99_us)}</td>
            <td className="v">{pct(l, l.max_us)}</td>
          </tr>
        ))}
      </tbody>
    </table>
  );
}

const ratio = (n: number, d: number) => (d === 0 ? "—" : (n / d).toFixed(3));

const TUNNEL_NAME: Record<TunnelKind, string> = { connect_udp: "MASQUE (CONNECT-UDP)", hbone: "HBONE" };

/** Compact live cards for the protocol denominators. */
export function ProtocolCards({ p }: { p: ProtocolLoadMetrics }) {
  return (
    <div className="cards" data-testid="protocol-cards">
      {p.http && p.http.protocol_fallback_attempts > 0 && <Card label="HTTP/3 fallback attempts" value={String(p.http.protocol_fallback_attempts)} />}
      {p.grpc && (
        <>
          <Card label="gRPC OK" value={String(p.grpc.ok)} />
          <Card label="gRPC non-OK" value={String(p.grpc.non_ok)} bad={p.grpc.non_ok > 0} />
          <Card label="No terminal status" value={String(p.grpc.missing_status)} bad={p.grpc.missing_status > 0} />
        </>
      )}
      {p.stream && p.stream.messages_sent != null && <Card label="Messages sent" value={String(p.stream.messages_sent)} />}
      {p.stream && <Card label={p.unit === "sse_stream" ? "Events received" : "Messages received"} value={String(p.stream.messages_received)} sub={`${p.stream.opened} streams opened`} />}
      {p.websocket && (
        <>
          <Card label="Sessions opened" value={String(p.websocket.opened)} sub={p.websocket.handshake_rejected ? `${p.websocket.handshake_rejected} rejected` : undefined} />
          <Card label="Messages sent / received" value={`${p.websocket.messages_sent} / ${p.websocket.messages_received}`} />
        </>
      )}
      {p.tcp && <Card label="Frames sent / received" value={`${p.tcp.frames_sent} / ${p.tcp.frames_received}`} sub={`${p.tcp.connected} connections`} />}
      {p.datagram && (
        <>
          <Card label="Datagrams sent" value={String(p.datagram.datagrams_sent)} />
          <Card label="Datagrams received" value={String(p.datagram.datagrams_received)} sub="a separate count, not deliveries" />
          <Card label="No response observed" value={String(p.datagram.exchanges_silent)} sub="exchanges; not failures" />
          {p.datagram.tunnels && (
            <Card
              label={`${TUNNEL_NAME[p.datagram.tunnels.kind]} tunnels open`}
              value={`${p.datagram.tunnels.established} / ${p.datagram.tunnels.attempted}`}
              sub={
                p.datagram.tunnels.refused
                  ? `${p.datagram.tunnels.refused} refused by the proxy`
                  : p.datagram.tunnels.canceled
                    ? `${p.datagram.tunnels.canceled} canceled when the run stopped`
                    : "one per exchange"
              }
              bad={p.datagram.tunnels.refused + p.datagram.tunnels.failed + p.datagram.tunnels.timed_out > 0}
            />
          )}
        </>
      )}
    </div>
  );
}

/** The unit's definitions and its protocol denominators (mirrors the HTML report). */
export function ProtocolPanel({ p, requests }: { p: ProtocolLoadMetrics; requests: RequestCounts }) {
  const s = p.semantics;
  return (
    <section className="col" data-testid="protocol-panel" aria-label="Protocol metrics">
      <h4 className="section-title">
        Load unit: {s.unit_plural} ({humanize(p.unit)})
      </h4>
      <Rows
        rows={[
          ["Completed", s.completed_means],
          ["Success", s.success_means],
          ["Latency", s.latency_means],
          ["Connections", s.connection_mode_means],
        ]}
      />
      {p.http && (
        <Rows
          rows={[
            ["HTTP/3 → TCP fallback attempts (extra attempts, not requests)", String(p.http.protocol_fallback_attempts)],
            ["Requests that needed a fallback", String(p.http.units_with_fallback)],
            ["Requests completed over HTTP/3", String(p.http.units_over_h3)],
          ]}
        />
      )}
      {p.grpc && (
        <>
          <Rows
            testid="grpc-summary"
            rows={[
              ["Status OK", String(p.grpc.ok)],
              ["Status non-OK", String(p.grpc.non_ok)],
              ["Response without a terminal status (incomplete, never success)", String(p.grpc.missing_status)],
              ["Timed out before any status (status unknown, not DEADLINE_EXCEEDED)", String(requests.timeouts)],
              ["HTTP/3 → TCP fallback attempts", String(p.grpc.protocol_fallback_attempts)],
            ]}
          />
          {p.grpc.status_codes.length > 0 && (
            <Rows
              testid="grpc-codes"
              rows={p.grpc.status_codes.map(([code, n]) => [
                `${String(code)} ${code === -1 ? "invalid: any code outside 0–16" : GRPC_CODES[Number(code)] ?? "non-standard code"}`,
                String(n),
              ] as [string, string])}
            />
          )}
        </>
      )}
      {p.stream && (
        <>
          <Rows
            rows={[
              ["Streams opened", String(p.stream.opened)],
              ...(p.stream.messages_sent != null ? ([["Messages sent (scripted, before the half-close)", String(p.stream.messages_sent)]] as [string, string][]) : []),
              [p.unit === "sse_stream" ? "Events received" : "Messages received", String(p.stream.messages_received)],
              ["Opened streams with at least one", String(p.stream.with_messages)],
              ["Mean per opened stream", ratio(p.stream.messages_received, p.stream.opened)],
              ...(p.stream.ended_by ?? []).map((c) => [`Ended by ${closedText(c.closed_by)}`, String(c.count)] as [string, string]),
            ]}
          />
          <LatencyRows rows={[["Time to first message/event", p.stream.time_to_first_message]]} />
        </>
      )}
      {p.websocket && (
        <>
          <Rows
            testid="ws-summary"
            rows={[
              ["Sessions opened (handshake accepted)", String(p.websocket.opened)],
              ["Handshake rejected (server answered another status)", String(p.websocket.handshake_rejected)],
              ["Not opened (connect, TLS, invalid handshake, timeout, cancel)", String(p.websocket.not_opened)],
              ["Opened and closed cleanly", String(p.websocket.closed_cleanly)],
              ["Messages sent / received", `${p.websocket.messages_sent} / ${p.websocket.messages_received}`],
              ...p.websocket.close_codes.map((c) => [`Closed by ${closedText(c.closed_by)}${closeCodeText(c.code)}`, String(c.count)] as [string, string]),
            ]}
          />
          {p.websocket.rtt_defined ? (
            <LatencyRows rows={[[`Round trip (i-th sent → i-th received; ${p.websocket.rtt_pairs} pairs)`, p.websocket.rtt]]} />
          ) : (
            <p className="hint" data-testid="ws-no-rtt">
              Round-trip time: not defined — the request does not set expect_messages, so messages are not paired.
            </p>
          )}
        </>
      )}
      {p.tcp && (
        <Rows
          rows={[
            ["Connections set up", String(p.tcp.connected)],
            ["Frames sent / received", `${p.tcp.frames_sent} / ${p.tcp.frames_received}`],
            ["Payload bytes sent / received", `${fmtBytes(p.tcp.payload_bytes_sent)} / ${fmtBytes(p.tcp.payload_bytes_received)}`],
            ["Exchanges ending with a partial frame", String(p.tcp.partial_frames)],
            ["Exchanges the peer closed", String(p.tcp.peer_closes)],
            ["Expected frames per exchange", p.tcp.expected_frames != null ? String(p.tcp.expected_frames) : "not defined"],
            ["Expected frames received / short", `${p.tcp.expectation_met} / ${p.tcp.expectation_short}`],
          ]}
        />
      )}
      {p.datagram && (
        <>
          <Rows
            testid="datagram-summary"
            rows={[
              ["Datagrams sent", String(p.datagram.datagrams_sent)],
              ["Datagrams received", String(p.datagram.datagrams_received)],
              ["Received per sent (observed ratio, not a delivery rate)", ratio(p.datagram.datagrams_received, p.datagram.datagrams_sent)],
              ["Exchanges with a response", String(p.datagram.exchanges_with_response)],
              ["Exchanges with no response observed", String(p.datagram.exchanges_silent)],
              ["Repeated payloads", String(p.datagram.repeated_payloads)],
              ["Echoed / other payloads", `${p.datagram.echoed_payloads} / ${Math.max(0, p.datagram.datagrams_received - p.datagram.echoed_payloads)}`],
              ["Exchanges with ICMP port unreachable", String(p.datagram.icmp_unreachable_exchanges)],
              ...(p.datagram.dtls_handshakes
                ? ([
                    ["DTLS handshakes attempted", String(p.datagram.dtls_handshakes.attempted)],
                    [
                      "Completed / failed / timed out",
                      `${p.datagram.dtls_handshakes.completed} / ${p.datagram.dtls_handshakes.failed} / ${p.datagram.dtls_handshakes.timed_out}`,
                    ],
                  ] as [string, string][])
                : []),
              ...(p.datagram.tunnels
                ? ([
                    [`${TUNNEL_NAME[p.datagram.tunnels.kind]} tunnels attempted (one per exchange)`, String(p.datagram.tunnels.attempted)],
                    [
                      "Established / refused by the proxy / failed / timed out / canceled",
                      `${p.datagram.tunnels.established} / ${p.datagram.tunnels.refused} / ${p.datagram.tunnels.failed} / ${p.datagram.tunnels.timed_out} / ${p.datagram.tunnels.canceled}`,
                    ],
                  ] as [string, string][])
                : []),
            ]}
          />
          <LatencyRows
            rows={[
              ["Time to first response", p.datagram.time_to_first_datagram],
              ...(p.datagram.dtls_handshakes ? ([["DTLS handshake (completed)", p.datagram.dtls_handshakes.duration]] as [string, LatencySummary][]) : []),
              ...(p.datagram.tunnels ? ([["Tunnel setup (established)", p.datagram.tunnels.setup]] as [string, LatencySummary][]) : []),
            ]}
          />
          <p className="hint">
            Sent and received are separate counts. UDP has no acknowledgement: nothing here claims delivery or loss, and received datagrams are not attributed to
            sent ones. Silence means only that no response was observed.
            {p.datagram.tunnels &&
              " Through a tunnel, the counts are what Anvil wrote into and read from the tunnel; what the proxy relayed is not inferred, and a refused tunnel is the proxy's answer, not a claim about the target."}
          </p>
        </>
      )}
    </section>
  );
}
