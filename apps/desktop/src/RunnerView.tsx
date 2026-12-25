// Collection runner: scenarios (ordered saved requests with chaining) and
// folder runs, live progress, and saved reports with per-step outcomes.
import { useEffect, useMemo, useRef, useState } from "react";
import { api, onRunEvent, onRunFinished, type RunEvent, type RunReport, type RunReportSummary, type Scenario, type TreeNode } from "./api";
import type { Environment } from "./generated/contracts";
import { Modal, SidebarResizer, firstByKey, fmtAgo, fmtUs, humanize } from "./ui";
import { Icon } from "./icons";

type Sel = { kind: "scenario"; id: string } | { kind: "report"; id: string } | { kind: "new" } | null;
/** The run options a scenario page edits; the rest always comes from the saved scenario. */
type ScenarioEdit = Pick<Scenario, "iterations" | "stop_on_failure">;
/** Unsaved scenario edits by workspace id, then scenario id. */
type Drafts = Record<string, Record<string, ScenarioEdit>>;
/** The live run; `runId` is null while `run_start` has not answered yet. */
type Live = { runId: string | null; name: string; events: RunEvent[]; stopping?: boolean };
/**
 * The one run slot, kept outside React state so a second click sees it at once
 * and the run listeners can read it. While starting, events and finishes are
 * recorded by run id: a run can finish before `run_start` returns its id.
 */
type Slot =
  | { state: "idle" }
  | { state: "starting"; cancel: boolean; early: Map<string, RunEvent[]>; finished: Set<string> }
  | { state: "running"; runId: string };

function flatRequests(nodes: TreeNode[], path: string[] = []): { id: string; label: string; method: string }[] {
  return nodes.flatMap((n) =>
    n.kind === "folder" ? flatRequests(n.children, [...path, n.name]) : [{ id: n.id, label: [...path, n.name].join(" / "), method: n.method ?? "GET" }],
  );
}
function flatFolders(nodes: TreeNode[], path: string[] = []): { id: string; label: string }[] {
  return nodes.flatMap((n) => (n.kind === "folder" ? [{ id: n.id, label: [...path, n.name].join(" / ") }, ...flatFolders(n.children, [...path, n.name])] : []));
}

/**
 * Stays mounted (only hidden) while another view is shown: a run continues in
 * the backend, and this view holds its only live progress and Stop control.
 */
export function RunnerView(props: {
  workspaceId: string;
  tree: TreeNode[];
  environments: Environment[];
  activeEnvironment: string | null;
  notify: (m: string) => void;
  hidden?: boolean;
  onLiveChange?: (live: boolean) => void;
}) {
  const [scenarios, setScenarios] = useState<Scenario[]>([]);
  const [reports, setReports] = useState<RunReportSummary[]>([]);
  const [sel, setSel] = useState<Sel>(null);
  const [live, setLive] = useState<Live | null>(null);
  const [folderPick, setFolderPick] = useState("");
  const [confirmUntrusted, setConfirmUntrusted] = useState<Scenario | null>(null);
  // Unsaved scenario edits, kept in memory for the session (never written to
  // disk). Only the shown workspace's drafts are read, so a switch hides them
  // and switching back restores them.
  const [drafts, setDrafts] = useState<Drafts>({});
  const slot = useRef<Slot>({ state: "idle" });
  // Selection, folder choice, confirmation and lists belong to one workspace:
  // reset them in the render that switches, so no action of the previous
  // workspace stays on screen. A live run (and its Stop control) is kept, and
  // so are the previous workspace's drafts.
  const [shownWs, setShownWs] = useState(props.workspaceId);
  if (shownWs !== props.workspaceId) {
    setShownWs(props.workspaceId);
    setSel(null);
    setFolderPick("");
    setConfirmUntrusted(null);
    setScenarios([]);
    setReports([]);
  }
  const requests = useMemo(() => flatRequests(props.tree), [props.tree]);
  const folders = useMemo(() => flatFolders(props.tree), [props.tree]);

  const wsRef = useRef(props.workspaceId);
  wsRef.current = props.workspaceId;
  /** The workspace's reports, or null when the workspace changed meanwhile or the lists could not be read (said). */
  const reload = async () => {
    const w = props.workspaceId;
    let s: Scenario[], r: RunReportSummary[];
    try {
      [s, r] = await Promise.all([api.scenarios(w), api.runReports(w)]);
    } catch (e) {
      if (w === wsRef.current) props.notify(`Could not read the scenarios and reports: ${String((e as Error).message)}`);
      return null;
    }
    if (w !== wsRef.current) return null;
    setScenarios(s);
    setReports(r);
    // A draft of a scenario the workspace no longer has is dropped.
    setDrafts((d) => {
      const own = d[w];
      if (!own || Object.keys(own).every((id) => s.some((x) => x.id === id))) return d;
      return { ...d, [w]: Object.fromEntries(Object.entries(own).filter(([id]) => s.some((x) => x.id === id))) };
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
    props.onLiveChange?.(!!live);
  }, [!!live]);
  useEffect(() => {
    const a = onRunEvent((ev) => {
      const s = slot.current;
      if (s.state === "starting") s.early.set(ev.run_id, [...(s.early.get(ev.run_id) ?? []), ev].slice(-500));
      else if (s.state === "running" && s.runId === ev.run_id) setLive((l) => l && { ...l, events: [...l.events, ev].slice(-500) });
    });
    const b = onRunFinished((f) => {
      const s = slot.current;
      if (s.state === "starting") s.finished.add(f.run_id);
      else if (s.state === "running" && s.runId === f.run_id) {
        slot.current = { state: "idle" };
        setLive(null);
      }
      if (f.error) current.current.notify(`Run did not complete: ${f.error}`);
      // A run started in another workspace saves its report there: do not select it here.
      void current.current.reload().then((r) => r?.some((x) => x.run_id === f.run_id) && setSel({ kind: "report", id: f.run_id }));
    });
    return () => {
      void a.then((f) => f());
      void b.then((f) => f());
    };
  }, []);

  const start = async (target: Parameters<typeof api.runStart>[0], name: string, allowUntrusted = false) => {
    // Claim the slot before dispatching: a second click while `run_start` is
    // pending must not start another run.
    if (slot.current.state !== "idle") return;
    const pending: Extract<Slot, { state: "starting" }> = { state: "starting", cancel: false, early: new Map(), finished: new Set() };
    slot.current = pending;
    setLive({ runId: null, name, events: [] });
    let runId: string;
    try {
      runId = await api.runStart(target, { environment_id: props.activeEnvironment, allow_untrusted: allowUntrusted });
    } catch (e) {
      slot.current = { state: "idle" };
      setLive(null);
      current.current.notify(String((e as Error).message));
      return;
    }
    // It finished before its id came back: never show it as running.
    if (pending.finished.has(runId)) {
      slot.current = { state: "idle" };
      setLive(null);
      return;
    }
    slot.current = { state: "running", runId };
    setLive({ runId, name, events: pending.early.get(runId) ?? [], stopping: pending.cancel });
    if (pending.cancel) void cancel(runId);
  };

  const cancel = async (runId: string) => {
    let found: boolean;
    try {
      found = await api.runCancel(runId);
    } catch (e) {
      setLive((l) => (l && l.runId === runId ? { ...l, stopping: false } : l));
      current.current.notify(String((e as Error).message));
      return;
    }
    // Not running any more: its finish was missed, so do not keep a Stop control for it.
    const s = slot.current;
    if (!found && s.state === "running" && s.runId === runId) {
      slot.current = { state: "idle" };
      setLive(null);
      void current.current.reload();
    }
  };

  const stop = () => {
    const s = slot.current;
    setLive((l) => l && { ...l, stopping: true });
    // No id yet: cancel as soon as `run_start` returns one.
    if (s.state === "starting") s.cancel = true;
    else if (s.state === "running") void cancel(s.runId);
  };

  // Only a scenario of the shown workspace's list is ever offered for a run.
  const selScenario = sel?.kind === "scenario" ? scenarios.find((s) => s.id === sel.id) : undefined;
  const wsDrafts = drafts[props.workspaceId] ?? {};
  /** Sets (or, with null, drops) a draft of workspace `ws`; `only` drops it only while it is still that edit. */
  const setDraft = (ws: string, id: string, draft: ScenarioEdit | null, only?: ScenarioEdit) =>
    setDrafts((d) => {
      const own = { ...d[ws] };
      if (only && own[id] !== only) return d;
      if (draft) own[id] = draft;
      else delete own[id];
      return { ...d, [ws]: own };
    });
  const runScenario = (s: Scenario) => (s.trusted === false ? setConfirmUntrusted(s) : void start({ kind: "scenario", scenario_id: s.id }, s.name));

  return (
    <div className="main" style={props.hidden ? { display: "none" } : undefined}>
      <aside className="sidebar" aria-label="Scenarios and run reports">
        <div className="side-body">
          <div className="side-section-head">
            <span>Scenarios</span>
            <button className="btn ghost small" title="New scenario" onClick={() => setSel({ kind: "new" })}>
              <Icon name="plus" size={14} />
              New
            </button>
          </div>
          {scenarios.length === 0 && <div className="side-empty">No scenarios yet.</div>}
          {scenarios.map((s) => (
            <div
              key={s.id}
              className={`tree-row${sel?.kind === "scenario" && sel.id === s.id ? " selected" : ""}`}
              role="button"
              tabIndex={0}
              onClick={() => setSel({ kind: "scenario", id: s.id })}
              onKeyDown={(e) => e.key === "Enter" && setSel({ kind: "scenario", id: s.id })}
            >
              <Icon name="listChecks" size={14} className="row-icon" />
              <span className="name">{s.name}</span>
              {s.trusted === false && <span className="badge warn">imported</span>}
              {wsDrafts[s.id] && <span className="badge neutral">unsaved</span>}
            </div>
          ))}
          <div className="side-section-head">
            <span>Run a folder</span>
          </div>
          <div className="side-card">
            <select className="field" aria-label="Folder to run" value={folderPick} onChange={(e) => setFolderPick(e.target.value)}>
              <option value="">Whole workspace</option>
              {folders.map((f) => (
                <option key={f.id} value={f.id}>
                  {f.label}
                </option>
              ))}
            </select>
            <button
              className="btn"
              disabled={!!live}
              onClick={() => void start({ kind: "folder", workspace_id: props.workspaceId, folder_id: folderPick || null }, folders.find((f) => f.id === folderPick)?.label ?? "Whole workspace")}
            >
              <Icon name="play" size={11} />
              Run folder
            </button>
          </div>
          <div className="side-section-head">
            <span>Reports</span>
          </div>
          {reports.length === 0 && <div className="side-empty">No runs yet.</div>}
          {reports.map((r) => (
            <div
              key={r.run_id}
              className={`hist-row${sel?.kind === "report" && sel.id === r.run_id ? " selected" : ""}`}
              role="button"
              tabIndex={0}
              title={`${r.name} — ${new Date(r.started_at).toLocaleString()}`}
              onClick={() => setSel({ kind: "report", id: r.run_id })}
              onKeyDown={(e) => e.key === "Enter" && setSel({ kind: "report", id: r.run_id })}
            >
              <div className="hist-line">
                <span className="hist-title">{r.name}</span>
                <span className={`badge ${r.totals.steps_failed + r.totals.steps_errored === 0 && r.completion === "completed" ? "ok" : "bad"}`}>
                  {r.totals.steps_passed}/{r.totals.steps_executed}
                </span>
              </div>
              <div className="hist-line">
                <span className="hist-meta">{humanize(r.completion)}</span>
                <span className="hist-when">{fmtAgo(Date.parse(r.started_at))}</span>
              </div>
            </div>
          ))}
        </div>
      </aside>
      <SidebarResizer />
      <section className="work single">
        <div className="pane">
          {live && <LiveRun live={live} onCancel={stop} />}
          {!live && sel?.kind === "new" && (
            <ScenarioEditor
              requests={requests}
              onCreate={async (name, ids) => {
                let s: Scenario;
                try {
                  s = await api.createScenario(props.workspaceId, name, ids);
                } catch (e) {
                  props.notify(String((e as Error).message));
                  return;
                }
                // Switched workspace meanwhile: do not select it in another workspace's view.
                if ((await reload()) === null) return;
                setSel({ kind: "scenario", id: s.id });
              }}
            />
          )}
          {!live && selScenario && (
            <ScenarioDetail
              key={`${props.workspaceId}/${selScenario.id}`}
              scenario={selScenario}
              draft={wsDrafts[selScenario.id]}
              onDraft={(d) => setDraft(props.workspaceId, selScenario.id, d)}
              requests={requests}
              onRun={runScenario}
              onSaved={(id, sent) => {
                // Saved, even if another workspace is shown now: once the list
                // is fresh, drop this render's workspace draft unless it was
                // edited again while the save was pending.
                void reload().then(() => sent && setDraft(props.workspaceId, id, null, sent));
              }}
              onDeleted={async () => {
                await reload();
                setSel(null);
              }}
            />
          )}
          {!live && sel?.kind === "report" && <ReportView key={sel.id} runId={sel.id} notify={props.notify} onDeleted={async () => { await reload(); setSel(null); }} />}
          {!live && (!sel || (sel.kind === "scenario" && !selScenario)) && (
            <div className="empty">
              <div>
                <span className="empty-icon">
                  <Icon name="listChecks" size={22} />
                </span>
                <div className="big">Run saved requests as repeatable tests.</div>
                <div className="sub">Each step is a normal Send: same preparation, auth and diagnostics. Values extracted by earlier steps feed later ones.</div>
                <button className="btn primary" onClick={() => setSel({ kind: "new" })}>
                  <Icon name="plus" size={15} />
                  New scenario
                </button>
              </div>
            </div>
          )}
        </div>
      </section>
      {confirmUntrusted && (
        <Modal
          title="Run an imported scenario?"
          onClose={() => setConfirmUntrusted(null)}
          footer={
            <>
              <button className="btn" onClick={() => setConfirmUntrusted(null)}>
                Cancel
              </button>
              <button
                className="btn"
                onClick={async () => {
                  const s = confirmUntrusted;
                  setConfirmUntrusted(null);
                  try {
                    await api.trustScenario(s.id);
                  } catch (e) {
                    props.notify(String((e as Error).message));
                    return;
                  }
                  // Switched workspace meanwhile: the scenario is trusted, but do not run it from here.
                  if ((await reload()) === null) return;
                  void start({ kind: "scenario", scenario_id: s.id }, s.name);
                }}
              >
                Trust and run
              </button>
              <button
                className="btn primary"
                onClick={() => {
                  const s = confirmUntrusted;
                  setConfirmUntrusted(null);
                  void start({ kind: "scenario", scenario_id: s.id }, s.name, true);
                }}
              >
                <Icon name="play" size={11} />
                Run once
              </button>
            </>
          }
        >
          <div className="warn-box">“{confirmUntrusted.name}” came from an import. Review its steps and destinations before running it: it sends real requests.</div>
        </Modal>
      )}
    </div>
  );
}

function ScenarioEditor(props: { requests: { id: string; label: string; method: string }[]; onCreate: (name: string, ids: string[]) => Promise<void> }) {
  const [name, setName] = useState("New scenario");
  const [ids, setIds] = useState<string[]>([]);
  const [pick, setPick] = useState("");
  const labels = useMemo(() => firstByKey(props.requests.map((r) => [r.id, r.label])), [props.requests]);
  return (
    <div className="page narrow">
      <input className="field title-input" aria-label="Scenario name" value={name} onChange={(e) => setName(e.target.value)} />
      <fieldset>
        <legend>Steps</legend>
        {ids.length === 0 && <div className="empty-note">Add saved requests in the order they should run.</div>}
        {ids.length > 0 && (
          <div className="step-list">
            {ids.map((id, i) => (
              <div className="step-row" key={`${id}-${i}`}>
                <span className="step-n">{i + 1}</span>
                <span className="step-name">{labels.get(id)}</span>
                <button className="btn ghost small icon-btn" aria-label="Remove step" title="Remove step" onClick={() => setIds(ids.filter((_, j) => j !== i))}>
                  <Icon name="x" size={14} />
                </button>
              </div>
            ))}
          </div>
        )}
        <div className="row nowrap">
          <select className="field grow" aria-label="Add step" value={pick} onChange={(e) => setPick(e.target.value)}>
            <option value="">Add a saved request…</option>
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
              setIds([...ids, pick]);
              setPick("");
            }}
          >
            <Icon name="plus" size={14} />
            Add step
          </button>
        </div>
      </fieldset>
      <button className="btn primary start" disabled={!name.trim() || ids.length === 0} onClick={() => void props.onCreate(name.trim(), ids)}>
        Create scenario
      </button>
      <p className="hint">Set extractions on a request (Tests tab) to pass values such as tokens or ids to later steps.</p>
    </div>
  );
}

function ScenarioDetail(props: {
  scenario: Scenario;
  /** The unsaved edit of this scenario, held by the Runner so a workspace switch keeps it. */
  draft?: ScenarioEdit;
  onDraft: (edit: ScenarioEdit) => void;
  requests: { id: string; label: string }[];
  onRun: (s: Scenario) => void;
  onSaved: (id: string, sent: ScenarioEdit | undefined) => void;
  onDeleted: () => void;
}) {
  const s = props.draft ? { ...props.scenario, ...props.draft } : props.scenario;
  const setS = (next: Scenario) => props.onDraft({ iterations: next.iterations, stop_on_failure: next.stop_on_failure });
  const labels = useMemo(() => firstByKey(props.requests.map((r) => [r.id, r.label])), [props.requests]);
  const [err, setErr] = useState<string | null>(null);
  // A save (alone, or before a run) is on its way.
  const [saving, setSaving] = useState(false);
  /** Stores the options shown; false when the backend refused (the error is shown). */
  const save = async (): Promise<boolean> => {
    setErr(null);
    const sent = props.draft;
    try {
      await api.saveScenario(s);
    } catch (e) {
      setErr(String((e as Error).message));
      return false;
    }
    props.onSaved(s.id, sent);
    return true;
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
        <div className="page-titles">
          <div className="page-title">
            <h2>{s.name}</h2>
            {s.trusted === false && <span className="badge warn">imported</span>}
            {props.draft && <span className="badge neutral">unsaved</span>}
          </div>
          <div className="page-meta">
            {s.steps.length} step{s.steps.length === 1 ? "" : "s"} · {s.iterations ?? 1} iteration{(s.iterations ?? 1) === 1 ? "" : "s"}
          </div>
        </div>
        <div className="page-actions">
          <button
            className="btn primary"
            disabled={saving}
            title={props.draft ? "Save the run options, then run" : undefined}
            onClick={() =>
              void whileSaving(async () => {
                // A run reads the stored scenario: store the options shown first,
                // as the load editor's Run… does.
                if (props.draft && !(await save())) return;
                props.onRun(s);
              })
            }
          >
            <Icon name="play" size={11} />
            Run
          </button>
          <button
            className="btn ghost danger icon-btn"
            aria-label="Delete scenario"
            title="Delete scenario"
            onClick={async () => {
              setErr(null);
              try {
                await api.deleteScenario(s.id);
              } catch (e) {
                setErr(String((e as Error).message));
                return;
              }
              props.onDeleted();
            }}
          >
            <Icon name="trash" />
          </button>
        </div>
      </div>
      {s.trusted === false && <div className="warn-box">Imported scenario: review the steps before running it.</div>}
      {err && (
        <div className="bad-box" role="alert">
          {err}
        </div>
      )}
      <fieldset>
        <legend>Steps</legend>
        <div className="step-list">
          {s.steps.map((st, i) => (
            <div className="step-row" key={i}>
              <span className="step-n">{i + 1}</span>
              <span className="step-name">{labels.get(st.request_id) ?? "(missing request)"}</span>
              {st.delay_ms ? <span className="faint small-text">{st.delay_ms} ms think time</span> : null}
            </div>
          ))}
        </div>
      </fieldset>
      <fieldset>
        <legend>Run options</legend>
        <div className="fields">
          <label className="lbl">
            Iterations
            <input className="field mono tiny" value={s.iterations ?? 1} onChange={(e) => setS({ ...s, iterations: Number(e.target.value) || 1 })} />
          </label>
          <label className="check field-check">
            <input type="checkbox" checked={!!s.stop_on_failure} onChange={(e) => setS({ ...s, stop_on_failure: e.target.checked })} />
            Stop an iteration at its first failed step
          </label>
          <span className="spacer" />
          <button className="btn" disabled={saving} onClick={() => void whileSaving(save)}>
            Save
          </button>
        </div>
      </fieldset>
    </div>
  );
}

function LiveRun(props: { live: Live; onCancel: () => void }) {
  const last = [...props.live.events].reverse().find((e) => "progress" in e) as Extract<RunEvent, { progress: unknown }> | undefined;
  const p = last?.progress;
  const steps = props.live.events.filter((e): e is Extract<RunEvent, { event: "step_finished" }> => e.event === "step_finished");
  return (
    <div className="page narrow">
      <div className="page-head">
        <div className="page-titles">
          <div className="page-title">
            <h2>{props.live.name}</h2>
            <span className="badge accent">
              <span className="live-dot" />
              running
            </span>
          </div>
          <div className="page-meta">
            {p ? `${p.steps_done}/${p.steps_total} steps · ${p.steps_failed} failed · iteration ${p.iterations_done}/${p.iterations_total}` : "Starting…"}
          </div>
        </div>
        <div className="page-actions">
          <button className="btn" disabled={props.live.stopping} onClick={props.onCancel}>
            <Icon name="stop" size={12} />
            {props.live.stopping ? "Stopping…" : "Stop run"}
          </button>
        </div>
      </div>
      <div className="progress" />
      <table className="grid live-steps">
        <thead>
          <tr>
            <th>Step</th>
            <th>Status</th>
            <th>Result</th>
            <th>Time</th>
          </tr>
        </thead>
        <tbody>
          {steps.slice(-200).map((e, i) => (
            <tr key={i}>
              <td className="k">
                {e.iteration + 1}.{e.step + 1}
              </td>
              <td className="k status-cell">
                <span className={`badge ${e.status === "passed" ? "ok" : "bad"}`}>{e.status}</span>
              </td>
              <td className="v">{e.http_status ?? ""}</td>
              <td className="k">{e.duration_ms != null ? `${e.duration_ms} ms` : ""}</td>
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
}

const NON_FILE_NAME_CHARS = /[^\w.-]+/g;

function ReportView(props: { runId: string; notify: (m: string) => void; onDeleted: () => void }) {
  const [r, setR] = useState<RunReport | null>(null);
  const [err, setErr] = useState<string | null>(null);
  useEffect(() => {
    let alive = true;
    setErr(null);
    api.runReport(props.runId).then(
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
  const t = r.totals;
  const exportAs = async (format: "json" | "junit" | "html") => {
    const ext = format === "junit" ? "xml" : format;
    try {
      const file = await api.chooseFile("run_report_export", { file_name: `anvil-run-${r.name.replace(NON_FILE_NAME_CHARS, "_")}-${r.started_at.slice(0, 10)}.${ext}` });
      if (!file) return;
      await api.exportRunReport(r.run_id, format, file.token);
      props.notify(`Exported to ${file.file_name}`);
    } catch (e) {
      props.notify(`Export failed: ${String((e as Error).message)}`);
    }
  };
  return (
    <div className="page">
      <div className="page-head">
        <div className="page-titles">
          <div className="page-title">
            <h2>{r.name}</h2>
            <span className={`badge ${r.completion === "completed" && t.steps_failed + t.steps_errored === 0 ? "ok" : "bad"}`}>{humanize(r.completion)}</span>
            {r.partial && <span className="badge warn">partial</span>}
          </div>
          <div className="page-meta">
            {new Date(r.started_at).toLocaleString()} · {(r.duration_ms / 1000).toFixed(1)} s{r.environment_name ? ` · ${r.environment_name}` : ""}
          </div>
        </div>
        <div className="page-actions">
          <div className="btn-group" role="group" aria-label="Export report">
            <button className="btn small" title="Export as JUnit XML" onClick={() => void exportAs("junit")}>
              <Icon name="upload" size={13} />
              JUnit
            </button>
            <button className="btn small" title="Export as HTML" onClick={() => void exportAs("html")}>
              HTML
            </button>
            <button className="btn small" title="Export as JSON" onClick={() => void exportAs("json")}>
              JSON
            </button>
          </div>
          <button
            className="btn small ghost danger"
            onClick={async () => {
              try {
                await api.deleteRunReport(r.run_id);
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
        {(
          [
            ["Steps passed", t.steps_passed, false],
            ["Steps failed", t.steps_failed, t.steps_failed > 0],
            ["Errors (not sent)", t.steps_errored, t.steps_errored > 0],
            ["Skipped", t.steps_skipped, false],
            ["Transport failures", t.transport_failures, t.transport_failures > 0],
            ["Application failures", t.application_failures, t.application_failures > 0],
          ] as [string, number, boolean][]
        ).map(([label, v, bad]) => (
          <div className={`card${bad ? " bad" : ""}`} key={label}>
            <div className="card-label">{label}</div>
            <div className="card-value">{v}</div>
          </div>
        ))}
      </div>
      {r.iterations.map((it) => (
        <details key={it.index} open={it.status !== "passed"} className="iteration">
          <summary>
            Iteration {it.index + 1}
            {it.dataset_row != null ? ` (dataset row ${it.dataset_row + 1})` : ""}
            <span className={`badge ${it.status === "passed" ? "ok" : "bad"}`}>{it.status}</span>
            <span className="faint">{it.duration_ms} ms</span>
          </summary>
          <table className="grid steps">
            <thead>
              <tr>
                <th>#</th>
                <th>Step</th>
                <th>Status</th>
                <th>Result</th>
                <th>Why</th>
                <th>Time</th>
              </tr>
            </thead>
            <tbody>
              {it.steps.map((s) => (
                <tr key={s.index}>
                  <td className="k">{s.index + 1}</td>
                  <td>
                    <div className="step-title">{s.name}</div>
                    <div className="step-url">
                      {s.method} {s.url}
                    </div>
                  </td>
                  <td className="k status-cell">
                    <span className={`badge ${s.status === "passed" ? "ok" : s.status === "skipped" ? "neutral" : "bad"}`}>{s.status}</span>
                  </td>
                  <td className="v">
                    {s.http_status ?? s.grpc_status ?? ""} {s.failed_dimensions?.length ? `(${s.failed_dimensions.join(", ")})` : ""}
                  </td>
                  <td>
                    {s.message ?? s.summary}
                    {s.findings?.slice(0, 2).map((f) => (
                      <div key={f.code} className="step-note">
                        {f.title} ({f.confidence})
                      </div>
                    ))}
                    {s.assertion_results
                      ?.filter((a) => !a.passed)
                      .map((a, i) => (
                        <div key={i} className="step-note s5">
                          ✗ {a.label}: {a.message}
                        </div>
                      ))}
                  </td>
                  <td className="k">{s.exchange_ms != null ? fmtUs(s.exchange_ms * 1000) : ""}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </details>
      ))}
    </div>
  );
}
