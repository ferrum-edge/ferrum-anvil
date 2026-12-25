// Main workspace window: collection tree + history, open request tabs, and
// the request/response split.
import { useCallback, useEffect, useLayoutEffect, useMemo, useRef, useState } from "react";
import { api, onExecutionEvent, onLocked, onSessionEnded, onSessionMessages, type ExecutionView, type HistoryItem, type SessionMessages, type TreeNode } from "./api";
import { useConfirm } from "./Confirm";
import { NO_MESSAGES, SessionConsole, addMessages, type SessionLog } from "./SessionConsole";
import { ScopeSettingsDialog } from "./ScopeSettings";
import mark from "./assets/ferrum-anvil-mark.png";
import type { Environment, Folder, Protocol, RequestDefinition, Workspace } from "./generated/contracts";
import { EnvironmentsDialog, ExportDialog, ImportDialog, ProfilesDialog, SettingsDialog } from "./Dialogs";
import { RequestEditor, newSpec, type Profiles } from "./RequestEditor";
import { ResponsePanel } from "./ResponsePanel";
import { LoadView } from "./LoadView";
import { RunnerView } from "./RunnerView";
import { ContractView } from "./ContractView";
import { SpecReimportDialog } from "./SpecReimport";
import { UpdateDialog, UpdatePrompt, useLaunchUpdate } from "./Update";
import { Icon } from "./icons";
import { Keys, Modal, SidebarContext, SidebarResizer, Toast, drag, fmtAgo, modalOpen, shortcut, uid } from "./ui";

/** The stored version of an open tab's request. */
interface Baseline {
  /** JSON of the saved spec and name; empty when the stored request is gone. */
  text: string;
  /** The URL the request was saved with, or undefined when it is gone. */
  url?: string;
}

// Open tabs live for the whole unlocked session, across workspaces: switching
// workspaces hides a workspace's tabs (with their drafts, in-flight sends and
// sessions) and switching back restores them.
interface OpenTab {
  wsId: string;
  req: RequestDefinition;
  saved: Baseline; // the last saved spec+name, for dirty tracking
  view: ExecutionView | null;
  running: boolean;
  execId: string | null;
  progress: number | null;
  session?: ({ execId: string; attemptId: string } & SessionLog) | null;
}

type Dialog =
  | null
  | "env"
  | "profiles"
  | "export"
  | "import"
  | "settings"
  | "update"
  | "workspace"
  | { kind: "rename"; id: string; isFolder: boolean; name: string }
  | { kind: "deleteWorkspace"; id: string; name: string }
  | { kind: "reimport"; id: string; name: string }
  | { kind: "history"; view: ExecutionView }
  | { kind: "folder"; id: string };

const snap = (r: RequestDefinition) => JSON.stringify({ n: r.name, s: r.spec });
const baseline = (r: RequestDefinition): Baseline => ({ text: snap(r), url: r.spec.url });
/** The last dirty check of each request object, with the baseline it was compared to. */
const dirtyChecks = new WeakMap<RequestDefinition, { saved: Baseline; dirty: boolean }>();
/**
 * Whether the tab has unsaved edits. Requests and baselines are replaced, never
 * changed in place, so a tab is serialized again only once either is a new
 * object: progress and session events serialize nothing.
 */
const isDirty = (t: OpenTab): boolean => {
  const known = dirtyChecks.get(t.req);
  if (known?.saved === t.saved) return known.dirty;
  const dirty = snap(t.req) !== t.saved.text;
  dirtyChecks.set(t.req, { saved: t.saved, dirty });
  return dirty;
};
/** What is still running for a tab in the backend, if anything. */
const liveWork = (t: OpenTab): "session" | "request" | null => (t.session ? "session" : t.running ? "request" : null);
/** Whether a send or a connect may start on the tab: nothing runs for it yet. The one
 * guard for every way of starting one (the Send/Connect buttons and the shortcut alike). */
const canStart = (t: OpenTab) => liveWork(t) === null;

type View = "requests" | "runner" | "load" | "contract";
type Layout = "stack" | "side";

const clamp = (lo: number, hi: number, v: number) => Math.min(hi, Math.max(lo, v));
/** Below this viewport width the sidebar folds away (the toggle brings it back). */
const NARROW = "(max-width: 860px)";
/** The side-by-side layout needs this much editor width; narrower editors stack. */
const SIDE_MIN_WIDTH = 980;
const LAYOUT_KEY = "anvil.editor.layout";

function storedLayout(): Layout {
  try {
    return localStorage.getItem(LAYOUT_KEY) === "side" ? "side" : "stack";
  } catch {
    return "stack";
  }
}

const NOT_FOUND = /not.?found/i;

export function Workbench(props: { onLock: () => void; profileName: string }) {
  const [workspaces, setWorkspaces] = useState<Workspace[]>([]);
  const [ws, setWs] = useState<Workspace | null>(null);
  const [workspacesSettled, setWorkspacesSettled] = useState(false);
  // The workbench is usable once the initial workspace read (or default
  // workspace creation) finishes and enables workspace actions: the backend
  // logs only the first report of a process.
  const readyReported = useRef(false);
  useEffect(() => {
    if (readyReported.current || !workspacesSettled) return;
    readyReported.current = true;
    void api.uiReady();
  }, [workspacesSettled]);
  const [envs, setEnvs] = useState<Environment[]>([]);
  const [tree, setTree] = useState<TreeNode[]>([]);
  // The workspace whose tree is shown: until the selected one's arrives, it is loading.
  const [treeWs, setTreeWs] = useState<string | null>(null);
  // The workspace whose profiles `profiles` holds, once a read of them
  // succeeded: until then a setting's profile id is not shown as removed.
  const [profilesWs, setProfilesWs] = useState<string | null>(null);
  const [expanded, setExpanded] = useState<Set<string>>(new Set());
  const [tabs, setTabs] = useState<OpenTab[]>([]);
  const [active, setActive] = useState<string | null>(null);
  const [side, setSide] = useState<"tree" | "history">("tree");
  const [view, setView] = useState<View>("requests");
  // Runner and Load tests stay mounted once opened, so a run that continues in
  // the backend keeps its live progress and Stop control while another view is shown.
  const [mounted, setMounted] = useState(new Set<View>(["requests"]));
  // Bumped when a spec reimport replaced an import's stored original (ContractView reads it).
  const [specReimports, setSpecReimports] = useState(0);
  const [liveRuns, setLiveRuns] = useState({ runner: false, load: false });
  const [history, setHistory] = useState<HistoryItem[]>([]);
  const [profiles, setProfiles] = useState<Profiles>({ tls: [], proxy: [], integrations: [] });
  const [dialog, setDialog] = useState<Dialog>(null);
  const launchUpdate = useLaunchUpdate();
  // Confirmations are asked in the window itself (see ./Confirm).
  const { confirm: ask, prompt: confirmPrompt, open: asking } = useConfirm();
  const [toast, setToast] = useState<string | null>(null);
  const [filter, setFilter] = useState("");
  const [catalog, setCatalog] = useState("");
  const [reqHeight, setReqHeight] = useState(42);
  const [reqWidth, setReqWidth] = useState(46);
  const [sideW, setSideW] = useState(280);
  const [sideCollapsed, setSideCollapsed] = useState(false);
  const [layout, setLayout] = useState<Layout>(storedLayout);
  const [editorWide, setEditorWide] = useState(false);
  const editorRef = useRef<HTMLDivElement | null>(null);
  const tabsRef = useRef(tabs);
  tabsRef.current = tabs;
  const activeRef = useRef(active);
  activeRef.current = active;
  const activeByWs = useRef<Record<string, string | null>>({});
  const prevWs = useRef<string | null>(null);
  // Read after awaits (a resend, a session open): the workspaces as they are now.
  const wsRef = useRef(ws);
  wsRef.current = ws;
  const workspacesRef = useRef(workspaces);
  workspacesRef.current = workspaces;
  // The last selected workspace: Runner and Load tests stay mounted through a
  // brief `ws === null` (a reload), keeping a live run's progress and Stop control.
  const lastWs = useRef(ws);
  if (ws) lastWs.current = ws;
  const viewWs = ws ?? lastWs.current;
  // Attempt generations this window canceled: a failed open is not an error to report.
  const stopped = useRef(new Set<string>());
  // Opens whose `session_open` call has not returned yet.
  const opening = useRef(new Set<string>());
  // Opens aborted before the backend registered them: canceled again once they open.
  const earlyAborts = useRef(new Set<string>());
  // Updated before invoking native open, so completion can arrive before React
  // commits the tab update. Key by attempt so a rejected duplicate execution
  // id never displaces the running attempt's completion owner.
  const sessionAttempts = useRef(new Map<string, string>());
  // Attempts whose tab closed while they ran: their completion has no tab to
  // update, but still refreshes history and forgets the attempt's stop.
  const detachedAttempts = useRef(new Map<string, string>());
  // Batches of session messages to confirm once the window has shown them; the
  // backend sends a session's next batch only then. The count makes every
  // batch commit, also one whose tab is gone.
  const batches = useRef<SessionMessages[]>([]);
  const [batchCount, setBatchCount] = useState(0);
  useEffect(() => {
    for (const b of batches.current.splice(0)) {
      void api.sessionMessagesShown(b.execution_id, b.attempt_id, b.batch).catch(() => {});
    }
  }, [batchCount]);

  const notify = (m: string) => setToast(m);
  const fail = (e: unknown) => setToast(String((e as Error).message ?? e));

  // ---------------------------------------------------------------- loading
  // Only the latest workspace read may apply: overlapping reads (two saves
  // refreshing in turn) can answer out of order, and the older copy would
  // put stale workspace variables back under the editors seeded from it.
  const workspaceReads = useRef(0);
  const loadWorkspaces = useCallback(async (selectId?: string) => {
    const n = ++workspaceReads.current;
    let list = await api.workspaces();
    if (list.length === 0) list = [await api.createWorkspace("My workspace")];
    if (n !== workspaceReads.current) return;
    setWorkspaces(list);
    setWs((cur) => list.find((w) => w.id === (selectId ?? cur?.id)) ?? list[0]);
    setWorkspacesSettled(true);
  }, []);
  // A workspace's lists (tree, history, profiles, environments) are shown only
  // from their latest read, and only while that workspace is still selected:
  // an earlier read that finishes late, or one from a workspace since left, is
  // dropped with its result or error.
  const reads = useRef(new Map<string, number>());
  const readLatest = async <T,>(list: string, wsId: string, read: () => Promise<T>, show: (v: T) => void) => {
    const key = `${list}:${wsId}`;
    const n = (reads.current.get(key) ?? 0) + 1;
    reads.current.set(key, n);
    const current = () => reads.current.get(key) === n && wsRef.current?.id === wsId;
    try {
      const v = await read();
      if (current()) show(v);
    } catch (e) {
      if (current()) throw e;
    }
  };
  const loadTree = useCallback(async () => {
    if (!ws) return;
    await readLatest("tree", ws.id, () => api.tree(ws.id), (t) => {
      setTree(t);
      setTreeWs(ws.id);
    });
  }, [ws]);
  const loadHistory = useCallback(async () => {
    if (ws) await readLatest("history", ws.id, () => api.history(ws.id, null, 200), setHistory);
  }, [ws]);
  const loadHistoryRef = useRef(loadHistory);
  loadHistoryRef.current = loadHistory;
  const loadProfiles = useCallback(async () => {
    if (!ws) return;
    const read = async () => {
      const [tls, proxy, integrations] = await Promise.all([api.tlsProfiles(ws.id), api.proxyProfiles(ws.id), api.integrations(ws.id)]);
      return { tls, proxy, integrations };
    };
    await readLatest("profiles", ws.id, read, (p) => {
      setProfiles(p);
      setProfilesWs(ws.id);
    });
  }, [ws]);
  const loadEnvs = useCallback(async () => {
    if (ws) await readLatest("envs", ws.id, () => api.environments(ws.id), setEnvs);
  }, [ws]);

  useEffect(() => {
    void loadWorkspaces().catch((e) => {
      fail(e);
      setWorkspacesSettled(true);
    });
    api.systemInfo().then((i) => setCatalog(i.catalog), fail);
    api.settings().then((s) => document.documentElement.setAttribute("data-theme", s.theme), fail);
  }, []);
  useEffect(() => {
    if (!ws) return;
    // Keep every workspace's tabs; remember which one was active here.
    if (prevWs.current) activeByWs.current[prevWs.current] = activeRef.current;
    prevWs.current = ws.id;
    setActive(activeByWs.current[ws.id] ?? null);
    // Nothing of the workspace left is shown while this one loads.
    setTree([]);
    setHistory([]);
    setProfiles({ tls: [], proxy: [], integrations: [] });
    setProfilesWs(null);
    setEnvs([]);
    void Promise.all([loadTree(), loadHistory(), loadProfiles(), loadEnvs()]).catch(fail);
  }, [ws?.id]);

  // Live progress and session messages.
  useEffect(() => {
    const un = onExecutionEvent((ev) => {
      if (ev.event === "body_progress" && ev.attempt_id === undefined) {
        setTabs((ts) => ts.map((t) => (t.execId === ev.execution_id ? { ...t, progress: ev.bytes } : t)));
      }
    });
    const messages = onSessionMessages((b) => {
      setTabs((ts) =>
        ts.map((t) =>
          t.session?.execId === b.execution_id && t.session.attemptId === b.attempt_id
            ? { ...t, session: { ...t.session, ...addMessages(t.session, b) } }
            : t,
        ),
      );
      batches.current.push(b);
      setBatchCount((n) => n + 1);
    });
    const ended = onSessionEnded((e) => {
      const matches = (t: OpenTab) =>
        t.session?.execId === e.execution_id && t.session.attemptId === e.attempt_id;
      if (detachedAttempts.current.get(e.attempt_id) === e.execution_id) {
        detachedAttempts.current.delete(e.attempt_id);
        stopped.current.delete(e.attempt_id);
        void loadHistoryRef.current?.();
        return;
      }
      // Native enqueue can precede replacement while webview delivery follows
      // it. Only this renderer attempt may retire controls or show its result.
      if (sessionAttempts.current.get(e.attempt_id) !== e.execution_id) return;
      sessionAttempts.current.delete(e.attempt_id);
      stopped.current.delete(e.attempt_id);
      setTabs((ts) =>
        ts.map((t) => (matches(t) ? { ...t, session: null, view: e.view ?? t.view } : t)),
      );
      if (e.error) setToast(`Session ended: ${e.error}`);
      void loadHistoryRef.current?.();
    });
    // A lock aborts every session in the backend, and an end event cannot
    // reach this window once it has landed: forget the end-event owners
    // tracked here, so one whose end never arrives (a closed tab's included)
    // is not kept. A profile switch locks first, and mounts a new Workbench.
    // stopped, opening and earlyAborts stay: each belongs to a connect or an
    // abort still in flight, which removes its own entry (and re-cancels an
    // open aborted early once it resolves, even after this unmounts).
    const forget = () => {
      sessionAttempts.current.clear();
      detachedAttempts.current.clear();
    };
    const locked = onLocked(forget);
    window.addEventListener("anvil-locked", forget);
    return () => {
      void un.then((f) => f());
      void messages.then((f) => f());
      void ended.then((f) => f());
      void locked.then((f) => f());
      window.removeEventListener("anvil-locked", forget);
    };
  }, []);

  // Narrow windows fold the sidebar away; widening brings it back.
  useEffect(() => {
    if (typeof window.matchMedia !== "function") return;
    const mq = window.matchMedia(NARROW);
    const apply = () => setSideCollapsed(mq.matches);
    apply();
    mq.addEventListener("change", apply);
    return () => mq.removeEventListener("change", apply);
  }, []);

  const wsTabs = tabs.filter((t) => t.wsId === ws?.id);
  const wsNotes = workspaceNotes(tabs);
  const tab = wsTabs.find((t) => t.req.id === active) ?? null;
  const updateTab = (id: string, patch: Partial<OpenTab>) => setTabs((ts) => ts.map((t) => (t.req.id === id ? { ...t, ...patch } : t)));

  // The side-by-side layout applies only while the editor is wide enough.
  const hasEditor = !!tab && !!ws;
  useEffect(() => {
    const el = editorRef.current;
    if (!el || typeof ResizeObserver === "undefined") return;
    const ro = new ResizeObserver(([e]) => setEditorWide(e.contentRect.width >= SIDE_MIN_WIDTH));
    ro.observe(el);
    return () => ro.disconnect();
  }, [hasEditor, view]);
  const sideBySide = layout === "side" && editorWide;
  const toggleLayout = () => {
    const next: Layout = layout === "side" ? "stack" : "side";
    setLayout(next);
    try {
      localStorage.setItem(LAYOUT_KEY, next);
    } catch {
      /* storage unavailable: keep the choice for this session */
    }
  };

  // ---------------------------------------------------------------- actions
  const openRequest = async (id: string) => {
    if (!tabsRef.current.some((t) => t.req.id === id)) {
      let req: RequestDefinition;
      try {
        req = await api.getRequest(id);
      } catch (e) {
        fail(e);
        return;
      }
      // A second open may have added the tab while this read was in flight.
      setTabs((ts) => (ts.some((t) => t.req.id === id) ? ts : [...ts, { wsId: req.workspace_id, req, saved: baseline(req), view: null, running: false, execId: null, progress: null }]));
    }
    setActive(id);
  };

  const newRequest = async (folderId: string | null) => {
    if (!ws) return;
    let req: RequestDefinition;
    try {
      req = await api.createRequest(ws.id, folderId, "New request", newSpec());
    } catch (e) {
      fail(e);
      return;
    }
    // Created: open it even if the tree does not refresh (said).
    await loadTree().catch(fail);
    if (folderId) setExpanded((s) => new Set(s).add(folderId));
    setTabs((ts) => [...ts, { wsId: ws.id, req, saved: baseline(req), view: null, running: false, execId: null, progress: null }]);
    setActive(req.id);
  };

  const newFolder = async (parentId: string | null) => {
    if (!ws) return;
    let f: Folder;
    try {
      f = await api.createFolder(ws.id, parentId, "New folder");
    } catch (e) {
      fail(e);
      return;
    }
    await loadTree().catch(fail);
    setExpanded((s) => new Set(s).add(f.id));
    setDialog({ kind: "rename", id: f.id, isFolder: true, name: f.name });
  };

  // The editor stays usable while a save is pending. Saves of one request run
  // one at a time, in the order asked, so the last to finish wrote last; each
  // moves the saved baseline to what it wrote and keeps edits made meanwhile,
  // which stay unsaved.
  const saving = useRef(new Map<string, Promise<RequestDefinition>>());
  const saveTab = async (t: OpenTab | null = tab) => {
    if (!t) return;
    const submitted = t.req;
    const id = submitted.id;
    const run = (saving.current.get(id) ?? Promise.resolve()).catch(() => {}).then(() => api.saveRequest(submitted));
    saving.current.set(id, run);
    try {
      const saved = await run;
      setTabs((ts) =>
        ts.map((x) => (x.req.id !== id ? x : { ...x, req: x.req === submitted ? saved : { ...saved, name: x.req.name, spec: x.req.spec }, saved: baseline(saved) })),
      );
      await loadTree();
    } catch (e) {
      fail(e);
    } finally {
      if (saving.current.get(id) === run) saving.current.delete(id);
    }
  };

  // A linked file the saved request names was relocated: the backend rewrote
  // the saved request, so its tab shows it as saved now. Draft edits are
  // dropped (after confirmReload asked): a draft naming a linked file cannot be
  // saved from here anyway.
  const reloadSaved = async (id: string) => {
    const req = await api.getRequest(id);
    setTabs((ts) => ts.map((x) => (x.req.id !== id ? x : { ...x, req, saved: baseline(req) })));
  };

  // Imports can replace saved requests while their tabs remain open. Refresh
  // clean tabs, keep dirty drafts against the new saved baseline, and leave
  // running requests and sessions alone.
  const refreshImportedTabs = async (workspaceIds: string[]) => {
    const imported = new Set(workspaceIds);
    const affected = tabsRef.current.filter((t) => imported.has(t.wsId));
    const refreshable = affected.filter((t) => !liveWork(t));
    const latest = await Promise.all(
      refreshable.map(async (t) => {
        try {
          return { id: t.req.id, req: await api.getRequest(t.req.id) };
        } catch (e) {
          // A replaced bundle may no longer contain a request that had an open
          // tab. Keep the draft visible and mark it unsaved below.
          if (!NOT_FOUND.test(String((e as Error).message ?? e))) throw e;
          return { id: t.req.id, req: null };
        }
      }),
    );
    const byId = new Map(latest.map((r) => [r.id, r.req]));
    const changedDrafts = affected.filter((t) => {
      const req = byId.get(t.req.id);
      return !liveWork(t) && isDirty(t) && req != null && snap(t.req) !== snap(req);
    }).length;
    const missing = affected.filter((t) => !liveWork(t) && byId.get(t.req.id) === null).length;
    setTabs((ts) =>
      ts.flatMap((t) => {
        if (!imported.has(t.wsId) || liveWork(t)) return [t];
        const req = byId.get(t.req.id);
        if (req === undefined) return [t];
        if (!req) {
          if (isDirty(t)) return [{ ...t, saved: { text: "" } }];
          return [];
        }
        if (isDirty(t)) {
          return [{ ...t, saved: snap(t.req) === snap(req) ? t.saved : baseline(req) }];
        }
        return [{ ...t, req, saved: baseline(req) }];
      }),
    );
    const running = affected.length - refreshable.length;
    return { changedDrafts, missing, running };
  };

  // Selecting an imported workspace triggers the workspace effect when its id
  // changes. When it is already selected, explicitly reload every workspace
  // list because that effect does not run again.
  const refreshAfterImport = async (workspaceIds: string[]) => {
    const target = workspaceIds[0];
    const selected = wsRef.current?.id;
    await loadWorkspaces(target);
    const lists =
      selected === target
        ? Promise.all([loadTree(), loadEnvs(), loadProfiles(), loadHistory()])
        : Promise.resolve();
    const [tabRefresh] = await Promise.all([refreshImportedTabs(workspaceIds), lists]);
    return tabRefresh;
  };

  const importNotice = (
    message: string,
    result: Awaited<ReturnType<typeof refreshAfterImport>>,
  ) => {
    const notices = [
      result.changedDrafts
        ? `${result.changedDrafts} unsaved tab(s) kept; stored requests changed.`
        : "",
      result.missing
        ? `${result.missing} missing request tab(s) marked unsaved or closed.`
        : "",
      result.running ? `${result.running} running tab(s) were left untouched.` : "",
    ].filter(Boolean);
    notify(`${message}${notices.length ? ` ${notices.join(" ")}` : ""}`);
  };

  // Asked before a linked file is relocated: the reload that follows replaces
  // the tab's draft, so unsaved edits are discarded only once confirmed.
  const confirmReload = async (id: string) => {
    const t = tabsRef.current.find((x) => x.req.id === id);
    if (!t || !isDirty(t)) return true;
    return ask(`“${t.req.name}” has unsaved changes. Choosing a new location for its linked file reloads the saved request and discards them. Continue?`, {
      title: "Unsaved changes",
      kind: "warning",
      okLabel: "Discard and continue",
      cancelLabel: "Keep editing",
    });
  };

  // The tab's own workspace, as it is now: a send can outlive a workspace switch
  // or an environment change (a resend runs after a prompt).
  const envOf = (wsId: string) => {
    const cur = wsRef.current;
    return (cur?.id === wsId ? cur : workspacesRef.current.find((w) => w.id === wsId))?.active_environment_id ?? null;
  };

  const send = async (sendAnyway = false, id: string | null = active) => {
    const t = tabsRef.current.find((x) => x.req.id === id);
    if (!t || !ws || !canStart(t)) return;
    const execId = uid();
    const rid = t.req.id;
    updateTab(rid, { running: true, execId, progress: null });
    try {
      const view = await api.send({ workspace_id: t.wsId, request_id: rid, spec: t.req.spec, environment_id: envOf(t.wsId), send_anyway: sendAnyway }, execId);
      updateTab(rid, { view, running: false, execId: null });
      void loadHistory().catch(fail);
      if (!sendAnyway && view.record.findings.some((f) => f.code === "local.lint_blocked")) {
        const go = await ask("The body failed syntax validation and this request blocks invalid bodies. Send it anyway?", {
          title: "Invalid body",
          kind: "warning",
          okLabel: "Send anyway",
          cancelLabel: "Keep editing",
        });
        if (go) await send(true, rid);
      }
    } catch (e) {
      updateTab(rid, { running: false, execId: null });
      // Canceled before it was prepared: nothing was sent or recorded.
      if ((e as Error).message !== "CANCELED") fail(e);
    }
  };

  const connect = async () => {
    const t = tabsRef.current.find((x) => x.req.id === active);
    if (!t || !ws || !canStart(t)) return;
    const execId = uid();
    const attemptId = uid();
    sessionAttempts.current.set(attemptId, execId);
    updateTab(t.req.id, { session: { execId, attemptId, ...NO_MESSAGES }, view: null });
    opening.current.add(attemptId);
    try {
      await api.sessionOpen(
        {
          workspace_id: t.wsId,
          request_id: t.req.id,
          spec: t.req.spec,
          environment_id: envOf(t.wsId),
          send_anyway: false,
        },
        execId,
        attemptId,
      );
    } catch (e) {
      sessionAttempts.current.delete(attemptId);
      detachedAttempts.current.delete(attemptId);
      opening.current.delete(attemptId);
      earlyAborts.current.delete(attemptId);
      // Only this open's session: the tab may hold a newer one by now.
      setTabs((ts) =>
        ts.map((x) => (x.session?.attemptId === attemptId ? { ...x, session: null } : x)),
      );
      if (!stopped.current.delete(attemptId)) fail(e);
      return;
    }
    opening.current.delete(attemptId);
    if (earlyAborts.current.delete(attemptId)) await cancelSession(execId, attemptId);
  };

  const show = (v: View) => {
    setView(v);
    setMounted((m) => (m.has(v) ? m : new Set(m).add(v)));
    if (v !== "requests") void loadTree().catch(fail);
  };

  // A history entry that no longer opens (a damaged record, a lock) says why.
  const openHistory = async (id: string) => {
    try {
      setDialog({ kind: "history", view: await api.historyGet(id) });
    } catch (e) {
      fail(e);
    }
  };

  const cancel = async () => {
    try {
      if (tab?.execId) await api.cancel(tab.execId);
    } catch (e) {
      fail(e);
    }
  };

  // Abort a session, or an open still connecting; an open it abandons is not an
  // error to report. The backend finds nothing to stop both for a session that
  // is already over (its end event is on the way) and for an open it has not
  // registered yet. The latter is canceled again once it opens (`connect`), or
  // right away if it opened while this cancel was on its way.
  const abortSession = async (sid: string, attemptId: string, retry = true): Promise<void> => {
    // Native admission checks the expected attempt even after this Workbench
    // unmounts or its tab closes while an open reply is still pending.
    const wasOpening = opening.current.has(attemptId);
    stopped.current.add(attemptId);
    try {
      await api.sessionCancel(sid, attemptId);
    } catch (e) {
      if (String((e as Error).message ?? e) !== "the session is no longer open") {
        stopped.current.delete(attemptId);
        throw e;
      }
      if (!wasOpening) stopped.current.delete(attemptId);
      else if (opening.current.has(attemptId)) earlyAborts.current.add(attemptId);
      else if (retry) await abortSession(sid, attemptId, false);
    }
  };

  // The session console's Cancel.
  const cancelSession = async (sid: string, attemptId: string) => {
    try {
      await abortSession(sid, attemptId);
    } catch (e) {
      fail(e);
    }
  };

  // Stop what a tab still runs in the backend: the tab is its only control, so
  // it must stay open when this fails. Returns whether nothing is left running.
  const stopWork = async (t: OpenTab, outcome = "so its tab stays open"): Promise<boolean> => {
    const sid = t.session?.execId;
    try {
      if (sid) await abortSession(sid, t.session!.attemptId);
      if (t.running && t.execId) await api.cancel(t.execId);
      return true;
    } catch (e) {
      notify(`Could not stop “${t.req.name}”, ${outcome}: ${String((e as Error).message ?? e)}`);
      return false;
    }
  };

  // A closing tab's session keeps its completion owner, without the tab.
  const detachSession = (session: OpenTab["session"]) => {
    if (session && sessionAttempts.current.delete(session.attemptId)) {
      detachedAttempts.current.set(session.attemptId, session.execId);
    }
  };

  const closeTab = async (id: string) => {
    const t = tabsRef.current.find((x) => x.req.id === id);
    if (!t) return;
    const live = liveWork(t);
    const dirty = isDirty(t);
    if (live) {
      const what = live === "session" ? "an open session that will be disconnected" : "a request in flight that will be canceled";
      const ok = await ask(`“${t.req.name}” has ${what}${dirty ? " and unsaved changes that will be discarded" : ""}. Close it?`, {
        title: live === "session" ? "Open session" : "Request in flight",
        kind: "warning",
        okLabel: live === "session" ? "Disconnect and close" : "Cancel and close",
        cancelLabel: "Keep open",
      });
      if (!ok) return;
    } else if (dirty) {
      const discard = await ask(`“${t.req.name}” has unsaved changes. Close without saving?`, { title: "Unsaved changes", kind: "warning", okLabel: "Discard", cancelLabel: "Keep open" });
      if (!discard) return;
    }
    const cur = tabsRef.current.find((x) => x.req.id === id);
    if (cur && !(await stopWork(cur))) return;
    detachSession(cur?.session);
    setTabs((ts) => ts.filter((x) => x.req.id !== id));
    setActive((a) => (a === id ? (tabsRef.current.find((x) => x.req.id !== id && x.wsId === t.wsId)?.req.id ?? null) : a));
  };

  const removeNode = async (n: TreeNode) => {
    // The unfiltered node: a filtered folder may hide some of its requests.
    const ids = new Set(requestIds([findNode(tree, n.id) ?? n]));
    const affected = tabsRef.current.filter((t) => ids.has(t.req.id));
    const stop = affected.some((t) => liveWork(t)) ? " Its open session or request in flight will be stopped." : "";
    const dirty = affected.filter(isDirty).length;
    const edits = !dirty ? "" : n.kind === "request" ? " Its unsaved changes will be lost." : ` Unsaved changes in ${dirty} open tab(s) will be lost.`;
    const ok = await ask(n.kind === "folder" ? `Delete folder “${n.name}” and everything in it?${stop}${edits}` : `Delete “${n.name}”?${stop}${edits}`, { title: "Delete", kind: "warning", okLabel: "Delete" });
    if (!ok) return;
    try {
      // Stop first: a tab whose work could not be stopped stays, and so does its request.
      const gone = tabsRef.current.filter((t) => ids.has(t.req.id));
      const results = await Promise.all(gone.map((t) => stopWork(t, "so the delete was abandoned and its tab stays open")));
      if (results.includes(false)) return;
      if (n.kind === "folder") await api.deleteFolder(n.id);
      else await api.deleteRequest(n.id);
      for (const t of gone) detachSession(t.session);
      setTabs((ts) => ts.filter((t) => !ids.has(t.req.id)));
      setActive((a) => (a && ids.has(a) ? null : a));
      await loadTree();
    } catch (e) {
      fail(e);
    }
  };

  const deleteWorkspace = async (id: string) => {
    try {
      // Stop first: if a tab's work could not be stopped, the workspace and its tabs stay.
      const gone = tabsRef.current.filter((t) => t.wsId === id);
      const results = await Promise.all(gone.map((t) => stopWork(t, "so the workspace was not deleted and its tab stays open")));
      if (results.includes(false)) return;
      await api.deleteWorkspace(id);
      for (const t of gone) detachSession(t.session);
      const ids = new Set(gone.map((t) => t.req.id));
      setTabs((ts) => ts.filter((t) => t.wsId !== id));
      setActive((a) => (a && ids.has(a) ? null : a));
      // Another workspace is selected (a new one is made if none is left).
      await loadWorkspaces();
    } catch (e) {
      fail(e);
    }
  };

  const moveInto = async (dragId: string, dragKind: string, folderId: string | null) => {
    try {
      const key = Date.now();
      if (dragKind === "request") await api.moveRequest(dragId, folderId, key);
      else if (dragId !== folderId) await api.moveFolder(dragId, folderId, key);
      await loadTree();
    } catch (e) {
      fail(e);
    }
  };

  // ------------------------------------------------------------- shortcuts
  // Keep the window keydown listener bound to the committed render before paint
  // (a passive useEffect leaves the previous render's active tab, view or
  // dialog closure handling keys until effects flush).
  const onKeyRef = useRef<(e: KeyboardEvent) => void>(() => {});
  useLayoutEffect(() => {
    onKeyRef.current = (e: KeyboardEvent) => {
      const mod = e.metaKey || e.ctrlKey;
      // Locking works from anywhere, a dialog or a confirmation included.
      if (mod && e.key.toLowerCase() === "l") {
        e.preventDefault();
        props.onLock();
        return;
      }
      // A confirmation or a dialog is showing, Workbench's own or one a view
      // opened (any Modal): its keys (Escape, ⌘/Ctrl+Enter) are its own.
      if (asking || dialog || modalOpen(e)) return;
      // The sidebar shows beside every view.
      if (mod && e.key.toLowerCase() === "b") {
        e.preventDefault();
        setSideCollapsed((c) => !c);
        return;
      }
      // The rest act on the active request tab, which only the Requests view
      // shows: in Runner, Load tests or Contract they would send, save or
      // cancel a request the user cannot see.
      if (view !== "requests") return;
      if (mod && e.key === "Enter") {
        e.preventDefault();
        void send();
      } else if (mod && e.key.toLowerCase() === "s") {
        e.preventDefault();
        void saveTab();
      } else if (mod && e.key.toLowerCase() === "n") {
        e.preventDefault();
        void newRequest(null);
      } else if (e.key === "Escape" && tab?.running) {
        void cancel();
      }
    };
  });
  useLayoutEffect(() => {
    const onKey = (e: KeyboardEvent) => onKeyRef.current(e);
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, []);

  // Tell the backend the user is active (idle auto-lock).
  useEffect(() => {
    let last = 0;
    const ping = () => {
      const n = Date.now();
      if (n - last > 15000) {
        last = n;
        // Best effort: a profile that locked meanwhile shows the lock screen itself.
        void api.touch().catch(() => {});
      }
    };
    window.addEventListener("pointerdown", ping);
    window.addEventListener("keydown", ping);
    return () => {
      window.removeEventListener("pointerdown", ping);
      window.removeEventListener("keydown", ping);
    };
  }, []);

  const filtered = useMemo(() => filterTree(tree, filter.trim().toLowerCase()), [tree, filter]);
  const activeEnv = envs.find((e) => e.id === ws?.active_environment_id) ?? null;
  const profilesLoaded = profilesWs !== null && profilesWs === ws?.id;
  const sidebar = useMemo(() => ({ resize: (d: number) => setSideW((w) => clamp(200, 520, w + d)) }), []);

  // ------------------------------------------------------------------ render
  return (
    <SidebarContext.Provider value={sidebar}>
      <div className={`shell${sideCollapsed ? " side-collapsed" : ""}`} style={{ ["--sidebar-w" as string]: `${sideW}px` }}>
        <header className="topbar">
          <button
            className="btn ghost icon-btn"
            aria-label={sideCollapsed ? "Show sidebar" : "Hide sidebar"}
            title={`${sideCollapsed ? "Show" : "Hide"} sidebar (${shortcut("B")})`}
            onClick={() => setSideCollapsed((c) => !c)}
          >
            <Icon name="sidebar" />
          </button>
          <div className="brand">
            <img className="brand-mark" src={mark} alt="" />
            <span className="brand-name">Anvil</span>
          </div>
          <span className="divider" />
          <div className="topbar-group">
            <div className="picker" title={ws ? `Workspace: ${ws.name}` : "Workspace"}>
              <Icon name="layers" size={15} />
              <select
                className="field"
                aria-label="Workspace"
                value={ws?.id ?? ""}
                onChange={async (e) => {
                  if (e.target.value === "__new") {
                    try {
                      const w = await api.createWorkspace("New workspace");
                      await loadWorkspaces(w.id);
                      setDialog({ kind: "rename", id: w.id, isFolder: false, name: w.name });
                    } catch (err) {
                      fail(err);
                    }
                  } else if (e.target.value === "__reimport") {
                    if (ws) setDialog({ kind: "reimport", id: ws.id, name: ws.name });
                  } else if (e.target.value === "__delete") {
                    if (ws) setDialog({ kind: "deleteWorkspace", id: ws.id, name: ws.name });
                  } else {
                    const w = workspaces.find((x) => x.id === e.target.value);
                    if (w) setWs(w);
                  }
                }}
              >
                {workspaces.map((w) => (
                  <option key={w.id} value={w.id}>
                    {w.name + (wsNotes.get(w.id) ?? "")}
                  </option>
                ))}
                <option value="__new">+ New workspace…</option>
                {ws && <option value="__reimport">Reimport a changed spec…</option>}
                {ws && <option value="__delete">Delete this workspace…</option>}
              </select>
            </div>
            <button className="btn ghost icon-btn" aria-label="Workspace settings" title="Workspace auth, variables and settings" onClick={() => setDialog("workspace")}>
              <Icon name="sliders" />
            </button>
            <div className="picker" title={`Environment: ${activeEnv?.name ?? "none"}`}>
              <span className={`env-dot${activeEnv ? " on" : ""}`} />
              <select
                className="field"
                aria-label="Environment"
                value={ws?.active_environment_id ?? ""}
                onChange={async (e) => {
                  if (!ws) return;
                  if (e.target.value === "__manage") return setDialog("env");
                  let w: Workspace;
                  try {
                    w = await api.saveWorkspace({ ...ws, active_environment_id: e.target.value || null });
                  } catch (err) {
                    fail(err);
                    return;
                  }
                  setWs(w);
                  setWorkspaces((l) => l.map((x) => (x.id === w.id ? w : x)));
                }}
              >
                <option value="">No environment</option>
                {envs.map((e) => (
                  <option key={e.id} value={e.id}>
                    {e.name}
                  </option>
                ))}
                <option value="__manage">Manage environments…</option>
              </select>
            </div>
          </div>
          <span className="divider" />
          <div className="viewswitch" role="group" aria-label="View">
            <button aria-pressed={view === "requests"} aria-label="Requests" title="Requests" onClick={() => show("requests")}>
              <Icon name="send" size={14} />
              <span className="vs-label">Requests</span>
            </button>
            <button aria-pressed={view === "runner"} aria-label={liveRuns.runner ? "Runner (run in progress)" : "Runner"} title={liveRuns.runner ? "A run is in progress" : "Collection runner"} onClick={() => show("runner")}>
              <Icon name="listChecks" size={14} />
              <span className="vs-label">Runner</span>
              {liveRuns.runner && <span className="live-dot" data-testid="runner-live" />}
            </button>
            <button aria-pressed={view === "load"} aria-label={liveRuns.load ? "Load tests (run in progress)" : "Load tests"} title={liveRuns.load ? "A load run is in progress" : "Load tests"} onClick={() => show("load")}>
              <Icon name="zap" size={14} />
              <span className="vs-label">Load tests</span>
              {liveRuns.load && <span className="live-dot" data-testid="load-live" />}
            </button>
            <button aria-pressed={view === "contract"} aria-label="API contract" title="Check OpenAPI descriptions against your API standards" onClick={() => show("contract")}>
              <Icon name="fileCheck" size={14} />
              <span className="vs-label">Contract</span>
            </button>
          </div>
          <span className="spacer" />
          <div className="topbar-group">
            <button className="btn ghost collapsible" title="Connection profiles: TLS, proxies and Ferrum gateways" aria-label="Profiles" onClick={() => setDialog("profiles")}>
              <Icon name="shield" />
              <span className="collapsible-label">Profiles</span>
            </button>
            <button className="btn ghost collapsible" title="Import a spec, collection or Anvil bundle" aria-label="Import" onClick={() => setDialog("import")}>
              <Icon name="download" />
              <span className="collapsible-label">Import</span>
            </button>
            <button className="btn ghost collapsible" title="Export a workspace or a full backup" aria-label="Export" onClick={() => setDialog("export")}>
              <Icon name="upload" />
              <span className="collapsible-label">Export</span>
            </button>
            <button className="btn ghost icon-btn" aria-label="Settings" title="Settings" onClick={() => setDialog("settings")}>
              <Icon name="gear" />
            </button>
          </div>
          <span className="divider" />
          <button className="btn" onClick={props.onLock} title={`Lock (${shortcut("L")})`}>
            <Icon name="lock" size={14} />
            Lock
          </button>
        </header>

        {mounted.has("load") && viewWs && (
          <LoadView
            workspaceId={viewWs.id}
            tree={tree}
            environments={envs}
            notify={notify}
            hidden={view !== "load"}
            onLiveChange={(load) => setLiveRuns((l) => ({ ...l, load }))}
          />
        )}
        {mounted.has("contract") && viewWs && (
          <ContractView workspaceId={viewWs.id} notify={notify} hidden={view !== "contract"} sourcesRevision={specReimports} />
        )}
        {mounted.has("runner") && viewWs && (
          <RunnerView
            workspaceId={viewWs.id}
            tree={tree}
            environments={envs}
            activeEnvironment={viewWs.active_environment_id ?? null}
            notify={notify}
            hidden={view !== "runner"}
            onLiveChange={(runner) => setLiveRuns((l) => ({ ...l, runner }))}
          />
        )}
        <div className="main" style={{ display: view === "requests" ? undefined : "none" }}>
          <aside className="sidebar" aria-label="Collections and history">
            <div className="side-tabs" role="tablist">
              <button className="side-tab" role="tab" aria-selected={side === "tree"} onClick={() => setSide("tree")}>
                <Icon name="layers" size={14} />
                Collections
              </button>
              <button
                className="side-tab"
                role="tab"
                aria-selected={side === "history"}
                onClick={() => {
                  setSide("history");
                  void loadHistory().catch(fail);
                }}
              >
                <Icon name="history" size={14} />
                History
              </button>
            </div>
            {side === "tree" && (
              <>
                <div className="side-toolbar">
                  <div className="search">
                    <Icon name="search" size={14} />
                    <input className="field" placeholder="Filter requests" aria-label="Filter requests" value={filter} onChange={(e) => setFilter(e.target.value)} />
                  </div>
                  <button className="btn ghost icon-btn" title={`New request (${shortcut("N")})`} aria-label="New request" onClick={() => newRequest(null)}>
                    <Icon name="plus" />
                  </button>
                  <button className="btn ghost icon-btn" title="New folder" aria-label="New folder" onClick={() => newFolder(null)}>
                    <Icon name="folderPlus" />
                  </button>
                </div>
                <div className="side-body" onDragOver={(e) => e.preventDefault()} onDrop={(e) => onDropTo(e, null, moveInto)}>
                  {treeWs !== ws?.id ? (
                    <div className="side-empty">Loading…</div>
                  ) : (
                    filtered.length === 0 && <div className="side-empty">{filter ? "No requests match this filter." : "No requests yet. Create one, or import a spec or bundle."}</div>
                  )}
                  <Tree
                    nodes={filtered}
                    depth={0}
                    parentId={null}
                    expanded={filter ? new Set(allIds(filtered)) : expanded}
                    activeId={active}
                    onToggle={(id) => setExpanded((s) => (s.has(id) ? new Set([...s].filter((x) => x !== id)) : new Set(s).add(id)))}
                    onOpen={openRequest}
                    onNewRequest={newRequest}
                    onNewFolder={newFolder}
                    onRename={(n) => setDialog({ kind: "rename", id: n.id, isFolder: n.kind === "folder", name: n.name })}
                    onFolderSettings={(id) => setDialog({ kind: "folder", id })}
                    onDuplicate={async (n) => {
                      try {
                        await api.duplicateRequest(n.id);
                        await loadTree();
                      } catch (e) {
                        fail(e);
                      }
                    }}
                    onDelete={removeNode}
                    onMove={moveInto}
                  />
                </div>
              </>
            )}
            {side === "history" && (
              <div className="side-body">
                {history.length === 0 && <div className="side-empty">No history yet. Every send is recorded here, encrypted.</div>}
                {history.map((h) => (
                  <div
                    key={h.id}
                    className="hist-row"
                    role="button"
                    tabIndex={0}
                    title={`${h.method} ${h.url}\n${h.summary}`}
                    onClick={() => void openHistory(h.id)}
                    onKeyDown={(e) => e.key === "Enter" && void openHistory(h.id)}
                  >
                    <div className="hist-line">
                      <span className={`method m-${h.method}`}>{h.method}</span>
                      <span className="hist-url">{h.url}</span>
                    </div>
                    <div className="hist-line">
                      <span className={historyPill(h)}>{h.status ?? "—"}</span>
                      <span className="hist-meta">{h.summary}</span>
                      <span className="hist-when" title={new Date(h.started_at).toLocaleString()}>
                        {fmtAgo(h.started_at)}
                      </span>
                    </div>
                  </div>
                ))}
              </div>
            )}
          </aside>
          <SidebarResizer />
          <section className="work">
            <nav className="tabbar">
              <div className="tabs-scroll" role="tablist" aria-label="Open requests">
                {wsTabs.map((t) => {
                  const dirty = isDirty(t);
                  return (
                    <div
                      key={t.req.id}
                      className="tab"
                      role="tab"
                      aria-selected={t.req.id === active}
                      title={t.req.spec.url ? `${t.req.name}\n${t.req.spec.url}` : t.req.name}
                      onClick={() => setActive(t.req.id)}
                      onAuxClick={(e) => e.button === 1 && closeTab(t.req.id)}
                    >
                      <RequestTag protocol={t.req.spec.protocol} method={t.req.spec.method} />
                      <span className="name">{t.req.name}</span>
                      {t.session && <span className="live-dot tab-live" role="img" aria-label="live session" title="Live session" />}
                      <span className={`tab-end${dirty ? " is-dirty" : ""}`}>
                        {dirty && <span className="dirty" aria-label="unsaved" />}
                        <button
                          className="btn ghost xs icon-btn"
                          aria-label={`Close ${t.req.name}`}
                          title="Close"
                          onClick={(e) => {
                            e.stopPropagation();
                            void closeTab(t.req.id);
                          }}
                        >
                          <Icon name="x" size={12} strokeWidth={2.2} />
                        </button>
                      </span>
                    </div>
                  );
                })}
              </div>
              <div className="tabbar-actions">
                <button className="btn ghost small icon-btn" title="New request" aria-label="New request tab" onClick={() => newRequest(null)}>
                  <Icon name="plus" size={15} />
                </button>
                <button
                  className={`btn ghost small icon-btn${layout === "side" ? " active" : ""}`}
                  aria-pressed={layout === "side"}
                  aria-label="Side-by-side layout"
                  title={
                    layout === "side"
                      ? "Stack the request above the response"
                      : `Show the request and response side by side${editorWide ? "" : " (when the window is wide enough)"}`
                  }
                  onClick={toggleLayout}
                >
                  <Icon name="splitColumns" size={15} />
                </button>
              </div>
            </nav>
            {tab && ws ? (
              <div
                ref={editorRef}
                className={`editor${sideBySide ? " side" : ""}`}
                style={{ ["--req-h" as string]: `${reqHeight}%`, ["--req-w" as string]: `${reqWidth}%` }}
              >
                <div className="req-parts">
                  <RequestEditor
                    key={tab.req.id}
                    req={tab.req}
                    onChange={(req) => updateTab(tab.req.id, { req })}
                    onSend={(anyway) => void send(anyway)}
                    onConnect={() => void connect()}
                    connected={!!tab.session}
                    onSave={() => void saveTab()}
                    onCancel={() => void cancel()}
                    running={tab.running}
                    dirty={isDirty(tab)}
                    workspaceId={ws.id}
                    environmentId={ws.active_environment_id ?? null}
                    profiles={profiles}
                    profilesLoaded={profilesLoaded}
                    onReload={() => reloadSaved(tab.req.id)}
                    confirmReload={() => confirmReload(tab.req.id)}
                    savedUrl={tab.saved.url}
                    onTreeChanged={() => void loadTree().catch(fail)}
                  />
                </div>
                <div
                  className="hsplit"
                  role="separator"
                  aria-orientation={sideBySide ? "vertical" : "horizontal"}
                  aria-label="Resize request and response"
                  onMouseDown={(e) => {
                    const host = (e.currentTarget.parentElement as HTMLElement).getBoundingClientRect();
                    if (sideBySide) {
                      drag(e, "x", (_d, ev) => setReqWidth(clamp(25, 75, ((ev.clientX - host.left) / host.width) * 100)));
                    } else {
                      const pane = (e.currentTarget.parentElement as HTMLElement).querySelector(":scope > .req-parts > .pane");
                      const top = pane?.getBoundingClientRect().top ?? host.top + 96;
                      drag(e, "y", (_d, ev) => setReqHeight(clamp(10, 80, ((ev.clientY - top) / host.height) * 100)));
                    }
                  }}
                />
                {tab.session ? (
                  <SessionConsole
                    protocol={tab.req.spec.protocol ?? "http"}
                    messages={tab.session.messages}
                    leftOut={tab.session.leftOut}
                    onSend={(c) => api.sessionSend(tab.session!.execId, tab.session!.attemptId, c)}
                    onCancel={() => void cancelSession(tab.session!.execId, tab.session!.attemptId)}
                  />
                ) : (
                  <ResponsePanel view={tab.view} running={tab.running} progressBytes={tab.progress} onCancel={() => void cancel()} notify={notify} />
                )}
              </div>
            ) : (
              <div className="empty">
                <div>
                  <img className="empty-mark" src={mark} alt="" />
                  <div className="big">Put your APIs to the test.</div>
                  <div className="sub">Open a request from the sidebar, or start a new one.</div>
                  <button className="btn primary" onClick={() => newRequest(null)}>
                    <Icon name="plus" size={15} />
                    New request
                  </button>
                  <div className="keys">
                    <span>
                      <Keys k="N" /> new
                    </span>
                    <span>
                      <Keys k="Enter" /> send
                    </span>
                    <span>
                      <Keys k="S" /> save
                    </span>
                  </div>
                </div>
              </div>
            )}
          </section>
        </div>

        <footer className="statusbar">
          <span title="Local profile">
            <Icon name="lock" size={12} />
            Profile: {props.profileName}
          </span>
          <span>
            <span className={`dot${activeEnv ? " on" : ""}`} />
            Environment: {activeEnv?.name ?? "none"}
          </span>
          <span className="spacer" />
          {launchUpdate?.update && (
            <button className="update-chip" title={`Ferrum Anvil ${launchUpdate.update.version} is available`} onClick={() => setDialog("update")}>
              <Icon name="download" size={12} />
              Update {launchUpdate.update.version}
            </button>
          )}
          <span className="local">
            <Icon name="shield" size={12} />
            Local-only · no account
          </span>
          <span className="catalog-wrap" title={`Diagnostics catalog ${catalog}`}>
            <span className="catalog">Diagnostics catalog {catalog}</span>
          </span>
        </footer>

        {dialog === "env" && ws && (
          <EnvironmentsDialog
            workspace={ws}
            onClose={() => setDialog(null)}
            onChanged={async (saved) => {
              if (saved) {
                setWs(saved);
                setWorkspaces((l) => l.map((x) => (x.id === saved.id ? saved : x)));
              }
              // Start the workspace read now, before awaiting the
              // environments: starting it is what retires an older
              // workspace read still on its way, which would otherwise
              // land after `saved` and overwrite it.
              const refreshed = loadWorkspaces(ws.id);
              try {
                await Promise.all([loadEnvs(), refreshed]);
              } catch (e) {
                fail(e);
              }
            }}
          />
        )}
        {dialog === "workspace" && ws && (
          <ScopeSettingsDialog
            target={{ kind: "workspace", workspace: ws }}
            workspaceId={ws.id}
            profiles={profiles}
            profilesLoaded={profilesLoaded}
            onClose={() => setDialog(null)}
            onSaved={(w) => {
              if (w) {
                setWs(w);
                setWorkspaces((l) => l.map((x) => (x.id === w.id ? w : x)));
              }
            }}
          />
        )}
        {typeof dialog === "object" && dialog?.kind === "folder" && ws && (
          <ScopeSettingsDialog target={{ kind: "folder", id: dialog.id }} workspaceId={ws.id} profiles={profiles} profilesLoaded={profilesLoaded} onClose={() => setDialog(null)} onSaved={() => void loadTree().catch(fail)} />
        )}
        {dialog === "profiles" && ws && <ProfilesDialog workspaceId={ws.id} onClose={() => setDialog(null)} onChanged={loadProfiles} />}
        {dialog === "export" && <ExportDialog workspace={ws} onClose={() => setDialog(null)} notify={notify} />}
        {dialog === "import" && (
          <ImportDialog
            workspaceId={ws?.id ?? null}
            workspaceName={ws?.name ?? null}
            onSpecImported={async (r) => {
              setDialog(null);
              const missing = r.report.required_variables.length;
              const variables = missing ? ` Fill in ${missing} variable(s) before sending.` : "";
              const done = `Imported ${r.requests} request(s). Nothing was sent.${variables}`;
              try {
                importNotice(done, await refreshAfterImport([r.workspace_id]));
              } catch (e) {
                notify(`${done} The workspace could not be refreshed: ${String((e as Error).message ?? e)}`);
              }
            }}
            onClose={() => setDialog(null)}
            onImported={async (ids) => {
              const done = `Imported ${ids.length} workspace(s). Nothing was run.`;
              try {
                importNotice(done, await refreshAfterImport(ids));
              } catch (e) {
                notify(`${done} The workspaces could not be refreshed: ${String((e as Error).message ?? e)}`);
              }
            }}
          />
        )}
        {dialog === "settings" && <SettingsDialog onClose={() => setDialog(null)} onSaved={(s) => document.documentElement.setAttribute("data-theme", s.theme)} />}
        {typeof dialog === "object" && dialog?.kind === "rename" && (
          <RenameDialog
            name={dialog.name}
            onClose={() => setDialog(null)}
            onSave={async (name) => {
              try {
                if (dialog.isFolder) {
                  const f = await api.getFolder(dialog.id);
                  await api.saveFolder({ ...f, name });
                } else if (workspaces.some((w) => w.id === dialog.id)) {
                  const w = workspaces.find((x) => x.id === dialog.id)!;
                  const saved = await api.saveWorkspace({ ...w, name });
                  setWorkspaces((l) => l.map((x) => (x.id === saved.id ? saved : x)));
                  setWs(saved);
                } else {
                  const open = tabsRef.current.find((t) => t.req.id === dialog.id);
                  if (!open) {
                    await api.saveRequest({ ...(await api.getRequest(dialog.id)), name });
                  } else {
                    const stored = JSON.parse(open.saved.text) as {
                      n: string;
                      s: RequestDefinition["spec"];
                    };
                    const prior = saving.current.get(open.req.id);
                    const run = (prior ?? Promise.resolve(undefined))
                      .catch(() => undefined)
                      .then((lastSaved) => {
                        const current = tabsRef.current.find((t) => t.req.id === open.req.id);
                        const source = lastSaved ?? current?.req ?? open.req;
                        return api.saveRequest({
                          ...source,
                          name,
                          spec: lastSaved?.spec ?? stored.s,
                        });
                      });
                    saving.current.set(open.req.id, run);
                    try {
                      const saved = await run;
                      setTabs((ts) =>
                        ts.map((t) =>
                          t.req.id === saved.id
                            ? { ...t, req: { ...saved, spec: t.req.spec }, saved: baseline(saved) }
                            : t,
                        ),
                      );
                    } finally {
                      if (saving.current.get(open.req.id) === run) saving.current.delete(open.req.id);
                    }
                  }
                }
                await loadTree();
              } catch (e) {
                fail(e);
              }
              setDialog(null);
            }}
          />
        )}
        {typeof dialog === "object" && dialog?.kind === "reimport" && (
          <SpecReimportDialog
            workspaceId={dialog.id}
            workspaceName={dialog.name}
            requestName={(id) => findNode(tree, id)?.name}
            onClose={() => setDialog(null)}
            onReimported={async (r) => {
              const wsId = dialog.id;
              setDialog(null);
              // The Contract view shows the import's stored original: read it again.
              setSpecReimports((n) => n + 1);
              const done = `Reimported ${r.fileName}: the import has ${r.requests} request(s) now. Nothing was sent.`;
              try {
                importNotice(done, await refreshAfterImport([wsId]));
              } catch (e) {
                notify(`${done} The workspace could not be refreshed: ${String((e as Error).message ?? e)}`);
              }
            }}
          />
        )}
        {typeof dialog === "object" && dialog?.kind === "deleteWorkspace" && (
          <DeleteWorkspaceDialog
            name={dialog.name}
            openTabs={tabs.filter((t) => t.wsId === dialog.id)}
            onClose={() => setDialog(null)}
            onDelete={async () => {
              setDialog(null);
              await deleteWorkspace(dialog.id);
            }}
          />
        )}
        {typeof dialog === "object" && dialog?.kind === "history" && (
          <Modal
            title={`${dialog.view.record.prepared.method} ${dialog.view.record.prepared.url}`}
            wide
            onClose={() => setDialog(null)}
            footer={
              dialog.view.record.request_id ? (
                <button
                  className="btn"
                  onClick={() => {
                    const rid = dialog.view.record.request_id!;
                    setDialog(null);
                    void openRequest(rid).catch(() => notify("That saved request no longer exists."));
                  }}
                >
                  <Icon name="file" size={14} />
                  Open the saved request
                </button>
              ) : undefined
            }
          >
            <div className="history-view">
              <ResponsePanel view={dialog.view} running={false} progressBytes={null} onCancel={() => {}} notify={notify} />
            </div>
          </Modal>
        )}
        {dialog === "update" && launchUpdate && <UpdateDialog check={launchUpdate} onClose={() => setDialog(null)} />}
        <UpdatePrompt check={launchUpdate} onUpgrade={() => setDialog("update")} />
        <Toast message={toast} onClose={() => setToast(null)} />
        {confirmPrompt}
      </div>
    </SidebarContext.Provider>
  );
}

/** Shown in the workspace switcher: what each workspace's open tabs still hold, by workspace id. */
function workspaceNotes(ts: OpenTab[]): Map<string, string> {
  const counts = new Map<string, { unsaved: number; live: number }>();
  for (const t of ts) {
    const c = counts.get(t.wsId) ?? { unsaved: 0, live: 0 };
    if (isDirty(t)) c.unsaved += 1;
    if (liveWork(t)) c.live += 1;
    counts.set(t.wsId, c);
  }
  const notes = new Map<string, string>();
  for (const [id, { unsaved, live }] of counts) {
    const parts = [unsaved ? `${unsaved} unsaved` : "", live ? `${live} live` : ""].filter(Boolean);
    if (parts.length) notes.set(id, ` (${parts.join(", ")})`);
  }
  return notes;
}

function findNode(nodes: TreeNode[], id: string): TreeNode | null {
  for (const n of nodes) {
    if (n.id === id) return n;
    const hit = findNode(n.children, id);
    if (hit) return hit;
  }
  return null;
}
function requestIds(nodes: TreeNode[]): string[] {
  return nodes.flatMap((n) => (n.kind === "request" ? [n.id] : requestIds(n.children)));
}

const PROTOCOL_TAGS: Partial<Record<Protocol, string>> = { web_socket: "WS", grpc: "gRPC", sse: "SSE", tcp: "TCP", udp: "UDP", mcp: "MCP" };

function protoShort(p: string) {
  return PROTOCOL_TAGS[p as Protocol] ?? p.toUpperCase();
}

/** The method of an HTTP request, or the short name of any other protocol. */
function RequestTag(props: { protocol?: Protocol | null; method?: string | null }) {
  const label = (props.protocol ?? "http") === "http" ? (props.method ?? "GET") : protoShort(props.protocol!);
  return <span className={`method m-${label}`}>{label}</span>;
}

function RenameDialog(props: { name: string; onClose: () => void; onSave: (n: string) => void }) {
  const [n, setN] = useState(props.name);
  return (
    <Modal
      title="Rename"
      onClose={props.onClose}
      footer={
        <>
          <button className="btn" onClick={props.onClose}>
            Cancel
          </button>
          <button className="btn primary" disabled={!n.trim()} onClick={() => props.onSave(n.trim())}>
            Save
          </button>
        </>
      }
    >
      <form
        onSubmit={(e) => {
          e.preventDefault();
          if (n.trim()) props.onSave(n.trim());
        }}
      >
        <input className="field full" aria-label="Name" value={n} onChange={(e) => setN(e.target.value)} onFocus={(e) => e.target.select()} />
      </form>
    </Modal>
  );
}

/**
 * Deleting a workspace deletes everything in it, so its name is typed to
 * confirm (a misclick on the menu cannot do it).
 */
function DeleteWorkspaceDialog(props: { name: string; openTabs: OpenTab[]; onClose: () => void; onDelete: () => void }) {
  const [typed, setTyped] = useState("");
  const ok = typed === props.name;
  const stop = props.openTabs.some((t) => liveWork(t)) ? " Its open sessions and requests in flight will be stopped." : "";
  const dirty = props.openTabs.filter(isDirty).length;
  const edits = dirty ? ` Unsaved changes in ${dirty} open tab(s) will be lost.` : "";
  return (
    <Modal
      title="Delete workspace"
      onClose={props.onClose}
      footer={
        <>
          <button className="btn" onClick={props.onClose}>
            Cancel
          </button>
          <button className="btn danger" disabled={!ok} onClick={props.onDelete}>
            Delete workspace
          </button>
        </>
      }
    >
      <form
        onSubmit={(e) => {
          e.preventDefault();
          if (ok) props.onDelete();
        }}
      >
        <p className="confirm-message">
          Delete “{props.name}” and everything in it: requests, folders, environments, profiles, secrets, load plans and history. This cannot be undone.
          {stop}
          {edits}
        </p>
        <label className="lbl">
          Type the workspace name to confirm
          <input className="field full" value={typed} onChange={(e) => setTyped(e.target.value)} data-autofocus />
        </label>
      </form>
    </Modal>
  );
}

function filterTree(nodes: TreeNode[], q: string): TreeNode[] {
  if (!q) return nodes;
  const out: TreeNode[] = [];
  for (const n of nodes) {
    const kids = filterTree(n.children, q);
    const hit = n.name.toLowerCase().includes(q) || (n.url ?? "").toLowerCase().includes(q);
    if (hit || kids.length) out.push({ ...n, children: hit && n.kind === "folder" ? n.children : kids });
  }
  return out;
}
function allIds(nodes: TreeNode[]): string[] {
  return nodes.flatMap((n) => [n.id, ...allIds(n.children)]);
}

/** A History row's status pill, coloured by HTTP status class or, without
 * one (a session, a transport failure), in the error colour only for a
 * failed exchange. */
function historyPill(h: HistoryItem): string {
  if (h.status != null) return `status-pill s${String(h.status)[0]}`;
  return h.failed ? "status-pill s5" : "status-pill";
}

function onDropTo(e: React.DragEvent, folderId: string | null, move: (id: string, kind: string, folder: string | null) => void) {
  e.preventDefault();
  e.stopPropagation();
  const data = e.dataTransfer.getData("application/x-anvil-node");
  if (!data) return;
  const { id, kind } = JSON.parse(data) as { id: string; kind: string };
  move(id, kind, folderId);
}

function Tree(props: {
  nodes: TreeNode[];
  depth: number;
  /** The folder these nodes are in (null: the workspace root). */
  parentId: string | null;
  expanded: Set<string>;
  activeId: string | null;
  onToggle: (id: string) => void;
  onOpen: (id: string) => void;
  onNewRequest: (folder: string) => void;
  onNewFolder: (parent: string) => void;
  onRename: (n: TreeNode) => void;
  onFolderSettings: (id: string) => void;
  onDuplicate: (n: TreeNode) => void;
  onDelete: (n: TreeNode) => void;
  onMove: (id: string, kind: string, folder: string | null) => void;
}) {
  const [over, setOver] = useState<string | null>(null);
  const nested = props.depth > 0;
  return (
    <div role={nested ? "group" : "tree"} className={nested ? "tree-group" : undefined} style={nested ? { ["--depth" as string]: props.depth } : undefined}>
      {props.nodes.map((n) => {
        const isOpen = props.expanded.has(n.id);
        const folder = n.kind === "folder";
        return (
          <div key={n.id}>
            <div
              className={`tree-row${folder ? " folder" : ""}${props.activeId === n.id ? " selected" : ""}${over === n.id ? " drop-target" : ""}`}
              role="treeitem"
              aria-expanded={folder ? isOpen : undefined}
              aria-selected={props.activeId === n.id}
              tabIndex={0}
              title={folder ? n.name : n.url ? `${n.name}\n${n.url}` : n.name}
              style={{ paddingLeft: 6 + props.depth * 14 }}
              draggable
              onDragStart={(e) => e.dataTransfer.setData("application/x-anvil-node", JSON.stringify({ id: n.id, kind: n.kind }))}
              onDragOver={(e) => {
                if (folder) {
                  e.preventDefault();
                  setOver(n.id);
                }
              }}
              onDragLeave={() => setOver(null)}
              onDrop={(e) => {
                setOver(null);
                if (folder) onDropTo(e, n.id, props.onMove);
                // A drop on a request files the dragged node in that request's
                // folder; a node already in it (the row itself, a sibling) stays put.
                else onDropTo(e, props.parentId, (id, kind, to) => !props.nodes.some((x) => x.id === id) && props.onMove(id, kind, to));
              }}
              onClick={() => (folder ? props.onToggle(n.id) : props.onOpen(n.id))}
              onKeyDown={(e) => {
                // Keys on the row's own action buttons belong to those buttons.
                if (e.target !== e.currentTarget) return;
                if (e.key === "Enter") folder ? props.onToggle(n.id) : props.onOpen(n.id);
                if (e.key === "F2") props.onRename(n);
                if (e.key === "Delete" || e.key === "Backspace") props.onDelete(n);
              }}
            >
              {folder ? (
                <>
                  <span className="caret">
                    <Icon name="chevronRight" size={12} strokeWidth={2.2} />
                  </span>
                  <Icon name={isOpen ? "folderOpen" : "folder"} size={15} className="folder-icon" />
                </>
              ) : (
                <RequestTag protocol={n.protocol} method={n.method} />
              )}
              <span className="name">{n.name}</span>
              <span className="actions" onClick={(e) => e.stopPropagation()}>
                {folder && (
                  <>
                    <button className="btn ghost xs icon-btn" title="New request here" aria-label="New request in folder" onClick={() => props.onNewRequest(n.id)}>
                      <Icon name="plus" size={14} />
                    </button>
                    <button className="btn ghost xs icon-btn" title="New subfolder" aria-label="New subfolder" onClick={() => props.onNewFolder(n.id)}>
                      <Icon name="folderPlus" size={14} />
                    </button>
                    <button className="btn ghost xs icon-btn" title="Folder auth, variables and settings" aria-label="Folder settings" onClick={() => props.onFolderSettings(n.id)}>
                      <Icon name="sliders" size={14} />
                    </button>
                  </>
                )}
                {!folder && (
                  <button className="btn ghost xs icon-btn" title="Duplicate" aria-label="Duplicate" onClick={() => props.onDuplicate(n)}>
                    <Icon name="copy" size={14} />
                  </button>
                )}
                <button className="btn ghost xs icon-btn" title="Rename (F2)" aria-label="Rename" onClick={() => props.onRename(n)}>
                  <Icon name="pencil" size={14} />
                </button>
                <button className="btn ghost xs icon-btn danger" title="Delete" aria-label="Delete" onClick={() => props.onDelete(n)}>
                  <Icon name="trash" size={14} />
                </button>
              </span>
            </div>
            {folder && isOpen && <Tree {...props} nodes={n.children} depth={props.depth + 1} parentId={n.id} />}
          </div>
        );
      })}
    </div>
  );
}
