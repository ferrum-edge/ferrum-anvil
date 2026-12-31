// Management dialogs: environments, connection profiles, export/import and
// app settings. All persistence happens in Rust.
import { useEffect, useRef, useState } from "react";
import { DiagnosticImport } from "./DiagnosticImport";
import {
  api,
  type ExportPreview,
  type FileGrant,
  type ImportReport,
  type ProviderInfo,
  type SpecImported,
  type StorageCleanup,
  type StorageCleanupRecord,
  type SystemInfo,
  type UndecodableRevision,
} from "./api";
import type {
  AppSettings,
  ClientIdentity,
  DiagnosticDetailAccess,
  Environment,
  HboneMarker,
  HboneOptions,
  HostBinding,
  IntegrationProfile,
  KeyValue,
  ProtectionMode,
  ProxyProfile,
  TlsProfile,
  Variable,
  Workspace,
} from "./generated/contracts";
import { P12Picker, PemFromFile } from "./AuthEditor";
import { SpecImport } from "./SpecImport";
import { ListText, Modal, SecretField, Tabs, humanize, uid } from "./ui";
import { useConfirm } from "./Confirm";
import { Icon, type IconName } from "./icons";
import { displayPath } from "./LinkedFile";
import { UpdateSettings } from "./Update";
import { WorkloadIdentityFields } from "./WorkloadApi";

const now = () => new Date().toISOString();

/** Ferrum Edge releases with a source-audited catalog in anvil-diagnostics
 * (`catalog/ferrum/<id>/outcomes.json`), newest first; new profiles use the first. */
export const FERRUM_COMPATIBILITY = [
  { id: "ferrum-edge-1.7.0", label: "Ferrum Edge 1.7.0" },
  { id: "ferrum-edge-1.6.0", label: "Ferrum Edge 1.6.0" },
  { id: "ferrum-edge-1.5.0", label: "Ferrum Edge 1.5.0" },
  { id: "ferrum-edge-1.4.0", label: "Ferrum Edge 1.4.0" },
  { id: "ferrum-edge-1.2.0", label: "Ferrum Edge 1.2.0" },
  { id: "ferrum-edge-1.1.0", label: "Ferrum Edge 1.1.0" },
  { id: "ferrum-edge-1.0.1", label: "Ferrum Edge 1.0.1" },
] as const;

// ------------------------------------------------------------ environments

/** Whether `a` was saved no earlier than `b` (by `updated_at`). */
function newer(a: { updated_at: string }, b: { updated_at: string }): boolean {
  return Date.parse(a.updated_at) >= Date.parse(b.updated_at);
}

export function EnvironmentsDialog(props: { workspace: Workspace; onClose: () => void; onChanged: (saved?: Workspace) => void }) {
  // The workspace as last saved here, until the parent's reload brings a
  // newer copy. A copy older than one this dialog saved (a reload that
  // answers late) is not taken.
  const [workspace, setWorkspace] = useState(props.workspace);
  useEffect(() => setWorkspace((cur) => (newer(props.workspace, cur) ? props.workspace : cur)), [props.workspace]);
  const [envs, setEnvs] = useState<Environment[]>([]);
  const [sel, setSel] = useState<string>("__base");
  // Unsaved edits per variable set. A set without one shows its stored values,
  // which follow every save and reload; an edit is dropped only by the save of
  // that very edit, so neither a reload, nor a save that lands after the
  // editor moved on (or came back), puts older values over newer ones.
  const [edits, setEdits] = useState<Record<string, { variables: Variable[]; name: string }>>({});
  const [err, setErr] = useState<string | null>(null);
  // Only the latest list read is shown: an earlier one that answers late
  // could predate a save made since.
  const reads = useRef(0);
  const load = async () => {
    const n = ++reads.current;
    const e = await api.environments(props.workspace.id);
    if (n === reads.current) setEnvs(e);
    return e;
  };
  useEffect(() => {
    load().catch((e) => setErr(`The environments could not be read: ${String((e as Error).message)}`));
  }, []);
  const selEnv = envs.find((x) => x.id === sel);
  const stored =
    sel === "__base"
      ? { variables: workspace.variables ?? [], name: "Workspace variables" }
      : { variables: selEnv?.variables ?? [], name: selEnv?.name ?? "" };
  const { variables: draft, name } = edits[sel] ?? stored;
  const edit = (patch: Partial<{ variables: Variable[]; name: string }>) =>
    setEdits((all) => ({ ...all, [sel]: { ...(all[sel] ?? stored), ...patch } }));
  const dropEdit = (set: string, only?: { variables: Variable[]; name: string }) =>
    setEdits((all) => (set in all && (!only || all[set] === only) ? Object.fromEntries(Object.entries(all).filter(([k]) => k !== set)) : all));
  const saveIt = async () => {
    setErr(null);
    const [sentSel, sent] = [sel, edits[sel]];
    try {
      let saved: Workspace | undefined;
      if (sentSel === "__base") {
        saved = await api.saveWorkspace({ ...workspace, variables: draft });
        setWorkspace(saved);
      } else {
        const env = await api.saveEnvironment({ ...selEnv!, name, variables: draft });
        reads.current++; // a list read already on its way predates this save
        setEnvs((all) => all.map((x) => (x.id === env.id ? env : x)));
      }
      // Saved: the set shows its stored values again, unless edited since.
      if (sent) dropEdit(sentSel, sent);
      // Hand the parent the saved workspace itself before any further
      // await, not only a reload: the dialog's local copy dies with it,
      // and a dialog closed and reopened while the list below is still
      // loading must seed from the saved values.
      props.onChanged(saved);
      await load();
    } catch (e) {
      setErr(String((e as Error).message));
    }
  };
  return (
    <Modal
      title="Environments and variables"
      wide
      onClose={props.onClose}
      footer={
        <>
          {sel !== "__base" && (
            <button
              className="btn ghost danger"
              onClick={async () => {
                setErr(null);
                try {
                  await api.deleteEnvironment(sel);
                } catch (e) {
                  // Still stored: keep it, and its unsaved edits, open.
                  setErr(String((e as Error).message));
                  return;
                }
                dropEdit(sel);
                setSel("__base");
                props.onChanged();
                await load().catch((e) => setErr(String((e as Error).message)));
              }}
            >
              <Icon name="trash" size={14} />
              Delete environment
            </button>
          )}
          <span className="spacer" />
          <button className="btn" onClick={props.onClose}>
            Close
          </button>
          <button className="btn primary" onClick={saveIt}>
            Save
          </button>
        </>
      }
    >
      <div className="split-dialog">
        <nav className="nav-list" aria-label="Variable sets">
          <button className="nav-item" aria-current={sel === "__base"} onClick={() => setSel("__base")}>
            <Icon name="layers" size={15} />
            <span>Workspace base</span>
          </button>
          {envs.map((e) => (
            <button key={e.id} className="nav-item" aria-current={sel === e.id} onClick={() => setSel(e.id)}>
              <Icon name="globe" size={15} />
              <span>{e.name}</span>
            </button>
          ))}
          <button
            className="nav-item add"
            onClick={async () => {
              setErr(null);
              try {
                const e = await api.saveEnvironment({ id: crypto.randomUUID(), schema_version: 1, created_at: now(), updated_at: now(), workspace_id: props.workspace.id, name: "New environment", variables: [] });
                await load();
                setSel(e.id);
                props.onChanged();
              } catch (e) {
                setErr(String((e as Error).message));
              }
            }}
          >
            <Icon name="plus" size={15} />
            <span>New environment</span>
          </button>
        </nav>
        <div className="col">
          {sel !== "__base" && (
            <label className="lbl">
              Name
              <input className="field" value={name} onChange={(e) => edit({ name: e.target.value })} />
            </label>
          )}
          <p className="hint">Precedence: run values → request → folders → active environment → workspace base. Secret variables are masked, redacted from history and exported only as placeholders unless you choose an encrypted export.</p>
          <VariablesEditor vars={draft} onChange={(variables) => edit({ variables })} workspaceId={props.workspace.id} />
          {err && <div className="bad-box">{err}</div>}
        </div>
      </div>
    </Modal>
  );
}

export function VariablesEditor(props: { vars: Variable[]; onChange: (v: Variable[]) => void; workspaceId: string }) {
  const set = (i: number, v: Variable) => props.onChange(props.vars.map((x, j) => (j === i ? v : x)));
  return (
    <div className="col">
      <div className="var-table">
        <div className="var-row var-head">
          <span />
          <span>Name</span>
          <span>Value</span>
          <span>Secret</span>
          <span />
        </div>
        {props.vars.length === 0 && <div className="kv-empty">No variables yet.</div>}
        {props.vars.map((v, i) => (
          <div key={i} className={`var-row${v.enabled === false ? " off" : ""}`}>
            <input type="checkbox" aria-label="Enabled" checked={v.enabled !== false} onChange={(e) => set(i, { ...v, enabled: e.target.checked })} />
            <input className="field mono" aria-label="Variable name" placeholder="name" value={v.name} onChange={(e) => set(i, { ...v, name: e.target.value })} />
            <div className="var-value">
              {v.secret ? (
                <SecretField
                  label={v.name || "Secret value"}
                  vaultLabel="Value (secret)"
                  hideLabel
                  value={v.value}
                  workspaceId={props.workspaceId}
                  onChange={(value) => set(i, { ...v, value })}
                />
              ) : (
                <input
                  className="field mono"
                  aria-label="Value"
                  placeholder="value or {{variable}}"
                  value={v.value.kind === "template" ? v.value.value : ""}
                  onChange={(e) => set(i, { ...v, value: { kind: "template", value: e.target.value } })}
                />
              )}
            </div>
            <input type="checkbox" aria-label="Secret" title="Secret: masked, redacted from history, exported only as a placeholder" checked={!!v.secret} onChange={(e) => set(i, { ...v, secret: e.target.checked })} />
            <button className="btn ghost icon-btn" aria-label="Remove variable" title="Remove variable" onClick={() => props.onChange(props.vars.filter((_, j) => j !== i))}>
              <Icon name="x" />
            </button>
          </div>
        ))}
      </div>
      <button className="btn small start" onClick={() => props.onChange([...props.vars, { name: "", value: { kind: "template", value: "" }, enabled: true }])}>
        <Icon name="plus" size={14} />
        Variable
      </button>
    </div>
  );
}

// ------------------------------------------------------- connection profiles

type PTab = "tls" | "proxy" | "ferrum";

/**
 * `onChanged` refreshes the caller's copy of the profiles (Workbench's
 * request settings); the dialog waits for it and reports a failure.
 */
export function ProfilesDialog(props: { workspaceId: string; onClose: () => void; onChanged: () => Promise<void> | void }) {
  const [tab, setTab] = useState<PTab>("tls");
  const [tls, setTls] = useState<TlsProfile[]>([]);
  const [proxy, setProxy] = useState<ProxyProfile[]>([]);
  const [ints, setInts] = useState<IntegrationProfile[]>([]);
  const [editing, setEditing] = useState<{ kind: PTab; value: TlsProfile | ProxyProfile | IntegrationProfile } | null>(null);
  const [err, setErr] = useState<string | null>(null);
  const { confirm, prompt, open: asking } = useConfirm();
  const removeButton = useRef<HTMLButtonElement>(null);
  // The profiles whose removal is being written: none can be saved (which
  // would put it back) or removed again until its own removal settles.
  const [removing, setRemoving] = useState<ReadonlySet<string>>(new Set());
  // Each list read is numbered when it starts. A profile removed in this
  // dialog maps to the number of the last read started before its removal
  // was written: such a read may still list it, and answer after the
  // removal, so it is filtered out of that read (Save would otherwise put a
  // removed gateway back). A read started after the removal is the store's
  // own answer and lists whatever exists, a profile re-created under that id
  // included, by this dialog or elsewhere.
  const reads = useRef(0);
  const removedBefore = useRef(new Map<string, number>());
  // Focus goes back to Remove gateway after a cancelled prompt, once this
  // dialog is no longer inert (an inert element cannot take the focus).
  const [cancelled, setCancelled] = useState(0);
  useEffect(() => {
    if (cancelled && !asking) {
      removeButton.current?.focus();
      setCancelled(0);
    }
  }, [cancelled, asking]);
  const load = async () => {
    const n = ++reads.current;
    const [a, b, c] = await Promise.all([api.tlsProfiles(props.workspaceId), api.proxyProfiles(props.workspaceId), api.integrations(props.workspaceId)]);
    setTls(a);
    setProxy(b);
    setInts(c.filter((p) => n > (removedBefore.current.get(p.id) ?? 0)));
  };
  useEffect(() => {
    load().catch((e) => setErr(`The profiles could not be read: ${String((e as Error).message)}`));
  }, []);
  const base = { id: crypto.randomUUID(), workspace_id: props.workspaceId, created_at: now(), updated_at: now() };
  // After a save or removal: this dialog's list and the caller's copy, both
  // awaited. A failure of either is reported after what did happen (`done`).
  const refresh = async (done: string) => {
    const [list, caller] = await Promise.allSettled([load(), (async () => props.onChanged())()]);
    const reason = (e: unknown) => String((e as Error)?.message ?? e);
    const failed: string[] = [];
    if (list.status === "rejected") failed.push(`the list could not be refreshed: ${reason(list.reason)}`);
    if (caller.status === "rejected") failed.push(`the request settings' profile list could not be refreshed: ${reason(caller.reason)}`);
    if (failed.length > 0) setErr(`${done}, but ${failed.join("; ")}`);
  };
  const saveIt = async () => {
    if (!editing) return;
    setErr(null);
    try {
      if (editing.kind === "tls") await api.saveTlsProfile(editing.value as TlsProfile);
      if (editing.kind === "proxy") await api.saveProxyProfile(editing.value as ProxyProfile);
      if (editing.kind === "ferrum") await api.saveIntegration(editing.value as IntegrationProfile);
    } catch (e) {
      setErr(String((e as Error).message));
      return;
    }
    setEditing(null);
    await refresh("Saved");
  };
  // A saved gateway profile can be removed; a new one is only discarded.
  const removable = editing?.kind === "ferrum" && ints.some((p) => p.id === editing.value.id);
  // The saved profile's console link is opened by the backend, from the
  // store (http(s) only); an unsaved edit of the link is not.
  const savedGateway = editing?.kind === "ferrum" ? ints.find((p) => p.id === editing.value.id) : undefined;
  const openConsole = async () => {
    if (!savedGateway) return;
    setErr(null);
    try {
      await api.openIntegrationConsole(savedGateway.id);
    } catch (e) {
      setErr(`The console link was not opened: ${String((e as Error).message)}`);
    }
  };
  const removeIt = async () => {
    if (!editing) return;
    const id = editing.value.id;
    // The saved name: the one being removed, not an unsaved edit of it.
    const name = ints.find((p) => p.id === id)?.name ?? (editing.value as IntegrationProfile).name;
    const ok = await confirm(`Remove gateway “${name}”? Sends to its hosts are no longer trusted as a Ferrum gateway unless another profile matches them.`, {
      title: "Remove gateway",
      kind: "warning",
      okLabel: "Remove",
    });
    if (!ok) {
      setCancelled((n) => n + 1);
      return;
    }
    setErr(null);
    setRemoving((s) => new Set(s).add(id));
    try {
      try {
        await api.deleteIntegration(id);
      } catch (e) {
        setErr(String((e as Error).message));
        return;
      }
      // Removed: drop it here at once, and from every read started before
      // now, so a failed or late refresh cannot leave it listed (and savable
      // back). Close the editor only if it still shows it: a slow delete
      // must not close another draft opened meanwhile.
      removedBefore.current.set(id, reads.current);
      setInts((cur) => cur.filter((p) => p.id !== id));
      setEditing((cur) => (cur?.value.id === id ? null : cur));
      await refresh("Removed");
    } finally {
      setRemoving((s) => {
        const left = new Set(s);
        left.delete(id);
        return left;
      });
    }
  };
  // While a prompt shows, this dialog is inert (focus and clicks stay in the
  // prompt), and Escape answers the prompt, not this dialog too.
  return (
    <>
      <div inert={asking}>
        <Modal
          title="Connection profiles"
          wide
          onClose={() => !asking && props.onClose()}
          footer={
            editing ? (
              <>
                <button className="btn" onClick={() => setEditing(null)}>
                  <Icon name="chevronLeft" size={14} />
                  Back
                </button>
                {removable && (
                  <button className="btn ghost danger" ref={removeButton} disabled={removing.has(editing.value.id)} onClick={removeIt}>
                    <Icon name="trash" size={14} />
                    Remove gateway
                  </button>
                )}
                <span className="spacer" />
                <button className="btn primary" disabled={removing.has(editing.value.id)} onClick={saveIt}>
                  Save profile
                </button>
              </>
            ) : undefined
          }
        >
          {!editing && (
            <>
              <Tabs
                tabs={[
                  { id: "tls" as PTab, label: "TLS & client certificates", count: tls.length },
                  { id: "proxy" as PTab, label: "Proxies", count: proxy.length },
                  { id: "ferrum" as PTab, label: "Ferrum gateways", count: ints.length },
                ]}
                value={tab}
                onChange={setTab}
              />
              {tab === "tls" && (
                <ProfileList
                  icon="shield"
                  newLabel="New TLS profile"
                  empty="No TLS profiles. Requests use the system trust store with verification on."
                  items={tls.map((p) => ({
                    id: p.id,
                    name: p.name,
                    warn: p.verify === false ? "verification off" : undefined,
                    meta: `${p.verify === false ? "verification off" : "verification on"}${spiffeLabel(p)} · ${p.client_identity ? `client cert (${p.client_identity.format})` : "no client cert"} · ${(p.extra_roots_pem ?? []).length} extra CA${p.server_name_override ? ` · SNI ${p.server_name_override}` : ""}`,
                  }))}
                  onEdit={(id) => setEditing({ kind: "tls", value: tls.find((p) => p.id === id)! })}
                  onNew={() => setEditing({ kind: "tls", value: { ...base, name: "New TLS profile", verify: true, use_system_roots: true, extra_roots_pem: [], bindings: [], min_version: "tls12" } })}
                />
              )}
              {tab === "proxy" && (
                <ProfileList
                  icon="globe"
                  newLabel="New proxy"
                  empty="No proxies. Requests connect directly unless a proxy is chosen."
                  items={proxy.map((p) => ({ id: p.id, name: p.name, meta: `${p.kind === "hbone" ? "HBONE" : p.kind} ${p.address}${p.tls_profile_id ? ` · TLS: ${tls.find((t) => t.id === p.tls_profile_id)?.name ?? "missing profile"}` : ""}${p.no_proxy ? ` · bypass: ${p.no_proxy}` : ""}` }))}
                  onEdit={(id) => setEditing({ kind: "proxy", value: proxy.find((p) => p.id === id)! })}
                  onNew={() => setEditing({ kind: "proxy", value: { ...base, name: "New proxy", kind: "http", address: "127.0.0.1:8080", no_proxy: "localhost,127.0.0.1" } })}
                />
              )}
              {tab === "ferrum" && (
                <>
                  <p className="hint">
                    Declaring a destination as a Ferrum Edge gateway lets Anvil treat its <code>X-Gateway-Error</code> markers as gateway-authored (still coarse). Without a profile, the same header from any server is only a “Ferrum-like marker”.
                  </p>
                  <ProfileList
                    icon="layers"
                    newLabel="New gateway"
                    empty="No gateways declared."
                    items={ints.map((p) => ({ id: p.id, name: p.name, meta: `${p.compatibility_id} · ${p.hosts.map((h) => h.host + (h.port ? `:${h.port}` : "")).join(", ")}${p.require_verified_tls === false ? " · plain-HTTP trust (lab)" : ""}${p.console_url ? " · console link" : ""}` }))}
                    onEdit={(id) => setEditing({ kind: "ferrum", value: ints.find((p) => p.id === id)! })}
                    onNew={() => setEditing({ kind: "ferrum", value: { ...base, name: "My gateway", kind: "ferrum_gateway", hosts: [{ host: "gateway.example.com" }], compatibility_id: FERRUM_COMPATIBILITY[0].id, require_verified_tls: true } })}
                  />
                </>
              )}
            </>
          )}
          {editing?.kind === "tls" && <TlsForm p={editing.value as TlsProfile} onChange={(value) => setEditing({ kind: "tls", value })} />}
          {editing?.kind === "proxy" && <ProxyForm p={editing.value as ProxyProfile} tlsProfiles={tls} onChange={(value) => setEditing({ kind: "proxy", value })} />}
          {editing?.kind === "ferrum" && (
            <FerrumForm p={editing.value as IntegrationProfile} savedConsoleUrl={savedGateway?.console_url ?? null} onOpenConsole={openConsole} onChange={(value) => setEditing({ kind: "ferrum", value })} />
          )}
          {err && <div className="bad-box">{err}</div>}
        </Modal>
      </div>
      {prompt}
    </>
  );
}

function ProfileList(props: {
  items: { id: string; name: string; meta: string; warn?: string }[];
  onEdit: (id: string) => void;
  onNew: () => void;
  icon: IconName;
  newLabel: string;
  empty: string;
}) {
  return (
    <div className="col">
      {props.items.length === 0 && <div className="empty-note">{props.empty}</div>}
      {props.items.map((i) => (
        <button key={i.id} className="list-card" onClick={() => props.onEdit(i.id)}>
          <Icon name={props.icon} size={18} />
          <span className="grow">
            <b>{i.name}</b>
            <span className="meta" title={i.meta}>
              {i.meta}
            </span>
          </span>
          {i.warn && <span className="badge warn">{i.warn}</span>}
          <Icon name="chevronRight" size={14} />
        </button>
      ))}
      <button className="btn small start" onClick={props.onNew}>
        <Icon name="plus" size={14} />
        {props.newLabel}
      </button>
    </div>
  );
}

function hostsText(h: { host: string; port?: number | null }[] | undefined) {
  return (h ?? []).map((b) => b.host + (b.port ? `:${b.port}` : "")).join(", ");
}

const HOST_AND_PORT = /^(.*?)(?::(\d+))?$/;

function parseHosts(s: string) {
  return s
    .split(",")
    .map((x) => x.trim())
    .filter(Boolean)
    .map((x) => {
      const m = HOST_AND_PORT.exec(x)!;
      return { host: m[1], port: m[2] ? Number(m[2]) : null };
    });
}

function spiffeLabel(p: TlsProfile) {
  const s = p.server_spiffe;
  if (!s || !(s.expected_server_spiffe_id || s.trust_domain)) return "";
  return ` · SPIFFE ${s.expected_server_spiffe_id || `trust domain ${s.trust_domain}`}`;
}

export function TlsForm({ p, onChange }: { p: TlsProfile; onChange: (p: TlsProfile) => void }) {
  const id: ClientIdentity | null | undefined = p.client_identity;
  const spiffe = p.server_spiffe != null;
  const [certErr, setCertErr] = useState<string | null>(null);
  /** The PEM certificate text of a file the user picks, or null (none picked, or refused: said). */
  const pickCertificate = async (): Promise<string | null> => {
    setCertErr(null);
    try {
      const file = await api.chooseCertificateFile();
      return file ? await api.readCertificateFile(file.token) : null;
    } catch (e) {
      setCertErr(`The certificate was not loaded: ${String((e as Error).message)}`);
      return null;
    }
  };
  return (
    <div className="form">
      {certErr && (
        <div className="bad-box" role="alert">
          {certErr}
        </div>
      )}
      <label className="lbl">
        Name
        <input className="field" value={p.name} onChange={(e) => onChange({ ...p, name: e.target.value })} />
      </label>
      <label className="check">
        <input type="checkbox" checked={p.verify !== false} onChange={(e) => onChange({ ...p, verify: e.target.checked })} />
        Verify the server certificate (recommended)
      </label>
      {p.verify === false && (
        <div className="warn-box">
          <b>Verification disabled.</b> The connection stays encrypted but the server is not authenticated — anyone on the path could impersonate it. Prefer adding the server's CA below. This bypass applies only to requests that select this profile, is shown on every response, and is never enabled by an import.
        </div>
      )}
      <label className="check">
        <input type="checkbox" checked={p.use_system_roots !== false} onChange={(e) => onChange({ ...p, use_system_roots: e.target.checked })} />
        Trust the operating system's certificate store
      </label>
      <label className="lbl">
        Additional trusted CA certificates (PEM, scoped to this profile — never installed into the OS)
        <textarea
          className="field"
          rows={4}
          value={(p.extra_roots_pem ?? []).join("\n")}
          onChange={(e) => onChange({ ...p, extra_roots_pem: e.target.value.trim() ? [e.target.value] : [] })}
          placeholder="-----BEGIN CERTIFICATE-----"
        />
      </label>
      <button
        className="btn small start"
        onClick={async () => {
          const text = await pickCertificate();
          if (text) onChange({ ...p, extra_roots_pem: [...(p.extra_roots_pem ?? []), text] });
        }}
      >
        <Icon name="file" size={14} />
        Add CA from file…
      </button>
      <div className="fields">
        <label className="lbl">
          Minimum TLS version
          <select className="field" value={p.min_version ?? "tls12"} onChange={(e) => onChange({ ...p, min_version: e.target.value as "tls12" })}>
            <option value="tls12">TLS 1.2</option>
            <option value="tls13">TLS 1.3</option>
          </select>
        </label>
        <label className="lbl grow">
          SNI / verification name override (advanced)
          <input
            className="field mono"
            value={p.server_name_override ?? ""}
            placeholder="outbound_.8080_._.svc.ns.svc.cluster.local"
            onChange={(e) => onChange({ ...p, server_name_override: e.target.value || null })}
          />
        </label>
      </div>
      {p.server_name_override && (
        <p className="hint">
          Sent as the TLS server name (SNI) instead of the URL host; the HTTP authority is unchanged. The certificate is verified against this name{spiffe ? ", or against the SPIFFE identity below when set" : ""}.
        </p>
      )}
      <fieldset>
        <legend>Server identity (SPIFFE / mesh)</legend>
        <label className="check">
          <input
            type="checkbox"
            checked={spiffe}
            onChange={(e) => onChange({ ...p, server_spiffe: e.target.checked ? { expected_server_spiffe_id: "", trust_domain: "" } : null })}
          />
          Verify the server by its SPIFFE ID instead of the host name
        </label>
        {spiffe && (
          <div className="col">
            <p className="hint">
              The server's X.509-SVID must chain to the CA certificates above (the trust domain's bundle) and carry exactly one <code>spiffe://</code> URI SAN. DNS names in the certificate are not used. Set an exact ID, a trust domain, or both.
            </p>
            <label className="lbl">
              Expected server SPIFFE ID
              <input
                className="field mono"
                value={p.server_spiffe?.expected_server_spiffe_id ?? ""}
                placeholder="spiffe://cluster.local/ns/default/sa/my-service"
                onChange={(e) => onChange({ ...p, server_spiffe: { ...p.server_spiffe, expected_server_spiffe_id: e.target.value || null } })}
              />
            </label>
            <label className="lbl">
              Trusted trust domain
              <input
                className="field mono"
                value={p.server_spiffe?.trust_domain ?? ""}
                placeholder="cluster.local"
                onChange={(e) => onChange({ ...p, server_spiffe: { ...p.server_spiffe, trust_domain: e.target.value || null } })}
              />
            </label>
            {!(p.server_spiffe?.expected_server_spiffe_id || p.server_spiffe?.trust_domain) && <div className="warn-box">Set an expected SPIFFE ID or a trust domain; an empty SPIFFE check falls back to host-name verification.</div>}
            {(p.extra_roots_pem ?? []).length === 0 && !(id?.format === "workload_api" && id.trust_bundle) && (
              <div className="warn-box">Add the trust domain's CA certificates (its trust bundle) above, or take the bundle from the Workload API below; SPIFFE verification needs them.</div>
            )}
          </div>
        )}
      </fieldset>
      <fieldset>
        <legend>Client certificate (mTLS)</legend>
        <div className="fields">
          <select
            className="field"
            aria-label="Client certificate"
            value={id?.format ?? "none"}
            onChange={(e) =>
              onChange({
                ...p,
                client_identity:
                  e.target.value === "none"
                    ? null
                    : e.target.value === "pem"
                      ? { format: "pem", cert_chain_pem: "", private_key_pem: { kind: "template", value: "" } }
                      : e.target.value === "workload_api"
                        ? { format: "workload_api", endpoint: "", trust_bundle: true }
                        : { format: "pkcs12", bundle_b64: { kind: "template", value: "" }, password: { kind: "template", value: "" } },
              })
            }
          >
            <option value="none">None</option>
            <option value="pem">PEM certificate + key</option>
            <option value="pkcs12">PKCS#12 (.p12 / .pfx)</option>
            <option value="workload_api">SPIFFE Workload API (X.509-SVID)</option>
          </select>
        </div>
        {id?.format === "pem" && (
          <div className="col">
            <label className="lbl">
              Certificate chain (PEM)
              <textarea className="field" rows={4} value={id.cert_chain_pem} onChange={(e) => onChange({ ...p, client_identity: { ...id, cert_chain_pem: e.target.value } })} />
            </label>
            <button
              className="btn small start"
              onClick={async () => {
                const text = await pickCertificate();
                if (text) onChange({ ...p, client_identity: { ...id, cert_chain_pem: text } });
              }}
            >
              <Icon name="file" size={14} />
              Load certificate file…
            </button>
            <SecretField label="Private key (PEM)" multiline value={id.private_key_pem} workspaceId={p.workspace_id} onChange={(v) => onChange({ ...p, client_identity: { ...id, private_key_pem: v as typeof id.private_key_pem } })} />
            <PemFromFile label="Load private key file into the vault" workspaceId={p.workspace_id} onSecret={(v) => onChange({ ...p, client_identity: { ...id, private_key_pem: v as typeof id.private_key_pem } })} />
          </div>
        )}
        {id?.format === "pkcs12" && (
          <div className="col">
            <p className="hint">Pick the .p12/.pfx file; it is stored in the vault. Legacy RC2/3DES bundles are supported.</p>
            <P12Picker workspaceId={p.workspace_id} onSecret={(v) => onChange({ ...p, client_identity: { ...id, bundle_b64: v as typeof id.bundle_b64 } })} current={id.bundle_b64.kind === "secret" ? id.bundle_b64.secret.label : null} />
            <SecretField label="Bundle password" value={id.password} workspaceId={p.workspace_id} onChange={(v) => onChange({ ...p, client_identity: { ...id, password: v } })} />
          </div>
        )}
        {id?.format === "workload_api" && <WorkloadIdentityFields id={id} onChange={(v) => onChange({ ...p, client_identity: v })} />}
        {id && (
          <label className="lbl">
            Present only to these hosts (comma-separated; empty = any request using this profile)
            <ListText<HostBinding>
              value={p.bindings ?? []}
              format={hostsText}
              parse={parseHosts}
              onChange={(bindings) => onChange({ ...p, bindings })}
              placeholder="api.internal.example.com, *.mtls.example.com:8443"
            />
          </label>
        )}
        {id && (p.bindings ?? []).length === 0 && <div className="warn-box">This certificate will be offered to any server a request using this profile connects to, including redirect targets.</div>}
      </fieldset>
    </div>
  );
}

function headersText(h: KeyValue[] | undefined) {
  return (h ?? []).map((x) => `${x.name}: ${x.value}`).join("\n");
}
function parseHeaders(t: string): KeyValue[] {
  return t
    .split("\n")
    .map((l) => l.trim())
    .filter(Boolean)
    .map((l) => {
      const i = l.indexOf(":");
      return i < 0 ? { name: l, value: "", enabled: true } : { name: l.slice(0, i).trim(), value: l.slice(i + 1).trim(), enabled: true };
    });
}

export function ProxyForm({ p, tlsProfiles, onChange }: { p: ProxyProfile; tlsProfiles: TlsProfile[]; onChange: (p: ProxyProfile) => void }) {
  const hbone = p.kind === "hbone";
  const opts: HboneOptions = p.hbone ?? { marker: "none", extra_headers: [] };
  const setHbone = (h: HboneOptions) => onChange({ ...p, hbone: h });
  const tlsProfile = tlsProfiles.find((t) => t.id === p.tls_profile_id);
  return (
    <div className="form">
      <label className="lbl">
        Name
        <input className="field" value={p.name} onChange={(e) => onChange({ ...p, name: e.target.value })} />
      </label>
      <div className="fields">
        <label className="lbl">
          Type
          <select
            className="field"
            value={p.kind}
            onChange={(e) => {
              const kind = e.target.value as ProxyProfile["kind"];
              onChange(kind === "hbone" ? { ...p, kind, username: null, password: null, hbone: p.hbone ?? { marker: "none", extra_headers: [] } } : { ...p, kind });
            }}
          >
            <option value="http">HTTP (CONNECT)</option>
            <option value="https">HTTPS (TLS to proxy)</option>
            <option value="socks5">SOCKS5</option>
            <option value="hbone">HBONE (mesh: HTTP/2 CONNECT over mTLS)</option>
          </select>
        </label>
        <label className="lbl grow">
          {hbone ? "HBONE endpoint (host:port)" : "Address (host:port)"}
          <input className="field mono" value={p.address} onChange={(e) => onChange({ ...p, address: e.target.value })} />
        </label>
      </div>
      {(hbone || p.kind === "https") && (
        <label className="lbl">
          {hbone ? "TLS profile for the endpoint (client SVID, trust bundle, expected SPIFFE ID)" : "TLS profile for the proxy (optional; default: system roots, strict)"}
          <select className="field" value={p.tls_profile_id ?? ""} onChange={(e) => onChange({ ...p, tls_profile_id: e.target.value || null })}>
            <option value="">{hbone ? "Choose a TLS profile…" : "Default (system roots)"}</option>
            {tlsProfiles.map((t) => (
              <option key={t.id} value={t.id}>
                {t.name}
              </option>
            ))}
          </select>
        </label>
      )}
      {hbone && !p.tls_profile_id && <div className="warn-box">HBONE is mutual TLS: select a TLS profile with the workload's client SVID and the mesh trust bundle. Requests through this proxy are refused before sending until one is set.</div>}
      {hbone && tlsProfile && !tlsProfile.client_identity && <div className="warn-box">The selected TLS profile has no client certificate: the endpoint will not see an authenticated mesh peer.</div>}
      {hbone && tlsProfile && tlsProfile.verify === false && <div className="warn-box">The selected TLS profile disables verification: the HBONE endpoint's identity is not authenticated (shown on every response).</div>}
      {hbone && (
        <fieldset>
          <legend>HBONE CONNECT</legend>
          <p className="hint">
            Anvil sends <code>CONNECT</code> with <code>:authority</code> = the request's host:port over HTTP/2; a 2xx opens the tunnel and the request (HTTP, TLS, WebSocket or TCP) runs inside it. A fresh tunnel is opened per request.
          </p>
          <p className="hint" data-testid="hbone-udp-help">
            UDP requests (udp://) use a datagram tunnel: the <code>CONNECT</code> always carries the marker with the value <code>udp</code> ({(opts.marker ?? "none") === "istio_protocol" ? "x-istio-protocol: udp" : "x-ferrum-mesh-protocol: udp"}), and each datagram is one [u16 length][payload] record on the stream.
          </p>
          <div className="fields">
            <label className="lbl">
              Protocol marker
              <select className="field" value={opts.marker ?? "none"} onChange={(e) => setHbone({ ...opts, marker: e.target.value as HboneMarker })}>
                <option value="none">None (Istio ztunnel style)</option>
                <option value="ferrum_mesh_protocol">x-ferrum-mesh-protocol: hbone</option>
                <option value="istio_protocol">x-istio-protocol: hbone</option>
              </select>
            </label>
            <label className="lbl grow">
              Baggage (optional)
              <input
                className="field mono"
                value={opts.baggage ?? ""}
                placeholder="source.principal=spiffe://cluster.local/ns/default/sa/client"
                onChange={(e) => setHbone({ ...opts, baggage: e.target.value || null })}
              />
            </label>
          </div>
          <p className="hint">A marker never authenticates the client; identity baggage is honored only from trusted assertors that match the client SVID.</p>
          <label className="lbl">
            Extra CONNECT headers (one "Name: value" per line)
            <ListText<KeyValue>
              multiline
              rows={2}
              value={opts.extra_headers ?? []}
              format={headersText}
              parse={parseHeaders}
              onChange={(extra_headers) => setHbone({ ...opts, extra_headers })}
            />
          </label>
        </fieldset>
      )}
      {!hbone && (
        <>
          <label className="lbl">
            Username (optional)
            <input className="field mono" value={p.username ?? ""} onChange={(e) => onChange({ ...p, username: e.target.value || null })} />
          </label>
          <SecretField label="Password (optional)" value={p.password ?? undefined} workspaceId={p.workspace_id} onChange={(password) => onChange({ ...p, password })} />
        </>
      )}
      <label className="lbl">
        Bypass for (NO_PROXY: hosts, suffixes, CIDRs, * for all)
        <input className="field mono" value={p.no_proxy ?? ""} onChange={(e) => onChange({ ...p, no_proxy: e.target.value })} />
      </label>
    </div>
  );
}

function FerrumForm({
  p,
  savedConsoleUrl,
  onOpenConsole,
  onChange,
}: {
  p: IntegrationProfile;
  /** The console link of the saved profile (`null` for a new or link-less one): the one Open console opens. */
  savedConsoleUrl: string | null;
  onOpenConsole: () => void;
  onChange: (p: IntegrationProfile) => void;
}) {
  const edited = (p.console_url ?? null) !== savedConsoleUrl;
  return (
    <div className="form">
      <label className="lbl">
        Name
        <input className="field" value={p.name} onChange={(e) => onChange({ ...p, name: e.target.value })} />
      </label>
      <label className="lbl">
        Gateway frontend hosts (comma-separated, optional :port)
        <ListText<HostBinding> value={p.hosts} format={hostsText} parse={parseHosts} onChange={(hosts) => onChange({ ...p, hosts })} />
      </label>
      <label className="lbl">
        Compatibility catalog
        <select className="field" value={p.compatibility_id} onChange={(e) => onChange({ ...p, compatibility_id: e.target.value })}>
          {FERRUM_COMPATIBILITY.map((c) => (
            <option key={c.id} value={c.id}>
              {c.label}
            </option>
          ))}
          {!FERRUM_COMPATIBILITY.some((c) => c.id === p.compatibility_id) && <option value={p.compatibility_id}>{p.compatibility_id} (no catalog in this build)</option>}
        </select>
      </label>
      <label className="check">
        <input type="checkbox" checked={p.require_verified_tls !== false} onChange={(e) => onChange({ ...p, require_verified_tls: e.target.checked })} />
        Trust markers only over a verified TLS connection
      </label>
      {p.require_verified_tls === false && <div className="warn-box">Plain-HTTP trust is meant for local labs. Any host on the path could forge markers; findings are capped at “likely”.</div>}
      <label className="lbl">
        Console link (optional: a Ferrum Foundry or Nexus page, https or http, opened read-only in your browser)
        <input className="field mono" value={p.console_url ?? ""} placeholder="https://foundry.example/…" onChange={(e) => onChange({ ...p, console_url: e.target.value || null })} />
      </label>
      {savedConsoleUrl && (
        <div className="row">
          <button className="btn small" type="button" disabled={edited} onClick={onOpenConsole}>
            Open console
          </button>
          {edited && <span className="faint small-text">Save the profile to open the edited link.</span>}
        </div>
      )}
      <DiagnosticLookupForm p={p} onChange={onChange} />
    </div>
  );
}

/** The profile's G01 diagnostic reference lookup. */
function DiagnosticLookupForm({ p, onChange }: { p: IntegrationProfile; onChange: (p: IntegrationProfile) => void }) {
  const d = p.detail;
  const set = (detail: DiagnosticDetailAccess | null) => onChange({ ...p, detail });
  const blank: DiagnosticDetailAccess = { base_url: "", credential: { kind: "template", value: "" }, namespace: null };
  return (
    <fieldset>
      <legend>Diagnostic reference lookup</legend>
      <label className="check">
        <input type="checkbox" checked={!!d} onChange={(e) => set(e.target.checked ? blank : null)} />
        Ask the gateway for its own record of an error response
      </label>
      {d && (
        <>
          <label className="lbl">
            Admin listener URL
            <input className="field mono" value={d.base_url} placeholder="https://gateway.example:9443" onChange={(e) => set({ ...d, base_url: e.target.value })} />
          </label>
          <SecretField label="Lookup token" value={d.credential} workspaceId={p.workspace_id} onChange={(credential) => set({ ...d, credential })} />
          <label className="lbl">
            Gateway namespace (optional)
            <input className="field mono" value={d.namespace ?? ""} placeholder="ferrum" onChange={(e) => set({ ...d, namespace: e.target.value || null })} />
          </label>
        </>
      )}
      <p className="hint">
        The gateway adds <code>X-Ferrum-Diagnostic-Ref</code> to its error responses when <code>FERRUM_DIAGNOSTIC_REFS</code> is <code>errors</code> or <code>all</code> (off by
        default). Anvil looks the reference up with this token and uses the record only when it matches the response; only then can a gateway finding be “confirmed”. Use a dedicated,
        short-lived admin JWT with role <code>viewer</code>, scope <code>diagnostics:read</code> and an <code>ns</code> claim for the gateway's namespace, never a general admin token.
        The admin URL must be <code>https</code> (always verified), or <code>http</code> to a loopback address such as <code>127.0.0.1</code>. Imported profiles never bring a lookup.
      </p>
    </fieldset>
  );
}

// ------------------------------------------------------------ export/import

const MODES = [
  { id: "share_safely", label: "Share safely", desc: "No secrets. Sensitive literals become placeholders; recipients fill them in." },
  { id: "encrypted_transfer", label: "Encrypted transfer", desc: "Includes vault secrets, encrypted with a passphrase you give the recipient separately." },
  { id: "full_backup", label: "Full backup", desc: "Everything including history and settings, encrypted. Restores into a clean install without this computer's keychain." },
];

const VERBATIM_LINKED_FILE = /^((?:saved revision of )?\w+ '.*'(?: token file)?: |saved revision [0-9a-f-]+(?: token file)?: )(\\\\\?\\.*)$/s;

/**
 * An export preview's local file entry (`request 'Upload': /path/to/file`, `request 'Orders' token file: …`,
 * `saved revision of request 'Upload': …`) as shown: its path without the Windows `\\?\` verbatim prefix,
 * as `displayPath` shows it.
 */
export function displayLinkedFile(entry: string): string {
  const m = VERBATIM_LINKED_FILE.exec(entry);
  return m ? m[1] + displayPath(m[2]) : entry;
}

const NON_FILE_NAME_CHARS = /[^\w.-]+/g;

/** How the backend's note for the data of a dataset with sensitive columns it did not store begins. */
const SENSITIVE_DATA_NOTE = "The data of a dataset with sensitive columns in the file is not stored here";
// The backend's note for a workspace name an imported id now shadows (`SHADOWED_NAME_NOTE`).
const SHADOWED_NAME_NOTE = "An imported workspace's id is another workspace's name";

export function ExportDialog(props: { workspace: Workspace | null; onClose: () => void; notify: (m: string) => void }) {
  const [mode, setMode] = useState("share_safely");
  const [scope, setScope] = useState<"workspace" | "all">(props.workspace ? "workspace" : "all");
  const [includeStandards, setIncludeStandards] = useState(false);
  const [preview, setPreview] = useState<ExportPreview | null>(null);
  const [pass, setPass] = useState("");
  const [pass2, setPass2] = useState("");
  const [err, setErr] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const wsId = scope === "workspace" ? props.workspace?.id ?? null : null;
  const effMode = scope === "all" ? "full_backup" : mode;
  // Only the preview for the options now chosen is shown, and an earlier
  // preview's error goes with it.
  useEffect(() => {
    let alive = true;
    setPreview(null);
    setErr(null);
    api
      .exportPreview(wsId, effMode, includeStandards)
      .then((p) => alive && setPreview(p))
      .catch((e) => alive && setErr(String((e as Error).message)));
    return () => {
      alive = false;
    };
  }, [effMode, includeStandards, wsId]);
  const encrypted = effMode !== "share_safely";
  const go = async () => {
    setErr(null);
    if (encrypted && (pass.length < 8 || pass !== pass2)) return setErr("Enter the same passphrase twice (at least 8 characters).");
    const stamp = new Date().toISOString().slice(0, 10);
    setBusy(true);
    try {
      const file = await api.chooseFile("bundle_export", {
        file_name: `${scope === "all" ? "anvil-backup" : props.workspace!.name.replace(NON_FILE_NAME_CHARS, "_")}-${stamp}.anvil`,
        filters: [{ name: "Anvil bundle", extensions: ["anvil"] }],
      });
      if (!file) return;
      const n = await api.exportToPath(
        wsId,
        effMode,
        encrypted ? pass : null,
        file.token,
        includeStandards,
      );
      props.notify(`Exported ${(n / 1024).toFixed(1)} KB to ${file.file_name}`);
      props.onClose();
    } catch (e) {
      setErr(String((e as Error).message));
    } finally {
      setBusy(false);
    }
  };
  return (
    <Modal
      title="Export"
      onClose={props.onClose}
      footer={
        <>
          <button className="btn" onClick={props.onClose}>
            Cancel
          </button>
          <button className="btn primary" disabled={busy || !preview} onClick={go}>
            <Icon name="upload" size={14} />
            {busy ? "Exporting…" : "Choose file and export"}
          </button>
        </>
      }
    >
      <div className="segmented" role="radiogroup" aria-label="What to export">
        <button role="radio" aria-checked={scope === "workspace"} disabled={!props.workspace} onClick={() => setScope("workspace")}>
          <Icon name="layers" size={14} />
          This workspace{props.workspace ? ` (${props.workspace.name})` : ""}
        </button>
        <button role="radio" aria-checked={scope === "all"} onClick={() => setScope("all")}>
          <Icon name="download" size={14} />
          Whole app backup
        </button>
      </div>
      {scope === "workspace" && (
        <fieldset className="choices" aria-label="Export mode">
          {MODES.filter((m) => m.id !== "full_backup").map((m) => (
            <label key={m.id} className={`choice ${mode === m.id ? "selected" : ""}`}>
              <input type="radio" name="mode" checked={mode === m.id} onChange={() => setMode(m.id)} />
              <span>
                <b>{m.label}</b>
                <span className="faint">{m.desc}</span>
              </span>
            </label>
          ))}
        </fieldset>
      )}
      {scope === "all" && <div className="info-box">{MODES[2].desc}</div>}
      {scope === "workspace" && (
        <label className="tree-row check">
          <input
            type="checkbox"
            checked={includeStandards}
            onChange={(e) => setIncludeStandards(e.target.checked)}
          />
          <span>Include API standards</span>
        </label>
      )}
      {preview && (
        <div className="col">
          <h4 className="section-title">What goes into the bundle</h4>
          <table className="grid">
            <tbody>
              {Object.entries(preview.manifest.counts).map(([k, v]) => (
                <tr key={k}>
                  <td className="k">{humanize(k)}</td>
                  <td className="v">{v}</td>
                </tr>
              ))}
              <tr>
                <td className="k">Vault secrets included</td>
                <td className="v">{preview.secrets_included}</td>
              </tr>
              <tr>
                <td className="k">Sensitive literals replaced by placeholders</td>
                <td className="v">{preview.literals_moved}</td>
              </tr>
            </tbody>
          </table>
          {preview.manifest.excluded.length > 0 && <div className="hint">Excluded: {preview.manifest.excluded.join(", ")}</div>}
          {preview.manifest.device_bindings.length > 0 && <div className="warn-box">Needs rebinding on the other machine: {preview.manifest.device_bindings.join(", ")}</div>}
          {preview.linked_files && preview.linked_files.length > 0 && (
            <div className="warn-box" data-testid="export-linked-files">
              The bundle names these local files (linked files and JWT-SVID token files) by their path on this computer:
              <ul>
                {preview.local_files
                  ? preview.local_files.map((f, i) => (
                      <li key={i} className="mono">
                        {f.owner}: {displayPath(f.path)}
                      </li>
                    ))
                  : preview.linked_files.map((f, i) => (
                      <li key={i} className="mono">
                        {displayLinkedFile(f)}
                      </li>
                    ))}
              </ul>
            </div>
          )}
          {preview.manifest.content_warnings.length > 0 && (
            <details>
              <summary>{preview.manifest.content_warnings.length} content warning(s)</summary>
              <ul>
                {preview.manifest.content_warnings.map((w, i) => (
                  <li key={i} className="mono">
                    {w.pointer}: {w.reason}
                  </li>
                ))}
              </ul>
            </details>
          )}
        </div>
      )}
      {encrypted && (
        <div className="fields">
          <label className="lbl grow">
            Bundle passphrase
            <input className="field" type="password" value={pass} onChange={(e) => setPass(e.target.value)} autoComplete="new-password" />
          </label>
          <label className="lbl grow">
            Repeat
            <input className="field" type="password" value={pass2} onChange={(e) => setPass2(e.target.value)} autoComplete="new-password" />
          </label>
        </div>
      )}
      {err && <div className="bad-box">{err}</div>}
    </Modal>
  );
}

/** What the import dialog shows when the backend refuses a preview or import as busy (`IMPORT_BUSY`). */
export const IMPORT_BUSY_TEXT =
  "An earlier import or preview is still finishing: a canceled one keeps deriving its key until that ends, and then writes nothing. Try again in a moment.";

export function ImportDialog(props: {
  onClose: () => void;
  onImported: (workspaces: string[]) => void;
  workspaceId: string | null;
  workspaceName: string | null;
  onSpecImported: (r: SpecImported) => void;
}) {
  const [tab, setTab] = useState<"spec" | "bundle" | "diagnostic">("spec");
  const [file, setFile] = useState<FileGrant | null>(null);
  const [pass, setPass] = useState("");
  const [policy, setPolicy] = useState("duplicate");
  const [preview, setPreview] = useState<ImportReport | null>(null);
  // Warnings the import itself raised beyond the preview's (the profile can change in between).
  const [appliedNotes, setAppliedNotes] = useState<string[] | null>(null);
  // Set only after the preview named the existing workspaces the bundle or backup writes into.
  const [intoExisting, setIntoExisting] = useState(false);
  const [err, setErr] = useState<string | null>(null);
  // Why the last preview or import ended without a result: canceled, or refused as busy.
  const [notice, setNotice] = useState<string | null>(null);
  const [busy, setBusy] = useState<"preview" | "import" | null>(null);
  // The running preview's or import's attempt id, for Cancel.
  const [attempt, setAttempt] = useState<string | null>(null);
  const [canceling, setCanceling] = useState(false);
  const existing = preview?.plan.existing_workspaces ?? [];
  // A full backup restores every item under its own id, so it has no copies to fall back on.
  const backup = preview?.full_backup ?? false;
  const noun = backup ? "backup" : "bundle";
  const instead = backup ? "Use Merge instead." : "Import as copies instead.";
  const choose = async () => {
    setErr(null);
    try {
      const f = await api.chooseFile("bundle_import", { filters: [{ name: "Anvil bundle", extensions: ["anvil", "zip"] }] });
      if (f) {
        setFile(f);
        setPreview(null);
        setIntoExisting(false);
        setNotice(null);
        setAppliedNotes(null);
      }
    } catch (e) {
      setErr(String((e as Error).message));
    }
  };
  /** Start a preview or import under a fresh attempt id, so Cancel can end it while its key is derived. */
  const begin = (what: "preview" | "import") => {
    const a = uid();
    setErr(null);
    setNotice(null);
    setAppliedNotes(null);
    setCanceling(false);
    setAttempt(a);
    setBusy(what);
    return a;
  };
  const end = () => {
    setAttempt(null);
    setCanceling(false);
    setBusy(null);
  };
  /** Show why a preview or import failed. A canceled one wrote nothing; a busy refusal is worded here. */
  const failed = (e: unknown, what: "preview" | "import") => {
    const msg = String((e as Error).message);
    if (msg === "CANCELED") setNotice(what === "import" ? "Import canceled; nothing was imported." : "Preview canceled.");
    else if (msg === "IMPORT_BUSY") setNotice(IMPORT_BUSY_TEXT);
    else setErr(msg);
  };
  const doPreview = async () => {
    if (!file) return;
    const a = begin("preview");
    setIntoExisting(false);
    try {
      const r = await api.importPreview(file.token, pass || null, policy, a);
      // A full backup cannot be imported as copies; its preview comes back as
      // Merge, and Import then uses that.
      setPolicy(r.plan.policy);
      setPreview(r);
    } catch (e) {
      setPreview(null);
      failed(e, "preview");
    } finally {
      end();
    }
  };
  const apply = async () => {
    if (!file || !preview) return;
    const a = begin("import");
    try {
      // Apply exactly what was previewed; the backend refuses any existing workspace not approved here,
      // and a file that is no longer the one previewed.
      const approved = intoExisting ? existing.map((w) => w.id) : [];
      const r = await api.importApply(file.token, pass || null, preview.plan.policy, approved, preview.bundle_sha256, a);
      props.onImported(r.workspace_ids);
      // Only a note the profile's change since the preview can cause (data of a dataset with sensitive
      // columns not stored, or a workspace name an imported id now shadows) keeps the dialog open;
      // other notes repeat the preview's, perhaps reworded.
      const added = (r.warnings ?? []).filter(
        (w) => (w.startsWith(SENSITIVE_DATA_NOTE) || w.startsWith(SHADOWED_NAME_NOTE)) && !preview.warnings.includes(w),
      );
      if (added.length > 0) {
        // The import is done: the preview and approval it used cannot be applied again.
        setPreview(null);
        setIntoExisting(false);
        setAppliedNotes(added);
        return;
      }
      props.onClose();
    } catch (e) {
      failed(e, "import");
    } finally {
      end();
    }
  };
  // Ends the running preview or import unless it has begun writing; one that has
  // reports its own result.
  const cancel = async () => {
    if (!attempt) return;
    setCanceling(true);
    try {
      await api.importCancel(attempt);
    } catch (e) {
      setErr(String((e as Error).message));
    }
  };
  const close = () => {
    if (attempt) void api.importCancel(attempt).catch(() => {});
    props.onClose();
  };
  return (
    <Modal
      title="Import"
      wide
      onClose={close}
      footer={
        tab === "bundle" ? (
          <>
            {attempt && (
              <button className="btn" disabled={canceling} onClick={cancel}>
                {canceling ? "Canceling…" : "Cancel"}
              </button>
            )}
            <button className="btn" disabled={!file || busy !== null} onClick={doPreview}>
              {busy === "preview" ? "Previewing…" : "Preview"}
            </button>
            <button className="btn primary" disabled={!preview || busy !== null || (existing.length > 0 && !intoExisting)} onClick={apply}>
              <Icon name="download" size={14} />
              {busy === "import" ? "Importing…" : "Import"}
            </button>
          </>
        ) : undefined
      }
    >
      <Tabs
        tabs={[
          { id: "spec" as const, label: "API spec or collection" },
          { id: "bundle" as const, label: "Anvil bundle / backup" },
          { id: "diagnostic" as const, label: "Diagnostic preview" },
        ]}
        value={tab}
        onChange={(next) => {
          if (busy === null) setTab(next);
        }}
      />
      {tab === "spec" && <SpecImport workspaceId={props.workspaceId} workspaceName={props.workspaceName} onImported={props.onSpecImported} />}
      {tab === "bundle" && bundleBody()}
      {tab === "diagnostic" && <DiagnosticImport />}
    </Modal>
  );
  function bundleBody() {
    return (
      <>
      <div className="row nowrap">
        <button className="btn" data-autofocus disabled={busy !== null} onClick={choose}>
          <Icon name="file" size={14} />
          Choose bundle…
        </button>
        <span className={`path-chip grow${file ? "" : " none"}`} title={file?.file_name}>
          {file?.file_name ?? "No file selected"}
        </span>
      </div>
      <div className="fields">
        <label className="lbl grow">
          Passphrase (for encrypted bundles)
          <input className="field" type="password" value={pass} onChange={(e) => setPass(e.target.value)} />
        </label>
        <label className="lbl grow">
          If objects already exist
          <select
            className="field"
            value={policy}
            onChange={(e) => {
              setPolicy(e.target.value);
              setAppliedNotes(null);
              setPreview(null);
              setIntoExisting(false);
            }}
          >
            <option value="duplicate">Import as copies (new ids)</option>
            <option value="merge">Merge (keep existing, add new)</option>
            <option value="replace">Replace existing</option>
          </select>
        </label>
      </div>
      <p className="hint">Nothing is changed until you press Import. Imports never run requests, scripts or load plans, and never enable a TLS bypass. Objects are written in one transaction; a checkpoint copy is kept on disk.</p>
      {busy && (
        <p className="hint" role="status">
          {canceling
            ? "Canceling… An import that has already begun writing finishes instead."
            : `Reading the file${pass ? " and deriving its key" : ""}. You can cancel until ${busy === "import" ? "the import begins writing" : "the preview is ready"}.`}
        </p>
      )}
      {preview && (
        <div className="col">
          <table className="grid">
            <tbody>
              <tr><td className="k">To create</td><td className="v">{preview.plan.to_create}</td></tr>
              <tr><td className="k">To replace</td><td className="v">{preview.plan.to_replace}</td></tr>
              <tr><td className="k">Skipped (already present)</td><td className="v">{preview.plan.skipped_existing}</td></tr>
              <tr>
                <td className="k">API standards</td>
                <td className="v">{preview.api_standards_count}</td>
              </tr>
              <tr><td className="k">Secrets</td><td className="v">{preview.secrets_restored ? `restored from the encrypted ${noun}` : "not included"}</td></tr>
            </tbody>
          </table>
          {preview.missing_secrets.length > 0 && <div className="warn-box">You'll need to fill in {preview.missing_secrets.length} placeholder(s): {preview.missing_secrets.slice(0, 8).join(", ")}</div>}
          {existing.length > 0 && (
            <div className="bad-box col">
              <span>
                This {noun} writes into your existing workspace{existing.length > 1 ? "s" : ""} {existing.map((w) => `'${w.name}'`).join(", ")}; {backup ? "restored" : "imported"} items can use
                {existing.length > 1 ? " their" : " its"} vault secrets and send them wherever they point.{" "}
                {preview.secrets_restored
                  ? `Its passphrase only proves the ${noun} was not altered, not who made it.`
                  : `This ${noun} is not encrypted, so nothing shows it was not altered or who made it.`}{" "}
                {backup ? "Continue only if this backup is your own or you otherwise trust it." : "Import as copies unless you trust where this bundle came from."}
              </span>
              <label className="check">
                <input type="checkbox" checked={intoExisting} onChange={(e) => setIntoExisting(e.target.checked)} />
                I trust this {noun}: write into {existing.length > 1 ? "these workspaces" : "this workspace"}
              </label>
            </div>
          )}
          {preview.plan.foreign_objects.length > 0 && preview.plan.policy === "replace" && (
            <div className="bad-box">Replace can't overwrite objects that belong to another workspace: {preview.plan.foreign_objects.slice(0, 8).join(", ")}. {instead}</div>
          )}
          {preview.plan.foreign_objects.length > 0 && preview.plan.policy === "merge" && (
            <div className="warn-box">These objects already exist here in another workspace and stay there, unchanged. {backup ? "Restored" : "Imported"} items never use an object of another workspace, so those that refer to these won't find them until you point them at objects of their own workspace: {preview.plan.foreign_objects.slice(0, 8).join(", ")}</div>
          )}
          {preview.plan.foreign_secrets.length > 0 && preview.plan.policy === "replace" && (
            <div className="bad-box">Replace can't overwrite secrets that belong to {backup ? "another workspace, or to none" : "a workspace outside this bundle"}: {preview.plan.foreign_secrets.slice(0, 8).join(", ")}. {instead}</div>
          )}
          {preview.plan.foreign_secrets.length > 0 && preview.plan.policy === "merge" && (
            <div className="warn-box">These secrets already exist here in another workspace and are kept; the {backup ? "restored" : "imported"} items that use them won't resolve them: {preview.plan.foreign_secrets.slice(0, 8).join(", ")}</div>
          )}
          {preview.warnings.map((w, i) => (
            <div key={i} className="warn-box">
              {w}
            </div>
          ))}
          {preview.linked_files.length > 0 && (
            <p className="hint" data-testid="import-linked-files">
              After the {backup ? "restore" : "import"}, choose each linked file on this device with Choose file… beside the request&apos;s body or gRPC schema, or beside
              the dataset in a load plan. Until then Anvil never reads it. A file named without its folder (one a share-safe bundle left
              out) is chosen with Choose new location….
            </p>
          )}
        </div>
      )}
      {appliedNotes && (
        <div className="warn-box" role="status" data-testid="import-applied-notes">
          Imported, with these notes:
          <ul>
            {appliedNotes.map((n, i) => (
              <li key={i}>{n}</li>
            ))}
          </ul>
        </div>
      )}
      {notice && (
        <div className="warn-box" role="status">
          {notice}
        </div>
      )}
      {err && <div className="bad-box">{err}</div>}
      </>
    );
  }
}

// ---------------------------------------------------------------- settings

const MIB = 1024 * 1024;
/** The history age is an unsigned 32-bit number of days. */
const MAX_HISTORY_DAYS = 2 ** 32 - 1;
/** 2^53 bytes, up to which a number holds every byte count exactly. */
const MAX_HISTORY_MB = 2 ** 33;

/** The whole number from 0 to `max` that `text` spells, or null. */
const wholeNumber = (text: string, max: number): number | null => (/^\d+$/.test(text.trim()) && Number(text) <= max ? Number(text) : null);

export function SettingsDialog(props: { onClose: () => void; onSaved: (s: AppSettings) => void }) {
  const [s, setS] = useState<AppSettings | null>(null);
  // The history limits as typed: an emptied field is not 0, which would
  // delete all history on the next send. A size cap that was not edited is
  // null, and stays as it is stored.
  const [limits, setLimits] = useState<{ days: string; mb: string | null }>({ days: "", mb: null });
  const { confirm, prompt, open: asking } = useConfirm();
  const saveButton = useRef<HTMLButtonElement>(null);
  // Focus goes back to Save after a declined prompt, once this dialog is no
  // longer inert (an inert element cannot take the focus).
  const [declined, setDeclined] = useState(0);
  useEffect(() => {
    if (declined && !asking) {
      saveButton.current?.focus();
      setDeclined(0);
    }
  }, [declined, asking]);
  const [info, setInfo] = useState<SystemInfo | null>(null);
  const [err, setErr] = useState<string | null>(null);
  const [notice, setNotice] = useState<string | null>(null);
  // Why the settings could not be read: the dialog opens to say so.
  const [loadErr, setLoadErr] = useState<string | null>(null);
  useEffect(() => {
    api.settings().then(
      (loaded) => {
        setLimits({ days: String(loaded.history.max_age_days), mb: null });
        setS(loaded);
      },
      (e) => setLoadErr(String((e as Error).message)),
    );
    api.systemInfo().then(setInfo, (e) => setErr(`System information could not be read: ${String((e as Error).message)}`));
  }, []);
  const close = () => props.onClose();
  if (!s && loadErr)
    return (
      <Modal
        title="Settings"
        onClose={close}
        footer={
          <button className="btn" onClick={close}>
            Close
          </button>
        }
      >
        <div className="bad-box" role="alert">
          The settings could not be read: {loadErr}
        </div>
      </Modal>
    );
  if (!s) return null;
  const keepSizeCap = limits.mb === null;
  // Rounded up: a stored cap below 1 MB is not shown as 0.
  const mbShown = limits.mb ?? String(Math.ceil(s.history.max_total_bytes / MIB));
  const limitsValid = wholeNumber(limits.days, MAX_HISTORY_DAYS) !== null && (keepSizeCap || wholeNumber(mbShown, MAX_HISTORY_MB) !== null);
  const keepsNoHistory = s.history.max_age_days === 0 || s.history.max_total_bytes === 0;
  const save = async () => {
    if (
      keepsNoHistory &&
      !(await confirm("A history limit is 0. The next recorded send deletes all recorded history of every workspace, and later sends keep none. This cannot be undone.", {
        title: "Keep no history",
        kind: "warning",
        okLabel: "Save and keep no history",
      }))
    ) {
      setDeclined((n) => n + 1);
      return;
    }
    try {
      // A stored cap near 2^64 is rounded to a number the backend cannot read.
      const max_total_bytes = Math.min(s.history.max_total_bytes, MAX_HISTORY_MB * MIB);
      await api.saveSettings({ ...s, history: { ...s.history, max_total_bytes } }, keepSizeCap);
      props.onSaved(s);
      close();
    } catch (e) {
      setErr(String((e as Error).message));
    }
  };
  // While a prompt shows, this dialog is inert (focus and clicks stay in the
  // prompt), and Escape answers the prompt, not this dialog too.
  const dialog = (
    <Modal
      title="Settings"
      onClose={() => !asking && close()}
      footer={
        <>
          <button className="btn" onClick={close}>
            Cancel
          </button>
          <button className="btn primary" ref={saveButton} disabled={!limitsValid} onClick={save}>
            Save
          </button>
        </>
      }
    >
      <section className="settings-section">
        <h3>Appearance and lock</h3>
        <div className="fields">
          <label className="lbl">
            Theme
            <select className="field" value={s.theme} onChange={(e) => setS({ ...s, theme: e.target.value as AppSettings["theme"] })}>
              <option value="system">System</option>
              <option value="dark">Dark</option>
              <option value="light">Light</option>
            </select>
          </label>
          <label className="lbl">
            Lock after inactivity (minutes, 0 = never)
            <input className="field mono num" value={s.lock.idle_minutes} onChange={(e) => setS({ ...s, lock: { ...s.lock, idle_minutes: Number(e.target.value) || 0 } })} />
          </label>
        </div>
        <label className="check">
          <input type="checkbox" checked={s.lock.lock_on_os_lock} onChange={(e) => setS({ ...s, lock: { ...s.lock, lock_on_os_lock: e.target.checked } })} />
          Lock when the computer sleeps
        </label>
        <ChangePassphrase />
      </section>
      <section className="settings-section">
        <h3>History</h3>
        <label className="check">
          <input type="checkbox" checked={s.history.enabled} onChange={(e) => setS({ ...s, history: { ...s.history, enabled: e.target.checked } })} />
          Keep request history
        </label>
        <label className="check">
          <input type="checkbox" checked={s.history.keep_response_bodies} onChange={(e) => setS({ ...s, history: { ...s.history, keep_response_bodies: e.target.checked } })} />
          Keep response bodies in history (encrypted)
        </label>
        <div className="fields">
          <label className="lbl">
            History retention (days)
            <input
              className="field mono num"
              value={limits.days}
              onChange={(e) => {
                setLimits({ ...limits, days: e.target.value });
                const days = wholeNumber(e.target.value, MAX_HISTORY_DAYS);
                if (days !== null) setS({ ...s, history: { ...s.history, max_age_days: days } });
              }}
            />
          </label>
          <label className="lbl">
            History size cap (MB)
            <input
              className="field mono num"
              value={mbShown}
              onChange={(e) => {
                setLimits({ ...limits, mb: e.target.value });
                const mb = wholeNumber(e.target.value, MAX_HISTORY_MB);
                if (mb !== null) setS({ ...s, history: { ...s.history, max_total_bytes: mb * MIB } });
              }}
            />
          </label>
          <button
            className="btn danger"
            onClick={async () => {
              setNotice(null);
              setErr(null);
              try {
                await api.historyClear(null);
                setNotice("History cleared.");
              } catch (e) {
                setErr(`History was not cleared: ${String((e as Error).message)}`);
              }
            }}
          >
            <Icon name="trash" size={14} />
            Clear all history
          </button>
        </div>
        {!limitsValid ? (
          <div className="bad-box" role="alert">
            Enter whole numbers for the history retention (0 to {MAX_HISTORY_DAYS}) and size cap (0 to {MAX_HISTORY_MB}).
          </div>
        ) : keepsNoHistory ? (
          <div className="warn-box" role="alert">
            A limit is 0: the next recorded send deletes all recorded history of every workspace, and later sends keep none. 0 does not mean unlimited.
          </div>
        ) : (
          <p className="hint">Records past either limit are deleted after each recorded send, in every workspace.</p>
        )}
      </section>
      <StorageSection />
      <section className="settings-section">
        <h3>Privacy</h3>
        <label className="lbl">
          Extra names to always redact (comma-separated headers, params, fields)
          <ListText<string>
            value={s.redaction_names}
            format={(l) => l.join(", ")}
            parse={(t) => t.split(",").map((x) => x.trim()).filter(Boolean)}
            onChange={(redaction_names) => setS({ ...s, redaction_names })}
          />
        </label>
        <Providers />
      </section>
      <UpdateSettings
        enabled={s.check_for_updates}
        managedBy={info?.distribution?.updates_managed_by ?? null}
        onChange={(check_for_updates) => setS({ ...s, check_for_updates })}
      />
      {info && (
        <section className="settings-section">
          <h3>About</h3>
          <table className="grid">
            <tbody>
              <tr><td className="k">Version</td><td className="v">{info.version}</td></tr>
              <tr><td className="k">Engine</td><td className="v">{info.engine}</td></tr>
              <tr><td className="k">Diagnostic catalog</td><td className="v">{info.catalog}</td></tr>
              <tr><td className="k">System trust anchors</td><td className="v">{info.system_roots}</td></tr>
              <tr><td className="k">Platform</td><td className="v">{info.platform}</td></tr>
              <tr><td className="k">Distribution</td><td className="v">{distributionLabel(info.distribution)}</td></tr>
              <tr><td className="k">Data directory</td><td className="v mono">{info.data_dir}</td></tr>
            </tbody>
          </table>
        </section>
      )}
      {notice && <div className="ok-box">{notice}</div>}
      {err && <div className="bad-box">{err}</div>}
    </Modal>
  );
  return (
    <>
      <div inert={asking}>{dialog}</div>
      {prompt}
    </>
  );
}

/** The About row: how this copy was distributed and who updates it. */
export function distributionLabel(d: SystemInfo["distribution"]): string {
  if (!d) return "Standalone";
  const channel = { standalone: "Standalone", "microsoft-store": "Microsoft Store", homebrew: "Homebrew" }[d.channel] ?? d.channel;
  const updates =
    d.updates_managed_by === null
      ? "updates in the app"
      : d.updates_managed_by === "windows-package"
        ? "Windows package; updated the way it was installed"
        : `updated by ${d.updates_managed_by === "microsoft-store" ? "the Microsoft Store" : "Homebrew"}`;
  return `${channel} (${updates})`;
}

const cleanupSummary = (r: StorageCleanup) =>
  `removed ${r.orphaned_revisions} revision(s) of deleted requests and released ${r.released_attachments} stored file(s)` +
  (r.undecodable.length ? `; ${r.undecodable.length} stored object(s) did not decode, so nothing else was released` : "");

/**
 * The storage cleanup: its last pass, and the stored revisions that do not
 * decode. Each such revision could name any stored file, so while one is left
 * no stored file is released, and deleting its request or workspace keeps it.
 * A damaged one (it does not decrypt) can be removed here, once the user
 * confirms it in the backend's native dialog; one checkpoint of the profile
 * keeps the removed rows. One a newer Anvil may have written is kept. Read
 * only when asked: finding them decrypts every revision.
 */
function StorageSection() {
  const [found, setFound] = useState<{ last: StorageCleanupRecord | null; revisions: UndecodableRevision[] } | null>(null);
  const [busy, setBusy] = useState(false);
  const [notice, setNotice] = useState<string | null>(null);
  const [err, setErr] = useState<string | null>(null);
  const run = async (work: () => Promise<string | null>) => {
    setBusy(true);
    setErr(null);
    setNotice(null);
    try {
      const done = await work();
      const [last, revisions] = await Promise.all([api.storageCleanupLast(), api.undecodableRevisions()]);
      setFound({ last, revisions });
      setNotice(done);
    } catch (e) {
      setErr(String((e as Error).message));
    } finally {
      setBusy(false);
    }
  };
  const remove = (ids: string[]) =>
    run(async () => {
      const done = await api.removeDamagedRevisions(ids);
      return `Removed ${done.removed.length} damaged revision(s). The checkpoint ${done.checkpoint} keeps them.`;
    });
  const damaged = found ? found.revisions.filter((r) => r.cause === "damaged") : [];
  return (
    <section className="settings-section">
      <h3>Storage</h3>
      <p className="hint">
        Opening a profile cleans up its storage at most once a day: revisions of deleted requests go, and so do stored files nothing saved uses any
        more. A stored revision that does not decode could use any stored file, so while one is left, nothing is released.
      </p>
      <div className="fields">
        <button className="btn" disabled={busy} onClick={() => void run(async () => null)}>
          <Icon name="search" size={14} />
          Check storage
        </button>
        <button className="btn" disabled={busy} onClick={() => void run(async () => `This cleanup ${cleanupSummary(await api.storageCleanupNow())}.`)}>
          Clean up now
        </button>
      </div>
      {found && (
        <p className="hint">
          {found.last ? `The last cleanup (${new Date(found.last.ran_at).toLocaleString()}) ${cleanupSummary(found.last.result)}.` : "No cleanup has run yet."}
        </p>
      )}
      {found && found.revisions.length === 0 && <div className="ok-box">No stored revision fails to decode.</div>}
      {found && found.revisions.length > 0 && (
        <div className="warn-box">
          {found.revisions.length} stored revision(s) do not decode, and while one is left no stored file is released. A damaged one does not decrypt,
          so nothing can read it: removing it takes a checkpoint of the profile first, which keeps it, and you confirm it in a system dialog. One that
          decrypts but that this version cannot read may have been written by a newer Anvil: it is kept, for that version.
          <ul>
            {found.revisions.map((r) => (
              <li key={r.id}>
                <span className="mono">{r.id}</span> · written {new Date(r.updated_at).toLocaleString()} ·{" "}
                {r.cause === "damaged" ? (
                  <>
                    damaged{" "}
                    <button className="btn small ghost" aria-label={`Remove revision ${r.id}`} disabled={busy} onClick={() => void remove([r.id])}>
                      Remove…
                    </button>
                  </>
                ) : (
                  "written by a newer Anvil, or in a format this version cannot read: kept"
                )}
              </li>
            ))}
          </ul>
          {damaged.length > 1 && (
            <button className="btn small danger" disabled={busy} onClick={() => void remove(damaged.map((r) => r.id))}>
              Remove all {damaged.length} damaged…
            </button>
          )}
        </div>
      )}
      {notice && <div className="ok-box">{notice}</div>}
      {err && <div className="bad-box">{err}</div>}
    </section>
  );
}

type LeftoverEntry = { profileId: string; name: string; service: string; account: string };

function ChangePassphrase() {
  const [open, setOpen] = useState(false);
  // Converting and changing are different operations: neither is offered
  // until the open profile's mode is known.
  const [protection, setProtection] = useState<ProtectionMode | null>(null);
  const [statusErr, setStatusErr] = useState<string | null>(null);
  const [leftovers, setLeftovers] = useState<LeftoverEntry[]>([]);
  const [a, setA] = useState("");
  const [b, setB] = useState("");
  const [busy, setBusy] = useState(false);
  const [msg, setMsg] = useState<string | null>(null);
  const loadStatus = () => {
    setStatusErr(null);
    api
      .status()
      .then((st) => (st.protection ? setProtection(st.protection) : setStatusErr("no profile is open")))
      .catch((e: unknown) => setStatusErr((e as Error).message));
  };
  const loadLeftovers = () => {
    api
      .profiles()
      .then((list) =>
        setLeftovers(list.flatMap((p) => (p.leftover_keychain_entry ? [{ profileId: p.profile_id, name: p.display_name, ...p.leftover_keychain_entry }] : []))),
      )
      .catch(() => setLeftovers([]));
  };
  useEffect(() => {
    loadStatus();
    loadLeftovers();
  }, []);
  const keychain = protection === "os_keychain";
  const title = keychain ? "Require an unlock passphrase" : "Change unlock passphrase";
  const notes = (
    <>
      {leftovers.map((l) => (
        <p key={l.profileId} className="hint" role="status">
          The old OS keychain entry of “{l.name}” is still waiting to be removed (service <code>{l.service}</code>, account <code>{l.account}</code>). It no longer opens the
          profile. Anvil retries removing it at each unlock until it is gone; you can also delete it yourself in the OS keychain.
        </p>
      ))}
      {statusErr && (
        <div className="hint">
          Could not read how this profile is protected: {statusErr}.{" "}
          <button className="btn small" onClick={loadStatus}>
            Retry
          </button>
        </div>
      )}
    </>
  );
  if (!open)
    return (
      <>
        <button className="btn small start" disabled={!protection} onClick={() => setOpen(true)}>
          <Icon name="key" size={14} />
          {protection ? `${title}…` : "Unlock passphrase…"}
        </button>
        {notes}
      </>
    );
  return (
    <fieldset className="box">
      <legend>{title}</legend>
      {keychain && (
        <p className="hint">
          This profile is opened by the OS keychain. With a passphrase, only the passphrase or a new recovery key opens it, and its key is removed from the OS keychain.
        </p>
      )}
      <p className="hint">
        This rotates the encryption key and re-encrypts active data. Save the new recovery key in the native confirmation before committing. The old unlock credentials stop opening active data. Close older builds first; historical backups remain historical. Anvil locks after the change.
      </p>
      <div className="row nowrap">
        <input className="field grow" type="password" aria-label="New passphrase" placeholder="new passphrase" value={a} onChange={(e) => setA(e.target.value)} autoComplete="new-password" />
        <input className="field grow" type="password" aria-label="Repeat passphrase" placeholder="repeat" value={b} onChange={(e) => setB(e.target.value)} autoComplete="new-password" />
        <button
          className="btn"
          disabled={!protection || busy}
          onClick={async () => {
            if (a.length < 8 || a !== b) return setMsg("Enter the same passphrase twice (at least 8 characters).");
            setBusy(true);
            try {
              if (keychain) {
                const r = await api.convertToPassphrase(a);
                setProtection("passphrase");
                setMsg(
                  r.keychain_entry_removed
                    ? "Passphrase set. The OS keychain no longer opens this profile."
                    : "Passphrase set. The OS keychain no longer opens this profile; its old entry could not be removed yet and removal is retried at each unlock until it is gone.",
                );
                loadLeftovers();
              } else {
                await api.changePassphrase(a);
                setMsg("Encryption key rotated. Reopen with the new passphrase or the replacement recovery key saved in the native dialog.");
              }
              setA("");
              setB("");
            } catch (e) {
              setMsg(String((e as Error).message));
              // The mode may have changed meanwhile; offer what now applies.
              loadStatus();
            } finally {
              setBusy(false);
            }
          }}
        >
          Save
        </button>
      </div>
      {msg && <div className="hint">{msg}</div>}
      {notes}
    </fieldset>
  );
}

// Sign-in providers this build can actually use. A provider the build only
// knows about (Google, GitHub and Facebook report "unavailable" until they are
// registered and implemented; see docs/identity.md) is never shown, nor its
// owner setup steps: with none available the section is not rendered at all.
function Providers() {
  const [list, setList] = useState<ProviderInfo[] | null>(null);
  useEffect(() => {
    api.loginProviders().then(setList).catch(() => setList([]));
  }, []);
  const available = (list ?? []).filter((p) => p.availability.status === "available");
  if (available.length === 0) return null;
  return (
    <details>
      <summary>Sign-in providers (optional, identity only)</summary>
      <p className="hint">
        A linked provider identity can be required before unlocking, but it never encrypts or unlocks your data by itself — the passphrase, recovery key or OS keychain does.
      </p>
      <table className="grid">
        <tbody>
          {available.map((p) => (
            <tr key={p.id}>
              <td>{p.display_name}</td>
              <td>
                <span className="badge ok">available{p.test_only ? " (test build)" : ""}</span>
              </td>
              <td className="faint small-text">{p.native_flow}</td>
            </tr>
          ))}
        </tbody>
      </table>
    </details>
  );
}
