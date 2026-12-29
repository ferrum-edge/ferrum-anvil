// Request editor. Edits a draft RequestDefinition; nothing here performs I/O
// except explicit lint/preview calls to the Rust backend.
import { useEffect, useRef, useState } from "react";
import { api, type EffectiveRequest, type LinkedFileReferrer, type LintResult } from "./api";
import type {
  Assertion,
  AttachmentRef,
  AuthConfig,
  Body,
  Comparison,
  Extraction,
  GrpcSpec,
  HttpVersionPolicy,
  IntegrationProfile,
  KeyValue,
  MasqueDatagramMode,
  MasqueSpec,
  McpOperation,
  McpSpec,
  MultipartPart,
  ProxyProfile,
  RequestDefinition,
  RequestSpec,
  SettingsOverrides,
  TlsProfile,
  WsMessage,
} from "./generated/contracts";
import { AuthEditor } from "./AuthEditor";
import { DatagramEnvelopeEditor, ProxyHeaderEditor } from "./ProxyProtocolEditor";
import { EarlyDataSettings } from "./EarlyData";
import { LinkedFileBinding } from "./LinkedFile";
import { KeyValueEditor, ListText, Tabs, fmtBytes, humanize, shortcut, uid, useDebounced } from "./ui";
import { Icon } from "./icons";
import { WsDeflateEditor } from "./WsDeflateEditor";

export interface Profiles {
  tls: TlsProfile[];
  proxy: ProxyProfile[];
  integrations: IntegrationProfile[];
}

type Sub = "params" | "headers" | "body" | "auth" | "tests" | "protocol" | "settings" | "effective";
const METHODS = ["GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS", "TRACE", "CONNECT"];
/** RFC 9298 §2 default URI Template (mirrors `anvil_domain::request::MASQUE_DEFAULT_TEMPLATE`). */
const MASQUE_DEFAULT_TEMPLATE = "/.well-known/masque/udp/{target_host}/{target_port}/";
const PROTOCOLS: { id: NonNullable<RequestSpec["protocol"]>; label: string }[] = [
  { id: "http", label: "HTTP" },
  { id: "web_socket", label: "WebSocket" },
  { id: "grpc", label: "gRPC" },
  { id: "sse", label: "SSE" },
  { id: "tcp", label: "TCP" },
  { id: "udp", label: "UDP" },
  { id: "mcp", label: "MCP" },
];
/** The operation a request starts with when MCP is chosen but none was saved yet. */
const DEFAULT_MCP: McpSpec = { operation: { kind: "tools_list" } };

export function RequestEditor(props: {
  req: RequestDefinition;
  onChange: (r: RequestDefinition) => void;
  onSend: (sendAnyway: boolean) => void;
  onConnect: () => void;
  connected: boolean;
  onSave: () => void;
  onCancel: () => void;
  running: boolean;
  dirty: boolean;
  workspaceId: string;
  environmentId: string | null;
  profiles: Profiles;
  /** `profiles` is the result of a read for this workspace, not the empty lists shown while it loads. */
  profilesLoaded?: boolean;
  /** Replace the draft with the saved request, which the backend changed (a linked file was relocated). */
  onReload?: () => Promise<void>;
  /** Asked before a linked file is relocated, as that replaces the draft; false relocates nothing. */
  confirmReload?: () => Promise<boolean>;
  /** The saved request's URL: a relocated linked file is used for requests to its host. */
  savedUrl?: string;
  /** Requests were added to the workspace (MCP "discover tools"). */
  onTreeChanged?: () => void;
}) {
  const { req } = props;
  const spec = req.spec;
  const protocol = spec.protocol ?? "http";
  const [sub, setSub] = useState<Sub>("params");
  const set = (patch: Partial<RequestSpec>) => props.onChange({ ...req, spec: { ...spec, ...patch } });
  const bodyKind = spec.body?.type ?? "none";
  // HTTP and MCP send one request (an MCP session's exchanges); the other protocols run a scripted exchange.
  const oneShot = protocol === "http" || protocol === "mcp";
  const tabs: { id: Sub; label: string; count?: number }[] = [
    { id: "params", label: "Params", count: spec.params?.filter((p) => p.enabled !== false && p.name).length },
    { id: "headers", label: "Headers", count: spec.headers?.filter((p) => p.enabled !== false && p.name).length },
    ...(protocol === "http" ? [{ id: "body" as Sub, label: bodyKind === "none" ? "Body" : `Body · ${BODY_SHORT[bodyKind] ?? humanize(bodyKind)}` }] : [{ id: "protocol" as Sub, label: PROTOCOLS.find((p) => p.id === protocol)!.label }]),
    { id: "auth", label: "Auth" },
    { id: "tests", label: "Tests", count: (spec.assertions?.length ?? 0) + (spec.extractions?.length ?? 0) || undefined },
    { id: "settings", label: "Settings" },
    { id: "effective", label: "Effective request" },
  ];
  const activeSub = tabs.some((t) => t.id === sub) ? sub : "params";

  return (
    <>
      <form
        className="urlbar"
        onSubmit={(e) => {
          e.preventDefault();
          props.running ? props.onCancel() : props.onSend(false);
        }}
      >
        <div className="url-group">
          <select
            className="field protocol-select"
            aria-label="Protocol"
            value={protocol}
            onChange={(e) => {
              const next = e.target.value as RequestSpec["protocol"];
              // Switching to MCP must save the tools/list default: otherwise the editor shows it
              // but Send refuses the request for missing MCP settings.
              const mcp = next === "mcp" && !spec.mcp ? { mcp: DEFAULT_MCP } : {};
              set({ protocol: next, ...mcp });
            }}
          >
            {PROTOCOLS.map((p) => (
              <option key={p.id} value={p.id}>
                {p.label}
              </option>
            ))}
          </select>
          {(protocol === "http" || protocol === "sse") && (
            <select className={`field method-select m-${spec.method ?? "GET"}`} aria-label="Method" value={spec.method ?? "GET"} onChange={(e) => set({ method: e.target.value })}>
              {METHODS.map((m) => (
                <option key={m}>{m}</option>
              ))}
            </select>
          )}
          <input
            className="field url"
            aria-label="URL"
            spellCheck={false}
            value={spec.url}
            placeholder={placeholderFor(protocol)}
            onChange={(e) => {
              const url = e.target.value;
              // A non-HTTP scheme typed into an HTTP request selects the matching protocol.
              const inferred = protocol === "http" ? protocolForScheme(url) : null;
              set(inferred ? { url, protocol: inferred } : { url });
            }}
          />
        </div>
        {interactive(spec) && !props.running && (
          <button type="button" className="btn" disabled={props.connected} title="Open an interactive session: send and receive messages live" onClick={props.onConnect}>
            <Icon name="plug" size={14} />
            {props.connected ? "Connected" : "Connect"}
          </button>
        )}
        {props.running ? (
          <button type="submit" className="btn" title="Cancel (Esc)">
            <Icon name="stop" size={13} />
            Cancel
          </button>
        ) : (
          <button
            type="submit"
            className="btn primary"
            disabled={props.connected}
            title={oneShot ? `Send (${shortcut("Enter")})` : `Run the scripted exchange and stop (${shortcut("Enter")})`}
          >
            <Icon name={oneShot ? "send" : "play"} size={oneShot ? 14 : 12} />
            {oneShot ? "Send" : "Run"}
          </button>
        )}
        <button type="button" className="btn" onClick={props.onSave} disabled={!props.dirty} title={`Save (${shortcut("S")})`}>
          Save
        </button>
      </form>
      <Tabs tabs={tabs} value={activeSub} onChange={setSub} />
      <div className="pane">
        {activeSub === "params" && (
          <KeyValueEditor rows={spec.params ?? []} onChange={(params) => set({ params })} nameLabel="Query parameter" emptyText="No query parameters." />
        )}
        {activeSub === "headers" && (
          <div className="col">
            <KeyValueEditor rows={spec.headers ?? []} onChange={(headers) => set({ headers })} nameLabel="Header" emptyText="No custom headers." />
            <p className="hint">Content-Type, Content-Length and auth headers are added at send time; the Effective request tab shows exactly what will be sent and why.</p>
          </div>
        )}
        {activeSub === "body" && (
          <BodyEditor spec={spec} set={set} requestId={req.id} savedUrl={props.savedUrl} onRelocated={props.onReload} confirmRelocate={props.confirmReload} />
        )}
        {activeSub === "protocol" && (
          <ProtocolEditor
            spec={spec}
            set={set}
            workspaceId={props.workspaceId}
            requestId={req.id}
            savedUrl={props.savedUrl}
            onRelocated={props.onReload}
            confirmRelocate={props.confirmReload}
            environmentId={props.environmentId}
            dirty={props.dirty}
            onTreeChanged={props.onTreeChanged}
          />
        )}
        {activeSub === "auth" && (
          <AuthEditor
            value={(spec.auth as AuthConfig) ?? { type: "inherit" }}
            onChange={(auth) => set({ auth })}
            workspaceId={props.workspaceId}
            signInInput={{ workspace_id: props.workspaceId, request_id: req.id, spec, environment_id: props.environmentId, send_anyway: false }}
          />
        )}
        {activeSub === "tests" && <TestsEditor spec={spec} set={set} />}
        {activeSub === "settings" && <SettingsEditor spec={spec} set={set} profiles={props.profiles} profilesLoaded={props.profilesLoaded} />}
        {activeSub === "effective" && <EffectivePanel req={req} workspaceId={props.workspaceId} environmentId={props.environmentId} />}
      </div>
    </>
  );
}

const URL_SCHEME = /^([a-z][a-z0-9+.-]*):\/\//i;

function protocolForScheme(url: string): RequestSpec["protocol"] | null {
  const m = URL_SCHEME.exec(url.trim());
  switch (m?.[1].toLowerCase()) {
    case "ws":
    case "wss":
      return "web_socket";
    case "tcp":
    case "tls":
      return "tcp";
    case "udp":
    case "dtls":
      return "udp";
    default:
      return null;
  }
}

/** Protocols with an interactive session mode. */
function interactive(spec: RequestSpec): boolean {
  const p = spec.protocol ?? "http";
  if (p === "web_socket" || p === "tcp" || p === "udp" || p === "sse") return true;
  // gRPC-Web has no client stream, so it is never an interactive session.
  const nativeGrpc = (spec.grpc?.wire ?? "grpc") === "grpc";
  return p === "grpc" && nativeGrpc && (spec.grpc?.mode === "client_streaming" || spec.grpc?.mode === "bidirectional");
}

function placeholderFor(p: string): string {
  switch (p) {
    case "web_socket":
      return "wss://host/path";
    case "grpc":
      return "https://host:443  (service and method in the gRPC tab)";
    case "tcp":
      return "tcp://host:port or tls://host:port";
    case "udp":
      return "udp://host:port or dtls://host:port";
    case "mcp":
      return "https://host/mcp  (the MCP endpoint; the operation in the MCP tab)";
    default:
      return "https://api.example.com/v1/resource?q={{var}}";
  }
}

// ------------------------------------------------------------------ body

const BODY_KINDS: { id: Body["type"]; label: string }[] = [
  { id: "none", label: "None" },
  { id: "json", label: "JSON" },
  { id: "xml", label: "XML" },
  { id: "raw", label: "Raw text" },
  { id: "form_url_encoded", label: "Form (urlencoded)" },
  { id: "multipart", label: "Multipart form" },
  { id: "binary", label: "Binary file" },
  { id: "graphql", label: "GraphQL" },
  { id: "soap", label: "SOAP" },
];

/** Body kind as the Body tab names it. */
const BODY_SHORT: Partial<Record<Body["type"], string>> = {
  json: "JSON",
  xml: "XML",
  raw: "Text",
  form_url_encoded: "Form",
  multipart: "Multipart",
  binary: "File",
  graphql: "GraphQL",
  soap: "SOAP",
};

function bodyDefault(t: Body["type"], prev?: Body): Body | undefined {
  const text = prev && "text" in prev ? prev.text : "";
  switch (t) {
    case "none":
      return { type: "none" };
    case "json":
      return { type: "json", text: text || "{\n  \n}" };
    case "xml":
      return { type: "xml", text: text || '<?xml version="1.0" encoding="UTF-8"?>\n' };
    case "raw":
      return { type: "raw", text, content_type: "text/plain" };
    case "form_url_encoded":
      return { type: "form_url_encoded", fields: [] };
    case "multipart":
      return { type: "multipart", parts: [] };
    case "graphql":
      return { type: "graphql", query: "query {\n  \n}", variables: "{}" };
    case "soap":
      return {
        type: "soap",
        version: "soap11",
        envelope: '<soapenv:Envelope xmlns:soapenv="http://schemas.xmlsoap.org/soap/envelope/">\n  <soapenv:Header/>\n  <soapenv:Body>\n  </soapenv:Body>\n</soapenv:Envelope>',
        action: "",
      };
    case "binary":
      return undefined;
  }
}

export function BodyEditor({
  spec,
  set,
  requestId,
  savedUrl,
  onRelocated,
  confirmRelocate,
}: {
  spec: RequestSpec;
  set: (p: Partial<RequestSpec>) => void;
  requestId?: string | null;
  /** The saved request's URL, whose host is shown beside a linked file's Choose new location…; else the draft's. */
  savedUrl?: string;
  /** Reload the saved request after a linked file it names was relocated. */
  onRelocated?: () => Promise<void>;
  /** Asked before a linked file it names is relocated; false relocates nothing. */
  confirmRelocate?: () => Promise<boolean>;
}) {
  const b = (spec.body ?? { type: "none" }) as Body;
  const setBody = (body: Body) => set({ body });
  const [fileErr, setFileErr] = useState<string | null>(null);
  const pickBinary = async () => {
    setFileErr(null);
    try {
      const file = await api.chooseFile("attachment");
      if (!file) return;
      const attachment = await api.attachmentAdd(file.token, null);
      setBody({ type: "binary", attachment, content_type: "application/octet-stream" });
    } catch (e) {
      setFileErr(`The file was not added: ${String((e as Error).message)}`);
    }
  };
  return (
    <div className="col body-editor">
      <div className="toolbar">
        <select
          className="field"
          aria-label="Body type"
          value={b.type}
          onChange={(e) => {
            const t = e.target.value as Body["type"];
            if (t === "binary") void pickBinary();
            else setBody(bodyDefault(t, b)!);
          }}
        >
          {BODY_KINDS.map((k) => (
            <option key={k.id} value={k.id}>
              {k.label}
            </option>
          ))}
        </select>
        {(b.type === "json" || b.type === "xml" || b.type === "soap") && (
          <label className="lbl inline">
            If invalid
            <select className="field" value={spec.lint_policy ?? "warn"} onChange={(e) => set({ lint_policy: e.target.value as RequestSpec["lint_policy"] })}>
              <option value="warn">Warn and send</option>
              <option value="block">Block send</option>
              <option value="off">Don't check</option>
            </select>
          </label>
        )}
      </div>
      {fileErr && (
        <div className="bad-box" role="alert">
          {fileErr}
        </div>
      )}
      {b.type === "none" && <p className="hint">This request has no body. Choose a type above to add one.</p>}
      {(b.type === "json" || b.type === "xml") && <LintedText kind={b.type} text={b.text} onChange={(text) => setBody({ ...b, text })} />}
      {b.type === "raw" && (
        <>
          <label className="lbl narrow">
            Content-Type
            <input className="field mono" value={b.content_type ?? ""} onChange={(e) => setBody({ ...b, content_type: e.target.value || null })} />
          </label>
          <textarea className="field grow body-text" spellCheck={false} aria-label="Raw body" value={b.text} onChange={(e) => setBody({ ...b, text: e.target.value })} />
        </>
      )}
      {b.type === "form_url_encoded" && <KeyValueEditor rows={b.fields} onChange={(fields) => setBody({ ...b, fields })} nameLabel="Field" />}
      {b.type === "multipart" && (
        <MultipartEditor
          parts={b.parts}
          onChange={(parts) => setBody({ ...b, parts })}
          requestId={requestId}
          url={savedUrl ?? spec.url}
          onRelocated={onRelocated}
          confirmRelocate={confirmRelocate}
        />
      )}
      {b.type === "binary" && (
        <div className="fields">
          {b.attachment.kind === "stored" ? (
            <span className="file-chip">
              <Icon name="file" size={14} />
              {`${b.attachment.file_name} · ${fmtBytes(b.attachment.size)}`}
            </span>
          ) : (
            <LinkedFileBinding
              referrer={linkedReferrer(requestId)}
              path={b.attachment.path}
              className="grow"
              urls={[savedUrl ?? spec.url]}
              onRelocated={onRelocated}
              confirmRelocate={confirmRelocate}
            />
          )}
          <button className="btn" onClick={pickBinary}>
            Choose another file…
          </button>
          <label className="lbl">
            Content-Type
            <input className="field mono" value={b.content_type ?? ""} onChange={(e) => setBody({ ...b, content_type: e.target.value || null })} />
          </label>
        </div>
      )}
      {b.type === "graphql" && (
        <>
          <label className="lbl">
            Query
            <textarea className="field" rows={8} spellCheck={false} value={b.query} onChange={(e) => setBody({ ...b, query: e.target.value })} />
          </label>
          <label className="lbl">
            Variables (JSON)
            <LintedText kind="json" text={b.variables ?? "{}"} onChange={(variables) => setBody({ ...b, variables })} rows={4} />
          </label>
          <label className="lbl narrow">
            Operation name
            <input className="field mono" value={b.operation_name ?? ""} onChange={(e) => setBody({ ...b, operation_name: e.target.value || null })} />
          </label>
        </>
      )}
      {b.type === "soap" && (
        <>
          <div className="fields">
            <label className="lbl">
              SOAP version
              <select className="field" value={b.version} onChange={(e) => setBody({ ...b, version: e.target.value as "soap11" })}>
                <option value="soap11">1.1 (text/xml + SOAPAction)</option>
                <option value="soap12">1.2 (application/soap+xml; action=)</option>
              </select>
            </label>
            <label className="lbl grow">
              Action
              <input className="field mono" value={b.action ?? ""} onChange={(e) => setBody({ ...b, action: e.target.value || null })} />
            </label>
          </div>
          <LintedText kind="xml" text={b.envelope} onChange={(envelope) => setBody({ ...b, envelope })} />
        </>
      )}
    </div>
  );
}

function LintedText(props: { kind: "json" | "xml"; text: string; onChange: (t: string) => void; rows?: number }) {
  const debounced = useDebounced(props.text, 250);
  const [lint, setLint] = useState<LintResult | null>(null);
  useEffect(() => {
    let alive = true;
    api
      .lint(props.kind, debounced)
      .then((r) => alive && setLint(r))
      .catch(() => alive && setLint(null));
    return () => {
      alive = false;
    };
  }, [debounced, props.kind]);
  const invalid = lint?.status === "invalid" || lint?.status === "refused";
  return (
    <div className="col grow linted">
      <textarea
        className={`field grow${props.rows ? "" : " body-text"}`}
        rows={props.rows}
        spellCheck={false}
        aria-invalid={invalid}
        aria-label={`${props.kind.toUpperCase()} body`}
        value={props.text}
        onChange={(e) => props.onChange(e.target.value)}
      />
      <div className="lint-line" aria-live="polite">
        {lint?.status === "valid" && (
          <span className="lint-ok">
            <Icon name="checkCircle" size={14} />
            Valid {props.kind.toUpperCase()}
          </span>
        )}
        {lint?.status === "invalid" &&
          lint.issues.slice(0, 3).map((i, n) => (
            <span key={n} className="lint-bad">
              <Icon name="alertCircle" size={14} />
              Line {i.line}, column {i.column}: {i.message}
            </span>
          ))}
        {lint?.status === "skipped" && <span className="faint">{lint.reason}</span>}
        {lint?.status === "refused" && (
          <span className="lint-bad">
            <Icon name="alertCircle" size={14} />
            Not linted: {lint.reason}
          </span>
        )}
        {props.kind === "json" && lint?.status === "valid" && (
          <button
            className="btn small"
            onClick={() => {
              try {
                props.onChange(JSON.stringify(JSON.parse(props.text), null, 2));
              } catch {
                /* template variables — leave untouched */
              }
            }}
          >
            Format
          </button>
        )}
      </div>
    </div>
  );
}

function MultipartEditor({
  parts,
  onChange,
  requestId,
  url,
  onRelocated,
  confirmRelocate,
}: {
  parts: MultipartPart[];
  onChange: (p: MultipartPart[]) => void;
  requestId?: string | null;
  /** The request's URL, whose host is shown beside a linked file's Choose new location…. */
  url?: string;
  onRelocated?: () => Promise<void>;
  confirmRelocate?: () => Promise<boolean>;
}) {
  const set = (i: number, p: MultipartPart) => onChange(parts.map((x, j) => (j === i ? p : x)));
  const [fileErr, setFileErr] = useState<string | null>(null);
  return (
    <div className="col">
      {parts.map((p, i) => (
        <div className="rule-row" key={i}>
          <input type="checkbox" aria-label="Enabled" checked={p.enabled !== false} onChange={(e) => set(i, { ...p, enabled: e.target.checked })} />
          <input className="field mono w-180" placeholder="name" aria-label="Part name" value={p.name} onChange={(e) => set(i, { ...p, name: e.target.value })} />
          {p.part_kind === "text" ? (
            <input className="field mono grow" placeholder="value" aria-label="Part value" value={p.value} onChange={(e) => set(i, { ...p, value: e.target.value })} />
          ) : p.attachment.kind === "stored" ? (
            <span className="file-chip grow">
              <Icon name="file" size={14} />
              {`${p.attachment.file_name} · ${fmtBytes(p.attachment.size)}`}
            </span>
          ) : (
            <LinkedFileBinding
              referrer={linkedReferrer(requestId)}
              path={p.attachment.path}
              className="grow"
              urls={[url]}
              onRelocated={onRelocated}
              confirmRelocate={confirmRelocate}
            />
          )}
          <input className="field mono w-170" placeholder="content-type (auto)" aria-label="Part content type" value={p.content_type ?? ""} onChange={(e) => set(i, { ...p, content_type: e.target.value || null })} />
          <button className="btn ghost icon-btn" aria-label="Remove" title="Remove" onClick={() => onChange(parts.filter((_, j) => j !== i))}>
            <Icon name="x" />
          </button>
        </div>
      ))}
      <div className="row">
        <button className="btn small" onClick={() => onChange([...parts, { name: "", part_kind: "text", value: "", enabled: true }])}>
          <Icon name="plus" size={14} />
          Text field
        </button>
        <button
          className="btn small"
          onClick={async () => {
            setFileErr(null);
            try {
              const file = await api.chooseFile("attachment");
              if (!file) return;
              const attachment = await api.attachmentAdd(file.token, null);
              const name = attachment.kind === "stored" ? attachment.file_name : "file";
              onChange([...parts, { name: "file", part_kind: "file", attachment, file_name: name, enabled: true }]);
            } catch (e) {
              setFileErr(`The file was not added: ${String((e as Error).message)}`);
            }
          }}
        >
          <Icon name="file" size={14} />
          File…
        </button>
      </div>
      {fileErr && (
        <div className="bad-box" role="alert">
          {fileErr}
        </div>
      )}
      <p className="hint">Files are copied into the encrypted workspace so exports stay portable.</p>
    </div>
  );
}

/** The saved request a linked file is chosen for; null for a request that is not saved. */
function linkedReferrer(requestId: string | null | undefined): LinkedFileReferrer | null {
  return requestId ? { kind: "request", id: requestId } : null;
}

/** Paths of the linked local files a gRPC schema names (stored files are not listed). */
function linkedSchemaFiles(schema: GrpcSpec["schema"]): string[] {
  const refs: AttachmentRef[] = schema.kind === "proto_files" ? schema.files : schema.kind === "descriptor_set" ? [schema.attachment] : [];
  return refs.flatMap((a) => (a.kind === "linked_file" ? [a.path] : []));
}

// -------------------------------------------------------------- protocols

/** Skipped tools and notes a discovery result lists before "and N more". */
const MAX_LISTED = 5;

const SIGNED_INT_PREFIX = /^-?\d*$/;

/** An integer field that accepts a leading "-" (and an empty value) while typing. */
function SignedIntField(props: { label: string; value: number; onChange: (n: number) => void }) {
  const [text, setText] = useState(String(props.value));
  useEffect(() => {
    if (text !== "" && text !== "-" && Number(text) !== props.value) setText(String(props.value));
  }, [props.value, text]);
  return (
    <input
      className="field mono num"
      aria-label={props.label}
      inputMode="numeric"
      value={text}
      onChange={(e) => {
        const t = e.target.value.trim();
        if (!SIGNED_INT_PREFIX.test(t)) return;
        setText(t);
        const n = Number(t);
        if (t !== "" && t !== "-" && Number.isSafeInteger(n)) props.onChange(n);
      }}
    />
  );
}

const MCP_OPERATIONS: { id: McpOperation["kind"]; label: string }[] = [
  { id: "tools_list", label: "tools/list" },
  { id: "tools_call", label: "tools/call" },
  { id: "resources_list", label: "resources/list" },
  { id: "resource_templates_list", label: "resources/templates/list" },
  { id: "resources_read", label: "resources/read" },
  { id: "prompts_list", label: "prompts/list" },
  { id: "prompts_get", label: "prompts/get" },
  { id: "raw", label: "Raw JSON-RPC" },
  { id: "batch", label: "JSON-RPC batch" },
];

/** Whether a batch's literal JSON gives a request id 1, the id initialize uses. */
export function batchReusesInitializeId(messages: string): boolean {
  try {
    const parsed: unknown = JSON.parse(messages);
    return Array.isArray(parsed) && parsed.some((m) => typeof m === "object" && m !== null && (m as { id?: unknown }).id === 1);
  } catch {
    return false;
  }
}

function mcpOperationDefault(kind: McpOperation["kind"]): McpOperation {
  switch (kind) {
    case "tools_call":
    case "prompts_get":
      return { kind, name: "", arguments: "{}" };
    case "resources_read":
      return { kind, uri: "" };
    case "raw":
      return { kind, method: "", params: "" };
    case "batch":
      // Not 1, the id initialize uses in the session: a session never reuses a request id.
      return { kind, messages: '[{"jsonrpc":"2.0","id":11,"method":"ping"},{"jsonrpc":"2.0","id":12,"method":"tools/list"}]' };
    default:
      return { kind };
  }
}

/** A gRPC request with reflection and an empty message, for records that have no gRPC spec yet. */
function defaultGrpc(): GrpcSpec {
  return { service: "", method: "", schema: { kind: "reflection" }, messages: ["{}"] };
}

/** MCP (Streamable HTTP): the operation, the session options, and "discover tools". */
function McpEditor(props: {
  spec: RequestSpec;
  set: (p: Partial<RequestSpec>) => void;
  workspaceId: string;
  requestId: string | null;
  environmentId: string | null;
  dirty: boolean;
  onTreeChanged?: () => void;
}) {
  const { spec, set } = props;
  const m: McpSpec = spec.mcp ?? DEFAULT_MCP;
  const op = m.operation;
  const setM = (patch: Partial<McpSpec>) => set({ mcp: { ...m, ...patch } });
  const setOp = (operation: McpOperation) => setM({ operation });
  // The execution id of a discovery in flight (to cancel it), else null.
  const [discovering, setDiscovering] = useState<string | null>(null);
  const [discovered, setDiscovered] = useState<string | null>(null);
  const discover = async () => {
    if (!props.requestId) return;
    const execId = uid();
    setDiscovering(execId);
    setDiscovered(null);
    try {
      const d = await api.mcpDiscoverTools({ workspace_id: props.workspaceId, request_id: props.requestId, environment_id: props.environmentId }, execId);
      const parts = [`Saved ${d.created.length} tool request${d.created.length === 1 ? "" : "s"} beside this one.`];
      const listed = (items: string[], total: number) => {
        const shown = items.slice(0, MAX_LISTED).map((x) => (x.length > 200 ? `${x.slice(0, 200)}…` : x));
        return total > shown.length ? `${shown.join("; ")}; and ${total - shown.length} more` : shown.join("; ");
      };
      if (d.skipped_total > 0) parts.push(`Skipped: ${listed(d.skipped, d.skipped_total)}.`);
      if (d.notes_total > 0) parts.push(`Note: ${listed(d.notes, d.notes_total)}.`);
      if (d.pages > 1) parts.push(`Read ${d.pages} tools/list pages.`);
      if (d.stopped) parts.push(`Not every page was read: ${d.stopped.length > 200 ? `${d.stopped.slice(0, 200)}…` : d.stopped}.`);
      if (d.history_warning)
        parts.push(
          `History was not completely recorded: ${d.history_warning.length > 200 ? `${d.history_warning.slice(0, 200)}…` : d.history_warning}.`,
        );
      setDiscovered(parts.join(" "));
      props.onTreeChanged?.();
    } catch (e) {
      setDiscovered(`Discovery failed: ${String(e)}`);
    } finally {
      setDiscovering(null);
    }
  };
  return (
    <div className="form">
      <div className="fields">
        <label className="lbl">
          Operation
          <select className="field" aria-label="MCP operation" value={op.kind} onChange={(e) => setOp(mcpOperationDefault(e.target.value as McpOperation["kind"]))}>
            {MCP_OPERATIONS.map((o) => (
              <option key={o.id} value={o.id}>
                {o.label}
              </option>
            ))}
          </select>
        </label>
        {(op.kind === "tools_call" || op.kind === "prompts_get") && (
          <label className="lbl grow">
            {op.kind === "tools_call" ? "Tool" : "Prompt"}
            <input className="field mono" value={op.name} onChange={(e) => setOp({ ...op, name: e.target.value })} />
          </label>
        )}
        {op.kind === "resources_read" && (
          <label className="lbl grow">
            Resource URI
            <input className="field mono" value={op.uri} onChange={(e) => setOp({ ...op, uri: e.target.value })} />
          </label>
        )}
        {op.kind === "raw" && (
          <label className="lbl grow">
            JSON-RPC method
            <input className="field mono" value={op.method} onChange={(e) => setOp({ ...op, method: e.target.value })} />
          </label>
        )}
        {(op.kind === "tools_list" || op.kind === "resources_list" || op.kind === "resource_templates_list" || op.kind === "prompts_list") && (
          <label className="lbl grow">
            Cursor (optional)
            <input className="field mono" value={op.cursor ?? ""} onChange={(e) => setOp({ ...op, cursor: e.target.value || null })} />
          </label>
        )}
      </div>
      {(op.kind === "tools_call" || op.kind === "prompts_get") && (
        <label className="lbl">
          Arguments (JSON object; variables allowed)
          <textarea className="field mono" rows={5} value={op.arguments ?? "{}"} onChange={(e) => setOp({ ...op, arguments: e.target.value })} />
        </label>
      )}
      {op.kind === "batch" && (
        <label className="lbl">
          Messages (a JSON array of JSON-RPC requests and notifications; variables allowed)
          <textarea className="field mono" rows={6} value={op.messages} onChange={(e) => setOp({ ...op, messages: e.target.value })} />
        </label>
      )}
      {op.kind === "batch" && m.initialize !== false && batchReusesInitializeId(op.messages) && (
        <p className="hint" role="note">
          Request id 1 is the id initialize uses in this session, and a session never reuses a request id: give the batch&apos;s requests other ids.
        </p>
      )}
      {op.kind === "raw" && (
        <>
          <label className="lbl">
            Params (JSON; empty for none)
            <textarea className="field mono" rows={5} value={op.params ?? ""} onChange={(e) => setOp({ ...op, params: e.target.value })} />
          </label>
          <label className="check">
            <input type="checkbox" checked={!!op.notification} onChange={(e) => setOp({ ...op, notification: e.target.checked })} />
            Notification (no id, no JSON-RPC response)
          </label>
        </>
      )}
      <div className="fields">
        <label className="lbl">
          Protocol version
          <input className="field mono" value={m.protocol_version ?? "2025-11-25"} onChange={(e) => setM({ protocol_version: e.target.value })} />
        </label>
        <label className="lbl">
          Client name
          <input className="field mono" value={m.client_name ?? "anvil"} onChange={(e) => setM({ client_name: e.target.value })} />
        </label>
        <label className="lbl">
          Client version (empty = Anvil&apos;s)
          <input className="field mono" value={m.client_version ?? ""} onChange={(e) => setM({ client_version: e.target.value })} />
        </label>
      </div>
      <label className="lbl">
        Client capabilities (JSON object)
        <textarea className="field mono" rows={2} value={m.capabilities ?? "{}"} onChange={(e) => setM({ capabilities: e.target.value })} />
      </label>
      <label className="check">
        <input type="checkbox" checked={m.initialize !== false} onChange={(e) => setM({ initialize: e.target.checked })} />
        Open a session first (initialize, then notifications/initialized)
      </label>
      <label className="check">
        <input type="checkbox" checked={m.close_session !== false} onChange={(e) => setM({ close_session: e.target.checked })} />
        End the session afterwards (DELETE)
      </label>
      <p className="hint">
        Every POST accepts JSON or an event stream; from a stream the tests read the JSON-RPC response to the request. The session id is sent as a
        credential and shown redacted. Headers, auth and settings apply to every exchange of the session.
      </p>
      <div className="row">
        {discovering ? (
          <button type="button" className="btn" onClick={() => void api.cancel(discovering).catch((e) => setDiscovered(`Cancel failed: ${String((e as Error).message)}`))}>
            <Icon name="stop" size={13} />
            Cancel discovery
          </button>
        ) : (
          <button type="button" className="btn" disabled={!props.requestId || props.dirty} onClick={() => void discover()}>
            <Icon name="search" size={14} />
            Discover tools
          </button>
        )}
        <span className="hint">
          {props.dirty || !props.requestId
            ? "Save the request first: discovery lists the tools with the saved request."
            : "Runs tools/list and saves a request per tool here, with arguments from each tool's inputSchema."}
        </span>
      </div>
      {discovered && (
        <p className="hint" role="status">
          {discovered}
        </p>
      )}
    </div>
  );
}

export function ProtocolEditor({
  spec,
  set,
  workspaceId,
  requestId,
  savedUrl,
  onRelocated,
  confirmRelocate,
  environmentId,
  dirty,
  onTreeChanged,
}: {
  spec: RequestSpec;
  set: (p: Partial<RequestSpec>) => void;
  workspaceId: string;
  requestId?: string | null;
  /** The saved request's URL, whose host is shown beside a linked file's Choose new location…; else the draft's. */
  savedUrl?: string;
  /** Reload the saved request after a linked schema file it names was relocated. */
  onRelocated?: () => Promise<void>;
  /** Asked before a linked schema file it names is relocated; false relocates nothing. */
  confirmRelocate?: () => Promise<boolean>;
  /** The environment an MCP tool discovery lists the tools with. */
  environmentId?: string | null;
  /** The draft has unsaved changes (MCP tool discovery uses the saved request). */
  dirty?: boolean;
  /** Requests were added to the workspace (MCP "discover tools"). */
  onTreeChanged?: () => void;
}) {
  const p = spec.protocol ?? "http";
  // The latest spec, so a handler that awaits a native dialog still merges into what is on screen.
  const latest = useRef(spec);
  useEffect(() => {
    latest.current = spec;
  });
  const [schemaErr, setSchemaErr] = useState<string | null>(null);
  if (p === "mcp") {
    return (
      <McpEditor
        spec={spec}
        set={set}
        workspaceId={workspaceId}
        requestId={requestId ?? null}
        environmentId={environmentId ?? null}
        dirty={!!dirty}
        onTreeChanged={onTreeChanged}
      />
    );
  }
  if (p === "web_socket") {
    const ws = spec.websocket ?? {};
    return (
      <div className="form">
        <label className="lbl">
          Bootstrap
          <select className="field" value={ws.bootstrap ?? "http1_upgrade"} onChange={(e) => set({ websocket: { ...ws, bootstrap: e.target.value as "http1_upgrade" } })}>
            <option value="http1_upgrade">HTTP/1.1 Upgrade</option>
            <option value="http2_extended_connect">HTTP/2 extended CONNECT (RFC 8441)</option>
            <option value="http3_extended_connect">HTTP/3 extended CONNECT (RFC 9220)</option>
          </select>
        </label>
        <label className="lbl">
          Subprotocols (comma-separated)
          <ListText<string>
            value={ws.subprotocols ?? []}
            format={(l) => l.join(", ")}
            parse={(t) => t.split(",").map((s) => s.trim()).filter(Boolean)}
            onChange={(subprotocols) => set({ websocket: { ...ws, subprotocols } })}
          />
        </label>
        <label className="lbl">
          Messages to send after open (one text message per line)
          <ListText<WsMessage>
            multiline
            className="field"
            rows={5}
            value={ws.messages ?? []}
            format={(l) => l.map((m) => (m.kind === "text" ? m.text : "")).join("\n")}
            parse={(t) => t.split("\n").filter((l) => l.length > 0).map((text) => ({ kind: "text" as const, text }))}
            onChange={(messages) => set({ websocket: { ...ws, messages } })}
          />
        </label>
        <div className="fields">
          <NumField label="Wait for inbound messages" value={ws.expect_messages} onChange={(v) => set({ websocket: { ...ws, expect_messages: v ?? undefined } })} />
          <NumField label="Close after idle (ms)" value={ws.idle_close_ms} onChange={(v) => set({ websocket: { ...ws, idle_close_ms: v ?? undefined } })} />
          <NumField
            label="Inbound message limit (bytes, after decompression)"
            value={ws.max_message_bytes}
            onChange={(v) => set({ websocket: { ...ws, max_message_bytes: v ?? undefined } })}
          />
        </div>
        <WsDeflateEditor value={ws.permessage_deflate} onChange={(d) => set({ websocket: { ...ws, permessage_deflate: d } })} />
      </div>
    );
  }
  if (p === "sse") {
    const s = spec.sse ?? {};
    return (
      <div className="form">
        <div className="fields">
          <NumField label="Stop after events (0 = until idle)" value={s.max_events} onChange={(v) => set({ sse: { ...s, max_events: v ?? undefined } })} />
          <NumField label="Idle timeout (ms)" value={s.idle_timeout_ms} onChange={(v) => set({ sse: { ...s, idle_timeout_ms: v ?? undefined } })} />
        </div>
        <label className="lbl">
          Last-Event-ID
          <input className="field mono" value={s.last_event_id ?? ""} onChange={(e) => set({ sse: { ...s, last_event_id: e.target.value || null } })} />
        </label>
        <label className="check">
          <input type="checkbox" checked={!!s.reconnect} onChange={(e) => set({ sse: { ...s, reconnect: e.target.checked } })} />
          Reconnect automatically (off by default)
        </label>
        <p className="hint">The HTTP version setting applies: HTTP/3 streams events over QUIC (https:// only); each reconnection is a new attempt on a new connection.</p>
      </div>
    );
  }
  if (p === "grpc") {
    const g = spec.grpc ?? defaultGrpc();
    const wire = g.wire ?? "grpc";
    const web = wire !== "grpc";
    const streamingRequest = g.mode === "client_streaming" || g.mode === "bidirectional";
    return (
      <div className="form">
        <div className="fields">
          <label className="lbl grow">
            Service (package.Service)
            <input className="field mono" value={g.service} onChange={(e) => set({ grpc: { ...g, service: e.target.value } })} />
          </label>
          <label className="lbl grow">
            Method
            <input className="field mono" value={g.method} onChange={(e) => set({ grpc: { ...g, method: e.target.value } })} />
          </label>
          <label className="lbl">
            Mode
            <select className="field" value={g.mode ?? "unary"} onChange={(e) => set({ grpc: { ...g, mode: e.target.value as "unary" } })}>
              <option value="unary">Unary</option>
              <option value="server_streaming">Server streaming</option>
              <option value="client_streaming">Client streaming</option>
              <option value="bidirectional">Bidirectional</option>
            </select>
          </label>
          <label className="lbl">
            Wire format
            <select className="field" value={wire} onChange={(e) => set({ grpc: { ...g, wire: e.target.value as "grpc" } })}>
              <option value="grpc">gRPC (application/grpc)</option>
              <option value="grpc_web">gRPC-Web, binary (application/grpc-web+proto)</option>
              <option value="grpc_web_text">gRPC-Web, text (application/grpc-web-text)</option>
            </select>
          </label>
        </div>
        {web && streamingRequest && (
          <p className="hint" role="alert">
            gRPC-Web carries only unary and server-streaming calls: the whole request body is sent before the response is read, so there is no
            client stream or half-close. This call will be refused before anything is sent; use native gRPC for client-streaming and
            bidirectional methods.
          </p>
        )}
        <label className="lbl">
          Schema source
          <select
            className="field"
            value={g.schema.kind}
            onChange={async (e) => {
              // Read the choice before awaiting the native dialog: React resets this controlled
              // select to the saved schema kind while the dialog is open, so reading it afterwards
              // recorded a ".proto files" choice as a descriptor set.
              const kind = e.target.value as GrpcSpec["schema"]["kind"];
              if (kind === "reflection") {
                set({ grpc: { ...(latest.current.grpc ?? defaultGrpc()), schema: { kind: "reflection" } } });
                return;
              }
              setSchemaErr(null);
              let refs: AttachmentRef[];
              try {
                const files = await api.chooseFiles("attachment", { multiple: kind === "proto_files" });
                if (files.length === 0) return;
                refs = await Promise.all(files.map((f) => api.attachmentAdd(f.token, null)));
              } catch (e) {
                setSchemaErr(`The schema was not added: ${String((e as Error).message)}`);
                return;
              }
              // Merge into the latest spec so edits made while the dialog was open are kept.
              const current = latest.current.grpc ?? defaultGrpc();
              set({ grpc: { ...current, schema: kind === "proto_files" ? { kind: "proto_files", files: refs } : { kind: "descriptor_set", attachment: refs[0] } } });
            }}
          >
            <option value="reflection" disabled={web}>
              Server reflection{web ? " (native gRPC only)" : ""}
            </option>
            <option value="proto_files">.proto files…</option>
            <option value="descriptor_set">Descriptor set (.pb)…</option>
          </select>
        </label>
        {schemaErr && (
          <div className="bad-box" role="alert">
            {schemaErr}
          </div>
        )}
        {linkedSchemaFiles(g.schema).length > 0 && (
          <div className="col" data-testid="grpc-linked-schema">
            <span className="lbl">Linked schema files (read from this device)</span>
            {linkedSchemaFiles(g.schema).map((path, i) => (
              <LinkedFileBinding
                key={`${i}:${path}`}
                referrer={linkedReferrer(requestId)}
                path={path}
                urls={[savedUrl ?? spec.url]}
                onRelocated={onRelocated}
                confirmRelocate={confirmRelocate}
              />
            ))}
          </div>
        )}
        <label className="lbl">
          Messages (JSON, one per line; unary/server streaming send the first)
          <ListText<string>
            multiline
            className="field"
            rows={5}
            value={g.messages}
            format={(l) => l.join("\n")}
            parse={(t) => t.split("\n").filter((l) => l.trim())}
            onChange={(messages) => set({ grpc: { ...g, messages } })}
          />
        </label>
        <div className="fields">
          <NumField label="Deadline (grpc-timeout, ms)" value={g.deadline_ms} onChange={(v) => set({ grpc: { ...g, deadline_ms: v } })} />
          {!web && (
            <label className="check">
              <input type="checkbox" checked={!!g.plaintext} onChange={(e) => set({ grpc: { ...g, plaintext: e.target.checked } })} />
              h2c (cleartext) for http:// targets
            </label>
          )}
        </div>
        {web ? (
          <p className="hint" data-testid="grpc-http-version-help">
            HTTP version (Settings → HTTP version): Auto offers h2 and HTTP/1.1 over TLS and uses HTTP/1.1 in cleartext; HTTP/1.1-only, HTTP/2-only,
            h2c and HTTP/3 are used as chosen (HTTP/3 needs a TLS URL). gRPC-Web carries unary and server-streaming calls; the status comes from
            the trailer frame at the end of the body{wire === "grpc_web_text" ? ", and both bodies are base64 text" : ""}. A body that ends
            without a trailer frame is reported as incomplete, not success.
          </p>
        ) : (
          <p className="hint" data-testid="grpc-http-version-help">
            HTTP version (Settings → HTTP version): native gRPC uses HTTP/2 (ALPN h2 over TLS, h2c for grpc:// and http://). HTTP/3 calls over
            QUIC (TLS URL, no proxy); HTTP/3 with fallback retries over HTTP/2 as a separate, recorded attempt only if QUIC fails before the call is
            sent. HTTP/1.1-only is refused. The status comes from trailers; an HTTP 200 with missing trailers is reported as incomplete, not
            success.
          </p>
        )}
      </div>
    );
  }
  if (p === "tcp") {
    const t = spec.tcp ?? { payloads: [] };
    return (
      <div className="form">
        <div className="fields">
          <label className="lbl">
            Framing
            <select className="field" value={t.framing ?? "none"} onChange={(e) => set({ tcp: { ...t, framing: e.target.value as "none" } })}>
              <option value="none">None (raw bytes)</option>
              <option value="newline_delimited">Newline-delimited</option>
              <option value="length_prefixed_u16">Length-prefixed (u16)</option>
              <option value="length_prefixed_u32">Length-prefixed (u32)</option>
            </select>
          </label>
          <NumField label="Read idle (ms)" value={t.read_idle_ms} onChange={(v) => set({ tcp: { ...t, read_idle_ms: v ?? undefined } })} />
          <NumField label="Expect frames" value={t.expect_frames} onChange={(v) => set({ tcp: { ...t, expect_frames: v ?? undefined } })} />
        </div>
        <PayloadsEditor payloads={t.payloads} onChange={(payloads) => set({ tcp: { ...t, payloads } })} />
        <label className="check">
          <input type="checkbox" checked={!!t.half_close_after_send} onChange={(e) => set({ tcp: { ...t, half_close_after_send: e.target.checked } })} />
          Half-close (shutdown write) after sending
        </label>
        <ProxyHeaderEditor value={t.proxy_protocol} onChange={(proxy_protocol) => set({ tcp: { ...t, proxy_protocol } })} />
      </div>
    );
  }
  if (p === "udp") {
    const u = spec.udp ?? { datagrams: [] };
    const m = u.masque ?? null;
    const setMasque = (patch: Partial<MasqueSpec>) => m && set({ udp: { ...u, masque: { ...m, ...patch } } });
    return (
      <div className="form">
        <PayloadsEditor payloads={u.datagrams} onChange={(datagrams) => set({ udp: { ...u, datagrams } })} />
        <div className="fields">
          <NumField label="Response window (ms)" value={u.response_window_ms} onChange={(v) => set({ udp: { ...u, response_window_ms: v ?? undefined } })} />
          <NumField label="Max datagrams" value={u.max_datagrams} onChange={(v) => set({ udp: { ...u, max_datagrams: v ?? undefined } })} />
        </div>
        <label className="check">
          <input
            type="checkbox"
            aria-label="Send through a MASQUE proxy"
            checked={!!m}
            onChange={(e) => set({ udp: { ...u, masque: e.target.checked ? { proxy_url: "", uri_template: MASQUE_DEFAULT_TEMPLATE, datagrams: "auto" } : null } })}
          />
          Send through an HTTP/3 MASQUE proxy (RFC 9298 CONNECT-UDP)
        </label>
        {m && (
          <div className="col">
            <div className="fields">
              <label className="lbl grow">
                Proxy URL
                <input className="field mono" aria-label="MASQUE proxy URL" placeholder="https://proxy.example:443" value={m.proxy_url} onChange={(e) => setMasque({ proxy_url: e.target.value })} />
              </label>
              <label className="lbl">
                Datagrams
                <select className="field" aria-label="MASQUE datagram mode" value={m.datagrams ?? "auto"} onChange={(e) => setMasque({ datagrams: e.target.value as MasqueDatagramMode })}>
                  <option value="auto">Auto (QUIC datagrams if offered, else capsules)</option>
                  <option value="quic_datagrams">QUIC DATAGRAM frames only</option>
                  <option value="capsules">DATAGRAM capsules only</option>
                </select>
              </label>
            </div>
            <label className="lbl">
              URI template
              <input className="field mono" aria-label="MASQUE URI template" value={m.uri_template ?? MASQUE_DEFAULT_TEMPLATE} onChange={(e) => setMasque({ uri_template: e.target.value })} />
            </label>
            <p className="hint">
              The request URL stays the UDP target (udp://host:port); {"{target_host}"} and {"{target_port}"} are filled from it. Headers and auth go on the CONNECT request and the TLS profile applies to the proxy. A refusal is the proxy&apos;s answer, never evidence about the target. With dtls:// the DTLS handshake runs inside the tunnel: every DTLS record is one HTTP Datagram, and the TLS profile applies to both the proxy and the DTLS peer.
            </p>
          </div>
        )}
        <p className="hint">UDP has no delivery signal: silence means no reply arrived within the window, not that the datagram was lost or dropped by a specific hop.</p>
        <p className="hint" data-testid="udp-hbone-help">
          Mesh: with an HBONE proxy profile selected in Settings, udp:// runs through an HBONE datagram tunnel (Ferrum Mesh framing: one [u16 length][payload] record per datagram, at most 65,535 bytes; larger datagrams are refused and not sent). With dtls:// the DTLS handshake and session run inside that tunnel: every DTLS record is one record, the request&apos;s TLS profile applies to the DTLS peer and the proxy profile&apos;s (client SVID) to the HBONE endpoint. HTTP and SOCKS5 proxies carry TCP only.
        </p>
        <DatagramEnvelopeEditor
          value={u.proxy_protocol}
          onChange={(proxy_protocol) => set({ udp: { ...u, proxy_protocol } })}
          workspaceId={workspaceId}
          dtls={!!u.dtls || spec.url.trim().toLowerCase().startsWith("dtls://")}
        />
      </div>
    );
  }
  return null;
}

function PayloadsEditor({ payloads, onChange }: { payloads: { data: string; encoding?: "text" | "hex" | "base64" }[]; onChange: (p: { data: string; encoding?: "text" | "hex" | "base64" }[]) => void }) {
  return (
    <div className="col">
      {payloads.map((p, i) => (
        <div className="row nowrap" key={i}>
          <select className="field w-110" aria-label="Encoding" value={p.encoding ?? "text"} onChange={(e) => onChange(payloads.map((x, j) => (j === i ? { ...x, encoding: e.target.value as "text" } : x)))}>
            <option value="text">Text</option>
            <option value="hex">Hex</option>
            <option value="base64">Base64</option>
          </select>
          <input className="field mono grow" aria-label="Payload" value={p.data} onChange={(e) => onChange(payloads.map((x, j) => (j === i ? { ...x, data: e.target.value } : x)))} />
          <button className="btn ghost icon-btn" aria-label="Remove" title="Remove" onClick={() => onChange(payloads.filter((_, j) => j !== i))}>
            <Icon name="x" />
          </button>
        </div>
      ))}
      <button className="btn small start" onClick={() => onChange([...payloads, { data: "", encoding: "text" }])}>
        <Icon name="plus" size={14} />
        Payload
      </button>
    </div>
  );
}

// ------------------------------------------------------------------ tests

const ASSERTION_TYPES: { id: Assertion["type"]; label: string }[] = [
  { id: "status", label: "Status" },
  { id: "status_in", label: "Status is one of" },
  { id: "header", label: "Header" },
  { id: "trailer", label: "Trailer" },
  { id: "json_path", label: "JSONPath" },
  { id: "x_path", label: "XPath" },
  { id: "json_schema", label: "JSON Schema" },
  { id: "body", label: "Body" },
  { id: "latency_ms", label: "Latency under (ms)" },
  { id: "grpc_status", label: "gRPC status" },
  { id: "message_count", label: "Message count" },
  { id: "diagnostic", label: "Diagnostic finding" },
  { id: "transport", label: "Transport state" },
  { id: "json_rpc_error", label: "JSON-RPC error code" },
  { id: "json_rpc_result", label: "JSON-RPC result" },
  { id: "mcp_is_error", label: "MCP tool isError" },
  { id: "tool_present", label: "MCP tool listed" },
  { id: "tool_absent", label: "MCP tool not listed" },
  { id: "tool_input_schema", label: "MCP tool inputSchema" },
];

/** Tooltip for XPath fields; the engine rejects anything outside this subset. */
const XPATH_HELP = "XPath subset: /a/b (child), //b (descendant), * (any element), [n] (n-th matching child, from 1), final @attr or text() (//@attr and //text() search the whole document). Names match local names; namespace prefixes are ignored. Other predicates, axes, functions and spaces between steps are errors. See docs/runner.md.";

const COMPARISONS: Comparison[] = ["equals", "not_equals", "contains", "not_contains", "matches", "exists", "not_exists", "less_than", "greater_than"];

function assertionDefault(t: Assertion["type"]): Assertion {
  switch (t) {
    case "status":
      return { type: "status", comparison: "equals", value: "200" };
    case "status_in":
      return { type: "status_in", values: [200, 201, 204] };
    case "header":
    case "trailer":
      return { type: t, name: "", comparison: "exists" };
    case "json_path":
    case "x_path":
      return { type: t, path: t === "json_path" ? "$.id" : "//id", comparison: "exists" };
    case "json_schema":
      return { type: "json_schema", schema: '{\n  "type": "object"\n}' };
    case "body":
      return { type: "body", comparison: "contains", value: "" };
    case "latency_ms":
      return { type: "latency_ms", max: 500 };
    case "grpc_status":
      return { type: "grpc_status", code: 0 };
    case "message_count":
      return { type: "message_count", comparison: "greater_than", value: 0 };
    case "diagnostic":
      return { type: "diagnostic", code: "", present: false };
    case "transport":
      return { type: "transport", state: "completed" };
    case "json_rpc_error":
      return { type: "json_rpc_error", code: -32001 };
    case "json_rpc_result":
      return { type: "json_rpc_result" };
    case "mcp_is_error":
      return { type: "mcp_is_error", is_error: false };
    case "tool_present":
    case "tool_absent":
      return { type: t, name: "" };
    case "tool_input_schema":
      return { type: "tool_input_schema", name: "", sha256: "" };
  }
}

function TestsEditor({ spec, set }: { spec: RequestSpec; set: (p: Partial<RequestSpec>) => void }) {
  const as = spec.assertions ?? [];
  const ex = spec.extractions ?? [];
  const setA = (i: number, a: Assertion) => set({ assertions: as.map((x, j) => (j === i ? a : x)) });
  const setE = (i: number, e: Extraction) => set({ extractions: ex.map((x, j) => (j === i ? e : x)) });
  return (
    <div className="stack">
      <div className="col">
        <h4 className="section-title">Assertions</h4>
        {as.length === 0 && <p className="hint">No assertions yet. Each one checks the response independently of transport and HTTP status.</p>}
        {as.map((a, i) => (
          <div className="rule-row" key={i}>
            <input type="checkbox" aria-label="Enabled" checked={a.enabled !== false} onChange={(e) => setA(i, { ...a, enabled: e.target.checked })} />
            <select className="field" value={a.type} onChange={(e) => setA(i, { ...assertionDefault(e.target.value as Assertion["type"]), enabled: a.enabled, label: a.label })}>
              {ASSERTION_TYPES.map((t) => (
                <option key={t.id} value={t.id}>
                  {t.label}
                </option>
              ))}
            </select>
            <AssertionFields a={a} onChange={(n) => setA(i, n)} />
            <button className="btn ghost icon-btn end" aria-label="Remove assertion" title="Remove assertion" onClick={() => set({ assertions: as.filter((_, j) => j !== i) })}>
              <Icon name="x" />
            </button>
          </div>
        ))}
        <button className="btn small start" onClick={() => set({ assertions: [...as, assertionDefault("status")] })}>
          <Icon name="plus" size={14} />
          Assertion
        </button>
        <p className="hint">Assertion results are reported separately from transport and HTTP status — a failed assertion never changes what the network did.</p>
      </div>
      <div className="col">
        <h4 className="section-title">Extract into variables (for chained requests)</h4>
        {ex.map((x, i) => (
          <div className="rule-row" key={i}>
            <input className="field mono w-160" placeholder="variable" aria-label="Variable" value={x.variable} onChange={(e) => setE(i, { ...x, variable: e.target.value })} />
            <select
              className="field"
              value={x.from}
              onChange={(e) => {
                const f = e.target.value as Extraction["from"];
                const base = { variable: x.variable, sensitive: x.sensitive };
                setE(i, f === "status" ? { ...base, from: "status" } : f === "header" ? { ...base, from: "header", name: "" } : f === "regex" ? { ...base, from: "regex", pattern: "", group: 1 } : { ...base, from: f, path: "" });
              }}
            >
              <option value="json_path">JSONPath</option>
              <option value="x_path">XPath</option>
              <option value="header">Header</option>
              <option value="regex">Regex</option>
              <option value="status">Status</option>
            </select>
            {(x.from === "json_path" || x.from === "x_path") && <input className="field mono grow" title={x.from === "x_path" ? XPATH_HELP : undefined} value={x.path} onChange={(e) => setE(i, { ...x, path: e.target.value })} />}
            {x.from === "header" && <input className="field mono grow" value={x.name} onChange={(e) => setE(i, { ...x, name: e.target.value })} />}
            {x.from === "regex" && <input className="field mono grow" value={x.pattern} onChange={(e) => setE(i, { ...x, pattern: e.target.value })} />}
            <label className="check">
              <input type="checkbox" checked={!!x.sensitive} onChange={(e) => setE(i, { ...x, sensitive: e.target.checked })} />
              secret
            </label>
            <button className="btn ghost icon-btn end" aria-label="Remove extraction" title="Remove extraction" onClick={() => set({ extractions: ex.filter((_, j) => j !== i) })}>
              <Icon name="x" />
            </button>
          </div>
        ))}
        <button className="btn small start" onClick={() => set({ extractions: [...ex, { variable: "", from: "json_path", path: "$." }] })}>
          <Icon name="plus" size={14} />
          Extraction
        </button>
      </div>
    </div>
  );
}

const LIST_SEPARATOR = /[,\s]+/;

function AssertionFields({ a, onChange }: { a: Assertion; onChange: (a: Assertion) => void }) {
  const cmp = (c: Comparison, cb: (c: Comparison) => void) => (
    <select className="field" value={c} onChange={(e) => cb(e.target.value as Comparison)}>
      {COMPARISONS.map((x) => (
        <option key={x} value={x}>
          {humanize(x)}
        </option>
      ))}
    </select>
  );
  const val = (v: string | undefined, cb: (v: string) => void, ph = "value", title?: string) => <input className="field mono grow" placeholder={ph} title={title} value={v ?? ""} onChange={(e) => cb(e.target.value)} />;
  switch (a.type) {
    case "status":
      return (
        <>
          {cmp(a.comparison, (comparison) => onChange({ ...a, comparison }))}
          {val(a.value, (value) => onChange({ ...a, value }))}
        </>
      );
    case "status_in":
      return (
        <ListText<number>
          className="field mono grow"
          value={a.values}
          format={(l) => l.join(", ")}
          parse={(t) => t.split(LIST_SEPARATOR).filter(Boolean).map(Number).filter((n) => !Number.isNaN(n))}
          onChange={(values) => onChange({ ...a, values })}
        />
      );
    case "header":
    case "trailer":
      return (
        <>
          {val(a.name, (name) => onChange({ ...a, name }), "name")}
          {cmp(a.comparison, (comparison) => onChange({ ...a, comparison }))}
          {val(a.value, (value) => onChange({ ...a, value }))}
        </>
      );
    case "json_path":
    case "x_path":
      return (
        <>
          {val(a.path, (path) => onChange({ ...a, path }), "path", a.type === "x_path" ? XPATH_HELP : undefined)}
          {cmp(a.comparison, (comparison) => onChange({ ...a, comparison }))}
          {val(a.value, (value) => onChange({ ...a, value }))}
        </>
      );
    case "json_schema":
      return <textarea className="field grow" rows={3} value={a.schema} onChange={(e) => onChange({ ...a, schema: e.target.value })} />;
    case "body":
      return (
        <>
          {cmp(a.comparison, (comparison) => onChange({ ...a, comparison }))}
          {val(a.value, (value) => onChange({ ...a, value }))}
        </>
      );
    case "latency_ms":
      return <input className="field mono num" aria-label="Maximum latency (ms)" value={a.max} onChange={(e) => onChange({ ...a, max: Number(e.target.value) || 0 })} />;
    case "grpc_status":
      return <input className="field mono num" aria-label="gRPC status code" value={a.code} onChange={(e) => onChange({ ...a, code: Number(e.target.value) || 0 })} />;
    case "message_count":
      return (
        <>
          {cmp(a.comparison, (comparison) => onChange({ ...a, comparison }))}
          <input className="field mono num" aria-label="Message count" value={a.value} onChange={(e) => onChange({ ...a, value: Number(e.target.value) || 0 })} />
        </>
      );
    case "diagnostic":
      return (
        <>
          {val(a.code, (code) => onChange({ ...a, code }), "finding code, e.g. ferrum.marker.connection_failure")}
          <select className="field" value={a.present ? "present" : "absent"} onChange={(e) => onChange({ ...a, present: e.target.value === "present" })}>
            <option value="absent">is absent</option>
            <option value="present">is present</option>
          </select>
        </>
      );
    case "transport":
      return (
        <select className="field" value={a.state} onChange={(e) => onChange({ ...a, state: e.target.value })}>
          {["completed", "failed", "incomplete", "canceled"].map((s) => (
            <option key={s}>{s}</option>
          ))}
        </select>
      );
    case "json_rpc_error":
      return <SignedIntField label="JSON-RPC error code" value={a.code} onChange={(code) => onChange({ ...a, code })} />;
    case "json_rpc_result":
      return null;
    case "mcp_is_error":
      return (
        <select className="field" aria-label="isError" value={a.is_error ? "true" : "false"} onChange={(e) => onChange({ ...a, is_error: e.target.value === "true" })}>
          <option value="false">is false (the tool succeeded)</option>
          <option value="true">is true (the tool reported an error)</option>
        </select>
      );
    case "tool_present":
    case "tool_absent":
      return val(a.name, (name) => onChange({ ...a, name }), "tool name");
    case "tool_input_schema":
      return (
        <>
          {val(a.name, (name) => onChange({ ...a, name }), "tool name")}
          {val(a.sha256 ?? "", (sha256) => onChange({ ...a, sha256: sha256 || null }), "sha256 of the inputSchema")}
          <textarea className="field mono grow" rows={2} placeholder="or the expected inputSchema (JSON)" value={a.schema ?? ""} onChange={(e) => onChange({ ...a, schema: e.target.value || null })} />
        </>
      );
  }
}

// --------------------------------------------------------------- settings

const TOGGLE_LABEL = { decompress: "Decompress", cookies: "Cookies", keepalive: "Reuse connections" } as const;

function tri(v: boolean | null | undefined): string {
  return v == null ? "inherit" : v ? "on" : "off";
}
function fromTri(s: string): boolean | null {
  return s === "inherit" ? null : s === "on";
}

/** Request-level settings: the layered overrides, plus the PROXY header of
 * an HTTP-family request (raw TCP and UDP configure theirs in the protocol tab). */
export function SettingsEditor({
  spec,
  set,
  profiles,
  profilesLoaded,
}: {
  spec: RequestSpec;
  set: (p: Partial<RequestSpec>) => void;
  profiles: Profiles;
  profilesLoaded?: boolean;
}) {
  const httpFamily = ["http", "web_socket", "grpc", "sse", "mcp"].includes(spec.protocol ?? "http");
  return (
    <div className="form wide">
      <SettingsOverridesEditor value={spec.settings ?? {}} onChange={(settings) => set({ settings })} profiles={profiles} profilesLoaded={profilesLoaded} protocol={spec.protocol} />
      {httpFamily && <ProxyHeaderEditor value={spec.proxy_protocol} onChange={(proxy_protocol) => set({ proxy_protocol })} http />}
    </div>
  );
}

/** How a proxy profile carries a UDP request: only an HBONE profile does (as a datagram tunnel). */
function udpProxyLabel(p: ProxyProfile): string {
  return p.kind === "hbone" ? "carries UDP as a datagram tunnel" : "TCP only: refused for UDP";
}

/** Settings overrides for any layer (workspace, folder, request). Blank or
 * "inherit" leaves the value to the outer layer. `protocol` is the request's
 * protocol when editing a request (it annotates what a proxy can carry). */
export function SettingsOverridesEditor({
  value,
  onChange,
  profiles,
  profilesLoaded = false,
  protocol,
}: {
  value: SettingsOverrides;
  onChange: (s: SettingsOverrides) => void;
  profiles: Profiles;
  /**
   * `profiles` is the result of a read for this workspace. Until it is, an
   * id that matches no listed profile is shown as it is, not as removed.
   */
  profilesLoaded?: boolean;
  protocol?: RequestSpec["protocol"];
}) {
  const s: SettingsOverrides = value;
  const upd = (patch: Partial<SettingsOverrides>) => onChange({ ...s, ...patch });
  const t = s.timeouts ?? {};
  const selectedTls = profiles.tls.find((p) => p.id === s.tls_profile_id);
  const udp = protocol === "udp";
  const selectedProxy = s.proxy_profile_id?.kind === "profile" ? profiles.proxy.find((p) => p.id === (s.proxy_profile_id as { id: string }).id) : undefined;
  // A gateway profile id that names no listed profile: one since removed
  // once the profiles are read, else one not read yet.
  const unlistedGateway = s.integration_profile_id && !profiles.integrations.some((p) => p.id === s.integration_profile_id) ? s.integration_profile_id : null;
  const removedGateway = profilesLoaded ? unlistedGateway : null;
  return (
    <div className="form wide">
      <p className="hint">Blank or “inherit” uses the folder, workspace or app default; the redirect settings are inherited together. The Effective request tab lists which layer set each setting; one it does not list has its default.</p>
      <fieldset>
        <legend>Connection</legend>
        <div className="fields">
          <label className="lbl">
            HTTP version
            <select className="field" value={s.http_version ?? ""} onChange={(e) => upd({ http_version: (e.target.value || null) as HttpVersionPolicy | null })}>
              <option value="">inherit</option>
              <option value="auto">Auto (ALPN)</option>
              <option value="http1_only">HTTP/1.1 only</option>
              <option value="http2_only">HTTP/2 only</option>
              <option value="h2c">h2c (cleartext HTTP/2)</option>
              <option value="http3_only">HTTP/3 only</option>
              <option value="http3_with_fallback">HTTP/3, fall back to TCP (safe requests only)</option>
            </select>
          </label>
          <label className="lbl">
            IP family
            <select className="field" value={s.ip_preference ?? ""} onChange={(e) => upd({ ip_preference: (e.target.value || null) as SettingsOverrides["ip_preference"] })}>
              <option value="">inherit</option>
              <option value="system">System</option>
              <option value="prefer_ipv4">Prefer IPv4</option>
              <option value="prefer_ipv6">Prefer IPv6</option>
              <option value="ipv4_only">IPv4 only</option>
              <option value="ipv6_only">IPv6 only</option>
            </select>
          </label>
          {(["decompress", "cookies", "keepalive"] as const).map((k) => (
            <label className="lbl" key={k}>
              {TOGGLE_LABEL[k]}
              <select className="field" value={tri(s[k])} onChange={(e) => upd({ [k]: fromTri(e.target.value) })}>
                <option value="inherit">inherit</option>
                <option value="on">on</option>
                <option value="off">off</option>
              </select>
            </label>
          ))}
        </div>
      </fieldset>
      <fieldset>
        <legend>Timeouts (ms)</legend>
        <div className="fields">
          {(
            [
              ["dns_ms", "DNS"],
              ["connect_ms", "Connect"],
              ["tls_handshake_ms", "TLS handshake"],
              ["request_write_ms", "Request write"],
              ["response_headers_ms", "Response headers"],
              ["body_idle_ms", "Body idle"],
              ["total_ms", "Total"],
            ] as const
          ).map(([k, label]) => (
            <NumField key={k} label={label} value={t[k]} onChange={(v) => upd({ timeouts: { ...t, [k]: v } })} />
          ))}
        </div>
      </fieldset>
      <fieldset>
        <legend>Redirects and retries</legend>
        <div className="fields">
          <label className="lbl">
            Redirects
            <select
              className="field"
              value={s.redirects == null ? "inherit" : s.redirects.follow ? "follow" : "no"}
              onChange={(e) => upd({ redirects: e.target.value === "inherit" ? null : { follow: e.target.value === "follow", max: s.redirects?.max ?? 10, forward_credentials_cross_origin: s.redirects?.forward_credentials_cross_origin ?? false } })}
            >
              <option value="inherit">inherit</option>
              <option value="follow">Follow</option>
              <option value="no">Don't follow</option>
            </select>
          </label>
          {s.redirects && (
            <>
              <NumField label="Max redirects" value={s.redirects.max} onChange={(v) => upd({ redirects: { ...s.redirects!, max: v ?? 10 } })} />
              <label className="check field-check">
                <input type="checkbox" checked={s.redirects.forward_credentials_cross_origin} onChange={(e) => upd({ redirects: { ...s.redirects!, forward_credentials_cross_origin: e.target.checked } })} />
                Forward credentials to other origins
              </label>
            </>
          )}
          <label className="lbl">
            Automatic retries
            <select
              className="field"
              value={s.retries == null ? "inherit" : String(s.retries.max_retries)}
              onChange={(e) => upd({ retries: e.target.value === "inherit" ? null : { max_retries: Number(e.target.value), backoff_ms: s.retries?.backoff_ms ?? 200, only_safe: true } })}
            >
              <option value="inherit">inherit</option>
              {[0, 1, 2, 3, 5].map((n) => (
                <option key={n} value={n}>
                  {n === 0 ? "Off" : `${n}`}
                </option>
              ))}
            </select>
          </label>
        </div>
        {s.redirects?.forward_credentials_cross_origin && <div className="warn-box">Credentials will be sent to whatever origin a redirect points at. Only enable this for origins you control.</div>}
        {(s.retries?.max_retries ?? 0) > 0 && <p className="hint">Retries only happen when the request provably never left this machine, or the method is idempotent. A possibly-processed POST/PATCH is never replayed automatically.</p>}
      </fieldset>
      <fieldset>
        <legend>TLS, proxy and gateway</legend>
        <div className="fields">
          <label className="lbl">
            TLS profile
            <select className="field" value={s.tls_profile_id ?? ""} onChange={(e) => upd({ tls_profile_id: e.target.value || null })}>
              <option value="">inherit (system trust, verification on)</option>
              {profiles.tls.map((p) => (
                <option key={p.id} value={p.id}>
                  {p.name}
                  {p.verify === false ? " — verification OFF" : ""}
                </option>
              ))}
            </select>
          </label>
          <label className="lbl">
            Proxy
            <select
              className="field"
              value={s.proxy_profile_id == null ? "" : s.proxy_profile_id.kind === "none" ? "none" : s.proxy_profile_id.id}
              onChange={(e) => upd({ proxy_profile_id: e.target.value === "" ? null : e.target.value === "none" ? { kind: "none" } : { kind: "profile", id: e.target.value } })}
            >
              <option value="">inherit</option>
              <option value="none">No proxy</option>
              {profiles.proxy.map((p) => (
                <option key={p.id} value={p.id}>
                  {p.name} ({p.kind} {p.address}){udp ? ` — ${udpProxyLabel(p)}` : ""}
                </option>
              ))}
            </select>
          </label>
          <label className="lbl">
            Ferrum gateway profile
            <select className="field" value={s.integration_profile_id ?? ""} onChange={(e) => upd({ integration_profile_id: e.target.value || null })}>
              <option value="">inherit</option>
              {profiles.integrations.map((p) => (
                <option key={p.id} value={p.id}>
                  {p.name} ({p.compatibility_id})
                </option>
              ))}
              {unlistedGateway && <option value={unlistedGateway}>{removedGateway ? "removed profile" : unlistedGateway}</option>}
            </select>
          </label>
        </div>
        {removedGateway && (
          <div className="warn-box row" role="note" aria-label="Removed gateway profile">
            <span className="grow">
              The Ferrum gateway profile this setting names was removed (id <code>{removedGateway}</code>), so it matches no profile. Clear it to inherit.
            </span>
            <button type="button" className="btn small" onClick={() => upd({ integration_profile_id: null })}>
              Clear
            </button>
          </div>
        )}
        {selectedTls?.verify === false && (
          <div className="warn-box">
            <b>Certificate verification is off for requests using “{selectedTls.name}”.</b> Traffic is still encrypted, but the server is not authenticated. This applies only to requests that select this profile.
          </div>
        )}
        {udp && selectedProxy?.kind === "hbone" && (
          <p className="hint" data-testid="udp-proxy-help">
            UDP goes through “{selectedProxy.name}” as an HBONE datagram tunnel: an HTTP/2 CONNECT to the request&apos;s host:port with {selectedProxy.hbone?.marker === "istio_protocol" ? "x-istio-protocol" : "x-ferrum-mesh-protocol"}: udp, then one [u16 length][payload] record per datagram (at most 65,535 bytes). The endpoint relays to the destination without acknowledgement, and ICMP errors reach the endpoint, not Anvil. With dtls:// the DTLS handshake runs inside the tunnel (one record per DTLS record; the request&apos;s TLS profile applies to the DTLS peer). A PROXY protocol envelope is refused through it.
          </p>
        )}
        {udp && selectedProxy && selectedProxy.kind !== "hbone" && (
          <div className="warn-box" role="alert">
            UDP cannot go through “{selectedProxy.name}”: {selectedProxy.kind === "socks5" ? "SOCKS5" : "HTTP CONNECT"} tunnels carry TCP only. Choose an HBONE proxy profile or the MASQUE option on the UDP tab; otherwise the request is refused before anything is sent.
          </div>
        )}
      </fieldset>
      <EarlyDataSettings value={s.early_data} onChange={(early_data) => upd({ early_data })} />
    </div>
  );
}

function NumField(props: { label: string; value?: number | null; onChange: (v: number | null) => void }) {
  return (
    <label className="lbl">
      {props.label}
      <input
        className="field mono num"
        inputMode="numeric"
        value={props.value ?? ""}
        onChange={(e) => {
          const v = e.target.value.trim();
          props.onChange(v === "" ? null : Number.isNaN(Number(v)) ? null : Number(v));
        }}
      />
    </label>
  );
}

// ------------------------------------------------------ effective request

export function EffectivePanel({ req, workspaceId, environmentId }: { req: RequestDefinition; workspaceId: string; environmentId: string | null }) {
  const debounced = useDebounced(req, 300);
  const [eff, setEff] = useState<EffectiveRequest | null>(null);
  const [err, setErr] = useState<string | null>(null);
  useEffect(() => {
    let alive = true;
    api
      .effective({ workspace_id: workspaceId, request_id: debounced.id, spec: debounced.spec, environment_id: environmentId, send_anyway: false })
      .then((r) => {
        if (!alive) return;
        setEff(r);
        setErr(null);
      })
      .catch((e) => alive && setErr(String((e as Error).message)));
    return () => {
      alive = false;
    };
  }, [debounced, workspaceId, environmentId]);
  if (err) return <div className="bad-box">This request cannot be prepared yet: {err}</div>;
  if (!eff) return <div className="faint">Resolving…</div>;
  return (
    <div className="col effective">
      <p className="hint">Exactly what Send will put on the wire, after variables, inheritance and auth. Secret values are redacted here; per-send values (signatures, nonces, JWT timestamps) change on every send.</p>
      <pre className="code">
        {eff.method} {eff.url}
      </pre>
      <table className="grid">
        <tbody>
          <tr><td className="k">Destination</td><td className="v">{eff.destination}</td></tr>
          <tr><td className="k">Host / :authority</td><td className="v">{eff.authority}</td></tr>
          <tr><td className="k">Auth</td><td className="v">{eff.auth}{eff.auth_varies_per_send ? " (computed per send)" : ""}</td></tr>
          <tr>
            <td className="k">TLS</td>
            <td className="v">
              {eff.tls_profile ?? "system trust"} · {eff.tls_verification ? "verification on" : <b className="warn-text">verification OFF</b>}
            </td>
          </tr>
          <tr><td className="k">Proxy</td><td className="v">{eff.proxy ?? "none"}</td></tr>
          <tr><td className="k">Ferrum trust</td><td className="v">{eff.ferrum_trust ?? "not a declared Ferrum gateway (markers are unverified)"}</td></tr>
          <tr><td className="k">HTTP version</td><td className="v">{humanize(eff.settings.http_version)}</td></tr>
          <tr>
            <td className="k">0-RTT early data</td>
            <td className="v">
              {eff.settings.early_data?.enabled
                ? `on — GET, HEAD, OPTIONS${(eff.settings.early_data.extra_methods ?? []).length ? `, ${(eff.settings.early_data.extra_methods ?? []).join(", ")}` : ""} (replayable)`
                : "off"}
            </td>
          </tr>
          <tr><td className="k">Body</td><td className="v">{fmtBytes(eff.body_bytes)} {eff.content_type ? `· ${eff.content_type}` : ""}</td></tr>
        </tbody>
      </table>
      {eff.lint_warning && <div className="warn-box">{eff.lint_warning}</div>}
      <h4 className="section-title">Headers</h4>
      <table className="grid wire">
        <tbody>
          {eff.headers.map((h, i) => (
            <tr key={i}>
              <td className="k">{h.name}</td>
              <td className="v">{h.value}</td>
            </tr>
          ))}
        </tbody>
      </table>
      {eff.inferred.length > 0 && (
        <>
          <h4 className="section-title">Added by Anvil</h4>
          <ul className="plain-list">
            {eff.inferred.map((x, i) => (
              <li key={i} className="muted">
                {x}
              </li>
            ))}
          </ul>
        </>
      )}
      {eff.variables_used.length > 0 && (
        <>
          <h4 className="section-title">Variables</h4>
          <table className="grid wire">
            <tbody>
              {eff.variables_used.map(([k, src], i) => (
                <tr key={i}>
                  <td className="k">{`{{${k}}}`}</td>
                  <td className="v">{src}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </>
      )}
      {eff.body_preview && (
        <>
          <h4 className="section-title">Body preview</h4>
          <pre className="code">{eff.body_preview}</pre>
        </>
      )}
      <details>
        <summary>Settings sources</summary>
        <table className="grid wire compact">
          <tbody>
            {eff.settings.sources.map((s, i) => (
              <tr key={i}>
                <td className="k">{s.field}</td>
                <td className="v">{s.layer}</td>
              </tr>
            ))}
          </tbody>
        </table>
      </details>
    </div>
  );
}

export function newSpec(): RequestSpec {
  return { protocol: "http", method: "GET", url: "", params: [], headers: [], body: { type: "none" }, auth: { type: "inherit" }, assertions: [], extractions: [] };
}

export type { KeyValue };
