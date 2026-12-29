// Typed wrappers around the Rust IPC commands. The webview never performs
// network I/O or handles vault keys; it only renders redacted results.
import { invoke } from "@tauri-apps/api/core";
import { listen, type UnlistenFn } from "@tauri-apps/api/event";
import type {
  ApiStandards,
  AppSettings,
  DriftReport,
  LintReport,
  Revision,
  RuleInfo,
  RulesetSummary,
  StoredRulesetSummary,
  AttachmentRef,
  Dataset,
  LoadCounts,
  LatencySummary,
  LoadPlan,
  LoadReport,
  LoadUnitKind,
  ProtocolLoadMetrics,
  Protocol,
  RequestCounts,
  UnitSemantics,
  RunCompletion,
  RunEvent,
  RunReport,
  Scenario,
  SessionCommand,
  StreamMessage,
  TimeBucket,
  DiagnosticFinding,
  Environment,
  ExecutionEvent,
  ExecutionRecord,
  Folder,
  HeaderEntry,
  IntegrationProfile,
  ProtectionMode,
  ProxyProfile,
  RequestDefinition,
  RequestSpec,
  SecretRef,
  SettingsOverrides,
  TlsProfile,
  Workspace,
  EffectiveSettings,
  JwtSvidSummary,
  WorkloadApiCall,
  WorkloadEndpointSource,
} from "./generated/contracts";

export type {
  RunEvent,
  RunReport,
  Scenario,
  SessionCommand,
  StreamMessage,
  AppSettings,
  AttachmentRef,
  Dataset,
  LoadPlan,
  LoadReport,
  LoadUnitKind,
  ProtocolLoadMetrics,
  UnitSemantics,
  DiagnosticFinding,
  Environment,
  ExecutionEvent,
  ExecutionRecord,
  Folder,
  HeaderEntry,
  IntegrationProfile,
  ProxyProfile,
  RequestDefinition,
  RequestSpec,
  SecretRef,
  SettingsOverrides,
  TlsProfile,
  Workspace,
};

export interface Status {
  state: "no_profile" | "locked" | "unlocked";
  profile?: string;
  protection?: ProtectionMode;
  version: string;
}
export interface KeychainEntryName {
  service: string;
  account: string;
}
export interface ProfileSummary {
  profile_id: string;
  display_name: string;
  protection: ProtectionMode;
  dir: string;
  created_at: string;
  /** OS keychain entry left behind by converting to a passphrase; it no longer opens the profile and its removal is retried at each unlock. */
  leftover_keychain_entry?: KeychainEntryName | null;
}
export interface TreeNode {
  id: string;
  kind: "folder" | "request";
  name: string;
  method?: string | null;
  /** Wire protocol of a request (absent for folders and older backends). */
  protocol?: Protocol | null;
  url?: string | null;
  favorite: boolean;
  children: TreeNode[];
}
export interface BodyView {
  text?: string | null;
  pretty?: string | null;
  hex?: string | null;
  is_binary: boolean;
  decoded: boolean;
  shown_bytes: number;
  captured_bytes: number;
}
export interface ExecutionView {
  record: ExecutionRecord;
  body: BodyView;
}
export interface SessionEnded {
  execution_id: string;
  attempt_id: string;
  view?: ExecutionView | null;
  error?: string | null;
}
/** Interactive packets always carry their admitted attempt; manual sends omit it. */
export type NativeExecutionEvent = ExecutionEvent & { attempt_id?: string };
/**
 * A batch of an interactive session's messages. The backend sends the next one only after this one is
 * confirmed ({@link api.sessionMessagesShown}); meanwhile it keeps the newest and counts the rest.
 */
export interface SessionMessages {
  execution_id: string;
  attempt_id: string;
  batch: number;
  messages: StreamMessage[];
  /** Messages between the previous batch and this one that were left out. */
  left_out: number;
}
export interface HistoryItem {
  id: string;
  /** Unix epoch milliseconds. */
  started_at: number;
  method: string;
  url: string;
  summary: string;
  status?: number | null;
  /** The transport failed or ended early, or the application reported a failure. */
  failed: boolean;
  request_id?: string | null;
}
export interface EffectiveRequest {
  method: string;
  url: string;
  destination: string;
  /** The Host (HTTP/1.1) or :authority (HTTP/2, HTTP/3) sent, which request signatures cover. */
  authority: string;
  headers: HeaderEntry[];
  body_bytes: number;
  body_preview: string;
  content_type?: string | null;
  auth: string;
  auth_varies_per_send: boolean;
  tls_profile?: string | null;
  tls_verification: boolean;
  proxy?: string | null;
  ferrum_trust?: string | null;
  settings: EffectiveSettings;
  variables_used: [string, string][];
  inferred: string[];
  lint_warning?: string | null;
  omitted_secrets: number;
}
export interface LintIssue {
  line: number;
  column: number;
  message: string;
}
export type LintResult =
  | { status: "valid" }
  | { status: "invalid"; issues: LintIssue[] }
  | { status: "skipped"; reason: string }
  /** Not parsed: the body is over the pre-parse XML limits. Sending treats it as a lint error. */
  | { status: "refused"; reason: string };
export interface SystemInfo {
  version: string;
  engine: string;
  catalog: string;
  system_roots: number;
  data_dir: string;
  platform: string;
  /** Optional: an older backend sends none (read as a standalone build). */
  distribution?: Distribution;
}
/** Who installs updates for an installation that does not update itself. */
export type UpdateManager = "microsoft-store" | "homebrew" | "windows-package";
export interface Distribution {
  /** The channel the build was compiled for. */
  channel: "standalone" | "microsoft-store" | "homebrew";
  /** `null`: the in-app updater installs updates. */
  updates_managed_by: UpdateManager | null;
  /** Runs with a Windows (MSIX) package identity. */
  packaged: boolean;
}
export interface ExportPreview {
  manifest: {
    mode: string;
    counts: Record<string, number>;
    excluded: string[];
    placeholders: { pointer: string; placeholder: string }[];
    device_bindings: string[];
    content_warnings: { pointer: string; reason: string }[];
  };
  secrets_included: number;
  literals_moved: number;
  /**
   * Each local file path the bundle carries: linked files with the request or dataset that names them
   * (`request 'Upload': /path/to/file`), then JWT-SVID token files with the workspace, folder or request
   * that names them (`request 'Orders' token file: /run/spire/jwt.token`), then paths only a saved request
   * revision names (`saved revision of request 'Upload': /path/to/file`). A full-backup preview leaves it out.
   */
  linked_files?: string[];
  /** The same paths, each apart from what names it (`owner` is `request 'Upload'` and the like). */
  local_files?: { owner: string; path: string }[];
}
export interface ImportReport {
  plan: {
    policy: string;
    to_create: number;
    to_replace: number;
    skipped_existing: number;
    conflicts: string[];
    foreign_secrets: string[];
    /** Objects stored here in another workspace under the same id; Replace refuses the bundle while any is listed. */
    foreign_objects: string[];
    /** Workspaces stored here that the bundle or full backup writes into (Merge/Replace); applying needs each one approved. */
    existing_workspaces: { id: string; name: string }[];
  };
  warnings: string[];
  secrets_restored: boolean;
  missing_secrets: string[];
  /** Linked local files the bundle names (`request 'Upload': /path`); each needs choosing on this device. */
  linked_files: string[];
  checkpoint?: string | null;
  workspaces: string[];
  workspace_ids: string[];
  /** A full backup (restored) rather than a bundle. */
  full_backup: boolean;
  api_standards_count: number;
  /** SHA-256 of the file as read; applying passes it back so the approval holds only for the previewed file. */
  bundle_sha256: string;
}
export interface JwtInspection {
  header: unknown;
  claims: unknown;
  time_status: "valid" | "expired" | "not_yet_valid" | "no_expiry";
  signature_verified: boolean;
  notes: string[];
}

/** What a SPIFFE Workload API endpoint issues to this process (public data only). */
export interface WorkloadProbe {
  endpoint: string;
  endpoint_source?: WorkloadEndpointSource;
  endpoint_error?: string;
  calls: WorkloadApiCall[];
  x509_svids: { spiffe_id: string; not_after: string; chain_length: number; bundle_certificates: number; hint?: string }[];
  federated_trust_domains: string[];
  jwt_bundles: { trust_domain: string; key_ids: string[] }[];
  jwt_svid?: JwtSvidSummary;
}

/** The user declined (or closed) a confirmation the backend asked in a native dialog. */
export const NOT_CONFIRMED = "NOT_CONFIRMED";

export class ApiError extends Error {
  readonly locked: boolean;
  /** Nothing was changed or sent: the user did not confirm it in the backend's native dialog. */
  readonly notConfirmed: boolean;
  constructor(message: string) {
    super(message === NOT_CONFIRMED ? "Not done: it was not confirmed in the system dialog." : message);
    this.locked = message === "LOCKED" || message === "NO_PROFILE";
    this.notConfirmed = message === NOT_CONFIRMED;
  }
}

// ----------------------------------------------------------- native file dialogs
// The backend shows the open/save dialog itself and keeps the chosen path; the
// webview only gets an opaque grant for one purpose, which the file commands
// accept instead of a path.
export type FilePurpose =
  | "bundle_import"
  | "attachment"
  | "pkcs12_file"
  | "spec_source"
  | "dataset"
  | "ruleset"
  | "bundle_export"
  | "load_report_export"
  | "run_report_export"
  | "lint_report_export"
  | "spec_revision_export"
  | "jmeter_export"
  | "jmeter_secrets_export"
  | "jtl_import"
  | "jwt_svid_file"
  | "linked_file"
  | "linked_file_relocate";
export interface FileGrant {
  token: string;
  /** The chosen file's name without its folder, for display. */
  file_name: string;
  /** Only for `jwt_svid_file`, `linked_file` and `linked_file_relocate`: the path the backend bound in the vault. */
  path?: string;
}
/** A JWT-SVID token file bound on this device through the native dialog. */
export interface TokenFileBinding {
  id: string;
  /** Absolute path of the chosen file, as chosen (links not resolved). */
  path: string;
  bound_at: string;
}
/** The saved request or dataset a linked local file is chosen for. */
export type LinkedFileReferrer = { kind: "request"; id: string } | { kind: "dataset"; id: string };
/**
 * Whether a linked local file a saved request or dataset names can be used on this device:
 * chosen here for it and still a regular file at that path (`bound`), not chosen here
 * (`unbound`, refused), or chosen but moved, deleted or replaced since (`invalid`). `bound`
 * does not check the size limit, which depends on what reads the file and is checked then.
 */
export type LinkedFileState = "bound" | "unbound" | "invalid";
export interface LinkedFileStatus {
  /** The path the request or dataset names. */
  path: string;
  state: LinkedFileState;
  /** Why a bound file cannot be used (only for `invalid`). */
  problem?: string;
}
export interface FileDialogOptions {
  /** Suggested name for a save dialog. */
  file_name?: string;
  filters?: { name: string; extensions: string[] }[];
  /** Let the open dialog select several files (read purposes only). */
  multiple?: boolean;
}

async function call<T>(cmd: string, args?: Record<string, unknown>): Promise<T> {
  try {
    return await invoke<T>(cmd, args);
  } catch (e) {
    const msg = typeof e === "string" ? e : e instanceof Error ? e.message : JSON.stringify(e);
    if (msg === "LOCKED") window.dispatchEvent(new CustomEvent("anvil-locked"));
    throw new ApiError(msg);
  }
}

export interface SendInput {
  workspace_id: string;
  request_id?: string | null;
  spec?: RequestSpec | null;
  environment_id?: string | null;
  send_anyway: boolean;
}

// ------------------------------------------------------------------ load
export interface LoadPreflight {
  destinations: string[];
  workload: string;
  max_duration_secs: number;
  peak_target: number;
  dataset_rows?: number | null;
  trusted: boolean;
  warnings: string[];
  /** The unit every count in the report is per (LOAD-013). */
  unit: LoadUnitKind;
  unit_label: string;
  semantics: UnitSemantics;
}
/** Why a plan cannot be load tested; raised before any traffic (LOAD-013). */
export interface LoadRefusal {
  code:
    | "mixed_unit_kinds"
    | "mixed_tunnels"
    | "grpc_reflection"
    | "grpc_unsupported_combination"
    | "masque_through_proxy"
    | "sse_reconnect"
    | "hbone_persistent"
    | "early_data"
    | "incomplete_request";
  request_id?: string | null;
  message: string;
}
/** What MCP "discover tools" saved: one request per listed tool, beside the MCP request that listed them. */
export interface McpDiscovered {
  created: RequestDefinition[];
  /** Tools not saved, and why (the first few). */
  skipped: string[];
  /** Every tool not saved. */
  skipped_total: number;
  /** What was changed from a listed schema (the first few). */
  notes: string[];
  notes_total: number;
  /** The tools/list pages read (every page the server listed, following nextCursor, within the bounds). */
  pages: number;
  /** Why pages the server listed were left unread; null when every page was read. */
  stopped: string | null;
  /** Why a later page's execution could not be recorded in history; null when none failed. */
  history_warning?: string | null;
  /** The execution that listed the first page (in history). */
  execution_id: string;
}
/** What an edited plan would measure, or its typed refusal. Nothing is sent. */
export interface LoadPlanCheck {
  unit?: LoadUnitKind | null;
  unit_label?: string | null;
  semantics?: UnitSemantics | null;
  refusal?: LoadRefusal | null;
  /** [request id, protocol] in plan order. */
  protocols: [string, Protocol][];
}
/** The last storage cleanup of the open profile (`anvil_app::cleanup::StorageCleanupRecord`). */
export interface StorageCleanupRecord {
  ran_at: string;
  result: {
    /** Revisions removed because their request no longer exists. */
    orphaned_revisions: number;
    /** Stored files released. */
    released_attachments: number;
    /** Stored objects that do not decode: while one is left, no stored file is released. */
    undecodable: { kind: string; id: string }[];
  };
}
/** What one storage cleanup pass did (`anvil_app::cleanup::StorageCleanup`). */
export type StorageCleanup = StorageCleanupRecord["result"];
/** A stored revision whose own sealed payload does not decode (`anvil_app::cleanup::UndecodableRevision`). */
export interface UndecodableRevision {
  id: string;
  /** When its row was last written, in milliseconds since the Unix epoch. */
  updated_at: number;
  /**
   * `damaged`: it does not decrypt, so nothing can read it, and it can be removed.
   * `unknown_format`: it decrypts but this version cannot read it (a newer Anvil may have written it), so it is kept.
   */
  cause: "damaged" | "unknown_format";
}
/** What removing damaged revisions did (`anvil_app::cleanup::RemovedRevisions`). */
export interface RemovedRevisions {
  removed: string[];
  /** The file name of the one checkpoint taken first, which keeps them. */
  checkpoint: string;
}
/** A saved collection-run report as the Reports list shows it; `runReport` reads the whole report. */
export type RunReportSummary = Pick<RunReport, "run_id" | "name" | "started_at" | "completion" | "totals">;
export interface LoadReportSummary {
  run_id: string;
  plan_id: string;
  plan_name: string;
  started_at: string;
  completion: RunCompletion;
  partial: boolean;
  achieved_rate_per_sec: number;
  started: number;
  failures: number;
  /** p95 of successful units; null when none succeeded. */
  p95_us: number | null;
  unit: LoadUnitKind;
}
export interface LoadProgress {
  run_id: string;
  elapsed_secs: number;
  phase: "warmup" | "measuring" | "draining";
  in_flight: number;
  snapshot: {
    counts: LoadCounts;
    /** Unit ledger: one entry per request / call / stream / session / exchange. */
    requests: RequestCounts;
    /** Protocol denominators of the plan's unit kind. */
    protocol?: ProtocolLoadMetrics | null;
    achieved_rate_per_sec: number;
    offered_rate_per_sec?: number | null;
    latency_success: LatencySummary;
    latency_failure: LatencySummary;
    status_distribution: [number, number][];
    failure_categories: { category: string; count: number; examples: string[] }[];
    measured_duration_secs: number;
  };
  timeline_from: number;
  timeline_delta: TimeBucket[];
}
export interface LoadComparison {
  run_a: string;
  run_b: string;
  compatible: boolean;
  differences: { aspect: string; a: string; b: string; impact: string; explanation: string }[];
  summary: string;
}
/** Why a plan cannot be exported to JMeter (one of every reason found). */
export interface JmeterRefusal {
  request: string | null;
  /** Stable code, e.g. `strict_tls`, `unsupported_protocol`. */
  code: string;
  message: string;
}
export interface JmeterExportReport {
  plan_id: string;
  plan_name: string;
  jmeter_version: string;
  adapter_version: string;
  mapping: { anvil: string; jmeter: string }[];
  /** Behaviour JMeter does not reproduce exactly. */
  differences: string[];
  /** Properties the test plan reads (`anvil.secret.*`); never their values. */
  secret_properties: { name: string; purpose: string }[];
  /** Non-secret `-J` properties for the run command. */
  jmeter_properties: [string, string][];
  dataset: { file: string; rows: number; columns: string[]; source_sha256: string; csv_sha256: string; sensitive_columns: string[] } | null;
  thread_groups: number;
  expected_samples: number | null;
  secrets_written: boolean;
}
export interface JmxExportOutcome {
  report: JmeterExportReport | null;
  refused: JmeterRefusal[];
  /** Files written: the test plan, its dataset, the secrets file. */
  written: string[];
}

// ----------------------------------------------------------- spec import
export type SpecInput = { kind: "file"; grant: string } | { kind: "text"; text: string; name: string };
export interface ImportOptions {
  mode: "blank" | "sample";
  seed: number;
  group_by: "tags" | "paths";
  include_optional: boolean;
  server_index: number;
  include_credentials: boolean;
  max_operations: number;
  max_bytes: number;
  max_ref_depth: number;
  max_nodes: number;
  max_ref_expansions: number;
  max_sample_nodes: number;
}
export const DEFAULT_IMPORT_OPTIONS: ImportOptions = {
  mode: "sample",
  seed: 0,
  group_by: "tags",
  include_optional: false,
  server_index: 0,
  include_credentials: false,
  max_operations: 5000,
  max_bytes: 32 * 1024 * 1024,
  max_ref_depth: 32,
  max_nodes: 2_000_000,
  max_ref_expansions: 250_000,
  max_sample_nodes: 20_000,
};
export interface SpecFinding {
  code: string;
  pointer: string;
  message: string;
}
export interface SpecImportReport {
  warnings: SpecFinding[];
  unsupported: SpecFinding[];
  external_refs: { reference: string; kind: string; pointers: string[]; requires_approval: boolean }[];
  scripts: { pointer: string; owner: string; event: string; language: string; bytes: number; lines: number }[];
  inactive_settings: { pointer: string; setting: string; value: string; reason: string }[];
  redactions: { pointer: string; field: string; placeholder: string }[];
  required_variables: { name: string; secret: boolean; reason: string; pointers: string[] }[];
  counts: { operations_found: number; requests: number; folders: number; environments: number; skipped_operations: number; warnings: number };
}
/** Native byte/plan digests, scoped to the desktop's admitted review context. */
export interface SpecApproval {
  binding: { source_sha256: string; plan_sha256: string };
  scope: string;
}
export interface SpecPreview {
  binding: SpecApproval["binding"];
  approval: SpecApproval;
  detected: { kind: string; dialect: string; syntax: string; declared_version?: string | null; note?: string | null };
  title?: string | null;
  report: SpecImportReport;
  folders: number;
  requests: number;
  environments: number;
  sample: string[];
}
export interface SpecImported {
  workspace_id: string;
  root_folder_id?: string | null;
  import_id: string;
  requests: number;
  report: SpecImportReport;
}
export type SpecTarget = { kind: "new_workspace" } | { kind: "workspace"; workspace_id: string };
/** Provenance of a spec import (`anvil_app::specs::SpecSourceRecord`). */
export interface SpecSourceRecord {
  source: {
    import_id: string;
    kind: string;
    dialect: string;
    declared_version?: string | null;
    title?: string | null;
    sha256: string;
    size_bytes: number;
    imported_at: string;
  };
  workspace_id: string;
  root_folder_id?: string | null;
  original_sha256: string;
  file_name: string;
  previous_import_ids?: string[];
}

// ----------------------------------------------------------- spec reimport
/** A request changed upstream (`anvil_import::ReimportChange`). */
export interface ReimportChange {
  /** The stored request the change applies to. */
  existing_id: string;
  operation_key: string;
  user_edited: boolean;
  /** Spec fields that differ (`url`, `headers`, …), then `name`, `description`, `tags`. */
  changed_fields: string[];
  /** What changed upstream, so what applying writes: `spec`, `name`, `description`, `tags`. */
  upstream_fields?: string[];
  /** The parts of `upstream_fields` the user edited too (what makes it a conflict). */
  conflicting_fields?: string[];
  /** The freshly generated request. */
  fresh: RequestDefinition;
}
/** A request whose operation is gone from the source (`anvil_import::ReimportRemoval`). */
export interface ReimportRemoval {
  existing_id: string;
  operation_key: string;
  user_edited: boolean;
}
/** A unit of imported configuration that differs (`anvil_import::ScopeChange`). */
export interface ScopeChange {
  /** `description`, `auth`, `variables/<name>`, `environments/<id>`, `folders/<id>/…`. */
  key: string;
  /** What the unit is, for a preview (`environment "Production": variable baseUrl`). */
  label: string;
  user_edited: boolean;
  whole_environment?: boolean;
}
/** What reimporting a newer version of a source would do (`anvil_import::ReimportPlan`). */
export interface ReimportPlan {
  import_id: string;
  added: RequestDefinition[];
  added_folders: Folder[];
  /** Changed upstream, not edited here: applied. */
  updated: ReimportChange[];
  /** Changed upstream and edited here: kept unless their id is in `overwrite`. */
  conflicts: ReimportChange[];
  preserved_edits: string[];
  unchanged: string[];
  /** Gone from the source: kept unless their id is in `delete`. */
  removed: ReimportRemoval[];
  unlinked: string[];
  scope_updated: ScopeChange[];
  /** Kept unless their key is in `overwrite_scope`. */
  scope_conflicts: ScopeChange[];
  scope_preserved_edits: string[];
  /** Kept unless their key is in `delete_scope`. */
  scope_removed: ScopeChange[];
}
/** The user's choices for a reimport (`anvil_import::ReimportApproval`). */
export interface ReimportDecisions {
  overwrite: string[];
  delete: string[];
  overwrite_scope: string[];
  delete_scope: string[];
}
/** A reimport plan bound to the exact source and stored baseline it was computed from. */
export interface ReviewedReimport {
  plan: ReimportPlan;
  approval: SpecApproval;
}

// ----------------------------------------------------------- API standards
export type { ApiStandards, LintReport, RuleInfo, RulesetSummary, StoredRulesetSummary };
/** The layered rules in effect (`anvil_app::standards::StandardsView`). */
export interface StandardsView {
  include_recommended: boolean;
  rulesets: StoredRulesetSummary[];
  sources: RulesetSummary[];
  rules: RuleInfo[];
  /** Rules a later ruleset turned off. */
  disabled: string[];
  /** Why the stored rulesets do not load; they can still be disabled or removed. */
  error?: string | null;
}
export type { DriftReport, Revision };
/** One send checked against the description of the import its request belongs to. */
export interface ExecutionDrift {
  import_id: string;
  file_name: string;
  title?: string | null;
  report: DriftReport;
}
/** What reimporting a revised description would do to the collection. */
export interface DriftPlan {
  revision: Revision;
  /** Names of the requests new operations become. */
  added: string[];
  updated: number;
  conflicts: number;
  removed: number;
  unchanged: number;
}
/** What to lint: an import's stored original, or a spec file chosen in the native dialog. */
export type LintTarget = { kind: "import"; import_id: string } | { kind: "spec"; input: SpecInput };

// ------------------------------------------------------------- runner/oauth
export type RunTarget = { kind: "scenario"; scenario_id: string } | { kind: "folder"; workspace_id: string; folder_id: string | null };
export interface RunInput {
  environment_id?: string | null;
  iterations?: number | null;
  stop_on_failure?: boolean | null;
  allow_untrusted?: boolean;
}
export interface TokenSummary {
  token_type: string;
  expires_at?: string | null;
  refresh_token_available: boolean;
}
export interface ApiAuthorization {
  profile_scope: string;
  grant: string;
  authorization_endpoint: string;
  token_endpoint: string;
  client_id: string;
  scope: string;
  token: TokenSummary;
}
export type FlowEvent =
  | { type: "listener_ready"; redirect_uri: string }
  | { type: "browser_opened"; authorization_url: string }
  | { type: "browser_open_failed"; authorization_url: string; error: string }
  | { type: "callback_ignored"; reason: string }
  | { type: "callback_accepted" }
  | { type: "exchanging_code" }
  | { type: "verifying_identity" }
  | { type: "completed" }
  | { type: "failed"; kind: string; message: string };
export interface ProviderInfo {
  id: string;
  display_name: string;
  availability: { status: "available" } | { status: "unavailable"; reason: string };
  native_flow: string;
  owner_actions: string[];
  needs_broker: boolean;
  test_only: boolean;
}

export interface AvailableUpdate {
  version: string;
  name: string;
  /** Plain text. */
  notes: string;
  published_at?: string | null;
  url: string;
}
export interface PackageManager {
  /** As shown: "Homebrew". */
  name: string;
  /** The command that upgrades Anvil. */
  upgrade_command: string;
}
export interface UpdateCheck {
  current: string;
  /** The latest published release when it is newer than this build. */
  update?: AvailableUpdate | null;
  /**
   * `release_page`: this build cannot verify an update, so the user downloads it.
   * `package_manager`: a package manager (`package_manager`) installed this build and upgrades it; nothing installs in the app.
   * `managed`: Windows updates this installation (`managed_by`: the Microsoft Store or the package it was installed from); nothing is checked on GitHub.
   */
  install: "in_app" | "release_page" | "package_manager" | "managed";
  /** The package manager that upgrades this build, with `install: "package_manager"`. */
  package_manager?: PackageManager | null;
  /** Installing closes Anvil (the Windows installer replaces the running app). */
  install_quits: boolean;
  /** Who updates this installation, with `install: "managed"`. */
  managed_by?: UpdateManager | null;
}

export const api = {
  status: () => call<Status>("app_status"),
  /** The first usable screen is shown (logged once as the ui_ready startup milestone). Never fails. */
  uiReady: () => call<null>("app_ui_ready").catch(() => null),
  systemInfo: () => call<SystemInfo>("system_info"),
  /** The launch check: `null` unless the setting is on; once per launch, later calls repeat its result. */
  updateCheckOnLaunch: () => call<UpdateCheck | null>("update_check_on_launch"),
  updateCheck: () => call<UpdateCheck>("update_check"),
  updateInstall: (version: string) => call<void>("update_install", { version }),
  updateRestart: () => call<void>("update_restart"),
  updateOpenReleasePage: (version: string) => call<void>("update_open_release_page", { version }),
  /** Microsoft Store build only: open the Store's downloads and updates page. */
  updateOpenStore: () => call<void>("update_open_store"),
  profiles: () => call<ProfileSummary[]>("profiles_list"),
  createProfile: (name: string, passphrase: string | null, keychain: boolean) =>
    call<{ profile_id: string; recovery_key?: string | null }>("profile_create", { name, passphrase, keychain }),
  unlock: (profileId: string, passphrase: string | null, recoveryKey: string | null) =>
    call<void>("profile_unlock", { profileId, passphrase, recoveryKey }),
  lock: () => call<void>("app_lock"),
  changePassphrase: (newPassphrase: string) => call<void>("profile_change_passphrase", { newPassphrase }),
  convertToPassphrase: (newPassphrase: string) =>
    call<{ keychain_entry_removed: boolean }>("profile_convert_to_passphrase", { newPassphrase }),
  touch: () => call<void>("touch"),

  workspaces: () => call<Workspace[]>("workspaces_list"),
  createWorkspace: (name: string) => call<Workspace>("workspace_create", { name }),
  saveWorkspace: (workspace: Workspace) => call<Workspace>("workspace_save", { workspace }),
  deleteWorkspace: (workspaceId: string) => call<void>("workspace_delete", { workspaceId }),
  /** Whether a bundle import or backup restore sealed the workspace from this device's workload identity (JWT-SVID or X.509-SVID). */
  deviceIdentitySealed: (workspaceId: string) => call<boolean>("workspace_device_identity_sealed", { workspaceId }),
  /** Let the workspace's requests use this device's workload identity again (an explicit user choice). */
  allowDeviceIdentity: (workspaceId: string) => call<boolean>("workspace_allow_device_identity", { workspaceId }),
  tree: (workspaceId: string) => call<TreeNode[]>("tree_get", { workspaceId }),
  createFolder: (workspaceId: string, parentId: string | null, name: string) => call<Folder>("folder_create", { workspaceId, parentId, name }),
  getFolder: (folderId: string) => call<Folder>("folder_get", { folderId }),
  saveFolder: (folder: Folder) => call<Folder>("folder_save", { folder }),
  /** Let an imported collection's root folder also resolve the workspace's scope (an explicit user choice). */
  setFolderWorkspaceScope: (folderId: string, allow: boolean) => call<Folder>("folder_set_workspace_scope", { folderId, allow }),
  moveFolder: (folderId: string, parentId: string | null, sortKey: number) => call<Folder>("folder_move", { folderId, parentId, sortKey }),
  deleteFolder: (folderId: string) => call<void>("folder_delete", { folderId }),
  createRequest: (workspaceId: string, folderId: string | null, name: string, spec?: RequestSpec) =>
    call<RequestDefinition>("request_create", { workspaceId, folderId, name, spec }),
  getRequest: (requestId: string) => call<RequestDefinition>("request_get", { requestId }),
  saveRequest: (request: RequestDefinition) => call<RequestDefinition>("request_save", { request }),
  moveRequest: (requestId: string, folderId: string | null, sortKey: number) => call<RequestDefinition>("request_move", { requestId, folderId, sortKey }),
  duplicateRequest: (requestId: string) => call<RequestDefinition>("request_duplicate", { requestId }),
  deleteRequest: (requestId: string) => call<void>("request_delete", { requestId }),

  environments: (workspaceId: string) => call<Environment[]>("environments_list", { workspaceId }),
  saveEnvironment: (environment: Environment) => call<Environment>("environment_save", { environment }),
  deleteEnvironment: (environmentId: string) => call<void>("environment_delete", { environmentId }),
  /** A secret always belongs to a workspace: only that workspace's requests resolve it. */
  createSecret: (workspaceId: string, label: string, value: string) => call<SecretRef>("secret_create", { workspaceId, label, value }),
  generateDpopKey: (workspaceId: string, label: string) => call<{ secret: SecretRef; jkt: string }>("dpop_generate_key", { workspaceId, label }),

  tlsProfiles: (workspaceId: string) => call<TlsProfile[]>("tls_profiles_list", { workspaceId }),
  saveTlsProfile: (profile: TlsProfile) => call<TlsProfile>("tls_profile_save", { profile }),
  proxyProfiles: (workspaceId: string) => call<ProxyProfile[]>("proxy_profiles_list", { workspaceId }),
  saveProxyProfile: (profile: ProxyProfile) => call<ProxyProfile>("proxy_profile_save", { profile }),
  integrations: (workspaceId: string) => call<IntegrationProfile[]>("integrations_list", { workspaceId }),
  saveIntegration: (profile: IntegrationProfile) => call<IntegrationProfile>("integration_save", { profile }),
  deleteIntegration: (profileId: string) => call<void>("integration_delete", { profileId }),
  /** Opens the saved profile's console link in the system browser (http(s) only, checked by the backend). */
  openIntegrationConsole: (profileId: string) => call<void>("integration_open_console", { profileId }),
  settings: () => call<AppSettings>("settings_get"),
  /** `keepSizeCap`: the stored history size cap stays as it is, whatever `settings` says. */
  saveSettings: (settings: AppSettings, keepSizeCap: boolean) => call<void>("settings_save", { settings, keepSizeCap }),
  /** The last storage cleanup (at most once a day when the profile opens); null before the first. */
  storageCleanupLast: () => call<StorageCleanupRecord | null>("storage_cleanup_last"),
  /** Run a storage cleanup pass now and keep it as the last one. */
  storageCleanupNow: () => call<StorageCleanup>("storage_cleanup_now"),
  /** Stored revisions that do not decode: each keeps every stored file until it is removed. */
  undecodableRevisions: () => call<UndecodableRevision[]>("storage_undecodable_revisions"),
  /**
   * Remove damaged stored revisions once the user confirms it in the backend's native dialog
   * (NOT_CONFIRMED otherwise); one checkpoint of the profile keeps them (its file name is returned).
   */
  removeDamagedRevisions: (revisionIds: string[]) => call<RemovedRevisions>("storage_revisions_remove", { revisionIds }),

  effective: (input: SendInput) => call<EffectiveRequest>("effective_request", { input }),
  send: (input: SendInput, executionId: string) => call<ExecutionView>("send_request", { input, executionId }),
  cancel: (executionId: string) => call<boolean>("cancel_execution", { executionId }),
  /** MCP: list the tools of a saved MCP request's endpoint and save a request per tool beside it (cancel with `cancel(executionId)`). */
  mcpDiscoverTools: (input: { workspace_id: string; request_id: string; environment_id: string | null }, executionId: string) =>
    call<McpDiscovered>("mcp_discover_tools", { input, executionId }),
  history: (workspaceId: string, requestId: string | null, limit = 100) => call<HistoryItem[]>("history_list", { workspaceId, requestId, limit }),
  historyGet: (historyId: string) => call<ExecutionView>("history_get", { historyId }),
  historyClear: (workspaceId: string | null) => call<void>("history_clear", { workspaceId }),
  lint: (kind: string, text: string) => call<LintResult>("lint_body", { kind, text }),
  jwtInspect: (token: string) => call<JwtInspection>("jwt_inspect", { token }),
  workloadProbe: (endpoint: string, audience: string | null) => call<WorkloadProbe>("workload_probe", { endpoint, audience }),

  exportPreview: (workspaceId: string | null, exportMode: string, includeStandards = false) =>
    call<ExportPreview>("export_preview", { workspaceId, exportMode, includeStandards }),
  /** Native open/save dialog for `purpose`; empty when the user cancels. */
  chooseFiles: (purpose: FilePurpose, options: FileDialogOptions = {}) => call<FileGrant[]>("file_choose", { purpose, options }),
  /** One file from the native open/save dialog for `purpose`; null when the user cancels. */
  chooseFile: async (purpose: FilePurpose, options: FileDialogOptions = {}): Promise<FileGrant | null> =>
    (await call<FileGrant[]>("file_choose", { purpose, options: { ...options, multiple: false } }))[0] ?? null,
  /** Choose certificates in the native dialog with a fixed readable purpose. */
  chooseCertificateFile: async (): Promise<FileGrant | null> =>
    (await call<FileGrant[]>("certificate_file_choose"))[0] ?? null,
  /** Choose a private key in the native dialog with a fixed one-shot vault purpose. */
  choosePrivateKeyFile: async (): Promise<FileGrant | null> =>
    (await call<FileGrant[]>("private_key_file_choose"))[0] ?? null,
  /** Bind, in the native open dialog, the linked local file a saved request or dataset names; null when the user cancels. */
  chooseLinkedFile: async (referrer: LinkedFileReferrer): Promise<FileGrant | null> =>
    (await call<FileGrant[]>("file_choose", { purpose: "linked_file", options: { multiple: false }, referrer }))[0] ?? null,
  /**
   * Repoint the linked local file at `oldPath` that a saved request or dataset names to a file chosen
   * at a new location in the native open dialog, and bind it for that request or dataset. The backend
   * writes only the path picked in the dialog, and never looks at `oldPath` on disk; null when the user
   * cancels.
   */
  relocateLinkedFile: async (referrer: LinkedFileReferrer, oldPath: string): Promise<FileGrant | null> =>
    (await call<FileGrant[]>("file_choose", { purpose: "linked_file_relocate", options: { multiple: false }, referrer, oldPath }))[0] ?? null,
  /** Whether each linked local file a saved request or dataset names is chosen on this device; reads no file. */
  linkedFileStatus: (referrer: LinkedFileReferrer) => call<LinkedFileStatus[]>("linked_file_status", { referrer }),
  /** JWT-SVID token files bound on this device, oldest first. */
  tokenFiles: () => call<TokenFileBinding[]>("token_files_list"),
  /** Stop reading a bound token file until it is chosen again. */
  removeTokenFile: (bindingId: string) => call<void>("token_file_remove", { bindingId }),
  exportToPath: (
    workspaceId: string | null,
    exportMode: string,
    passphrase: string | null,
    grant: string,
    includeStandards = false,
  ) =>
    call<number>("export_to_path", {
      workspaceId,
      exportMode,
      passphrase,
      grant,
      includeStandards,
    }),
  /** `attempt`: a fresh id that `importCancel` ends the preview with (it then fails with `CANCELED`). */
  importPreview: (grant: string, passphrase: string | null, conflictPolicy: string, attempt: string | null = null) =>
    call<ImportReport>("import_preview", { grant, passphrase, conflictPolicy, attempt }),
  /**
   * `existingWorkspaces`: ids from the preview's `plan.existing_workspaces` the user confirmed writing into.
   * `bundleSha256`: the preview's `bundle_sha256`; the import is refused if the file changed since.
   * `attempt`: a fresh id that `importCancel` ends the import or restore with until it begins writing
   * (it then fails with `CANCELED` and writes nothing).
   */
  importApply: (
    grant: string,
    passphrase: string | null,
    conflictPolicy: string,
    existingWorkspaces: string[] = [],
    bundleSha256: string | null = null,
    attempt: string | null = null,
  ) =>
    call<ImportReport>("import_apply", {
      grant,
      passphrase,
      conflictPolicy,
      approval: { existing_workspaces: existingWorkspaces, bundle_sha256: bundleSha256 },
      attempt,
    }),
  /** Cancel the import, restore or preview started with `attempt`; whether it was still running. */
  importCancel: (attempt: string) => call<boolean>("import_cancel", { attempt }),
  attachmentAdd: (grant: string, mediaType: string | null) => call<AttachmentRef>("attachment_add", { grant, mediaType }),

  loadPlans: (workspaceId: string) => call<LoadPlan[]>("load_plans", { workspaceId }),
  saveLoadPlan: (plan: LoadPlan) => call<LoadPlan>("load_plan_save", { plan }),
  deleteLoadPlan: (planId: string) => call<void>("load_plan_delete", { planId }),
  loadPreflight: (planId: string) => call<LoadPreflight>("load_preflight", { planId }),
  loadPlanCheck: (plan: LoadPlan) => call<LoadPlanCheck>("load_plan_check", { plan }),
  loadRunStart: (planId: string, acknowledged: boolean) => call<string>("load_run_start", { planId, acknowledged }),
  loadRunCancel: (runKey: string) => call<boolean>("load_run_cancel", { runKey }),
  loadReports: (workspaceId: string) => call<LoadReportSummary[]>("load_reports", { workspaceId }),
  loadReport: (runId: string) => call<LoadReport>("load_report", { runId }),
  deleteLoadReport: (runId: string) => call<void>("load_report_delete", { runId }),
  exportLoadReport: (runId: string, format: "json" | "csv" | "timeline_csv" | "html", grant: string) => call<number>("load_report_export", { runId, format, grant }),
  compareLoadReports: (a: string, b: string) => call<LoadComparison>("load_compare", { a, b }),
  /** Export a saved plan to JMeter (LOAD-012): the plan to `grant` (purpose `jmeter_export`) with its dataset beside it, the secrets only to `secretsGrant` (purpose `jmeter_secrets_export`). */
  exportJmx: (planId: string, grant: string, secretsGrant: string | null, replaceDataset: boolean) =>
    call<JmxExportOutcome>("load_export_jmx", { planId, grant, secretsGrant, replaceDataset }),
  /** Import a JMeter result file (`grant`, purpose `jtl_import`) as a load report; returns its run id. */
  importJtl: (workspaceId: string, grant: string, planId: string | null, jmeterVersion: string | null) =>
    call<string>("load_import_jtl", { workspaceId, grant, planId, jmeterVersion }),
  datasets: (workspaceId: string) => call<Dataset[]>("datasets_list", { workspaceId }),
  addDataset: (workspaceId: string, grant: string, name: string, sensitiveColumns: string[]) =>
    call<Dataset>("dataset_add", { workspaceId, grant, name, sensitiveColumns }),
  deleteDataset: (datasetId: string) => call<void>("dataset_delete", { datasetId }),

  scenarios: (workspaceId: string) => call<Scenario[]>("scenarios_list", { workspaceId }),
  createScenario: (workspaceId: string, name: string, requestIds: string[]) => call<Scenario>("scenario_create", { workspaceId, name, requestIds }),
  saveScenario: (scenario: Scenario) => call<Scenario>("scenario_save", { scenario }),
  trustScenario: (scenarioId: string) => call<Scenario>("scenario_trust", { scenarioId }),
  deleteScenario: (scenarioId: string) => call<void>("scenario_delete", { scenarioId }),
  runStart: (target: RunTarget, input: RunInput) => call<string>("run_start", { target, input }),
  runCancel: (runId: string) => call<boolean>("run_cancel", { runId }),
  runReports: (workspaceId: string) => call<RunReportSummary[]>("run_reports", { workspaceId }),
  runReport: (runId: string) => call<RunReport>("run_report", { runId }),
  deleteRunReport: (runId: string) => call<void>("run_report_delete", { runId }),
  exportRunReport: (runId: string, format: "json" | "junit" | "html", grant: string) => call<number>("run_report_export", { runId, format, grant }),

  oauthSignIn: (input: SendInput, attempt: string) => call<ApiAuthorization>("oauth_sign_in", { input, attempt }),
  oauthCancel: (attempt: string) => call<boolean>("oauth_cancel", { attempt }),
  oauthTokenStatus: (input: SendInput) => call<TokenSummary | null>("oauth_token_status", { input }),
  oauthSignOut: (input: SendInput) => call<boolean>("oauth_sign_out", { input }),
  loginProviders: () => call<ProviderInfo[]>("login_providers"),

  sessionOpen: (input: SendInput, executionId: string, attemptId: string) =>
    call<string>("session_open", { input, executionId, attemptId }),
  sessionSend: (executionId: string, attemptId: string, command: SessionCommand) =>
    call<void>("session_send", { executionId, attemptId, command }),
  sessionCancel: (executionId: string, attemptId: string) =>
    call<void>("session_cancel", { executionId, attemptId }),
  /** The window has shown this batch of a session's messages: the next may come. */
  sessionMessagesShown: (executionId: string, attemptId: string, batch: number) =>
    call<void>("session_messages_shown", { executionId, attemptId, batch }),

  specPreview: (input: SpecInput, options: ImportOptions, target: SpecTarget) =>
    call<SpecPreview>("spec_preview", { input, options, target }),
  specImport: (input: SpecInput, options: ImportOptions, target: SpecTarget, approval: SpecApproval) =>
    call<SpecImported>("spec_import", { input, options, target, approval }),
  specSources: (workspaceId: string) => call<SpecSourceRecord[]>("spec_sources", { workspaceId }),
  /** Compare a newer version of an import's source with what is stored; nothing is written. */
  specReimportPlan: (importId: string, input: SpecInput) => call<ReviewedReimport>("spec_reimport_plan", { importId, input }),
  /**
   * Apply exactly the reviewed plan with the user's decisions; refused, with nothing written, when the
   * source or the stored import changed since. Returns how many requests the import has afterwards.
   */
  specReimportApply: (importId: string, input: SpecInput, decisions: ReimportDecisions, approval: SpecApproval) =>
    call<number>("spec_reimport_apply", { importId, input, decisions, approval }),

  standards: () => call<StandardsView>("standards_view"),
  standardsRulesetText: (rulesetId: string) => call<string>("standards_ruleset_text", { rulesetId }),
  /** Keep the ruleset file chosen in the native dialog (purpose `ruleset`); refused when it does not load with the others. */
  standardsAdd: (grant: string) => call<StandardsView>("standards_add", { grant }),
  standardsReplace: (rulesetId: string, grant: string) => call<StandardsView>("standards_replace", { rulesetId, grant }),
  standardsRemove: (rulesetId: string) => call<StandardsView>("standards_remove", { rulesetId }),
  standardsSetEnabled: (rulesetId: string, enabled: boolean) =>
    call<StandardsView>("standards_set_enabled", { rulesetId, enabled }),
  standardsSetRecommended: (include: boolean) => call<StandardsView>("standards_set_recommended", { include }),
  lintSpec: (target: LintTarget) => call<LintReport>("standards_lint", { target }),
  /** The import's collection history compared with its description. */
  driftReport: (importId: string) => call<DriftReport>("drift_report", { importId }),
  /** One recorded send checked against its import's description; null when it belongs to none. */
  driftCheckExecution: (executionId: string) => call<ExecutionDrift | null>("drift_check_execution", { executionId }),
  driftReimportPlan: (importId: string, suggestionIds: string[]) => call<DriftPlan>("drift_reimport_plan", { importId, suggestionIds }),
  /** Reimport the revised description; returns how many requests changed. */
  driftReimportApply: (importId: string, suggestionIds: string[], digest: string) =>
    call<number>("drift_reimport_apply", { importId, suggestionIds, digest }),
  /** Write the revised description or its JSON Patch to a save-dialog grant (purpose `spec_revision_export`). */
  driftExport: (importId: string, suggestionIds: string[], format: "spec" | "patch", grant: string) =>
    call<number>("drift_export", { importId, suggestionIds, format, grant }),
  /** Lint again and write JSON or SARIF to a save-dialog grant (purpose `lint_report_export`). */
  exportLintReport: (target: LintTarget, format: "json" | "sarif", artifact: string, grant: string) =>
    call<number>("standards_report_export", { target, format, artifact, grant }),
  readCertificateFile: (grant: string) => call<string>("read_certificate_file", { grant }),
  importPrivateKeyFile: (grant: string, workspaceId: string, label: string) =>
    call<SecretRef>("import_private_key_file", { grant, workspaceId, label }),
  importPkcs12File: (grant: string, workspaceId: string, label: string) =>
    call<SecretRef>("import_pkcs12_file", { grant, workspaceId, label }),
};

export function onExecutionEvent(cb: (e: NativeExecutionEvent) => void): Promise<UnlistenFn> {
  return listen<NativeExecutionEvent>("execution-event", (ev) => cb(ev.payload));
}

export function onSessionMessages(cb: (e: SessionMessages) => void): Promise<UnlistenFn> {
  return listen<SessionMessages>("session-messages", (ev) => cb(ev.payload));
}

export function onLoadProgress(cb: (e: { run_key: string; progress: LoadProgress }) => void): Promise<UnlistenFn> {
  return listen<{ run_key: string; progress: LoadProgress }>("load-progress", (ev) => cb(ev.payload));
}

export function onLoadFinished(cb: (e: { run_key: string; run_id?: string | null; error?: string | null }) => void): Promise<UnlistenFn> {
  return listen<{ run_key: string; run_id?: string | null; error?: string | null }>("load-finished", (ev) => cb(ev.payload));
}

export function onSessionEnded(cb: (e: SessionEnded) => void): Promise<UnlistenFn> {
  return listen<SessionEnded>("session-ended", (ev) => cb(ev.payload));
}

export function onRunEvent(cb: (e: RunEvent) => void): Promise<UnlistenFn> {
  return listen<RunEvent>("run-event", (ev) => cb(ev.payload));
}

export function onRunFinished(cb: (e: { run_id: string; error?: string | null }) => void): Promise<UnlistenFn> {
  return listen<{ run_id: string; error?: string | null }>("run-finished", (ev) => cb(ev.payload));
}

export function onOAuthFlow(cb: (e: { attempt: string; event: FlowEvent }) => void): Promise<UnlistenFn> {
  return listen<{ attempt: string; event: FlowEvent }>("oauth-flow", (ev) => cb(ev.payload));
}

export function onUpdateProgress(cb: (p: { downloaded: number; total?: number | null }) => void): Promise<UnlistenFn> {
  return listen<{ downloaded: number; total?: number | null }>("update-progress", (ev) => cb(ev.payload));
}

/** Why the profile locked (`LockReason` in `src-tauri/src/state.rs`). */
export type LockReason = "manual" | "idle" | "suspend" | "integrity";
const LOCK_REASONS: readonly string[] = ["manual", "idle", "suspend", "integrity"] satisfies LockReason[];
const isLockReason = (r: unknown): r is LockReason => typeof r === "string" && LOCK_REASONS.includes(r);

export function onLocked(cb: (reason: LockReason) => void): Promise<UnlistenFn> {
  return listen<unknown>("locked", (ev) => cb(isLockReason(ev.payload) ? ev.payload : "manual"));
}

export type { DiagnosticFinding as Finding };
