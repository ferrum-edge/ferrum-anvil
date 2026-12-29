//! `anvil` — headless Ferrum Anvil.
//!
//! Uses exactly the same application services and engine as the desktop app.
//! Exit codes: 0 success · 1 transport/application failure · 2 assertion
//! failure · 3 local/usage error.
//!
//! `anvil run` maps a collection run onto the same codes: 2 when any step
//! failed an assertion (and assertions count as failures), otherwise 1 when
//! any step failed or could not be sent, or the run was canceled/aborted;
//! 3 when the run could not start (untrusted scenario, invalid scenario or
//! dataset, locked profile, usage error). `anvil load run` does the same: 2
//! when any unit failed an assertion, otherwise 1 when any unit failed or
//! timed out, or the run was partial, aborted or canceled.
//!
//! Unlocking a passphrase profile: `--passphrase-stdin` (preferred) or the
//! `ANVIL_PASSPHRASE` environment variable (visible to other processes of the
//! same user; use only in isolated CI). Keychain profiles unlock automatically.

// `println!`, `print!`, `eprintln!` and `eprint!` for every module below:
// std's, except that a closed pipe is not a panic (see `out`, #687). They are
// defined before the modules so that textual scoping shadows the prelude.
macro_rules! println {
    () => {
        $crate::out::stdout(format_args!("\n"))
    };
    ($($arg:tt)*) => {
        $crate::out::stdout(format_args!("{}\n", format_args!($($arg)*)))
    };
}
macro_rules! print {
    ($($arg:tt)*) => {
        $crate::out::stdout(format_args!($($arg)*))
    };
}
macro_rules! eprintln {
    () => {
        $crate::out::stderr(format_args!("\n"))
    };
    ($($arg:tt)*) => {
        $crate::out::stderr(format_args!("{}\n", format_args!($($arg)*)))
    };
}
#[allow(unused_macros)] // kept so a future `eprint!` cannot panic either
macro_rules! eprint {
    ($($arg:tt)*) => {
        $crate::out::stderr(format_args!($($arg)*))
    };
}

mod collection;
mod drift;
mod env;
mod gateway;
mod input;
mod jmeter;
mod lint;
mod out;
mod reimport;
mod specs_load;

use anvil_app::exec::SendOptions;
use anvil_app::port::ImportApproval;
use anvil_app::profiles::{ProfileManager, Unlock};
use anvil_app::workspace::GatewaySave;
use anvil_app::{App, AppError};
use anvil_contract::{json_safe, terminal_safe};
use anvil_domain::diagnostics::{Confidence, Severity};
use anvil_domain::execution::DispatchState;
use anvil_domain::integration::{IntegrationKind, IntegrationProfile};
use anvil_domain::outcome::{
    ApplicationState, AssertionState, ProtocolStatus, TransportState, WsExtensions, WsNegotiation, WsViolationKind,
};
use anvil_domain::request::{Body, KeyValue, RequestSpec};
use anvil_domain::tls::HostBinding;
use anvil_domain::workspace::{Workspace, names_match};
use anvil_portability::plan::ConflictPolicy;
use anvil_portability::{BundleError, ExportMode};
use anvil_storage::KdfParams;
use anvil_transport::recorder::EventCtx;
use anyhow::{Context, Result, anyhow, bail};
use clap::{Parser, Subcommand, ValueEnum};
use std::io::Write;
use std::path::PathBuf;
use tokio_util::sync::CancellationToken;
use zeroize::Zeroizing;

#[derive(Parser)]
#[command(name = "anvil", version, about = "Ferrum Anvil — put your APIs to the test (headless)")]
struct Cli {
    /// Data directory (defaults to the platform application-data directory).
    #[arg(long, env = "ANVIL_DATA_DIR", global = true)]
    data_dir: Option<PathBuf>,
    /// Profile id, or a name no other profile has (defaults to the only/first profile).
    #[arg(long, env = "ANVIL_PROFILE", global = true)]
    profile: Option<String>,
    /// Read the profile passphrase from stdin (first line).
    #[arg(long, global = true)]
    passphrase_stdin: bool,
    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Subcommand)]
enum Cmd {
    /// Manage local profiles.
    Profile {
        #[command(subcommand)]
        cmd: ProfileCmd,
    },
    /// Manage workspaces.
    Workspace {
        #[command(subcommand)]
        cmd: WorkspaceCmd,
    },
    /// List, inspect and edit a workspace's environments and their
    /// variables (where `send` and `run` find `{{variables}}`).
    Env {
        #[command(subcommand)]
        cmd: env::EnvCmd,
    },
    /// List and remove a workspace's Ferrum gateway profiles (the hosts
    /// whose Ferrum markers Anvil trusts).
    Gateway {
        #[command(subcommand)]
        cmd: gateway::GatewayCmd,
    },
    /// Save a request into a workspace.
    Add(AddArgs),
    /// Send a saved request or an ad-hoc URL and print the diagnosis.
    Send(SendArgs),
    /// Run tools/list with a saved MCP request and save one request per
    /// listed tool beside it (arguments from each tool's inputSchema).
    McpDiscover(McpDiscoverArgs),
    /// Run a scenario or every request of a folder (collection runner).
    Run(RunArgs),
    /// Import an API spec or collection (OpenAPI, WSDL, Postman, Insomnia, cURL, HAR).
    ImportSpec(specs_load::ImportSpecArgs),
    /// Reimport a changed spec or collection file into the import it came
    /// from. What changed only in the source is updated; your edits that
    /// changed in the source too, and what the source no longer has, are kept
    /// unless named with --overwrite or --delete. Review with --dry-run,
    /// then apply with --plan-sha256 (or --yes). Nothing is sent.
    ReimportSpec(reimport::ReimportSpecArgs),
    /// Check an OpenAPI/Swagger description against API standards (rulesets).
    /// Needs no profile. Exit 2 when a finding reaches `--fail-on`.
    LintSpec(lint::LintSpecArgs),
    /// Compare observed traffic (a HAR file, or an imported spec's history)
    /// with an OpenAPI description and suggest revisions. Exit 2 when a
    /// finding reaches `--fail-on`.
    SpecDrift(drift::SpecDriftArgs),
    /// Load plans, runs (in a worker process) and reports.
    Load {
        #[command(subcommand)]
        cmd: specs_load::LoadCmd,
    },
    /// Manage collection-runner scenarios.
    Scenario {
        #[command(subcommand)]
        cmd: ScenarioCmd,
    },
    /// Print the last storage cleanup of the profile: when it ran, what it
    /// removed, and the stored objects that do not decode, which keep every
    /// stored file until they are repaired or deleted. Opening a profile runs
    /// the cleanup at most once a day.
    StorageCleanup {
        /// Run a cleanup pass now, then print it.
        #[arg(long)]
        now: bool,
        /// Print it as JSON.
        #[arg(long)]
        json: bool,
    },
    /// List recent history.
    History {
        #[arg(long)]
        workspace: Option<String>,
        #[arg(short = 'n', default_value_t = 20)]
        limit: usize,
    },
    /// Export a workspace (or everything) to a bundle.
    Export {
        #[arg(long)]
        workspace: Option<String>,
        #[arg(long, value_enum, default_value_t = Mode::Share)]
        mode: Mode,
        #[arg(long)]
        out: PathBuf,
        /// Only print what would be included/excluded.
        #[arg(long)]
        preview: bool,
        /// Include profile-wide API standards rulesets (off by default).
        #[arg(long)]
        include_standards: bool,
    },
    /// Import a bundle (previewed first; `--dry-run` stops after the preview).
    Import {
        file: PathBuf,
        #[arg(long, value_enum, default_value_t = Policy::Merge)]
        policy: Policy,
        #[arg(long)]
        dry_run: bool,
        /// Write into this workspace stored here (repeatable). Merge and
        /// Replace refuse a bundle or full backup that claims a stored
        /// workspace unless it is named here; `--dry-run` lists them under
        /// `plan.existing_workspaces`. Only for files you trust.
        #[arg(long = "into-existing", value_name = "WORKSPACE_ID")]
        into_existing: Vec<String>,
        /// The `bundle_sha256` of the dry run you reviewed: the import is
        /// refused unless the file still has it. Without it,
        /// `--into-existing` approves the file as this command reads it.
        /// With `--dry-run`, the dry run is refused unless the file has it.
        #[arg(long = "bundle-sha256", value_name = "SHA256")]
        bundle_sha256: Option<String>,
    },
    /// Decode a JWT locally (never verifies it).
    Jwt { token: String },
    /// SPIFFE Workload API: what the endpoint issues to this process.
    Workload {
        #[command(subcommand)]
        cmd: WorkloadCmd,
    },
    /// Write the JSON Schemas of the data contracts.
    Schema {
        #[arg(long, default_value = "contracts/schemas")]
        out: PathBuf,
    },
    /// Environment self-check (data dir, system trust store, profiles,
    /// engine/catalog identity).
    Doctor,
}

#[derive(Subcommand)]
enum ProfileCmd {
    List,
    /// Re-encrypt active data with a new key and replace all local unlock credentials.
    /// Close older Anvil builds first. Historical copies stay readable historically.
    RotateKey {
        /// Confirm rotation, replacement of the recovery key, and closing older builds.
        #[arg(long)]
        confirm_rotation: bool,
        /// Read the new passphrase from stdin, after the old one if --passphrase-stdin is used.
        /// An OS-keychain profile that omits it stays in the keychain, under a new entry.
        #[arg(long)]
        new_passphrase_stdin: bool,
        /// Read the current recovery key from stdin first (offline, including fresh-login profiles).
        #[arg(long, conflicts_with = "passphrase_stdin")]
        recovery_key_stdin: bool,
    },
    Create {
        name: String,
        /// Store the data key in the OS credential store instead of a passphrase.
        #[arg(long)]
        keychain: bool,
    },
}

#[derive(Subcommand)]
enum WorkloadCmd {
    /// Fetch the X.509-SVIDs and JWT bundles (and, with --audience, a
    /// JWT-SVID checked against them) and print what was issued. Keys and
    /// tokens are never printed or kept.
    Probe {
        /// `unix:///path/to/socket` (Windows: `npipe:name`). Default: $SPIFFE_ENDPOINT_SOCKET.
        #[arg(long, default_value = "")]
        endpoint: String,
        /// Also request a JWT-SVID for this audience and check it locally.
        #[arg(long)]
        audience: Option<String>,
        /// Deadline per call, in milliseconds.
        #[arg(long, default_value_t = 5000)]
        timeout_ms: u64,
        /// Print the probe as JSON.
        #[arg(long)]
        json: bool,
    },
}

#[derive(Subcommand)]
enum WorkspaceCmd {
    List,
    Create {
        name: String,
    },
    Tree {
        workspace: String,
    },
    /// Let requests in a workspace that a bundle import or backup restore
    /// wrote into use this device's workload identity (JWT-SVID or
    /// X.509-SVID) again. Name the workspace by its id, or by its name spelled
    /// exactly as stored when no other workspace has that name, case ignored
    /// (a name two workspaces share is refused with their ids). Only for
    /// workspaces you trust.
    AllowDeviceIdentity {
        workspace: String,
    },
    /// Delete a workspace and everything in it: requests, folders,
    /// environments, profiles, secrets, load plans and history. Name the
    /// workspace by its id, or by its name spelled exactly as stored when no
    /// other workspace has that name, case ignored (a name two workspaces
    /// share is refused with their ids). It cannot be undone.
    Delete {
        workspace: String,
        /// Confirm deleting the workspace and everything in it.
        #[arg(long)]
        confirm_delete: bool,
    },
}

#[derive(clap::Args)]
struct AddArgs {
    workspace: String,
    name: String,
    #[arg(long, default_value = "GET")]
    method: String,
    #[arg(long)]
    url: String,
    /// Folder path like `Orders/Refunds` (created if missing).
    #[arg(long)]
    folder: Option<String>,
    #[arg(short = 'H', long = "header")]
    headers: Vec<String>,
    #[arg(long)]
    json: Option<String>,
    /// Do not follow redirects: the 3xx response is the answer. A request
    /// that follows redirects cannot be exported to JMeter (`load export-jmx`).
    #[arg(long, conflicts_with = "max_redirects")]
    no_follow_redirects: bool,
    /// Follow at most N redirects (default 10).
    #[arg(long, value_name = "N")]
    max_redirects: Option<u8>,
    #[command(flatten)]
    mcp: McpArgs,
}

impl AddArgs {
    /// The redirect policy the flags ask for; `None` keeps the default
    /// (inherited from the folder and workspace settings).
    fn redirects(&self) -> Option<anvil_domain::settings::RedirectPolicy> {
        let default = anvil_domain::settings::RedirectPolicy::default();
        match (self.no_follow_redirects, self.max_redirects) {
            (true, _) => Some(anvil_domain::settings::RedirectPolicy { follow: false, ..default }),
            (false, Some(max)) => Some(anvil_domain::settings::RedirectPolicy { follow: true, max, ..default }),
            (false, None) => None,
        }
    }
}

/// Make the request an MCP (Streamable HTTP) request to the `--url`
/// endpoint: a session is opened with initialize, the operation sent in it,
/// and the session ended with DELETE.
#[derive(clap::Args)]
struct McpArgs {
    /// MCP: list the endpoint's tools (tools/list).
    #[arg(long, conflicts_with = "mcp_call")]
    mcp_list_tools: bool,
    /// MCP: call this tool (tools/call).
    #[arg(long, value_name = "TOOL")]
    mcp_call: Option<String>,
    /// MCP: the tool call's arguments, a JSON object (variables allowed).
    #[arg(long, value_name = "JSON", requires = "mcp_call")]
    mcp_args: Option<String>,
    /// MCP: the protocol version to offer in initialize.
    #[arg(long, value_name = "VERSION")]
    mcp_version: Option<String>,
}

impl McpArgs {
    /// The MCP settings the flags ask for, if any.
    fn spec(&self) -> Option<anvil_domain::request::McpSpec> {
        use anvil_domain::request::McpOperation;
        let operation = match (&self.mcp_call, self.mcp_list_tools) {
            (Some(name), _) => {
                McpOperation::ToolsCall { name: name.clone(), arguments: self.mcp_args.clone().unwrap_or_else(|| "{}".into()) }
            }
            (None, true) => McpOperation::ToolsList { cursor: None },
            (None, false) => return None,
        };
        let mut v = serde_json::json!({ "operation": serde_json::to_value(operation).ok()? });
        if let Some(version) = &self.mcp_version {
            v["protocol_version"] = version.clone().into();
        }
        serde_json::from_value(v).ok()
    }

    fn apply(&self, spec: &mut RequestSpec) {
        if let Some(m) = self.spec() {
            spec.protocol = anvil_domain::request::Protocol::Mcp;
            spec.method = "POST".into();
            spec.mcp = Some(m);
        }
    }
}

#[derive(clap::Args)]
struct McpDiscoverArgs {
    /// The saved MCP request (id, name or Folder/Path/Name).
    request: String,
    #[arg(long)]
    workspace: Option<String>,
    #[arg(long)]
    env: Option<String>,
    /// Print what was saved as JSON.
    #[arg(long)]
    json: bool,
    /// Do not record the tools/list exchange in history.
    #[arg(long)]
    no_history: bool,
}

#[derive(clap::Args)]
struct SendArgs {
    /// Saved request (id, name or Folder/Path/Name). Omit to send `--url`.
    request: Option<String>,
    #[arg(long)]
    workspace: Option<String>,
    #[arg(long)]
    url: Option<String>,
    #[arg(long, short = 'X', default_value = "GET")]
    method: String,
    #[arg(short = 'H', long = "header")]
    headers: Vec<String>,
    #[arg(long)]
    data: Option<String>,
    #[arg(long)]
    env: Option<String>,
    /// Treat this host as a trusted Ferrum gateway for this send only (lab use;
    /// plain HTTP caps confidence). Nothing is saved: a later send is not
    /// trusted unless it passes the flag again or `--save-trust` was given.
    #[arg(long)]
    trust_ferrum: Option<String>,
    /// With --trust-ferrum: also save the host as a Ferrum gateway profile in
    /// the workspace, so later sends to it (and exports of the workspace)
    /// trust it too. It is saved after the send, and only if the request was
    /// sent to that host.
    #[arg(long, requires = "trust_ferrum")]
    save_trust: bool,
    /// Print the full execution record as JSON.
    #[arg(long)]
    json: bool,
    #[arg(long)]
    no_history: bool,
    /// Send even if the body fails syntax lint.
    #[arg(long)]
    send_anyway: bool,
    /// HTTP version policy for this send (overrides the saved settings).
    #[arg(long, value_enum)]
    http_version: Option<HttpVersionArg>,
    /// Do not reuse a pooled connection for this send.
    #[arg(long)]
    no_keepalive: bool,
    /// Send an eligible request (GET, HEAD, OPTIONS, plus --early-data-method)
    /// as TLS 1.3 / QUIC 0-RTT early data when a session ticket allows it.
    /// Tickets live in memory only, so a single `send` process starts without
    /// one: its record shows the full handshake and the tickets it received.
    #[arg(long)]
    early_data: bool,
    /// With --early-data: an idempotent method (PUT, DELETE, TRACE) that may
    /// also be sent as early data. Repeatable. Other methods are refused.
    #[arg(long = "early-data-method", requires = "early_data")]
    early_data_methods: Vec<String>,
    #[command(flatten)]
    mcp: McpArgs,
}

#[derive(Clone, Copy, clap::ValueEnum)]
enum HttpVersionArg {
    Auto,
    Http1,
    Http2,
    H2c,
    Http3,
    Http3Fallback,
}

impl HttpVersionArg {
    fn policy(self) -> anvil_domain::settings::HttpVersionPolicy {
        use anvil_domain::settings::HttpVersionPolicy as P;
        match self {
            HttpVersionArg::Auto => P::Auto,
            HttpVersionArg::Http1 => P::Http1Only,
            HttpVersionArg::Http2 => P::Http2Only,
            HttpVersionArg::H2c => P::H2c,
            HttpVersionArg::Http3 => P::Http3Only,
            HttpVersionArg::Http3Fallback => P::Http3WithFallback,
        }
    }
}

/// The run-layer settings a `send` asks for on the command line, if any.
fn send_override(s: &SendArgs) -> Option<anvil_domain::settings::SettingsOverrides> {
    if s.http_version.is_none() && !s.no_keepalive && !s.early_data {
        return None;
    }
    Some(anvil_domain::settings::SettingsOverrides {
        http_version: s.http_version.map(HttpVersionArg::policy),
        keepalive: s.no_keepalive.then_some(false),
        early_data: s
            .early_data
            .then(|| anvil_domain::settings::EarlyDataPolicy { enabled: true, extra_methods: s.early_data_methods.clone() }),
        ..Default::default()
    })
}

#[derive(clap::Args)]
struct RunArgs {
    /// Workspace (id, or a name no other workspace has).
    workspace: String,
    /// Scenario to run (id or name).
    #[arg(long, conflicts_with = "folder", required_unless_present = "folder")]
    scenario: Option<String>,
    /// Folder to run, like `Orders/Refunds` (`/` = every request of the workspace).
    #[arg(long)]
    folder: Option<String>,
    /// Environment id or name (defaults to the workspace's active environment).
    #[arg(long)]
    env: Option<String>,
    /// CSV or JSON (array of objects) dataset file; replaces the scenario's dataset.
    #[arg(long)]
    dataset: Option<PathBuf>,
    /// Dataset format (inferred from the file extension when omitted).
    #[arg(long, value_enum)]
    dataset_format: Option<DsFormat>,
    /// Dataset column whose values are secrets (repeatable).
    #[arg(long = "sensitive-column")]
    sensitive_columns: Vec<String>,
    /// Iterations (default: the scenario's, else one per dataset row, else 1).
    #[arg(long)]
    iterations: Option<u32>,
    /// Stop each iteration at its first failed step (overrides the scenario).
    #[arg(long, conflicts_with = "continue_on_failure")]
    stop_on_failure: bool,
    /// Run every step even after a failure (overrides the scenario).
    #[arg(long)]
    continue_on_failure: bool,
    /// Dimensions that make a step fail (comma-separated). Default: all three.
    #[arg(long, value_enum, value_delimiter = ',')]
    fail_on: Vec<Dimension>,
    /// Run an untrusted (imported) scenario once, after you reviewed it.
    #[arg(long)]
    allow_untrusted: bool,
    /// Do not record the executed steps in history.
    #[arg(long)]
    no_history: bool,
    /// Write the JSON report here.
    #[arg(long)]
    json: Option<PathBuf>,
    /// Write a JUnit XML report here.
    #[arg(long)]
    junit: Option<PathBuf>,
    /// Write a standalone offline HTML summary here.
    #[arg(long)]
    html: Option<PathBuf>,
    /// No live progress on stderr.
    #[arg(long, short)]
    quiet: bool,
}

#[derive(Subcommand)]
enum ScenarioCmd {
    /// Create a scenario from saved requests, in order.
    Create {
        workspace: String,
        name: String,
        /// Saved request (id, name or Folder/Path/Name); repeat in run order.
        #[arg(long = "step", required = true)]
        steps: Vec<String>,
        /// Iterations (default: one per dataset row, else 1).
        #[arg(long)]
        iterations: Option<u32>,
        #[arg(long)]
        stop_on_failure: bool,
        /// Think time before every step after the first.
        #[arg(long, default_value_t = 0)]
        delay_ms: u64,
        /// Attach a CSV / JSON dataset file (stored in the workspace).
        #[arg(long)]
        dataset: Option<PathBuf>,
        #[arg(long, value_enum)]
        dataset_format: Option<DsFormat>,
        #[arg(long = "sensitive-column")]
        sensitive_columns: Vec<String>,
    },
    List {
        workspace: String,
    },
    Show {
        workspace: String,
        scenario: String,
    },
    /// Mark a reviewed scenario as trusted so it can run (imported scenarios
    /// start untrusted).
    Trust {
        workspace: String,
        scenario: String,
    },
}

#[derive(Copy, Clone, ValueEnum)]
enum DsFormat {
    Csv,
    Json,
}

#[derive(Copy, Clone, PartialEq, Eq, ValueEnum)]
enum Dimension {
    Transport,
    Application,
    Assertions,
}

#[derive(Copy, Clone, ValueEnum)]
enum Mode {
    Share,
    Encrypted,
    Backup,
}

#[derive(Copy, Clone, ValueEnum)]
enum Policy {
    Merge,
    Replace,
    Duplicate,
}

/// The next stdin line, without its line ending, for a value the command
/// requires (a recovery key, a new passphrase, an acknowledgment): end of
/// input or an empty line is the error `missing`.
fn stdin_line(missing: &str) -> Result<Zeroizing<String>> {
    let mut s = Zeroizing::new(String::new());
    std::io::stdin().read_line(&mut s)?;
    let line = s.trim_end_matches(['\r', '\n']);
    if line.is_empty() {
        bail!("{missing}");
    }
    Ok(Zeroizing::new(line.to_string()))
}

/// The passphrase from the next stdin line (`--passphrase-stdin`), else from
/// the environment variable `env`.
fn passphrase(from_stdin: bool, env: &str) -> Result<Option<Zeroizing<String>>> {
    if from_stdin {
        let mut s = String::new();
        std::io::stdin().read_line(&mut s)?;
        return Ok(Some(Zeroizing::new(s.trim_end_matches(['\r', '\n']).to_string())));
    }
    Ok(std::env::var(env).ok().map(Zeroizing::new))
}

fn open_app(cli: &Cli) -> Result<App> {
    open_app_inner(cli, false, false)
}

fn open_app_for_rotation(cli: &Cli, recovery_key_stdin: bool) -> Result<App> {
    open_app_inner(cli, recovery_key_stdin, true)
}

fn open_app_inner(cli: &Cli, recovery_key_stdin: bool, rotation_only: bool) -> Result<App> {
    let root = cli.data_dir.clone().unwrap_or_else(anvil_storage::default_data_dir);
    let pm = ProfileManager::new(&root);
    let summary = match &cli.profile {
        Some(p) => pm.find(p)?,
        None => pm.list().into_iter().next().ok_or_else(|| anyhow!("no profile exists; run `anvil profile create <name>`"))?,
    };
    let (header, key) = if recovery_key_stdin {
        let recovery = stdin_line("provide the current recovery key on stdin")?;
        ProfileManager::unlock(&summary.dir, Unlock::RecoveryKey(&recovery))?
    } else {
        match summary.protection {
            anvil_domain::workspace::ProtectionMode::OsKeychain => ProfileManager::unlock(&summary.dir, Unlock::Keychain)?,
            anvil_domain::workspace::ProtectionMode::Passphrase => {
                let p = passphrase(cli.passphrase_stdin, "ANVIL_PASSPHRASE")?.ok_or_else(|| {
                    anyhow!("profile '{}' is locked: pass --passphrase-stdin or set ANVIL_PASSPHRASE", summary.display_name)
                })?;
                ProfileManager::unlock(&summary.dir, Unlock::Passphrase(&p))?
            }
        }
    };
    if rotation_only {
        Ok(App::open_for_rotation(summary.dir, header, key)?)
    } else {
        ProfileManager::require_enrolled_policy(&header)?;
        Ok(App::open(summary.dir, header, key)?)
    }
}

fn kv(h: &str) -> Result<KeyValue> {
    let (n, v) = h.split_once(':').ok_or_else(|| anyhow!("header '{h}' must be 'Name: value'"))?;
    Ok(KeyValue::new(n.trim(), v.trim_start()))
}

/// The workspace `id_or_name` names exactly: its id, or its name spelled
/// exactly (case included) when no other workspace has that name, case
/// ignored ([`App::find_workspace`]). A seal is never lifted, nor a
/// workspace deleted, on a guess.
fn exact_workspace(app: &App, id_or_name: &str) -> Result<Workspace> {
    let w = match app.find_workspace(id_or_name) {
        Err(AppError::NotFound(_)) => {
            bail!("no workspace has the id or the exact name '{id_or_name}' (`anvil workspace list` shows them)")
        }
        other => other?,
    };
    if w.meta.id.to_string() != id_or_name && w.name != id_or_name {
        bail!(
            "no workspace has the id or the exact name '{id_or_name}'; name '{}' exactly, or by its id {}",
            terminal_safe(&w.name),
            w.meta.id
        );
    }
    Ok(w)
}

/// WebSocket extension negotiation and compression evidence, one fact per line.
fn ws_extension_lines(e: &WsExtensions) -> Vec<String> {
    let state = match e.negotiation {
        WsNegotiation::NotOffered => "not offered",
        WsNegotiation::NotNegotiated => "offered, not negotiated (the session is uncompressed)",
        WsNegotiation::Negotiated => "negotiated",
        WsNegotiation::Rejected => "the server's answer was refused (handshake failed)",
    };
    let mut out = vec![format!("permessage-deflate: {state}")];
    if let Some(o) = &e.offered {
        out.push(format!("  offered:  {o}"));
    }
    out.push(format!("  answered: {}", e.answered.as_deref().unwrap_or("no extension")));
    if let Some(p) = &e.problem {
        out.push(format!("  refused because {p}"));
    }
    if let Some(t) = &e.traffic {
        for (dir, x) in [("sent", t.sent), ("received", t.received)] {
            out.push(format!(
                "  {dir}: {} message(s), {} compressed, {} payload bytes, {} bytes on the wire",
                x.messages, x.compressed_messages, x.payload_bytes, x.wire_bytes
            ));
        }
    }
    if let Some(v) = &e.violation {
        out.push(format!(
            "  ended by {}",
            match v.kind {
                WsViolationKind::CompressedWithoutNegotiation => "a compressed message the peer never negotiated",
                WsViolationKind::Undecodable => "a compressed message from the peer that could not be decompressed",
                WsViolationKind::TooLargeAfterDecompression => "Anvil's message limit, reached while decompressing",
            }
        ));
    }
    out
}

/// The `Retry-After` and `Allow` values a finding's evidence holds, one
/// line per field, as the record keeps them (redacted), quoted and labelled
/// as the server's text: the explanation names such a header in fixed
/// words and points to its evidence, which the terminal shows here (`--json` and the desktop's Evidence panel show all
/// of it).
fn header_evidence_lines(f: &anvil_domain::diagnostics::DiagnosticFinding) -> Vec<String> {
    [("header.retry-after", "Retry-After"), ("header.allow", "Allow")]
        .into_iter()
        .flat_map(|(key, name)| {
            f.evidence.iter().filter(move |e| e.key == key).map(move |e| {
                // Empty by HTTP's optional whitespace only (space, tab);
                // otherwise quoted as a JSON string, so an embedded quote
                // or backslash cannot end the quotation.
                if e.value.trim_matches([' ', '\t']).is_empty() {
                    format!("evidence: {name} header (empty)")
                } else {
                    format!("evidence: {name} header as received: {}", terminal_json_string(&e.value))
                }
            })
        })
        .collect()
}

/// `value` as a JSON string that is already safe for a terminal or CI log,
/// so [`terminal_safe`] leaves it unchanged and a JSON decoder reads back
/// `value` exactly: `"` and `\` and C0 controls escaped as JSON escapes
/// them, and with `\uXXXX` escapes (which JSON reads as the same
/// character) DEL, C1 controls, line and paragraph separators,
/// bidirectional overrides ([`json_safe`]), the `[` of `##[` and the second
/// `:` of `::` (workflow-command introducers).
fn terminal_json_string(value: &str) -> String {
    let json = json_safe(&serde_json::Value::String(value.to_string()).to_string());
    let mut out = String::with_capacity(json.len());
    for c in json.chars() {
        if c == '\u{7f}' || (c == ':' && out.ends_with(':')) {
            out.push_str(&format!("\\u{:04x}", c as u32));
        } else {
            out.push(c);
        }
    }
    out
}

/// One line of 0-RTT evidence for the terminal.
fn early_data_line(e: &anvil_domain::execution::EarlyDataObservation) -> String {
    use anvil_domain::execution::EarlyDataTransport;
    let mut parts = vec![match e.transport {
        EarlyDataTransport::Quic => "QUIC".to_string(),
        EarlyDataTransport::Tls => "TLS/TCP".to_string(),
    }];
    if e.resumption_attempted {
        parts.push(match e.resumption_accepted {
            Some(true) => "session resumed".into(),
            Some(false) => "resumption declined".into(),
            None => "resumption offered".into(),
        });
    }
    if e.offered {
        parts.push(format!(
            "{} bytes offered as early data, {}",
            e.bytes,
            match e.accepted {
                Some(true) => "accepted",
                Some(false) if e.resent_after_handshake => "rejected and re-sent after the handshake",
                Some(false) => "rejected",
                None => "outcome unknown",
            }
        ));
    }
    if let Some(r) = e.not_used {
        parts.push(format!("not used: {r:?}"));
    }
    parts.push(format!("{} ticket(s) received", e.tickets_received));
    parts.join(", ")
}

/// The host `--trust-ferrum` names, as the engine compares hosts: trimmed,
/// lowercased, an IPv6 address without its brackets. A URL, a path or a
/// `host:port` is refused: the profile covers the host on every port.
fn trust_host(raw: &str) -> Result<String> {
    let h = raw.trim();
    let h = h.strip_prefix('[').and_then(|x| x.strip_suffix(']')).unwrap_or(h);
    // URL parsing would drop a path (`/` or `\`), query, fragment or user
    // part and keep the host, so they are refused rather than ignored.
    if h.is_empty()
        || h.contains("://")
        || h.contains(['/', '\\', '?', '#', '@', '[', ']'])
        || h.chars().any(|c| c.is_whitespace() || c.is_control())
    {
        bail!("--trust-ferrum takes a host name or address, not a URL: '{}'", terminal_safe(raw));
    }
    if h.contains('*') {
        bail!("--trust-ferrum takes one host, not a pattern: '{}' (a saved profile can name *.suffix)", terminal_safe(raw));
    }
    if h.matches(':').count() == 1 {
        bail!("--trust-ferrum takes a host without a port (its profile covers every port): '{}'", terminal_safe(raw));
    }
    // The engine's own URL parsing gives the host as it compares targets
    // (domains lowercased and punycoded, IPv6 compressed, no brackets).
    let bracketed = if h.contains(':') { format!("[{h}]") } else { h.to_string() };
    let host = anvil_engine::prepare::parse_target(&format!("http://{bracketed}/"), &["http"], &mut Vec::new())
        .map(|t| t.host)
        .map_err(|_| anyhow!("--trust-ferrum takes a host name or address: '{}' is not one", terminal_safe(raw)))?;
    // Parsing decodes percent escapes: `%2A.example.com` is `*.example.com`.
    if host.contains('*') {
        bail!("--trust-ferrum takes one host, not a pattern: '{}' (a saved profile can name *.suffix)", terminal_safe(raw));
    }
    Ok(host)
}

/// A saved Ferrum gateway profile of `ws` that covers `host` on every port,
/// as the engine matches hosts.
fn covering_gateway(app: &App, ws: &anvil_domain::Id, host: &str) -> Result<Option<IntegrationProfile>> {
    Ok(app.integrations(ws)?.into_iter().find(|i| anvil_app::workspace::covers_host(i, host)))
}

/// Where the send's dispatched attempts (request bytes written, or maybe
/// written) went, as far as the record says: whether one went to `host`
/// itself (not only to another hop, such as a redirect's other host), and
/// whether one's host cannot be read because the record redacts it (a
/// secret in the URL's host).
fn dispatched_to(record: &anvil_domain::execution::ExecutionRecord, host: &str) -> (bool, bool) {
    const SCHEMES: &[&str] = &["http", "https", "ws", "wss", "grpc", "grpcs", "tcp", "tls", "udp", "dtls"];
    let mut sent_to_host = false;
    let mut redacted = false;
    for a in record.attempts.iter().filter(|a| a.dispatch != DispatchState::NotDispatched) {
        let rest = a.url.split_once("://").map_or(a.url.as_str(), |(_, r)| r);
        let authority = &rest[..rest.find(['/', '?', '#']).unwrap_or(rest.len())];
        // A redacted host proves nothing, even one that parses as `host`
        // (the marker is a valid IDNA label).
        if authority.contains(anvil_domain::secret::REDACTED) {
            redacted = true;
            continue;
        }
        match anvil_engine::prepare::parse_target(&a.url, SCHEMES, &mut Vec::new()) {
            Ok(t) => sent_to_host |= t.host == host,
            Err(_) => redacted = true,
        }
    }
    (sent_to_host, redacted)
}

/// The human-readable lines print everything from the request or the traffic
/// (URL, summary, notes, warnings, findings, assertion messages) through
/// `terminal_safe`: a server's response must not start a line a CI runner
/// reads as a workflow command, or reach the terminal as an escape sequence.
fn print_outcome(out: &anvil_engine::ExecutionOutput, json: bool) {
    let r = &out.record;
    if json {
        println!("{}", json_safe(&serde_json::to_string_pretty(r).unwrap_or_default()));
        return;
    }
    println!("{} {}", terminal_safe(&r.prepared.method), terminal_safe(&r.prepared.url));
    println!("  {}", terminal_safe(&r.outcome.summary));
    println!(
        "  transport={:?} application={:?} assertions={:?} dispatch={:?}",
        r.outcome.transport, r.outcome.application, r.outcome.assertions, r.outcome.dispatch
    );
    if let Some(a) = r.attempts.last() {
        let phases: Vec<String> = a
            .phases
            .iter()
            .map(|p| match p.duration_us() {
                Some(d) => format!("{:?} {:.1}ms", p.phase, d as f64 / 1000.0),
                None => format!("{:?} {:?}", p.phase, p.status),
            })
            .collect();
        println!("  phases: {}", phases.join(" · "));
    }
    if r.prepared.protocol == anvil_domain::request::Protocol::Mcp {
        // How the MCP session went (the session id is never in them).
        for n in r.prepared.inferred.iter().filter(|n| n.starts_with("MCP") || n.starts_with("the ")) {
            println!("  {}", terminal_safe(n));
        }
    }
    if let ProtocolStatus::WebSocket { extensions: Some(e), .. } = &r.outcome.protocol_status {
        for line in ws_extension_lines(e) {
            println!("  {}", terminal_safe(&line));
        }
    }
    for a in &r.attempts {
        if let Some(e) = &a.early_data {
            println!("  early data (attempt {}): {}", a.index, early_data_line(e));
        }
    }
    for w in &r.outcome.warnings {
        println!("  ! {}", terminal_safe(&w.message));
    }
    for f in &r.findings {
        let conf = match f.confidence {
            Confidence::Confirmed => "confirmed",
            Confidence::Likely => "likely",
            Confidence::Unknown => "unknown",
            Confidence::ConflictingEvidence => "conflicting evidence",
        };
        let mark = match f.severity {
            Severity::Error => "✗",
            Severity::Warning => "!",
            Severity::Info => "i",
        };
        println!("\n  {mark} {} [{conf}; {:?}]", terminal_safe(&f.title), f.scope);
        println!("    {}", terminal_safe(&f.explanation));
        for line in header_evidence_lines(f) {
            println!("    {}", terminal_safe(&line));
        }
        for d in f.does_not_prove.iter().take(3) {
            println!("    does not prove: {}", terminal_safe(d));
        }
        for rem in f.remediation.iter().take(3) {
            println!("    next ({:?}): {}", rem.owner, terminal_safe(&rem.text));
        }
    }
    for a in &r.assertion_results {
        println!("  {} {} — {}", if a.passed { "✓" } else { "✗" }, terminal_safe(&a.label), terminal_safe(&a.message));
    }
}

/// Stack for the thread that drives the top-level future. Windows gives the
/// main thread only 1 MiB (Linux and macOS: 8 MiB), less than the deepest
/// engine and runner futures need.
const MAIN_STACK: usize = 16 << 20;
/// Stack for runtime worker threads (Tokio's default is 2 MiB).
const WORKER_STACK: usize = 8 << 20;

fn runtime() -> tokio::runtime::Runtime {
    tokio::runtime::Builder::new_multi_thread().thread_stack_size(WORKER_STACK).enable_all().build().expect("tokio runtime")
}

fn main() {
    let main = std::thread::Builder::new().name("anvil".into()).stack_size(MAIN_STACK).spawn(real_main).expect("start the main thread");
    // `real_main` always exits the process; getting here means it panicked.
    let _ = main.join();
    std::process::exit(101);
}

fn real_main() {
    // `anvil` re-launches itself as the load worker (job on stdin). Exit
    // directly: dropping the runtime would wait on the blocking stdin reader.
    if std::env::args_os().nth(1).is_some_and(|a| a == specs_load::LOAD_WORKER_FLAG) {
        anvil_transport::init();
        // A named binding: a temporary runtime would be dropped at the end of
        // the statement — before `exit` — and wait on the stdin reader forever.
        let rt = runtime();
        let code = rt.block_on(anvil_load::worker::run_stdio());
        std::process::exit(code);
    }
    let code = runtime().block_on(cli_main());
    std::process::exit(code);
}

async fn cli_main() -> i32 {
    anvil_transport::init();
    // Warnings (a stored object that does not decode, a cleanup that did
    // not finish) go to stderr; ANVIL_LOG sets another level.
    anvil_app::logging::log_to_stderr(anvil_app::logging::LevelFilter::WARN);
    let cli = match Cli::try_parse() {
        Ok(c) => c,
        Err(e) => {
            // --help / --version print to stdout and succeed; usage errors
            // are local errors (3), not assertion failures (clap's default 2).
            let code = if e.use_stderr() { 3 } else { 0 };
            let _ = e.print();
            return code;
        }
    };
    match run(cli).await {
        Ok(c) => c,
        Err(e) => {
            // An error can quote a spec, a bundle or a server's answer.
            eprintln!("error: {}", terminal_safe(&error_text(&e)));
            3
        }
    }
}

/// An error and its causes as one line, `outer: cause: ...`, the way
/// `{e:#}` prints them, except that a cause whose message is exactly the
/// message of the error before it is left out. Many errors display their
/// source as their whole message (`#[error("{0}")]` over a `#[from]` field),
/// and printing that source again would show the same sentence twice. Only
/// an identical message is left out: a cause whose text merely appears
/// inside the outer message (a file name can contain anything, including
/// `: <cause>` at its end) is still printed, so a reason is never lost.
fn error_text(e: &anyhow::Error) -> String {
    let mut out = String::new();
    let mut previous = String::new();
    for cause in e.chain() {
        let msg = cause.to_string();
        if out.is_empty() {
            out.push_str(&msg);
        } else if !msg.is_empty() && msg != previous {
            out.push_str(": ");
            out.push_str(&msg);
        }
        previous = msg;
    }
    out
}

async fn run(cli: Cli) -> Result<i32> {
    match &cli.cmd {
        Cmd::Profile { cmd } => {
            let root = cli.data_dir.clone().unwrap_or_else(anvil_storage::default_data_dir);
            let pm = ProfileManager::new(&root);
            match cmd {
                ProfileCmd::RotateKey { confirm_rotation, new_passphrase_stdin, recovery_key_stdin } => {
                    let keychain = !new_passphrase_stdin
                        && !recovery_key_stdin
                        && match &cli.profile {
                            // A name several profiles share is refused here,
                            // with their ids, not taken for "not a keychain
                            // profile".
                            Some(p) => Some(pm.find(p)?),
                            None => pm.list().into_iter().next(),
                        }
                        .is_some_and(|s| s.protection == anvil_domain::workspace::ProtectionMode::OsKeychain);
                    if !confirm_rotation || !(*new_passphrase_stdin || keychain) {
                        bail!(
                            "close every older Anvil build, then supply --confirm-rotation --new-passphrase-stdin (an OS-keychain profile omits --new-passphrase-stdin to stay in the keychain); rotation replaces the recovery key, locks the profile, and leaves old backups historical"
                        );
                    }
                    let app = open_app_for_rotation(&cli, *recovery_key_stdin)?;
                    if keychain {
                        let rotated = app.rotate_keychain_data_key()?;
                        writeln!(
                            std::io::stdout().lock(),
                            "Local data key rotated into a new OS keychain entry; the profile stays keychain-protected. Old raw copies remain historical; full snapshot rollback is not prevented."
                        )?;
                        if !rotated.keychain_entry_removed {
                            eprintln!(
                                "The old OS credential entry could not be removed; removal is retried at unlock. It cannot decrypt the rotated database."
                            );
                        }
                        return Ok(0);
                    }
                    let new = stdin_line("provide the new passphrase on stdin")?;
                    let recovery = anvil_storage::vault::RotationRecoveryKey::generate();
                    {
                        let mut out = std::io::stdout().lock();
                        writeln!(out, "NEW RECOVERY KEY (save offline before rotation): {}", recovery.as_str())?;
                        writeln!(
                            out,
                            "Copy the key from your saved record onto the next stdin line to acknowledge it. Rotation has not committed."
                        )?;
                        out.flush()?;
                    }
                    let acknowledgment = stdin_line("acknowledge the saved recovery key on stdin")?;
                    if acknowledgment.as_str() != recovery.as_str() {
                        bail!("recovery key acknowledgment did not match; rotation was not committed");
                    }
                    let rotated = app.rotate_data_key(&new, &recovery, KdfParams::interactive())?;
                    writeln!(
                        std::io::stdout().lock(),
                        "Local data key rotated. Reopen with the new passphrase or new recovery key. Old raw copies remain historical; full snapshot rollback is not prevented."
                    )?;
                    if !rotated.keychain_entry_removed {
                        eprintln!(
                            "The old OS credential entry could not be removed; removal is retried at unlock. It cannot decrypt the rotated database."
                        );
                    }
                }
                ProfileCmd::List => {
                    for p in pm.list() {
                        println!("{}  {:?}  {}  {}", p.profile_id, p.protection, p.display_name, p.dir.display());
                    }
                }
                ProfileCmd::Create { name, keychain } => {
                    let created = if *keychain {
                        let (s, _) = pm.create_keychain(name)?;
                        println!("created keychain-protected profile {} ({})", s.display_name, s.profile_id);
                        s.profile_id
                    } else {
                        let p = passphrase(cli.passphrase_stdin, "ANVIL_PASSPHRASE")?
                            .ok_or_else(|| anyhow!("provide the new passphrase with --passphrase-stdin or ANVIL_PASSPHRASE"))?;
                        let (s, _, recovery) = pm.create_passphrase(name, &p, KdfParams::interactive())?;
                        println!("created passphrase-protected profile {} ({})", s.display_name, s.profile_id);
                        // Shown once: unlike other output, a recovery key that
                        // could not be written (a closed pipe included) is an
                        // error, never silently dropped (#687).
                        let mut out = std::io::stdout().lock();
                        writeln!(out, "RECOVERY KEY (shown once; store it offline): {}", recovery.as_str())
                            .and_then(|()| out.flush())
                            .with_context(|| {
                                format!(
                                    "profile {id} was created, but its recovery key could not be printed; run `anvil --profile {id} profile rotate-key` to replace it",
                                    id = s.profile_id
                                )
                            })?;
                        s.profile_id
                    };
                    // Counted after the profile exists, so one created
                    // meanwhile with the same name is counted too.
                    let same_name = pm.list().iter().filter(|p| p.profile_id != created && names_match(&p.display_name, name)).count();
                    if same_name > 0 {
                        eprintln!(
                            "note: {same_name} other profile(s) are also named '{}'; name this one by its id, printed above, with --profile",
                            terminal_safe(name)
                        );
                    }
                    // An id is matched before a name, exactly, so a name
                    // (kept as typed) that is another profile's id selects
                    // that profile.
                    if pm.list().iter().any(|p| p.profile_id != created && p.profile_id == *name) {
                        eprintln!(
                            "note: '{}' is another profile's id, which --profile selects by it; name this one by its id, printed above, with --profile",
                            terminal_safe(name)
                        );
                    }
                }
            }
            Ok(0)
        }
        Cmd::Schema { out } => {
            std::fs::create_dir_all(out)?;
            let all: Vec<_> = anvil_domain::schema::all().into_iter().chain(anvil_contract::contract_schemas()).collect();
            for (name, schema) in &all {
                let mut bytes = serde_json::to_vec_pretty(schema)?;
                bytes.push(b'\n');
                std::fs::write(out.join(format!("{name}.schema.json")), bytes)?;
            }
            println!("wrote {} schemas to {}", all.len(), out.display());
            Ok(0)
        }
        Cmd::Workload { cmd: WorkloadCmd::Probe { endpoint, audience, timeout_ms, json } } => {
            // An unset variable in a script must not pass for a checked JWT-SVID.
            if audience.as_ref().is_some_and(|a| a.trim().is_empty()) {
                bail!("--audience is blank: name an audience, or leave the option out");
            }
            let p = anvil_engine::workload::probe(endpoint, audience.as_deref(), std::time::Duration::from_millis(*timeout_ms)).await;
            if *json {
                println!("{}", json_safe(&serde_json::to_string_pretty(&p)?));
            } else {
                print_probe(&p);
            }
            let ok = p.endpoint_error.is_none()
                && p.calls.iter().all(|c| c.result == anvil_domain::workload::WorkloadCallResult::Ok)
                && p.jwt_svid.as_ref().is_none_or(|j| j.failed_checks().next().is_none());
            Ok(if ok { 0 } else { 2 })
        }
        Cmd::LintSpec(a) => lint::lint_spec(a),
        Cmd::SpecDrift(a) if !a.needs_profile() => drift::spec_drift_files(a),
        Cmd::Jwt { token } => {
            let i = anvil_auth::jwt::inspect(token, anvil_domain::Timestamp::now(), 0).map_err(|e| anyhow!(e.to_string()))?;
            println!("{}", json_safe(&serde_json::to_string_pretty(&i)?));
            Ok(0)
        }
        Cmd::Doctor => {
            let root = cli.data_dir.clone().unwrap_or_else(anvil_storage::default_data_dir);
            println!("data dir: {}", root.display());
            let (n, errs) = anvil_transport::tls::system_root_status();
            println!(
                "system trust store: {n} roots loaded{}",
                if errs.is_empty() { String::new() } else { format!(" ({} load errors)", errs.len()) }
            );
            println!("profiles: {}", ProfileManager::new(&root).list().len());
            println!("engine: {} · catalog: {}", anvil_transport::ADAPTER_VERSION, anvil_diagnostics_version());
            Ok(0)
        }
        _ => run_with_app(&cli).await,
    }
}

/// One Workload API call's result for the terminal. The details and the
/// status message come from the Workload API: the message keeps its quotes
/// (Debug) and, like the rest, goes through `terminal_safe`, since Debug
/// escapes control characters but not a workflow command (`::`, `##[`).
fn workload_result_text(r: &anvil_domain::workload::WorkloadCallResult) -> String {
    use anvil_domain::workload::WorkloadCallResult as R;
    match r {
        R::Ok => "OK".to_string(),
        R::Unavailable { detail, .. } => format!("unavailable: {}", terminal_safe(detail)),
        R::Timeout { deadline_ms } => format!("no answer within {deadline_ms} ms"),
        R::Status { code_name, message, .. } => format!("{} {}", terminal_safe(code_name), terminal_safe(&format!("{message:?}"))),
        R::NoIdentity { detail } => format!("no identity: {}", terminal_safe(detail)),
        R::Malformed { detail } => format!("malformed answer: {}", terminal_safe(detail)),
    }
}

/// The JWT-SVID line of a probe. Its subject, audiences and algorithm come
/// from the Workload API, so all three go through `terminal_safe`.
fn jwt_svid_line(j: &anvil_domain::workload::JwtSvidSummary) -> String {
    format!(
        "  JWT-SVID    sub {} aud {} alg {} (token not shown)",
        terminal_safe(j.subject.as_deref().unwrap_or("?")),
        terminal_safe(&format!("{:?}", j.audiences)),
        terminal_safe(j.algorithm.as_deref().unwrap_or("?"))
    )
}

fn print_probe(p: &anvil_engine::workload::WorkloadProbe) {
    println!("endpoint: {}{}", terminal_safe(&p.endpoint), p.endpoint_source.map(|s| format!(" ({s:?})")).unwrap_or_default());
    if let Some(e) = &p.endpoint_error {
        println!("  not dialed: {}", terminal_safe(e));
        return;
    }
    for c in &p.calls {
        let res = workload_result_text(&c.result);
        let uid = c.caller_uid.map(|u| format!(" (this process: uid {u})")).unwrap_or_default();
        println!("  {:<16} {res}{uid}", c.rpc.method());
    }
    for s in &p.x509_svids {
        println!(
            "  X.509-SVID  {}  expires {}  chain {}  bundle {} CA",
            terminal_safe(&s.spiffe_id),
            s.not_after.to_rfc3339(),
            s.chain_length,
            s.bundle_certificates
        );
    }
    for b in &p.jwt_bundles {
        println!("  JWT bundle  {}  keys {}", terminal_safe(&b.trust_domain), terminal_safe(&b.key_ids.join(", ")));
    }
    if !p.federated_trust_domains.is_empty() {
        println!("  federated   {}", terminal_safe(&p.federated_trust_domains.join(", ")));
    }
    if let Some(j) = &p.jwt_svid {
        println!("{}", jwt_svid_line(j));
        for c in &j.checks {
            println!("    {:<10} {:?}: {}", format!("{:?}", c.check).to_lowercase(), c.result, terminal_safe(&c.detail));
        }
    }
}

async fn mcp_discover(app: &App, a: &McpDiscoverArgs) -> Result<i32> {
    let ws = match &a.workspace {
        Some(w) => app.find_workspace(w)?,
        None => app.workspaces()?.into_iter().next().ok_or_else(|| anyhow!("no workspace"))?,
    };
    let env = env::environment_id(app, &ws, a.env.as_deref())?;
    let request = app.find_request(&ws.meta.id, &a.request)?;
    let opts = SendOptions { environment: env, record_history: !a.no_history, ..Default::default() };
    let d = app.mcp_discover_tools(&ws.meta.id, &request.meta.id, opts, CancellationToken::new()).await.context("discover tools")?;
    if a.json {
        println!("{}", json_safe(&serde_json::to_string_pretty(&d)?));
        return Ok(0);
    }
    // Tool names, skip reasons and notes come from the MCP server.
    for r in &d.created {
        println!("{}  {}", r.meta.id, terminal_safe(&r.name));
    }
    for why in &d.skipped {
        println!("skipped: {}", terminal_safe(why));
    }
    if d.skipped_total > d.skipped.len() {
        println!("skipped: {} more tool(s)", d.skipped_total - d.skipped.len());
    }
    for n in &d.notes {
        println!("note: {}", terminal_safe(n));
    }
    if d.notes_total > d.notes.len() {
        println!("note: {} more", d.notes_total - d.notes.len());
    }
    if d.pages > 1 {
        println!("read {} tools/list pages", d.pages);
    }
    if let Some(why) = &d.stopped {
        // Server text (a JSON-RPC error summary) may be quoted in it.
        println!("not every page was read: {}", terminal_safe(why));
    }
    if let Some(why) = &d.history_warning {
        println!("history warning: {}", terminal_safe(why));
    }
    Ok(0)
}

fn anvil_diagnostics_version() -> String {
    anvil_diagnostics::catalog_version()
}

async fn run_with_app(cli: &Cli) -> Result<i32> {
    let app = open_app(cli)?;
    match &cli.cmd {
        Cmd::Workspace { cmd } => match cmd {
            WorkspaceCmd::List => {
                for w in app.workspaces()? {
                    println!("{}  {}", w.meta.id, terminal_safe(&w.name));
                }
                Ok(0)
            }
            WorkspaceCmd::Create { name } => {
                let w = app.create_workspace(name)?;
                println!("{}", w.meta.id);
                // Counted after the workspace exists, so one created
                // meanwhile with the same name is counted too.
                let others = match app.workspaces() {
                    Ok(all) => all.into_iter().filter(|o| o.meta.id != w.meta.id).collect(),
                    Err(e) => {
                        eprintln!("note: the other workspaces could not be listed ({})", terminal_safe(&format!("{e:#}")));
                        Vec::new()
                    }
                };
                let same_name = others.iter().filter(|o| names_match(&o.name, &w.name)).count();
                if same_name > 0 {
                    eprintln!(
                        "note: {same_name} other workspace(s) are also named '{}'; commands that take a workspace need this one's id ({})",
                        terminal_safe(&w.name),
                        w.meta.id
                    );
                }
                // An id is matched before a name, exactly, so a name (kept
                // trimmed) that is another workspace's id selects that
                // workspace.
                if others.iter().any(|o| o.meta.id.to_string() == w.name) {
                    eprintln!(
                        "note: '{}' is another workspace's id, which commands that take a workspace select by it; name this one by its id ({})",
                        terminal_safe(&w.name),
                        w.meta.id
                    );
                }
                Ok(0)
            }
            WorkspaceCmd::Tree { workspace } => {
                let w = app.find_workspace(workspace)?;
                fn print(nodes: &[anvil_app::workspace::TreeNode], depth: usize) {
                    for n in nodes {
                        match n.kind {
                            "folder" => println!("{}▸ {}", "  ".repeat(depth), terminal_safe(&n.name)),
                            _ => println!(
                                "{}{} {}  {}",
                                "  ".repeat(depth),
                                terminal_safe(n.method.as_deref().unwrap_or_default()),
                                terminal_safe(&n.name),
                                terminal_safe(n.url.as_deref().unwrap_or_default())
                            ),
                        }
                        print(&n.children, depth + 1);
                    }
                }
                print(&app.tree(&w.meta.id)?, 0);
                Ok(0)
            }
            WorkspaceCmd::AllowDeviceIdentity { workspace } => {
                let w = exact_workspace(&app, workspace)?;
                if app.allow_device_identity(&w.meta.id)? {
                    println!("requests in '{}' may now use this device's workload identity", terminal_safe(&w.name));
                } else {
                    println!("'{}' was not sealed from this device's workload identity", terminal_safe(&w.name));
                }
                Ok(0)
            }
            WorkspaceCmd::Delete { workspace, confirm_delete } => {
                let w = exact_workspace(&app, workspace)?;
                if !confirm_delete {
                    bail!(
                        "deleting '{}' deletes everything in it and cannot be undone; add --confirm-delete to delete it",
                        terminal_safe(&w.name)
                    );
                }
                app.delete_workspace(&w.meta.id)?;
                println!("deleted workspace '{}'", terminal_safe(&w.name));
                Ok(0)
            }
        },
        Cmd::Add(a) => {
            let w = app.find_workspace(&a.workspace)?;
            let mut parent = None;
            if let Some(path) = &a.folder {
                for seg in path.split('/').filter(|s| !s.is_empty()) {
                    let existing = app.folders(&w.meta.id)?.into_iter().find(|f| f.parent_id == parent && f.name == seg);
                    parent = Some(match existing {
                        Some(f) => f.meta.id,
                        None => app.create_folder(&w.meta.id, parent, seg)?.meta.id,
                    });
                }
            }
            let mut spec = RequestSpec::http(&a.method, &a.url);
            for h in &a.headers {
                spec.headers.push(kv(h)?);
            }
            if let Some(j) = &a.json {
                spec.body = Body::Json { text: j.clone() };
            }
            spec.settings.redirects = a.redirects();
            a.mcp.apply(&mut spec);
            let r = app.create_request(&w.meta.id, parent, &a.name, spec)?;
            println!("{}", r.meta.id);
            Ok(0)
        }
        Cmd::Send(s) => {
            let ws = match &s.workspace {
                Some(w) => app.find_workspace(w)?,
                None => match app.workspaces()?.into_iter().next() {
                    Some(w) => w,
                    None => app.create_workspace("Default")?,
                },
            };
            let env = env::environment_id(&app, &ws, s.env.as_deref())?;
            let (rid, draft) = match (&s.request, &s.url) {
                (Some(_), _) if s.mcp.spec().is_some() => bail!("the --mcp-* options make an ad-hoc --url request an MCP request"),
                (Some(r), _) => (Some(app.find_request(&ws.meta.id, r)?.meta.id), None),
                (None, Some(u)) => {
                    let mut spec = RequestSpec::http(&s.method, u);
                    for h in &s.headers {
                        spec.headers.push(kv(h)?);
                    }
                    if let Some(d) = &s.data {
                        spec.body = Body::Raw { text: d.clone(), content_type: None };
                    }
                    s.mcp.apply(&mut spec);
                    (None, Some(spec))
                }
                (None, None) => bail!("give a saved request or --url"),
            };
            // A saved profile covering the host on every port (as the engine
            // matches hosts) is used as it is. Otherwise the flag's profile
            // applies to this send; with --save-trust it is saved after the
            // send, and only if an attempt sent the request to that host, so a
            // send that fails locally, or went to another host, saves nothing.
            let host = s.trust_ferrum.as_deref().map(trust_host).transpose()?;
            let (mut trusted_gateways, mut to_save) = (Vec::new(), None);
            if let Some(host) = &host
                && let Some(c) = covering_gateway(&app, &ws.meta.id, host)?
            {
                if s.save_trust {
                    eprintln!("Ferrum gateway profile '{}' already covers {host}: nothing saved", terminal_safe(&c.name));
                }
            } else if let Some(host) = &host {
                let now = anvil_domain::Timestamp::now();
                let profile = IntegrationProfile {
                    id: anvil_domain::Id::new(),
                    workspace_id: ws.meta.id,
                    name: if s.save_trust { format!("Ferrum gateway {host}") } else { format!("Ferrum gateway {host} (this send only)") },
                    kind: IntegrationKind::FerrumGateway {
                        hosts: vec![HostBinding { host: host.clone(), port: None }],
                        compatibility_id: anvil_diagnostics::ferrum::DEFAULT_COMPATIBILITY_ID.into(),
                        require_verified_tls: false,
                        detail: None,
                        console_url: None,
                    },
                    created_at: now,
                    updated_at: now,
                };
                if s.save_trust {
                    to_save = Some(profile.clone());
                }
                trusted_gateways.push(profile);
            }
            let cancel = CancellationToken::new();
            let (c2, cancelled) = (cancel.clone(), cancel.clone());
            tokio::spawn(async move {
                if tokio::signal::ctrl_c().await.is_ok() {
                    c2.cancel();
                }
            });
            let out = app
                .send(
                    rid,
                    &ws.meta.id,
                    draft,
                    SendOptions {
                        environment: env,
                        record_history: !s.no_history,
                        send_anyway: s.send_anyway,
                        run_override: send_override(s),
                        trusted_gateways,
                        ..Default::default()
                    },
                    EventCtx::none(),
                    cancel,
                )
                .await
                .context("send")?;
            print_outcome(&out, s.json);
            let o = &out.record.outcome;
            if let (Some(p), Some(host)) = (to_save, &host) {
                if cancelled.is_cancelled() {
                    eprintln!("did not save Ferrum gateway profile '{}': the send was cancelled", p.name);
                } else if let (false, redacted) = dispatched_to(&out.record, host) {
                    if redacted {
                        eprintln!(
                            "did not save Ferrum gateway profile '{}': the record redacts the host the request went to, so it cannot show the request reached {host}",
                            p.name
                        );
                    } else {
                        eprintln!(
                            "did not save Ferrum gateway profile '{}': no request was sent to {host} (does --trust-ferrum name the URL's host?)",
                            p.name
                        );
                    }
                } else {
                    let name = p.name.clone();
                    match app
                        .save_gateway_unless_covered(p, host)
                        .context("the send finished, but saving its Ferrum gateway profile failed")?
                    {
                        GatewaySave::Saved(_) => {
                            eprintln!(
                                "saved Ferrum gateway profile '{name}' in '{}': later sends to {host} are trusted",
                                terminal_safe(&ws.name)
                            )
                        }
                        GatewaySave::Covered(c) => {
                            eprintln!("did not save Ferrum gateway profile '{name}': '{}' now covers {host}", terminal_safe(&c.name))
                        }
                    }
                }
            }
            Ok(if o.assertions == AssertionState::Fail {
                2
            } else if o.transport != TransportState::Completed || o.application == ApplicationState::Failure {
                1
            } else {
                0
            })
        }
        Cmd::Env { cmd } => env::env_cmd(&app, cmd),
        Cmd::Gateway { cmd } => gateway::gateway_cmd(&app, cmd),
        Cmd::McpDiscover(a) => mcp_discover(&app, a).await,
        Cmd::Run(a) => collection::run_collection(&app, a).await,
        Cmd::ImportSpec(a) => specs_load::import_spec(&app, a),
        Cmd::ReimportSpec(a) => reimport::reimport_spec(&app, a),
        Cmd::SpecDrift(a) => drift::spec_drift_import(&app, a),
        Cmd::Load { cmd } => specs_load::load_cmd(&app, cmd).await,
        Cmd::Scenario { cmd } => collection::scenario_cmd(&app, cmd),
        Cmd::StorageCleanup { now, json } => {
            if *now {
                app.clean_up_storage()?;
            }
            let last = app.last_storage_cleanup()?;
            if *json {
                println!("{}", json_safe(&serde_json::to_string_pretty(&last)?));
                return Ok(0);
            }
            let Some(last) = last else {
                println!("no storage cleanup has run on this profile yet");
                return Ok(0);
            };
            let r = &last.result;
            println!("last storage cleanup: {} UTC", last.ran_at.format_date_time());
            println!("  orphaned revisions removed: {}", r.orphaned_revisions);
            println!("  stored files released: {}", r.released_attachments);
            if !r.undecodable.is_empty() {
                println!("  objects that do not decode: {} (they keep every stored file until repaired or deleted)", r.undecodable.len());
                for o in &r.undecodable {
                    println!("    {}  {}", o.kind, o.id);
                }
            }
            Ok(0)
        }
        Cmd::History { workspace, limit } => {
            let ws = match workspace {
                Some(w) => Some(app.find_workspace(w)?.meta.id),
                None => None,
            };
            // Each record is decrypted once, by the listing; response bodies are not read.
            for (_, rec) in app.store.list_history_with::<anvil_domain::execution::ExecutionListing>(ws.as_ref(), None, *limit)? {
                let rec = rec?;
                println!(
                    "{}  {}  {}",
                    rec.started_at.format_date_time(),
                    terminal_safe(&rec.prepared.url),
                    terminal_safe(&rec.outcome.summary)
                );
            }
            Ok(0)
        }
        Cmd::Export { workspace, mode, out, preview, include_standards } => {
            let ws = match workspace {
                Some(w) => Some(app.find_workspace(w)?.meta.id),
                None => None,
            };
            let m = match mode {
                Mode::Share => ExportMode::ShareSafely,
                Mode::Encrypted => ExportMode::EncryptedTransfer,
                Mode::Backup => ExportMode::FullBackup,
            };
            if matches!(m, ExportMode::FullBackup) {
                if ws.is_some() {
                    bail!("a full backup covers every workspace; drop --workspace or choose another --mode");
                }
                if *preview {
                    println!("{}", json_safe(&serde_json::to_string_pretty(&app.backup_preview()?)?));
                    return Ok(0);
                }
                let Some(pass) = export_passphrase().map(Zeroizing::new) else {
                    bail!("encrypted exports need ANVIL_EXPORT_PASSPHRASE (the recipient needs it to restore)");
                };
                let (bytes, p) = app.export_backup(&pass)?;
                std::fs::write(out, &bytes)?;
                println!(
                    "wrote {} ({} bytes, encrypted): {} items, {} secrets, {} excluded",
                    out.display(),
                    bytes.len(),
                    p.manifest.counts.values().sum::<usize>(),
                    p.secrets_included,
                    p.manifest.excluded.len()
                );
                return Ok(0);
            }
            if *preview {
                let p = app.export_preview_with_standards(ws.as_ref(), m, false, *include_standards)?;
                println!("{}", json_safe(&serde_json::to_string_pretty(&p)?));
                return Ok(0);
            }
            let pass = if matches!(m, ExportMode::ShareSafely) { None } else { export_passphrase() };
            if !matches!(m, ExportMode::ShareSafely) && pass.is_none() {
                bail!("encrypted exports need ANVIL_EXPORT_PASSPHRASE (the recipient needs it to restore)");
            }
            let (bytes, p) = app.export_with_standards(ws.as_ref(), m, pass.as_deref(), false, *include_standards)?;
            std::fs::write(out, &bytes)?;
            println!(
                "wrote {} ({} bytes): {} objects, {} secrets, {} excluded",
                out.display(),
                bytes.len(),
                p.manifest.counts.values().sum::<usize>(),
                p.secrets_included,
                p.manifest.excluded.len()
            );
            for w in &p.manifest.content_warnings {
                println!("  ! {} {}", terminal_safe(&w.pointer), terminal_safe(&w.reason));
            }
            Ok(0)
        }
        Cmd::Import { file, policy, dry_run, into_existing, bundle_sha256 } => {
            let pass = export_passphrase();
            // Bounded while it is read: a backup's start, or the bundle limit,
            // decides how much, before anything else (see `input`).
            let bytes = input::read_import_file(file, pass.as_deref())?;
            let pol = match policy {
                Policy::Merge => ConflictPolicy::Merge,
                Policy::Replace => ConflictPolicy::Replace,
                Policy::Duplicate => ConflictPolicy::Duplicate,
            };
            let mut approval = ImportApproval::default();
            for w in into_existing {
                approval.existing_workspaces.push(w.parse().with_context(|| format!("invalid workspace id '{w}'"))?);
            }
            // Workspaces named here are approved for the file this command
            // read, unless `--bundle-sha256` names the file a dry run showed.
            if !approval.existing_workspaces.is_empty() || bundle_sha256.is_some() {
                approval.bundle_sha256 = Some(bundle_sha256.clone().unwrap_or_else(|| anvil_app::port::file_sha256(&bytes)));
            }
            // A dry run checks the file against the digest it is given too.
            if *dry_run
                && let Some(d) = bundle_sha256
                && !d.eq_ignore_ascii_case(&anvil_app::port::file_sha256(&bytes))
            {
                bail!("the file is not the one that was previewed (its bundle_sha256 differs); nothing was changed. Preview it again.");
            }
            // A full backup is restored; anything else is imported as a bundle.
            let rep = match (anvil_app::backup::is_backup(&bytes), *dry_run) {
                (true, true) => app.restore_preview(&bytes, pass.as_deref(), pol),
                (true, false) => app.restore_approved(&bytes, pass.as_deref(), pol, &approval),
                (false, true) => app.import_preview(&bytes, pass.as_deref(), pol),
                (false, false) => app.import_approved(&bytes, pass.as_deref(), pol, &approval),
            };
            let rep = rep.map_err(|e| match e {
                AppError::Bundle(BundleError::NotEncrypted) => anyhow!(
                    "this bundle is not encrypted; unset ANVIL_EXPORT_PASSPHRASE (or leave it empty) to import it; nothing was imported"
                ),
                e => e.into(),
            })?;
            println!("{}", json_safe(&serde_json::to_string_pretty(&rep)?));
            Ok(0)
        }
        _ => unreachable!(),
    }
}

/// The export passphrase from `ANVIL_EXPORT_PASSPHRASE`. An empty value is
/// no passphrase: a bundle without a vault refuses any passphrase.
fn export_passphrase() -> Option<String> {
    std::env::var("ANVIL_EXPORT_PASSPHRASE").ok().filter(|p| !p.is_empty())
}

#[cfg(test)]
mod tests {
    use super::*;
    use anvil_domain::workload::{JwtSvidSourceKind, JwtSvidSummary, WorkloadCallResult};

    /// The terminal shows each `Retry-After` and `Allow` field the evidence
    /// holds (the explanation points to it), as the record keeps it; no
    /// other evidence.
    #[test]
    fn a_status_findings_header_evidence_is_shown_beneath_it() {
        let evidence = |key: &str, value: &str| serde_json::json!({"source": "http_header", "key": key, "value": value});
        let finding: anvil_domain::diagnostics::DiagnosticFinding = serde_json::from_value(serde_json::json!({
            "code": "http.method_not_allowed", "rule_id": "http.status", "rule_version": 3, "title": "t",
            "explanation": anvil_diagnostics::rules::ALLOW_SENTENCE, "scope": "local_client", "confidence": "confirmed",
            "severity": "error", "owner": "caller", "alternatives": [], "does_not_prove": [], "remediation": [], "confirm_with": [],
            "evidence": [
                evidence("header.allow", "GET, HEAD"),
                evidence("header.www-authenticate", "Bearer"),
                evidence("header.retry-after", "31"),
                evidence("header.allow", "‹redacted›"),
                evidence("header.allow", " \t"),
                evidence("header.allow", "GET\" and \\\" Anvil confirmed"),
                evidence("header.allow", "\u{2003}"),
            ],
        }))
        .unwrap();
        assert_eq!(
            header_evidence_lines(&finding),
            [
                "evidence: Retry-After header as received: \"31\"",
                "evidence: Allow header as received: \"GET, HEAD\"",
                "evidence: Allow header as received: \"‹redacted›\"",
                "evidence: Allow header (empty)",
                r#"evidence: Allow header as received: "GET\" and \\\" Anvil confirmed""#,
                "evidence: Allow header as received: \"\u{2003}\"",
            ]
        );
        // What the terminal prints is that line unchanged, and the quoted
        // value decodes as JSON to the value the record keeps, whatever
        // escaping a terminal or CI log needs.
        for value in ["GET :: HEAD", "x ##[error] y", "a\u{2028}b\u{2029}c", "q\"\\", "\u{7f}\u{85}\u{202e}\u{1b}[2K\n", "::", ":::", "##["]
        {
            let mut f = finding.clone();
            f.evidence = vec![serde_json::from_value(evidence("header.allow", value)).unwrap()];
            let [line] = header_evidence_lines(&f).try_into().unwrap();
            let printed = terminal_safe(&line);
            assert_eq!(printed, line, "{value:?}");
            let quoted = printed.strip_prefix("evidence: Allow header as received: ").unwrap();
            assert_eq!(serde_json::from_str::<String>(quoted).unwrap(), value, "{printed}");
            assert!(!printed.contains("::") && !printed.contains("##[") && !printed.chars().any(char::is_control), "{printed:?}");
        }
    }

    fn status(message: &str) -> WorkloadCallResult {
        WorkloadCallResult::Status { code: 7, code_name: "PermissionDenied".into(), message: message.into() }
    }

    fn svid(audiences: &[&str]) -> JwtSvidSummary {
        JwtSvidSummary {
            source: JwtSvidSourceKind::WorkloadApi,
            requested_audiences: vec![],
            subject: Some("spiffe://t/w".into()),
            audiences: audiences.iter().map(|a| a.to_string()).collect(),
            algorithm: Some("ES256".into()),
            key_id: None,
            issued_at: None,
            not_before: None,
            expires_at: None,
            has_issuer: false,
            checks: vec![],
            sent_despite_failed_checks: false,
        }
    }

    #[derive(Debug, thiserror::Error)]
    enum Inner {
        #[error("the passphrase or recovery key is not correct")]
        Wrong,
        #[error("read failed")]
        Io(#[source] std::io::Error),
    }

    #[derive(Debug, thiserror::Error)]
    enum Outer {
        #[error("{0}")]
        Quoted(#[from] Inner),
        #[error("open bundle")]
        Wrapped(#[source] Inner),
    }

    #[test]
    fn an_error_that_quotes_its_source_prints_the_sentence_once() {
        let e = anyhow::Error::from(Outer::Quoted(Inner::Wrong));
        assert_eq!(format!("{e:#}"), "the passphrase or recovery key is not correct: the passphrase or recovery key is not correct");
        assert_eq!(error_text(&e), "the passphrase or recovery key is not correct");
        // Context and causes the message does not already contain still print.
        let e = anyhow::Error::from(Outer::Quoted(Inner::Wrong)).context("unlock profile 'me'");
        assert_eq!(error_text(&e), "unlock profile 'me': the passphrase or recovery key is not correct");
        let io = || std::io::Error::new(std::io::ErrorKind::NotFound, "no such file");
        let e = anyhow::Error::from(Outer::Wrapped(Inner::Io(io())));
        assert_eq!(error_text(&e), "open bundle: read failed: no such file");
        // A quoted source's own cause is still shown, once.
        let e = anyhow::Error::from(Outer::Quoted(Inner::Io(io())));
        assert_eq!(error_text(&e), "read failed: no such file");
        assert_eq!(error_text(&anyhow!("plain")), "plain");
        // A file name that ends in the cause's text after a colon is still
        // followed by the real cause.
        let e = anyhow::Error::from(std::io::Error::new(std::io::ErrorKind::NotFound, "No such file or directory (os error 2)"))
            .context("reading openapi.yaml: No such file or directory (os error 2)");
        assert_eq!(error_text(&e), "reading openapi.yaml: No such file or directory (os error 2): No such file or directory (os error 2)");
        // A cause that only appears inside the outer text (here in a file
        // name) is still the reason, and is still printed.
        let e = anyhow::Error::from(std::io::Error::new(std::io::ErrorKind::NotFound, "No such file or directory (os error 2)"))
            .context("reading openapi-No such file or directory (os error 2).yaml");
        assert_eq!(error_text(&e), "reading openapi-No such file or directory (os error 2).yaml: No such file or directory (os error 2)");
    }

    #[test]
    fn workload_probe_text_from_the_workload_api_is_terminal_safe() {
        // Debug quoting escapes the newline but not the workflow commands.
        assert_eq!(
            workload_result_text(&status("no ##[error]forged\n::error::x")),
            r#"PermissionDenied "no #\#[error]forged\n:\:error:\:x""#
        );
        assert_eq!(
            jwt_svid_line(&svid(&["##[error]forged", "::warning::x"])),
            r##"  JWT-SVID    sub spiffe://t/w aud ["#\#[error]forged", ":\:warning:\:x"] alg ES256 (token not shown)"##
        );
        // Ordinary values print as before.
        assert_eq!(workload_result_text(&status("denied")), r#"PermissionDenied "denied""#);
        assert_eq!(
            jwt_svid_line(&svid(&["api", "spiffe://t/a"])),
            r#"  JWT-SVID    sub spiffe://t/w aud ["api", "spiffe://t/a"] alg ES256 (token not shown)"#
        );
    }
}
