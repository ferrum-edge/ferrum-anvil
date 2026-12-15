//! `anvil import-spec` and `anvil load …`.

use anvil_app::App;
use anvil_app::specs::SpecTarget;
use anvil_contract::{json_safe, terminal_safe as t};
use anvil_domain::Id;
use anvil_domain::load::{AbortRule, ConnectionMode, LoadPlan, RunCompletion, Stage, Workload};
use anvil_domain::workspace::names_match;
use anvil_import::{GroupBy, ImportOptions, SampleMode};
use anyhow::{Context, Result, anyhow, bail};
use clap::{Args, Subcommand, ValueEnum};
use std::io::Read;
use std::path::{Path, PathBuf};

/// Fixed, non-secret mode flag: `anvil` re-launches itself as the load
/// worker; the job travels on stdin only.
pub const LOAD_WORKER_FLAG: &str = "--anvil-load-worker";

#[derive(Clone, Copy, ValueEnum)]
pub enum BodyMode {
    Sample,
    Blank,
}

#[derive(Clone, Copy, ValueEnum)]
pub enum Grouping {
    Tags,
    Paths,
}

// Exactly one target: a workspace, or `--new-workspace` (a flag, which names
// the workspace after the source and takes no value). Passing both is a usage
// error, not a workspace argument silently ignored.
#[derive(Args)]
#[command(group = clap::ArgGroup::new("target").required(true).args(["workspace", "new_workspace"]))]
pub struct ImportSpecArgs {
    /// Target workspace (id, or a name no other workspace has). Not with `--new-workspace`.
    workspace: Option<String>,
    /// OpenAPI/Swagger, WSDL, Postman, Insomnia, HAR or a file with a cURL command; `-` reads stdin.
    #[arg(long)]
    file: PathBuf,
    /// Create a new workspace named after the source instead of naming a target workspace (takes no value).
    #[arg(long)]
    new_workspace: bool,
    #[arg(long, value_enum, default_value = "sample")]
    bodies: BodyMode,
    #[arg(long, value_enum, default_value = "tags")]
    group_by: Grouping,
    /// Include optional parameters/fields.
    #[arg(long)]
    include_optional: bool,
    /// Keep literal credentials found in HAR/cURL/Postman/Insomnia (default: placeholders).
    #[arg(long)]
    include_credentials: bool,
    /// Which OpenAPI server / Swagger scheme becomes the environment.
    #[arg(long, default_value_t = 0)]
    server: usize,
    /// Print the preview report and stop.
    #[arg(long)]
    dry_run: bool,
}

/// The most `anvil import-spec` reads of a source.
const MAX_SPEC_SOURCE_BYTES: u64 = 32 * 1024 * 1024;

/// The source `file` names (`-` is stdin) and its name. Bounded while it is
/// read, so a pipe or a file that grows is not buffered past the limit.
pub(crate) fn read_spec_source(file: &Path) -> Result<(Vec<u8>, String)> {
    let too_large = || anyhow!("the source is larger than 32 MiB");
    if file.as_os_str() == "-" {
        let mut v = Vec::new();
        std::io::stdin().take(MAX_SPEC_SOURCE_BYTES + 1).read_to_end(&mut v)?;
        if v.len() as u64 > MAX_SPEC_SOURCE_BYTES {
            return Err(too_large());
        }
        return Ok((v, "stdin".to_string()));
    }
    let bytes = crate::input::read_file_within(file, MAX_SPEC_SOURCE_BYTES)
        .with_context(|| format!("reading {}", file.display()))?
        .ok_or_else(too_large)?;
    Ok((bytes, file.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_else(|| "source".into())))
}

pub fn import_spec(app: &App, a: &ImportSpecArgs) -> Result<i32> {
    let (bytes, name) = read_spec_source(&a.file)?;
    let opts = ImportOptions {
        mode: match a.bodies {
            BodyMode::Sample => SampleMode::Sample,
            BodyMode::Blank => SampleMode::Blank,
        },
        group_by: match a.group_by {
            Grouping::Tags => GroupBy::Tags,
            Grouping::Paths => GroupBy::Paths,
        },
        include_optional: a.include_optional,
        include_credentials: a.include_credentials,
        server_index: a.server,
        ..ImportOptions::default()
    };
    // Resolved once, before a dry run too: a named target must name one
    // workspace, as it would for the import itself.
    let target = match (a.new_workspace, a.workspace.as_deref()) {
        (true, _) => Some(SpecTarget::NewWorkspace),
        (false, Some(ws)) => Some(SpecTarget::Workspace { workspace_id: app.find_workspace(ws)?.meta.id }),
        (false, None) => None,
    };
    if a.dry_run {
        let p = app.spec_preview(&bytes, &opts)?;
        println!("{}", json_safe(&serde_json::to_string_pretty(&p)?));
        return Ok(0);
    }
    let target = target.ok_or_else(|| anyhow!("name a workspace or pass --new-workspace"))?;
    let r = app.spec_import(&bytes, &name, &opts, target)?;
    // The import is committed: what follows only reads for display, and a
    // failed read is a note, never a failed command a script would retry.
    println!("imported {} request(s) into workspace {} (import {}); nothing was sent", r.requests, r.workspace_id, r.import_id);
    let hints = app.workspace(&r.workspace_id).map_err(anyhow::Error::from).and_then(|ws| fill_in_hints(app, &r, &ws, a.server));
    let lines = match hints {
        Ok(lines) => lines,
        Err(e) => {
            eprintln!("note: the import's environments could not be listed ({}); `anvil env list` shows them", t(&crate::error_text(&e)));
            r.report.required_variables.iter().map(fill_in_line).collect()
        }
    };
    for l in &lines {
        println!("{l}");
    }
    for w in r.report.unsupported.iter().take(20) {
        println!("  not imported: {} ({})", t(&w.message), t(&w.pointer));
    }
    Ok(0)
}

/// The "fill in" line of a variable the import asks for.
fn fill_in_line(v: &anvil_import::RequiredVariable) -> String {
    format!("  fill in {{{{{}}}}}{} — {}", t(&v.name), if v.secret { " (secret)" } else { "" }, t(&v.reason))
}

/// After an import, the lines to print: the workspace's name, the
/// environments it brought and,
/// for each variable to fill in, a ready-to-run `anvil env set` command.
/// `server` is the import's `--server`: under an import root, the
/// environment of that index in the source's order is the one to fill in.
fn fill_in_hints(
    app: &App,
    r: &anvil_app::specs::SpecImported,
    ws: &anvil_domain::workspace::Workspace,
    server: usize,
) -> Result<Vec<String>> {
    let mut out = vec![format!("  workspace: '{}'", t(&ws.name))];
    // All of a new workspace's environments, or those its import root lists,
    // in the root's order, which is the source's (OpenAPI: its servers'). An
    // import root's apply only when chosen.
    let all = app.environments(&r.workspace_id)?;
    let envs: Vec<_> = match r.root_folder_id {
        Some(root) => {
            app.folder(&root)?.import_environment_ids.iter().filter_map(|id| all.iter().find(|e| e.meta.id == *id).cloned()).collect()
        }
        None => crate::env::sorted(all.clone()),
    };
    let active = envs.iter().find(|e| ws.active_environment_id == Some(e.meta.id));
    if !envs.is_empty() {
        let names = envs.iter().map(|e| format!("'{}'", t(&e.name))).collect::<Vec<_>>().join(", ");
        match active {
            Some(a) => out.push(format!("  environments: {names} ('{}' is active)", t(&a.name))),
            None => out.push(format!("  environments: {names} (not active here: pick one with --env, or `anvil env use`)")),
        }
    }
    // The workspace and environment are named by id when the name is
    // shared, reads as an id, or is not a plain argument (`shell_arg`).
    let by_name = |name: &str, id: &Id, same: usize| match shell_arg(name) {
        Some(arg) if same == 1 && name.parse::<Id>().is_err() => arg,
        _ => id.to_string(),
    };
    let same_ws = app.workspaces()?.iter().filter(|w| names_match(&w.name, &ws.name)).count();
    let ws_arg = by_name(&ws.name, &ws.meta.id, same_ws);
    let env_arg = match (active, envs.get(server).or(envs.first())) {
        (None, Some(e)) => {
            let same = all.iter().filter(|x| names_match(&x.name, &e.name)).count();
            format!(" --env {}", by_name(&e.name, &e.meta.id, same))
        }
        _ => String::new(),
    };
    for v in &r.report.required_variables {
        out.push(fill_in_line(v));
        // A variable whose name is not a plain argument gets no command.
        let Some(var) = shell_arg(&v.name).filter(|_| !envs.is_empty()) else { continue };
        let value = if v.secret { " --secret --value-stdin" } else { " <value>" };
        out.push(format!("    anvil env set {ws_arg} {var}{env_arg}{value}"));
    }
    if envs.is_empty() && !r.report.required_variables.is_empty() {
        if r.root_folder_id.is_some() {
            // An import root resolves only its own scope: an environment
            // created here would not apply to it.
            out.push(
                "  the import brought no environment, and its requests resolve only their own scope: set them on its folder in the desktop app, or import it with --new-workspace"
                    .to_string(),
            );
        } else {
            out.push(format!(
                "  the import brought no environment for them: `anvil env create {ws_arg} <name> --use` adds one and `anvil env set` fills it in"
            ));
        }
    }
    Ok(out)
}

/// `s` as one argument that reads the same in a POSIX shell, PowerShell and
/// `cmd.exe`: as is, or double-quoted when it has spaces. `None` when it has
/// anything else, starts with `-` (an option) or is empty.
fn shell_arg(s: &str) -> Option<String> {
    let plain = |c: char| c.is_ascii_alphanumeric() || "_.-:/".contains(c);
    if s.is_empty() || s.starts_with('-') || s.trim() != s || !s.chars().all(|c| plain(c) || c == ' ') {
        return None;
    }
    Some(if s.contains(' ') { format!("\"{s}\"") } else { s.to_string() })
}

#[derive(Subcommand)]
pub enum LoadCmd {
    /// Create a load plan over saved requests (a chain executed per iteration).
    /// Every request must produce the same load unit (HTTP requests, unary gRPC
    /// calls, gRPC or SSE streams, WebSocket sessions, TCP or UDP/DTLS
    /// exchanges, MCP sessions); unsupported combinations are refused before
    /// any traffic.
    Create {
        workspace: String,
        name: String,
        /// Saved request (id, name or Folder/Path/Name); repeat for a chain.
        #[arg(long = "request", required = true)]
        requests: Vec<String>,
        /// Closed workload: virtual users (held for --duration).
        #[arg(long, conflicts_with_all = ["rate", "iterations"])]
        vus: Option<u64>,
        /// Open workload: arrivals per second (held for --duration).
        #[arg(long, conflicts_with_all = ["vus", "iterations"])]
        rate: Option<u64>,
        /// Fixed iteration count (with --concurrency).
        #[arg(long, conflicts_with_all = ["vus", "rate"])]
        iterations: Option<u64>,
        /// Seconds --vus or --rate is held at its target, from the start.
        #[arg(long, default_value_t = 30)]
        duration: u64,
        #[arg(long, default_value_t = 10)]
        concurrency: u64,
        #[arg(long, default_value_t = 1000)]
        max_in_flight: u64,
        #[arg(long, default_value_t = 0)]
        warmup: u64,
        /// Abort when failures exceed this percentage over a 10 s window.
        #[arg(long, value_parser = clap::value_parser!(u32).range(0..=100))]
        abort_failure_pct: Option<u32>,
        /// Open a new connection for every unit (default: reuse per virtual
        /// user where the protocol allows it — HTTP and gRPC).
        #[arg(long)]
        fresh: bool,
    },
    /// Show what a plan measures (its load unit) or why it is refused; nothing is sent.
    Check { workspace: String, plan: String },
    /// List load plans.
    List { workspace: String },
    /// Show the destinations and planned load (nothing is sent).
    Preflight { workspace: String, plan: String },
    /// Mark a reviewed load plan as yours so it can run (imported plans start
    /// untrusted). Without --reviewed, shows the plan's destinations and
    /// planned load and a review code; with the code, marks exactly that
    /// version trusted. Nothing is sent.
    Trust {
        workspace: String,
        plan: String,
        /// The review code a previous `anvil load trust` printed for this plan.
        #[arg(long)]
        reviewed: Option<String>,
    },
    /// Run a plan in a worker process. Requires --i-am-authorized.
    Run {
        workspace: String,
        plan: String,
        /// Confirms you own the destinations or are authorized to load-test them.
        #[arg(long)]
        i_am_authorized: bool,
        #[arg(long)]
        json: Option<PathBuf>,
        #[arg(long)]
        html: Option<PathBuf>,
        #[arg(long)]
        csv: Option<PathBuf>,
    },
    /// List saved load reports.
    Reports { workspace: String },
    /// Export a plan as an Apache JMeter test plan (.jmx) for `jmeter -n`,
    /// with its dataset as `<name>.dataset.csv` next to it. Settings JMeter
    /// cannot reproduce are refused (exit 3) or listed; a request Anvil sends
    /// with certificate verification is refused, because JMeter accepts any
    /// certificate. Nothing is sent.
    ExportJmx {
        workspace: String,
        plan: String,
        /// The .jmx file to write.
        #[arg(long)]
        out: PathBuf,
        /// Write the plan's secrets to this new properties file (owner-only)
        /// for `jmeter -q`. Without it the .jmx names the properties and
        /// nothing holds their values.
        #[arg(long)]
        secrets_file: Option<PathBuf>,
        /// Also write the export report (mapping, differences, properties) as JSON.
        #[arg(long)]
        report: Option<PathBuf>,
        /// Replace an existing `<name>.dataset.csv` beside the plan.
        #[arg(long)]
        force: bool,
    },
    /// Import a JMeter result file (CSV or XML JTL) as a load report.
    ImportJtl {
        workspace: String,
        /// The .jtl file JMeter wrote with -l.
        #[arg(long)]
        file: PathBuf,
        /// The load plan the JMeter test plan was exported from (name or id):
        /// the report then compares with that plan's Anvil runs.
        #[arg(long)]
        plan: Option<String>,
        /// The JMeter version that produced the file (a JTL does not record it).
        #[arg(long)]
        jmeter_version: Option<String>,
        /// Seconds from the first sample excluded from the metrics (default:
        /// the plan's warmup).
        #[arg(long)]
        warmup: Option<u64>,
        #[arg(long)]
        json: Option<PathBuf>,
        #[arg(long)]
        html: Option<PathBuf>,
    },
}

#[cfg(unix)]
fn is_socket(m: &std::fs::Metadata) -> bool {
    std::os::unix::fs::FileTypeExt::is_socket(&m.file_type())
}

#[cfg(not(unix))]
fn is_socket(_: &std::fs::Metadata) -> bool {
    false
}

/// Whether `path` can be written, checked before a load run sends anything
/// (#715). Nothing is changed: an existing file is opened for writing without
/// truncating it (as the report write will, so an append-only file fails
/// here), and a file that does not exist is created only to find out, then
/// removed. A socket is refused. A pipe or device is left to the write
/// itself (opening it would signal its reader), and so is a dangling symlink
/// (the write creates its target; probing through it would leave the wrong
/// file behind).
fn writable(path: &Path) -> std::io::Result<()> {
    use std::io::ErrorKind;
    match std::fs::metadata(path) {
        Ok(m) if m.is_dir() => Err(std::io::Error::other("it is a directory")),
        // `create` too, as the write opens it: a kernel that refuses O_CREAT
        // on another user's file in a sticky directory refuses it here.
        Ok(m) if m.is_file() => std::fs::OpenOptions::new().write(true).create(true).truncate(false).open(path).map(drop),
        Ok(m) if is_socket(&m) => Err(std::io::Error::other("it is a socket")),
        Ok(_) => Ok(()),
        Err(e) if e.kind() == ErrorKind::NotFound => {
            if std::fs::symlink_metadata(path).is_ok() {
                return Ok(());
            }
            std::fs::OpenOptions::new().write(true).create_new(true).open(path)?;
            // A file that can be created but not removed again is refused:
            // the check must not leave anything behind.
            std::fs::remove_file(path).map_err(|e| std::io::Error::new(e.kind(), format!("a check file there could not be removed: {e}")))
        }
        Err(e) => Err(e),
    }
}

/// The code `anvil load trust` prints for what it showed: the stored plan,
/// every request it sends as stored, and the summary lines, so a code
/// reviewed for one version does not trust another (#714).
fn review_code(app: &App, p: &LoadPlan, shown: &[String]) -> Result<String> {
    use sha2::{Digest, Sha256};
    let mut h = Sha256::new();
    let mut part = |bytes: &[u8]| {
        h.update(bytes);
        h.update([0u8]);
    };
    part(serde_json::to_vec(&canonical(serde_json::to_value(p)?))?.as_slice());
    let mut ids: Vec<Id> = p.chain.clone();
    for s in &p.mix {
        if !ids.contains(&s.request_id) {
            ids.push(s.request_id);
        }
    }
    for id in ids {
        part(serde_json::to_vec(&canonical(serde_json::to_value(app.request(&id)?)?))?.as_slice());
    }
    for l in shown {
        part(l.as_bytes());
    }
    let mut code = String::with_capacity(16);
    for b in h.finalize().iter().take(8) {
        use std::fmt::Write as _;
        let _ = write!(code, "{b:02x}");
    }
    Ok(code)
}

/// `v` with every object's keys sorted, so its bytes do not depend on the
/// order a map was filled in.
fn canonical(v: serde_json::Value) -> serde_json::Value {
    use serde_json::Value;
    match v {
        Value::Object(m) => {
            let mut m: serde_json::Map<String, Value> = m.into_iter().map(|(k, v)| (k, canonical(v))).collect();
            m.sort_keys();
            Value::Object(m)
        }
        Value::Array(a) => Value::Array(a.into_iter().map(canonical).collect()),
        v => v,
    }
}

/// `s` as one shell word for a command line the user copies.
fn shell_word(s: &str) -> String {
    if !s.is_empty() && s.chars().all(|c| c.is_ascii_alphanumeric() || "-_./:".contains(c)) {
        s.to_string()
    } else {
        format!("'{}'", t(s).replace('\'', "'\\''"))
    }
}

/// The load plan of `ws` that `key` names: its exact id, or its name with case
/// ignored ([`names_match`]) when no other plan of `ws` has it. An id wins: a
/// `key` that is one plan's id and another's name finds the id's owner.
fn find_plan(app: &App, ws: &Id, key: &str) -> Result<LoadPlan> {
    let mut all = app.load_plans(ws)?;
    if let Some(i) = all.iter().position(|p| p.id.to_string() == key) {
        return Ok(all.swap_remove(i));
    }
    let mut named: Vec<LoadPlan> = all.into_iter().filter(|p| names_match(&p.name, key)).collect();
    match named.len() {
        1 => Ok(named.remove(0)),
        0 => bail!("load plan '{}' not found", t(key)),
        n => bail!(
            "{n} load plans are named '{}'; name the one you mean by its id: {}",
            t(key),
            named.iter().map(|p| p.id.to_string()).collect::<Vec<_>>().join(", ")
        ),
    }
}

pub async fn load_cmd(app: &App, cmd: &LoadCmd) -> Result<i32> {
    match cmd {
        LoadCmd::Create {
            workspace,
            name,
            requests,
            vus,
            rate,
            iterations,
            duration,
            concurrency,
            max_in_flight,
            warmup,
            abort_failure_pct,
            fresh,
        } => {
            let ws = app.find_workspace(workspace)?.meta.id;
            let mut chain = Vec::new();
            for r in requests {
                chain.push(app.find_request(&ws, r)?.meta.id);
            }
            // A held target: an instantaneous step to it, then a hold. The
            // schedule ramps from 0 before the first timed stage, so a single
            // `{duration, target}` stage would ramp instead of hold.
            let stage = |target: u64| vec![Stage { duration_secs: 0, target }, Stage { duration_secs: *duration, target }];
            let workload = match (vus, rate, iterations) {
                (Some(v), _, _) => Workload::ClosedVirtualUsers { stages: stage(*v), think_time_ms: 0 },
                (_, Some(r), _) => Workload::OpenArrivalRate { stages: stage(*r), max_in_flight: *max_in_flight },
                (_, _, Some(n)) => Workload::Iterations { iterations: *n, concurrency: *concurrency },
                _ => bail!("choose --vus, --rate or --iterations"),
            };
            let abort = match abort_failure_pct {
                Some(p) if *p > 100 => bail!("--abort-failure-pct must be between 0 and 100 (got {p})"),
                Some(p) => Some(AbortRule { max_failure_permille: p * 10, window_secs: 10 }),
                None => None,
            };
            let now = anvil_domain::Timestamp::now();
            let p = LoadPlan {
                id: Id::new(),
                workspace_id: ws,
                name: name.clone(),
                workload,
                chain,
                mix: vec![],
                dataset_id: None,
                environment_id: None,
                connection_mode: if *fresh { ConnectionMode::Fresh } else { ConnectionMode::Persistent },
                warmup_secs: *warmup,
                abort,
                seed: 1,
                trusted: true,
                created_at: now,
                updated_at: now,
            };
            let p = app.save_load_plan(p)?;
            println!("created load plan {} ({})", p.name, p.id);
            let check = app.load_plan_check(&p)?;
            match (&check.unit_label, &check.refusal) {
                (_, Some(r)) => println!("  refused for load: {}", t(&r.to_string())),
                (Some(label), None) => println!("  load unit: {label}"),
                _ => {}
            }
            Ok(0)
        }
        LoadCmd::Check { workspace, plan } => {
            let ws = app.find_workspace(workspace)?.meta.id;
            let p = find_plan(app, &ws, plan)?;
            let check = app.load_plan_check(&p)?;
            println!("{}", json_safe(&serde_json::to_string_pretty(&check)?));
            Ok(if check.refusal.is_some() { 3 } else { 0 })
        }
        LoadCmd::List { workspace } => {
            let ws = app.find_workspace(workspace)?.meta.id;
            for p in app.load_plans(&ws)? {
                println!("{}  {}{}", p.id, t(&p.name), if p.trusted { "" } else { "  (imported — review before running)" });
            }
            Ok(0)
        }
        LoadCmd::Preflight { workspace, plan } => {
            let ws = app.find_workspace(workspace)?.meta.id;
            let p = find_plan(app, &ws, plan)?;
            println!("{}", json_safe(&serde_json::to_string_pretty(&app.load_preflight(&p)?)?));
            Ok(0)
        }
        LoadCmd::Trust { workspace, plan, reviewed } => {
            let ws = app.find_workspace(workspace)?.meta.id;
            let p = find_plan(app, &ws, plan)?;
            // What is being trusted, before it is: the summary `run` shows
            // before it starts, and how long the load is held.
            let pre = app.load_preflight(&p)?;
            let mut shown = vec![
                format!("destinations: {}", t(&pre.destinations.join(", "))),
                format!("workload: {}", t(&pre.workload)),
                // Destinations are listed once each; how many requests an
                // iteration sends is part of the load being trusted.
                if p.mix.is_empty() {
                    format!("each iteration sends: {} request{} in sequence", p.chain.len(), if p.chain.len() == 1 { "" } else { "s" })
                } else {
                    format!("each iteration sends: 1 request, chosen from {} weighted requests", p.mix.len())
                },
            ];
            if pre.max_duration_secs > 0 {
                shown.push(format!("duration: {} s (warm-up included)", pre.max_duration_secs));
            }
            shown.push(format!("load unit: {} — {}", pre.unit_label, pre.semantics.completed_means));
            shown.extend(pre.warnings.iter().map(|w| format!("warning: {}", t(w))));
            for l in &shown {
                eprintln!("{l}");
            }
            if p.trusted {
                println!("load plan '{}' is already trusted", t(&p.name));
                return Ok(0);
            }
            // The review step: trusting takes the code of exactly what was
            // shown (this plan as stored, and the summary above), so a plan
            // replaced after the user reviewed it is not trusted unseen.
            let code = review_code(app, &p, &shown)?;
            match reviewed {
                None => {
                    println!(
                        "load plan '{}' is not trusted yet; after reviewing the summary above, mark it as yours with: anvil load trust {} {} --reviewed {code}",
                        t(&p.name),
                        shell_word(workspace),
                        shell_word(plan)
                    );
                    Ok(0)
                }
                Some(r) if r.trim().to_ascii_lowercase() != code => {
                    eprintln!(
                        "refusing to trust: the load plan or what it sends changed since it was reviewed (review code now {code}); review the summary above and run the command again with the new code"
                    );
                    Ok(3)
                }
                Some(_) => {
                    let p = app.trust_load_plan(&p)?;
                    println!("load plan '{}' is now trusted", t(&p.name));
                    Ok(0)
                }
            }
        }
        LoadCmd::Run { workspace, plan, i_am_authorized, json, html, csv } => {
            let ws = app.find_workspace(workspace)?.meta.id;
            let selected = find_plan(app, &ws, plan)?;
            // Re-read the selected saved plan and capture its proof together.
            // The earlier selector result supplies only an ID, never workload.
            let (p, plan_authority) = app.load_plan_with_authority(&selected.id)?;
            if p.workspace_id != ws {
                bail!("the load plan belongs to another workspace");
            }
            let pre = app.load_preflight(&p)?;
            eprintln!("destinations: {}", t(&pre.destinations.join(", ")));
            eprintln!("workload: {}", t(&pre.workload));
            eprintln!("load unit: {} — {}", pre.unit_label, pre.semantics.completed_means);
            for w in &pre.warnings {
                eprintln!("warning: {}", t(w));
            }
            if !p.trusted {
                eprintln!(
                    "refusing to start: this load plan was imported and has not been reviewed; review it with 'anvil load preflight' and mark it as yours with 'anvil load trust'"
                );
                return Ok(3);
            }
            if !i_am_authorized {
                eprintln!(
                    "refusing to start: pass --i-am-authorized to confirm you own these destinations or are authorized to load-test them"
                );
                return Ok(3);
            }
            // A report file that cannot be written is refused now, before
            // anything is sent, not after the whole load (#715).
            for (option, path) in [("json", json), ("html", html), ("csv", csv)] {
                if let Some(path) = path
                    && let Err(e) = writable(path)
                {
                    eprintln!("refusing to start: --{option} {} cannot be written: {e}", t(&path.display().to_string()));
                    return Ok(3);
                }
            }
            plan_authority.check()?;
            let (job, job_authority) = app.worker_job_with_authority(&p, true)?;
            let exe = std::env::current_exe()?;
            plan_authority.check()?;
            job_authority.check()?;
            let mut c = anvil_load::LoadController::spawn_mode(&exe, Some(LOAD_WORKER_FLAG), &job).await?;
            let cancel = tokio_util::sync::CancellationToken::new();
            let c2 = cancel.clone();
            tokio::spawn(async move {
                if tokio::signal::ctrl_c().await.is_ok() {
                    c2.cancel();
                }
            });
            let mut stopping = false;
            let units = pre.semantics.unit_plural.clone();
            loop {
                tokio::select! {
                    p = c.next_progress() => match p {
                        Some(p) => {
                            let k = &p.snapshot.requests;
                            eprintln!(
                                "{:>5.0}s {units}: {:>9} started {:>9} completed {:>6} failed {:>8.1} iterations/s p95 {}",
                                p.elapsed_secs,
                                k.started,
                                k.completed,
                                anvil_load::distinct_failed_units(k, p.snapshot.latency_failure.count),
                                p.snapshot.achieved_rate_per_sec,
                                us_or_none(p.snapshot.latency_success.count, p.snapshot.latency_success.p95_us)
                            );
                        }
                        None => break,
                    },
                    _ = cancel.cancelled(), if !stopping => {
                        stopping = true;
                        eprintln!("stopping (draining in-flight requests)…");
                        c.cancel().await;
                    }
                }
            }
            let report = c.wait().await?;
            app.save_load_report(&report)?;
            // The report files first, each on its own: one that cannot be
            // written now (the path stopped being writable during the run)
            // does not keep the others from being written, and the run is
            // not reported as never started (#715).
            let mut write_errors: Vec<(&str, &PathBuf, std::io::Error)> = Vec::new();
            type Output<'a> = (&'a str, &'a Option<PathBuf>, &'a dyn Fn() -> String);
            let outputs: [Output<'_>; 3] = [
                ("json", json, &|| anvil_load::report::to_json(&report)),
                ("html", html, &|| anvil_load::html::to_html(&report)),
                ("csv", csv, &|| anvil_load::report::summary_csv(&report)),
            ];
            for (option, path, text) in outputs {
                if let Some(path) = path
                    && let Err(e) = std::fs::write(path, text())
                {
                    write_errors.push((option, path, e));
                }
            }
            let (k, u) = (&report.counts, &report.requests);
            println!(
                "{:?}{}: iterations {} started, {} completed, {} transport failures, {} timeouts, {} application failures, {} assertion failures, {} dropped; {:.1}/s; success p50 {} p95 {} p99 {}",
                report.completion,
                if report.partial { " (partial)" } else { "" },
                k.started,
                k.completed,
                k.transport_failures,
                k.timeouts,
                k.application_failures,
                k.assertion_failures,
                k.dropped,
                report.achieved_rate_per_sec,
                us_or_none(report.latency_success.count, report.latency_success.p50_us),
                us_or_none(report.latency_success.count, report.latency_success.p95_us),
                us_or_none(report.latency_success.count, report.latency_success.p99_us)
            );
            // The unit ledger: an iteration that stopped at a later step's
            // timeout or transport failure counts as that terminal in the
            // iteration ledger, so an earlier step's assertion or application
            // failure shows only here.
            println!(
                "  sends: {} started, {} completed, {} transport failures, {} timeouts, {} application failures, {} assertion failures",
                u.started, u.completed, u.transport_failures, u.timeouts, u.application_failures, u.assertion_failures
            );
            if let Some(m) = &report.protocol_metrics {
                for l in anvil_load::report::protocol_lines(m) {
                    println!("  {l}");
                }
            }
            for n in &report.notes {
                println!("  note: {}", t(n));
            }
            // A report file that could not be written is reported after the
            // summary, so it does not hide the result (#715).
            for (option, path, e) in &write_errors {
                eprintln!(
                    "error: writing --{option} {}: {e}; the load report is saved in the workspace ({})",
                    t(&path.display().to_string()),
                    report.run_id
                );
            }
            let write_failed = !write_errors.is_empty();
            // The CLI convention (`send`, `run`): an assertion failure wins
            // over every other failure. Decided per unit (send), not per
            // iteration: in a chain, step 1's failed assertion still counts
            // when step 2 then times out.
            let failed = u.transport_failures + u.timeouts + u.application_failures > 0;
            Ok(if u.assertion_failures > 0 {
                2
            } else if report.completion != RunCompletion::Completed || report.partial || failed || write_failed {
                1
            } else {
                0
            })
        }
        LoadCmd::ExportJmx { workspace, plan, out, secrets_file, report, force } => {
            let ws = app.find_workspace(workspace)?.meta.id;
            let p = find_plan(app, &ws, plan)?;
            crate::jmeter::export_jmx(app, &p, out, secrets_file.as_deref(), report.as_deref(), *force)
        }
        LoadCmd::ImportJtl { workspace, file, plan, jmeter_version, warmup, json, html } => {
            let ws = app.find_workspace(workspace)?.meta.id;
            let plan = match plan {
                Some(key) => Some(find_plan(app, &ws, key)?),
                None => None,
            };
            crate::jmeter::import_jtl(
                app,
                crate::jmeter::ImportArgs {
                    ws,
                    file,
                    plan,
                    jmeter_version: jmeter_version.clone(),
                    warmup: *warmup,
                    json: json.as_deref(),
                    html: html.as_deref(),
                },
            )
        }
        LoadCmd::Reports { workspace } => {
            let ws = app.find_workspace(workspace)?.meta.id;
            for r in app.load_reports(&ws)? {
                println!(
                    "{}  {}  {}  {}  {:?}{}  {:.1}/s  p95 {}  {} failed",
                    r.run_id,
                    r.started_at.format_date_time(),
                    t(&r.plan_name),
                    anvil_load::protocol::label(r.unit),
                    r.completion,
                    if r.partial { " (partial)" } else { "" },
                    r.achieved_rate_per_sec,
                    r.p95_us.map(|v| format!("{v} µs")).unwrap_or_else(|| "— (no successful units)".into()),
                    r.failures
                );
            }
            Ok(0)
        }
    }
}

/// A success-latency value, or "—" when no send succeeded (never "0 µs").
fn us_or_none(count: u64, us: u64) -> String {
    if count == 0 { "—".into() } else { format!("{us} µs") }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn import_spec_takes_a_workspace_or_new_workspace_never_both() {
        use clap::error::ErrorKind;
        use clap::{CommandFactory, Parser};
        let parse = |rest: &[&str]| {
            let mut args = vec!["anvil", "import-spec", "--file", "openapi.yaml"];
            args.extend_from_slice(rest);
            crate::Cli::try_parse_from(args)
        };
        // A workspace name next to --new-workspace is refused, not dropped (#603).
        for rest in [&["--new-workspace", "SpecWs"][..], &["SpecWs", "--new-workspace"][..]] {
            let err = parse(rest).err().unwrap_or_else(|| panic!("{rest:?} parsed"));
            assert_eq!(err.kind(), ErrorKind::ArgumentConflict, "{err}");
            assert!(err.use_stderr(), "a usage error (exit 3): {err}");
        }
        let err = parse(&[]).err().expect("no target parsed");
        assert_eq!(err.kind(), ErrorKind::MissingRequiredArgument, "{err}");
        assert!(parse(&["SpecWs"]).is_ok());
        assert!(parse(&["--new-workspace"]).is_ok());

        let mut cli = crate::Cli::command();
        let usage = cli.find_subcommand_mut("import-spec").unwrap().render_usage().to_string();
        assert!(usage.contains("<WORKSPACE|--new-workspace>"), "{usage}");
    }

    #[test]
    fn a_spec_source_over_the_limit_is_refused_unread() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("openapi.json");
        std::fs::File::create(&path).unwrap().set_len(MAX_SPEC_SOURCE_BYTES + 1).unwrap();
        let err = read_spec_source(&path).unwrap_err();
        assert!(err.to_string().contains("larger than 32 MiB"), "{err:#}");
    }

    #[cfg(unix)]
    #[test]
    fn a_spec_source_pipe_is_read_only_to_the_limit() {
        use crate::input::{fifo_with, within_seconds, writer_done};
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("openapi.json");
        let writer = fifo_with(&path, MAX_SPEC_SOURCE_BYTES as usize + 4096);
        let err = within_seconds(move || read_spec_source(&path)).unwrap_err();
        assert!(err.to_string().contains("larger than 32 MiB"), "a pipe has no size to check first: {err:#}");
        writer_done(writer);

        let path = dir.path().join("small.json");
        let writer = fifo_with(&path, 10);
        let (bytes, name) = within_seconds(move || read_spec_source(&path)).unwrap();
        assert_eq!((bytes, name.as_str()), (vec![b'a'; 10], "small.json"));
        writer_done(writer);
    }
}
