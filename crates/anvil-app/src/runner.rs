//! Collection runs over the encrypted store: scenarios, ad-hoc folder runs,
//! datasets and saved run reports.
//!
//! Each step goes through the same [`App::build_context`] as a manual Send
//! (snapshotted once at run start, so a run uses a frozen environment), is
//! executed by the shared engine and recorded in history like a normal send.
//! The finished [`RunReport`] is stored encrypted (`run_report` objects,
//! newest [`MAX_RUN_REPORTS`] per workspace kept). A run reads and writes
//! the store off the async runtime (see [`crate::off_runtime`]).

use crate::exec::SendOptions;
use crate::workspace::release_held_attachment_in;
use crate::{App, AppError, Result};
use anvil_domain::Id;
use anvil_domain::runner::{FailOn, RunReport};
use anvil_domain::workspace::{Dataset, DatasetFormat, Meta, Scenario, ScenarioStep};
use anvil_engine::{ExecutionContext, ExecutionOutput};
use anvil_runner::{ProvidedStep, RunDataset, RunEventSink, RunOptions, RunPlan, StepError, StepProvider};
use anvil_storage::kind;
use std::collections::{BTreeSet, HashMap};
use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;
use tokio_util::sync::CancellationToken;

/// Saved run reports kept per workspace (oldest removed first).
pub const MAX_RUN_REPORTS: usize = 100;

/// One request a run sends: its id, its name, the frozen context the run
/// sends it with (before the run's own values are layered over it), and the
/// names of the values extracted by steps that run before it in the same
/// iteration and import scope (at any of its positions).
#[derive(Clone)]
pub struct RunValueStep {
    pub request_id: Id,
    pub name: String,
    pub context: ExecutionContext,
    pub extracted: Vec<String>,
}

/// Most run-value names a caller checks a step against one by one. A step
/// that sees more is asked about without that check, so
/// [`RunValueStep::in_order`] copies at most one name past it into each step.
pub const MAX_RUN_VALUE_NAMES: usize = 64;

impl RunValueStep {
    /// The steps of a run that sends `sent` in this order in each iteration
    /// (each with its id, name and context), each request once, in the order
    /// first sent. A value one step extracts is visible to the later steps
    /// of its iteration in the same import scope, so a request sent more
    /// than once sees what was extracted before its last position. Each
    /// step holds at most [`MAX_RUN_VALUE_NAMES`] + 1 of those names, so a
    /// long run does not copy a growing set into every step; a step that
    /// holds more than [`MAX_RUN_VALUE_NAMES`] sees at least that many.
    pub fn in_order(sent: &[(Id, &str, &ExecutionContext)]) -> Vec<RunValueStep> {
        // The names extracted so far in the iteration, per import scope.
        let mut so_far: HashMap<Option<Id>, BTreeSet<&str>> = HashMap::new();
        let mut out: Vec<RunValueStep> = Vec::new();
        let mut index: HashMap<Id, usize> = HashMap::new();
        for &(request_id, name, context) in sent {
            let extracted: Vec<String> = so_far
                .get(&context.scope)
                .map(|names| names.iter().take(MAX_RUN_VALUE_NAMES + 1).map(|n| n.to_string()).collect())
                .unwrap_or_default();
            match index.get(&request_id) {
                Some(&i) => out[i].extracted = extracted,
                None => {
                    index.insert(request_id, out.len());
                    out.push(RunValueStep { request_id, name: name.to_string(), context: context.clone(), extracted });
                }
            }
            so_far.entry(context.scope).or_default().extend(context.spec.extractions.iter().map(|x| x.variable.as_str()));
        }
        out
    }
}

/// What a run can put over the saved requests it sends, for a caller that
/// checks it before anything is sent ([`RunSettings::check_run_values`]):
/// each request the run sends, with the values extracted before it, and the
/// columns of the run's dataset, each a variable of every step outside a
/// sealed import root.
#[derive(Clone)]
pub struct RunValues {
    pub workspace_id: Id,
    pub steps: Vec<RunValueStep>,
    pub dataset_columns: Vec<String>,
}

/// What a [`RunValuesCheck`] returns.
pub type RunValuesFuture = Pin<Box<dyn Future<Output = Result<()>> + Send>>;

/// A caller's check of [`RunValues`] before a run sends anything (the
/// desktop's native confirmation). An error stops the run before its first
/// send, and the run fails with it.
pub type RunValuesCheck = Arc<dyn Fn(RunValues) -> RunValuesFuture + Send + Sync>;

/// Caller choices for a collection run.
#[derive(Clone)]
pub struct RunSettings {
    /// Environment (defaults to the workspace's active environment).
    pub environment: Option<Id>,
    /// Override the scenario's iteration count.
    pub iterations: Option<u32>,
    /// Override the scenario's `stop_on_failure` (folder runs default to false).
    pub stop_on_failure: Option<bool>,
    pub fail_on: FailOn,
    /// Run an untrusted (imported) scenario. Set only after the user
    /// confirmed it for this run; recorded in the report.
    pub allow_untrusted: bool,
    /// Dataset for this run, replacing the scenario's own dataset.
    pub dataset: Option<RunDataset>,
    /// Record each executed step in history (per the history policy).
    pub record_history: bool,
    /// Save the report in the encrypted store.
    pub persist_report: bool,
    pub seed: Option<u64>,
    pub events: Option<RunEventSink>,
    /// Pre-assigned run id (correlate live events with the saved report).
    pub run_id: Option<Id>,
    /// Checked with the frozen requests and dataset columns of the run once
    /// they are prepared, before anything is sent. The contexts it is given
    /// are the ones the run sends; each send checks that what they were
    /// built from is unchanged.
    pub check_run_values: Option<RunValuesCheck>,
}

impl Default for RunSettings {
    fn default() -> Self {
        RunSettings {
            environment: None,
            iterations: None,
            stop_on_failure: None,
            fail_on: FailOn::default(),
            allow_untrusted: false,
            dataset: None,
            record_history: true,
            persist_report: true,
            seed: None,
            events: None,
            run_id: None,
            check_run_values: None,
        }
    }
}

/// Each step's request name and frozen context, or why it cannot run.
type Steps = HashMap<Id, std::result::Result<(String, ExecutionContext), String>>;

/// Frozen per-run contexts built from the store at run start.
struct AppProvider<'a> {
    app: &'a App,
    steps: Steps,
    record_history: bool,
}

impl StepProvider for AppProvider<'_> {
    fn step(&self, request_id: &Id) -> std::result::Result<ProvidedStep, StepError> {
        if self.app.is_locked() {
            return Err(StepError::Fatal("Anvil was locked; the run stopped (runs stop on lock)".into()));
        }
        match self.steps.get(request_id) {
            Some(Ok((name, ctx))) => Ok(ProvidedStep { name: name.clone(), context: ctx.clone() }),
            Some(Err(e)) => Err(StepError::Step(e.clone())),
            None => Err(StepError::Step(format!("request {request_id} is not part of this run"))),
        }
    }

    fn record(&self, out: &ExecutionOutput) -> std::result::Result<(), StepError> {
        if !self.record_history {
            return Ok(());
        }
        // The runner calls this from its task, between two steps.
        crate::blocking_in_place(|| self.app.record(out)).map_err(|e| match e {
            AppError::Locked => StepError::Fatal("Anvil was locked; the run stopped (runs stop on lock)".into()),
            other => StepError::Step(other.to_string()),
        })
    }
}

fn run_error(e: anvil_runner::RunError) -> AppError {
    AppError::Invalid(e.to_string())
}

/// Prepare part of a run with `f` on a blocking thread (see
/// [`crate::off_runtime`]). A cancel returns `Canceled` at once, as for a
/// send: nothing has run yet, and what `f` prepares is dropped when it is done.
async fn prepare<T: Send + 'static>(cancel: &CancellationToken, f: impl FnOnce() -> Result<T> + Send + 'static) -> Result<T> {
    tokio::select! {
        biased;
        () = cancel.cancelled() => Err(AppError::Canceled),
        r = crate::off_runtime(f) => r,
    }
}

/// The [`RunValues`] of `plan`, whose requests are prepared as `steps`: each
/// enabled step that can be sent, in the order of each iteration (extracted
/// values never cross iterations). A plan over the runner's step limit, which
/// the runner refuses anyway, is refused here first.
fn run_values(plan: &RunPlan, steps: &Steps) -> Result<RunValues> {
    if plan.steps.len() > anvil_runner::MAX_STEPS {
        return Err(AppError::Invalid(format!("'{}' has {} steps; the limit is {}", plan.name, plan.steps.len(), anvil_runner::MAX_STEPS)));
    }
    let sent: Vec<(Id, &str, &ExecutionContext)> = plan
        .steps
        .iter()
        .filter(|step| step.enabled)
        .filter_map(|step| match steps.get(&step.request_id) {
            Some(Ok((name, context))) => Some((step.request_id, name.as_str(), context)),
            _ => None,
        })
        .collect();
    let steps = RunValueStep::in_order(&sent);
    let dataset_columns = plan.dataset.as_ref().map(|d| d.columns.clone()).unwrap_or_default();
    Ok(RunValues { workspace_id: plan.workspace_id, steps, dataset_columns })
}

impl App {
    // ------------------------------------------------------------ runs

    /// Run a saved scenario. Untrusted (imported) scenarios are refused
    /// unless `settings.allow_untrusted` is set after user confirmation.
    pub async fn run_scenario(&self, scenario_id: &Id, settings: RunSettings, cancel: CancellationToken) -> Result<RunReport> {
        if self.is_locked() {
            return Err(AppError::Locked);
        }
        let (app, scenario_id, dataset) = (self.shared(), *scenario_id, settings.dataset.clone());
        let (plan, authority) = prepare(&cancel, move || app.scenario_plan(&scenario_id, dataset)).await?;
        self.run_plan_guarded(plan, settings, cancel, Some(authority)).await
    }

    /// The plan of a saved scenario, with `dataset` in place of its own.
    fn scenario_plan(&self, scenario_id: &Id, dataset: Option<RunDataset>) -> Result<(RunPlan, crate::exec::AppContextAuthority)> {
        let (scenario, source, stored, names, authority) = self.read_context(|read| {
            let scenario: Scenario = read.get(kind::SCENARIO, scenario_id)?.ok_or_else(|| AppError::NotFound("scenario".into()))?;
            let (source, stored) = match (dataset.is_some(), scenario.dataset_id) {
                (false, Some(id)) => {
                    let d: Dataset = read.get(kind::DATASET, &id)?.ok_or_else(|| AppError::NotFound("dataset".into()))?;
                    if d.workspace_id != scenario.workspace_id {
                        return Err(AppError::Invalid("the dataset belongs to another workspace".into()));
                    }
                    let stored = match &d.attachment {
                        anvil_domain::request::AttachmentRef::Stored { sha256, .. } => Some(
                            crate::exec::attachment_for(read, sha256)?
                                .ok_or_else(|| AppError::NotFound(format!("the data of dataset '{}'", d.name)))?,
                        ),
                        anvil_domain::request::AttachmentRef::LinkedFile { path } => {
                            crate::exec::linked_permission(read, crate::linked_files::LinkedFileReferrer::Dataset { id }, path)?;
                            None
                        }
                    };
                    (Some(d), stored)
                }
                _ => (None, None),
            };
            let requests: Vec<anvil_domain::workspace::RequestDefinition> = read.candidates(kind::REQUEST, Some(&scenario.workspace_id))?;
            let names: HashMap<_, _> = requests.into_iter().map(|r| (r.meta.id, r.name)).collect();
            Ok((scenario, source, stored, names, self.context_authority(read)))
        })?;
        authority.check()?;
        let dataset = match (dataset, source) {
            (Some(d), _) => Some(d),
            (None, Some(d)) => {
                let bytes = match (stored, &d.attachment) {
                    (Some(bytes), _) => bytes,
                    (None, anvil_domain::request::AttachmentRef::LinkedFile { path }) => {
                        crate::linked_files::read_bound_file(path, crate::file_grants::FilePurpose::Dataset.max_read_bytes(), "dataset")?
                    }
                    _ => return Err(AppError::NotFound("dataset attachment".into())),
                };
                Some(RunDataset::parse(&d.name, d.format, &bytes, &d.sensitive_columns).map_err(|e| AppError::Invalid(e.to_string()))?)
            }
            _ => None,
        };
        authority.check()?;
        Ok((
            RunPlan::from_scenario(&scenario, &|id| names.get(id).cloned().unwrap_or_else(|| format!("missing request {id}")), dataset),
            authority,
        ))
    }

    /// Ad-hoc run of every request in a folder subtree (`None` = the whole
    /// workspace), in tree order (subfolders first, then requests, as shown
    /// in the sidebar).
    pub async fn run_folder(&self, ws: &Id, folder: Option<Id>, settings: RunSettings, cancel: CancellationToken) -> Result<RunReport> {
        if self.is_locked() {
            return Err(AppError::Locked);
        }
        let (app, ws, dataset) = (self.shared(), *ws, settings.dataset.clone());
        let (plan, authority) = prepare(&cancel, move || app.folder_plan(&ws, folder, dataset)).await?;
        self.run_plan_guarded(plan, settings, cancel, Some(authority)).await
    }

    /// The plan of an ad-hoc folder run, with `dataset`.
    fn folder_plan(&self, ws: &Id, folder: Option<Id>, dataset: Option<RunDataset>) -> Result<(RunPlan, crate::exec::AppContextAuthority)> {
        self.read_context(|read| {
            let _: anvil_domain::workspace::Workspace =
                read.get(kind::WORKSPACE, ws)?.ok_or_else(|| AppError::NotFound("workspace".into()))?;
            let ancestors = crate::exec::folders_for(read, ws, folder)?;
            let path = if folder.is_none() { "/".into() } else { ancestors.iter().map(|f| f.name.clone()).collect::<Vec<_>>().join("/") };
            fn flatten(
                read: &anvil_storage::ContextRead<'_, '_>,
                ws: &Id,
                parent: Option<Id>,
                depth: usize,
                out: &mut Vec<(Id, String)>,
            ) -> Result<()> {
                if depth > 64 {
                    return Ok(());
                }
                let folders: Vec<anvil_domain::workspace::Folder> =
                    read.query(kind::FOLDER, Some(ws), &[("/parent_id".into(), serde_json::to_value(parent)?)])?;
                for f in folders {
                    flatten(read, ws, Some(f.meta.id), depth + 1, out)?;
                }
                let requests: Vec<anvil_domain::workspace::RequestDefinition> =
                    read.query(kind::REQUEST, Some(ws), &[("/folder_id".into(), serde_json::to_value(parent)?)])?;
                out.extend(requests.into_iter().map(|r| (r.meta.id, r.name)));
                Ok(())
            }
            let mut requests = vec![];
            flatten(read, ws, folder, 0, &mut requests)?;
            if requests.is_empty() {
                return Err(AppError::Invalid(format!("folder '{path}' contains no requests")));
            }
            let mut plan = RunPlan::folder(*ws, folder, &path, requests);
            plan.dataset = dataset;
            Ok((plan, self.context_authority(read)))
        })
    }

    /// Run a prepared plan against this workspace's store.
    pub async fn run_plan(&self, plan: RunPlan, settings: RunSettings, cancel: CancellationToken) -> Result<RunReport> {
        self.run_plan_guarded(plan, settings, cancel, None).await
    }

    async fn run_plan_guarded(
        &self,
        plan: RunPlan,
        settings: RunSettings,
        cancel: CancellationToken,
        source_authority: Option<crate::exec::AppContextAuthority>,
    ) -> Result<RunReport> {
        let (app, environment, seed) = (self.shared(), settings.environment, settings.seed);
        let checked_values = settings.check_run_values.is_some();
        let (plan, mut steps, notes, values) = prepare(&cancel, move || {
            if let Some(proof) = &source_authority {
                proof.check()?;
            }
            let (plan, mut steps, notes) = app.run_steps(plan, environment, seed)?;
            if let Some(proof) = &source_authority {
                proof.check()?;
                for (_, ctx) in steps.values_mut().filter_map(|built| built.as_mut().ok()) {
                    crate::exec::guard_context(ctx, proof);
                }
            }
            let values = if checked_values { Some(run_values(&plan, &steps)?) } else { None };
            Ok((plan, steps, notes, values))
        })
        .await?;
        if let (Some(check), Some(values)) = (&settings.check_run_values, values) {
            tokio::select! {
                biased;
                () = cancel.cancelled() => return Err(AppError::Canceled),
                checked = check(values) => checked?,
            }
        }
        // Also after a check that asked the user: a change to what the
        // contexts were built from meanwhile refuses the run here.
        for (_, ctx) in steps.values_mut().filter_map(|built| built.as_mut().ok()) {
            ctx.secrets.validate_context().map_err(AppError::Invalid)?;
        }
        let provider = AppProvider { app: self, steps, record_history: settings.record_history };
        let run_opts = RunOptions {
            iterations: settings.iterations,
            stop_on_failure: settings.stop_on_failure,
            fail_on: settings.fail_on,
            allow_untrusted: settings.allow_untrusted,
            events: settings.events.clone(),
            run_id: settings.run_id,
            max_report_steps: None,
        };
        let mut report = anvil_runner::run(&self.engine, &provider, plan, run_opts, cancel).await.map_err(run_error)?;
        report.notes.extend(notes);
        if !settings.persist_report {
            return Ok(report);
        }
        let app = self.shared();
        let (mut report, saved) = crate::off_runtime(move || {
            let saved = app.save_run_report(&report);
            Ok((report, saved))
        })
        .await?;
        match saved {
            Ok(()) => {}
            // A run aborted by a lock still returns its partial report.
            Err(AppError::Locked) => report.notes.push("This report was not saved: Anvil is locked.".into()),
            Err(e) => return Err(e),
        }
        Ok(report)
    }

    /// Name the plan's environment (`environment`, else the workspace's
    /// active one) and snapshot every request it runs.
    fn run_steps(&self, mut plan: RunPlan, environment: Option<Id>, seed: Option<u64>) -> Result<(RunPlan, Steps, Vec<String>)> {
        self.read_context(|read| {
            let ws = read
                .get::<anvil_domain::workspace::Workspace>(kind::WORKSPACE, &plan.workspace_id)?
                .ok_or_else(|| AppError::NotFound("workspace".into()))?;
            let selected_env = environment.or(ws.active_environment_id);
            let environments: Vec<anvil_domain::workspace::Environment> = match selected_env {
                Some(id) => read
                    .get::<anvil_domain::workspace::Environment>(kind::ENVIRONMENT, &id)?
                    .filter(|e| e.workspace_id == ws.meta.id)
                    .into_iter()
                    .collect(),
                None => vec![],
            };
            let mut notes = Vec::new();
            let env = match selected_env {
                Some(eid) => match environments.iter().find(|e| e.meta.id == eid) {
                    Some(env) => Some(env),
                    None if environment == Some(eid) => return Err(AppError::NotFound("environment".into())),
                    None => {
                        notes.push("The workspace's selected environment no longer exists; no environment was used.".into());
                        None
                    }
                },
                None => None,
            };
            if let Some(env) = env {
                plan.environment_id = Some(env.meta.id);
                plan.environment_name = Some(env.name.clone());
            }
            // Snapshot every request once: the run uses a frozen environment and
            // request state. Relevant later edits refuse subsequent checked use.
            let env_id = env.map(|env| env.meta.id);
            let opts = SendOptions { environment: env_id, seed, ..Default::default() };
            let mut steps = HashMap::new();
            for st in plan.steps.iter().filter(|s| s.enabled) {
                if steps.contains_key(&st.request_id) {
                    continue;
                }
                let built = match read
                    .get::<anvil_domain::workspace::RequestDefinition>(kind::REQUEST, &st.request_id)
                    .map_err(AppError::from)
                    .and_then(|r| r.ok_or_else(|| AppError::NotFound("request".into())))
                {
                    Ok(r) if r.workspace_id != ws.meta.id => Err(format!("request '{}' belongs to another workspace", r.name)),
                    Ok(r) => {
                        let name = r.name.clone();
                        let request = Some(crate::exec::SavedRequest::Read(Box::new(r)));
                        match self.build_context_in(read, request, &ws.meta.id, None, &opts) {
                            Ok(ctx) => Ok((name, ctx)),
                            Err(AppError::Locked) => return Err(AppError::Locked),
                            Err(e) => Err(format!("request '{name}' cannot be prepared: {e}")),
                        }
                    }
                    Err(AppError::Locked) => return Err(AppError::Locked),
                    Err(AppError::NotFound(_)) => Err(format!("request {} no longer exists", st.request_id)),
                    Err(e) => Err(e.to_string()),
                };
                steps.insert(st.request_id, built);
            }
            let authority = self.context_authority(read);
            for (_, ctx) in steps.values_mut().filter_map(|built| built.as_mut().ok()) {
                crate::exec::guard_context(ctx, &authority);
            }
            Ok((plan, steps, notes))
        })
    }

    /// Resolve a folder by id or `Parent/Child` path (`/` or empty = root).
    pub fn find_folder(&self, ws: &Id, key: &str) -> Result<Option<Id>> {
        let key = key.trim();
        if key.is_empty() || key == "/" {
            return Ok(None);
        }
        let folders = self.folders(ws)?;
        if let Some(f) = folders.iter().find(|f| f.meta.id.to_string() == key) {
            return Ok(Some(f.meta.id));
        }
        let mut parent: Option<Id> = None;
        for seg in key.trim_matches('/').split('/').filter(|s| !s.is_empty()) {
            let children: Vec<&anvil_domain::workspace::Folder> = folders.iter().filter(|f| f.parent_id == parent).collect();
            let exact: Vec<_> = children.iter().filter(|f| f.name == seg).collect();
            let loose: Vec<_> = children.iter().filter(|f| f.name.eq_ignore_ascii_case(seg)).collect();
            let found = match (exact.as_slice(), loose.as_slice()) {
                ([one], _) | ([], [one]) => one.meta.id,
                ([], []) => return Err(AppError::NotFound(format!("folder '{key}'"))),
                _ => return Err(AppError::Invalid(format!("folder path '{key}' is ambiguous at '{seg}'; use the folder id"))),
            };
            parent = Some(found);
        }
        Ok(parent)
    }

    // ------------------------------------------------------------ reports

    /// Save (encrypted) and keep the newest [`MAX_RUN_REPORTS`] per workspace.
    pub fn save_run_report(&self, r: &RunReport) -> Result<()> {
        self.store.put(kind::RUN_REPORT, &r.run_id, Some(&r.workspace_id), None, r.started_at.unix_millis() as f64, r)?;
        let ws = r.workspace_id.to_string();
        let mut mine: Vec<_> =
            self.store.object_meta(kind::RUN_REPORT)?.into_iter().filter(|m| m.workspace_id.as_deref() == Some(&ws)).collect();
        if mine.len() > MAX_RUN_REPORTS {
            mine.sort_by(|a, b| b.sort_key.partial_cmp(&a.sort_key).unwrap_or(std::cmp::Ordering::Equal));
            for old in &mine[MAX_RUN_REPORTS..] {
                if let Ok(id) = old.id.parse::<Id>() {
                    self.store.delete(kind::RUN_REPORT, &id)?;
                }
            }
        }
        Ok(())
    }

    /// Saved run reports of a workspace, newest first.
    pub fn run_reports(&self, ws: &Id) -> Result<Vec<RunReport>> {
        let mut v: Vec<RunReport> = self.store.list(kind::RUN_REPORT, Some(ws))?;
        v.sort_by_key(|r| std::cmp::Reverse(r.started_at));
        Ok(v)
    }

    pub fn run_report(&self, id: &Id) -> Result<RunReport> {
        self.store.get(kind::RUN_REPORT, id)?.ok_or_else(|| AppError::NotFound("run report".into()))
    }

    pub fn delete_run_report(&self, id: &Id) -> Result<()> {
        self.store.delete(kind::RUN_REPORT, id)?;
        Ok(())
    }

    // ------------------------------------------------------------ scenarios

    pub fn scenario(&self, id: &Id) -> Result<Scenario> {
        self.store.get(kind::SCENARIO, id)?.ok_or_else(|| AppError::NotFound("scenario".into()))
    }

    /// Find a scenario by id or (case-insensitive) name.
    pub fn find_scenario(&self, ws: &Id, key: &str) -> Result<Scenario> {
        let all = self.scenarios(ws)?;
        if let Some(s) = all.iter().find(|s| s.meta.id.to_string() == key) {
            return Ok(s.clone());
        }
        let matches: Vec<&Scenario> = all.iter().filter(|s| s.name.eq_ignore_ascii_case(key.trim())).collect();
        match matches.as_slice() {
            [one] => Ok((*one).clone()),
            [] => Err(AppError::NotFound(format!("scenario '{key}'"))),
            _ => Err(AppError::Invalid(format!("'{key}' matches several scenarios; use the id"))),
        }
    }

    /// Create a scenario authored by the local user (trusted). Every step
    /// must reference a request of the same workspace.
    pub fn create_scenario(&self, ws: &Id, name: &str, steps: Vec<ScenarioStep>) -> Result<Scenario> {
        let s = self.new_scenario(ws, name, steps)?;
        self.update_scenario(s)
    }

    /// A new scenario authored by the local user (trusted), not yet saved:
    /// set its other fields, then validate and save it once with
    /// [`App::update_scenario`].
    pub fn new_scenario(&self, ws: &Id, name: &str, steps: Vec<ScenarioStep>) -> Result<Scenario> {
        self.workspace(ws)?;
        let name = name.trim();
        if name.is_empty() {
            return Err(AppError::Invalid("scenario name is empty".into()));
        }
        Ok(Scenario {
            meta: Meta::new(),
            workspace_id: *ws,
            name: name.into(),
            description: String::new(),
            steps,
            dataset_id: None,
            iterations: 0,
            stop_on_failure: false,
            trusted: true,
        })
    }

    /// Validate and save a scenario (steps and dataset in this workspace,
    /// within the runner's bounds). Does not change `trusted`.
    pub fn update_scenario(&self, mut s: Scenario) -> Result<Scenario> {
        if s.steps.len() > anvil_runner::MAX_STEPS {
            return Err(AppError::Invalid(format!("a scenario has at most {} steps", anvil_runner::MAX_STEPS)));
        }
        if s.iterations > anvil_runner::MAX_ITERATIONS {
            return Err(AppError::Invalid(format!("a scenario runs at most {} iterations", anvil_runner::MAX_ITERATIONS)));
        }
        for (i, st) in s.steps.iter().enumerate() {
            let r = self
                .request(&st.request_id)
                .map_err(|_| AppError::Invalid(format!("step {}: request {} does not exist", i + 1, st.request_id)))?;
            if r.workspace_id != s.workspace_id {
                return Err(AppError::Invalid(format!("step {}: request '{}' belongs to another workspace", i + 1, r.name)));
            }
            if st.delay_ms > anvil_runner::MAX_DELAY_MS {
                return Err(AppError::Invalid(format!("step {}: think time is limited to {} ms", i + 1, anvil_runner::MAX_DELAY_MS)));
            }
        }
        if let Some(d) = s.dataset_id {
            self.workspace_dataset(&s.workspace_id, &d)?;
        }
        s.meta.updated_at = anvil_domain::Timestamp::now();
        self.save_scenario(s)
    }

    /// Mark a reviewed scenario as trusted (explicit user action).
    pub fn trust_scenario(&self, id: &Id) -> Result<Scenario> {
        let mut s = self.scenario(id)?;
        s.trusted = true;
        s.meta.updated_at = anvil_domain::Timestamp::now();
        self.save_scenario(s)
    }

    pub fn delete_scenario(&self, id: &Id) -> Result<()> {
        self.store.delete(kind::SCENARIO, id)?;
        Ok(())
    }

    // ------------------------------------------------------------ datasets

    pub fn dataset(&self, id: &Id) -> Result<Dataset> {
        self.store.get(kind::DATASET, id)?.ok_or_else(|| AppError::NotFound("dataset".into()))
    }

    /// A dataset of workspace `ws`. One stored in another workspace is
    /// refused, never read: a scenario of an imported workspace can name
    /// the id of a dataset that an import kept in place (Merge).
    pub fn workspace_dataset(&self, ws: &Id, id: &Id) -> Result<Dataset> {
        let d = self.dataset(id)?;
        if d.workspace_id != *ws {
            return Err(AppError::Invalid("the dataset belongs to another workspace".into()));
        }
        Ok(d)
    }

    /// Validate (parse with the runner's bounds), store the bytes as a
    /// content-addressed attachment and save the dataset.
    pub fn create_dataset(
        &self,
        ws: &Id,
        name: &str,
        format: DatasetFormat,
        bytes: &[u8],
        sensitive_columns: Vec<String>,
    ) -> Result<Dataset> {
        self.workspace(ws)?;
        let name = name.trim();
        if name.is_empty() {
            return Err(AppError::Invalid("dataset name is empty".into()));
        }
        let parsed = RunDataset::parse(name, format, bytes, &sensitive_columns).map_err(|e| AppError::Invalid(e.to_string()))?;
        if !parsed.missing_sensitive_columns.is_empty() {
            return Err(AppError::Invalid(format!(
                "sensitive column(s) {} are not in dataset '{name}'",
                parsed.missing_sensitive_columns.join(", ")
            )));
        }
        let media = match format {
            DatasetFormat::Csv => "text/csv",
            DatasetFormat::Json => "application/json",
        };
        let attachment = self.put_attachment(name, bytes, Some(media.into()))?;
        self.save_dataset(Dataset {
            meta: Meta::new(),
            workspace_id: *ws,
            name: name.into(),
            format,
            attachment,
            sensitive_columns: parsed.sensitive_columns,
        })
    }

    /// Delete a dataset and release its stored file unless something else
    /// references it, in one write transaction. A file a user attached within
    /// [`crate::cleanup::ATTACHMENT_GRACE`] is kept, as a request delete
    /// keeps it: a request or dataset not saved yet may hold it.
    pub fn delete_dataset(&self, id: &Id) -> Result<()> {
        self.store.atomically(|s| {
            let d: Option<Dataset> = s.get(kind::DATASET, id)?;
            s.delete(kind::DATASET, id)?;
            crate::linked_files::drop_bindings_in(s, &std::collections::HashSet::from([*id]))?;
            if let Some(anvil_domain::request::AttachmentRef::Stored { sha256, .. }) = d.map(|d| d.attachment) {
                release_held_attachment_in(s, &sha256)?;
            }
            Ok(())
        })?;
        Ok(())
    }
}
