//! Load-test commands. Runs execute in a separate worker process (this same
//! executable re-launched with a fixed mode flag); the UI process only
//! relays throttled progress and stores the final report.

use crate::commands::{R, blocking, blocking_unchecked, e, id};
use crate::presence::NativePresence;
use crate::state::{DesktopState, LoadRunEntry, VaultId};
use anvil_app::file_grants::{FilePurpose, ReadFile};
use anvil_app::load::{LoadPlanCheck, LoadPreflight, LoadReportSummary, LoadRunGuard};
use anvil_app::{App, AppError};
use anvil_domain::Id;
use anvil_domain::load::{LoadPlan, LoadReport};
use anvil_domain::workspace::{Dataset, DatasetFormat};
use serde::Serialize;
use std::sync::Arc;
use tauri::{AppHandle, Emitter, Manager, State, Window};

pub const LOAD_WORKER_FLAG: &str = "--anvil-load-worker";

/// Why a run stopped when its workspace was deleted.
const WORKSPACE_DELETED: &str = "the load run's workspace was deleted; the run was stopped and its report was not kept";

/// What the window of another profile hears of a finished run.
const PROFILE_CLOSED: &str = "the profile the load run was started in was closed";

#[tauri::command]
pub fn load_plans(st: State<'_, DesktopState>, workspace_id: String) -> R<Vec<LoadPlan>> {
    st.app()?.load_plans(&id(&workspace_id)?).map_err(e)
}

/// Saving from the editor is the user's review: the plan becomes trusted.
#[tauri::command]
pub fn load_plan_save(st: State<'_, DesktopState>, mut plan: LoadPlan) -> R<LoadPlan> {
    plan.trusted = true;
    st.app()?.save_load_plan(plan).map_err(e)
}

#[tauri::command]
pub fn load_plan_delete(st: State<'_, DesktopState>, plan_id: String) -> R<()> {
    st.app()?.delete_load_plan(&id(&plan_id)?).map_err(e)
}

#[tauri::command]
pub fn load_preflight(st: State<'_, DesktopState>, plan_id: String) -> R<LoadPreflight> {
    let app = st.app()?;
    let p = app.load_plan(&id(&plan_id)?).map_err(e)?;
    app.load_preflight(&p).map_err(e)
}

/// What an edited (possibly unsaved) plan would measure, or its typed
/// refusal (LOAD-013). Nothing is sent.
#[tauri::command]
pub fn load_plan_check(st: State<'_, DesktopState>, plan: LoadPlan) -> R<LoadPlanCheck> {
    st.app()?.load_plan_check(&plan).map_err(e)
}

#[derive(Serialize, Clone)]
pub struct LoadProgressEvent {
    pub run_key: String,
    pub progress: anvil_load::Progress,
}

#[derive(Serialize, Clone)]
pub struct LoadFinishedEvent {
    pub run_key: String,
    pub run_id: Option<Id>,
    pub error: Option<String>,
}

/// Start a run after the user confirmed the preflight. Returns a run key
/// for progress events and cancellation. The report is saved only into the
/// profile the run started under. A plan whose dataset columns or extracted
/// values can change where a saved request sends its vault-backed authority
/// asks natively first (see `crate::run_values`).
#[tauri::command]
pub async fn load_run_start(
    st: State<'_, DesktopState>,
    handle: AppHandle,
    window: Window,
    plan_id: String,
    acknowledged: bool,
) -> R<String> {
    // Registered before the app is read (see `DesktopState::lock`), so a lock
    // or another profile opening from now on either refuses `app()` or stops
    // this run. The run's task owns the entry; an early return below retires it.
    let entry = LoadRunEntry::register(&st.load_runs);
    let seen = st.epoch();
    let app = st.app()?;
    let vault = VaultId::of(&app);
    let plan_id = id(&plan_id)?;
    // Prepared from the store, secrets and all, on a blocking thread. The run
    // is registered with the profile before its job is prepared, so a delete
    // of its workspace (or a lock) from then on stops it.
    let preparing = app.clone();
    let prepared = anvil_app::off_runtime(move || {
        let (plan, plan_authority) = preparing.load_plan_with_authority(&plan_id)?;
        let run = preparing.register_load_run(&plan.workspace_id)?;
        plan_authority.check()?;
        let (job, authority, values) = preparing.worker_job_with_run_values(&plan, acknowledged)?;
        plan_authority.check()?;
        let authority = [plan_authority, authority];
        Ok((run, job, authority, values))
    })
    .await;
    if prepared.is_err() && app.is_locked() {
        st.lock_integrity_if_current(&app);
    }
    let (run, job, authority, values) = prepared.map_err(e)?;
    // Values the run supplies that can redirect a saved request's vault-backed
    // authority are confirmed natively first. The job holds the contexts that
    // were checked, and the checks below refuse it if a lock, a workspace
    // delete or a change to what it was prepared from landed meanwhile.
    crate::run_values::confirm_run_values(&st, &NativePresence(window), seen, values).await?;
    // A lock or a workspace delete that landed while the job was prepared
    // stopped this run: its job, secrets and all, is not handed to a worker.
    if entry.lock_token().is_cancelled() || run.locked().is_cancelled() {
        return Err("LOCKED".into());
    }
    if run.workspace_deleted().is_cancelled() {
        return Err(WORKSPACE_DELETED.into());
    }
    let checked = anvil_app::off_runtime(move || {
        for proof in authority {
            proof.check()?;
        }
        Ok(())
    })
    .await;
    if checked.is_err() && app.is_locked() {
        st.lock_integrity_if_current(&app);
    }
    checked.map_err(e)?;
    let exe = std::env::current_exe().map_err(|x| x.to_string())?;
    let mut controller = anvil_load::LoadController::spawn_mode(&exe, Some(LOAD_WORKER_FLAG), &job).await.map_err(|x| x.to_string())?;
    let run_key = entry.key().to_string();
    let cancel = entry.cancel_token().clone();
    // Canceled already if a lock landed while the worker started: the loop
    // below then stops it at once.
    let lock = entry.lock_token().clone();
    let (profile_locked, deleted) = (run.locked().clone(), run.workspace_deleted().clone());
    let key = run_key.clone();
    tauri::async_runtime::spawn(async move {
        let mut stop = Stop::Running;
        loop {
            let cause = tokio::select! {
                p = controller.next_progress() => match p {
                    // Only to the window of the profile the run started under.
                    Some(progress) if handle.state::<DesktopState>().is_current(&app) => {
                        let _ = handle.emit("load-progress", LoadProgressEvent { run_key: key.clone(), progress });
                        continue;
                    }
                    Some(_) => continue,
                    None => break,
                },
                _ = cancel.cancelled(), if stop.admits(StopCause::User) => StopCause::User,
                _ = lock.cancelled(), if stop.admits(StopCause::Lock) => StopCause::Lock,
                _ = profile_locked.cancelled(), if stop.admits(StopCause::Lock) => StopCause::Lock,
                _ = deleted.cancelled(), if stop.admits(StopCause::WorkspaceDeleted) => StopCause::WorkspaceDeleted,
            };
            let (next, action) = stop.on(cause);
            stop = next;
            match action {
                Some(StopAction::Cancel) => controller.cancel().await,
                Some(StopAction::CancelForLock) => controller.cancel_for_lock().await,
                Some(StopAction::Kill) => controller.kill(),
                None => {}
            }
        }
        let result = controller.wait().await;
        drop(entry);
        // Nothing of a deleted workspace is saved.
        if let Some(ev) = discarded(&run, &key, handle.state::<DesktopState>().is_current(&app)) {
            let _ = handle.emit("load-finished", ev);
            return;
        }
        drop(run);
        // The report is saved on a blocking thread.
        let (owner, run_key) = (app.clone(), key.clone());
        // Unchecked: `finished` holds the report itself if a lock landed.
        let ev = blocking_unchecked(&handle, move |st| Ok(finished(st, &owner, vault, run_key, result))).await;
        let ev = ev.unwrap_or_else(|err| LoadFinishedEvent { run_key: key.clone(), run_id: None, error: Some(err) });
        let _ = handle.emit("load-finished", for_window(ev, handle.state::<DesktopState>().is_current(&app)));
    });
    Ok(run_key)
}

/// Why the supervisor of a load run stops its worker.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum StopCause {
    /// The user clicked Stop run.
    User,
    /// The app, or the run's profile, locked.
    Lock,
    /// The run's workspace was deleted.
    WorkspaceDeleted,
}

/// How far the supervisor has stopped the worker.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Stop {
    Running,
    /// Asked to stop gracefully; the worker drains (bounded by its cancel
    /// deadline) and reports.
    Draining,
    /// The worker process was killed: nothing is left to do.
    Killed,
}

/// What the supervisor does to the worker on a transition.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum StopAction {
    Cancel,
    CancelForLock,
    Kill,
}

impl Stop {
    /// The one transition function. A graceful stop is sent once (the
    /// worker keeps the first stop reason, and its stdin is gone after it).
    /// A deleted workspace kills the worker, even while it drains: the
    /// worker process, and with it every engine, pool and session it holds
    /// for the workspace, ends at once, since nothing of its report is kept.
    fn on(self, cause: StopCause) -> (Stop, Option<StopAction>) {
        match (self, cause) {
            (Stop::Killed, StopCause::User | StopCause::Lock | StopCause::WorkspaceDeleted) => (Stop::Killed, None),
            (Stop::Running | Stop::Draining, StopCause::WorkspaceDeleted) => (Stop::Killed, Some(StopAction::Kill)),
            (Stop::Running, StopCause::User) => (Stop::Draining, Some(StopAction::Cancel)),
            (Stop::Running, StopCause::Lock) => (Stop::Draining, Some(StopAction::CancelForLock)),
            (Stop::Draining, StopCause::User | StopCause::Lock) => (Stop::Draining, None),
        }
    }

    /// Whether `cause` still does anything: a token already acted on is not
    /// polled again.
    fn admits(self, cause: StopCause) -> bool {
        self.on(cause).1.is_some()
    }
}

/// The event a run ends with when its workspace was deleted, which keeps no
/// report; `None` while the workspace exists. `current`: whether the run's
/// profile is still the open one (see [`for_window`]).
fn discarded(run: &LoadRunGuard, run_key: &str, current: bool) -> Option<LoadFinishedEvent> {
    let ev = LoadFinishedEvent { run_key: run_key.into(), run_id: None, error: Some(WORKSPACE_DELETED.into()) };
    run.workspace_deleted().is_cancelled().then(|| for_window(ev, current))
}

/// `ev` while the run's profile is the open one (`current`). Another
/// profile is open otherwise: its window hears only that the run's profile
/// was closed, nothing of the run.
fn for_window(ev: LoadFinishedEvent, current: bool) -> LoadFinishedEvent {
    if current {
        return ev;
    }
    LoadFinishedEvent { run_key: ev.run_key, run_id: None, error: Some(PROFILE_CLOSED.into()) }
}

/// Save the report of a finished run into the profile it started under,
/// never the one open now.
fn finished(
    st: &DesktopState,
    app: &Arc<App>,
    vault: VaultId,
    run_key: String,
    result: Result<LoadReport, anvil_load::LoadError>,
) -> LoadFinishedEvent {
    match result {
        Ok(report) => {
            let run_id = report.run_id;
            match app.save_load_report(&report) {
                Ok(()) => LoadFinishedEvent { run_key, run_id: Some(run_id), error: None },
                // Locked mid-run, or another profile opened: keep the
                // (redacted) partial report and store it when this profile
                // is next unlocked.
                Err(AppError::Locked) => {
                    st.hold_report(vault, report);
                    LoadFinishedEvent { run_key, run_id: Some(run_id), error: None }
                }
                Err(err) => LoadFinishedEvent {
                    run_key,
                    run_id: None,
                    error: Some(format!("the run finished but its report could not be saved: {}", e(err))),
                },
            }
        }
        Err(err) => LoadFinishedEvent { run_key, run_id: None, error: Some(err.to_string()) },
    }
}

#[tauri::command]
pub fn load_run_cancel(st: State<'_, DesktopState>, run_key: String) -> bool {
    match st.load_runs.lock().get(&run_key) {
        Some((user, _)) => {
            user.cancel();
            true
        }
        None => false,
    }
}

#[tauri::command]
pub fn load_reports(st: State<'_, DesktopState>, workspace_id: String) -> R<Vec<LoadReportSummary>> {
    st.app()?.load_reports(&id(&workspace_id)?).map_err(e)
}

#[tauri::command]
pub fn load_report(st: State<'_, DesktopState>, run_id: String) -> R<LoadReport> {
    st.app()?.load_report(&id(&run_id)?).map_err(e)
}

#[tauri::command]
pub fn load_report_delete(st: State<'_, DesktopState>, run_id: String) -> R<()> {
    st.app()?.delete_load_report(&id(&run_id)?).map_err(e)
}

/// Export to the destination chosen in the native save dialog (`grant`,
/// purpose `load_report_export`): `json` (integrity-hashed, re-openable),
/// `csv` (summary), `timeline_csv`, or `html` (offline, no scripts).
#[tauri::command]
pub fn load_report_export(st: State<'_, DesktopState>, run_id: String, format: String, grant: String) -> R<usize> {
    let r = st.app()?.load_report(&id(&run_id)?).map_err(e)?;
    let text = match format.as_str() {
        "json" => anvil_load::report::to_json(&r),
        "csv" => anvil_load::report::summary_csv(&r),
        "timeline_csv" => anvil_load::report::timeline_csv(&r),
        "html" => anvil_load::html::to_html(&r),
        other => return Err(format!("unknown export format {other}")),
    };
    st.file_grants.write(&grant, FilePurpose::LoadReportExport, text.as_bytes()).map_err(|x| x.to_string())
}

/// What Export to JMeter… produced: the export report and the files
/// written, or every reason the plan was refused (nothing was written).
#[derive(Serialize)]
pub struct JmxExportOutcome {
    pub report: Option<anvil_app::jmeter::ExportReport>,
    pub refused: Vec<anvil_app::jmeter::Reason>,
    /// Names of the files written: the test plan, its dataset, the secrets file.
    pub written: Vec<String>,
}

/// Export a saved plan as a JMeter test plan to the destination chosen in
/// the save dialog (`grant`, purpose `jmeter_export`), with its dataset
/// beside it as `<name>.dataset.csv`. Secret values are written only when
/// the user chose a secrets file too (`secrets_grant`, purpose
/// `jmeter_secrets_export`, owner-only); otherwise the test plan names them
/// as JMeter properties (LOAD-012).
#[tauri::command]
pub async fn load_export_jmx(
    handle: AppHandle,
    plan_id: String,
    grant: String,
    secrets_grant: Option<String>,
    replace_dataset: bool,
) -> R<JmxExportOutcome> {
    blocking(&handle, move |st| {
        if secrets_grant.is_some() && !anvil_app::file_grants::OWNER_ONLY_FILES {
            return Err("writing the secrets file is refused on this platform: a new file inherits its folder's access list here, so others could read it. Export without it and set the properties another way".into());
        }
        let app = st.app()?;
        let plan = app.load_plan(&id(&plan_id)?).map_err(e)?;
        let chosen = st.file_grants.chosen_name(&grant, FilePurpose::JmeterExport).map_err(|x| x.to_string())?;
        let dataset_file = anvil_app::file_grants::dataset_name(std::ffi::OsStr::new(&chosen)).to_string_lossy().into_owned();
        let secrets_name = match &secrets_grant {
            Some(g) => {
                // Three distinct files: the plan, its dataset, the secrets.
                let plan_dest = st.file_grants.destination(&grant, FilePurpose::JmeterExport).map_err(|x| x.to_string())?;
                let secrets_dest = st.file_grants.destination(g, FilePurpose::JmeterSecretsExport).map_err(|x| x.to_string())?;
                let dataset_dest = plan_dest.with_file_name(&dataset_file);
                let same = |a: &std::path::Path, b: &std::path::Path| a.to_string_lossy().to_lowercase() == b.to_string_lossy().to_lowercase();
                if same(&plan_dest, &secrets_dest) || same(&dataset_dest, &secrets_dest) {
                    return Err("the secrets file must be another file than the test plan and its dataset; nothing was written".into());
                }
                Some(st.file_grants.chosen_name(g, FilePurpose::JmeterSecretsExport).map_err(|x| x.to_string())?)
            }
            None => None,
        };
        let opts = anvil_app::jmeter::ExportOptions { include_secrets: secrets_grant.is_some(), dataset_file: dataset_file.clone() };
        let export = match app.load_export_jmx(&plan, &opts).map_err(e)? {
            Ok(x) => x,
            Err(refused) => return Ok(JmxExportOutcome { report: None, refused: refused.reasons, written: vec![] }),
        };
        let sensitive = export.report.dataset.as_ref().is_some_and(|d| !d.sensitive_columns.is_empty());
        let dataset = export.dataset_csv.as_deref().map(|csv| (csv, sensitive));
        let secrets = match (&secrets_grant, &export.secrets_properties) {
            (Some(g), Some(props)) => Some((g.as_str(), props.as_bytes())),
            _ => None,
        };
        let _ = secrets_name;
        let (_, written) = st
            .file_grants
            .write_jmeter_export(&grant, export.jmx.as_bytes(), dataset, replace_dataset, secrets)
            .map_err(|x| x.to_string())?;
        Ok(JmxExportOutcome { report: Some(export.report), refused: vec![], written })
    })
    .await
}

/// Import a JMeter result file chosen in the open dialog (`grant`, purpose
/// `jtl_import`, streamed) as a load report of the workspace, optionally of
/// the plan it was exported from. Returns the new report's run id.
#[tauri::command]
pub async fn load_import_jtl(
    handle: AppHandle,
    workspace_id: String,
    grant: String,
    plan_id: Option<String>,
    jmeter_version: Option<String>,
) -> R<String> {
    blocking(&handle, move |st| {
        let app = st.app()?;
        let ws = id(&workspace_id)?;
        let plan = match plan_id.filter(|p| !p.is_empty()) {
            Some(p) => Some(app.load_plan(&id(&p)?).map_err(e)?),
            None => None,
        };
        let (file, source_name) = st.file_grants.open_read(&grant, FilePurpose::JtlImport).map_err(|x| x.to_string())?;
        let opts = anvil_app::jmeter::JtlOptions {
            workspace_id: ws,
            plan,
            source_name,
            jmeter_version: jmeter_version.filter(|v| !v.trim().is_empty()),
            warmup_secs: None,
            limits: anvil_app::jmeter::JtlLimits::default(),
        };
        let report = app.import_jtl(&ws, file, opts).map_err(e)?;
        Ok(report.run_id.to_string())
    })
    .await
}

#[tauri::command]
pub fn load_compare(st: State<'_, DesktopState>, a: String, b: String) -> R<anvil_load::Comparison> {
    let app = st.app()?;
    let ra = app.load_report(&id(&a)?).map_err(e)?;
    let rb = app.load_report(&id(&b)?).map_err(e)?;
    Ok(anvil_load::compare(&ra, &rb))
}

#[tauri::command]
pub fn datasets_list(st: State<'_, DesktopState>, workspace_id: String) -> R<Vec<Dataset>> {
    st.app()?.datasets(&id(&workspace_id)?).map_err(e)
}

/// Delete a dataset, its linked-file binding and the stored file nothing
/// else uses. A load plan or scenario that still names it is kept, and is
/// refused when it runs, as one that names a deleted request is.
#[tauri::command]
pub fn dataset_delete(st: State<'_, DesktopState>, dataset_id: String) -> R<()> {
    st.app()?.delete_dataset(&id(&dataset_id)?).map_err(e)
}

/// Copy a CSV/JSON file the user picked in the native open dialog (`grant`,
/// purpose `dataset`) into encrypted storage as a dataset after checking
/// that it parses.
/// Read, parsed and stored on a blocking thread (see `commands::blocking`).
#[tauri::command]
pub async fn dataset_add(
    handle: AppHandle,
    workspace_id: String,
    grant: String,
    name: String,
    sensitive_columns: Vec<String>,
) -> R<Dataset> {
    blocking(&handle, move |st| {
        let app = st.app()?;
        let ReadFile { bytes, file_name } = st.file_grants.read(&grant, FilePurpose::Dataset).map_err(|x| x.to_string())?;
        let lower = file_name.to_ascii_lowercase();
        let (format, load_fmt) = if lower.ends_with(".json") {
            (DatasetFormat::Json, anvil_load::DatasetFormat::Json)
        } else {
            (DatasetFormat::Csv, anvil_load::DatasetFormat::Csv)
        };
        let parsed = anvil_load::Dataset::parse(load_fmt, bytes.clone()).map_err(|x| x.to_string())?;
        if let Some(missing) = sensitive_columns.iter().find(|c| !parsed.columns.contains(c)) {
            return Err(format!("the dataset has no column named '{missing}'"));
        }
        let attachment = app.put_attachment(&file_name, &bytes, None).map_err(e)?;
        let d = Dataset {
            meta: anvil_domain::workspace::Meta::new(),
            workspace_id: id(&workspace_id)?,
            name,
            format,
            attachment,
            sensitive_columns,
        };
        app.save_dataset(d).map_err(e)
    })
    .await
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::state::tests::{TempRoot, create};

    /// Stop run, then a delete of the run's workspace while the worker
    /// drains: the worker is still killed (it held the deleted workspace's
    /// engines, pools and secrets for the whole drain window before).
    #[test]
    fn a_workspace_deleted_while_a_stopped_run_drains_still_kills_the_worker() {
        let (stop, action) = Stop::Running.on(StopCause::User);
        assert_eq!((stop, action), (Stop::Draining, Some(StopAction::Cancel)));
        assert!(stop.admits(StopCause::WorkspaceDeleted), "the delete is still heard while the worker drains");
        assert_eq!(stop.on(StopCause::WorkspaceDeleted), (Stop::Killed, Some(StopAction::Kill)));

        // The same after a lock.
        let (stop, action) = Stop::Running.on(StopCause::Lock);
        assert_eq!(action, Some(StopAction::CancelForLock));
        assert_eq!(stop.on(StopCause::WorkspaceDeleted), (Stop::Killed, Some(StopAction::Kill)));
    }

    #[test]
    fn a_graceful_stop_is_sent_once_and_nothing_follows_a_kill() {
        let draining = Stop::Draining;
        assert_eq!(draining.on(StopCause::User), (Stop::Draining, None));
        assert_eq!(draining.on(StopCause::Lock), (Stop::Draining, None), "the first stop reason stands");
        assert!(!draining.admits(StopCause::User) && !draining.admits(StopCause::Lock));
        assert_eq!(Stop::Running.on(StopCause::WorkspaceDeleted), (Stop::Killed, Some(StopAction::Kill)));
        for cause in [StopCause::User, StopCause::Lock, StopCause::WorkspaceDeleted] {
            assert_eq!(Stop::Killed.on(cause), (Stop::Killed, None));
            assert!(!Stop::Killed.admits(cause));
        }
    }

    #[tokio::test]
    async fn a_run_of_a_deleted_workspace_keeps_no_report_and_only_its_profile_hears_why() {
        let root = TempRoot::new();
        let st = DesktopState::new(root.0.clone());
        let (a, _) = create(&st, "A");
        st.set_app_since(a, st.epoch()).unwrap();
        let app = st.app().unwrap();
        let ws = app.create_workspace("W").unwrap().meta.id;
        let kept = app.create_workspace("Kept").unwrap().meta.id;
        let run = app.register_load_run(&ws).unwrap();
        let other = app.register_load_run(&kept).unwrap();
        assert!(discarded(&run, "run-1", true).is_none(), "its workspace exists: its report is saved");

        app.delete_workspace(&ws).unwrap();
        let ev = discarded(&run, "run-1", st.is_current(&app)).expect("a run of a deleted workspace is discarded");
        assert_eq!((ev.run_key.as_str(), ev.run_id, ev.error.as_deref()), ("run-1", None, Some(WORKSPACE_DELETED)));
        assert!(discarded(&other, "run-2", true).is_none(), "a run of another workspace keeps its report");

        // Another profile is open: its window hears nothing of the run.
        let (b, _) = create(&st, "B");
        st.set_app_since(b, st.epoch()).unwrap();
        assert!(!st.is_current(&app));
        let ev = discarded(&run, "run-1", st.is_current(&app)).unwrap();
        assert_eq!((ev.run_id, ev.error.as_deref()), (None, Some(PROFILE_CLOSED)));
    }
}
