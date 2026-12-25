//! Collection-runner commands: scenarios, folder runs, reports.

use crate::commands::{R, e, id};
use crate::presence::NativePresence;
use crate::state::{DesktopState, PayloadFence, PayloadState, PendingEntry, cancel_pending};
use anvil_app::file_grants::FilePurpose;
use anvil_app::runner::{RunSettings, RunValues, RunValuesCheck, RunValuesFuture};
use anvil_domain::runner::{RunEvent, RunReport, RunTotals, RunnerCompletion};
use anvil_domain::workspace::{Scenario, ScenarioStep};
use anvil_domain::{Id, Timestamp};
use serde::{Deserialize, Serialize};
use std::sync::Arc;
use tauri::{AppHandle, Emitter, Manager, State, Window};

#[tauri::command]
pub fn scenarios_list(st: State<'_, DesktopState>, workspace_id: String) -> R<Vec<Scenario>> {
    st.app()?.scenarios(&id(&workspace_id)?).map_err(e)
}

#[tauri::command]
pub fn scenario_create(st: State<'_, DesktopState>, workspace_id: String, name: String, request_ids: Vec<String>) -> R<Scenario> {
    let steps = request_ids.iter().map(|r| Ok(ScenarioStep { request_id: id(r)?, enabled: true, delay_ms: 0 })).collect::<R<Vec<_>>>()?;
    st.app()?.create_scenario(&id(&workspace_id)?, &name, steps).map_err(e)
}

#[tauri::command]
pub fn scenario_save(st: State<'_, DesktopState>, scenario: Scenario) -> R<Scenario> {
    st.app()?.update_scenario(scenario).map_err(e)
}

/// Mark an imported scenario as reviewed so it can run.
#[tauri::command]
pub fn scenario_trust(st: State<'_, DesktopState>, scenario_id: String) -> R<Scenario> {
    st.app()?.trust_scenario(&id(&scenario_id)?).map_err(e)
}

#[tauri::command]
pub fn scenario_delete(st: State<'_, DesktopState>, scenario_id: String) -> R<()> {
    st.app()?.delete_scenario(&id(&scenario_id)?).map_err(e)
}

#[derive(Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum RunTarget {
    Scenario { scenario_id: String },
    Folder { workspace_id: String, folder_id: Option<String> },
}

#[derive(Deserialize, Default)]
pub struct RunInput {
    pub environment_id: Option<String>,
    pub iterations: Option<u32>,
    pub stop_on_failure: Option<bool>,
    #[serde(default)]
    pub allow_untrusted: bool,
}

#[derive(Serialize, Clone)]
pub struct RunFinished {
    pub run_id: String,
    pub error: Option<String>,
}

/// Start a run; progress arrives as `run-event`, the end as `run-finished`.
/// Before it sends anything, a run whose dataset columns or extracted values
/// can change where a saved request sends its vault-backed authority asks
/// natively (see `crate::run_values`); a refusal ends it with nothing sent.
#[tauri::command]
pub async fn run_start(st: State<'_, DesktopState>, handle: AppHandle, window: Window, target: RunTarget, input: RunInput) -> R<String> {
    let run_id = Id::new();
    // Registered before the app is read (see `DesktopState::lock`). The run's
    // task owns the entry; an early return below retires it.
    let pending = PendingEntry::register(&st.running, run_id)?;
    let fence = st.admit_payload()?;
    let app = fence.app.clone();
    let h2 = handle.clone();
    let sink = run_event_sink(handle.clone(), fence.clone(), move |ev| {
        let _ = h2.emit("run-event", ev);
    });
    let (seen, asking) = (fence.epoch(), handle.clone());
    let check: RunValuesCheck = Arc::new(move |values: RunValues| -> RunValuesFuture {
        let (handle, window) = (asking.clone(), window.clone());
        Box::pin(async move {
            let st = handle.state::<DesktopState>();
            crate::run_values::confirm_run_values(&st, &NativePresence(window), seen, values).await.map_err(crate::run_values::run_error)
        })
    });
    let settings = RunSettings {
        environment: input.environment_id.as_deref().map(id).transpose()?,
        iterations: input.iterations,
        stop_on_failure: input.stop_on_failure,
        allow_untrusted: input.allow_untrusted,
        events: Some(sink),
        run_id: Some(run_id),
        check_run_values: Some(check),
        ..Default::default()
    };
    let key = run_id.to_string();
    let target_scenario = match &target {
        RunTarget::Scenario { scenario_id } => Some(id(scenario_id)?),
        RunTarget::Folder { .. } => None,
    };
    let folder = match &target {
        RunTarget::Folder { workspace_id, folder_id } => Some((id(workspace_id)?, folder_id.as_deref().map(id).transpose()?)),
        RunTarget::Scenario { .. } => None,
    };
    tauri::async_runtime::spawn(async move {
        let cancel = pending.token().clone();
        let res = match (target_scenario, folder) {
            (Some(sid), _) => app.run_scenario(&sid, settings, cancel).await,
            (None, Some((ws, f))) => app.run_folder(&ws, f, settings, cancel).await,
            _ => unreachable!(),
        };
        drop(pending);
        let ev = match res {
            Ok(r) => RunFinished { run_id: r.run_id.to_string(), error: None },
            Err(err) => RunFinished { run_id: run_id.to_string(), error: Some(e(err)) },
        };
        tauri::async_runtime::spawn_blocking(move || {
            let st = handle.state::<DesktopState>();
            emit_finished(st.inner(), &fence, ev, |ev| {
                let _ = handle.emit("run-finished", ev);
            });
        });
    });
    Ok(key)
}

pub(crate) fn run_event_sink<S: PayloadState>(
    source: S,
    fence: PayloadFence,
    emit: impl Fn(&RunEvent) + Send + Sync + 'static,
) -> anvil_runner::RunEventSink {
    Arc::new(move |ev| {
        source.with_state(|st| {
            let _ = st.deliver_payload(&fence, || emit(&ev));
        });
    })
}

pub(crate) fn emit_finished(st: &DesktopState, fence: &PayloadFence, ev: RunFinished, emit: impl Fn(RunFinished)) {
    let run_id = ev.run_id.clone();
    if st.deliver_payload(fence, || emit(ev)).is_err() {
        emit(RunFinished { run_id, error: Some("LOCKED".into()) });
    }
}

#[tauri::command]
pub fn run_cancel(st: State<'_, DesktopState>, run_id: String) -> R<bool> {
    Ok(cancel_pending(&st.running, &id(&run_id)?))
}

/// A saved report as the Reports list shows it. Its iterations and steps stay
/// here: `run_report` reads the whole report when one is opened.
#[derive(Debug, Serialize)]
pub struct RunReportSummary {
    pub run_id: Id,
    pub name: String,
    pub started_at: Timestamp,
    pub completion: RunnerCompletion,
    pub totals: RunTotals,
}

impl From<RunReport> for RunReportSummary {
    fn from(r: RunReport) -> Self {
        Self { run_id: r.run_id, name: r.name, started_at: r.started_at, completion: r.completion, totals: r.totals }
    }
}

/// Summaries of the workspace's saved reports, newest first.
#[tauri::command]
pub fn run_reports(st: State<'_, DesktopState>, workspace_id: String) -> R<Vec<RunReportSummary>> {
    let reports = st.app()?.run_reports(&id(&workspace_id)?).map_err(e)?;
    Ok(reports.into_iter().map(RunReportSummary::from).collect())
}

#[tauri::command]
pub fn run_report(st: State<'_, DesktopState>, run_id: String) -> R<RunReport> {
    st.app()?.run_report(&id(&run_id)?).map_err(e)
}

#[tauri::command]
pub fn run_report_delete(st: State<'_, DesktopState>, run_id: String) -> R<()> {
    st.app()?.delete_run_report(&id(&run_id)?).map_err(e)
}

/// Export to the destination chosen in the native save dialog (`grant`,
/// purpose `run_report_export`): `json`, `junit`, `html`.
#[tauri::command]
pub fn run_report_export(st: State<'_, DesktopState>, run_id: String, format: String, grant: String) -> R<usize> {
    let r = st.app()?.run_report(&id(&run_id)?).map_err(e)?;
    let text = match format.as_str() {
        "json" => anvil_runner::to_json(&r),
        "junit" => anvil_runner::to_junit(&r),
        "html" => anvil_runner::to_html(&r),
        other => return Err(format!("unknown export format {other}")),
    };
    st.file_grants.write(&grant, FilePurpose::RunReportExport, text.as_bytes()).map_err(|x| x.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::{Value, json};

    fn sample() -> Value {
        serde_json::from_str(include_str!("../../../../samples/reports/collection-run.json")).unwrap()
    }

    fn summary(report: &Value) -> Value {
        let report: RunReport = serde_json::from_value(report.clone()).unwrap();
        serde_json::to_value(RunReportSummary::from(report)).unwrap()
    }

    #[test]
    fn a_report_summary_repeats_the_reports_own_values() {
        let report = sample();
        let expected = json!({
            "run_id": report["run_id"],
            "name": report["name"],
            "started_at": report["started_at"],
            "completion": report["completion"],
            "totals": report["totals"],
        });
        assert_eq!(summary(&report), expected);
    }

    #[test]
    fn a_report_summary_does_not_grow_with_the_steps() {
        let mut report = sample();
        let small = summary(&report).to_string();
        let iterations = report["iterations"].as_array_mut().unwrap();
        let first = iterations[0].clone();
        iterations.extend(std::iter::repeat_n(first, 200));
        assert_eq!(summary(&report).to_string(), small);
    }
}
