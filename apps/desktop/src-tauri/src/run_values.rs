//! Native confirmation before a desktop run whose own values can change
//! where a saved request sends its vault-backed authority.
//!
//! A collection run or a load run layers its values over each saved request
//! it sends: the columns of its dataset (for a request outside a sealed
//! import root) and the values its requests extract from responses (for a
//! later request of the same iteration and import scope). The request's auth stays as it is
//! saved, so a run value that names a variable of its destination (scheme,
//! host or port, through nested variables too), its Host, its OAuth
//! endpoints or another part of its [`Binding`] could send that auth
//! elsewhere than the saved request goes. The check is by names, not
//! values: before a run sends anything, the backend sets every name the run
//! can supply to a value no saved variable has, in the very contexts the run
//! sends, and asks natively when a request that carries vault-backed
//! authority then binds differently, or when its destination is not known
//! before sending at all (whether a run value reaches it cannot be
//! decided). A run whose values reach only paths, queries, bodies or other
//! parts outside the binding is not asked about.
//!
//! The run sends the contexts that were checked; each send checks that what
//! they were built from is unchanged, and the run checks it once more after
//! the answer, so a change made while the user was asked refuses the run.
//! The command-line runner is not affected.

use crate::commands::R;
use crate::draft_authority::{Binding, Facts, carries_vault_authority};
use crate::presence::{Presence, Prompt, confirm, fenced, shown};
use crate::state::DesktopState;
use anvil_app::AppError;
use anvil_app::runner::{MAX_RUN_VALUE_NAMES, RunValueStep, RunValues};
use anvil_engine::ExecutionContext;
use anvil_engine::vars::{VarEntry, VarLayer};
use std::collections::BTreeSet;

/// What every name a run can supply is set to for the check: a value no
/// saved variable has, which no destination keeps when it reaches one.
const STAND_IN: &str = "anvil-run-value.invalid";

/// Most distinct destinations one run confirmation lists; a run whose values
/// can redirect requests going to more is refused instead.
pub(crate) const MAX_DESTINATIONS: usize = 12;

/// Requests named per destination in a run confirmation.
const MAX_NAMED_REQUESTS: usize = 3;

/// Run values named per destination in a run confirmation.
const MAX_NAMED_VALUES: usize = 12;

/// Most bindings with run values the check of one run works out (each
/// copies a request's context). Past it, a request that carries
/// vault-backed authority and sees a run value is asked about without the
/// check, so the work per run stays bounded.
pub(crate) const MAX_RUN_CHECKS: usize = 4_096;

/// The names of run values `step` sees: the dataset's columns, unless it is
/// under a sealed import root, and the values extracted before it in its
/// iteration by steps of its own import scope ([`RunValueStep::extracted`]).
fn visible_names(values: &RunValues, step: &RunValueStep) -> BTreeSet<String> {
    let mut names: BTreeSet<String> = step.extracted.iter().cloned().collect();
    if step.context.scope.is_none() {
        names.extend(values.dataset_columns.iter().cloned());
    }
    names
}

/// `ctx` as a run that supplies each of `names` sends it: the run's layer
/// above every saved one, as the runner and the load executor put it.
fn with_run_values(ctx: &ExecutionContext, names: &[&str]) -> ExecutionContext {
    let mut ctx = ctx.clone();
    let vars =
        names.iter().map(|name| VarEntry { name: (*name).to_string(), value: STAND_IN.into(), secret: false, literal: true }).collect();
    ctx.var_layers.push(VarLayer { label: "run values".into(), vars });
    ctx
}

/// Whether a run that supplies `names` can change what `ctx` (whose binding
/// is `saved`) does with what it carries.
fn reached(ctx: &ExecutionContext, saved: &Binding, names: &[&str]) -> bool {
    !Binding::of(&with_run_values(ctx, names)).matches_under_scope_mutation(saved)
}

/// A request of the run whose binding run values can change.
struct Reached {
    request: String,
    destination: String,
    names: BTreeSet<String>,
}

/// Each request of `values` that carries vault-backed authority and whose
/// binding a value of the run can change, with the names that can (all the
/// names it sees when no single one does alone). A request whose
/// destination is not known before sending counts whenever it sees a run
/// value: whether one reaches it cannot be decided. So does one that sees
/// more than [`MAX_RUN_VALUE_NAMES`] names, which is not checked: the
/// question is asked, naming them, and the work per step stays bounded.
/// The whole run works out at most `budget` bindings with run values: once
/// they are spent, each later request that sees a run value is asked about
/// unchecked, and one whose names could not be checked one by one names
/// them all.
fn reached_requests(values: &RunValues, mut budget: usize) -> Vec<Reached> {
    let mut out = Vec::new();
    for step in &values.steps {
        let names = visible_names(values, step);
        if names.is_empty() || !carries_vault_authority(&step.context) {
            continue;
        }
        let each = if names.len() > MAX_RUN_VALUE_NAMES || budget == 0 {
            names
        } else {
            let all: Vec<&str> = names.iter().map(String::as_str).collect();
            let saved = Binding::of(&step.context);
            if saved.origin().is_some() {
                budget -= 1;
                if !reached(&step.context, &saved, &all) {
                    continue;
                }
            }
            if budget < names.len() {
                names
            } else {
                budget -= names.len();
                let each: BTreeSet<String> =
                    names.iter().filter(|name| reached(&step.context, &saved, &[name.as_str()])).cloned().collect();
                if each.is_empty() { names } else { each }
            }
        };
        out.push(Reached { request: step.name.clone(), destination: Facts::of(&step.context).destination, names: each });
    }
    out
}

/// The question for starting the run whose values are `values`, in the
/// workspace named `workspace`; `None` when no value of the run can change
/// where, or with what, a request that carries vault-backed authority
/// connects. A run whose values can redirect requests going to more than
/// [`MAX_DESTINATIONS`] destinations is refused.
pub(crate) fn plan_run_values(values: &RunValues, workspace: &str) -> R<Option<Prompt>> {
    plan_run_values_within(values, workspace, MAX_RUN_CHECKS)
}

/// [`plan_run_values`], working out at most `budget` bindings with run
/// values ([`MAX_RUN_CHECKS`]).
pub(crate) fn plan_run_values_within(values: &RunValues, workspace: &str, budget: usize) -> R<Option<Prompt>> {
    let reached = reached_requests(values, budget);
    if reached.is_empty() {
        return Ok(None);
    }
    // Each of today's destinations once, in the order the run first reaches it.
    let mut groups: Vec<(&str, Vec<&Reached>)> = Vec::new();
    for item in &reached {
        match groups.iter_mut().find(|(d, _)| *d == item.destination) {
            Some((_, items)) => items.push(item),
            None => groups.push((item.destination.as_str(), vec![item])),
        }
    }
    if groups.len() > MAX_DESTINATIONS {
        return Err(format!(
            "values this run supplies could change where requests going to {} different destinations send credentials or secret values, more than one confirmation lists ({MAX_DESTINATIONS}); the run was not started. Run fewer requests at once, or rename the dataset columns or extracted values that share a name with their variables.",
            groups.len()
        ));
    }
    let lines: Vec<String> = groups
        .iter()
        .map(|(destination, items)| {
            let mut requests: Vec<String> = items.iter().take(MAX_NAMED_REQUESTS).map(|r| format!("“{}”", shown(&r.request))).collect();
            if items.len() > MAX_NAMED_REQUESTS {
                requests.push(format!("and {} more", items.len() - MAX_NAMED_REQUESTS));
            }
            let names: BTreeSet<&String> = items.iter().flat_map(|r| r.names.iter()).collect();
            // Past the bound a step's extracted names are not all held, so
            // only a count that is exact is given.
            let (total, more) = (names.len(), names.len().saturating_sub(MAX_NAMED_VALUES));
            let mut names: Vec<String> = names.into_iter().take(MAX_NAMED_VALUES).map(|n| format!("“{}”", shown(n))).collect();
            if total > MAX_RUN_VALUE_NAMES {
                names.push("and more".into());
            } else if more > 0 {
                names.push(format!("and {more} more"));
            }
            format!("{destination} today: {}; can be changed by {}", requests.join(", "), names.join(", "))
        })
        .collect();
    let heading = match groups.as_slice() {
        [(only, _)] => format!("Destination: {only}"),
        all => format!("Destinations ({}): {}", all.len(), all.iter().map(|(d, _)| *d).collect::<Vec<_>>().join(", ")),
    };
    let message = format!(
        "{heading}\n\nValues this run supplies (dataset columns, and values extracted from responses) can change where saved requests send credentials or secret values from the workspace “{}”:\n• {}\n\nOnly continue if you trust the dataset and the responses these values come from.",
        shown(workspace),
        lines.join("\n• "),
    );
    Ok(Some(Prompt { title: "Run with values that can redirect credentials?", message, ok: "Run" }))
}

/// Before a desktop run started under the lock epoch `seen` sends anything:
/// ask natively when a value it supplies can change where a request that
/// carries vault-backed authority connects ([`plan_run_values`]). `Ok` lets
/// the run go ahead with the very contexts that were checked.
pub(crate) async fn confirm_run_values(st: &DesktopState, presence: &impl Presence, seen: u64, values: RunValues) -> R<()> {
    let app = fenced(st, seen)?;
    let prompt = tokio::task::spawn_blocking(move || {
        let workspace = app.workspace(&values.workspace_id).map(|w| w.name).unwrap_or_default();
        plan_run_values(&values, &workspace)
    })
    .await
    .map_err(|x| x.to_string())??;
    let Some(prompt) = prompt else {
        return Ok(());
    };
    if confirm(st, presence, prompt).await? != seen {
        return Err("LOCKED".into());
    }
    fenced(st, seen).map(|_| ())
}

/// [`confirm_run_values`]'s refusal as a run fails with it.
pub(crate) fn run_error(err: String) -> AppError {
    if err == "LOCKED" { AppError::Locked } else { AppError::Invalid(err) }
}
