//! Compares load workers built with different release profiles
//! (`docs/performance.md`, "Load throughput by release profile").
//!
//! The HTTP target and this harness are one build for every measurement; only
//! the `anvil-load-worker` binary under test changes. Each round runs every
//! worker once over cleartext HTTP/1.1 and once over cleartext HTTP/2, and
//! starts with the next worker, so drift of a shared machine does not favour
//! one of them. Loopback only. A run that is not a clean measurement (a failed,
//! canceled or unfinished send, another protocol, no CPU reading) fails the bench.
//!
//! ```text
//! profile_bench --out results.json opt-3=path/to/anvil-load-worker size=path/to/anvil-load-worker
//! ```
//!
//! `--rounds` (default 5) and `--seconds` (default 10, after a 1 s warmup)
//! size the run. The Markdown summary goes to stdout.

use anvil_domain::Id;
use anvil_domain::Timestamp;
use anvil_domain::load::*;
use anvil_domain::request::RequestSpec;
use anvil_domain::settings::HttpVersionPolicy;
use anvil_engine::ExecutionContext;
use anvil_load::{LoadController, LoadJob, RunOptions, WorkerJob};
use serde::Serialize;
use std::collections::HashMap;
use std::path::{Path, PathBuf};

const VIRTUAL_USERS: u64 = 32;
const WARMUP_SECS: u64 = 1;
/// The policy of each measured protocol and the name a report gives it.
const PROTOCOLS: [(HttpVersionPolicy, &str); 2] = [(HttpVersionPolicy::Http1Only, "http/1.1"), (HttpVersionPolicy::H2c, "h2")];

type Error = Box<dyn std::error::Error>;

struct Args {
    out: PathBuf,
    rounds: usize,
    seconds: u64,
    workers: Vec<(String, PathBuf)>,
}

#[derive(Serialize)]
struct Sample {
    worker: String,
    protocol: &'static str,
    round: usize,
    requests_per_sec: f64,
    p50_us: u64,
    p99_us: u64,
    /// 100 is one core.
    mean_cpu_percent: f64,
    peak_cpu_percent: Option<f64>,
}

#[derive(Serialize)]
struct Results {
    os: &'static str,
    arch: &'static str,
    cpus: usize,
    virtual_users: u64,
    seconds: u64,
    rounds: usize,
    worker_bytes: Vec<(String, u64)>,
    samples: Vec<Sample>,
}

fn args() -> Result<Args, Error> {
    let (mut out, mut rounds, mut seconds, mut workers) = (None, 5, 10, vec![]);
    let mut args = std::env::args().skip(1);
    while let Some(arg) = args.next() {
        let mut value = || args.next().ok_or(format!("{arg} needs a value"));
        match arg.as_str() {
            "--out" => out = Some(PathBuf::from(value()?)),
            "--rounds" => rounds = value()?.parse()?,
            "--seconds" => seconds = value()?.parse()?,
            _ => {
                let (label, path) = arg.split_once('=').ok_or(format!("expected label=worker, got {arg}"))?;
                workers.push((label.to_string(), PathBuf::from(path)));
            }
        }
    }
    if workers.is_empty() || rounds == 0 || seconds == 0 {
        return Err("give at least one label=worker, one round and one second".into());
    }
    Ok(Args { out: out.ok_or("--out is required")?, rounds, seconds, workers })
}

async fn measure(worker: &Path, policy: HttpVersionPolicy, protocol: &str, seconds: u64) -> Result<LoadReport, Error> {
    let target = anvil_fixtures::http::serve("127.0.0.1:0", None).await?;
    let id = Id::new();
    let mut spec = RequestSpec::http("GET", &target.url("/"));
    spec.settings.http_version = Some(policy);
    let mut ctx = ExecutionContext::standalone(spec);
    ctx.isolation = "bench".into();
    let stage = |duration_secs| Stage { duration_secs, target: VIRTUAL_USERS };
    let plan = LoadPlan {
        id: Id::new(),
        workspace_id: Id::new(),
        name: "profile bench".into(),
        workload: Workload::ClosedVirtualUsers { stages: vec![stage(0), stage(WARMUP_SECS + seconds)], think_time_ms: 0 },
        chain: vec![id],
        mix: vec![],
        dataset_id: None,
        environment_id: None,
        connection_mode: ConnectionMode::Persistent,
        warmup_secs: WARMUP_SECS,
        abort: None,
        seed: 1,
        trusted: true,
        created_at: Timestamp::now(),
        updated_at: Timestamp::now(),
    };
    let opts = RunOptions { acknowledged: true, ..Default::default() };
    let job = WorkerJob::from_load_job(&plan, &LoadJob { requests: HashMap::from([(id, ctx)]), dataset: None }, opts)?;
    let report = LoadController::spawn(worker, &job).await?.wait().await?;
    let failed = report.latency_failure.count + report.requests.timeouts;
    // The executor also completes a run whose last iterations it canceled or
    // abandoned at the graceful-stop limit.
    let (c, q) = (&report.counts, &report.requests);
    let unfinished = c.canceled + c.in_flight_at_end + q.canceled + q.in_flight_at_end;
    let only_protocol = report.protocols.len() == 1 && report.protocols[0].0 == protocol;
    let finished = report.completion == RunCompletion::Completed && !report.partial && unfinished == 0;
    if !finished || report.latency_success.count == 0 || failed > 0 || !only_protocol {
        return Err(format!(
            "not a clean {protocol} measurement: {:?}, {} succeeded, {failed} failed, {unfinished} canceled or unfinished, protocols {:?}, failures {:?}",
            report.completion, report.latency_success.count, report.protocols, report.failure_categories
        )
        .into());
    }
    Ok(report)
}

/// The report has the mean CPU only in a note ("Mean generator CPU over the
/// run: 512 % of one core."); it covers the warmup too.
fn mean_cpu_percent(report: &LoadReport) -> Option<f64> {
    let note = report.generator.notes.iter().find_map(|n| n.strip_prefix("Mean generator CPU over the run: "))?;
    note.split(' ').next()?.parse().ok()
}

fn median(mut values: Vec<f64>) -> f64 {
    values.sort_by(f64::total_cmp);
    let middle = values.len() / 2;
    if values.len() % 2 == 1 { values[middle] } else { (values[middle - 1] + values[middle]) / 2.0 }
}

fn summary(r: &Results) -> String {
    let mut out = format!(
        "{} {}, {} CPUs. {} virtual users, {} s per run, {} rounds. Medians over the rounds; the range is the lowest and highest round.\n\n\
         | Protocol | Worker | Worker size (MiB) | Requests/s | Range | Against the first worker | p99 (µs) | Mean CPU (% of one core) |\n\
         |---|---|---|---|---|---|---|---|\n",
        r.os, r.arch, r.cpus, r.virtual_users, r.seconds, r.rounds
    );
    for (_, protocol) in PROTOCOLS {
        let mut first = None;
        for (worker, bytes) in &r.worker_bytes {
            let of = |value: fn(&Sample) -> f64| -> Vec<f64> {
                r.samples.iter().filter(|s| s.protocol == protocol && &s.worker == worker).map(value).collect()
            };
            let rates = of(|s| s.requests_per_sec);
            let low = rates.iter().copied().fold(f64::INFINITY, f64::min);
            let high = rates.iter().copied().fold(0.0, f64::max);
            let rate = median(rates);
            let base = *first.get_or_insert(rate);
            out.push_str(&format!(
                "| {protocol} | {worker} | {:.1} | {rate:.0} | {low:.0} to {high:.0} | {:+.1} % | {:.0} | {:.0} |\n",
                *bytes as f64 / 1_048_576.0,
                (rate / base - 1.0) * 100.0,
                median(of(|s| s.p99_us as f64)),
                median(of(|s| s.mean_cpu_percent)),
            ));
        }
    }
    out
}

#[tokio::main(flavor = "multi_thread")]
async fn main() -> Result<(), Error> {
    let args = args()?;
    anvil_transport::init();
    anvil_fixtures::init();
    let mut worker_bytes = vec![];
    for (label, path) in &args.workers {
        worker_bytes.push((label.clone(), std::fs::metadata(path).map_err(|e| format!("{}: {e}", path.display()))?.len()));
    }
    let mut samples = vec![];
    for round in 0..args.rounds {
        for turn in 0..args.workers.len() {
            let (label, path) = &args.workers[(round + turn) % args.workers.len()];
            for (policy, protocol) in PROTOCOLS {
                let report = measure(path, policy, protocol, args.seconds).await.map_err(|e| format!("{label}: {e}"))?;
                let sample = Sample {
                    worker: label.clone(),
                    protocol,
                    round: round + 1,
                    requests_per_sec: report.achieved_rate_per_sec,
                    p50_us: report.latency_success.p50_us,
                    p99_us: report.latency_success.p99_us,
                    mean_cpu_percent: mean_cpu_percent(&report).ok_or("the worker reported no CPU use")?,
                    peak_cpu_percent: report.generator.peak_cpu_percent,
                };
                eprintln!("round {} {label} {protocol}: {:.0} requests/s", sample.round, sample.requests_per_sec);
                samples.push(sample);
            }
        }
    }
    let results = Results {
        os: std::env::consts::OS,
        arch: std::env::consts::ARCH,
        cpus: std::thread::available_parallelism().map_or(0, |n| n.get()),
        virtual_users: VIRTUAL_USERS,
        seconds: args.seconds,
        rounds: args.rounds,
        worker_bytes,
        samples,
    };
    std::fs::write(&args.out, serde_json::to_vec_pretty(&results)?)?;
    println!("{}", summary(&results));
    Ok(())
}
