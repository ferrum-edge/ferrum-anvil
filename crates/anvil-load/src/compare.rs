//! Run comparison. Lists every semantic difference between two reports and
//! only presents latency deltas when the measurement semantics are
//! compatible (same engine build, workload model, warmup handling, protocol,
//! connection mode, dataset and request set). Incompatible runs get the
//! reasons instead of numbers that look equivalent but are not (LOAD-014).
//! Runs of different load units (HTTP requests vs WebSocket sessions vs UDP
//! exchanges, ...) are refused outright (LOAD-013).

use anvil_domain::Id;
use anvil_domain::load::{ConnectionMode, LoadReport, LoadUnitKind, Workload};
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Impact {
    /// Measurements are not comparable; latency deltas are withheld.
    Blocking,
    /// Comparable, but the difference must be kept in mind.
    Caution,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SemanticDifference {
    pub aspect: String,
    pub a: String,
    pub b: String,
    pub impact: Impact,
    pub explanation: String,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct MetricDelta {
    pub metric: String,
    pub a: f64,
    pub b: f64,
    /// `b - a`.
    pub delta: f64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub delta_percent: Option<f64>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum LatencyComparison {
    Comparable { deltas: Vec<MetricDelta> },
    NotComparable { reasons: Vec<String> },
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Comparison {
    pub run_a: Id,
    pub run_b: Id,
    pub compatible: bool,
    pub differences: Vec<SemanticDifference>,
    pub latency: LatencyComparison,
    pub summary: String,
}

fn model(w: &Workload) -> &'static str {
    match w {
        Workload::ClosedVirtualUsers { .. } => "closed (virtual users)",
        Workload::OpenArrivalRate { .. } => "open (arrival rate)",
        Workload::Iterations { .. } => "iterations",
    }
}

fn level(w: &Workload) -> String {
    match w {
        Workload::ClosedVirtualUsers { stages, think_time_ms } => {
            format!("stages {:?}, think {think_time_ms} ms", stages.iter().map(|s| (s.duration_secs, s.target)).collect::<Vec<_>>())
        }
        Workload::OpenArrivalRate { stages, max_in_flight } => {
            format!("stages {:?}, max in flight {max_in_flight}", stages.iter().map(|s| (s.duration_secs, s.target)).collect::<Vec<_>>())
        }
        Workload::Iterations { iterations, concurrency } => format!("{iterations} iterations × {concurrency} concurrency"),
    }
}

fn protocols(r: &LoadReport) -> String {
    let mut p: Vec<&str> = r.protocols.iter().map(|(p, _)| p.as_str()).collect();
    p.sort_unstable();
    if p.is_empty() { "none observed".into() } else { p.join(", ") }
}

/// Failed units over finished units (canceled and in-flight units excluded).
/// A unit fails once however many ways it fails, so the count is the
/// per-unit union (`SendObservation::is_failure`), never a sum or a maximum
/// of the overlapping application and assertion counters. The failure
/// distribution records exactly one entry per failed non-timeout unit and
/// timeouts are counted by the ledger, so their sum is that union. The
/// counters only bound it: at least the larger of the two overlapping
/// subsets, at most their sum (and never more than `completed`).
fn failure_ratio(r: &LoadReport) -> f64 {
    let q = &r.requests;
    let finished = q.completed + q.transport_failures + q.timeouts;
    if finished == 0 {
        return 0.0;
    }
    distinct_failed_units(q, r.latency_failure.count) as f64 / finished as f64
}

/// How many finished units failed, counting each unit once however many ways
/// it failed. `application_failures` and `assertion_failures` are overlapping
/// subsets of `completed`, so they must never be summed into a failure total.
/// The failure-latency distribution records exactly one entry per failed
/// non-timeout unit, which makes the union recoverable from the aggregates;
/// the subset counters bound it against internally inconsistent input.
pub fn distinct_failed_units(requests: &anvil_domain::load::RequestCounts, latency_failure_count: u64) -> u64 {
    let q = requests;
    let base = q.transport_failures + q.timeouts;
    let lower = base + q.application_failures.max(q.assertion_failures);
    let upper = base + q.completed.min(q.application_failures + q.assertion_failures);
    (latency_failure_count + q.timeouts).min(upper).max(lower)
}

/// How datagram exchanges travelled: direct, or the tunnel kind (empty for
/// other units, so the difference never appears for them).
fn datagram_path(r: &LoadReport) -> String {
    match r.protocol_metrics.as_ref().and_then(|p| p.datagram.as_ref()) {
        None => String::new(),
        Some(d) => d.tunnels.as_ref().map(|t| format!("{} tunnel", crate::report::tunnel_name(t.kind))).unwrap_or_else(|| "direct".into()),
    }
}

fn unit(r: &LoadReport) -> LoadUnitKind {
    r.protocol_metrics.as_ref().map(|p| p.unit).unwrap_or_default()
}

/// Protocol denominators that are comparable between two runs of the same
/// unit kind (rates per unit, never raw totals of different run lengths).
fn protocol_deltas(a: &LoadReport, b: &LoadReport, mk: &dyn Fn(&str, f64, f64) -> MetricDelta) -> Vec<MetricDelta> {
    let (Some(pa), Some(pb)) = (&a.protocol_metrics, &b.protocol_metrics) else { return vec![] };
    let per = |n: u64, d: u64| if d == 0 { 0.0 } else { n as f64 / d as f64 };
    let mut out = Vec::new();
    if let (Some(x), Some(y)) = (&pa.grpc, &pb.grpc) {
        out.push(mk("non-OK status ratio", per(x.non_ok, x.ok + x.non_ok), per(y.non_ok, y.ok + y.non_ok)));
        out.push(mk("missing-status ratio", per(x.missing_status, a.requests.started), per(y.missing_status, b.requests.started)));
    }
    if let (Some(x), Some(y)) = (&pa.stream, &pb.stream) {
        if let (Some(sx), Some(sy)) = (x.messages_sent, y.messages_sent) {
            out.push(mk("messages sent per opened stream", per(sx, x.opened), per(sy, y.opened)));
        }
        out.push(mk("messages received per opened stream", per(x.messages_received, x.opened), per(y.messages_received, y.opened)));
        if x.time_to_first_message.count > 0 && y.time_to_first_message.count > 0 {
            out.push(mk("time to first message p50 (µs)", x.time_to_first_message.p50_us as f64, y.time_to_first_message.p50_us as f64));
            out.push(mk("time to first message p99 (µs)", x.time_to_first_message.p99_us as f64, y.time_to_first_message.p99_us as f64));
        }
    }
    if let (Some(x), Some(y)) = (&pa.websocket, &pb.websocket) {
        out.push(mk("sessions opened ratio", per(x.opened, a.requests.started), per(y.opened, b.requests.started)));
        out.push(mk("messages received per opened session", per(x.messages_received, x.opened), per(y.messages_received, y.opened)));
        if x.rtt.count > 0 && y.rtt.count > 0 {
            out.push(mk("round trip p50 (µs)", x.rtt.p50_us as f64, y.rtt.p50_us as f64));
            out.push(mk("round trip p99 (µs)", x.rtt.p99_us as f64, y.rtt.p99_us as f64));
        }
    }
    if let (Some(x), Some(y)) = (&pa.tcp, &pb.tcp) {
        out.push(mk(
            "frames received per exchange",
            per(x.frames_received, a.requests.completed),
            per(y.frames_received, b.requests.completed),
        ));
    }
    if let (Some(x), Some(y)) = (&pa.datagram, &pb.datagram) {
        // An observed ratio, never a delivery rate.
        out.push(mk(
            "datagrams received per sent (observed)",
            per(x.datagrams_received, x.datagrams_sent),
            per(y.datagrams_received, y.datagrams_sent),
        ));
        out.push(mk(
            "exchanges with no response observed (ratio)",
            per(x.exchanges_silent, a.requests.completed),
            per(y.exchanges_silent, b.requests.completed),
        ));
        if let (Some(tx), Some(ty)) = (&x.tunnels, &y.tunnels) {
            out.push(mk("tunnels established (ratio)", per(tx.established, tx.attempted), per(ty.established, ty.attempted)));
            if tx.setup.count > 0 && ty.setup.count > 0 {
                out.push(mk("tunnel setup p50 (µs)", tx.setup.p50_us as f64, ty.setup.p50_us as f64));
                out.push(mk("tunnel setup p99 (µs)", tx.setup.p99_us as f64, ty.setup.p99_us as f64));
            }
        }
    }
    out
}

pub fn compare(a: &LoadReport, b: &LoadReport) -> Comparison {
    // Two runs of different protocols measure different units: the comparison
    // is refused outright, not merely flagged (LOAD-013).
    let (ua, ub) = (unit(a), unit(b));
    if ua != ub {
        let reason = format!(
            "load unit differs ({} vs {}): the runs count different things (e.g. requests vs sessions vs datagram exchanges), so no count, rate or latency is comparable",
            crate::protocol::label(ua),
            crate::protocol::label(ub)
        );
        return Comparison {
            run_a: a.run_id,
            run_b: b.run_id,
            compatible: false,
            differences: vec![SemanticDifference {
                aspect: "load unit".into(),
                a: crate::protocol::label(ua).into(),
                b: crate::protocol::label(ub).into(),
                impact: Impact::Blocking,
                explanation: "Runs of different protocols are never compared.".into(),
            }],
            latency: LatencyComparison::NotComparable { reasons: vec![reason] },
            summary: "Refused: these runs load different protocols. Compare two runs of the same protocol.".into(),
        };
    }
    let mut d = Vec::new();
    let mut diff = |aspect: &str, va: String, vb: String, impact: Impact, why: &str| {
        if va != vb {
            d.push(SemanticDifference { aspect: aspect.into(), a: va, b: vb, impact, explanation: why.into() });
        }
    };
    use Impact::*;
    diff("engine", a.engine.clone(), b.engine.clone(), Blocking, "Different load engines measure and classify differently.");
    diff(
        "engine version",
        a.engine_version.clone(),
        b.engine_version.clone(),
        Blocking,
        "Engine/transport builds can change timing boundaries and classification.",
    );
    diff(
        "workload model",
        model(&a.plan.workload).into(),
        model(&b.plan.workload).into(),
        Blocking,
        "Closed-workload latency is throttled by the target itself; open-workload latency is not. The numbers answer different questions.",
    );
    diff(
        "warmup",
        format!("{} s, included in metrics: {}", a.plan.warmup_secs, a.warmup_included_in_metrics),
        format!("{} s, included in metrics: {}", b.plan.warmup_secs, b.warmup_included_in_metrics),
        Blocking,
        "Different warmup handling changes which samples (cold connections, caches, JIT) are in the distributions.",
    );
    diff("protocol", protocols(a), protocols(b), Blocking, "HTTP/1.1, HTTP/2 and HTTP/3 have different connection and multiplexing costs.");
    diff(
        "datagram path",
        datagram_path(a),
        datagram_path(b),
        Blocking,
        "Exchanges through a tunnel pay a tunnel setup each and reach the target through the proxy; direct exchanges do not.",
    );
    let mode_applies = crate::protocol::connection_mode_applies(ua);
    diff(
        "connection mode",
        format!("{:?}", a.plan.connection_mode),
        format!("{:?}", b.plan.connection_mode),
        if mode_applies { Blocking } else { Caution },
        if !mode_applies {
            "This unit opens its own connection in either mode, so the setting did not change how it connected."
        } else if a.plan.connection_mode == ConnectionMode::Fresh || b.plan.connection_mode == ConnectionMode::Fresh {
            "Fresh mode pays a connection (and TLS handshake) per unit; persistent mode reuses connections."
        } else {
            "Connection handling differs."
        },
    );
    diff(
        "dataset",
        a.dataset_sha256.clone().unwrap_or_else(|| "none".into()),
        b.dataset_sha256.clone().unwrap_or_else(|| "none".into()),
        Blocking,
        "Different input data exercises different code paths and payload sizes.",
    );
    let set = |r: &LoadReport| {
        let mut ids: Vec<String> = if r.plan.mix.is_empty() {
            r.plan.chain.iter().map(|i| i.to_string()).collect()
        } else {
            r.plan.mix.iter().map(|m| format!("{}×{}", m.request_id, m.weight)).collect()
        };
        if !r.plan.mix.is_empty() {
            ids.sort();
        }
        ids.join(" → ")
    };
    diff("request set", set(a), set(b), Blocking, "The runs sent different requests or a different weighted mix.");
    diff(
        "request revisions",
        format!("{:?}", a.request_revisions),
        format!("{:?}", b.request_revisions),
        Caution,
        "The same requests were edited between runs; that may be the change under test, but confirm it.",
    );
    diff("load level", level(&a.plan.workload), level(&b.plan.workload), Caution, "Different load levels are expected to change latency.");
    diff(
        "completeness",
        format!("{:?}{}", a.completion, if a.partial { " (partial)" } else { "" }),
        format!("{:?}{}", b.completion, if b.partial { " (partial)" } else { "" }),
        Caution,
        "A partial run covers less time and may stop in a different phase.",
    );
    diff(
        "generator saturation",
        a.generator.target_not_achieved.to_string(),
        b.generator.target_not_achieved.to_string(),
        Caution,
        "A run whose generator could not sustain the target measures the generator as much as the system under test.",
    );
    if a.schema_version != b.schema_version {
        diff(
            "report schema",
            a.schema_version.to_string(),
            b.schema_version.to_string(),
            Caution,
            "Reports were written by different schema versions.",
        );
    }

    let blocking: Vec<String> = d
        .iter()
        .filter(|x| x.impact == Blocking)
        .map(|x| format!("{} differs ({} vs {}): {}", x.aspect, x.a, x.b, x.explanation))
        .collect();
    let compatible = blocking.is_empty();
    let latency = if compatible {
        let pct = |a: f64, b: f64| (a != 0.0).then_some((b - a) / a * 100.0);
        let mk = |m: &str, va: f64, vb: f64| MetricDelta { metric: m.into(), a: va, b: vb, delta: vb - va, delta_percent: pct(va, vb) };
        let (la, lb) = (&a.latency_success, &b.latency_success);
        let mut deltas = Vec::new();
        // Percentiles exist only over successful units; with none on either
        // side there is nothing to compare (never "0 µs").
        if la.count > 0 && lb.count > 0 {
            deltas.extend([
                mk("success p50 (µs)", la.p50_us as f64, lb.p50_us as f64),
                mk("success p90 (µs)", la.p90_us as f64, lb.p90_us as f64),
                mk("success p95 (µs)", la.p95_us as f64, lb.p95_us as f64),
                mk("success p99 (µs)", la.p99_us as f64, lb.p99_us as f64),
                mk("success mean (µs)", la.mean_us as f64, lb.mean_us as f64),
            ]);
        }
        deltas.extend([
            mk("achieved rate (/s)", a.achieved_rate_per_sec, b.achieved_rate_per_sec),
            mk("failed-unit ratio", failure_ratio(a), failure_ratio(b)),
            mk("timeouts (censored)", a.timeouts_censored.count as f64, b.timeouts_censored.count as f64),
            mk("dropped arrivals", a.counts.dropped as f64, b.counts.dropped as f64),
        ]);
        deltas.extend(protocol_deltas(a, b, &mk));
        LatencyComparison::Comparable { deltas }
    } else {
        LatencyComparison::NotComparable { reasons: blocking.clone() }
    };
    let cautions = d.iter().filter(|x| x.impact == Caution).count();
    let summary = if compatible {
        format!("Comparable runs ({cautions} caution(s)). Latency deltas are computed from each run's merged histograms.")
    } else {
        format!(
            "Not comparable: {} blocking difference(s). Latency deltas are withheld because the runs measured different things; align the test parameters first.",
            blocking.len()
        )
    };
    Comparison { run_a: a.run_id, run_b: b.run_id, compatible, differences: d, latency, summary }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::metrics::{Metrics, SendObservation, Terminal};
    use crate::report::tests::sample_report;
    use anvil_domain::load::{RequestCounts, Stage};

    #[test]
    fn load_014_incompatible_runs_withhold_latency_deltas() {
        let a = sample_report();
        let mut b = a.clone();
        b.run_id = Id::new();
        b.plan.warmup_secs = 30;
        b.plan.workload = Workload::ClosedVirtualUsers { stages: vec![Stage { duration_secs: 5, target: 4 }], think_time_ms: 0 };
        b.engine_version = "anvil-load/9.9.9+anvil-transport/9.9.9".into();
        b.protocols = vec![("h2".into(), 10)];
        b.plan.connection_mode = ConnectionMode::Fresh;
        b.dataset_sha256 = Some("cd".repeat(32));
        b.latency_success.p99_us = 1;
        let c = compare(&a, &b);
        assert!(!c.compatible);
        let aspects: Vec<&str> = c.differences.iter().filter(|x| x.impact == Impact::Blocking).map(|x| x.aspect.as_str()).collect();
        for want in ["engine version", "workload model", "warmup", "protocol", "connection mode", "dataset"] {
            assert!(aspects.contains(&want), "missing {want}: {aspects:?}");
        }
        match &c.latency {
            LatencyComparison::NotComparable { reasons } => assert_eq!(reasons.len(), aspects.len()),
            other => panic!("latency must not be compared: {other:?}"),
        }
        assert!(c.summary.contains("Not comparable"));
    }

    #[test]
    fn compatible_runs_get_deltas_and_cautions() {
        let a = sample_report();
        let mut b = a.clone();
        b.run_id = Id::new();
        b.latency_success.p99_us = a.latency_success.p99_us * 2;
        b.plan.workload = Workload::OpenArrivalRate {
            stages: vec![Stage { duration_secs: 0, target: 20 }, Stage { duration_secs: 5, target: 20 }],
            max_in_flight: 4,
        };
        b.request_revisions = vec![Id::new()];
        let c = compare(&a, &b);
        assert!(c.compatible, "{:?}", c.differences);
        assert!(c.differences.iter().all(|x| x.impact == Impact::Caution));
        assert!(c.differences.iter().any(|x| x.aspect == "load level"));
        let LatencyComparison::Comparable { deltas } = &c.latency else { panic!() };
        let p99 = deltas.iter().find(|x| x.metric.starts_with("success p99")).unwrap();
        assert_eq!(p99.delta_percent, Some(100.0));
    }

    /// Direct and tunneled datagram runs, or two kinds of tunnel, measure
    /// different paths: their latencies are withheld; the same path compares.
    #[test]
    fn datagram_runs_over_different_paths_are_not_comparable() {
        use anvil_domain::execution::TunnelKind;
        use anvil_domain::load::{DatagramLoadMetrics, LatencySummary, ProtocolLoadMetrics, TunnelLoadMetrics};
        let base = sample_report();
        let with_path = |tunnel: Option<TunnelKind>| {
            let mut r = base.clone();
            r.run_id = Id::new();
            r.protocol_metrics = Some(ProtocolLoadMetrics {
                unit: LoadUnitKind::UdpExchange,
                datagram: Some(DatagramLoadMetrics {
                    tunnels: tunnel.map(|kind| TunnelLoadMetrics {
                        kind,
                        attempted: 4,
                        established: 4,
                        refused: 0,
                        failed: 0,
                        timed_out: 0,
                        canceled: 0,
                        setup: LatencySummary::default(),
                    }),
                    ..Default::default()
                }),
                ..Default::default()
            });
            r
        };
        let (direct, masque, hbone) = (with_path(None), with_path(Some(TunnelKind::ConnectUdp)), with_path(Some(TunnelKind::Hbone)));
        for (a, b) in [(&direct, &masque), (&masque, &hbone)] {
            let c = compare(a, b);
            assert!(!c.compatible);
            assert!(c.differences.iter().any(|x| x.aspect == "datagram path" && x.impact == Impact::Blocking), "{:?}", c.differences);
        }
        let c = compare(&masque, &with_path(Some(TunnelKind::ConnectUdp)));
        assert!(c.compatible, "{:?}", c.differences);
        let LatencyComparison::Comparable { deltas } = &c.latency else { panic!() };
        assert!(deltas.iter().any(|d| d.metric == "tunnels established (ratio)"));
    }

    pub(crate) fn obs(terminal: Terminal, application_failure: bool, assertion_failure: bool) -> SendObservation {
        SendObservation { terminal, application_failure, assertion_failure, latency_us: 1_000, ..Default::default() }
    }

    /// `r` with its send ledger and failure distribution replaced by `units`,
    /// accumulated the way the executor does (`end_send` + `Metrics::record`).
    pub(crate) fn with_units(mut r: LoadReport, units: &[SendObservation]) -> LoadReport {
        let mut m = Metrics::new();
        let mut q = RequestCounts::default();
        for o in units {
            q.started += 1;
            match o.terminal {
                Terminal::Completed => q.completed += 1,
                Terminal::TransportFailure => q.transport_failures += 1,
                Terminal::Timeout => q.timeouts += 1,
                Terminal::Canceled => q.canceled += 1,
            }
            q.application_failures += o.application_failure as u64;
            q.assertion_failures += o.assertion_failure as u64;
            m.record(o);
        }
        r.requests = q;
        r.latency_failure = m.failure.summary();
        r.timeouts_censored.count = m.censored.count();
        r
    }

    /// The comparison ratio equals per-unit `is_failure()` accounting.
    fn assert_failure_ratio(units: &[SendObservation], want: f64) {
        let finished = units.iter().filter(|o| o.terminal != Terminal::Canceled).count();
        let failed = units.iter().filter(|o| o.is_failure()).count();
        let per_unit = if finished == 0 { 0.0 } else { failed as f64 / finished as f64 };
        assert_eq!(per_unit, want, "fixture");
        assert_eq!(failure_ratio(&with_units(sample_report(), units)), want);
    }

    #[test]
    fn distinct_failed_units_counts_assertion_only_and_overlapping_failures() {
        // The exported counter the CLI progress line and saved-report
        // summaries use: assertion-only failures count, overlapping
        // application+assertion failures count once, canceled never count.
        let cases: &[(&[SendObservation], u64)] = &[
            (&[obs(Terminal::Completed, false, true)], 1),
            (&[obs(Terminal::Completed, true, true), obs(Terminal::Completed, false, false)], 1),
            (
                &[
                    obs(Terminal::TransportFailure, false, false),
                    obs(Terminal::Timeout, false, false),
                    obs(Terminal::Completed, false, true),
                    obs(Terminal::Canceled, false, false),
                ],
                3,
            ),
        ];
        for (units, want) in cases {
            let r = with_units(sample_report(), units);
            assert_eq!(distinct_failed_units(&r.requests, r.latency_failure.count), *want);
        }
    }

    #[test]
    fn failure_ratio_counts_disjoint_failures_once_each() {
        // HTTP 500 with passing assertions, HTTP 200 with a failed assertion.
        assert_failure_ratio(&[obs(Terminal::Completed, true, false), obs(Terminal::Completed, false, true)], 1.0);
    }

    #[test]
    fn failure_ratio_counts_overlapping_failures_once() {
        // Same counters as the disjoint case, but one unit failed both ways.
        assert_failure_ratio(&[obs(Terminal::Completed, true, true), obs(Terminal::Completed, false, false)], 0.5);
        // Partial overlap: the union (3) is neither the maximum (2) nor the sum (4).
        assert_failure_ratio(
            &[
                obs(Terminal::Completed, true, true),
                obs(Terminal::Completed, true, false),
                obs(Terminal::Completed, false, true),
                obs(Terminal::Completed, false, false),
            ],
            0.75,
        );
    }

    #[test]
    fn failure_ratio_counts_identical_failure_sets_once() {
        assert_failure_ratio(
            &[
                obs(Terminal::Completed, true, true),
                obs(Terminal::Completed, true, true),
                obs(Terminal::Completed, false, false),
                obs(Terminal::Completed, false, false),
            ],
            0.5,
        );
    }

    #[test]
    fn failure_ratio_with_transport_failures_timeouts_and_cancellations() {
        // Canceled units are not finished; transport failures and timeouts always fail.
        assert_failure_ratio(
            &[
                obs(Terminal::TransportFailure, false, false),
                obs(Terminal::Timeout, false, false),
                obs(Terminal::Completed, true, false),
                obs(Terminal::Completed, false, true),
                obs(Terminal::Completed, false, false),
                obs(Terminal::Canceled, false, false),
            ],
            0.8,
        );
        // A completed exchange with no response observed is neither success nor failure.
        let silent = SendObservation { no_response: true, ..obs(Terminal::Completed, false, false) };
        assert_failure_ratio(&[silent, obs(Terminal::Completed, false, true)], 0.5);
    }

    #[test]
    fn failure_ratio_without_finished_units_is_zero() {
        assert_failure_ratio(&[], 0.0);
        assert_failure_ratio(&[obs(Terminal::Canceled, false, false)], 0.0);
    }

    #[test]
    fn comparison_distinguishes_disjoint_from_overlapping_failures() {
        let base = sample_report();
        let a = with_units(base.clone(), &[obs(Terminal::Completed, true, true), obs(Terminal::Completed, false, false)]);
        let mut b = with_units(base, &[obs(Terminal::Completed, true, false), obs(Terminal::Completed, false, true)]);
        b.run_id = Id::new();
        assert_eq!(a.requests, b.requests, "the counters alone cannot tell the runs apart");
        let c = compare(&a, &b);
        assert!(c.compatible, "{:?}", c.differences);
        let LatencyComparison::Comparable { deltas } = &c.latency else { panic!() };
        let failed = deltas.iter().find(|x| x.metric == "failed-unit ratio").unwrap();
        assert_eq!((failed.a, failed.b, failed.delta), (0.5, 1.0, 0.5));
    }
}
