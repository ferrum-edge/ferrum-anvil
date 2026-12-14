//! HTTP/3 over QUIC (quinn + h3) with measured QUIC phases.
//!
//! There is no TCP phase on this path: DNS then QUIC handshake (which
//! includes TLS 1.3). Forced HTTP/3 never sends over TCP; the engine records
//! any fallback as a separate attempt.
//!
//! 0-RTT early data (only with the early-data opt-in, see
//! [`EarlyDataIntent`]): a new connection resumes a session ticket from the
//! [`TicketCache`]; when the ticket allows early data, `Connecting::into_0rtt`
//! hands over the connection before the handshake completes, HTTP/3 is set up
//! and the request is written as 0-RTT data, and the handshake outcome says
//! whether the server accepted it. A rejected request was discarded by the
//! server unread, so it is written once more on the established connection
//! (recorded as `resent_after_handshake`, never as an application retry).
//!
//! A request that fails before any response on a reused pooled connection is
//! sent once more on a new connection when that is safe (see
//! [`H3Transport::execute_attempt`]): by this transport when none of it
//! left, else by the engine, which signs it again.

use crate::connection_fields::ConnectionSpecific;
use crate::dns;
use crate::errors::display_chain;
use crate::fence::Generations;
use crate::http::{AttemptOutput, CacheGenerations, EarlyDataIntent, HttpPlan, sleep_until_opt};
use crate::recorder::{EventCtx, Recorder};
use crate::session::header_entries;
use crate::tickets::{HandshakeGuard, ResumptionContext, TicketCache, TicketTransport};
use crate::tls;
use anvil_domain::Timestamp;
use anvil_domain::events::ExecutionEvent;
use anvil_domain::execution::*;
use anvil_domain::settings::Limits;
use bytes::{Buf, Bytes, BytesMut};
use parking_lot::Mutex;
use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::{Arc, Weak};
use std::time::{Duration, Instant};
use tokio_util::sync::CancellationToken;

pub(crate) type SendReq = h3::client::SendRequest<h3_quinn::OpenStreams, Bytes>;

/// A QUIC connection with HTTP/3 set up on it, shared by its clones.
/// A connection the pool gives up is closed explicitly ([`H3Conn::close`]).
/// While the HTTP/3 driver task runs, h3 would also close it with
/// `H3_NO_ERROR` once the last `SendRequest` is dropped; closing explicitly
/// does not rely on h3's internal count of senders, and it closes a
/// connection whose early data was refused with `H3_NO_ERROR` instead of
/// quinn's implicit code 0.
#[derive(Clone)]
struct H3Conn {
    send: SendReq,
    quic: quinn::Connection,
    template: ConnectionObservation,
    served: Arc<std::sync::atomic::AtomicU32>,
    /// Requests in flight on the connection. They share it (multiplexed),
    /// so its idleness is read from here.
    streams: Arc<Mutex<StreamUse>>,
}

struct StreamUse {
    active: usize,
    /// When the last request in flight ended (or the connection was opened).
    idle_since: Instant,
}

impl H3Conn {
    fn new(send: SendReq, quic: quinn::Connection, template: ConnectionObservation) -> Self {
        H3Conn {
            send,
            quic,
            template,
            served: Arc::new(std::sync::atomic::AtomicU32::new(0)),
            streams: Arc::new(Mutex::new(StreamUse { active: 0, idle_since: Instant::now() })),
        }
    }

    /// Neither closed nor draining: after the peer's `GOAWAY` the connection
    /// takes no new request (RFC 9114 §5.2), and h3 would refuse to open one.
    fn is_usable(&self) -> bool {
        use h3::ConnectionState;
        self.quic.close_reason().is_none() && !self.send.is_closing()
    }

    /// Since when the connection has carried no request; `None` while
    /// requests are in flight on it.
    fn idle_start(&self) -> Option<Instant> {
        let u = self.streams.lock();
        (u.active == 0).then_some(u.idle_since)
    }

    /// Closed, or idle for at least `ttl`.
    fn expired(&self, now: Instant, ttl: Duration) -> bool {
        !self.is_usable() || self.idle_start().is_some_and(|t| now.saturating_duration_since(t) >= ttl)
    }

    /// Close the QUIC connection with `H3_NO_ERROR`. Requests in flight on it
    /// would fail, so only a connection carrying none is closed.
    fn close(&self) {
        self.quic.close(H3_NO_ERROR.into(), b"");
    }
}

fn close_all(conns: Vec<H3Conn>) {
    for c in conns {
        c.close();
    }
}

/// One request's use of a connection. While any is held the connection is
/// busy: it is never expired or evicted as idle. When the last one ends, the
/// pool's idle cap is applied again, or the connection is closed when the
/// pool no longer holds it (it was never pooled, or was evicted, replaced or
/// cleared while busy).
struct StreamLease {
    conn: H3Conn,
    key: String,
    pool: Weak<PoolShared>,
}

impl Drop for StreamLease {
    fn drop(&mut self) {
        let now_idle = {
            let mut u = self.conn.streams.lock();
            u.active = u.active.saturating_sub(1);
            if u.active == 0 {
                u.idle_since = Instant::now();
            }
            u.active == 0
        };
        if !now_idle {
            return;
        }
        match self.pool.upgrade() {
            Some(pool) => pool.released(&self.key, &self.conn),
            None => self.conn.close(),
        }
    }
}

const MAX_IDLE_TOTAL: usize = 64;
const IDLE_TTL: Duration = Duration::from_secs(90);
/// How long the connection that answered `425 Too Early` is kept at most for
/// the retry (the engine sends it right away); shorter when the idle TTL is.
const TOO_EARLY_TTL: Duration = Duration::from_secs(10);

/// Bounds of the pooled QUIC connections. The pool keeps one connection per
/// key (isolation, destination and TLS profile), shared by that key's
/// requests.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PoolLimits {
    /// Idle connections kept across all keys; the longest idle is closed
    /// first when one more would exceed it.
    pub max_idle_total: usize,
    /// How long a connection may stay idle before it is closed, whether or
    /// not its key is used again.
    pub idle_ttl: Duration,
}

impl Default for PoolLimits {
    fn default() -> Self {
        PoolLimits { max_idle_total: MAX_IDLE_TOTAL, idle_ttl: IDLE_TTL }
    }
}

/// What the pool holds right now.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct PoolStats {
    /// Pooled connections (one per key), idle or carrying requests.
    pub connections: usize,
    /// Pooled connections carrying no request.
    pub idle: usize,
}

/// QUIC connection pool keyed by isolation + destination + TLS profile.
///
/// Idle connections are bounded in total, and a background sweep closes
/// those idle longer than the TTL even when their key is never used again.
/// The sweep runs only while the pool holds connections. A connection the
/// pool gives up is closed at once when idle, else when its last request
/// ends; closing happens outside the pool lock. A connection opened by an
/// attempt whose execution began before a [`Pool::clear`] (a vault lock), or
/// before a [`Pool::clear_isolation`] of its isolation (a workspace delete),
/// is never pooled: it serves that attempt only (see [`HttpPlan::fence`]).
struct Pool {
    shared: Arc<PoolShared>,
}

struct PoolShared {
    limits: PoolLimits,
    state: Mutex<PoolState>,
}

#[derive(Default)]
struct PoolState {
    /// Advanced by [`Pool::clear`] and [`Pool::clear_isolation`]; an attempt
    /// takes the generation before it acquires a connection.
    generations: Generations,
    conns: HashMap<String, H3Conn>,
    /// The connection that answered `425 Too Early`, kept (even with
    /// connection reuse off) for the one retry the engine sends on it after
    /// the handshake (RFC 8470 §5.2). It can also be the key's pooled one.
    too_early: HashMap<String, H3Conn>,
    sweeper: Option<tokio::task::JoinHandle<()>>,
}

impl PoolState {
    /// Whether the pool holds connection `id` under `key`, for reuse or for
    /// the retry after 425.
    fn holds(&self, key: &str, id: u64) -> bool {
        let is = |c: Option<&H3Conn>| c.is_some_and(|c| c.template.id == id);
        is(self.conns.get(key)) || is(self.too_early.get(key))
    }

    /// Of the connections just removed, those to close now: idle and no
    /// longer held under their key. A busy one is closed when its last
    /// request ends (see [`StreamLease`]).
    fn to_close(&self, removed: Vec<(String, H3Conn)>) -> Vec<H3Conn> {
        removed.into_iter().filter(|(k, c)| c.idle_start().is_some() && !self.holds(k, c.template.id)).map(|(_, c)| c).collect()
    }
}

impl Pool {
    fn with_limits(limits: PoolLimits) -> Self {
        Pool { shared: Arc::new(PoolShared { limits, state: Mutex::new(PoolState::default()) }) }
    }

    fn stats(&self) -> PoolStats {
        let state = self.shared.state.lock();
        PoolStats { connections: state.conns.len(), idle: state.conns.values().filter(|c| c.idle_start().is_some()).count() }
    }

    /// Count one more request on `c`. For a pooled connection it is taken
    /// under the pool lock, so a connection is never handed out and evicted
    /// at once.
    fn lease(&self, key: &str, c: &H3Conn) -> StreamLease {
        c.streams.lock().active += 1;
        StreamLease { conn: c.clone(), key: key.to_string(), pool: Arc::downgrade(&self.shared) }
    }

    /// The pooled connection for `key`, leased for one request, unless it
    /// is closed or expired (then it is removed and closed).
    fn checkout(&self, key: &str) -> Option<(H3Conn, StreamLease)> {
        let now = Instant::now();
        let ttl = self.shared.limits.idle_ttl;
        let (found, stale) = {
            let mut state = self.shared.state.lock();
            if state.conns.get(key)?.expired(now, ttl) {
                let removed = state.conns.remove_entry(key).into_iter().collect();
                (None, state.to_close(removed))
            } else {
                let c = state.conns.get(key)?.clone();
                let lease = self.lease(key, &c);
                (Some((c, lease)), Vec::new())
            }
        };
        close_all(stale);
        found
    }

    fn generation(&self) -> u64 {
        self.shared.state.lock().generations.current()
    }

    /// Pool a new connection for `key`, leased for the request that opened
    /// it. It replaces the key's previous connection, if any; that one is
    /// closed once no request is in flight on it. After a [`clear`](Self::clear)
    /// since `generation`, or a [`clear_isolation`](Self::clear_isolation) of
    /// its key's isolation, it is only leased (closed when the request ends).
    fn checkin(&self, key: &str, c: H3Conn, generation: u64) -> StreamLease {
        let (lease, closing) = {
            let mut state = self.shared.state.lock();
            let lease = self.lease(key, &c);
            if !state.generations.admits(generation, key) {
                return lease;
            }
            let mut removed = Vec::new();
            removed.extend(state.conns.insert(key.to_string(), c).map(|old| (key.to_string(), old)));
            evict_over_cap(&mut state.conns, self.shared.limits.max_idle_total, &mut removed);
            self.ensure_sweeper(&mut state);
            (lease, state.to_close(removed))
        };
        close_all(closing);
        lease
    }

    /// Remove the key's connection if it is still `conn_id` (a request could
    /// not be written on it). It is closed once no request is in flight on it.
    fn evict(&self, key: &str, conn_id: u64) {
        let closing = {
            let mut state = self.shared.state.lock();
            let removed = match state.conns.get(key) {
                Some(c) if c.template.id == conn_id => state.conns.remove_entry(key).into_iter().collect(),
                _ => Vec::new(),
            };
            state.to_close(removed)
        };
        close_all(closing);
    }

    /// The connection kept for the retry after `425 Too Early`, if it is
    /// still usable and was kept less than [`TOO_EARLY_TTL`] ago.
    fn take_too_early(&self, key: &str) -> Option<(H3Conn, StreamLease)> {
        let ttl = self.shared.limits.idle_ttl.min(TOO_EARLY_TTL);
        let (found, stale) = {
            let mut state = self.shared.state.lock();
            let (k, c) = state.too_early.remove_entry(key)?;
            if c.expired(Instant::now(), ttl) {
                (None, state.to_close(vec![(k, c)]))
            } else {
                let lease = self.lease(key, &c);
                (Some((c, lease)), Vec::new())
            }
        };
        close_all(stale);
        found
    }

    fn keep_too_early(&self, key: &str, c: H3Conn, generation: u64) {
        let closing = {
            let mut state = self.shared.state.lock();
            if !state.generations.admits(generation, key) {
                // Cleared since the attempt began: not kept for the retry.
                return;
            }
            let mut removed = Vec::new();
            removed.extend(state.too_early.insert(key.to_string(), c).map(|old| (key.to_string(), old)));
            self.ensure_sweeper(&mut state);
            state.to_close(removed)
        };
        close_all(closing);
    }

    /// Start the background sweep unless it is running. It holds only a
    /// weak reference to the pool and stops once the pool is empty.
    fn ensure_sweeper(&self, state: &mut PoolState) {
        if state.sweeper.as_ref().is_some_and(|h| !h.is_finished()) {
            return;
        }
        let Ok(rt) = tokio::runtime::Handle::try_current() else { return };
        let weak = Arc::downgrade(&self.shared);
        let every = self.shared.sweep_every();
        state.sweeper = Some(rt.spawn(async move {
            loop {
                tokio::time::sleep(every).await;
                let Some(shared) = weak.upgrade() else { return };
                if !shared.sweep(Instant::now()) {
                    return;
                }
            }
        }));
    }

    fn clear(&self) {
        let closing = {
            let mut state = self.shared.state.lock();
            state.generations.clear();
            let removed = std::mem::take(&mut state.conns).into_iter().chain(std::mem::take(&mut state.too_early)).collect();
            state.to_close(removed)
        };
        close_all(closing);
    }

    fn clear_isolation(&self, isolation: &str) {
        let prefix = format!("{isolation}|");
        let closing = {
            let mut state = self.shared.state.lock();
            state.generations.clear_isolation(isolation);
            let mut removed: Vec<_> = state.conns.extract_if(|k, _| k.starts_with(&prefix)).collect();
            removed.extend(state.too_early.extract_if(|k, _| k.starts_with(&prefix)));
            state.to_close(removed)
        };
        close_all(closing);
    }
}

impl Drop for Pool {
    fn drop(&mut self) {
        // Idle connections close now, busy ones when their request ends.
        self.clear();
    }
}

impl Drop for PoolShared {
    fn drop(&mut self) {
        // The sweep holds only a weak reference and would end on its next
        // tick; end it now instead.
        if let Some(sweeper) = self.state.get_mut().sweeper.take() {
            sweeper.abort();
        }
    }
}

impl PoolShared {
    /// How often the sweep runs: often enough for the shorter of the idle
    /// TTL and [`TOO_EARLY_TTL`], so the connection kept for the retry after
    /// 425 is closed soon after its 10 s even when no retry takes it.
    fn sweep_every(&self) -> Duration {
        sweep_interval(self.limits.idle_ttl.min(TOO_EARLY_TTL))
    }

    /// Close closed, expired and over-cap idle connections. Returns whether
    /// the pool still holds any; the sweeper stops otherwise.
    fn sweep(&self, now: Instant) -> bool {
        self.sweep_at(now, true)
    }

    fn sweep_at(&self, now: Instant, forget_sweeper_when_empty: bool) -> bool {
        let ttl = self.limits.idle_ttl;
        let too_early_ttl = ttl.min(TOO_EARLY_TTL);
        let (more, closing) = {
            let mut state = self.state.lock();
            let mut removed: Vec<_> = state.conns.extract_if(|_, c| c.expired(now, ttl)).collect();
            evict_over_cap(&mut state.conns, self.limits.max_idle_total, &mut removed);
            removed.extend(state.too_early.extract_if(|_, c| c.expired(now, too_early_ttl)));
            let more = !state.conns.is_empty() || !state.too_early.is_empty();
            if !more && forget_sweeper_when_empty {
                state.sweeper = None;
            }
            (more, state.to_close(removed))
        };
        close_all(closing);
        more
    }

    /// The last request in flight on `conn` ended: apply the idle cap while
    /// the pool holds the connection under `key`, else close it. It is left
    /// open if another request took it meanwhile; that one's end closes it.
    fn released(&self, key: &str, conn: &H3Conn) {
        let (close, closing) = {
            let mut state = self.state.lock();
            let held = state.holds(key, conn.template.id);
            let mut removed = Vec::new();
            if held {
                evict_over_cap(&mut state.conns, self.limits.max_idle_total, &mut removed);
            }
            (!held && conn.idle_start().is_some(), state.to_close(removed))
        };
        if close {
            conn.close();
        }
        close_all(closing);
    }
}

/// How often the sweep runs: a connection is closed at most a sixth of the
/// TTL (and at most 15 s) after it expired.
fn sweep_interval(ttl: Duration) -> Duration {
    (ttl / 6).clamp(Duration::from_millis(10), Duration::from_secs(15))
}

/// Move the longest-idle connections to `out` until at most `max` remain
/// idle. Connections carrying requests are not idle and stay.
fn evict_over_cap(conns: &mut HashMap<String, H3Conn>, max: usize, out: &mut Vec<(String, H3Conn)>) {
    let mut idle = conns.values().filter(|c| c.idle_start().is_some()).count();
    while idle > max {
        let oldest = conns.iter().filter_map(|(k, c)| c.idle_start().map(|t| (t, k))).min_by_key(|(t, _)| *t).map(|(_, k)| k.clone());
        let Some(key) = oldest else { break };
        out.extend(conns.remove_entry(&key));
        idle -= 1;
    }
}

pub struct H3Transport {
    endpoints: Mutex<HashMap<bool, quinn::Endpoint>>,
    pool: Pool,
    /// QUIC session tickets for 0-RTT (used only under the early-data opt-in).
    pub tickets: TicketCache,
}

impl Default for H3Transport {
    fn default() -> Self {
        Self::new()
    }
}

pub(crate) fn quic_failure(e: &quinn::ConnectionError, during_handshake: bool, deadline: Option<u64>) -> TransportFailure {
    use quinn::ConnectionError as C;
    let phase = if during_handshake { Phase::QuicHandshake } else { Phase::AwaitResponseHeaders };
    let mut f = TransportFailure::new(phase, FailureKind::QuicOther, display_chain(e));
    match e {
        C::TimedOut => {
            f.kind = if during_handshake { FailureKind::QuicHandshakeTimeout } else { FailureKind::QuicIdleTimeout };
            f.deadline_ms = deadline;
        }
        C::TransportError(te) => {
            let code = u64::from(te.code);
            f.quic_error_code = Some(code);
            // CRYPTO_ERROR range carries the TLS alert (RFC 9001 §4.8).
            if (0x100..=0x1ff).contains(&code) {
                let alert = rustls::AlertDescription::from((code - 0x100) as u8);
                let (k, name) = crate::errors::classify_rustls(&rustls::Error::AlertReceived(alert), !during_handshake);
                f.kind = k;
                f.tls_alert = name;
            } else {
                f.kind = FailureKind::QuicTransportError;
            }
        }
        C::ConnectionClosed(c) => {
            let code = u64::from(c.error_code);
            f.quic_error_code = Some(code);
            if (0x100..=0x1ff).contains(&code) {
                let alert = rustls::AlertDescription::from((code - 0x100) as u8);
                let (k, name) = crate::errors::classify_rustls(&rustls::Error::AlertReceived(alert), !during_handshake);
                f.kind = k;
                f.tls_alert = name;
            } else {
                f.kind = FailureKind::QuicTransportError;
            }
        }
        C::ApplicationClosed(a) => {
            f.kind = FailureKind::QuicApplicationClosed;
            f.quic_error_code = Some(u64::from(a.error_code));
        }
        _ => {}
    }
    f
}

/// A typed failure for an h3 stream error, keeping the peer's HTTP/3
/// application error code (e.g. `H3_INTERNAL_ERROR` on a reset) as evidence.
pub(crate) fn stream_failure(e: &h3::error::StreamError, phase: Phase, kind: FailureKind, what: &str) -> TransportFailure {
    use h3::error::StreamError as S;
    let mut f = TransportFailure::new(phase, kind, format!("{what}: {e}"));
    match e {
        S::RemoteTerminate { code } | S::StreamError { code, .. } => f.quic_error_code = Some(code.value()),
        // Response headers or trailers over the local field-section limit.
        S::HeaderTooBig { .. } if phase != Phase::RequestWrite => f.kind = FailureKind::ResponseHeadersTooLarge,
        _ => {}
    }
    f
}

/// `H3_NO_ERROR` (RFC 9114 §8.1): the code Anvil closes its QUIC connections with.
pub(crate) const H3_NO_ERROR: u32 = 0x100;

/// A fresh client-side QUIC endpoint (one UDP socket).
pub(crate) fn client_endpoint(v6: bool) -> Result<quinn::Endpoint, TransportFailure> {
    let bind: SocketAddr = if v6 { "[::]:0".parse().unwrap() } else { "0.0.0.0:0".parse().unwrap() };
    quinn::Endpoint::client(bind).map_err(|e| {
        TransportFailure::new(Phase::Prepare, FailureKind::AddressUnavailable, format!("could not open a UDP socket for QUIC: {e}"))
    })
}

/// How long a QUIC try may wait for its handshake when no deadline is
/// configured and another address is left to try.
const QUIC_TRY_WITHOUT_DEADLINE: Duration = Duration::from_secs(5);

/// The QUIC tries of one connection, one per resolved address in order
/// (#690). QUIC learns nothing from an address that does not answer (no
/// refusal, and quinn does not report ICMP), so the tries are sequential: an
/// earlier try waits for an equal share of what is left of the handshake
/// deadline (or of the attempt's total deadline, when that ends first), the
/// last one until the handshake deadline. A silent first address (`::1`
/// when only IPv4 serves HTTP/3) therefore leaves time for the next. One
/// address keeps the whole budget, as before.
struct QuicTries {
    n: usize,
    hs_ms: Option<u64>,
    hs_end: Option<Instant>,
    total_end: Option<Instant>,
    tries: Vec<ConnectAttempt>,
    /// The handshake timeout of an earlier try, kept for when a later try
    /// cannot even start (its socket family is unavailable).
    timed_out: Option<TransportFailure>,
}

impl QuicTries {
    /// `elapsed_us`: how long the attempt has run (its total deadline
    /// counts from its start).
    /// `hs_end`: when the handshake deadline (`tls_handshake_ms`, else
    /// `connect_ms`) ends.
    fn new(n: usize, timeouts: &anvil_domain::settings::Timeouts, hs_end: Option<Instant>, elapsed_us: u64) -> Self {
        let now = Instant::now();
        QuicTries {
            n,
            hs_ms: timeouts.tls_handshake_ms.or(timeouts.connect_ms),
            hs_end,
            total_end: timeouts.total_ms.map(|ms| now + Duration::from_millis(ms).saturating_sub(Duration::from_micros(elapsed_us))),
            tries: vec![],
            timed_out: None,
        }
    }

    fn more_after(&self, i: usize) -> bool {
        i + 1 < self.n
    }

    /// When try `i` stops waiting for its handshake.
    fn deadline(&self, i: usize) -> Option<Instant> {
        let left = self.n.saturating_sub(i);
        if left <= 1 {
            return self.hs_end;
        }
        let now = Instant::now();
        let end = match (self.hs_end, self.total_end) {
            (Some(a), Some(b)) => Some(a.min(b)),
            (a, b) => a.or(b),
        };
        Some(match end {
            Some(end) => now + end.saturating_duration_since(now) / left as u32,
            None => now + QUIC_TRY_WITHOUT_DEADLINE,
        })
    }

    /// Wait for try `i`'s handshake.
    async fn wait(
        &self,
        i: usize,
        connecting: impl std::future::Future<Output = Result<quinn::Connection, quinn::ConnectionError>>,
        cancel: &CancellationToken,
    ) -> Result<quinn::Connection, TransportFailure> {
        let hs_ms = self.hs_ms;
        tokio::select! {
            r = connecting => r.map_err(|e| quic_failure(&e, true, hs_ms)),
            _ = sleep_until_opt(self.deadline(i)) => Err(
                TransportFailure::new(Phase::QuicHandshake, FailureKind::QuicHandshakeTimeout,
                    format!("no QUIC handshake completed within {} ms (UDP may be blocked, or the server does not serve HTTP/3 here)", hs_ms.unwrap_or(0)))
                .with_deadline(hs_ms)),
            _ = cancel.cancelled() => Err(TransportFailure::new(Phase::QuicHandshake, FailureKind::Canceled, "canceled during QUIC handshake")),
        }
    }

    /// Record a try (only with several addresses, as the TCP connector
    /// records its attempts) and keep a timeout for [`Self::end`].
    fn note(&mut self, addr: SocketAddr, started: Option<Instant>, failure: Option<&TransportFailure>) {
        if self.n < 2 {
            return;
        }
        self.tries.push(ConnectAttempt {
            address: addr.to_string(),
            failure: failure.map(|f| f.kind),
            duration_us: Some(started.map(|t| t.elapsed().as_micros() as u64).unwrap_or(0)),
        });
        if let Some(f) = failure.filter(|f| f.kind == FailureKind::QuicHandshakeTimeout) {
            self.timed_out = Some(f.clone());
        }
    }

    /// The failure that ends the connection: a handshake timeout names
    /// every address tried; a last try that could not start (`could_not_start`)
    /// after an earlier one timed out reports that timeout, which is what the
    /// peers did.
    fn end(&mut self, f: TransportFailure, could_not_start: bool) -> TransportFailure {
        let mut f = match self.timed_out.take() {
            Some(t) if could_not_start => t,
            _ => f,
        };
        if f.kind == FailureKind::QuicHandshakeTimeout && self.tries.len() > 1 {
            let tried = self.tries.iter().map(|t| t.address.as_str()).collect::<Vec<_>>().join(", ");
            f.message = format!(
                "no QUIC handshake completed within {} ms (tried {tried}; UDP may be blocked, or the server does not serve HTTP/3 here)",
                f.deadline_ms.unwrap_or(0)
            );
        }
        f
    }
}

/// A QUIC connection with HTTP/3 set up on it (driver already running).
pub(crate) struct QuicConnected {
    pub quic: quinn::Connection,
    pub send: SendReq,
    pub observation: ConnectionObservation,
}

/// HTTP/3 client options.
#[derive(Debug, Clone, Copy)]
pub(crate) struct H3ClientOptions {
    /// Advertise `SETTINGS_H3_DATAGRAM = 1` (RFC 9297 §2.1.1), so the peer
    /// may send HTTP/3 datagrams in QUIC DATAGRAM frames. quinn advertises
    /// the QUIC `max_datagram_frame_size` transport parameter by default.
    pub h3_datagrams: bool,
    /// The largest response field section (headers or trailers) accepted, in
    /// bytes. It is advertised as `SETTINGS_MAX_FIELD_SECTION_SIZE` (RFC 9114
    /// §4.2.2) and bounds both the decoded section and, before it is
    /// buffered, the encoded HEADERS frame: a larger one fails the request
    /// with `response_headers_too_large`.
    pub max_field_section_size: u64,
}

/// The smallest response field-section limit, as HTTP/1 floors its buffer.
const MIN_FIELD_SECTION: u64 = 8192;
/// The largest value a SETTINGS parameter can carry (a QUIC varint, RFC 9000 §16).
const MAX_FIELD_SECTION: u64 = (1 << 62) - 1;

/// The field-section limit HTTP/3 enforces and advertises for `limits`:
/// `max_response_header_bytes`, at least 8 KiB and at most what a SETTINGS
/// varint can carry. The raw value comes from settings layers and imports,
/// so it may be 0 or `u64::MAX`.
pub(crate) fn field_section_limit(limits: &Limits) -> u64 {
    limits.max_response_header_bytes.clamp(MIN_FIELD_SECTION, MAX_FIELD_SECTION)
}

impl H3ClientOptions {
    /// No HTTP/3 datagrams; response headers and trailers bounded by
    /// [`field_section_limit`].
    pub(crate) fn new(limits: &Limits) -> Self {
        H3ClientOptions { h3_datagrams: false, max_field_section_size: field_section_limit(limits) }
    }

    fn builder(self) -> h3::client::Builder {
        let mut b = h3::client::builder();
        b.max_field_section_size(self.max_field_section_size).enable_datagram(self.h3_datagrams);
        b
    }
}

/// What the peer's HTTP/3 SETTINGS frame allows.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct PeerSettings {
    /// `SETTINGS_ENABLE_CONNECT_PROTOCOL` (RFC 9220 §3).
    pub extended_connect: bool,
    /// `SETTINGS_H3_DATAGRAM` (RFC 9297 §2.1.1).
    pub h3_datagram: bool,
}

/// Wait up to `ms` for the peer's SETTINGS frame. `Err("timeout")` when it
/// did not arrive in time (nothing can be concluded), `Err("canceled")` on
/// cancel.
pub(crate) async fn await_peer_settings(send: &SendReq, ms: u64, cancel: &CancellationToken) -> Result<PeerSettings, &'static str> {
    use h3::ConnectionState;
    let deadline = Instant::now() + Duration::from_millis(ms);
    loop {
        // Borrowed once the peer's SETTINGS frame has arrived; before that h3
        // hands out RFC 9114 defaults, which say nothing about the peer.
        if let std::borrow::Cow::Borrowed(s) = send.settings() {
            return Ok(PeerSettings { extended_connect: s.enable_extended_connect(), h3_datagram: s.enable_datagram() });
        }
        if Instant::now() >= deadline {
            return Err("timeout");
        }
        tokio::select! {
            _ = tokio::time::sleep(Duration::from_millis(5)) => {}
            _ = cancel.cancelled() => return Err("canceled"),
        }
    }
}

/// DNS, QUIC handshake (TLS 1.3 inside) and HTTP/3 connection setup, each
/// recorded as a phase. There is no TCP phase. On failure the connection
/// observation gathered so far (resolution, TLS evidence) is returned when
/// there is any.
#[allow(clippy::too_many_arguments)]
pub(crate) async fn quic_connect(
    rec: &mut Recorder,
    host: &str,
    port: u16,
    dns_cfg: &dns::DnsConfig,
    timeouts: &anvil_domain::settings::Timeouts,
    limits: &Limits,
    prepared: &Arc<tls::PreparedTls>,
    endpoint: impl Fn(bool) -> Result<quinn::Endpoint, TransportFailure>,
    cancel: &CancellationToken,
) -> Result<QuicConnected, (TransportFailure, Option<ConnectionObservation>)> {
    quic_connect_with(rec, host, port, dns_cfg, timeouts, prepared, endpoint, cancel, H3ClientOptions::new(limits)).await
}

/// [`quic_connect`] with explicit HTTP/3 client options.
#[allow(clippy::too_many_arguments)]
pub(crate) async fn quic_connect_with(
    rec: &mut Recorder,
    host: &str,
    port: u16,
    dns_cfg: &dns::DnsConfig,
    timeouts: &anvil_domain::settings::Timeouts,
    prepared: &Arc<tls::PreparedTls>,
    endpoint: impl Fn(bool) -> Result<quinn::Endpoint, TransportFailure>,
    cancel: &CancellationToken,
    options: H3ClientOptions,
) -> Result<QuicConnected, (TransportFailure, Option<ConnectionObservation>)> {
    let mut cobs = crate::connector::blank_observation(crate::connector::next_connection_id());
    rec.mark(Phase::Connect, PhaseStatus::NotApplicable, Some("QUIC has no TCP connect"));
    let dns_idx = (!rec.has_phase(Phase::Dns)).then(|| rec.start(Phase::Dns));
    let res = match dns::resolve(host, port, dns_cfg, timeouts.dns_ms.map(Duration::from_millis)).await {
        Ok(r) => r,
        Err(f) => {
            if let Some(dns_idx) = dns_idx {
                rec.finish(dns_idx, PhaseStatus::Failed);
            }
            return Err((f, Some(cobs)));
        }
    };
    if let Some(dns_idx) = dns_idx {
        if res.source == "literal" || res.source == "override" {
            rec.phases[dns_idx].status = PhaseStatus::NotApplicable;
            rec.phases[dns_idx].start_us = None;
        } else {
            rec.finish(dns_idx, PhaseStatus::Completed);
        }
    }
    cobs.resolved_addresses = res.addrs.iter().map(|a| a.to_string()).collect();
    cobs.resolution_source = Some(res.source.to_string());
    let addrs = res.addrs;
    let (cfg, sn, handle) = tls::client_config_observed(prepared, host, &["h3"], true).map_err(|f| (f, None))?;
    let quic_cfg = quinn::crypto::rustls::QuicClientConfig::try_from(cfg).map_err(|e| {
        (TransportFailure::new(Phase::Prepare, FailureKind::TlsProfileInvalid, format!("TLS profile cannot be used for QUIC: {e}")), None)
    })?;
    let mut client_cfg = quinn::ClientConfig::new(Arc::new(quic_cfg));
    client_cfg.transport_config(client_transport());
    let sni = match &sn {
        rustls_pki_types::ServerName::DnsName(d) => d.as_ref().to_string(),
        _ => host.to_string(),
    };
    let hs_end = timeouts.tls_handshake_ms.or(timeouts.connect_ms).map(|ms| Instant::now() + Duration::from_millis(ms));
    let mut tries = QuicTries::new(addrs.len(), timeouts, hs_end, rec.us());
    let mut hs_idx = None;
    // One try per resolved address until one answers (#690).
    let (quic, ep) = 'tries: {
        for (i, &addr) in addrs.iter().enumerate() {
            cobs.remote_address = Some(addr.to_string());
            let more = tries.more_after(i);
            // A try that cannot start (no socket of this family, IPv6 off
            // say) moves on to the next address.
            let ep = match endpoint(addr.is_ipv6()) {
                Ok(e) => e,
                Err(f) => {
                    tries.note(addr, None, Some(&f));
                    if more {
                        continue;
                    }
                    let f = tries.end(f, true);
                    if let Some(idx) = hs_idx {
                        rec.finish(idx, phase_status(f.kind));
                    }
                    cobs.connect_attempts = std::mem::take(&mut tries.tries);
                    return Err((f, Some(cobs)));
                }
            };
            let idx = *hs_idx.get_or_insert_with(|| rec.start(Phase::QuicHandshake));
            if i > 0 {
                handle.reset();
            }
            let connecting = match ep.connect_with(client_cfg.clone(), addr, &sni) {
                Ok(c) => c,
                Err(e) => {
                    let f =
                        TransportFailure::new(Phase::QuicHandshake, FailureKind::QuicOther, format!("QUIC connect could not start: {e}"));
                    tries.note(addr, None, Some(&f));
                    if more {
                        continue;
                    }
                    let f = tries.end(f, true);
                    rec.finish(idx, phase_status(f.kind));
                    cobs.connect_attempts = std::mem::take(&mut tries.tries);
                    return Err((f, Some(cobs)));
                }
            };
            let started = Instant::now();
            let r = tries.wait(i, connecting, cancel).await;
            tries.note(addr, Some(started), r.as_ref().err());
            match r {
                Err(f) if f.kind == FailureKind::QuicHandshakeTimeout && more => continue,
                Ok(c) => break 'tries (c, ep),
                Err(f) => {
                    let mut f = tries.end(f, false);
                    rec.finish(idx, phase_status(f.kind));
                    let tls_obs = tls::observe(&handle, prepared, false);
                    if let TlsVerification::Failed { problem, .. } = &tls_obs.verification {
                        f.kind = *problem;
                    }
                    cobs.tls = Some(tls_obs);
                    cobs.connect_attempts = std::mem::take(&mut tries.tries);
                    return Err((f, Some(cobs)));
                }
            }
        }
        unreachable!("a resolution has at least one address, and the last try returns");
    };
    let hs_idx = hs_idx.expect("a try started the handshake phase");
    cobs.connect_attempts = tries.tries;
    rec.finish(hs_idx, PhaseStatus::Completed);
    let mut tls_obs = tls::observe(&handle, prepared, true);
    tls_obs.version = Some("TLSv1_3".into());
    tls_obs.alpn_negotiated = quic
        .handshake_data()
        .and_then(|d| d.downcast::<quinn::crypto::rustls::HandshakeData>().ok())
        .and_then(|d| d.protocol.map(|p| String::from_utf8_lossy(&p).into_owned()));
    cobs.tls = Some(tls_obs);
    cobs.protocol = Some("h3".into());
    cobs.local_address = ep.local_addr().ok().map(|a| a.to_string());
    let ph = rec.start(Phase::ProtocolHandshake);
    let built = options.builder().build(h3_quinn::Connection::new(quic.clone())).await;
    let (mut driver, send) = match built {
        Ok(x) => x,
        Err(e) => {
            rec.finish(ph, PhaseStatus::Failed);
            let f = TransportFailure::new(Phase::ProtocolHandshake, FailureKind::QuicOther, format!("HTTP/3 connection setup failed: {e}"));
            return Err((f, Some(cobs)));
        }
    };
    rec.finish(ph, PhaseStatus::Completed);
    tokio::spawn(async move {
        let _ = futures::future::poll_fn(|cx| driver.poll_close(cx)).await;
    });
    Ok(QuicConnected { quic, send, observation: cobs })
}

/// A QUIC connection whose request may still be early data.
enum Fresh {
    /// The handshake completed before any request byte was written.
    Established(Box<(H3Conn, EarlyTrack)>),
    /// 0-RTT: HTTP/3 is set up on the resumed connection and the handshake
    /// is still in flight.
    ZeroRtt(Box<ZeroRttConn>),
}

struct ZeroRttConn {
    quic: quinn::Connection,
    send: SendReq,
    driver: h3::client::Connection<h3_quinn::Connection, Bytes>,
    accepted: quinn::ZeroRttAccepted,
    cobs: ConnectionObservation,
    handle: tls::ObservationHandle,
    guard: HandshakeGuard,
    hs_idx: usize,
    hs_deadline: Option<Instant>,
    track: EarlyTrack,
}

/// Early-data evidence being gathered for one attempt.
struct EarlyTrack {
    obs: EarlyDataObservation,
    /// The context's ticket counter when the attempt began (tickets that
    /// arrive after it are counted for this attempt).
    tickets: Option<(Arc<ResumptionContext>, u32)>,
}

impl EarlyTrack {
    fn new(intent: EarlyDataIntent) -> Self {
        EarlyTrack { obs: crate::http::early_observation(intent, EarlyDataTransport::Quic), tickets: None }
    }

    fn finish(mut self) -> EarlyDataObservation {
        if let Some((ctx, before)) = &self.tickets {
            let n = ctx.store.received().saturating_sub(*before);
            self.obs.tickets_received = n;
            self.obs.ticket_max_early_data = if n > 0 { ctx.store.newest_max_early() } else { None };
        }
        self.obs
    }
}

/// What an HTTP/3 request stream costs as early data before QPACK: the
/// pseudo-headers and fields as `name: value` lines (an estimate; QPACK
/// usually compresses them).
fn logical_header_bytes(plan: &HttpPlan, uri: &str) -> u64 {
    let pseudo = plan.method.as_str().len() + uri.len() + 30;
    let fields: usize = plan.headers.iter().map(|(n, v)| n.as_str().len() + v.len() + 4).sum();
    (pseudo + fields) as u64
}

fn build_request(plan: &HttpPlan) -> Result<(http::Request<()>, String), TransportFailure> {
    let explicit_host = plan.headers.iter().find(|(n, _)| n == http::header::HOST).map(|(_, v)| v.to_str().unwrap_or("").to_string());
    let uri = format!("https://{}{}", explicit_host.unwrap_or_else(|| plan.authority.clone()), plan.request_target);
    let mut req = http::Request::builder().method(plan.method.clone()).uri(uri.clone());
    let specific = ConnectionSpecific::of_fields(plan.headers.iter().map(|(n, v)| (n, v)));
    for (n, v) in &plan.headers {
        // The Host travels as :authority; connection-specific fields make an
        // HTTP/3 message malformed (RFC 9114 §4.2).
        if n == http::header::HOST || specific.drops_field(n, v) {
            continue;
        }
        req = req.header(n, v);
    }
    req.body(())
        .map(|r| (r, uri))
        .map_err(|e| TransportFailure::new(Phase::Prepare, FailureKind::InvalidHeader, format!("request could not be built: {e}")))
}

type ClientStream = h3::client::RequestStream<h3_quinn::BidiStream<Bytes>, Bytes>;

/// A 0-RTT handshake in flight, checked inline (no task hop) right before
/// each request write: bytes handed to QUIC before quinn reported the
/// handshake complete travelled as 0-RTT early data. `done_at` is when Anvil
/// first saw completion (the handshake phase's end).
struct HandshakeWatch {
    fut: quinn::ZeroRttAccepted,
    result: Option<bool>,
    done_at: Option<Instant>,
    early_bytes: u64,
}

impl HandshakeWatch {
    fn new(fut: quinn::ZeroRttAccepted) -> Self {
        HandshakeWatch { fut, result: None, done_at: None, early_bytes: 0 }
    }

    fn done(&mut self) -> bool {
        use futures::FutureExt;
        if self.result.is_none()
            && let Some(r) = (&mut self.fut).now_or_never()
        {
            self.result = Some(r);
            self.done_at = Some(Instant::now());
        }
        self.result.is_some()
    }

    fn count(&mut self, n: u64) {
        if !self.done() {
            self.early_bytes += n;
        }
    }

    /// The handshake outcome: `true` when the server accepted the early data.
    async fn wait(&mut self) -> bool {
        if let Some(r) = self.result {
            return r;
        }
        let r = (&mut self.fut).await;
        self.result = Some(r);
        self.done_at = Some(Instant::now());
        r
    }
}

/// Whether a stream error says the stream was opened in 0-RTT that the
/// server rejected (quinn's typed `ZeroRttRejected`, carried through h3).
fn is_zero_rtt_rejected(e: &h3::error::StreamError) -> bool {
    match e {
        h3::error::StreamError::Undefined(inner) => {
            matches!(inner.downcast_ref::<quinn::ReadError>(), Some(quinn::ReadError::ZeroRttRejected))
                || matches!(inner.downcast_ref::<quinn::WriteError>(), Some(quinn::WriteError::ZeroRttRejected))
        }
        _ => false,
    }
}

/// What writing a request produced: its stream once the HEADERS went out,
/// and the send-side error that stopped the body or the FIN, if any. A
/// server may answer and stop reading before the whole request arrived, so a
/// write error does not always mean there is no response.
struct Written {
    stream: Option<ClientStream>,
    error: Option<h3::error::StreamError>,
}

/// Write the request (headers, body in 64 KiB DATA frames, FIN), counting
/// early bytes when `early` is given.
async fn write_request(
    send: &SendReq,
    plan: &HttpPlan,
    req: http::Request<()>,
    header_bytes: u64,
    mut early: Option<&mut HandshakeWatch>,
) -> Written {
    let mut send = send.clone();
    if let Some(w) = early.as_deref_mut() {
        w.count(header_bytes);
    }
    let mut stream = match send.send_request(req).await {
        Ok(s) => s,
        Err(e) => return Written { stream: None, error: Some(e) },
    };
    let mut body = plan.body.clone();
    while !body.is_empty() {
        let chunk = body.split_to(body.len().min(64 * 1024));
        if let Some(w) = early.as_deref_mut() {
            w.count(chunk.len() as u64);
        }
        if let Err(e) = stream.send_data(chunk).await {
            return Written { stream: Some(stream), error: Some(e) };
        }
    }
    let error = stream.finish().await.err();
    Written { stream: Some(stream), error }
}

/// Response headers or trailers over the local `max_response_header_bytes`.
fn headers_too_large(phase: Phase, what: &str, limits: &Limits) -> TransportFailure {
    let max = field_section_limit(limits);
    let message = format!("the HTTP/3 response {what} exceed the local max_response_header_bytes limit ({max} bytes)");
    TransportFailure::new(phase, FailureKind::ResponseHeadersTooLarge, message)
}

fn phase_status(kind: FailureKind) -> PhaseStatus {
    match kind {
        FailureKind::Canceled => PhaseStatus::Canceled,
        FailureKind::QuicHandshakeTimeout
        | FailureKind::TotalTimeout
        | FailureKind::ResponseHeadersTimeout
        | FailureKind::BodyIdleTimeout
        | FailureKind::DnsTimeout => PhaseStatus::TimedOut,
        _ => PhaseStatus::Failed,
    }
}

/// The attempt's total deadline elapsed while its QUIC connection was set
/// up: nothing was sent.
fn setup_total_timeout(rec: &Recorder, plan: &HttpPlan) -> TransportFailure {
    TransportFailure::new(
        rec.open_phase().unwrap_or(Phase::QuicHandshake),
        FailureKind::TotalTimeout,
        "total deadline elapsed during the QUIC connection setup",
    )
    .with_deadline(plan.timeouts.total_ms)
}

/// The attempt's total deadline elapsed while the request was written.
fn write_total_timeout(plan: &HttpPlan) -> TransportFailure {
    TransportFailure::new(Phase::RequestWrite, FailureKind::TotalTimeout, "total deadline elapsed while sending the HTTP/3 request")
        .with_deadline(plan.timeouts.total_ms)
}

fn fail_attempt(
    mut rec: Recorder,
    mut obs: AttemptObservation,
    f: TransportFailure,
    dispatch: DispatchState,
    track: Option<EarlyTrack>,
    events: &EventCtx,
) -> AttemptOutput {
    rec.close_open(phase_status(f.kind));
    events.emit(ExecutionEvent::AttemptFailed { execution_id: events.execution_id, attempt: obs.index, kind: f.kind });
    obs.duration_us = rec.us();
    obs.phases = std::mem::take(&mut rec.phases);
    obs.dispatch = dispatch;
    obs.failure = Some(f);
    if let Some(t) = track {
        obs.early_data = Some(t.finish());
    }
    AttemptOutput { observation: obs, response: None, body: Bytes::new(), answer_captured_len: None }
}

/// DNS for a QUIC destination (there is no TCP connect phase).
async fn resolve_quic(
    rec: &mut Recorder,
    host: &str,
    port: u16,
    dns_cfg: &dns::DnsConfig,
    timeouts: &anvil_domain::settings::Timeouts,
    cobs: &mut ConnectionObservation,
) -> Result<Vec<SocketAddr>, TransportFailure> {
    rec.mark(Phase::Connect, PhaseStatus::NotApplicable, Some("QUIC has no TCP connect"));
    let dns_idx = (!rec.has_phase(Phase::Dns)).then(|| rec.start(Phase::Dns));
    let res = match dns::resolve(host, port, dns_cfg, timeouts.dns_ms.map(Duration::from_millis)).await {
        Ok(r) => r,
        Err(f) => {
            if let Some(dns_idx) = dns_idx {
                rec.finish(dns_idx, PhaseStatus::Failed);
            }
            return Err(f);
        }
    };
    if let Some(dns_idx) = dns_idx {
        if res.source == "literal" || res.source == "override" {
            rec.phases[dns_idx].status = PhaseStatus::NotApplicable;
            rec.phases[dns_idx].start_us = None;
        } else {
            rec.finish(dns_idx, PhaseStatus::Completed);
        }
    }
    cobs.resolved_addresses = res.addrs.iter().map(|a| a.to_string()).collect();
    cobs.resolution_source = Some(res.source.to_string());
    cobs.remote_address = res.addrs.first().map(|a| a.to_string());
    Ok(res.addrs)
}

fn client_transport() -> Arc<quinn::TransportConfig> {
    let mut transport = quinn::TransportConfig::default();
    transport.keep_alive_interval(Some(Duration::from_secs(10)));
    if let Ok(idle) = quinn::IdleTimeout::try_from(Duration::from_secs(30)) {
        transport.max_idle_timeout(Some(idle));
    }
    Arc::new(transport)
}

fn negotiated_alpn(quic: &quinn::Connection) -> Option<String> {
    quic.handshake_data()
        .and_then(|d| d.downcast::<quinn::crypto::rustls::HandshakeData>().ok())
        .and_then(|d| d.protocol.map(|p| String::from_utf8_lossy(&p).into_owned()))
}

/// TLS evidence once a resumable connection's handshake completed: resumed
/// when a ticket was offered and the verifier saw no certificate.
fn resumable_tls(
    quic: &quinn::Connection,
    handle: &tls::ObservationHandle,
    prepared: &tls::PreparedTls,
    ticket_offered: bool,
) -> (TlsObservation, bool) {
    let alpn = negotiated_alpn(quic);
    let resumed = ticket_offered && !handle.certificate_seen();
    if resumed {
        let chain: Vec<rustls_pki_types::CertificateDer<'static>> = quic
            .peer_identity()
            .and_then(|p| p.downcast::<Vec<rustls_pki_types::CertificateDer<'static>>>().ok())
            .map(|b| *b)
            .unwrap_or_default();
        (tls::resumed_observation(handle, prepared, &chain, Some("TLSv1_3".into()), None, alpn), true)
    } else {
        let mut o = tls::observe(handle, prepared, true);
        o.version = Some("TLSv1_3".into());
        o.alpn_negotiated = alpn;
        o.resumed = Some(false);
        (o, false)
    }
}

async fn h3_setup(
    rec: &mut Recorder,
    quic: &quinn::Connection,
    limits: &Limits,
    detail: Option<&str>,
) -> Result<(h3::client::Connection<h3_quinn::Connection, Bytes>, SendReq), TransportFailure> {
    let ph = rec.start(Phase::ProtocolHandshake);
    match H3ClientOptions::new(limits).builder().build(h3_quinn::Connection::new(quic.clone())).await {
        Ok(x) => {
            match detail {
                Some(d) => rec.finish_with(ph, PhaseStatus::Completed, d),
                None => rec.finish(ph, PhaseStatus::Completed),
            }
            Ok(x)
        }
        Err(e) => {
            rec.finish(ph, PhaseStatus::Failed);
            Err(TransportFailure::new(Phase::ProtocolHandshake, FailureKind::QuicOther, format!("HTTP/3 connection setup failed: {e}")))
        }
    }
}

fn spawn_driver(mut driver: h3::client::Connection<h3_quinn::Connection, Bytes>) {
    tokio::spawn(async move {
        let _ = futures::future::poll_fn(|cx| driver.poll_close(cx)).await;
    });
}

/// What a failure before any response proves about the request (see
/// [`unanswered`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Unanswered {
    /// Nothing of it left: the peer's `GOAWAY` had arrived before its request
    /// stream was opened, or the connection closed before its HEADERS were
    /// written and no stream data went out meanwhile.
    NotSent,
    /// The connection closed before its HEADERS frame was completely written:
    /// some of it may have left, but the server cannot have processed it.
    Incomplete,
    /// The peer rejected it with `H3_REQUEST_REJECTED`: it was not processed
    /// (RFC 9114 §4.1.1), though the server may have seen it.
    Rejected,
    /// The connection closed (or timed out) under it after its HEADERS were
    /// written: the server may have processed it.
    ConnectionClosed,
    /// Anything else, such as a stream the peer reset with another code.
    Other,
}

/// What `e`, the failure of a request before any response, proves.
/// `headers_written`: h3 handed the whole HEADERS frame to QUIC (the request
/// stream was returned). `transmitted`: a STREAM frame went out on the
/// connection since the request's write began (any stream's, so `true` when
/// in doubt). `closed`: the QUIC connection is closed.
fn unanswered(e: &h3::error::StreamError, headers_written: bool, transmitted: bool, closed: bool) -> Unanswered {
    use h3::error::StreamError as S;
    match e {
        S::RemoteTerminate { code } if *code == h3::error::Code::H3_REQUEST_REJECTED => Unanswered::Rejected,
        // h3 checks for the peer's GOAWAY before it opens the stream.
        S::RemoteClosing if !headers_written => Unanswered::NotSent,
        // The stream could not be opened, or its HEADERS were cut short.
        S::ConnectionError(_) if !headers_written && !transmitted => Unanswered::NotSent,
        S::ConnectionError(_) if !headers_written => Unanswered::Incomplete,
        _ if !headers_written => Unanswered::Other,
        S::ConnectionError(_) | S::RemoteClosing => Unanswered::ConnectionClosed,
        _ if closed => Unanswered::ConnectionClosed,
        _ => Unanswered::Other,
    }
}

/// A request that failed before any response on a reused connection, and
/// how it is sent again on a new one (see [`H3Transport::execute_attempt`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ClosedUnder {
    /// Nothing of it left: this transport sends it again as it is.
    Unsent(FailureKind),
    /// Some of it may have left, and the server did not process it or its
    /// method is idempotent. The server may have seen its per-send auth
    /// (nonce, proof, time claims): only the caller, signing it again, may
    /// send it again.
    MayHaveBeenSent(FailureKind),
}

/// Apply what a failure before any response proves (`what`) to its attempt:
/// a request the server cannot have processed is `not_dispatched`. On a
/// reused connection, also whether it is sent again, which its message says.
fn settle(obs: &mut AttemptObservation, what: Unanswered, reused: bool, id: u64, method: &http::Method) -> Option<ClosedUnder> {
    if matches!(what, Unanswered::NotSent | Unanswered::Incomplete | Unanswered::Rejected) {
        obs.dispatch = DispatchState::NotDispatched;
    }
    let f = obs.failure.as_mut()?;
    if !reused {
        return None;
    }
    let under = match what {
        Unanswered::NotSent => Some(ClosedUnder::Unsent(f.kind)),
        Unanswered::Incomplete | Unanswered::Rejected => Some(ClosedUnder::MayHaveBeenSent(f.kind)),
        Unanswered::ConnectionClosed if method.is_idempotent() => Some(ClosedUnder::MayHaveBeenSent(f.kind)),
        Unanswered::ConnectionClosed => None,
        Unanswered::Other => return None,
    };
    let note = match what {
        Unanswered::NotSent => format!("reused connection #{id} was found closed; the request was sent once more on a new connection"),
        Unanswered::Incomplete => format!("reused connection #{id} was found closed before the request's HEADERS were fully written"),
        Unanswered::Rejected => format!("reused connection #{id} rejected the {method} request unprocessed (H3_REQUEST_REJECTED)"),
        _ if under.is_some() => {
            format!("reused connection #{id} was found closed before any response; the {method} request may have been received")
        }
        _ => format!("reused connection #{id}; not sent again: the {method} request was written and is not idempotent"),
    };
    f.message = format!("{} ({note})", f.message);
    under
}

/// One logical attempt over HTTP/3 (see [`H3Transport::execute_attempt`]).
pub struct H3Execution {
    /// One output, or two when the request was sent again on a new
    /// connection because none of it left the reused one.
    pub outputs: Vec<AttemptOutput>,
    /// The failure kind when the last output failed before any response on
    /// a reused connection, some of the request may have left, and sending
    /// it again is safe: the server cannot have processed it (it rejected it
    /// with `H3_REQUEST_REJECTED`, or the connection closed before its
    /// HEADERS were fully written), whatever its method, or the connection
    /// closed under an idempotent request. It was not sent again. The caller
    /// may sign it again and send it once more with reason
    /// [`AttemptReason::ReusedConnectionClosed`], which takes a new connection.
    pub resend_on_new_connection: Option<FailureKind>,
}

impl H3Transport {
    pub fn new() -> Self {
        Self::with_pool_limits(PoolLimits::default())
    }

    /// A transport whose connection pool uses `limits` instead of the defaults.
    pub fn with_pool_limits(limits: PoolLimits) -> Self {
        H3Transport { endpoints: Mutex::new(HashMap::new()), pool: Pool::with_limits(limits), tickets: TicketCache::new() }
    }

    pub fn pool_limits(&self) -> PoolLimits {
        self.pool.shared.limits
    }

    /// What the connection pool holds right now.
    pub fn pool_stats(&self) -> PoolStats {
        self.pool.stats()
    }

    /// Whether the pool holds a connection and the peer's SETTINGS frame has
    /// been taken in on every pooled one. Lets a test wait for the peer's
    /// limits to apply; not part of the API.
    #[doc(hidden)]
    pub fn pooled_peer_settings_known(&self) -> bool {
        use h3::ConnectionState;
        let state = self.pool.shared.state.lock();
        // The vendored h3 0.0.8 (`vendor/h3-0.0.8-rfc9220`,
        // `ConnectionState::settings`) returns `Cow::Borrowed` of the peer's
        // SETTINGS once they arrived and `Cow::Owned` defaults before. Recheck
        // this when h3 is upgraded.
        !state.conns.is_empty() && state.conns.values().all(|c| matches!(c.send.settings(), std::borrow::Cow::Borrowed(_)))
    }

    /// Run one sweep of the connection pool as if the clock read `now`, so a
    /// test can check expiry without waiting for it; not part of the API.
    #[doc(hidden)]
    pub fn sweep_pool_at(&self, now: Instant) {
        self.pool.shared.sweep_at(now, false);
    }

    /// The current pool and ticket-cache generations (see [`HttpPlan::fence`]).
    pub fn cache_generations(&self) -> CacheGenerations {
        CacheGenerations { pool: self.pool.generation(), tickets: self.tickets.generation() }
    }

    /// Drop pooled connections and every session ticket.
    pub fn clear(&self) {
        self.pool.clear();
        self.tickets.clear();
    }

    /// Drop the pooled connections and session tickets of one isolation. An
    /// attempt of that isolation that began before this pools no connection
    /// and keeps no ticket (see [`HttpPlan::fence`]).
    pub fn clear_isolation(&self, isolation: &str) {
        self.pool.clear_isolation(isolation);
        self.tickets.clear_isolation(isolation);
    }

    fn endpoint(&self, v6: bool) -> Result<quinn::Endpoint, TransportFailure> {
        let mut eps = self.endpoints.lock();
        if let Some(e) = eps.get(&v6) {
            return Ok(e.clone());
        }
        let ep = client_endpoint(v6)?;
        eps.insert(v6, ep.clone());
        Ok(ep)
    }

    /// A new QUIC connection through the session-ticket cache: resumes a
    /// ticket when one exists and, for [`EarlyDataIntent::Send`], returns
    /// before the handshake completes when the ticket allows 0-RTT.
    async fn connect_resumable(
        &self,
        rec: &mut Recorder,
        plan: &HttpPlan,
        prepared: &Arc<tls::PreparedTls>,
        ticket_generation: u64,
        cancel: &CancellationToken,
    ) -> Result<Fresh, (TransportFailure, Option<ConnectionObservation>, EarlyTrack)> {
        let intent = plan.early_data;
        let mut track = EarlyTrack::new(intent);
        let mut cobs = crate::connector::blank_observation(crate::connector::next_connection_id());
        let addrs = match resolve_quic(rec, &plan.host, plan.port, &plan.dns, &plan.timeouts, &mut cobs).await {
            Ok(a) => a,
            Err(f) => return Err((f, Some(cobs), track)),
        };
        let ctx = self.tickets.context(ticket_generation, &plan.isolation, TicketTransport::Quic, &plan.host, plan.port, prepared, &["h3"]);
        // The address that answered this context's last handshake goes
        // first: its tickets came from there (#690). A 0-RTT connection is
        // used before its handshake completes, so it cannot fall back to the
        // next address: early data is offered only when that address is also
        // first in this answer (or there is one address), so a 0-RTT try is
        // never sent anywhere a single-address dial would not go.
        let mut addrs = addrs;
        let mut early_here = true;
        if let Some(pos) = ctx.answered.lock().and_then(|a| addrs.iter().position(|x| *x == a)) {
            addrs[..=pos].rotate_right(1);
            cobs.remote_address = Some(addrs[0].to_string());
            early_here &= pos == 0;
        }
        track.tickets = Some((ctx.clone(), ctx.store.received()));
        let (sn, handle) = match tls::routed_handle(prepared, &plan.host, &["h3"]) {
            Ok(x) => x,
            Err(f) => return Err((f, None, track)),
        };
        let hs_ms = plan.timeouts.tls_handshake_ms.or(plan.timeouts.connect_ms);
        let hs_deadline = hs_ms.map(|ms| Instant::now() + Duration::from_millis(ms));
        // Handshakes of one ticket context are serialized so the shared
        // verifier's evidence belongs to this connection.
        let q = rec.start(Phase::Queue);
        let guard = tokio::select! {
            g = ctx.begin(&handle) => g,
            _ = sleep_until_opt(hs_deadline) => {
                rec.finish_with(q, PhaseStatus::TimedOut, "waiting for another handshake of the same session-ticket context");
                let f = TransportFailure::new(Phase::Queue, FailureKind::QuicHandshakeTimeout, "another handshake to this server with the same TLS profile did not finish before the handshake deadline").with_deadline(hs_ms);
                return Err((f, Some(cobs), track));
            }
            _ = cancel.cancelled() => {
                rec.finish(q, PhaseStatus::Canceled);
                return Err((TransportFailure::new(Phase::Queue, FailureKind::Canceled, "canceled before the QUIC handshake"), Some(cobs), track));
            }
        };
        rec.finish(q, PhaseStatus::Completed);
        let want_early = intent == EarlyDataIntent::Send;
        let cfg = match ctx.config(prepared, &["h3"], true, want_early) {
            Ok(c) => c,
            Err(f) => return Err((f, None, track)),
        };
        let quic_cfg = match quinn::crypto::rustls::QuicClientConfig::try_from(cfg) {
            Ok(c) => c,
            Err(e) => {
                let f = TransportFailure::new(
                    Phase::Prepare,
                    FailureKind::TlsProfileInvalid,
                    format!("TLS profile cannot be used for QUIC: {e}"),
                );
                return Err((f, None, track));
            }
        };
        let mut client_cfg = quinn::ClientConfig::new(Arc::new(quic_cfg));
        client_cfg.transport_config(client_transport());
        // Present an address-validation token from an earlier connection of
        // this context, so the server can treat this source as validated.
        client_cfg.token_store(ctx.quic_tokens.clone());
        let sni = match &sn {
            rustls_pki_types::ServerName::DnsName(d) => d.as_ref().to_string(),
            _ => plan.host.clone(),
        };
        let mut tries = QuicTries::new(addrs.len(), &plan.timeouts, hs_deadline, rec.us());
        let mut hs_idx = None;
        // One try per resolved address until one answers (#690). Early data
        // goes only to the first try, see `early_here`.
        let (quic, ticket_offered, hs_idx, addr) = 'tries: {
            for (i, &addr) in addrs.iter().enumerate() {
                cobs.remote_address = Some(addr.to_string());
                let more = tries.more_after(i);
                // A try that cannot start (no socket of this family, IPv6
                // off say) moves on to the next address.
                let ep = match self.endpoint(addr.is_ipv6()) {
                    Ok(e) => e,
                    Err(f) => {
                        tries.note(addr, None, Some(&f));
                        if more {
                            continue;
                        }
                        let f = tries.end(f, true);
                        if let Some(idx) = hs_idx {
                            rec.finish(idx, phase_status(f.kind));
                        }
                        cobs.connect_attempts = std::mem::take(&mut tries.tries);
                        return Err((f, Some(cobs), track));
                    }
                };
                let idx = *hs_idx.get_or_insert_with(|| rec.start(Phase::QuicHandshake));
                // `taken` then says what this try's ClientHello took, and the
                // TLS evidence is this try's alone.
                ctx.store.reset_take();
                if i > 0 {
                    handle.reset();
                }
                let connecting = match ep.connect_with(client_cfg.clone(), addr, &sni) {
                    Ok(c) => c,
                    Err(e) => {
                        let f = TransportFailure::new(
                            Phase::QuicHandshake,
                            FailureKind::QuicOther,
                            format!("QUIC connect could not start: {e}"),
                        );
                        tries.note(addr, None, Some(&f));
                        if more {
                            continue;
                        }
                        let f = tries.end(f, true);
                        rec.finish(idx, phase_status(f.kind));
                        cobs.connect_attempts = std::mem::take(&mut tries.tries);
                        return Err((f, Some(cobs), track));
                    }
                };
                cobs.local_address = ep.local_addr().ok().map(|a| a.to_string());
                // The ClientHello was built by `connect_with`: the store knows whether
                // it took a ticket, and what that ticket allows.
                let taken = ctx.store.taken();
                let early_try = want_early && early_here && i == 0;
                let connecting = if early_try {
                    match connecting.into_0rtt() {
                        Ok((quic, accepted)) => {
                            track.obs.resumption_attempted = true;
                            track.obs.offered = true;
                            track.obs.not_used = None;
                            cobs.protocol = Some("h3".into());
                            // The try in flight (its handshake completes later).
                            if tries.n > 1 {
                                cobs.connect_attempts =
                                    vec![ConnectAttempt { address: addr.to_string(), failure: None, duration_us: None }];
                            }
                            let detail = Some("HTTP/3 set up in 0-RTT (before the handshake completed)");
                            let (driver, send) = match h3_setup(rec, &quic, &plan.limits, detail).await {
                                Ok(x) => x,
                                Err(f) => {
                                    quic.close(H3_NO_ERROR.into(), b"");
                                    return Err((f, Some(cobs), track));
                                }
                            };
                            return Ok(Fresh::ZeroRtt(Box::new(ZeroRttConn {
                                quic,
                                send,
                                driver,
                                accepted,
                                cobs,
                                handle,
                                guard,
                                hs_idx: idx,
                                hs_deadline,
                                track,
                            })));
                        }
                        Err(c) => {
                            // No usable early-data ticket: a ticket that allows early
                            // data but produced no 0-RTT keys had expired.
                            track.obs.not_used = Some(match taken {
                                Some(0) => EarlyDataNotUsed::TicketWithoutEarlyData,
                                _ => EarlyDataNotUsed::NoTicket,
                            });
                            c
                        }
                    }
                } else {
                    connecting
                };
                let ticket_offered = matches!(taken, Some(0)) || (taken.is_some() && !early_try);
                track.obs.resumption_attempted = ticket_offered;
                let started = Instant::now();
                let r = tries.wait(i, connecting, cancel).await;
                tries.note(addr, Some(started), r.as_ref().err());
                match r {
                    Err(f) if f.kind == FailureKind::QuicHandshakeTimeout && more => continue,
                    Ok(c) => break 'tries (c, ticket_offered, idx, addr),
                    Err(f) => {
                        let mut f = tries.end(f, false);
                        rec.finish(idx, phase_status(f.kind));
                        let tls_obs = tls::observe(&handle, prepared, false);
                        if let TlsVerification::Failed { problem, .. } = &tls_obs.verification {
                            f.kind = *problem;
                        }
                        cobs.tls = Some(tls_obs);
                        cobs.connect_attempts = std::mem::take(&mut tries.tries);
                        drop(guard);
                        return Err((f, Some(cobs), track));
                    }
                }
            }
            unreachable!("a resolution has at least one address, and the last try returns");
        };
        cobs.connect_attempts = tries.tries;
        *ctx.answered.lock() = Some(addr);
        let (tls_obs, resumed) = resumable_tls(&quic, &handle, prepared, ticket_offered);
        drop(guard);
        rec.finish_with(hs_idx, PhaseStatus::Completed, if resumed { "resumed session (TLS 1.3 PSK)" } else { "full handshake" });
        if ticket_offered {
            track.obs.resumption_accepted = Some(resumed);
        }
        cobs.tls = Some(tls_obs);
        cobs.protocol = Some("h3".into());
        let (driver, send) = match h3_setup(rec, &quic, &plan.limits, None).await {
            Ok(x) => x,
            Err(f) => return Err((f, Some(cobs), track)),
        };
        spawn_driver(driver);
        Ok(Fresh::Established(Box::new((H3Conn::new(send, quic, cobs), track))))
    }

    /// Execute one attempt over HTTP/3, without sending it again (see
    /// [`H3Transport::execute_attempt`]). A failed attempt's `dispatch` is
    /// `not_dispatched` only when the server cannot have processed the
    /// request: it failed before its request stream was written
    /// (preparation, DNS, the QUIC connection or handshake, HTTP/3 setup, the
    /// peer's `GOAWAY`), the server refused its 0-RTT early data unread and
    /// the send after the handshake did not start, the connection closed
    /// before its HEADERS frame was fully written, or the server rejected it
    /// with `H3_REQUEST_REJECTED` (RFC 9114 §4.1.1). Otherwise, from the
    /// first write on it is `may_have_been_sent`, until a response head makes
    /// it `sent`. A caller that would send the request again (the engine's
    /// TCP fallback) treats anything but `not_dispatched` as possibly
    /// received.
    pub async fn execute(
        &self,
        plan: &HttpPlan,
        index: u32,
        reason: AttemptReason,
        events: &EventCtx,
        cancel: &CancellationToken,
    ) -> AttemptOutput {
        self.execute_once(plan, index, reason, events, cancel, None).await.0
    }

    /// [`H3Transport::execute`], sending the request once more on a new
    /// connection when a reused pooled one failed it before any response
    /// and that is safe. When none of it left (the peer's `GOAWAY` arrived
    /// before its stream was opened, or the connection closed before any of
    /// it went out), this transport sends it again as it is: two outputs.
    /// When some of it may have left, it is not sent again as it is (the
    /// server may have seen its per-send auth), and
    /// [`H3Execution::resend_on_new_connection`] says whether the caller may
    /// sign it again and send it: whatever its method when the server cannot
    /// have processed it, else only an idempotent one. An attempt with reason
    /// [`AttemptReason::ReusedConnectionClosed`] takes a new connection:
    /// neither a pooled one nor the one kept after `425`.
    pub async fn execute_attempt(
        &self,
        plan: &HttpPlan,
        index: u32,
        reason: AttemptReason,
        events: &EventCtx,
        cancel: &CancellationToken,
    ) -> H3Execution {
        self.execute_attempt_guarded(plan, index, reason, events, cancel, None).await
    }

    /// Engine HTTP/3 execution with the same redirect authority as TCP.
    #[allow(clippy::too_many_arguments)]
    pub async fn execute_attempt_guarded(
        &self,
        plan: &HttpPlan,
        index: u32,
        reason: AttemptReason,
        events: &EventCtx,
        cancel: &CancellationToken,
        destination: Option<(&crate::destination::DestinationPolicy, bool)>,
    ) -> H3Execution {
        let mut outputs = Vec::new();
        let mut resend_on_new_connection = None;
        let mut attempt_reason = reason;
        for attempt_index in (index..).take(2) {
            let (out, closed) = self.execute_once(plan, attempt_index, attempt_reason.clone(), events, cancel, destination).await;
            outputs.push(out);
            match closed {
                Some(ClosedUnder::Unsent(after)) => attempt_reason = AttemptReason::ReusedConnectionClosed { after },
                Some(ClosedUnder::MayHaveBeenSent(after)) => {
                    resend_on_new_connection = Some(after);
                    break;
                }
                None => break,
            }
        }
        H3Execution { outputs, resend_on_new_connection }
    }

    #[allow(clippy::too_many_arguments)]
    async fn execute_once(
        &self,
        plan: &HttpPlan,
        index: u32,
        reason: AttemptReason,
        events: &EventCtx,
        cancel: &CancellationToken,
        destination: Option<(&crate::destination::DestinationPolicy, bool)>,
    ) -> (AttemptOutput, Option<ClosedUnder>) {
        // A resend after a reused connection failed the request goes out on
        // a new connection, never on a pooled or kept one.
        let fresh = matches!(reason, AttemptReason::ReusedConnectionClosed { .. });
        let mut rec = Recorder::new(index, events.clone());
        events.emit(ExecutionEvent::AttemptStarted { execution_id: events.execution_id, attempt: index });
        let mut obs = AttemptObservation {
            early_data: None,
            index,
            reason,
            method: plan.method.to_string(),
            url: plan.display_url.clone(),
            started_at: Timestamp::now(),
            connection: None,
            phases: vec![],
            dispatch: DispatchState::NotDispatched,
            bytes: ByteCounts { request_body: plan.body.len() as u64, request_headers_estimated: true, ..Default::default() },
            response_status: None,
            failure: None,
            duration_us: 0,
        };
        let total_deadline = plan.timeouts.total_ms.map(|ms| Instant::now() + Duration::from_millis(ms));
        let pinned;
        let plan = if let Some((policy, redirected)) = destination {
            pinned = match policy.pin(plan, redirected, &mut rec, total_deadline, cancel).await {
                Ok(p) => p,
                Err(f) => {
                    let out = fail_attempt(rec, obs, f, DispatchState::NotDispatched, None, events);
                    return (out, None);
                }
            };
            &pinned
        } else {
            plan
        };
        let early_on = plan.early_data != EarlyDataIntent::Off;
        let local_track = || early_on.then(|| EarlyTrack::new(plan.early_data));
        if !plan.https {
            let f = TransportFailure::new(Phase::Prepare, FailureKind::UnsupportedCombination, "HTTP/3 requires an https:// URL")
                .with_field("settings.http_version");
            return (fail_attempt(rec, obs, f, DispatchState::NotDispatched, None, events), None);
        }
        if plan.proxy.is_some() {
            let f = TransportFailure::new(
                Phase::Prepare,
                FailureKind::UnsupportedCombination,
                "HTTP/3 cannot be sent through the configured proxy (HTTP CONNECT, SOCKS5 and HBONE tunnels carry TCP only)",
            )
            .with_field("settings.proxy");
            return (fail_attempt(rec, obs, f, DispatchState::NotDispatched, None, events), None);
        }
        let Some(prepared) = plan.tls.clone() else {
            let f = TransportFailure::new(Phase::Prepare, FailureKind::TlsProfileInvalid, "no TLS configuration for HTTP/3");
            return (fail_attempt(rec, obs, f, DispatchState::NotDispatched, None, events), None);
        };
        let (req, uri) = match build_request(plan) {
            Ok(r) => r,
            Err(f) => return (fail_attempt(rec, obs, f, DispatchState::NotDispatched, None, events), None),
        };
        let header_bytes = logical_header_bytes(plan, &uri);
        obs.bytes.request_headers_logical = header_bytes;
        // The field-section limit is part of the key: a connection advertises
        // (and enforces) the limit it was opened with, so a request with a
        // smaller one never reuses a connection that accepts more.
        let (host, fs) = (plan.host.to_ascii_lowercase(), field_section_limit(&plan.limits));
        let dns = crate::dns::pool_key(&plan.dns);
        let key = format!(
            "{}|h3://{host}:{}|{}|fs={fs}|dns:{}",
            plan.isolation,
            plan.port,
            prepared.fingerprint,
            crate::certs::sha256_hex(dns.as_bytes()),
        );

        // Those of the execution (else taken now, first): what this attempt
        // opens is pooled, and the tickets it receives are kept, only if
        // nothing was cleared since.
        let CacheGenerations { pool: generation, tickets: ticket_generation } =
            plan.fence.map_or_else(|| self.cache_generations(), |f| f.quic);
        // The retry after `425 Too Early` goes out on the connection that
        // answered it, whose handshake is complete.
        let handed = match plan.early_data {
            EarlyDataIntent::Hold(EarlyDataNotUsed::RetryAfterTooEarly) if !fresh => self.pool.take_too_early(&key),
            _ => None,
        };
        let pooled = handed.or_else(|| if plan.keepalive && !fresh { self.pool.checkout(&key) } else { None });
        let mut track: Option<EarlyTrack> = None;
        // Held until the attempt ends: the connection carrying this request
        // is busy, not idle. One the pool does not keep (connection reuse
        // off, or evicted meanwhile) is closed when the attempt ends.
        let mut lease: Option<StreamLease> = None;
        let (conn, reused, zero) = match pooled {
            Some((c, l)) => {
                lease = Some(l);
                if !rec.has_phase(Phase::Dns) {
                    rec.mark(Phase::Dns, PhaseStatus::Reused, Some("pooled QUIC connection"));
                }
                rec.mark(Phase::QuicHandshake, PhaseStatus::Reused, Some("pooled QUIC connection"));
                track = local_track().map(|mut t| {
                    if t.obs.not_used.is_none() {
                        t.obs.not_used = Some(EarlyDataNotUsed::ConnectionReused);
                    }
                    t
                });
                (Some(c), true, None)
            }
            None if early_on => {
                // The attempt's total deadline bounds connection setup, as
                // on TCP.
                let resumed = {
                    let connect = self.connect_resumable(&mut rec, plan, &prepared, ticket_generation, cancel);
                    tokio::select! {
                        r = connect => Some(r),
                        _ = sleep_until_opt(total_deadline) => None,
                    }
                };
                match resumed {
                    Some(Ok(Fresh::Established(b))) => {
                        let (c, t) = *b;
                        track = Some(t);
                        lease =
                            Some(if plan.keepalive { self.pool.checkin(&key, c.clone(), generation) } else { self.pool.lease(&key, &c) });
                        (Some(c), false, None)
                    }
                    Some(Ok(Fresh::ZeroRtt(z))) => (None, false, Some(z)),
                    Some(Err((f, cobs, t))) => {
                        obs.connection = cobs;
                        return (fail_attempt(rec, obs, f, DispatchState::NotDispatched, Some(t), events), None);
                    }
                    None => {
                        let f = setup_total_timeout(&rec, plan);
                        return (fail_attempt(rec, obs, f, DispatchState::NotDispatched, local_track(), events), None);
                    }
                }
            }
            None => {
                let connected = {
                    let connect = quic_connect(
                        &mut rec,
                        &plan.host,
                        plan.port,
                        &plan.dns,
                        &plan.timeouts,
                        &plan.limits,
                        &prepared,
                        |v6| self.endpoint(v6),
                        cancel,
                    );
                    tokio::select! {
                        r = connect => Some(r),
                        _ = sleep_until_opt(total_deadline) => None,
                    }
                };
                let connected = match connected {
                    Some(Ok(c)) => c,
                    Some(Err((f, cobs))) => {
                        obs.connection = cobs;
                        return (fail_attempt(rec, obs, f, DispatchState::NotDispatched, None, events), None);
                    }
                    None => {
                        let f = setup_total_timeout(&rec, plan);
                        return (fail_attempt(rec, obs, f, DispatchState::NotDispatched, None, events), None);
                    }
                };
                let QuicConnected { quic, send, observation: cobs, .. } = connected;
                let c = H3Conn::new(send, quic, cobs);
                lease = Some(if plan.keepalive { self.pool.checkin(&key, c.clone(), generation) } else { self.pool.lease(&key, &c) });
                (Some(c), false, None)
            }
        };

        // ---- 0-RTT: write the request as early data, then learn whether the server took it ----
        let mut head: Option<http::Response<()>> = None;
        let mut poolable = true;
        let (conn, stream) = if let Some(z) = zero {
            let ZeroRttConn { quic, send, driver, accepted, mut cobs, handle, guard, hs_idx, hs_deadline, track: mut track_z } = *z;
            let mut watch = HandshakeWatch::new(accepted);
            let w_idx = rec.start(Phase::RequestWrite);
            let write_deadline = plan.timeouts.request_write_ms.map(|ms| Instant::now() + Duration::from_millis(ms));
            let sent = tokio::select! {
                w = write_request(&send, plan, req, header_bytes, Some(&mut watch)) => Ok(w),
                _ = sleep_until_opt(write_deadline) => Err(TransportFailure::new(Phase::RequestWrite, FailureKind::RequestWriteTimeout, "the HTTP/3 request could not be sent before the write deadline").with_deadline(plan.timeouts.request_write_ms)),
                _ = sleep_until_opt(total_deadline) => Err(write_total_timeout(plan)),
                _ = cancel.cancelled() => Err(TransportFailure::new(Phase::RequestWrite, FailureKind::Canceled, "canceled while sending")),
            };
            // Early data covers the request only when its HEADERS went out
            // before the handshake completed; on a fast path (loopback) the
            // handshake can win the race against HTTP/3 setup.
            let in_early_data = watch.early_bytes > 0;
            if in_early_data {
                track_z.obs.bytes = watch.early_bytes;
                track_z.obs.bytes_estimated = true;
            } else {
                track_z.obs.offered = false;
                track_z.obs.not_used = Some(EarlyDataNotUsed::HandshakeCompletedFirst);
            }
            let written = match sent {
                Ok(w) => w,
                Err(f) => {
                    quic.close(H3_NO_ERROR.into(), b"");
                    obs.connection = Some(cobs);
                    return (fail_attempt(rec, obs, f, DispatchState::MayHaveBeenSent, Some(track_z), events), None);
                }
            };
            let write_detail = match (&written.error, in_early_data) {
                (None, true) => "written as 0-RTT early data".to_string(),
                (None, false) => "written after the handshake completed (it finished before HTTP/3 was set up)".to_string(),
                (Some(e), _) => format!("the write stopped: {e}"),
            };
            rec.finish_with(w_idx, if written.error.is_none() { PhaseStatus::Completed } else { PhaseStatus::Unknown }, write_detail);
            let hs_ms = plan.timeouts.tls_handshake_ms.or(plan.timeouts.connect_ms);
            let accepted = tokio::select! {
                a = watch.wait() => a,
                _ = sleep_until_opt(hs_deadline) => {
                    quic.close(H3_NO_ERROR.into(), b"");
                    obs.connection = Some(cobs);
                    let f = TransportFailure::new(Phase::QuicHandshake, FailureKind::QuicHandshakeTimeout,
                        format!("the QUIC handshake did not complete within {} ms after the request was sent as 0-RTT early data", hs_ms.unwrap_or(0))).with_deadline(hs_ms);
                    return (fail_attempt(rec, obs, f, DispatchState::MayHaveBeenSent, Some(track_z), events), None);
                }
                _ = sleep_until_opt(total_deadline) => {
                    quic.close(H3_NO_ERROR.into(), b"");
                    obs.connection = Some(cobs);
                    let f = TransportFailure::new(Phase::QuicHandshake, FailureKind::TotalTimeout,
                        "total deadline elapsed during the QUIC handshake (the request was already sent as 0-RTT early data)").with_deadline(plan.timeouts.total_ms);
                    return (fail_attempt(rec, obs, f, DispatchState::MayHaveBeenSent, Some(track_z), events), None);
                }
                _ = cancel.cancelled() => {
                    quic.close(H3_NO_ERROR.into(), b"");
                    obs.connection = Some(cobs);
                    let f = TransportFailure::new(Phase::QuicHandshake, FailureKind::Canceled, "canceled during the QUIC handshake (the request was already sent as 0-RTT early data)");
                    return (fail_attempt(rec, obs, f, DispatchState::MayHaveBeenSent, Some(track_z), events), None);
                }
            };
            // The handshake phase ends when Anvil first saw completion.
            let done_at = watch.done_at;
            let close_hs = |rec: &mut Recorder, status: PhaseStatus, detail: &str| {
                rec.finish_with(hs_idx, status, detail);
                if let Some(at) = done_at {
                    rec.phases[hs_idx].end_us = Some(rec.us_at(at));
                }
            };
            if let Some(reason) = quic.close_reason() {
                close_hs(&mut rec, PhaseStatus::Failed, "the handshake failed after the request was written");
                let mut f = quic_failure(&reason, true, hs_ms);
                let tls_obs = tls::observe(&handle, &prepared, false);
                if let TlsVerification::Failed { problem, .. } = &tls_obs.verification {
                    f.kind = *problem;
                }
                cobs.tls = Some(tls_obs);
                obs.connection = Some(cobs);
                drop(guard);
                // The server may have acted on the early data before the
                // handshake failed.
                return (fail_attempt(rec, obs, f, DispatchState::MayHaveBeenSent, Some(track_z), events), None);
            }
            let (tls_obs, resumed) = resumable_tls(&quic, &handle, &prepared, true);
            drop(guard);
            track_z.obs.resumption_accepted = Some(resumed);
            if in_early_data {
                track_z.obs.accepted = Some(accepted);
            }
            cobs.tls = Some(tls_obs);
            close_hs(
                &mut rec,
                PhaseStatus::Completed,
                match (accepted, resumed) {
                    (true, _) => "resumed session; 0-RTT early data accepted",
                    (false, true) => "resumed session; 0-RTT early data rejected by the server",
                    (false, false) => "full handshake; 0-RTT early data rejected by the server",
                },
            );
            // After a rejection, a request stream opened in 0-RTT fails at
            // once with quinn's typed ZeroRttRejected (the server discarded
            // it unread); one opened after the handshake completed is live and
            // must not be sent twice.
            let mut written = written;
            let rejected_copy = if accepted {
                false
            } else {
                match written.stream.as_mut() {
                    None => written.error.as_ref().is_some_and(is_zero_rtt_rejected),
                    Some(s) => {
                        use futures::FutureExt;
                        match s.recv_response().now_or_never() {
                            Some(Err(e)) if is_zero_rtt_rejected(&e) => true,
                            Some(Err(h3::error::StreamError::HeaderTooBig { .. })) => {
                                obs.connection = Some(cobs);
                                let f = headers_too_large(Phase::AwaitResponseHeaders, "headers", &plan.limits);
                                return (fail_attempt(rec, obs, f, DispatchState::Sent, Some(track_z), events), None);
                            }
                            Some(Err(e)) => {
                                obs.connection = Some(cobs);
                                let f = stream_failure(
                                    &e,
                                    Phase::AwaitResponseHeaders,
                                    FailureKind::ResetBeforeResponse,
                                    "the HTTP/3 stream ended before a response",
                                );
                                return (fail_attempt(rec, obs, f, DispatchState::MayHaveBeenSent, Some(track_z), events), None);
                            }
                            Some(Ok(h)) => {
                                head = Some(h);
                                false
                            }
                            None => false,
                        }
                    }
                }
            };
            let (send, stream) = if !rejected_copy {
                // The request reached an established stream (a stopped
                // write still leaves the response to read: a server may
                // answer, e.g. 425, and stop reading).
                let Some(s) = written.stream.take() else {
                    quic.close(H3_NO_ERROR.into(), b"");
                    obs.connection = Some(cobs);
                    let f = TransportFailure::new(
                        Phase::RequestWrite,
                        FailureKind::RequestWriteFailed,
                        format!("sending the HTTP/3 request failed: {}", written.error.map(|e| e.to_string()).unwrap_or_default()),
                    );
                    return (fail_attempt(rec, obs, f, DispatchState::MayHaveBeenSent, Some(track_z), events), None);
                };
                if accepted {
                    spawn_driver(driver);
                } else {
                    // Rejected, but the request went out after the handshake
                    // on a live stream: that is the only copy. This HTTP/3
                    // connection's own control streams were rejected, so it
                    // is not reused.
                    track_z.obs.offered = false;
                    track_z.obs.accepted = None;
                    track_z.obs.bytes = 0;
                    track_z.obs.bytes_estimated = false;
                    track_z.obs.not_used = Some(EarlyDataNotUsed::HandshakeCompletedFirst);
                    poolable = false;
                    drop(driver);
                }
                (send, s)
            } else {
                // The server discarded the early data unread: set HTTP/3 up
                // again on the now established connection and send the same
                // request once more. This is the transport delivering the
                // request, not an application retry.
                drop(written);
                drop(send);
                drop(driver);
                track_z.obs.resent_after_handshake = true;
                let detail = Some("set up again after the server rejected 0-RTT");
                let (driver, send) = match h3_setup(&mut rec, &quic, &plan.limits, detail).await {
                    Ok(x) => x,
                    Err(f) => {
                        obs.connection = Some(cobs);
                        return (fail_attempt(rec, obs, f, DispatchState::NotDispatched, Some(track_z), events), None);
                    }
                };
                spawn_driver(driver);
                let (req, _) = match build_request(plan) {
                    Ok(r) => r,
                    Err(f) => return (fail_attempt(rec, obs, f, DispatchState::NotDispatched, Some(track_z), events), None),
                };
                let w2 = rec.start(Phase::RequestWrite);
                let sent = tokio::select! {
                    w = write_request(&send, plan, req, header_bytes, None) => w,
                    _ = sleep_until_opt(write_deadline) => {
                        obs.connection = Some(cobs);
                        let f = TransportFailure::new(Phase::RequestWrite, FailureKind::RequestWriteTimeout, "the HTTP/3 request could not be sent before the write deadline").with_deadline(plan.timeouts.request_write_ms);
                        return (fail_attempt(rec, obs, f, DispatchState::MayHaveBeenSent, Some(track_z), events), None);
                    }
                    _ = sleep_until_opt(total_deadline) => {
                        obs.connection = Some(cobs);
                        return (fail_attempt(rec, obs, write_total_timeout(plan), DispatchState::MayHaveBeenSent, Some(track_z), events), None);
                    }
                    _ = cancel.cancelled() => {
                        obs.connection = Some(cobs);
                        let f = TransportFailure::new(Phase::RequestWrite, FailureKind::Canceled, "canceled while sending");
                        return (fail_attempt(rec, obs, f, DispatchState::MayHaveBeenSent, Some(track_z), events), None);
                    }
                };
                match sent {
                    Written { stream: Some(s), error } => {
                        match error {
                            None => rec.finish_with(
                                w2,
                                PhaseStatus::Completed,
                                "re-sent after the handshake: the server rejected the early data",
                            ),
                            Some(e) => {
                                rec.finish_with(w2, PhaseStatus::Unknown, format!("re-sent after the handshake; the write stopped: {e}"))
                            }
                        }
                        (send, s)
                    }
                    Written { stream: None, error } => {
                        rec.finish(w2, PhaseStatus::Failed);
                        obs.connection = Some(cobs);
                        let f = TransportFailure::new(
                            Phase::RequestWrite,
                            FailureKind::RequestWriteFailed,
                            format!("sending the HTTP/3 request failed: {}", error.map(|e| e.to_string()).unwrap_or_default()),
                        );
                        return (fail_attempt(rec, obs, f, DispatchState::MayHaveBeenSent, Some(track_z), events), None);
                    }
                }
            };
            let c = H3Conn::new(send, quic, cobs);
            lease =
                Some(if plan.keepalive && poolable { self.pool.checkin(&key, c.clone(), generation) } else { self.pool.lease(&key, &c) });
            track = Some(track_z);
            (c, stream)
        } else {
            let conn = conn.expect("connection or 0-RTT");
            let mut cobs = conn.template.clone();
            cobs.reused = reused;
            cobs.prior_requests = conn.served.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            obs.connection = Some(cobs);
            // STREAM frames sent on the connection so far: when none went out
            // before a failed write, none of the request left.
            let stream_frames = conn.quic.stats().frame_tx.stream;
            let w_idx = rec.start(Phase::RequestWrite);
            let write_deadline = plan.timeouts.request_write_ms.map(|ms| Instant::now() + Duration::from_millis(ms));
            let stream = tokio::select! {
                w = write_request(&conn.send, plan, req, header_bytes, None) => match w {
                    Written { stream: Some(s), error: None } => {
                        rec.finish(w_idx, PhaseStatus::Completed);
                        s
                    }
                    // The server may have answered and stopped reading.
                    Written { stream: Some(s), error: Some(e) } => {
                        rec.finish_with(w_idx, PhaseStatus::Unknown, format!("the write stopped before the whole request was sent: {e}"));
                        s
                    }
                    Written { stream: None, error } => {
                        rec.finish(w_idx, PhaseStatus::Failed);
                        self.pool.evict(&key, conn.template.id);
                        let what = "sending the HTTP/3 request failed";
                        let (f, proved) = match &error {
                            Some(e) => {
                                let transmitted = conn.quic.stats().frame_tx.stream != stream_frames;
                                let proved = unanswered(e, false, transmitted, conn.quic.close_reason().is_some());
                                (stream_failure(e, Phase::RequestWrite, FailureKind::RequestWriteFailed, what), proved)
                            }
                            None => (TransportFailure::new(Phase::RequestWrite, FailureKind::RequestWriteFailed, what), Unanswered::Other),
                        };
                        let mut out = fail_attempt(rec, obs, f, DispatchState::MayHaveBeenSent, track, events);
                        let under = settle(&mut out.observation, proved, reused, conn.template.id, &plan.method);
                        return (out, under);
                    }
                },
                _ = sleep_until_opt(write_deadline) => {
                    let f = TransportFailure::new(Phase::RequestWrite, FailureKind::RequestWriteTimeout, "the HTTP/3 request could not be sent before the write deadline").with_deadline(plan.timeouts.request_write_ms);
                    return (fail_attempt(rec, obs, f, DispatchState::MayHaveBeenSent, track, events), None);
                }
                _ = sleep_until_opt(total_deadline) => {
                    return (fail_attempt(rec, obs, write_total_timeout(plan), DispatchState::MayHaveBeenSent, track, events), None);
                }
                _ = cancel.cancelled() => {
                    let f = TransportFailure::new(Phase::RequestWrite, FailureKind::Canceled, "canceled while sending");
                    return (fail_attempt(rec, obs, f, DispatchState::MayHaveBeenSent, track, events), None);
                }
            };
            (conn, stream)
        };
        if obs.connection.is_none() {
            let mut cobs = conn.template.clone();
            cobs.prior_requests = conn.served.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            obs.connection = Some(cobs);
        }
        let (mut out, head_error) = self.read_response(rec, obs, stream, plan, index, events, cancel, total_deadline, track, head).await;
        let under = head_error.and_then(|e| {
            let proved = unanswered(&e, true, true, conn.quic.close_reason().is_some());
            settle(&mut out.observation, proved, reused, conn.template.id, &plan.method)
        });
        // Only an eligible request is retried after 425 (the engine's rule).
        if plan.early_data == EarlyDataIntent::Send
            && out.observation.failure.is_none()
            && out.response.as_ref().map(|r| r.status) == Some(425)
        {
            self.pool.keep_too_early(&key, conn, generation);
        }
        drop(lease);
        (out, under)
    }

    #[allow(clippy::too_many_arguments)]
    async fn read_response(
        &self,
        mut rec: Recorder,
        mut obs: AttemptObservation,
        mut stream: ClientStream,
        plan: &HttpPlan,
        index: u32,
        events: &EventCtx,
        cancel: &CancellationToken,
        total_deadline: Option<Instant>,
        track: Option<EarlyTrack>,
        head: Option<http::Response<()>>,
    ) -> (AttemptOutput, Option<h3::error::StreamError>) {
        let h_idx = rec.start(Phase::AwaitResponseHeaders);
        let headers_deadline = plan.timeouts.response_headers_ms.map(|ms| Instant::now() + Duration::from_millis(ms));
        let resp = tokio::select! {
            r = async { match head { Some(h) => Ok(h), None => stream.recv_response().await } } => match r {
                Ok(r) => r,
                // The server answered: h3 refused the HEADERS (and stopped
                // the stream) before buffering or keeping them.
                Err(h3::error::StreamError::HeaderTooBig { .. }) => {
                    rec.finish(h_idx, PhaseStatus::Failed);
                    let f = headers_too_large(Phase::AwaitResponseHeaders, "headers", &plan.limits);
                    return (fail_attempt(rec, obs, f, DispatchState::Sent, track, events), None);
                }
                Err(e) => {
                    rec.finish(h_idx, PhaseStatus::Failed);
                    let f = stream_failure(&e, Phase::AwaitResponseHeaders, FailureKind::ResetBeforeResponse, "the HTTP/3 stream ended before a response");
                    return (fail_attempt(rec, obs, f, DispatchState::MayHaveBeenSent, track, events), Some(e));
                }
            },
            _ = sleep_until_opt(headers_deadline) => {
                let f = TransportFailure::new(Phase::AwaitResponseHeaders, FailureKind::ResponseHeadersTimeout, "no HTTP/3 response headers before the response-header deadline").with_deadline(plan.timeouts.response_headers_ms);
                return (fail_attempt(rec, obs, f, DispatchState::MayHaveBeenSent, track, events), None);
            }
            _ = sleep_until_opt(total_deadline) => {
                let f = TransportFailure::new(Phase::AwaitResponseHeaders, FailureKind::TotalTimeout, "total deadline elapsed").with_deadline(plan.timeouts.total_ms);
                return (fail_attempt(rec, obs, f, DispatchState::MayHaveBeenSent, track, events), None);
            }
            _ = cancel.cancelled() => {
                let f = TransportFailure::new(Phase::AwaitResponseHeaders, FailureKind::Canceled, "canceled before response headers");
                return (fail_attempt(rec, obs, f, DispatchState::MayHaveBeenSent, track, events), None);
            }
        };
        rec.finish(h_idx, PhaseStatus::Completed);
        obs.dispatch = DispatchState::Sent;
        let status = resp.status().as_u16();
        obs.response_status = Some(status);
        events.emit(ExecutionEvent::ResponseHead { execution_id: events.execution_id, attempt: index, status });
        let headers: Vec<HeaderEntry> = resp
            .headers()
            .iter()
            .map(|(n, v)| HeaderEntry { name: n.as_str().to_string(), value: String::from_utf8_lossy(v.as_bytes()).into_owned() })
            .collect();
        obs.bytes.response_headers_logical = Some(headers.iter().map(|h| (h.name.len() + h.value.len() + 4) as u64).sum());
        let content_type = resp.headers().get(http::header::CONTENT_TYPE).and_then(|v| v.to_str().ok()).map(|s| s.to_string());
        let content_encoding = resp.headers().get(http::header::CONTENT_ENCODING).and_then(|v| v.to_str().ok()).map(|s| s.to_string());
        let declared_length =
            resp.headers().get(http::header::CONTENT_LENGTH).and_then(|v| v.to_str().ok()).and_then(|s| s.parse::<u64>().ok());

        let b_idx = rec.start(Phase::ResponseBody);
        let mut captured = BytesMut::new();
        let mut wire = 0u64;
        let mut failure = None;
        let mut completeness = BodyCompleteness::Complete;
        let idle = plan.timeouts.body_idle_ms.map(Duration::from_millis);
        let mut watch = plan.body_stop.as_ref().and_then(|stop| {
            stop(&crate::http::BodyStart {
                request_body: &plan.body,
                content_type: content_type.as_deref(),
                content_encoding: content_encoding.as_deref(),
            })
        });
        let mut answer_probe_deadline: Option<tokio::time::Instant> = None;
        let mut answer_captured_len: Option<usize> = None;
        loop {
            let idle_deadline = idle.map(|d| Instant::now() + d);
            tokio::select! {
                r = stream.recv_data() => match r {
                    Ok(Some(mut chunk)) => {
                        let n = chunk.remaining();
                        wire += n as u64;
                        let data = chunk.copy_to_bytes(n);
                        let room = (plan.limits.capture_bytes as usize).saturating_sub(captured.len());
                        if room > 0 {
                            captured.extend_from_slice(&data[..data.len().min(room)]);
                        }
                        if wire > plan.limits.max_response_bytes {
                            completeness = BodyCompleteness::StoppedAtLocalLimit;
                            failure = Some(TransportFailure::new(Phase::ResponseBody, FailureKind::ResponseTooLargeLocal, "stopped reading at the local max_response_bytes limit"));
                            break;
                        }
                        // Once the watched answer has arrived, confirm whether
                        // the peer ended the stream (or sent trailers) rather
                        // than relying on Content-Length.
                        if let Some(w) = watch.as_mut()
                            && w.feed(&data)
                        {
                            answer_captured_len = (wire <= plan.limits.capture_bytes).then_some(captured.len());
                            let probe_deadline = tokio::time::Instant::now() + Duration::from_millis(20);
                            answer_probe_deadline = Some(probe_deadline);
                            loop {
                                tokio::select! {
                                    biased;
                                    next = stream.recv_data() => match next {
                                        Ok(None) => {
                                            completeness = BodyCompleteness::Complete;
                                            break;
                                        }
                                        Ok(Some(mut more)) => {
                                            let more_n = more.remaining();
                                            if more_n == 0 {
                                                continue;
                                            }
                                            wire += more_n as u64;
                                            let more_bytes = more.copy_to_bytes(more_n);
                                            let room = (plan.limits.capture_bytes as usize).saturating_sub(captured.len());
                                            if room > 0 {
                                                captured.extend_from_slice(&more_bytes[..more_bytes.len().min(room)]);
                                            }
                                            if wire > plan.limits.max_response_bytes {
                                                completeness = BodyCompleteness::StoppedAtLocalLimit;
                                                failure = Some(TransportFailure::new(Phase::ResponseBody, FailureKind::ResponseTooLargeLocal, "stopped reading at the local max_response_bytes limit"));
                                                break;
                                            }
                                            completeness = BodyCompleteness::StoppedAfterAnswer;
                                            break;
                                        }
                                        Err(h3::error::StreamError::HeaderTooBig { .. }) => {
                                            completeness = BodyCompleteness::Incomplete;
                                            failure = Some(headers_too_large(Phase::ResponseBody, "trailers", &plan.limits));
                                            break;
                                        }
                                        Err(e) => {
                                            completeness = BodyCompleteness::Incomplete;
                                            failure = Some(TransportFailure::new(Phase::ResponseBody, FailureKind::BodyReset, format!("the HTTP/3 response stream ended abnormally: {e}")));
                                            break;
                                        }
                                    },
                                    _ = tokio::time::sleep_until(probe_deadline) => {
                                        completeness = BodyCompleteness::StoppedAfterAnswer;
                                        break;
                                    }
                                    _ = sleep_until_opt(total_deadline) => {
                                        completeness = BodyCompleteness::StoppedAfterAnswer;
                                        break;
                                    }
                                    _ = cancel.cancelled() => {
                                        completeness = BodyCompleteness::Canceled;
                                        failure = Some(TransportFailure::new(Phase::ResponseBody, FailureKind::Canceled, "canceled while reading the body"));
                                        break;
                                    }
                                }
                            }
                            break;
                        }
                    }
                    Ok(None) => break,
                    // Trailers whose HEADERS frame is over the limit.
                    Err(h3::error::StreamError::HeaderTooBig { .. }) => {
                        completeness = BodyCompleteness::Incomplete;
                        failure = Some(headers_too_large(Phase::ResponseBody, "trailers", &plan.limits));
                        break;
                    }
                    Err(e) => {
                        completeness = BodyCompleteness::Incomplete;
                        failure = Some(TransportFailure::new(Phase::ResponseBody, FailureKind::BodyReset, format!("the HTTP/3 response stream ended abnormally: {e}")));
                        break;
                    }
                },
                _ = sleep_until_opt(idle_deadline) => {
                    completeness = BodyCompleteness::Incomplete;
                    failure = Some(TransportFailure::new(Phase::ResponseBody, FailureKind::BodyIdleTimeout, "response body stalled").with_deadline(plan.timeouts.body_idle_ms));
                    break;
                }
                _ = sleep_until_opt(total_deadline) => {
                    completeness = BodyCompleteness::Incomplete;
                    failure = Some(TransportFailure::new(Phase::ResponseBody, FailureKind::TotalTimeout, "total deadline elapsed while reading the response body").with_deadline(plan.timeouts.total_ms));
                    break;
                }
                _ = cancel.cancelled() => {
                    completeness = BodyCompleteness::Canceled;
                    failure = Some(TransportFailure::new(Phase::ResponseBody, FailureKind::Canceled, "canceled while reading the body"));
                    break;
                }
            }
        }
        let mut trailers = Vec::new();
        let mut trailers_received = false;
        if failure.is_none() && completeness != BodyCompleteness::StoppedAfterAnswer {
            // h3 hands the trailers over only once the stream ends (FIN): that
            // wait is bounded like the body's (or by the answer-stop probe when
            // the watched answer already arrived, so trailers without FIN stop
            // promptly as StoppedAfterAnswer instead of stalling).
            let idle_deadline = idle.map(|d| Instant::now() + d);
            tokio::select! {
                biased;
                r = stream.recv_trailers() => match r {
                    Ok(Some(t)) => {
                        trailers_received = true;
                        trailers = header_entries(&t);
                    }
                    Ok(None) => {}
                    Err(h3::error::StreamError::HeaderTooBig { .. }) => {
                        completeness = BodyCompleteness::Incomplete;
                        failure = Some(headers_too_large(Phase::ResponseBody, "trailers", &plan.limits));
                    }
                    Err(e) => {
                        completeness = BodyCompleteness::Incomplete;
                        failure = Some(TransportFailure::new(Phase::ResponseBody, FailureKind::BodyReset, format!("the HTTP/3 response stream ended abnormally after its trailers: {e}")));
                    }
                },
                _ = async {
                    match answer_probe_deadline {
                        Some(d) => tokio::time::sleep_until(d).await,
                        None => std::future::pending().await,
                    }
                } => {
                    completeness = BodyCompleteness::StoppedAfterAnswer;
                }
                _ = sleep_until_opt(idle_deadline) => {
                    if answer_probe_deadline.is_some() {
                        completeness = BodyCompleteness::StoppedAfterAnswer;
                    } else {
                        completeness = BodyCompleteness::Incomplete;
                        failure = Some(TransportFailure::new(Phase::ResponseBody, FailureKind::BodyIdleTimeout, "the HTTP/3 response stream did not end after its trailers").with_deadline(plan.timeouts.body_idle_ms));
                    }
                }
                _ = sleep_until_opt(total_deadline) => {
                    if answer_probe_deadline.is_some() {
                        completeness = BodyCompleteness::StoppedAfterAnswer;
                    } else {
                        completeness = BodyCompleteness::Incomplete;
                        failure = Some(TransportFailure::new(Phase::ResponseBody, FailureKind::TotalTimeout, "total deadline elapsed while waiting for the end of the response").with_deadline(plan.timeouts.total_ms));
                    }
                }
                _ = cancel.cancelled() => {
                    completeness = BodyCompleteness::Canceled;
                    failure = Some(TransportFailure::new(Phase::ResponseBody, FailureKind::Canceled, "canceled while waiting for the end of the response"));
                }
            }
            // A deadline, answer probe expiry, or a cancel ended the wait for
            // the end of the stream: trailers h3 already received are still the
            // server's, so they are recorded rather than dropped.
            if !trailers_received
                && (completeness == BodyCompleteness::StoppedAfterAnswer
                    || failure.as_ref().is_some_and(|f| {
                        matches!(f.kind, FailureKind::BodyIdleTimeout | FailureKind::TotalTimeout | FailureKind::Canceled)
                    }))
                && let Ok(Some(t)) = stream.peek_recv_trailers()
            {
                trailers_received = true;
                trailers = header_entries(&t);
            }
        }
        if completeness == BodyCompleteness::StoppedAfterAnswer || failure.as_ref().is_some_and(|f| f.kind != FailureKind::BodyReset) {
            // Stop the response now: finishing the report never waits for
            // the peer (a dropped stream would be stopped with code 0).
            stream.stop_sending(h3::error::Code::H3_REQUEST_CANCELLED);
        }
        if (plan.method == http::Method::HEAD || status == 204 || status == 304) && failure.is_none() {
            completeness = BodyCompleteness::NoBody;
        }
        let body_status = match &failure {
            None => PhaseStatus::Completed,
            Some(f) => phase_status(f.kind),
        };
        rec.finish(b_idx, body_status);
        obs.bytes.response_body_wire = Some(wire);
        obs.failure = failure;
        obs.duration_us = rec.us();
        obs.phases = std::mem::take(&mut rec.phases);
        obs.early_data = track.map(EarlyTrack::finish);
        let captured = captured.freeze();
        let response = ResponseRecord {
            status,
            reason: http::StatusCode::from_u16(status).ok().and_then(|s| s.canonical_reason().map(|r| r.to_string())),
            http_version: "HTTP/3".into(),
            headers,
            trailers,
            trailers_received,
            body: BodyCapture {
                completeness,
                wire_bytes: wire,
                declared_length,
                captured_bytes: captured.len() as u64,
                display_truncated: wire > captured.len() as u64,
                content_type,
                content_encoding,
                decoded_bytes: None,
                decoding: None,
                decoding_detail: None,
                blob_sha256: if captured.is_empty() { None } else { Some(crate::certs::sha256_hex(&captured)) },
            },
        };
        (AttemptOutput { observation: obs, response: Some(response), body: captured, answer_captured_len }, None)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_request_leaves_out_connection_specific_fields() {
        let fields = [
            ("host", "example.test"),
            ("proxy-connection", "keep-alive"),
            ("te", "gzip"),
            ("connection", "x-hop"),
            ("x-hop", "1"),
            ("keep-alive", "timeout=5"),
            ("transfer-encoding", "chunked"),
            ("upgrade", "h2c"),
            ("x-kept", "1"),
        ];
        let mut plan = HttpPlan {
            proxy_header: None,
            proxy_header_withheld: None,
            method: http::Method::GET,
            https: true,
            authority: "example.test".into(),
            host: "example.test".into(),
            port: 443,
            request_target: "/".into(),
            headers: fields.iter().map(|&(n, v)| (http::HeaderName::from_static(n), http::HeaderValue::from_static(v))).collect(),
            body: Bytes::new(),
            version: anvil_domain::settings::HttpVersionPolicy::Http3Only,
            timeouts: anvil_domain::settings::Timeouts::default(),
            limits: Limits::default(),
            keepalive: true,
            dns: crate::dns::DnsConfig::default(),
            proxy: None,
            tls: None,
            isolation: "test".into(),
            display_url: "https://example.test/".into(),
            early_data: EarlyDataIntent::Off,
            fence: None,
            body_stop: None,
        };
        let (req, uri) = build_request(&plan).unwrap();
        assert_eq!(uri, "https://example.test/", "the Host is the :authority");
        let names: Vec<&str> = req.headers().keys().map(|n| n.as_str()).collect();
        assert_eq!(names, ["x-kept"]);
        plan.headers = vec![(http::header::TE, http::HeaderValue::from_static("trailers"))];
        assert_eq!(build_request(&plan).unwrap().0.headers().get("te").unwrap(), "trailers", "the one TE value HTTP/3 allows");
    }

    #[test]
    fn the_field_section_limit_is_clamped_to_what_settings_can_carry() {
        let limit = |max_response_header_bytes| field_section_limit(&Limits { max_response_header_bytes, ..Limits::default() });
        assert_eq!(limit(0), 8192, "0 would refuse every response");
        assert_eq!(limit(1), 8192);
        assert_eq!(limit(256 * 1024), 256 * 1024);
        assert_eq!(limit(u64::MAX), (1 << 62) - 1, "a larger SETTINGS value panics in h3's varint encoder");
        assert!(quinn::VarInt::from_u64(limit(u64::MAX)).is_ok(), "it is a valid SETTINGS value");
    }

    #[tokio::test(start_paused = true)]
    async fn dropping_the_transport_ends_the_sweeper_at_once() {
        let t = H3Transport::new();
        let task = {
            let mut state = t.pool.shared.state.lock();
            t.pool.ensure_sweeper(&mut state);
            let task = state.sweeper.as_ref().map(|h| h.abort_handle());
            task.expect("the sweeper runs")
        };
        drop(t);

        // Time is paused and does not advance while this task yields, so the
        // sweeper ends only because the drop aborted it, not on its next tick.
        for _ in 0..100 {
            if task.is_finished() {
                break;
            }
            tokio::task::yield_now().await;
        }
        assert!(task.is_finished(), "the sweeper outlived its pool");
    }

    #[test]
    fn the_sweep_runs_often_enough_for_the_connection_kept_after_425() {
        let every = H3Transport::new().pool.shared.sweep_every();
        assert!(every <= TOO_EARLY_TTL / 6, "{every:?}");
        let short = H3Transport::with_pool_limits(PoolLimits { idle_ttl: Duration::from_secs(3), ..PoolLimits::default() });
        assert_eq!(short.pool.shared.sweep_every(), sweep_interval(Duration::from_secs(3)));
    }

    fn connection_closed() -> h3::error::StreamError {
        h3::error::StreamError::ConnectionError(h3::error::ConnectionError::Timeout)
    }

    fn reset(code: h3::error::Code) -> h3::error::StreamError {
        h3::error::StreamError::RemoteTerminate { code }
    }

    // The races these cover (a GOAWAY or a close that arrives between the
    // pool check and the stream open) cannot be produced on purpose by a real
    // server; `tests/h3_pool_resend.rs` covers the rest against one.
    #[test]
    fn what_a_failure_before_any_response_proves() {
        use h3::error::{Code, StreamError};
        let rejected = || reset(Code::H3_REQUEST_REJECTED);
        // Before h3 handed over the whole HEADERS frame: no request stream.
        assert_eq!(unanswered(&StreamError::RemoteClosing, false, true, false), Unanswered::NotSent, "GOAWAY is checked before the open");
        assert_eq!(unanswered(&connection_closed(), false, false, true), Unanswered::NotSent, "no stream data went out");
        assert_eq!(unanswered(&connection_closed(), false, true, true), Unanswered::Incomplete);
        assert_eq!(unanswered(&rejected(), false, true, false), Unanswered::Rejected);
        let too_big = StreamError::HeaderTooBig { actual_size: 4096, max_size: 1024 };
        assert_eq!(unanswered(&too_big, false, false, false), Unanswered::Other);
        assert_eq!(unanswered(&reset(Code::H3_INTERNAL_ERROR), false, true, true), Unanswered::Other);
        // Once the HEADERS were written.
        assert_eq!(unanswered(&rejected(), true, true, false), Unanswered::Rejected);
        assert_eq!(unanswered(&connection_closed(), true, true, true), Unanswered::ConnectionClosed);
        assert_eq!(unanswered(&reset(Code::H3_INTERNAL_ERROR), true, true, true), Unanswered::ConnectionClosed);
        assert_eq!(unanswered(&reset(Code::H3_INTERNAL_ERROR), true, true, false), Unanswered::Other);
    }

    fn failed() -> AttemptObservation {
        AttemptObservation {
            early_data: None,
            index: 0,
            reason: AttemptReason::Initial,
            method: "POST".into(),
            url: "https://example.test/orders".into(),
            started_at: Timestamp::now(),
            connection: None,
            phases: vec![],
            dispatch: DispatchState::MayHaveBeenSent,
            bytes: ByteCounts::default(),
            response_status: None,
            failure: Some(TransportFailure::new(Phase::RequestWrite, FailureKind::RequestWriteFailed, "sending failed")),
            duration_us: 0,
        }
    }

    #[test]
    fn a_request_is_sent_again_on_a_new_connection_only_when_that_is_safe() {
        let (post, get) = (http::Method::POST, http::Method::GET);
        let after = FailureKind::RequestWriteFailed;
        let settled = |what, reused, method: &http::Method| {
            let mut obs = failed();
            let under = settle(&mut obs, what, reused, 7, method);
            (under, obs.dispatch, obs.failure.map(|f| f.message).unwrap_or_default())
        };

        // Nothing left: this transport sends it again as it is, any method.
        let (under, dispatch, message) = settled(Unanswered::NotSent, true, &post);
        assert_eq!((under, dispatch), (Some(ClosedUnder::Unsent(after)), DispatchState::NotDispatched));
        assert!(message.contains("reused connection #7 was found closed; the request was sent once more"), "{message}");
        // Not processed, some of it may have left: the caller signs it again,
        // any method.
        for what in [Unanswered::Incomplete, Unanswered::Rejected] {
            let (under, dispatch, _) = settled(what, true, &post);
            assert_eq!((under, dispatch), (Some(ClosedUnder::MayHaveBeenSent(after)), DispatchState::NotDispatched), "{what:?}");
        }
        // Closed under it once written: only an idempotent method.
        let (under, dispatch, message) = settled(Unanswered::ConnectionClosed, true, &get);
        assert_eq!((under, dispatch), (Some(ClosedUnder::MayHaveBeenSent(after)), DispatchState::MayHaveBeenSent));
        assert!(message.contains("the GET request may have been received"), "{message}");
        let (under, dispatch, message) = settled(Unanswered::ConnectionClosed, true, &post);
        assert_eq!((under, dispatch), (None, DispatchState::MayHaveBeenSent));
        assert!(message.contains("not sent again: the POST request was written and is not idempotent"), "{message}");
        // Anything else, or a new connection: not sent again. What the
        // failure proves still sets the dispatch state.
        assert_eq!(settled(Unanswered::Other, true, &get), (None, DispatchState::MayHaveBeenSent, "sending failed".into()));
        assert_eq!(settled(Unanswered::Rejected, false, &post), (None, DispatchState::NotDispatched, "sending failed".into()));
        assert_eq!(settled(Unanswered::ConnectionClosed, false, &get), (None, DispatchState::MayHaveBeenSent, "sending failed".into()));
    }
}
