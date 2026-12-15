//! Native evidence recorded by transport adapters.
//!
//! Every field here is something an adapter actually observed. A phase that
//! did not happen on this attempt (reused connection, IP literal, cleartext)
//! is recorded as `reused` / `not_applicable` — never as a zero duration.

use crate::Id;
use crate::Timestamp;
use crate::assertions::AssertionResult;
use crate::diagnostics::DiagnosticFinding;
use crate::outcome::{ApplicationState, ExecutionOutcome, TransportState};
use crate::request::Protocol;
use crate::settings::EffectiveSettings;
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum Phase {
    /// Local validation / preparation (variables, files, profiles, signing).
    Prepare,
    /// Waiting for a pooled connection or a concurrency slot.
    Queue,
    Dns,
    /// TCP connect (to the destination, or to the configured proxy).
    Connect,
    /// Proxy tunnel establishment (HTTP CONNECT / SOCKS handshake).
    ProxyTunnel,
    /// PROXY protocol header written at the head of the connection (after
    /// connect, before TLS).
    ProxyProtocolHeader,
    TlsHandshake,
    QuicHandshake,
    DtlsHandshake,
    /// Protocol handshake above TLS (HTTP/2 preface, WebSocket upgrade, ...).
    ProtocolHandshake,
    RequestWrite,
    AwaitResponseHeaders,
    ResponseBody,
    /// Long-lived session (WebSocket / SSE / TCP / UDP / gRPC stream).
    Session,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum PhaseStatus {
    Completed,
    Failed,
    TimedOut,
    Canceled,
    /// Satisfied by a reused connection; no new measurement exists.
    Reused,
    /// Not part of this attempt (IP literal, cleartext, no body, ...).
    NotApplicable,
    /// Started but outcome unknown (e.g. the attempt was abandoned).
    Unknown,
}

/// A measured phase. Offsets are microseconds from attempt start on a
/// monotonic clock. Concurrent phases may overlap; do not sum them blindly.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct PhaseTiming {
    pub phase: Phase,
    pub status: PhaseStatus,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub start_us: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub end_us: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub detail: Option<String>,
}

impl PhaseTiming {
    pub fn duration_us(&self) -> Option<u64> {
        match (self.start_us, self.end_us) {
            (Some(s), Some(e)) if e >= s => Some(e - s),
            _ => None,
        }
    }
}

/// Whether request bytes of an attempt may have reached the peer.
///
/// Derived from typed transport state (bytes written to the socket, response
/// received, HTTP/2 `REFUSED_STREAM`, ...), never from error message text.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum DispatchState {
    /// No request bytes were written (failure before the request was sent), or
    /// the peer explicitly guaranteed non-processing (HTTP/2 REFUSED_STREAM).
    NotDispatched,
    /// The peer received the request (a response to it arrived).
    Sent,
    /// Bytes were written but no response was received; processing may have occurred.
    MayHaveBeenSent,
    Unknown,
}

impl DispatchState {
    /// Combine per-attempt states into a whole-request summary: if any attempt
    /// may have reached the peer, the whole request may have been processed.
    pub fn summarize(states: impl IntoIterator<Item = DispatchState>) -> DispatchState {
        let mut any = false;
        let mut result = DispatchState::NotDispatched;
        for s in states {
            any = true;
            result = match (result, s) {
                (DispatchState::Sent, _) | (_, DispatchState::Sent) => DispatchState::Sent,
                (DispatchState::MayHaveBeenSent, _) | (_, DispatchState::MayHaveBeenSent) => DispatchState::MayHaveBeenSent,
                (DispatchState::Unknown, _) | (_, DispatchState::Unknown) => DispatchState::Unknown,
                _ => DispatchState::NotDispatched,
            };
        }
        if any { result } else { DispatchState::NotDispatched }
    }
}

/// Typed failure kinds. Rules match on these, never on message text.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum FailureKind {
    // ---- local preparation (nothing was sent) ----
    InvalidUrl,
    UnsupportedScheme,
    UnresolvedVariable,
    VariableCycle,
    MissingAttachment,
    ClientIdentityInvalid,
    ClientIdentityKeyMismatch,
    TlsProfileInvalid,
    ProxyConfigInvalid,
    InvalidHeader,
    BodySerialization,
    LintBlocked,
    RequestTooLargeLocal,
    AuthPreparationFailed,
    /// The auth profile needs an interactive sign-in (OAuth authorization
    /// code + PKCE) before a token exists; the request was not sent.
    #[serde(rename = "oauth_interaction_required")]
    OAuthInteractionRequired,
    UnsupportedCombination,
    VaultLocked,
    /// The SPIFFE Workload API endpoint could not be reached (no socket,
    /// permission denied, nothing listening, not HTTP/2 gRPC, deadline).
    WorkloadApiUnavailable,
    /// The Workload API answered `PERMISSION_DENIED`, or an OK answer carried
    /// no SVID for this caller: no identity was issued.
    WorkloadApiDenied,
    /// Any other Workload API failure (another gRPC status, a malformed answer).
    WorkloadApiFailed,
    /// A JWT-SVID failed Anvil's local checks (expiry, audience, subject,
    /// algorithm, signature) and was not sent.
    JwtSvidRejectedLocally,
    // ---- name resolution (client leg) ----
    DnsNoSuchHost,
    DnsNoRecords,
    DnsTimeout,
    DnsServerFailure,
    DnsOther,
    // ---- TCP connect ----
    ConnectRefused,
    ConnectTimeout,
    ConnectReset,
    NetworkUnreachable,
    HostUnreachable,
    AddressUnavailable,
    ConnectOther,
    // ---- forward proxy ----
    ProxyConnectFailed,
    ProxyTunnelRejected,
    ProxyAuthRequired,
    ProxyProtocolError,
    // ---- mesh HBONE tunnel (client ↔ HBONE endpoint) ----
    /// The mutual-TLS handshake with the HBONE endpoint failed. The precise
    /// TLS cause is `connection.tunnel.failure` (and the tunnel's TLS
    /// observation); the inner destination was never contacted.
    HboneEndpointTlsFailed,
    /// The HBONE endpoint answered the HTTP/2 `CONNECT` with a non-2xx status
    /// (kept, with the bounded body, in `connection.tunnel`).
    HboneConnectRefused,
    /// HTTP/2 failure on the tunnel before a `CONNECT` status (no h2 ALPN,
    /// preface/SETTINGS failure, stream reset, GOAWAY, deadline).
    HboneProtocolError,
    // ---- TLS (client ↔ peer) ----
    TlsUntrustedIssuer,
    TlsExpired,
    TlsNotYetValid,
    TlsNameMismatch,
    TlsRevoked,
    TlsBadCertificate,
    TlsAlertReceived,
    TlsHandshakeTimeout,
    TlsPeerClosed,
    TlsReset,
    TlsProtocolMismatch,
    TlsAlpnMismatch,
    TlsOther,
    /// Peer sent a fatal alert after the client finished its handshake
    /// (TLS 1.3 client-certificate rejection surfaces here).
    TlsAlertAfterHandshake,
    /// SPIFFE verification: the X.509-SVID's SPIFFE ID differs from the
    /// expected server SPIFFE ID (same trust domain).
    TlsSpiffeIdMismatch,
    /// SPIFFE verification: the server's SPIFFE ID belongs to a trust domain
    /// the profile does not trust (or no configured bundle anchors it).
    TlsUntrustedTrustDomain,
    /// SPIFFE verification: the leaf is not a valid X.509-SVID (no URI SAN,
    /// several URI SANs, or a malformed `spiffe://` ID).
    TlsInvalidSvid,
    // ---- QUIC / HTTP/3 ----
    QuicHandshakeTimeout,
    QuicIdleTimeout,
    QuicTransportError,
    QuicApplicationClosed,
    QuicOther,
    // ---- DTLS ----
    DtlsHandshakeTimeout,
    DtlsHandshakeFailed,
    // ---- request / response exchange ----
    RequestWriteTimeout,
    RequestWriteFailed,
    ResponseHeadersTimeout,
    ClosedBeforeResponse,
    ResetBeforeResponse,
    HttpProtocolError,
    H2StreamReset,
    H2RefusedStream,
    H2GoAway,
    ResponseHeadersTooLarge,
    // ---- response body ----
    BodyIdleTimeout,
    BodyIncomplete,
    BodyReset,
    ResponseTooLargeLocal,
    DecompressionFailed,
    // ---- sessions ----
    WsHandshakeRejected,
    WsProtocolError,
    WsMessageTooLarge,
    /// The HTTP/3 MASQUE proxy's SETTINGS do not offer what the CONNECT-UDP
    /// tunnel needs (extended CONNECT, or HTTP/3 datagrams when required),
    /// or never arrived. No request was sent.
    MasqueUnsupported,
    /// The MASQUE proxy answered the CONNECT-UDP request with a non-2xx
    /// status; no tunnel was opened.
    MasqueRefused,
    // ---- whole-attempt ----
    TotalTimeout,
    Canceled,
    Internal,
}

impl FailureKind {
    /// Failures that happened before any network activity for this attempt.
    pub fn is_local_preparation(self) -> bool {
        use FailureKind::*;
        matches!(
            self,
            InvalidUrl
                | UnsupportedScheme
                | UnresolvedVariable
                | VariableCycle
                | MissingAttachment
                | ClientIdentityInvalid
                | ClientIdentityKeyMismatch
                | TlsProfileInvalid
                | ProxyConfigInvalid
                | InvalidHeader
                | BodySerialization
                | LintBlocked
                | RequestTooLargeLocal
                | AuthPreparationFailed
                | OAuthInteractionRequired
                | UnsupportedCombination
                | VaultLocked
                | WorkloadApiUnavailable
                | WorkloadApiDenied
                | WorkloadApiFailed
                | JwtSvidRejectedLocally
        )
    }

    pub fn is_tls_verification(self) -> bool {
        use FailureKind::*;
        matches!(
            self,
            TlsUntrustedIssuer
                | TlsExpired
                | TlsNotYetValid
                | TlsNameMismatch
                | TlsRevoked
                | TlsBadCertificate
                | TlsSpiffeIdMismatch
                | TlsUntrustedTrustDomain
                | TlsInvalidSvid
        )
    }
}

/// A typed transport failure with library detail for display. `message` is
/// sanitized display text only; diagnostic rules must use the typed fields.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct TransportFailure {
    pub phase: Phase,
    pub kind: FailureKind,
    pub message: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub io_error_kind: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub os_error_code: Option<i32>,
    /// TLS alert description (e.g. `certificate_required`) when one was received.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tls_alert: Option<String>,
    /// HTTP/2 error code (RST_STREAM / GOAWAY) when applicable.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub h2_error_code: Option<u32>,
    /// QUIC transport/application error code when applicable.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub quic_error_code: Option<u64>,
    /// HTTP status of a rejected proxy CONNECT / WebSocket handshake.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub status: Option<u16>,
    /// Field path for local validation failures (e.g. `headers[2].value`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub field: Option<String>,
    /// The configured deadline that elapsed, for timeouts.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub deadline_ms: Option<u64>,
}

impl TransportFailure {
    pub fn new(phase: Phase, kind: FailureKind, message: impl Into<String>) -> Self {
        TransportFailure {
            phase,
            kind,
            message: message.into(),
            io_error_kind: None,
            os_error_code: None,
            tls_alert: None,
            h2_error_code: None,
            quic_error_code: None,
            status: None,
            field: None,
            deadline_ms: None,
        }
    }

    pub fn with_field(mut self, field: impl Into<String>) -> Self {
        self.field = Some(field.into());
        self
    }

    pub fn with_deadline(mut self, ms: Option<u64>) -> Self {
        self.deadline_ms = ms;
        self
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct CertificateSummary {
    pub subject: String,
    pub issuer: String,
    pub subject_alt_names: Vec<String>,
    pub not_before: String,
    pub not_after: String,
    pub serial_hex: String,
    pub sha256_fingerprint: String,
    pub is_ca: bool,
    pub key_algorithm: String,
}

/// Result of peer-certificate verification.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(tag = "result", rename_all = "snake_case")]
pub enum TlsVerification {
    Verified,
    Failed {
        problem: FailureKind,
        detail: String,
    },
    /// Verification disabled by an explicit, scoped bypass. Records what strict
    /// verification would have concluded.
    Bypassed {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        would_have_failed: Option<FailureKind>,
    },
    /// Handshake did not reach certificate verification.
    NotReached,
}

/// Which peer identity check the TLS verifier applied (or would have applied,
/// when verification is bypassed).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(tag = "method", rename_all = "snake_case")]
pub enum PeerIdentityCheck {
    /// RFC 6125 host-name (or IP address) verification against `name`.
    HostName { name: String },
    /// SPIFFE X.509-SVID: the leaf's single URI SAN must equal `expected`
    /// (which implies its trust domain). DNS names are not consulted.
    SpiffeId { expected: String, trust_domain: String },
    /// SPIFFE X.509-SVID: the leaf's single URI SAN must be a SPIFFE ID in
    /// `trust_domain`. DNS names are not consulted.
    SpiffeTrustDomain { trust_domain: String },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct TlsObservation {
    /// SNI/verification name used.
    pub server_name: String,
    /// The SNI actually sent in the ClientHello. `None` when the server name
    /// is an IP address (TLS carries no IP SNI) or the handshake did not start.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sni: Option<String>,
    /// The SNI / verification name came from the TLS profile's
    /// `server_name_override`, not from the URL host.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub server_name_overridden: bool,
    /// The identity check the verifier applied (host name or SPIFFE).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub identity_check: Option<PeerIdentityCheck>,
    /// The peer leaf's SPIFFE ID (its single `spiffe://` URI SAN), recorded
    /// for any TLS server that presents one, verified or not.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub peer_spiffe_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub version: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cipher_suite: Option<String>,
    /// ALPN protocols offered by the client.
    pub alpn_offered: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub alpn_negotiated: Option<String>,
    pub verification: TlsVerification,
    /// Peer chain as presented (leaf first), when received.
    pub peer_certificates: Vec<CertificateSummary>,
    /// Whether the peer sent a CertificateRequest. `None` = not observed
    /// (handshake did not get that far, or resumed session).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub client_certificate_requested: Option<bool>,
    /// The client certificate actually presented (public data only).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub client_certificate_presented: Option<CertificateSummary>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub alert_received: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub resumed: Option<bool>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct ConnectAttempt {
    pub address: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub failure: Option<FailureKind>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub duration_us: Option<u64>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct ConnectionObservation {
    /// Engine-local connection id (stable within one app session).
    pub id: u64,
    pub reused: bool,
    /// Negotiated application protocol: `http/1.1`, `h2`, `h3`, `ws`, `tcp`, `udp`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub protocol: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub local_address: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub remote_address: Option<String>,
    pub resolved_addresses: Vec<String>,
    /// Source of the addresses: `system`, `custom_resolver`, `override`, `literal`, `proxy`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub resolution_source: Option<String>,
    pub connect_attempts: Vec<ConnectAttempt>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub via_proxy: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tls: Option<TlsObservation>,
    /// Requests previously served on this connection (0 = fresh).
    pub prior_requests: u32,
    /// PROXY protocol header / datagram envelope Anvil sent, when enabled.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub proxy_header: Option<crate::proxy_protocol::ProxyHeaderObservation>,
    /// The tunnel the connection runs through: a mesh HBONE tunnel, or the
    /// CONNECT-UDP (MASQUE) tunnel a DTLS session runs inside. Its outer
    /// phases, TLS identities and `CONNECT` status are kept here, separate
    /// from the inner connection's phases and TLS (`tls` above is the inner
    /// TLS or DTLS with the destination).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tunnel: Option<TunnelObservation>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum TunnelKind {
    /// HTTP/2 `CONNECT` over mutual TLS (mesh HBONE).
    Hbone,
    /// HTTP/3 extended `CONNECT` with `:protocol = connect-udp` (RFC 9298
    /// MASQUE): the QUIC connection to the proxy a DTLS session runs inside.
    /// The tunnel's datagram accounting is in `ProtocolStatus::Udp::masque`.
    ConnectUdp,
}

/// Evidence for the outer tunnel leg (Anvil ↔ tunnel endpoint).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct TunnelObservation {
    pub kind: TunnelKind,
    /// The tunnel endpoint (`host:port`) and the proxy profile label.
    pub endpoint: String,
    /// The inner destination: the HBONE `CONNECT` `:authority`, or the
    /// CONNECT-UDP target (expanded into the request's `:path`).
    pub authority: String,
    pub resolved_addresses: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub resolution_source: Option<String>,
    pub connect_attempts: Vec<ConnectAttempt>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub local_address: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub remote_address: Option<String>,
    /// Outer phases (DNS, TCP connect, mTLS handshake, HTTP/2 preface,
    /// `CONNECT`; for CONNECT-UDP: DNS, the QUIC handshake, the proxy's
    /// SETTINGS and the extended `CONNECT`), on the same clock as the
    /// attempt's phases.
    pub phases: Vec<PhaseTiming>,
    /// TLS with the endpoint: for HBONE the mutual TLS (client SVID presented,
    /// the endpoint's verified server identity); for CONNECT-UDP the QUIC
    /// handshake's TLS 1.3 with the proxy.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tls: Option<TlsObservation>,
    /// Non-pseudo headers sent on the `CONNECT` (markers, baggage, extras).
    pub connect_headers: Vec<HeaderEntry>,
    /// Status the endpoint answered the `CONNECT` with, when one arrived.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub connect_status: Option<u16>,
    pub response_headers: Vec<HeaderEntry>,
    /// Bounded UTF-8 (lossy) preview of a refusal body. Untrusted content.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub refusal_body: Option<String>,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub refusal_body_truncated: bool,
    /// The typed failure on the tunnel leg with its precise phase and kind
    /// (e.g. `tls_spiffe_id_mismatch` at `tls_handshake`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub failure: Option<TransportFailure>,
    /// The datagram channel of a UDP tunnel (`CONNECT` with the `udp`
    /// protocol marker); absent for a byte-stream tunnel.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub datagrams: Option<HboneDatagramChannel>,
}

/// A UDP datagram channel carried by an HBONE `CONNECT` stream (Ferrum Mesh
/// datagram-over-HBONE framing): every datagram is one
/// `[u16 big-endian length][payload]` record on the stream, in both
/// directions. Counts cover only what Anvil wrote to and read from the
/// stream; delivery to the destination is never inferred.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct HboneDatagramChannel {
    /// Records (datagrams) Anvil wrote on the `CONNECT` stream.
    pub records_sent: u64,
    /// Complete records read from the stream.
    pub records_received: u64,
    /// Datagrams refused locally, before sending, because they exceed the
    /// 65,535 bytes one record can carry.
    #[serde(default)]
    pub oversize_refused: u64,
    /// Bytes of an incomplete record the endpoint's stream ended inside
    /// (discarded; never counted as a received datagram).
    #[serde(default)]
    pub truncated_tail_bytes: u64,
    /// How the `CONNECT` stream (the tunnel) ended.
    pub closed_by: crate::outcome::ClosedBy,
    /// The HTTP/2 error code (name) when the endpoint reset the stream or
    /// the connection (`RST_STREAM` / `GOAWAY`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reset_code: Option<String>,
}

impl HboneDatagramChannel {
    /// A channel that has not carried anything yet.
    pub fn new() -> Self {
        HboneDatagramChannel {
            records_sent: 0,
            records_received: 0,
            oversize_refused: 0,
            truncated_tail_bytes: 0,
            closed_by: crate::outcome::ClosedBy::NotClosed,
            reset_code: None,
        }
    }
}

impl Default for HboneDatagramChannel {
    fn default() -> Self {
        Self::new()
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(tag = "reason", rename_all = "snake_case")]
pub enum AttemptReason {
    Initial,
    Redirect {
        status: u16,
    },
    Retry {
        after: FailureKind,
    },
    ProtocolFallback {
        from: String,
    },
    AuthChallenge {
        scheme: String,
    },
    /// The previous attempt was eligible for early data and the server
    /// answered `425 Too Early` (it did not process the request). Sent once
    /// more after the handshake completed, never as early data (RFC 8470 §5.2).
    TooEarlyRetry,
    /// The previous attempt went out on a reused pooled connection that the
    /// server had closed, and it failed with `after` before any response.
    /// Sent once more on a new connection, with per-send auth signed again.
    /// Not a retry: it neither needs nor uses the retry setting.
    ReusedConnectionClosed {
        after: FailureKind,
    },
}

/// Which handshake would carry the early data.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum EarlyDataTransport {
    /// QUIC 0-RTT packets (HTTP/3).
    Quic,
    /// TLS 1.3 early data over TCP (HTTP/1.1 or HTTP/2).
    Tls,
}

/// Why an attempt covered by the early-data opt-in did not send early data.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum EarlyDataNotUsed {
    /// No session ticket from an earlier connection to this server (same
    /// workspace, TLS profile, client identity, server name and port): a full
    /// handshake, which may deliver tickets for the next request.
    NoTicket,
    /// A ticket was offered, but the server issued it without permission for
    /// early data (`max_early_data_size = 0`): resumption only.
    TicketWithoutEarlyData,
    /// The method is not eligible (GET, HEAD, OPTIONS, or an idempotent
    /// method the policy lists); the request was sent after the handshake.
    MethodNotEligible,
    /// An established pooled connection carried the request; no handshake.
    ConnectionReused,
    /// The retry after `425 Too Early`: retries are never early data.
    RetryAfterTooEarly,
    /// The HTTP version policy offers more than one ALPN protocol over TCP,
    /// so the protocol of the early data would be a guess (HTTP/1.1-only or
    /// HTTP/2-only fixes it).
    AlpnNotFixed,
    /// A forward proxy or tunnel carries the connection; early data is only
    /// sent on a direct connection.
    ThroughProxy,
    /// The ticket allowed early data, but the handshake completed before the
    /// request was written (a fast path finishes it while HTTP/3 is still
    /// being set up), so the request went out as ordinary data.
    HandshakeCompletedFirst,
}

/// 0-RTT evidence for one attempt. Present only when the early-data opt-in
/// applied to the attempt.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct EarlyDataObservation {
    pub transport: EarlyDataTransport,
    /// The request method is eligible under the policy.
    pub method_eligible: bool,
    /// A session ticket was taken from the ticket cache for this connection,
    /// so the ClientHello offered resumption.
    pub resumption_attempted: bool,
    /// The server resumed the session (no certificate exchange). `None` when
    /// resumption was not attempted or the handshake did not complete.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub resumption_accepted: Option<bool>,
    /// The ClientHello offered early data and the request was written into it.
    pub offered: bool,
    /// The server accepted (`true`) or rejected (`false`) the early data.
    /// `None` when none was offered or the handshake did not complete.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub accepted: Option<bool>,
    /// Request bytes written before the handshake completed: exact TLS
    /// plaintext over TCP; over HTTP/3 the logical request (estimated QPACK
    /// header size plus body bytes), without QUIC framing.
    pub bytes: u64,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub bytes_estimated: bool,
    /// The server rejected the early data, so the transport sent the same
    /// request again after the handshake. This is how TLS/QUIC deliver
    /// rejected early data (the server discarded it unread), not an
    /// application retry.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub resent_after_handshake: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub not_used: Option<EarlyDataNotUsed>,
    /// Session tickets that arrived for this server and TLS profile while the
    /// attempt ran.
    pub tickets_received: u32,
    /// `max_early_data_size` of the newest ticket that arrived (0: the server
    /// does not allow early data with its tickets).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ticket_max_early_data: Option<u32>,
}

/// Byte accounting for one attempt. Logical header sizes on HTTP/2/3 are
/// estimates (HPACK/QPACK compress headers); `connection_*` counters are
/// connection-scoped TLS/transport bytes and include other multiplexed streams.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema, Default)]
pub struct ByteCounts {
    pub request_headers_logical: u64,
    pub request_headers_estimated: bool,
    pub request_body: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub response_headers_logical: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub response_body_wire: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub response_body_decoded: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub connection_bytes_written: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub connection_bytes_read: Option<u64>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct AttemptObservation {
    pub index: u32,
    pub reason: AttemptReason,
    pub method: String,
    /// Redacted URL.
    pub url: String,
    pub started_at: Timestamp,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub connection: Option<ConnectionObservation>,
    pub phases: Vec<PhaseTiming>,
    pub dispatch: DispatchState,
    pub bytes: ByteCounts,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub response_status: Option<u16>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub failure: Option<TransportFailure>,
    pub duration_us: u64,
    /// 0-RTT early data evidence, when the early-data opt-in applied.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub early_data: Option<EarlyDataObservation>,
}

impl AttemptObservation {
    pub fn phase(&self, phase: Phase) -> Option<&PhaseTiming> {
        self.phases.iter().rev().find(|p| p.phase == phase)
    }
}

/// Exchange time of a send: the sum of every attempt's duration (redirect
/// hops, protocol fallback and retries included), or `None` when nothing was
/// attempted. Latency assertions, the runner's `exchange_ms` and load latency
/// all use this one definition.
pub fn exchange_duration_us(attempts: &[AttemptObservation]) -> Option<u64> {
    if attempts.is_empty() { None } else { Some(attempts.iter().map(|a| a.duration_us).sum()) }
}

/// Header entry (order and duplicates preserved).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct HeaderEntry {
    pub name: String,
    pub value: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum BodyCompleteness {
    /// Framing completed normally (content-length satisfied, final chunk, END_STREAM).
    Complete,
    /// The stream ended abnormally before framing completed.
    Incomplete,
    /// The user or a deadline canceled reading.
    Canceled,
    /// Reading stopped at the local `max_response_bytes` ceiling.
    StoppedAtLocalLimit,
    /// Reading stopped on purpose once the body held what the request needed (an MCP event stream, after its JSON-RPC response).
    StoppedAfterAnswer,
    /// No body by protocol (HEAD, 204, 304, 1xx).
    NoBody,
}

impl BodyCompleteness {
    /// Whether what was read is the whole answer: the body's framing completed,
    /// there is no body by protocol, or reading stopped once the body held the
    /// answer the request needed.
    pub fn holds_the_answer(self) -> bool {
        matches!(self, BodyCompleteness::Complete | BodyCompleteness::NoBody | BodyCompleteness::StoppedAfterAnswer)
    }
}

/// Outcome of removing the response's content-coding for display,
/// assertions and extraction. Independent of the body completeness, which
/// describes the raw bytes on the wire.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum ContentDecoding {
    /// The whole body was decoded.
    Complete,
    /// Decoding stopped at the local `max_decoded_bytes` ceiling; the decoded body is only a prefix.
    TruncatedAtLimit,
    /// The content-coding is not supported; the body stays encoded.
    Unsupported,
    /// The encoded bytes could not be decoded; the body stays encoded.
    Failed,
}

impl ContentDecoding {
    /// True when the decoded body is the complete content.
    pub fn is_complete(self) -> bool {
        self == ContentDecoding::Complete
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct BodyCapture {
    pub completeness: BodyCompleteness,
    /// Body bytes received from the wire (after transfer decoding, before content decoding).
    pub wire_bytes: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub declared_length: Option<u64>,
    /// Bytes retained for display/history.
    pub captured_bytes: u64,
    /// True when more bytes were received than retained (display cap only —
    /// NOT a wire failure).
    pub display_truncated: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub content_type: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub content_encoding: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub decoded_bytes: Option<u64>,
    /// Outcome of content decoding. Absent when the body has no content-coding
    /// or automatic decompression is off.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub decoding: Option<ContentDecoding>,
    /// Why content decoding did not complete.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub decoding_detail: Option<String>,
    /// Content-addressed id of the stored raw (captured) bytes.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub blob_sha256: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct ResponseRecord {
    pub status: u16,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
    pub http_version: String,
    pub headers: Vec<HeaderEntry>,
    pub trailers: Vec<HeaderEntry>,
    pub trailers_received: bool,
    pub body: BodyCapture,
}

impl ResponseRecord {
    /// All values of a header (case-insensitive), in order.
    pub fn header_values<'a>(&'a self, name: &str) -> Vec<&'a str> {
        self.headers.iter().filter(|h| h.name.eq_ignore_ascii_case(name)).map(|h| h.value.as_str()).collect()
    }

    pub fn trailer_values<'a>(&'a self, name: &str) -> Vec<&'a str> {
        self.trailers.iter().filter(|h| h.name.eq_ignore_ascii_case(name)).map(|h| h.value.as_str()).collect()
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum Direction {
    Sent,
    Received,
}

/// One message/event/datagram in a session transcript (bounded preview).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct StreamMessage {
    pub direction: Direction,
    pub offset_us: u64,
    /// `text`, `binary`, `ping`, `pong`, `close`, `event`, `grpc_message`, `datagram`, `bytes`.
    pub kind: String,
    pub size: u64,
    /// UTF-8 preview or hex (bounded).
    pub preview: String,
    pub preview_is_hex: bool,
    pub preview_truncated: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub event_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub event_type: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema, Default)]
pub struct StreamTranscript {
    pub messages: Vec<StreamMessage>,
    /// Messages dropped from the transcript because of the retention bound.
    pub dropped_messages: u64,
    pub sent_count: u64,
    pub received_count: u64,
    pub sent_bytes: u64,
    pub received_bytes: u64,
}

/// Summary of the prepared request as it was actually sent (redacted).
///
/// `method`, `url`, `headers`, the body fields, `content_type` and
/// `auth_label` describe the original request as prepared; each attempt
/// records what it sent to its own target. `tls_profile`, `proxy` and
/// `tls_verification_enabled` describe the connection that produced the
/// final response (the last redirect hop when redirects were followed).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct PreparedSummary {
    pub protocol: Protocol,
    pub method: String,
    pub url: String,
    pub headers: Vec<HeaderEntry>,
    pub body_bytes: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub body_sha256: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub content_type: Option<String>,
    /// `api_key(header X-API-Key)`, `mtls(CN=...)`, etc. Never a credential value; a
    /// username or key name taken from a secret is redacted.
    pub auth_label: String,
    /// TLS profile of the connection that produced the final response (the last redirect
    /// hop when redirects were followed).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tls_profile: Option<String>,
    /// Proxy route of the connection that produced the final response (the last redirect
    /// hop when redirects were followed).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub proxy: Option<String>,
    /// Whether TLS verification was on for the connection that produced the
    /// final response (the last redirect hop when redirects were followed).
    /// `true` when that connection was plain HTTP: verification was not
    /// turned off, there was no TLS to verify.
    pub tls_verification_enabled: bool,
    pub settings: EffectiveSettings,
    /// Headers Anvil added or inferred, and why.
    pub inferred: Vec<String>,
    /// Secrets omitted from this summary (labels only).
    pub omitted_secrets: Vec<String>,
    /// SPIFFE Workload API calls and the SVIDs used (public data only).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub workload_api: Option<crate::workload::WorkloadApiEvidence>,
}

/// Complete record of one execution (possibly several attempts).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct ExecutionRecord {
    pub id: Id,
    pub schema_version: u32,
    pub adapter_version: String,
    pub catalog_version: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub compatibility_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub workspace_id: Option<Id>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub request_id: Option<Id>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub revision_id: Option<Id>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub environment_id: Option<Id>,
    pub started_at: Timestamp,
    pub finished_at: Timestamp,
    pub prepared: PreparedSummary,
    pub attempts: Vec<AttemptObservation>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub response: Option<ResponseRecord>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub stream: Option<StreamTranscript>,
    pub outcome: ExecutionOutcome,
    pub assertion_results: Vec<AssertionResult>,
    /// Extracted variable names (values are run-local and not persisted here).
    pub extracted: Vec<String>,
    pub findings: Vec<DiagnosticFinding>,
}

/// The finding of a request that stopped at an interactive login step
/// (AUTH-017): the API it names was not reached.
pub const LOGIN_STOP_FINDING: &str = "auth.browser_session_required";

impl ExecutionRecord {
    /// The exchange completed, but the request never reached the API it
    /// names: Anvil did not follow a redirect (a `redirect_not_followed`
    /// warning), or the chain stopped at an interactive login. The
    /// application outcome is then `not_evaluated`, and neither a runner step
    /// nor a load unit counts it as a success (#713).
    pub fn api_not_reached(&self) -> bool {
        self.outcome.application == ApplicationState::NotEvaluated
            && (self.outcome.warnings.iter().any(|w| w.code == crate::outcome::WarningCode::RedirectNotFollowed)
                || self.findings.iter().any(|f| f.code == LOGIN_STOP_FINDING))
    }
}

/// The fields of an [`ExecutionRecord`] a history listing shows, decoded from
/// the stored record without building the rest of it: serde skips the fields
/// this does not name (attempts, headers, stream transcript, findings, ...).
/// Each field keeps the name and requiredness it has in [`ExecutionRecord`].
/// Only these fields are checked: a stored record that has them decodes as
/// this even when another of its fields would fail [`ExecutionRecord`].
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct ExecutionListing {
    #[serde(default)]
    pub request_id: Option<Id>,
    pub started_at: Timestamp,
    pub prepared: ListedPrepared,
    #[serde(default)]
    pub response: Option<ListedResponse>,
    pub outcome: ListedOutcome,
}

/// [`PreparedSummary::method`] and [`PreparedSummary::url`].
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct ListedPrepared {
    pub method: String,
    pub url: String,
}

/// [`ResponseRecord::status`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
pub struct ListedResponse {
    pub status: u16,
}

/// [`ExecutionOutcome::transport`], [`ExecutionOutcome::application`] and
/// [`ExecutionOutcome::summary`].
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct ListedOutcome {
    pub transport: TransportState,
    pub application: ApplicationState,
    pub summary: String,
}
