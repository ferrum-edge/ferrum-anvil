use crate::execution::{BodyCompleteness, DispatchState};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

/// Transport completion, independent of HTTP/RPC status.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum TransportState {
    /// The exchange completed at the transport level (full response framing).
    Completed,
    /// The exchange failed before a response was received.
    Failed,
    Canceled,
    /// A response started but did not complete (headers then truncated body,
    /// missing gRPC terminal status, abnormal stream end).
    Incomplete,
    Unknown,
}

/// Application-level result: HTTP status class, gRPC status, SOAP fault,
/// GraphQL errors. Evaluated only when a response exists.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum ApplicationState {
    Success,
    Failure,
    NotEvaluated,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum AssertionState {
    Pass,
    Fail,
    NotRun,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum WarningCode {
    DegradedRouting,
    InsecureTls,
    PartialVisibility,
    DisplayTruncated,
    LintBypassed,
    UnverifiedFerrumMarker,
    CredentialsStrippedOnRedirect,
    ProtocolFallback,
    ReusedConnection,
    ClockSkewSuspected,
    ResponseIsUntrustedContent,
    // The response is a redirect Anvil did not follow (a body holding a
    // secret would go to another origin, the hop's route, TLS settings or
    // request could not be prepared, the redirect limit was reached, or the
    // `Location` is not an http(s) URL): nothing was sent to its target.
    RedirectNotFollowed,
}

/// How a [`WarningCode::RedirectNotFollowed`] warning begins; the cause of
/// the refusal follows it.
pub const REDIRECT_NOT_FOLLOWED: &str = "The redirect was not followed: ";

/// Why Anvil refused to follow a redirect.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RedirectRefusal {
    /// The hop would resend a body holding a secret to another origin.
    SecretBody,
    /// The hop's proxy route could not be prepared.
    ProxyRoute,
    /// The hop's TLS settings could not be prepared.
    TlsSettings,
    /// The request's redirect limit was reached: the chain was cut short
    /// (a redirect loop, or a chain longer than the limit).
    LimitReached,
    /// The `Location` is not an http or https URL Anvil can follow.
    UnfollowableTarget,
    /// The hop's request (its auth or headers) could not be prepared.
    HopNotPrepared,
}

impl RedirectRefusal {
    const SECRET_BODY_TAIL: &str = " redirect would resend a body holding a secret to another origin";

    /// The cause in fixed words: no response data and no preparation error.
    pub fn cause(self) -> &'static str {
        match self {
            Self::SecretBody => "a redirect would resend a body holding a secret to another origin",
            Self::ProxyRoute => "its proxy route could not be prepared",
            Self::TlsSettings => "its TLS settings could not be prepared",
            Self::LimitReached => "the request's redirect limit was reached",
            Self::UnfollowableTarget => "its Location is not an http or https URL Anvil can follow",
            Self::HopNotPrepared => "the request to its target could not be prepared",
        }
    }

    /// The cause as a warning states it: the redirect's status for
    /// [`Self::SecretBody`], the cause alone for [`Self::LimitReached`] and
    /// [`Self::UnfollowableTarget`], the preparation error otherwise.
    pub fn why(self, status: u16, error: &str) -> String {
        match self {
            Self::SecretBody => format!("a {status}{}", Self::SECRET_BODY_TAIL),
            Self::LimitReached | Self::UnfollowableTarget => self.cause().to_string(),
            Self::ProxyRoute | Self::TlsSettings | Self::HopNotPrepared => format!("{}: {error}", self.cause()),
        }
    }

    /// The [`WarningCode::RedirectNotFollowed`] warning, in fixed words: the
    /// cause and the redirect's status, never the redirect's target or a
    /// preparation error (they are response or local text, which may hold
    /// a value no redaction knows), so redaction has nothing to remove.
    pub fn warning(self, status: Option<u16>) -> String {
        let cause = match (self, status) {
            (Self::SecretBody, Some(s)) => self.why(s, ""),
            _ => self.cause().to_string(),
        };
        let redirect = status.map(|s| format!("{s} redirect")).unwrap_or_else(|| "redirect".into());
        if self == Self::LimitReached {
            // Earlier redirects of the chain were followed: only the last
            // one's target received nothing.
            return format!(
                "{REDIRECT_NOT_FOLLOWED}{cause}. Nothing was sent to the target of the last redirect, so the API the chain leads to was not reached; the response is the {redirect} itself."
            );
        }
        format!(
            "{REDIRECT_NOT_FOLLOWED}{cause}. Nothing was sent to the redirect target, so the API it points to was not called; the response is the {redirect} itself."
        )
    }

    /// The refusal a [`WarningCode::RedirectNotFollowed`] message names, if
    /// it starts as [`Self::warning`] or [`Self::why`] words it.
    pub fn named_in(message: &str) -> Option<Self> {
        let rest = message.strip_prefix(REDIRECT_NOT_FOLLOWED)?;
        for r in [Self::ProxyRoute, Self::TlsSettings, Self::LimitReached, Self::UnfollowableTarget, Self::HopNotPrepared] {
            if rest.strip_prefix(r.cause()).is_some_and(|t| t.starts_with(':') || t.starts_with('.')) {
                return Some(r);
            }
        }
        if rest.starts_with(Self::SecretBody.cause()) {
            return Some(Self::SecretBody);
        }
        let status = rest.strip_prefix("a ")?;
        let digits = status.len() - status.trim_start_matches(|c: char| c.is_ascii_digit()).len();
        (digits > 0 && status[digits..].starts_with(Self::SECRET_BODY_TAIL)).then_some(Self::SecretBody)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct OutcomeWarning {
    pub code: WarningCode,
    pub message: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum GrpcStatusSource {
    /// Status delivered in HTTP trailers.
    Trailers,
    /// Status delivered in response headers (trailers-only response).
    TrailersOnly,
    /// gRPC-Web: status delivered in the trailer frame (flag `0x80`) at the
    /// end of the response body.
    TrailerFrame,
    /// No terminal status was received — the RPC result is unknown.
    Missing,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum ClosedBy {
    Peer,
    Client,
    /// Connection ended without a closing handshake (e.g. WebSocket 1006).
    Abnormal,
    Timeout,
    NotClosed,
}

/// Typed protocol-level result.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(tag = "protocol", rename_all = "snake_case")]
pub enum ProtocolStatus {
    None,
    Http {
        status: u16,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        reason: Option<String>,
    },
    Grpc {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        http_status: Option<u16>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        grpc_status: Option<i32>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        grpc_message: Option<String>,
        source: GrpcStatusSource,
    },
    #[serde(rename = "websocket")]
    WebSocket {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        handshake_status: Option<u16>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        close_code: Option<u16>,
        #[serde(default, skip_serializing_if = "String::is_empty")]
        close_reason: String,
        closed_by: ClosedBy,
        /// Extension negotiation and compression, when an extension was
        /// offered or answered, or a frame claimed one.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        extensions: Option<WsExtensions>,
    },
    Sse {
        http_status: u16,
        events: u64,
        closed_by: ClosedBy,
    },
    Tcp {
        bytes_sent: u64,
        bytes_received: u64,
        half_closed: bool,
        closed_by: ClosedBy,
    },
    Udp {
        datagrams_sent: u64,
        datagrams_received: u64,
        window_ms: u64,
        /// Present when the datagrams went through an RFC 9298 CONNECT-UDP
        /// (MASQUE) proxy.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        masque: Option<MasqueTunnel>,
    },
}

/// How HTTP Datagrams travelled through a CONNECT-UDP tunnel.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum MasqueEncoding {
    /// QUIC DATAGRAM frames (quarter stream ID + context ID 0).
    QuicDatagram,
    /// RFC 9297 DATAGRAM capsules on the CONNECT stream.
    Capsule,
}

/// Evidence about an RFC 9298 CONNECT-UDP tunnel through an HTTP/3 proxy.
/// Counts cover only what Anvil sent and received; delivery to the target
/// is never inferred.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct MasqueTunnel {
    /// `host:port` of the proxy.
    pub proxy: String,
    /// `host:port` the tunnel was requested for.
    pub target: String,
    /// Whether the proxy's HTTP/3 SETTINGS enabled extended CONNECT
    /// (`None`: no SETTINGS were received).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub extended_connect: Option<bool>,
    /// Whether HTTP/3 datagrams were available: the proxy's SETTINGS enabled
    /// `SETTINGS_H3_DATAGRAM` and QUIC negotiated DATAGRAM frames.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub h3_datagrams: Option<bool>,
    /// The proxy's HTTP status for the CONNECT-UDP request (`None`: no answer).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub connect_status: Option<u16>,
    /// The encoding chosen for sending (`None`: the tunnel never opened).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub encoding: Option<MasqueEncoding>,
    pub sent_quic_datagrams: u64,
    pub sent_capsules: u64,
    pub received_quic_datagrams: u64,
    pub received_capsules: u64,
    /// HTTP Datagrams with an unregistered context ID and capsules of
    /// unknown type, dropped as RFC 9298 §4 / RFC 9297 §3.1 require.
    #[serde(default)]
    pub dropped: u64,
    /// How the CONNECT stream (the tunnel) ended.
    pub closed_by: ClosedBy,
}

/// WebSocket extension negotiation (RFC 6455 §9) and RFC 7692
/// `permessage-deflate` evidence for one session.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct WsExtensions {
    /// The `Sec-WebSocket-Extensions` offer Anvil sent (absent: none).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub offered: Option<String>,
    /// The server's `Sec-WebSocket-Extensions` answer, verbatim and bounded
    /// (absent: the answer named no extension).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub answered: Option<String>,
    pub negotiation: WsNegotiation,
    /// Why the answer was refused (`negotiation = rejected`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub problem: Option<String>,
    /// The agreed parameters (`negotiation = negotiated`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub deflate: Option<WsDeflateParams>,
    /// Data messages of the session, before and after compression (absent
    /// when the session never opened).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub traffic: Option<WsCompressionTraffic>,
    /// A received frame broke the compression that was (or was not)
    /// negotiated, and Anvil ended the session.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub violation: Option<WsCompressionViolation>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum WsNegotiation {
    /// Nothing was offered and nothing was answered.
    NotOffered,
    /// Offered, but the answer named no extension: the session is uncompressed.
    NotNegotiated,
    /// `permessage-deflate` is in use.
    Negotiated,
    /// The answer did not fit the offer, or named an extension that was not
    /// offered; Anvil failed the handshake (RFC 6455 §4.1, RFC 7692 §7).
    Rejected,
}

/// Agreed `permessage-deflate` parameters (RFC 7692 §7.1).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct WsDeflateParams {
    pub server_no_context_takeover: bool,
    pub client_no_context_takeover: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub server_max_window_bits: Option<u8>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub client_max_window_bits: Option<u8>,
    /// Anvil compressed the messages it sent. False when the agreed client
    /// window is 2^8 bytes, which Anvil's DEFLATE cannot produce: it then
    /// sends uncompressed messages, which RFC 7692 §6 allows.
    pub client_compresses: bool,
}

/// Per-direction data-message totals of a WebSocket session.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct WsCompressionTraffic {
    pub sent: WsDirectionTotals,
    pub received: WsDirectionTotals,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema, Default)]
pub struct WsDirectionTotals {
    /// Text and binary messages whose first frame crossed the wire.
    pub messages: u64,
    /// Of those, messages with RSV1 set (compressed).
    pub compressed_messages: u64,
    /// Payload bytes of the complete messages, uncompressed (the sizes in
    /// the transcript).
    pub payload_bytes: u64,
    /// Data-frame payload bytes on the wire, as sent or received
    /// (compressed where RSV1 was set).
    pub wire_bytes: u64,
}

/// Why a received frame ended a session (all are the peer's frames).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum WsViolationKind {
    /// A data message arrived with RSV1 set although no compression was
    /// negotiated (RFC 6455 §5.2).
    CompressedWithoutNegotiation,
    /// A compressed message could not be decompressed (RFC 7692 §7.2.2).
    Undecodable,
    /// A compressed message grew past Anvil's local message limit while it
    /// was decompressed.
    TooLargeAfterDecompression,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct WsCompressionViolation {
    pub kind: WsViolationKind,
    /// Compressed bytes of the offending message received when it failed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub compressed_bytes: Option<u64>,
    /// Anvil's local message limit, in decompressed bytes.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub limit_bytes: Option<u64>,
    /// The decompressor's description of the problem.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub detail: Option<String>,
}

/// The composite outcome. Transport completion, application status and
/// assertion results are deliberately separate dimensions.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct ExecutionOutcome {
    pub transport: TransportState,
    pub application: ApplicationState,
    pub assertions: AssertionState,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub completeness: Option<BodyCompleteness>,
    pub protocol_status: ProtocolStatus,
    /// Summary across all attempts: whether the whole request may have been processed.
    pub dispatch: DispatchState,
    pub warnings: Vec<OutcomeWarning>,
    /// One-line human summary (derived; not authoritative).
    pub summary: String,
    /// Why the response is a redirect Anvil refused to follow, as a type:
    /// in memory only (never stored or exported), so a step that discards
    /// its response data can still name the cause in fixed words.
    #[serde(skip)]
    pub redirect_refusal: Option<RedirectRefusal>,
}

#[cfg(test)]
mod redirect_refusal_tests {
    use super::*;

    #[test]
    fn a_warning_names_its_refusal() {
        let all = [
            RedirectRefusal::SecretBody,
            RedirectRefusal::ProxyRoute,
            RedirectRefusal::TlsSettings,
            RedirectRefusal::LimitReached,
            RedirectRefusal::UnfollowableTarget,
            RedirectRefusal::HopNotPrepared,
        ];
        for r in all {
            let message =
                format!("{REDIRECT_NOT_FOLLOWED}{}. Nothing was sent", r.why(307, "a proxy said: its TLS settings could not be prepared"));
            assert_eq!(RedirectRefusal::named_in(&message), Some(r), "{message}");
        }
        for r in all {
            for status in [Some(307), None] {
                assert_eq!(RedirectRefusal::named_in(&r.warning(status)), Some(r), "{}", r.warning(status));
            }
        }
        assert_eq!(
            RedirectRefusal::TlsSettings.warning(Some(308)),
            "The redirect was not followed: its TLS settings could not be prepared. Nothing was sent to the redirect target, so the API it points to was not called; the response is the 308 redirect itself."
        );
        // A chain cut short by the limit: earlier redirects were followed.
        assert_eq!(
            RedirectRefusal::LimitReached.warning(Some(302)),
            "The redirect was not followed: the request's redirect limit was reached. Nothing was sent to the target of the last redirect, so the API the chain leads to was not reached; the response is the 302 redirect itself."
        );
        assert_eq!(RedirectRefusal::UnfollowableTarget.why(302, "ignored"), RedirectRefusal::UnfollowableTarget.cause());
        assert_eq!(RedirectRefusal::named_in("The redirect was not followed. Nothing was sent"), None);
        assert_eq!(RedirectRefusal::named_in(&format!("{REDIRECT_NOT_FOLLOWED}a redirect would resend")), None);
        assert_eq!(RedirectRefusal::named_in(&format!("{REDIRECT_NOT_FOLLOWED}its proxy route could not be prepared yet")), None);
    }
}
