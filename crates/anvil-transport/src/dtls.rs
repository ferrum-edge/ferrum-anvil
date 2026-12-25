//! DTLS datagram exchanges (RFC 6347 / RFC 9147) with `dimpl`.
//!
//! This is a dedicated DTLS implementation choice, not the TLS adapter:
//! * dimpl (AWS-LC provider) supports DTLS 1.2 and 1.3 with ECDSA
//!   P-256/P-384 certificates only (no RSA), signing with each key's native
//!   hash (P-256/SHA-256, P-384/SHA-384). The client offers both versions
//!   (hybrid ClientHello) and records the negotiated one.
//! * dimpl verifies handshake signatures but performs **no PKI validation**.
//!   Anvil validates the peer's leaf certificate itself with the same
//!   webpki verifier (trust anchors, validity, name) that the TLS profile
//!   builds for TLS, before releasing the next flight; a failure aborts the
//!   handshake and is recorded as typed verification evidence. dimpl surfaces
//!   only the peer's leaf, so a chain that needs an intermediate validates
//!   only when that intermediate is itself a configured trust anchor.
//! * dimpl sends a single client certificate (no chain) and always needs a
//!   key pair; when no client identity is configured and the server asks for
//!   one, an ephemeral self-signed certificate
//!   (`CN=anvil-ephemeral-dtls-client`) is what gets presented, and the
//!   evidence says so.
//! * Retransmission timers are driven from dimpl's `Timeout` outputs; the
//!   handshake deadline is the TLS handshake timeout class.
//! * Before the server's first flight, a record that cannot answer the
//!   ClientHello (a DTLS 1.0/1.2 record of a nonzero epoch or an encrypted
//!   DTLS 1.3 record, left over from an earlier association on the same
//!   address) is discarded and noted rather than taken as the server's answer.
//! * For DTLS 1.2, whether the server sent a CertificateRequest is observed
//!   from its plaintext flight. For DTLS 1.3 that message is encrypted, so it
//!   is recorded as not observed.
//! * The handshake and session run over a [`DatagramChannel`]: a UDP socket
//!   connected to the destination (optionally with a PROXY v2 envelope on
//!   every datagram), an RFC 9298 CONNECT-UDP tunnel through an HTTP/3
//!   MASQUE proxy, where every DTLS record is one HTTP Datagram, or a Ferrum
//!   Mesh HBONE datagram tunnel, where every DTLS record is one
//!   `[u16 length][payload]` record. Through a tunnel, the proxy or endpoint
//!   leg is the connection's `tunnel` evidence and the DTLS evidence stays
//!   the connection's `tls`. A MASQUE tunnel that never opens leaves the
//!   attempt as the proxy's CONNECT; an HBONE tunnel that never opens is
//!   recorded exactly as for UDP through HBONE (the attempt addresses the
//!   destination, the outer leg failed). Either way no DTLS is attempted.

use crate::certs::summarize;
use crate::datagram::{DatagramChannel, Discarded, Inbound, Sent, SocketChannel};
use crate::dns::DnsConfig;
use crate::errors::classify_rustls;
use crate::http::{AttemptOutput, sleep_until_opt};
use crate::recorder::{EventCtx, Recorder};
use crate::session::*;
use crate::tls::PreparedTls;
use anvil_domain::events::{ExecutionEvent, SessionCommand};
use anvil_domain::execution::*;
use anvil_domain::outcome::{ClosedBy, ProtocolStatus};
use anvil_domain::settings::Timeouts;
use bytes::Bytes;
use dimpl::{Config, Dtls, DtlsCertificate, Output, ProtocolVersion, SecurityError, UnexpectedMessageError};
use rustls_pki_types::{CertificateDer, PrivateKeyDer, UnixTime};
use std::collections::HashSet;
use std::mem::{Discriminant, discriminant};
use std::sync::{Arc, OnceLock};
use std::time::{Duration, Instant};
use tokio_util::sync::CancellationToken;
use zeroize::Zeroizing;

/// Client identity in the form dimpl needs (leaf DER + PKCS#8/SEC1 key DER).
#[derive(Clone)]
pub struct DtlsIdentity {
    pub cert_der: Vec<u8>,
    pub key_der: Zeroizing<Vec<u8>>,
    pub summary: CertificateSummary,
    /// Certificates beyond the leaf that dimpl cannot send.
    pub unsent_chain: usize,
}

impl std::fmt::Debug for DtlsIdentity {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DtlsIdentity").field("subject", &self.summary.subject).field("key", &"‹redacted›").finish()
    }
}

fn local(kind: FailureKind, msg: impl Into<String>, field: &str) -> TransportFailure {
    TransportFailure::new(Phase::Prepare, kind, msg).with_field(field)
}

/// Convert a PEM client identity for DTLS. Only ECDSA P-256/P-384 keys are
/// usable with dimpl's AWS-LC provider; anything else fails locally.
pub fn identity_from_pem(cert_chain_pem: &str, key_pem: &str) -> Result<DtlsIdentity, TransportFailure> {
    use rustls_pki_types::pem::PemObject;
    let certs: Vec<CertificateDer<'static>> =
        CertificateDer::pem_slice_iter(cert_chain_pem.as_bytes()).collect::<Result<_, _>>().map_err(|e| {
            local(FailureKind::ClientIdentityInvalid, format!("certificate PEM could not be parsed: {e}"), "tls.client_identity")
        })?;
    let Some(leaf) = certs.first() else {
        return Err(local(FailureKind::ClientIdentityInvalid, "no CERTIFICATE blocks found in PEM", "tls.client_identity"));
    };
    let key = match PrivateKeyDer::from_pem_slice(key_pem.as_bytes()) {
        Ok(PrivateKeyDer::Pkcs8(k)) => k.secret_pkcs8_der().to_vec(),
        Ok(PrivateKeyDer::Sec1(k)) => k.secret_sec1_der().to_vec(),
        Ok(_) => {
            return Err(local(
                FailureKind::ClientIdentityInvalid,
                "RSA client keys cannot be used for DTLS: the DTLS implementation (dimpl) supports ECDSA P-256/P-384 keys only",
                "tls.client_identity.private_key",
            ));
        }
        _ => return Err(local(FailureKind::ClientIdentityInvalid, "no private key found in PEM", "tls.client_identity.private_key")),
    };
    dimpl::crypto::aws_lc_rs::default_provider().key_provider.load_private_key(&key).map_err(|e| {
        local(
            FailureKind::ClientIdentityInvalid,
            format!("the client key cannot be used for DTLS (ECDSA P-256/P-384 only): {e}"),
            "tls.client_identity.private_key",
        )
    })?;
    Ok(DtlsIdentity {
        cert_der: leaf.as_ref().to_vec(),
        key_der: Zeroizing::new(key),
        summary: summarize(leaf),
        unsent_chain: certs.len() - 1,
    })
}

/// Process-wide ephemeral self-signed identity (dimpl always needs one).
fn ephemeral_identity() -> Result<DtlsIdentity, String> {
    static E: OnceLock<Result<DtlsIdentity, String>> = OnceLock::new();
    E.get_or_init(|| {
        // Retain the existing curve for interoperability with DTLS peers
        // that accept a P-256 client certificate but not P-384.
        let key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).map_err(|e| e.to_string())?;
        let mut params = rcgen::CertificateParams::new(Vec::<String>::new()).map_err(|e| e.to_string())?;
        let mut dn = rcgen::DistinguishedName::new();
        dn.push(rcgen::DnType::CommonName, "anvil-ephemeral-dtls-client");
        params.distinguished_name = dn;
        let cert = params.self_signed(&key).map_err(|e| e.to_string())?;
        let der = cert.der().to_vec();
        Ok(DtlsIdentity {
            summary: summarize(&CertificateDer::from(der.clone())),
            cert_der: der,
            key_der: Zeroizing::new(key.serialize_der()),
            unsent_chain: 0,
        })
    })
    .clone()
}

#[derive(Clone)]
pub struct DtlsPlan {
    pub host: String,
    pub port: u16,
    pub dns: DnsConfig,
    pub timeouts: Timeouts,
    /// Trust/verification settings from the TLS profile.
    pub tls: Arc<PreparedTls>,
    pub identity: Option<DtlsIdentity>,
    pub datagrams: Vec<Bytes>,
    pub response_window_ms: u64,
    pub max_datagrams: u32,
    pub display_url: String,
    pub transcript: TranscriptLimits,
    pub redact: Option<RedactFn>,
    /// PROXY v2 `DGRAM` envelope prepended to every UDP datagram, outside the
    /// DTLS records (handshake flights included). Direct sockets only.
    pub envelope: Option<crate::proxy_protocol::EnvelopePlan>,
    /// Run the session inside an RFC 9298 CONNECT-UDP tunnel through this
    /// MASQUE proxy instead of over a direct UDP socket (`host`/`port` are
    /// then the tunnel's target, and `dns` is not used).
    pub masque: Option<crate::masque::MasqueTunnelPlan>,
    /// Run the session inside a Ferrum Mesh HBONE datagram tunnel through
    /// this endpoint (whose `connect_headers` carry the `udp` marker):
    /// `host`/`port` are then the `CONNECT` authority, and `dns` resolves the
    /// endpoint.
    pub hbone: Option<crate::connector::ProxyPlan>,
}

/// dimpl's default record size limit (its MTU).
const DEFAULT_MTU: usize = 1150;
/// The smallest MTU dimpl accepts.
const MIN_MTU: usize = 64;

async fn next_cmd(rx: &mut Option<CommandRx>) -> Option<SessionCommand> {
    match rx {
        Some(r) => r.recv().await,
        None => std::future::pending().await,
    }
}

enum Out {
    Packet(Vec<u8>),
    PeerCert(Vec<u8>),
    Connected,
    App(Vec<u8>),
    Close,
}

/// Every datagram path hands dimpl at most this many bytes per datagram (a
/// UDP payload, an HBONE `u16`-length record, a QUIC DATAGRAM frame).
const MAX_DATAGRAM_BYTES: usize = 65_535;

/// The first size of the poll buffer: any record a datagram can carry. A
/// larger pending output (a peer certificate sent in many fragments) grows it
/// ([`drain`]).
const POLL_BYTES: usize = MAX_DATAGRAM_BYTES;

/// dimpl's configuration for Anvil's client.
fn client_config(hs_ms: u64, max_datagram: Option<usize>) -> Result<Config, dimpl::Error> {
    let mut builder = Config::builder()
        .with_crypto_provider(dimpl::crypto::aws_lc_rs::default_provider())
        // Anvil does no DTLS-SRTP. Servers without it may refuse a ClientHello
        // that offers `use_srtp` (#774), so none is offered.
        .srtp_profiles(&[])
        .handshake_timeout(Duration::from_millis(hs_ms + 2_000))
        .flight_retries(8);
    // Size records to the path when it carries less than dimpl's default MTU
    // (a QUIC DATAGRAM frame inside a CONNECT-UDP tunnel).
    if let Some(max) = max_datagram.filter(|m| (MIN_MTU..DEFAULT_MTU).contains(m)) {
        builder = builder.mtu(max);
    }
    builder.build()
}

fn drain(dtls: &mut Dtls, buf: &mut Vec<u8>, next_timeout: &mut Option<Instant>) -> Vec<Out> {
    let mut outs = Vec::new();
    for _ in 0..4096 {
        match dtls.poll_output(&mut buf[..]) {
            Output::Packet(p) => outs.push(Out::Packet(p.to_vec())),
            // dimpl keeps the pending output (a received record, a packet to
            // send or the peer's certificate) until a buffer of `needed` bytes
            // is offered.
            Output::BufferTooSmall { needed } => buf.resize(needed.max(buf.len()), 0),
            Output::Timeout(t) => {
                *next_timeout = Some(t);
                break;
            }
            Output::Connected => outs.push(Out::Connected),
            Output::PeerCert(c) => outs.push(Out::PeerCert(c.to_vec())),
            Output::ApplicationData(d) => outs.push(Out::App(d.to_vec())),
            Output::CloseNotify => outs.push(Out::Close),
            _ => {}
        }
    }
    outs
}

/// Validate the peer leaf with the profile's verifier (host name, or the
/// SPIFFE X.509-SVID identity when the profile configures one). Returns the
/// verification evidence and the leaf's SPIFFE ID, if it carries one.
fn verify_leaf(prepared: &PreparedTls, host: &str, der: &[u8]) -> (TlsVerification, Option<String>) {
    let leaf = CertificateDer::from(der.to_vec());
    match crate::tls::server_name_for(host, prepared) {
        Err(_) => {
            let e = rustls::Error::General(format!("'{host}' is not a valid verification name"));
            let v = if prepared.verify {
                TlsVerification::Failed { problem: classify_rustls(&e, false).0, detail: e.to_string() }
            } else {
                TlsVerification::Bypassed { would_have_failed: None }
            };
            (v, crate::spiffe::peer_spiffe_id(der))
        }
        Ok(name) => {
            let mut verdict = crate::tls::verify_peer(&prepared.peer_check(), &name, &leaf, &[], UnixTime::now());
            if prepared.verifier.is_none() && !prepared.verify {
                verdict.problem = None;
            }
            (crate::tls::verification_of(prepared.verify, &verdict), verdict.peer_spiffe_id)
        }
    }
}

fn u24(b: &[u8]) -> usize {
    ((b[0] as usize) << 16) | ((b[1] as usize) << 8) | b[2] as usize
}

/// Whether a datagram carries a plaintext (epoch 0) CertificateRequest.
fn has_certificate_request(mut p: &[u8]) -> bool {
    while p.len() >= 13 {
        let content_type = p[0];
        let epoch = u16::from_be_bytes([p[3], p[4]]);
        let len = u16::from_be_bytes([p[11], p[12]]) as usize;
        if p.len() < 13 + len {
            break;
        }
        let frag = &p[13..13 + len];
        if content_type == 22 && epoch == 0 {
            let mut off = 0;
            while off + 12 <= frag.len() {
                let msg_type = frag[off];
                let frag_offset = u24(&frag[off + 6..off + 9]);
                let frag_len = u24(&frag[off + 9..off + 12]);
                if msg_type == 13 && frag_offset == 0 {
                    return true;
                }
                off += 12 + frag_len;
            }
        }
        p = &p[13 + len..];
    }
    false
}

fn alert_name(code: u8) -> String {
    match code {
        0 => "close_notify",
        10 => "unexpected_message",
        20 => "bad_record_mac",
        22 => "record_overflow",
        40 => "handshake_failure",
        42 => "bad_certificate",
        43 => "unsupported_certificate",
        44 => "certificate_revoked",
        45 => "certificate_expired",
        46 => "certificate_unknown",
        47 => "illegal_parameter",
        48 => "unknown_ca",
        49 => "access_denied",
        50 => "decode_error",
        51 => "decrypt_error",
        70 => "protocol_version",
        71 => "insufficient_security",
        80 => "internal_error",
        86 => "inappropriate_fallback",
        90 => "user_canceled",
        109 => "missing_extension",
        110 => "unsupported_extension",
        112 => "unrecognized_name",
        115 => "unknown_psk_identity",
        116 => "certificate_required",
        120 => "no_application_protocol",
        _ => return format!("alert_{code}"),
    }
    .to_string()
}

/// Typed classification of a dimpl error. Received fatal alerts carry their
/// numeric description directly; no cause is inferred from error wording.
fn classify_dimpl(e: &dimpl::Error, deadline_ms: u64) -> TransportFailure {
    match e {
        dimpl::Error::Timeout(what) => TransportFailure::new(
            Phase::DtlsHandshake,
            FailureKind::DtlsHandshakeTimeout,
            format!("the DTLS handshake did not complete ({what}); retransmissions were exhausted"),
        )
        .with_deadline(Some(deadline_ms)),
        dimpl::Error::SecurityError(SecurityError::FatalAlert { description }) => {
            let code = *description;
            let mut f = TransportFailure::new(Phase::DtlsHandshake, FailureKind::DtlsHandshakeFailed, "");
            let name = alert_name(code);
            f.message = format!(
                "the DTLS peer sent a fatal alert ({name}) during the handshake{}",
                if matches!(code, 42 | 43 | 44 | 45 | 46 | 48 | 49 | 116) {
                    " — this alert concerns certificates; the peer may have rejected the client identity or the negotiated parameters"
                } else {
                    ""
                }
            );
            f.tls_alert = Some(name);
            f
        }
        dimpl::Error::SecurityError(reason) => TransportFailure::new(
            Phase::DtlsHandshake,
            FailureKind::DtlsHandshakeFailed,
            format!("the DTLS handshake failed a security check: {reason}"),
        ),
        dimpl::Error::CertificateError(msg) => TransportFailure::new(
            Phase::DtlsHandshake,
            FailureKind::DtlsHandshakeFailed,
            format!("the DTLS certificate exchange failed: {msg}"),
        ),
        other => {
            TransportFailure::new(Phase::DtlsHandshake, FailureKind::DtlsHandshakeFailed, format!("the DTLS handshake failed: {other:?}"))
        }
    }
}

/// What a datagram's first record is, when it cannot answer the ClientHello.
/// A server's first handshake flight (HelloVerifyRequest, ServerHello,
/// HelloRetryRequest) is always an epoch-0 plaintext record, so a whole
/// DTLS 1.0/1.2 record of a nonzero epoch, or a DTLS 1.3 unified-header
/// (encrypted) record of at least the smallest valid size (two header bytes
/// and a 16-byte AEAD tag), belongs to another association.
fn foreign_record(d: &[u8]) -> Option<&'static str> {
    if d.len() >= 18 && d[0] & 0b1110_0000 == 0b0010_0000 {
        return Some("an encrypted DTLS 1.3 record");
    }
    let header = d.get(..13)?;
    let content_type = (20..=25).contains(&header[0]);
    let version = matches!(u16::from_be_bytes([header[1], header[2]]), 0xfeff | 0xfefd);
    let epoch = u16::from_be_bytes([header[3], header[4]]);
    let whole = 13 + u16::from_be_bytes([header[11], header[12]]) as usize <= d.len();
    (content_type && version && epoch != 0 && whole).then_some("a DTLS record of a nonzero epoch")
}

fn version_label(v: Option<ProtocolVersion>) -> Option<String> {
    match v? {
        ProtocolVersion::DTLS1_0 => Some("DTLSv1_0".into()),
        ProtocolVersion::DTLS1_2 => Some("DTLSv1_2".into()),
        ProtocolVersion::DTLS1_3 => Some("DTLSv1_3".into()),
        version => Some(format!("DTLS(0x{:04x})", version.as_u16())),
    }
}

/// Different notes about the sends of a datagram path that are kept; they say
/// how long the datagram was.
const MAX_SEND_NOTES: usize = 16;

/// Notes from the datagram path, each recorded once, and whether a send the
/// path had not taken was interrupted.
#[derive(Default)]
struct PathNotes {
    seen: HashSet<String>,
    /// The kinds of discarded input noted so far.
    discarded: HashSet<Discriminant<Discarded>>,
    /// The kinds of records from another association noted so far.
    foreign: HashSet<&'static str>,
    /// A flight, a datagram or the closing `close_notify` was still being
    /// handed to the path when cancellation or a deadline stopped it: it may
    /// have been partly written, so a tunnel is reset instead of finished.
    /// An exchange that ends while nothing is being sent (waiting for the
    /// peer, say) leaves it unset, and the tunnel is finished cleanly.
    send_interrupted: bool,
}

impl PathNotes {
    /// Note what the path said about a send, once per text.
    fn send(&mut self, facts: &mut SessionFacts, note: String) {
        if self.seen.len() > MAX_SEND_NOTES || self.seen.contains(&note) {
            return;
        }
        facts.notes.push(if self.seen.len() < MAX_SEND_NOTES {
            note.clone()
        } else {
            "further notes about sending datagrams are left out".into()
        });
        self.seen.insert(note);
    }

    /// Note a record of another association ([`foreign_record`]), once per
    /// kind.
    fn foreign(&mut self, facts: &mut SessionFacts, what: &'static str) {
        if self.foreign.insert(what) {
            facts.notes.push(format!(
                "{what} arrived before the server's first handshake flight; \
                 it cannot answer this ClientHello and was discarded"
            ));
        }
    }

    /// Note what the path discarded, once per kind: the peer chooses the
    /// numbers. The tunnel's facts count every item.
    fn discarded(&mut self, facts: &mut SessionFacts, what: Discarded) {
        if self.discarded.insert(discriminant(&what)) {
            facts.notes.push(format!("the datagram path dropped {what}; later items of this kind are only counted"));
        }
    }
}

/// Hand every packet dimpl produced to the path. `Err` means the path
/// itself failed; a datagram the path did not take is noted (DTLS
/// retransmits handshake flights, and application data is not reliable).
async fn send_all<C: DatagramChannel>(
    chan: &mut C,
    outs: &[Out],
    notes: &mut PathNotes,
    facts: &mut SessionFacts,
) -> Result<(), TransportFailure> {
    for o in outs {
        if let Out::Packet(p) = o {
            match chan.send(p).await? {
                Sent::Sent(None) => {}
                Sent::Sent(Some(n)) | Sent::NotSent(n) => notes.send(facts, n),
            }
        }
    }
    Ok(())
}

/// [`send_all`] raced against cancellation and `deadline`: a path that stops
/// taking datagrams (a tunnel withholding flow-control credit) must not hold
/// the handshake or the exchange past either. `on_deadline` is the failure
/// when the deadline passes first. The caller treats the path as ended, as
/// a datagram may have been partly handed to it, and an interrupted send is
/// noted ([`PathNotes::send_interrupted`]).
async fn send_bounded<C: DatagramChannel>(
    chan: &mut C,
    outs: &[Out],
    notes: &mut PathNotes,
    facts: &mut SessionFacts,
    cancel: &CancellationToken,
    deadline: Option<Instant>,
    on_deadline: impl FnOnce() -> TransportFailure,
) -> Result<(), TransportFailure> {
    let sent = guarded(send_all(chan, outs, notes, facts), cancel, deadline).await;
    if sent.is_err() {
        notes.send_interrupted = true;
    }
    match sent {
        Ok(r) => r,
        Err(Interrupted::Canceled) => {
            Err(TransportFailure::new(Phase::Session, FailureKind::Canceled, "canceled while the datagram path was not taking datagrams"))
        }
        Err(Interrupted::Deadline) => Err(on_deadline()),
    }
}

fn classify_handshake_send_failure(mut failure: TransportFailure) -> TransportFailure {
    failure.phase = Phase::DtlsHandshake;
    if failure.kind == FailureKind::RequestWriteFailed {
        failure.kind = FailureKind::DtlsHandshakeFailed;
    }
    failure
}

#[allow(clippy::too_many_arguments)]
async fn send_handshake_flight<C: DatagramChannel>(
    chan: &mut C,
    outs: &[Out],
    notes: &mut PathNotes,
    facts: &mut SessionFacts,
    cancel: &CancellationToken,
    deadline: Option<Instant>,
    on_deadline: impl FnOnce() -> TransportFailure,
) -> Result<(), TransportFailure> {
    send_bounded(chan, outs, notes, facts, cancel, deadline, on_deadline).await.map_err(classify_handshake_send_failure)
}

/// A tunnel a DTLS session runs through ([`crate::masque::MasqueChannel`] or
/// [`crate::hbone_udp::HboneChannel`]).
trait Tunnel: DatagramChannel {
    /// The tunnel's own evidence.
    type Facts;
    /// Record how the session ended the tunnel.
    fn mark_closed_by(&mut self, by: ClosedBy);
    /// End the tunnel: finished cleanly, or reset when `reset`. Returns its
    /// evidence and the bytes written and read while it was open.
    /// End the tunnel; teardown never runs past `deadline`.
    fn finish_tunnel(self, reset: bool, deadline: Option<Instant>) -> impl Future<Output = (Self::Facts, u64, u64)> + Send;
}

impl Tunnel for crate::masque::MasqueChannel {
    type Facts = anvil_domain::outcome::MasqueTunnel;

    fn mark_closed_by(&mut self, by: ClosedBy) {
        self.set_closed_by(by);
    }

    fn finish_tunnel(self, reset: bool, deadline: Option<Instant>) -> impl Future<Output = (Self::Facts, u64, u64)> + Send {
        self.close(reset, deadline)
    }
}

impl Tunnel for crate::hbone_udp::HboneChannel {
    type Facts = HboneDatagramChannel;

    fn mark_closed_by(&mut self, by: ClosedBy) {
        self.set_closed_by(by);
    }

    fn finish_tunnel(self, reset: bool, deadline: Option<Instant>) -> impl Future<Output = (Self::Facts, u64, u64)> + Send {
        self.close(reset, deadline)
    }
}

/// [`exchange`] inside a tunnel, then the tunnel's end. The tunnel is reset
/// only when a send it had not taken was interrupted, as that send may have
/// left a partial record (a capsule, or a `[u16 length][payload]` record) on
/// the stream. An exchange canceled or timed out while nothing was being
/// sent finishes the tunnel cleanly.
#[allow(clippy::too_many_arguments)]
async fn exchange_in<T: Tunnel>(
    plan: &DtlsPlan,
    mut chan: T,
    rec: &mut Recorder,
    obs: &mut AttemptObservation,
    facts: &mut SessionFacts,
    id: &Identity<'_>,
    session_notes: &[(&str, String)],
    events: &EventCtx,
    cancel: &CancellationToken,
    total_deadline: Option<Instant>,
    commands: Option<CommandRx>,
) -> (Option<Session>, T::Facts, u64, u64) {
    let (session, send_interrupted) =
        exchange(plan, &mut chan, rec, obs, facts, id, session_notes, events, cancel, total_deadline, commands).await;
    let failure_kind = obs.failure.as_ref().map(|f| f.kind);
    chan.mark_closed_by(if failure_kind == Some(FailureKind::TotalTimeout) { ClosedBy::Timeout } else { ClosedBy::Client });
    // Teardown never runs past the attempt's total deadline.
    let (tunnel, written, read) = chan.finish_tunnel(send_interrupted, total_deadline).await;
    (session, tunnel, written, read)
}

/// How long the closing `close_notify` may take to be handed to the path.
const CLOSE_NOTIFY_WRITE: Duration = Duration::from_millis(250);

pub async fn run(plan: &DtlsPlan, events: &EventCtx, cancel: &CancellationToken, commands: Option<CommandRx>) -> SessionOutput {
    let rec = Recorder::new(0, events.clone());
    events.emit(ExecutionEvent::AttemptStarted { execution_id: events.execution_id, attempt: 0 });
    let mut facts = SessionFacts::default();
    let (identity, ephemeral) = match &plan.identity {
        Some(i) => (i.clone(), false),
        None => match ephemeral_identity() {
            Ok(i) => (i, true),
            Err(e) => {
                let obs = new_attempt(0, AttemptReason::Initial, "DTLS", &plan.display_url);
                let f = TransportFailure::new(Phase::Prepare, FailureKind::Internal, format!("could not create the DTLS key pair: {e}"));
                return SessionOutput::single(
                    fail_attempt(rec, obs, f, DispatchState::NotDispatched, events),
                    None,
                    ProtocolStatus::None,
                    facts,
                );
            }
        },
    };
    if identity.unsent_chain > 0 {
        facts
            .notes
            .push(format!("DTLS sends only the client leaf certificate; {} chain certificate(s) were not sent", identity.unsent_chain));
    }
    let id = Identity { identity: &identity, ephemeral };
    match (&plan.masque, &plan.hbone) {
        (Some(m), _) => run_tunneled(plan, m, rec, facts, id, events, cancel, commands).await,
        (None, Some(p)) => run_hbone(plan, p, rec, facts, id, events, cancel, commands).await,
        (None, None) => run_direct(plan, rec, facts, id, events, cancel, commands).await,
    }
}

/// The attempt's one total deadline, measured from when the attempt started
/// (`rec.t0`, before identity preparation), so preparation time counts
/// against the budget. Interactive sessions have none.
fn attempt_deadline(rec: &Recorder, plan: &DtlsPlan, interactive: bool) -> Option<Instant> {
    if interactive { None } else { plan.timeouts.total_ms.map(|ms| rec.t0 + Duration::from_millis(ms)) }
}

struct Identity<'a> {
    identity: &'a DtlsIdentity,
    /// dimpl's ephemeral self-signed certificate (no identity configured).
    ephemeral: bool,
}

/// DTLS over a UDP socket connected to the destination (optionally with a
/// PROXY v2 envelope on every datagram).
async fn run_direct(
    plan: &DtlsPlan,
    mut rec: Recorder,
    mut facts: SessionFacts,
    id: Identity<'_>,
    events: &EventCtx,
    cancel: &CancellationToken,
    commands: Option<CommandRx>,
) -> SessionOutput {
    let mut obs = new_attempt(0, AttemptReason::Initial, "DTLS", &plan.display_url);
    let early = |rec: Recorder, obs: AttemptObservation, f: TransportFailure, facts: SessionFacts| {
        SessionOutput::single(fail_attempt(rec, obs, f, DispatchState::NotDispatched, events), None, ProtocolStatus::None, facts)
    };
    // One total deadline for the whole attempt: socket setup, handshake and
    // application exchange all race it (and cancellation).
    let total_deadline = attempt_deadline(&rec, plan, commands.is_some());
    let (sock, addr, cobs) =
        match crate::udp::open_socket(&mut rec, &plan.host, plan.port, &plan.dns, &plan.timeouts, "dtls", cancel, total_deadline).await {
            Ok(x) => x,
            Err((f, cobs)) => {
                obs.connection = Some(cobs);
                return early(rec, obs, f, facts);
            }
        };
    obs.connection = Some(cobs);
    let env = match crate::udp::start_envelope(plan.envelope.as_ref(), &sock, addr, plan.redact.clone()) {
        Ok(e) => e,
        Err(f) => return early(rec, obs, f, facts),
    };
    let mut session_notes = vec![];
    if let Some(e) = &env {
        facts.notes.push(e.summary());
        session_notes.push(("proxy_protocol_envelope", e.summary()));
    }
    let mut chan = SocketChannel::new(sock, env);
    let (session, _) =
        exchange(plan, &mut chan, &mut rec, &mut obs, &mut facts, &id, &session_notes, events, cancel, total_deadline, commands).await;
    if let (Some(e), Some(c)) = (chan.envelope(), obs.connection.as_mut()) {
        c.proxy_header = Some(e.observation());
    }
    let obs = finish_attempt(rec, obs, events);
    let (transcript, status) = match session {
        Some(s) => (
            Some(s.transcript),
            ProtocolStatus::Udp {
                datagrams_sent: s.sent,
                datagrams_received: s.received,
                window_ms: plan.response_window_ms,
                masque: None,
            },
        ),
        None => (None, ProtocolStatus::None),
    };
    SessionOutput::single(
        AttemptOutput { observation: obs, response: None, body: Bytes::new(), answer_captured_len: None },
        transcript,
        status,
        facts,
    )
}

/// DTLS inside an RFC 9298 CONNECT-UDP tunnel. A tunnel that never opens
/// leaves the attempt as the CONNECT to the proxy (no DTLS was attempted);
/// once it opens, the attempt addresses the target and the proxy leg is
/// recorded as the connection's CONNECT-UDP tunnel.
#[allow(clippy::too_many_arguments)]
async fn run_tunneled(
    plan: &DtlsPlan,
    m: &crate::masque::MasqueTunnelPlan,
    mut rec: Recorder,
    mut facts: SessionFacts,
    id: Identity<'_>,
    events: &EventCtx,
    cancel: &CancellationToken,
    commands: Option<CommandRx>,
) -> SessionOutput {
    let mut obs = new_attempt(0, AttemptReason::Initial, "CONNECT", &m.display_url);
    let total_deadline = attempt_deadline(&rec, plan, commands.is_some());
    let chan = match crate::masque::open(m, &mut rec, &mut obs, &mut facts, events, cancel, total_deadline).await {
        Ok(c) => c,
        Err(n) => return n.into_output(rec, obs, facts, plan.response_window_ms, events),
    };
    chan.into_outer_leg(&mut rec, &mut obs, "DTLS", &plan.display_url);
    let encoding = chan.status().encoding.map(crate::masque::encoding_name).unwrap_or("HTTP Datagrams");
    let note = format!("DTLS with {} inside the CONNECT-UDP tunnel through {} (records as {encoding})", m.target, m.proxy_authority);
    let notes = [("tunnel", note)];
    let (session, tunnel, written, read) =
        exchange_in(plan, chan, &mut rec, &mut obs, &mut facts, &id, &notes, events, cancel, total_deadline, commands).await;
    crate::masque::note_dropped(&mut facts, &tunnel);
    obs.bytes.connection_bytes_written = Some(written);
    obs.bytes.connection_bytes_read = Some(read);
    let obs = finish_attempt(rec, obs, events);
    let (transcript, sent, received) = match session {
        Some(s) => (Some(s.transcript), s.sent, s.received),
        None => (None, 0, 0),
    };
    let status = ProtocolStatus::Udp {
        datagrams_sent: sent,
        datagrams_received: received,
        window_ms: plan.response_window_ms,
        masque: Some(tunnel),
    };
    SessionOutput::single(
        AttemptOutput { observation: obs, response: None, body: Bytes::new(), answer_captured_len: None },
        transcript,
        status,
        facts,
    )
}

/// DTLS inside a Ferrum Mesh HBONE datagram tunnel. The attempt addresses
/// the DTLS target throughout, as UDP through HBONE does: DNS and connect
/// are `not_applicable` and the whole endpoint leg is one `proxy_tunnel`
/// phase. A tunnel that never opens ends the attempt with the tunnel-leg
/// failure (no DTLS attempted); once it opens, every DTLS record is one
/// `[u16 length][payload]` record and the endpoint leg is the connection's
/// HBONE `tunnel`, with its datagram channel counting DTLS records.
#[allow(clippy::too_many_arguments)]
async fn run_hbone(
    plan: &DtlsPlan,
    p: &crate::connector::ProxyPlan,
    mut rec: Recorder,
    mut facts: SessionFacts,
    id: Identity<'_>,
    events: &EventCtx,
    cancel: &CancellationToken,
    commands: Option<CommandRx>,
) -> SessionOutput {
    let mut obs = new_attempt(0, AttemptReason::Initial, "DTLS", &plan.display_url);
    let total_deadline = attempt_deadline(&rec, plan, commands.is_some());
    let status = |sent: u64, received: u64| ProtocolStatus::Udp {
        datagrams_sent: sent,
        datagrams_received: received,
        window_ms: plan.response_window_ms,
        masque: None,
    };
    let opened =
        crate::hbone_udp::open_channel(&mut rec, &mut obs, p, &plan.host, plan.port, &plan.dns, &plan.timeouts, total_deadline, cancel)
            .await;
    let chan = match opened {
        Ok(c) => c,
        Err(f) => return SessionOutput::single(fail_attempt(rec, obs, f, DispatchState::NotDispatched, events), None, status(0, 0), facts),
    };
    let note = format!(
        "DTLS with {} inside the HBONE datagram tunnel through {} (CONNECT with {}; each DTLS record is one [u16 length][payload] record on the CONNECT stream)",
        chan.authority(),
        p.label,
        chan.marker()
    );
    facts.notes.push(note.clone());
    let notes = [("tunnel", note)];
    let (session, channel, written, read) =
        exchange_in(plan, chan, &mut rec, &mut obs, &mut facts, &id, &notes, events, cancel, total_deadline, commands).await;
    obs.bytes.connection_bytes_written = Some(written);
    obs.bytes.connection_bytes_read = Some(read);
    if let Some(t) = obs.connection.as_mut().and_then(|c| c.tunnel.as_mut()) {
        t.datagrams = Some(channel);
    }
    let obs = finish_attempt(rec, obs, events);
    let (transcript, sent, received) = match session {
        Some(s) => (Some(s.transcript), s.sent, s.received),
        None => (None, 0, 0),
    };
    SessionOutput::single(
        AttemptOutput { observation: obs, response: None, body: Bytes::new(), answer_captured_len: None },
        transcript,
        status(sent, received),
        facts,
    )
}

/// An application-data session after a completed handshake.
struct Session {
    transcript: StreamTranscript,
    sent: u64,
    received: u64,
}

/// Inbound application data after the handshake.
#[derive(Default)]
struct Inbox {
    received: u64,
    peer_closed: bool,
    tally: crate::udp::PayloadTally,
}

impl Inbox {
    /// An application datagram Anvil sent (so an identical reply counts as an echo).
    fn sent(&mut self, d: &[u8]) {
        self.tally.sent(d);
    }

    fn record(&mut self, outs: &[Out], tr: &mut Transcript, facts: &mut SessionFacts) {
        for o in outs {
            match o {
                Out::App(d) => {
                    self.received += 1;
                    self.tally.received(d, facts);
                    tr.data(Direction::Received, "datagram", d);
                }
                Out::Close => {
                    self.peer_closed = true;
                    tr.control(Direction::Received, "close_notify", b"");
                }
                _ => {}
            }
        }
    }
}

/// The DTLS handshake and the application datagrams over any datagram path.
/// Fills the connection's TLS evidence, the phases, `obs.failure` and
/// `obs.dispatch`; returns the session when the handshake completed, and
/// whether a send the path had not taken was interrupted.
#[allow(clippy::too_many_arguments)]
async fn exchange<C: DatagramChannel>(
    plan: &DtlsPlan,
    chan: &mut C,
    rec: &mut Recorder,
    obs: &mut AttemptObservation,
    facts: &mut SessionFacts,
    id: &Identity<'_>,
    session_notes: &[(&str, String)],
    events: &EventCtx,
    cancel: &CancellationToken,
    total_deadline: Option<Instant>,
    mut commands: Option<CommandRx>,
) -> (Option<Session>, bool) {
    let interactive = commands.is_some();
    let mut notes = PathNotes::default();
    let hs_ms = plan.timeouts.tls_handshake_ms.or(plan.timeouts.connect_ms).unwrap_or(10_000);
    let config = match client_config(hs_ms, chan.max_datagram()) {
        Ok(c) => Arc::new(c),
        Err(e) => {
            obs.failure =
                Some(TransportFailure::new(Phase::Prepare, FailureKind::TlsProfileInvalid, format!("DTLS configuration rejected: {e:?}")));
            obs.dispatch = DispatchState::NotDispatched;
            return (None, false);
        }
    };
    let cert = DtlsCertificate { certificate: id.identity.cert_der.clone(), private_key: id.identity.key_der.to_vec() };
    let start = Instant::now();
    let mut dtls = Dtls::new_auto(config, cert, start);
    dtls.set_active(true);
    // dimpl initializes per-connection state on the first timeout tick.
    if let Err(e) = dtls.handle_timeout(start) {
        obs.failure = Some(TransportFailure::new(Phase::Prepare, FailureKind::Internal, format!("the DTLS client could not start: {e:?}")));
        obs.dispatch = DispatchState::NotDispatched;
        return (None, false);
    }

    // ---- handshake ----
    let hs_idx = rec.start(Phase::DtlsHandshake);
    let hs_deadline = Instant::now() + Duration::from_millis(hs_ms);
    let mut next_timeout: Option<Instant> = None;
    let mut poll_buf = vec![0u8; POLL_BYTES];
    let mut verification = TlsVerification::NotReached;
    let mut peer_chain: Vec<CertificateSummary> = vec![];
    let mut peer_spiffe_id: Option<String> = None;
    let mut cert_requested = false;
    let hs_timeout = || {
        TransportFailure::new(
            Phase::DtlsHandshake,
            FailureKind::DtlsHandshakeTimeout,
            format!("no DTLS handshake completed within {hs_ms} ms; UDP gives no signal whether the datagrams reached a DTLS listener"),
        )
        .with_deadline(Some(hs_ms))
    };
    // The handshake ends at its own deadline or the attempt's total
    // deadline, whichever comes first, failing as that one.
    let total_first = total_deadline.is_some_and(|t| t < hs_deadline);
    let hs_bound = if total_first { total_deadline.unwrap_or(hs_deadline) } else { hs_deadline };
    let hs_expired = || {
        if total_first {
            TransportFailure::new(Phase::DtlsHandshake, FailureKind::TotalTimeout, "the total deadline elapsed during the DTLS handshake")
                .with_deadline(plan.timeouts.total_ms)
        } else {
            hs_timeout()
        }
    };
    enum HsEv {
        In(Inbound),
        Timer,
        Deadline,
        Canceled,
    }
    let hs: Result<(), TransportFailure> = 'hs: loop {
        // Cancellation, then the handshake bound, win over anything the
        // handshake would process next (including certificate output).
        if cancel.is_cancelled() {
            break Err(TransportFailure::new(Phase::DtlsHandshake, FailureKind::Canceled, "canceled during the DTLS handshake"));
        }
        if Instant::now() >= hs_bound {
            break Err(hs_expired());
        }
        let outs = drain(&mut dtls, &mut poll_buf, &mut next_timeout);
        for o in &outs {
            if let Out::PeerCert(der) = o {
                peer_chain = vec![summarize(&CertificateDer::from(der.clone()))];
                (verification, peer_spiffe_id) = verify_leaf(&plan.tls, &plan.host, der);
                if let TlsVerification::Failed { problem, detail } = &verification {
                    break 'hs Err(TransportFailure::new(
                        Phase::DtlsHandshake,
                        *problem,
                        format!("the DTLS peer's certificate failed verification: {detail}; the handshake was aborted"),
                    ));
                }
            }
        }
        // The flight goes out within the handshake deadline too.
        if let Err(f) = send_handshake_flight(chan, &outs, &mut notes, facts, cancel, Some(hs_bound), hs_expired).await {
            break Err(f);
        }
        if outs.iter().any(|o| matches!(o, Out::Connected)) {
            break Ok(());
        }
        // Cancellation, then the handshake bound, ahead of a fair select
        // between inbound records and retransmission timers.
        let ev = tokio::select! {
            biased;
            _ = cancel.cancelled() => HsEv::Canceled,
            _ = tokio::time::sleep_until(tokio::time::Instant::from_std(hs_bound)) => HsEv::Deadline,
            ev = async {
                tokio::select! {
                    i = chan.recv() => HsEv::In(i),
                    _ = sleep_until_opt(next_timeout) => HsEv::Timer,
                }
            } => ev,
        };
        match ev {
            HsEv::In(Inbound::Datagram(d)) => {
                match dtls.handle_packet(&d) {
                    // Only a datagram dimpl took counts as the server's
                    // flight, so only it can show a CertificateRequest.
                    Ok(()) => cert_requested |= has_certificate_request(&d),
                    // A record from an earlier association on this address
                    // (a late close_notify to a reused port, say) before the
                    // server's first flight: dimpl leaves the auto-sense
                    // state as it was, so drop the datagram and keep waiting
                    // (RFC 6347 section 4.1.2.7).
                    Err(e) => match (&e, foreign_record(&d)) {
                        (dimpl::Error::UnexpectedMessage(UnexpectedMessageError::UnrecognizedAutoServerResponse), Some(what)) => {
                            notes.foreign(facts, what);
                        }
                        _ => break Err(classify_dimpl(&e, hs_ms)),
                    },
                }
            }
            HsEv::In(Inbound::PortUnreachable(e)) => {
                facts.icmp_port_unreachable = true;
                let mut f = TransportFailure::new(
                    Phase::DtlsHandshake,
                    FailureKind::DtlsHandshakeFailed,
                    "the OS reported ICMP port unreachable for the destination (often: nothing is listening on that UDP port)",
                );
                f.io_error_kind = Some(format!("{:?}", e.kind()));
                break Err(f);
            }
            HsEv::In(Inbound::Error(e)) => {
                let mut f = TransportFailure::new(
                    Phase::DtlsHandshake,
                    FailureKind::DtlsHandshakeFailed,
                    format!("receiving during the DTLS handshake failed: {e}"),
                );
                f.io_error_kind = Some(format!("{:?}", e.kind()));
                break Err(f);
            }
            HsEv::In(Inbound::Dropped(what)) => notes.discarded(facts, what),
            HsEv::In(Inbound::Ended { failure: Some(mut f), .. }) => {
                f.phase = Phase::DtlsHandshake;
                f.message = format!("{} (during the DTLS handshake)", f.message);
                break Err(f);
            }
            HsEv::In(Inbound::Ended { failure: None, note }) => {
                break Err(TransportFailure::new(
                    Phase::DtlsHandshake,
                    FailureKind::DtlsHandshakeFailed,
                    format!("the datagram path closed during the DTLS handshake: {note}"),
                ));
            }
            HsEv::Timer => {
                next_timeout = None;
                if let Err(e) = dtls.handle_timeout(Instant::now()) {
                    break Err(classify_dimpl(&e, hs_ms));
                }
            }
            HsEv::Deadline => break Err(hs_expired()),
            HsEv::Canceled => {
                break Err(TransportFailure::new(Phase::DtlsHandshake, FailureKind::Canceled, "canceled during the DTLS handshake"));
            }
        }
    };
    let version = version_label(dtls.protocol_version());
    let is12 = version.as_deref() == Some("DTLSv1_2");
    let completed = hs.is_ok();
    let requested = if is12 && completed {
        Some(cert_requested)
    } else if cert_requested {
        Some(true)
    } else {
        None
    };
    let alert = hs.as_ref().err().and_then(|f| f.tls_alert.clone());
    let presented = if requested == Some(true) { Some(id.identity.summary.clone()) } else { None };
    if id.ephemeral && requested == Some(true) {
        facts.notes.push(
            "the DTLS server requested a client certificate but no client identity is configured; dimpl presented an ephemeral self-signed certificate (CN=anvil-ephemeral-dtls-client)"
                .into(),
        );
    }
    let server_name = plan.tls.server_name_override.clone().unwrap_or_else(|| plan.host.clone());
    if let Some(c) = obs.connection.as_mut() {
        c.tls = Some(TlsObservation {
            // dimpl is not configured with a server name: no SNI is sent; the
            // name is used for verification only.
            sni: None,
            server_name_overridden: plan.tls.server_name_override.is_some(),
            identity_check: Some(crate::tls::identity_check_for(&plan.tls, &server_name)),
            peer_spiffe_id,
            server_name,
            version: version.clone(),
            cipher_suite: None,
            alpn_offered: vec![],
            alpn_negotiated: None,
            verification: verification.clone(),
            peer_certificates: peer_chain,
            client_certificate_requested: requested,
            client_certificate_presented: presented,
            alert_received: alert,
            resumed: if completed { Some(false) } else { None },
        });
        if let Some(v) = &version {
            c.protocol = Some(v.to_ascii_lowercase());
        }
    }
    if let Err(f) = hs {
        rec.finish(hs_idx, phase_status_for(f.kind));
        // Handshake datagrams only: no application data was dispatched.
        obs.failure = Some(f);
        obs.dispatch = DispatchState::NotDispatched;
        return (None, notes.send_interrupted);
    }
    rec.finish_with(hs_idx, PhaseStatus::Completed, version.clone().unwrap_or_else(|| "DTLS".into()));

    // ---- application datagrams ----
    let s_idx = rec.start(Phase::Session);
    let mut tr = Transcript::new(rec.t0, plan.transcript, events.clone(), plan.redact.clone());
    for (kind, text) in session_notes {
        tr.note(kind, text);
    }
    let mut sent = 0u64;
    let mut failure: Option<TransportFailure> = None;
    let mut inbox = Inbox::default();
    // The path ended: nothing more can be sent through it (no close_notify).
    let mut path_ended = false;
    let total_timeout = || {
        TransportFailure::new(Phase::Session, FailureKind::TotalTimeout, "the total deadline elapsed during the DTLS exchange")
            .with_deadline(plan.timeouts.total_ms)
    };
    for d in &plan.datagrams {
        if let Err(e) = dtls.send_application_data(d) {
            failure = Some(TransportFailure::new(
                Phase::RequestWrite,
                FailureKind::RequestWriteFailed,
                format!("DTLS could not send a datagram: {e:?}"),
            ));
            break;
        }
        let outs = drain(&mut dtls, &mut poll_buf, &mut next_timeout);
        if let Err(f) = send_bounded(chan, &outs, &mut notes, facts, cancel, total_deadline, total_timeout).await {
            failure = Some(f);
            path_ended = true;
            break;
        }
        sent += 1;
        inbox.sent(d);
        tr.data(Direction::Sent, "datagram", d);
        inbox.record(&outs, &mut tr, facts);
    }
    let window = Duration::from_millis(plan.response_window_ms);
    let mut window_end = Instant::now() + window;
    enum Ev {
        In(Inbound),
        Timer,
        Cmd(Option<SessionCommand>),
        WindowEnd,
        Deadline,
        Canceled,
    }
    while failure.is_none() && !inbox.peer_closed && !path_ended && inbox.received < plan.max_datagrams as u64 {
        let window_deadline = if interactive { None } else { Some(window_end) };
        // Cancellation, the total deadline and the response window end the
        // exchange before anything else is handled (in that order), so an
        // expired attempt never reports completion; inbound datagrams, timers
        // and commands then share a fair select.
        let ev = tokio::select! {
            biased;
            _ = cancel.cancelled() => Ev::Canceled,
            _ = sleep_until_opt(total_deadline) => Ev::Deadline,
            _ = sleep_until_opt(window_deadline) => Ev::WindowEnd,
            ev = async {
                tokio::select! {
                    i = chan.recv() => Ev::In(i),
                    _ = sleep_until_opt(next_timeout) => Ev::Timer,
                    c = next_cmd(&mut commands), if interactive => Ev::Cmd(c),
                }
            } => ev,
        };
        match ev {
            Ev::In(Inbound::Datagram(d)) => {
                if let Err(e) = dtls.handle_packet(&d) {
                    let mut f = classify_dimpl(&e, hs_ms);
                    f.phase = Phase::Session;
                    failure = Some(f);
                    break;
                }
                let outs = drain(&mut dtls, &mut poll_buf, &mut next_timeout);
                if let Err(f) = send_bounded(chan, &outs, &mut notes, facts, cancel, total_deadline, total_timeout).await {
                    failure = Some(f);
                    path_ended = true;
                }
                inbox.record(&outs, &mut tr, facts);
            }
            Ev::In(Inbound::PortUnreachable(_)) => {
                if !facts.icmp_port_unreachable {
                    facts.icmp_port_unreachable = true;
                    tr.note("icmp_port_unreachable", "the OS reported ICMP port unreachable for the destination");
                }
            }
            Ev::In(Inbound::Error(e)) => tr.note("error", &format!("receive error: {e}")),
            Ev::In(Inbound::Dropped(what)) => notes.discarded(facts, what),
            Ev::In(Inbound::Ended { failure: f, note }) => {
                path_ended = true;
                match f {
                    Some(f) => failure = Some(f),
                    None => tr.note("tunnel_closed", &note),
                }
            }
            Ev::Timer => {
                next_timeout = None;
                if dtls.handle_timeout(Instant::now()).is_ok() {
                    let outs = drain(&mut dtls, &mut poll_buf, &mut next_timeout);
                    if let Err(f) = send_bounded(chan, &outs, &mut notes, facts, cancel, total_deadline, total_timeout).await {
                        failure = Some(f);
                        path_ended = true;
                    }
                    inbox.record(&outs, &mut tr, facts);
                }
            }
            Ev::Cmd(c) => {
                let payload: Option<Vec<u8>> = match c {
                    Some(SessionCommand::SendText { text }) => Some(text.into_bytes()),
                    Some(SessionCommand::SendBinaryHex { hex }) => match decode_hex(&hex) {
                        Ok(b) => Some(b),
                        Err(e) => {
                            tr.note("error", &format!("datagram not sent: {e}"));
                            None
                        }
                    },
                    Some(SessionCommand::Ping) | Some(SessionCommand::HalfClose) => {
                        tr.note("unsupported_command", "DTLS datagrams have no ping or half-close; send a datagram or Close");
                        None
                    }
                    Some(SessionCommand::Close { .. }) | None => break,
                };
                if let Some(p) = payload {
                    if let Err(e) = dtls.send_application_data(&p) {
                        tr.note("error", &format!("datagram not sent: DTLS could not send it: {e:?}"));
                    } else {
                        let outs = drain(&mut dtls, &mut poll_buf, &mut next_timeout);
                        if let Err(f) = send_bounded(chan, &outs, &mut notes, facts, cancel, total_deadline, total_timeout).await {
                            failure = Some(f);
                            path_ended = true;
                        } else {
                            sent += 1;
                            inbox.sent(&p);
                            tr.data(Direction::Sent, "datagram", &p);
                        }
                        inbox.record(&outs, &mut tr, facts);
                    }
                    window_end = Instant::now() + window;
                }
            }
            Ev::WindowEnd => break,
            Ev::Deadline => {
                failure = Some(
                    TransportFailure::new(Phase::Session, FailureKind::TotalTimeout, "the total deadline elapsed during the DTLS exchange")
                        .with_deadline(plan.timeouts.total_ms),
                );
            }
            Ev::Canceled => failure = Some(TransportFailure::new(Phase::Session, FailureKind::Canceled, "the DTLS exchange was canceled")),
        }
    }
    // Graceful close_notify (not retransmitted per RFC 6347 §4.2.7), within
    // its own short bound and never past the attempt's total deadline: the
    // path may not be taking datagrams. A canceled or expired attempt sends
    // nothing more.
    let expired = failure.as_ref().is_some_and(|f| matches!(f.kind, FailureKind::Canceled | FailureKind::TotalTimeout));
    if !expired && !inbox.peer_closed && !path_ended && dtls.close().is_ok() {
        let outs = drain(&mut dtls, &mut poll_buf, &mut next_timeout);
        let bound = earliest(Some(Instant::now() + CLOSE_NOTIFY_WRITE), total_deadline);
        match guarded(send_all(chan, &outs, &mut notes, facts), cancel, bound).await {
            Ok(Ok(())) => tr.control(Direction::Sent, "close_notify", b""),
            Ok(Err(_)) => {}
            // Not taken within its bound: it may have been partly written.
            // Running out of the close bound alone is best effort; cancellation
            // or the total deadline ending it ends the attempt that way.
            Err(i) => {
                notes.send_interrupted = true;
                if failure.is_none() && matches!(i, Interrupted::Canceled) {
                    failure = Some(TransportFailure::new(Phase::Session, FailureKind::Canceled, "the DTLS exchange was canceled"));
                } else if failure.is_none() && total_deadline.is_some_and(|t| Instant::now() >= t) {
                    failure = Some(total_timeout());
                }
            }
        }
    }
    if facts.repeated_datagrams > 0 {
        facts.notes.push(format!(
            "{} received datagram(s) were byte-identical to an earlier one (the peer may send identical replies; not proof of duplication)",
            facts.repeated_datagrams
        ));
    }
    rec.finish(
        s_idx,
        match &failure {
            Some(f) => phase_status_for(f.kind),
            None => PhaseStatus::Completed,
        },
    );
    obs.dispatch = if sent == 0 {
        DispatchState::NotDispatched
    } else if inbox.received > 0 {
        DispatchState::Sent
    } else {
        DispatchState::MayHaveBeenSent
    };
    obs.failure = failure;
    obs.bytes.request_body = tr.sent_bytes();
    obs.bytes.response_body_wire = Some(tr.received_bytes());
    (Some(Session { transcript: tr.finish(), sent, received: inbox.received }), notes.send_interrupted)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A datagram path that takes datagrams, or (stalled) never takes one, as
    /// a tunnel withholding flow-control credit does.
    struct Path {
        stalled: bool,
        taken: usize,
        failure: Option<TransportFailure>,
    }

    impl DatagramChannel for Path {
        async fn send(&mut self, _datagram: &[u8]) -> Result<Sent, TransportFailure> {
            if let Some(failure) = self.failure.take() {
                return Err(failure);
            }
            if self.stalled {
                std::future::pending::<()>().await;
            }
            self.taken += 1;
            Ok(Sent::Sent(None))
        }

        async fn recv(&mut self) -> Inbound {
            std::future::pending().await
        }
    }

    #[test]
    fn notes_about_the_path_are_limited_whatever_the_peer_sends() {
        let (mut notes, mut facts) = (PathNotes::default(), SessionFacts::default());
        for id in 0..10_000 {
            notes.discarded(&mut facts, Discarded::CapsuleType(1 + id));
            notes.discarded(&mut facts, Discarded::CapsuleContext(1 + id));
            notes.discarded(&mut facts, Discarded::DatagramContext(1 + id));
            notes.discarded(&mut facts, Discarded::OtherStream(1 + id));
            notes.discarded(&mut facts, Discarded::MalformedDatagram);
        }
        assert_eq!(facts.notes.len(), 5, "{:?}", facts.notes);
        assert_eq!(facts.notes[0], "the datagram path dropped a capsule of unknown type 0x1; later items of this kind are only counted");
        facts.notes.clear();
        for len in 0..1_000 {
            for _ in 0..2 {
                notes.send(&mut facts, format!("a {len}-byte datagram was not sent"));
            }
        }
        assert_eq!(facts.notes.len(), MAX_SEND_NOTES + 1);
        assert_eq!(facts.notes[MAX_SEND_NOTES - 1], "a 15-byte datagram was not sent");
        assert_eq!(facts.notes[MAX_SEND_NOTES], "further notes about sending datagrams are left out");
        assert_eq!(notes.seen.len(), MAX_SEND_NOTES + 1);
    }

    fn flight() -> Vec<Out> {
        vec![Out::Packet(vec![22; 100]), Out::Connected, Out::Packet(vec![22; 50])]
    }

    fn hs_timeout() -> TransportFailure {
        TransportFailure::new(Phase::DtlsHandshake, FailureKind::DtlsHandshakeTimeout, "handshake deadline")
    }

    /// The flight's result, and whether the send was noted as interrupted.
    async fn send_flight(path: &mut Path, cancel: &CancellationToken, deadline: Option<Instant>) -> (Result<(), TransportFailure>, bool) {
        let (mut notes, mut facts) = (PathNotes::default(), SessionFacts::default());
        let outs = flight();
        let sent = send_handshake_flight(path, &outs, &mut notes, &mut facts, cancel, deadline, hs_timeout);
        let r = tokio::time::timeout(Duration::from_secs(5), sent).await.expect("the flight must end without the path taking it");
        (r, notes.send_interrupted)
    }

    fn cancel_after(ms: u64) -> CancellationToken {
        let cancel = CancellationToken::new();
        let c = cancel.clone();
        tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(ms)).await;
            c.cancel();
        });
        cancel
    }

    #[tokio::test]
    async fn the_handshake_deadline_ends_a_flight_the_path_never_takes() {
        let mut path = Path { stalled: true, taken: 0, failure: None };
        let deadline = Some(Instant::now() + Duration::from_millis(200));
        let (r, interrupted) = send_flight(&mut path, &CancellationToken::new(), deadline).await;
        assert_eq!(r.unwrap_err().kind, FailureKind::DtlsHandshakeTimeout);
        assert!(interrupted, "the interrupted send is noted, so a tunnel is reset, not finished");
    }

    #[tokio::test]
    async fn cancel_ends_a_flight_the_path_never_takes() {
        let mut path = Path { stalled: true, taken: 0, failure: None };
        let (r, interrupted) = send_flight(&mut path, &cancel_after(100), None).await;
        assert_eq!(r.unwrap_err().kind, FailureKind::Canceled);
        assert!(interrupted);
    }

    #[tokio::test]
    async fn a_path_that_takes_datagrams_gets_the_whole_flight() {
        let mut path = Path { stalled: false, taken: 0, failure: None };
        let deadline = Some(Instant::now() + Duration::from_secs(5));
        let (r, interrupted) = send_flight(&mut path, &CancellationToken::new(), deadline).await;
        r.unwrap();
        assert_eq!(path.taken, 2, "every packet of the flight, nothing else");
        assert!(!interrupted);
    }

    #[tokio::test]
    async fn a_handshake_write_failure_is_classified_as_a_handshake_failure() {
        let failure = TransportFailure::new(
            Phase::Session,
            FailureKind::RequestWriteFailed,
            "sending a DATAGRAM capsule on the CONNECT stream failed: Remote reset: 0x0",
        );
        let mut path = Path { stalled: false, taken: 0, failure: Some(failure) };
        let (result, interrupted) = send_flight(&mut path, &CancellationToken::new(), None).await;
        let failure = result.unwrap_err();

        assert_eq!((failure.kind, failure.phase), (FailureKind::DtlsHandshakeFailed, Phase::DtlsHandshake));
        assert_eq!(failure.message, "sending a DATAGRAM capsule on the CONNECT stream failed: Remote reset: 0x0");
        // A write the peer already reset is not a send this side abandoned.
        assert!(!interrupted);
    }

    /// The fake path as a tunnel: its evidence is whether it was reset.
    impl Tunnel for Path {
        type Facts = bool;

        fn mark_closed_by(&mut self, _by: ClosedBy) {}

        async fn finish_tunnel(self, reset: bool, _deadline: Option<Instant>) -> (bool, u64, u64) {
            (reset, 0, 0)
        }
    }

    fn tunnel_plan() -> DtlsPlan {
        crate::init();
        let settings = crate::tls::TlsSettings { verify: false, use_system_roots: false, ..Default::default() };
        let tls = crate::tls::prepare(&settings).expect("profile");
        DtlsPlan {
            host: "127.0.0.1".into(),
            port: 9,
            dns: DnsConfig::default(),
            timeouts: Timeouts { tls_handshake_ms: Some(300), total_ms: Some(10_000), ..Timeouts::default() },
            tls: Arc::new(tls),
            identity: None,
            datagrams: vec![Bytes::from_static(b"hi")],
            response_window_ms: 200,
            max_datagrams: 10,
            display_url: "dtls://127.0.0.1:9".into(),
            transcript: TranscriptLimits::default(),
            redact: None,
            envelope: None,
            masque: None,
            hbone: None,
        }
    }

    /// A DTLS exchange inside `path` as a tunnel, then its end: the failure
    /// kind and whether the tunnel was reset (`close(true)`) or finished.
    async fn through_tunnel(path: Path, cancel: &CancellationToken) -> (Option<FailureKind>, bool) {
        let plan = tunnel_plan();
        let identity = ephemeral_identity().expect("an ephemeral identity");
        let id = Identity { identity: &identity, ephemeral: true };
        let events = EventCtx::none();
        let mut rec = Recorder::new(0, events.clone());
        let mut obs = new_attempt(0, AttemptReason::Initial, "DTLS", &plan.display_url);
        let mut facts = SessionFacts::default();
        let run = exchange_in(
            &plan,
            path,
            &mut rec,
            &mut obs,
            &mut facts,
            &id,
            &[],
            &events,
            cancel,
            deadline_from(plan.timeouts.total_ms),
            None,
        );
        let (_, reset, _, _) = tokio::time::timeout(Duration::from_secs(10), run).await.expect("the exchange must end");
        (obs.failure.as_ref().map(|f| f.kind), reset)
    }

    /// A flight the tunnel never takes may be partly written when the cancel
    /// stops it: the tunnel is reset.
    #[tokio::test]
    async fn a_tunnel_is_reset_when_a_send_it_had_not_taken_is_interrupted() {
        let (kind, reset) = through_tunnel(Path { stalled: true, taken: 0, failure: None }, &cancel_after(100)).await;
        assert_eq!(kind, Some(FailureKind::Canceled));
        assert!(reset, "the tunnel is reset (close(true)), not finished");
    }

    /// Canceled, or out of handshake time, while waiting for the peer (every
    /// flight was taken): nothing was being written, so the tunnel is
    /// finished cleanly.
    #[tokio::test]
    async fn a_tunnel_is_finished_when_the_exchange_ends_while_nothing_is_sent() {
        let (kind, reset) = through_tunnel(Path { stalled: false, taken: 0, failure: None }, &cancel_after(100)).await;
        assert_eq!(kind, Some(FailureKind::Canceled));
        assert!(!reset, "no send was interrupted: the tunnel is finished, not reset");
        let (kind, reset) = through_tunnel(Path { stalled: false, taken: 0, failure: None }, &CancellationToken::new()).await;
        assert_eq!(kind, Some(FailureKind::DtlsHandshakeTimeout));
        assert!(!reset, "a handshake that timed out waiting for the peer finishes the tunnel");
    }

    type NewDtls = fn(Arc<Config>, DtlsCertificate, Instant) -> Dtls;

    fn started(new: NewDtls, config: Config, active: bool) -> Dtls {
        let identity = ephemeral_identity().expect("an identity");
        let certificate = DtlsCertificate { certificate: identity.cert_der.clone(), private_key: identity.key_der.to_vec() };
        let now = Instant::now();
        let mut dtls = new(Arc::new(config), certificate, now);
        dtls.set_active(active);
        dtls.handle_timeout(now).expect("started");
        dtls
    }

    /// The extension types of every ClientHello in `packets`, each put
    /// together from its fragments.
    fn client_hello_extensions(packets: &[Vec<u8>]) -> Vec<Vec<u16>> {
        let u16_at = |b: &[u8], at: usize| u16::from_be_bytes([b[at], b[at + 1]]);
        let mut hellos: std::collections::BTreeMap<u16, Vec<u8>> = Default::default();
        for packet in packets {
            let mut rest = packet.as_slice();
            // Plaintext handshake records (epoch 0).
            while rest.len() >= 13 && rest[0] == 22 && u16_at(rest, 3) == 0 {
                let (record, next) = rest.split_at(13 + u16_at(rest, 11) as usize);
                rest = next;
                let mut fragments = &record[13..];
                while fragments.len() >= 12 {
                    let (length, seq) = (u24(&fragments[1..4]), u16_at(fragments, 4));
                    let (offset, size) = (u24(&fragments[6..9]), u24(&fragments[9..12]));
                    if fragments[0] == 1 {
                        let hello = hellos.entry(seq).or_insert_with(|| vec![0; length]);
                        hello[offset..offset + size].copy_from_slice(&fragments[12..12 + size]);
                    }
                    fragments = &fragments[12 + size..];
                }
            }
        }
        let extensions = |hello: Vec<u8>| {
            let mut at = 2 + 32; // legacy_version, random
            at += 1 + hello[at] as usize; // session ID
            at += 1 + hello[at] as usize; // cookie
            at += 2 + u16_at(&hello, at) as usize; // cipher suites
            at += 1 + hello[at] as usize; // compression methods
            let end = at + 2 + u16_at(&hello, at) as usize;
            assert_eq!(end, hello.len(), "the extensions end the ClientHello");
            at += 2;
            let mut types = vec![];
            while at < end {
                types.push(u16_at(&hello, at));
                at += 4 + u16_at(&hello, at + 2) as usize;
            }
            types
        };
        hellos.into_values().map(extensions).collect()
    }

    /// #774: no ClientHello offers DTLS-SRTP, neither the first nor the one
    /// that answers a cookie or a HelloRetryRequest, for DTLS 1.2, DTLS 1.3
    /// and the hybrid hello Anvil sends; and the handshake completes.
    #[test]
    fn no_client_hello_offers_srtp() {
        const SUPPORTED_GROUPS: u16 = 10;
        const USE_SRTP: u16 = 14;
        crate::init();
        let cases: [(&str, NewDtls, NewDtls, ProtocolVersion); 4] = [
            ("DTLS 1.2", Dtls::new_12, Dtls::new_12, ProtocolVersion::DTLS1_2),
            ("DTLS 1.3", Dtls::new_13, Dtls::new_13, ProtocolVersion::DTLS1_3),
            ("hybrid, DTLS 1.2 server", Dtls::new_auto, Dtls::new_12, ProtocolVersion::DTLS1_2),
            ("hybrid, DTLS 1.3 server", Dtls::new_auto, Dtls::new_13, ProtocolVersion::DTLS1_3),
        ];
        for (what, client, server, version) in cases {
            let mut client = started(client, client_config(5_000, None).expect("a client configuration"), true);
            // A server with dimpl's defaults, SRTP included.
            let mut server = started(server, Config::builder().build().expect("a server configuration"), false);
            let (mut sent, mut peer_cert, mut connected) = (vec![], None, false);
            // One byte: every output, the certificate too, has to grow it.
            let mut buf = vec![0u8; 1];
            let mut timeout = None;
            for _ in 0..20 {
                for out in drain(&mut client, &mut buf, &mut timeout) {
                    match out {
                        Out::Packet(packet) => {
                            server.handle_packet(&packet).unwrap_or_else(|e| panic!("{what}: server: {e:?}"));
                            sent.push(packet);
                        }
                        Out::PeerCert(der) => peer_cert = Some(der),
                        Out::Connected => connected = true,
                        Out::App(_) | Out::Close => panic!("{what}: unexpected output"),
                    }
                }
                if connected {
                    break;
                }
                for out in drain(&mut server, &mut buf, &mut timeout) {
                    if let Out::Packet(packet) = out {
                        client.handle_packet(&packet).unwrap_or_else(|e| panic!("{what}: client: {e:?}"));
                    }
                }
            }
            assert!(connected, "{what}: the handshake completes");
            assert_eq!(client.protocol_version(), Some(version), "{what}");
            assert_eq!(peer_cert, Some(ephemeral_identity().expect("an identity").cert_der), "{what}");
            let hellos = client_hello_extensions(&sent);
            assert!(hellos.len() >= 2, "{what}: the server's cookie is answered by a second ClientHello");
            for extensions in hellos {
                assert!(extensions.contains(&SUPPORTED_GROUPS), "{what}: {extensions:?}");
                assert!(!extensions.contains(&USE_SRTP), "{what}: {extensions:?}");
            }
        }
    }

    #[test]
    fn certificate_request_is_found_in_a_plaintext_flight() {
        // record header (handshake, DTLS 1.2, epoch 0) + ServerHelloDone-like msg + CertificateRequest header
        let mut hs = vec![14u8, 0, 0, 0, 0, 2, 0, 0, 0, 0, 0, 0];
        hs.extend_from_slice(&[13u8, 0, 0, 1, 0, 3, 0, 0, 0, 0, 0, 1, 0xAA]);
        let mut rec = vec![22u8, 0xfe, 0xfd, 0, 0, 0, 0, 0, 0, 0, 5];
        rec.extend_from_slice(&(hs.len() as u16).to_be_bytes());
        rec.extend_from_slice(&hs);
        assert!(has_certificate_request(&rec));
        rec[4] = 1; // epoch 1 = encrypted, not inspected
        assert!(!has_certificate_request(&rec));
    }

    #[test]
    fn rsa_identities_are_refused_before_traffic() {
        let b64 = "MIIBOgIBAAJBAKj34GkxFhD90vcNLYLInFEX6Ppy1tPf9Cnzj4p4WGeKLs1Pt8Qu";
        let cert = format!("-----BEGIN CERTIFICATE-----\n{b64}\n-----END CERTIFICATE-----\n");
        let key = format!("-----BEGIN RSA PRIVATE KEY-----\n{b64}\n-----END RSA PRIVATE KEY-----\n");
        let e = identity_from_pem(&cert, &key).unwrap_err();
        assert_eq!(e.kind, FailureKind::ClientIdentityInvalid);
        assert!(e.message.contains("ECDSA"), "{}", e.message);
    }

    #[test]
    fn alert_codes_are_extracted() {
        let f = classify_dimpl(&dimpl::Error::SecurityError(SecurityError::FatalAlert { description: 48 }), 1000);
        assert_eq!(f.kind, FailureKind::DtlsHandshakeFailed);
        assert_eq!(f.tls_alert.as_deref(), Some("unknown_ca"));
        assert_eq!(
            f.message,
            "the DTLS peer sent a fatal alert (unknown_ca) during the handshake — this alert concerns certificates; the peer may have rejected the client identity or the negotiated parameters"
        );
        let t = classify_dimpl(&dimpl::Error::Timeout(dimpl::TimeoutError::Handshake), 1000);
        assert_eq!(t.kind, FailureKind::DtlsHandshakeTimeout);
    }

    #[test]
    fn unknown_protocol_versions_keep_the_wire_value() {
        assert_eq!(version_label(Some(ProtocolVersion::DTLS1_2)).as_deref(), Some("DTLSv1_2"));
        assert_eq!(version_label(Some(ProtocolVersion::from_u16(0xFEFE))).as_deref(), Some("DTLS(0xfefe)"));
    }
}
