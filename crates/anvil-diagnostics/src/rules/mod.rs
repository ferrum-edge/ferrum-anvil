//! Rule families. Each rule reads typed facts and emits drafts; wording is
//! applied later from the findings catalog.

mod application;
mod auth_session;
mod dispatch;
mod early_data;
mod ferrum_detail;
mod ferrum_rules;
mod http_status;
mod mesh;
mod network;
mod protocols;
mod proxy_header;
mod tls;
mod transport;
mod workload;

pub use http_status::{ALLOW_EMPTY_SENTENCE, ALLOW_SENTENCE, RETRY_AFTER_SENTENCE};

use crate::Draft;
use crate::facts::{BodyFacts, DiagnosticInput};
use anvil_domain::execution::{AttemptObservation, Direction, TransportFailure};
use anvil_domain::outcome::{GrpcStatusSource, OutcomeWarning, ProtocolStatus};

pub struct Ctx<'a> {
    pub input: &'a DiagnosticInput<'a>,
    pub body: &'a BodyFacts,
}

impl<'a> Ctx<'a> {
    pub fn final_attempt(&self) -> Option<&'a AttemptObservation> {
        self.input.attempts.last()
    }

    /// The failure that ended the execution: a preparation failure, or the
    /// final attempt's transport failure.
    pub fn final_failure(&self) -> Option<&'a TransportFailure> {
        self.input.preparation_failure.or_else(|| self.final_attempt().and_then(|a| a.failure.as_ref()))
    }

    pub fn attempt_index(&self) -> u32 {
        self.final_attempt().map(|a| a.index).unwrap_or(0)
    }

    /// At most `max_chars` of a text the finding quotes, redacted before
    /// it is cut ([`crate::facts::excerpt`]).
    pub fn excerpt(&self, s: &str, max_chars: usize) -> String {
        crate::facts::excerpt(self.input.redact, s, max_chars)
    }

    /// Whether a gRPC call ended with a status and no message before it: a
    /// trailers-only response, or trailers (a gRPC-Web trailer frame) after
    /// no message. A message is counted by the transcript's whole-session
    /// `received_count` (a gRPC call counts only its messages there; the
    /// retained entries are bounded and drop the middle of a long call), or
    /// by a retained received `grpc_message`. A gateway or proxy that
    /// refuses the call before it reaches the service answers in this shape
    /// too (Ferrum Edge does for routing, size, deadline and plugin
    /// refusals), so it does not show that the service answered.
    pub fn grpc_status_without_message(&self) -> bool {
        match self.input.protocol_status {
            ProtocolStatus::Grpc { grpc_status: Some(_), source, .. } => {
                *source == GrpcStatusSource::TrailersOnly
                    || !self.input.stream.is_some_and(|s| {
                        s.received_count > 0 || s.messages.iter().any(|m| m.direction == Direction::Received && m.kind == "grpc_message")
                    })
            }
            _ => false,
        }
    }

    pub fn target_host(&self) -> String {
        self.final_attempt().and_then(|a| url_host(&a.url)).unwrap_or_else(|| "the destination".to_string())
    }
}

fn url_host(u: &str) -> Option<String> {
    let rest = u.split("://").nth(1)?;
    let authority = rest.split(['/', '?', '#']).next()?;
    let authority = authority.rsplit('@').next()?;
    Some(authority.to_string())
}

/// Whether the execution stopped at an interactive login step (AUTH-017).
pub fn stopped_at_login(ctx: &Ctx<'_>) -> bool {
    auth_session::login_redirect(ctx).is_some()
}

pub fn run_all(ctx: &Ctx<'_>, drafts: &mut Vec<Draft>, warnings: &mut Vec<OutcomeWarning>) {
    network::local(ctx, drafts);
    network::dns_connect_proxy(ctx, drafts);
    tls::rules(ctx, drafts, warnings);
    mesh::rules(ctx, drafts, warnings);
    transport::rules(ctx, drafts, warnings);
    dispatch::rules(ctx, drafts);
    http_status::rules(ctx, drafts);
    ferrum_rules::rules(ctx, drafts, warnings);
    ferrum_detail::rules(ctx, drafts);
    application::rules(ctx, drafts, warnings);
    protocols::rules(ctx, drafts, warnings);
    early_data::rules(ctx, drafts);
    proxy_header::rules(ctx, drafts);
    auth_session::rules(ctx, drafts);
    workload::rules(ctx, drafts);
    proxy_header::annotate(ctx, drafts);
}
