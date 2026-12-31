//! Variable resolution.
//!
//! Precedence (later wins): app defaults → workspace base → selected
//! environment → folders (root → leaf) → iteration dataset → run-local
//! extracted values. `{{name}}` references resolve recursively with cycle
//! detection and bounded expansion. Unresolved names fail validation; they
//! are never silently replaced with an empty string. Dynamic helpers:
//! `{{$uuid}}`, `{{$timestamp}}`, `{{$timestampMs}}`, `{{$isoTimestamp}}`,
//! `{{$randomInt}}`, `{{$randomInt 1 10}}`, `{{$counter}}`,
//! `{{$randomFrom a|b|c}}`.

use crate::context::SecretResolver;
use anvil_domain::execution::{FailureKind, Phase, TransportFailure};
use parking_lot::Mutex;
use rand::{RngExt, SeedableRng};
use std::collections::HashMap;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use zeroize::Zeroizing;

const MAX_DEPTH: usize = 16;
const MAX_OUTPUT: usize = 8 * 1024 * 1024;
const MAX_EXPANSIONS: usize = 16_384;

/// The stand-in value of a vault variable whose credential is resolved only
/// on use, after an OAuth token endpoint is validated. Only a resolver with
/// the context's secrets ([`Resolver::with_secrets`]) materializes it; any
/// other resolver fails closed (see [`is_deferred_secret`]) rather than
/// substituting an empty or placeholder value.
pub const DEFERRED_SECRET_VALUE: &str = "\u{0}anvil-deferred-vault-variable\u{0}";
const DEFERRED_SECRET_FIELD: &str = "variables.deferred";

/// Whether `failure` is a deferred vault variable that a resolver without the
/// context's secrets could not materialize.
pub fn is_deferred_secret(failure: &TransportFailure) -> bool {
    failure.field.as_deref() == Some(DEFERRED_SECRET_FIELD)
}

#[derive(Debug, Clone)]
pub struct VarEntry {
    pub name: String,
    pub value: String,
    pub secret: bool,
    /// Run-local values supplied by a response or dataset are data, not templates.
    pub literal: bool,
}

#[derive(Debug, Clone)]
pub struct VarLayer {
    /// Scope label shown in errors and the Effective request inspector.
    pub label: String,
    pub vars: Vec<VarEntry>,
}

/// `input` with each dynamic helper (`{{$…}}`) replaced by `stand_in`, and
/// every other reference kept. Tokenized exactly as [`Resolver::resolve`]
/// tokenizes (`{{`, the first `}}`, the trimmed expression starting with
/// `$`), so a check can resolve what every send resolves without a value
/// that changes from one resolution to the next.
pub fn mask_dynamic(input: &str, stand_in: &str) -> String {
    let mut output = String::with_capacity(input.len());
    let mut rest = input;
    while let Some(open) = rest.find("{{") {
        output.push_str(&rest[..open]);
        let after = &rest[open + 2..];
        let Some(close) = after.find("}}") else {
            output.push_str(&rest[open..]);
            return output;
        };
        let expression = &after[..close];
        if expression.trim().starts_with('$') {
            output.push_str(stand_in);
        } else {
            output.push_str("{{");
            output.push_str(expression);
            output.push_str("}}");
        }
        rest = &after[close + 2..];
    }
    output.push_str(rest);
    output
}

/// The inclusive range `{{$randomInt}}` picks from: 0 to 1000 without
/// arguments, else the lowest and highest whole number given. `None` for any
/// other arguments: a mistyped bound must not widen the range unnoticed.
pub fn random_int_range(args: &[&str]) -> Option<(i64, i64)> {
    match args {
        [] => Some((0, 1000)),
        [lo, hi] => Some((lo.parse().ok()?, hi.parse().ok()?)),
        _ => None,
    }
}

pub struct Resolver {
    layers: Vec<VarLayer>,
    secrets: Option<Arc<dyn SecretResolver>>,
    variable_values: Mutex<HashMap<(usize, usize), Zeroizing<String>>>,
    expansions: AtomicU64,
    value_transform: Option<fn(&str) -> String>,
    pub(crate) oauth_endpoint: Mutex<Option<(String, String)>>,
    counter: AtomicU64,
    secret_substitutions: AtomicU64,
    rng: Mutex<rand::rngs::StdRng>,
    /// Secret values substituted so far (for exact-value redaction).
    pub used_secrets: Mutex<Vec<String>>,
    /// What secrets substituted into a hex- or base64-encoded session payload
    /// decode to, as text and as hex (for exact-value redaction; see
    /// `redact::note_decoded_secrets`).
    pub decoded_secrets: Mutex<Vec<String>>,
    /// Names (and winning scope) of variables used.
    pub used: Mutex<Vec<(String, String)>>,
    /// Names of request fields (headers, query parameters, form fields) the
    /// user marked sensitive, for name-based redaction.
    pub sensitive_names: Mutex<Vec<String>>,
    /// Auth parameters (a username or API key name) that took a secret
    /// variable, whole: hidden where Anvil writes them (the auth label, a
    /// header, query or cookie name, the WS-Security username) whatever
    /// their length.
    pub hidden_parameters: Mutex<Vec<String>>,
}

impl Resolver {
    pub fn new(layers: Vec<VarLayer>, seed: Option<u64>) -> Self {
        let rng = match seed {
            Some(s) => rand::rngs::StdRng::seed_from_u64(s),
            None => rand::make_rng(),
        };
        Resolver {
            layers,
            secrets: None,
            variable_values: Mutex::new(HashMap::new()),
            expansions: AtomicU64::new(0),
            value_transform: None,
            oauth_endpoint: Mutex::new(None),
            counter: AtomicU64::new(0),
            secret_substitutions: AtomicU64::new(0),
            rng: Mutex::new(rng),
            used_secrets: Mutex::new(vec![]),
            decoded_secrets: Mutex::new(vec![]),
            used: Mutex::new(vec![]),
            sensitive_names: Mutex::new(vec![]),
            hidden_parameters: Mutex::new(vec![]),
        }
    }

    /// Resolve deferred vault variables on use or during complete-scope preparation.
    pub fn with_secrets(mut self, secrets: Arc<dyn SecretResolver>) -> Self {
        self.secrets = Some(secrets);
        self
    }

    /// Preflight masks dynamic helpers, including helpers inside vault values.
    pub fn with_value_transform(mut self, transform: fn(&str) -> String) -> Self {
        self.value_transform = Some(transform);
        self
    }

    /// Record a request field the user marked sensitive: its resolved value
    /// joins the exact-value secrets and its name the redacted names.
    pub fn mark_sensitive(&self, name: &str, value: &str) {
        if !value.is_empty() {
            self.used_secrets.lock().push(value.to_string());
        }
        let mut names = self.sensitive_names.lock();
        if !name.is_empty() && !names.iter().any(|n| n.eq_ignore_ascii_case(name)) {
            names.push(name.to_string());
        }
    }

    fn lookup(&self, name: &str) -> Option<(&VarEntry, &str, usize, usize)> {
        for (layer_index, layer) in self.layers.iter().enumerate().rev() {
            if let Some((variable_index, v)) = layer.vars.iter().enumerate().rev().find(|(_, v)| v.name == name) {
                return Some((v, &layer.label, layer_index, variable_index));
            }
        }
        None
    }

    pub fn scopes_searched(&self) -> Vec<String> {
        self.layers.iter().map(|l| l.label.clone()).collect()
    }

    /// Number of secret variable substitutions performed so far.
    pub(crate) fn secret_substitutions(&self) -> u64 {
        self.secret_substitutions.load(Ordering::Relaxed)
    }

    /// Resolve all `{{…}}` references in `input`. `field` names the request
    /// field for error messages (e.g. `headers[2].value`).
    pub fn resolve(&self, input: &str, field: &str) -> Result<String, TransportFailure> {
        let mut stack = Vec::new();
        self.resolve_inner(input, field, &mut stack, 0)
    }

    /// Resolve a specific variable entry at `(layer, variable)` using the same
    /// literal/template expansion and secret-error redaction rules as
    /// [`Self::resolve`], without re-looking up by variable name (so a higher
    /// layer with the same name cannot shadow it).
    pub fn resolve_entry(&self, layer: usize, variable: usize, field: &str) -> Result<String, TransportFailure> {
        let entry = &self.layers[layer].vars[variable];
        let raw = self.variable_value(layer, variable)?;
        if entry.literal {
            return Ok(raw);
        }
        let mut stack = vec![entry.name.clone()];
        self.resolve_inner(&raw, field, &mut stack, 1).map_err(|mut failure| {
            if entry.secret {
                failure.message = "could not resolve a secret variable; check the vault and active variables".into();
            }
            failure
        })
    }

    fn resolve_inner(&self, input: &str, field: &str, stack: &mut Vec<String>, depth: usize) -> Result<String, TransportFailure> {
        if !input.contains("{{") {
            return Ok(input.to_string());
        }
        if depth > MAX_DEPTH {
            return Err(TransportFailure::new(
                Phase::Prepare,
                FailureKind::VariableCycle,
                format!("variable expansion in {field} exceeded {MAX_DEPTH} levels ({})", stack.join(" → ")),
            )
            .with_field(field));
        }
        let mut out = String::with_capacity(input.len());
        let mut rest = input;
        while let Some(open) = rest.find("{{") {
            out.push_str(&rest[..open]);
            let after = &rest[open + 2..];
            let Some(close) = after.find("}}") else {
                // Unterminated braces are literal text.
                out.push_str(&rest[open..]);
                rest = "";
                break;
            };
            let expr = after[..close].trim();
            rest = &after[close + 2..];
            if let Some(dynamic) = expr.strip_prefix('$') {
                out.push_str(&self.dynamic(dynamic, field)?);
            } else {
                if expr.is_empty() {
                    return Err(TransportFailure::new(
                        Phase::Prepare,
                        FailureKind::UnresolvedVariable,
                        format!("empty variable reference {{{{}}}} in {field}."),
                    )
                    .with_field(field));
                }
                if stack.iter().any(|s| s == expr) {
                    let mut path = stack.clone();
                    path.push(expr.to_string());
                    return Err(TransportFailure::new(
                        Phase::Prepare,
                        FailureKind::VariableCycle,
                        format!("variables reference each other in a cycle: {}", path.join(" → ")),
                    )
                    .with_field(field));
                }
                let Some((entry, scope, layer_index, variable_index)) = self.lookup(expr) else {
                    return Err(TransportFailure::new(
                        Phase::Prepare,
                        FailureKind::UnresolvedVariable,
                        format!(
                            "variable '{expr}' used in {field} is not defined in any active scope ({}).",
                            self.scopes_searched().join(", ")
                        ),
                    )
                    .with_field(field));
                };
                if self.expansions.fetch_add(1, Ordering::Relaxed) >= MAX_EXPANSIONS as u64 {
                    return Err(TransportFailure::new(
                        Phase::Prepare,
                        FailureKind::VariableCycle,
                        format!("variable expansion in {field} exceeded {MAX_EXPANSIONS} references"),
                    )
                    .with_field(field));
                }
                self.used.lock().push((expr.to_string(), scope.to_string()));
                stack.push(expr.to_string());
                let raw = self.variable_value(layer_index, variable_index)?;
                let value = if entry.literal {
                    raw
                } else {
                    self.resolve_inner(&raw, field, stack, depth + 1).map_err(|mut failure| {
                        if entry.secret {
                            failure.message = "could not resolve a secret variable; check the vault and active variables".into();
                        }
                        failure
                    })?
                };
                stack.pop();
                if entry.secret && !value.is_empty() {
                    self.secret_substitutions.fetch_add(1, Ordering::Relaxed);
                    self.used_secrets.lock().push(value.clone());
                }
                out.push_str(&value);
            }
            if out.len() > MAX_OUTPUT {
                return Err(TransportFailure::new(
                    Phase::Prepare,
                    FailureKind::VariableCycle,
                    format!("variable expansion in {field} exceeded {MAX_OUTPUT} bytes"),
                )
                .with_field(field));
            }
        }
        out.push_str(rest);
        Ok(out)
    }

    /// The frozen, unexpanded value used when preparing the original layers.
    /// Caller must validate the OAuth endpoint before materializing credentials.
    pub fn variable_value(&self, layer: usize, variable: usize) -> Result<String, TransportFailure> {
        let entry = &self.layers[layer].vars[variable];
        let value = match self.secrets.as_ref().and_then(|s| s.variable_secret(layer, variable)) {
            Some(reference) => {
                let mut values = self.variable_values.lock();
                if let Some(value) = values.get(&(layer, variable)) {
                    value.to_string()
                } else {
                    let value = self.secrets.as_ref().unwrap().resolve(&reference).map_err(|_| {
                        TransportFailure::new(
                            Phase::Prepare,
                            FailureKind::AuthPreparationFailed,
                            "could not resolve a secret variable; check the vault and active variables",
                        )
                        .with_field("variables")
                    })?;
                    let raw = value.to_string();
                    values.insert((layer, variable), value);
                    raw
                }
            }
            None if entry.value == DEFERRED_SECRET_VALUE => {
                return Err(TransportFailure::new(
                    Phase::Prepare,
                    FailureKind::UnresolvedVariable,
                    "a vault variable resolves only when the request is sent, after its OAuth token endpoint is validated",
                )
                .with_field(DEFERRED_SECRET_FIELD));
            }
            None => entry.value.clone(),
        };
        Ok(match self.value_transform {
            Some(transform) => transform(&value),
            None => value,
        })
    }

    /// Freeze every enabled vault variable after OAuth validation, including
    /// unused and shadowed entries. Do not expand their data or dynamic helpers.
    pub(crate) fn materialize_variables(&self) -> Result<(), TransportFailure> {
        if let Some(secrets) = &self.secrets {
            for (layer_index, layer) in self.layers.iter().enumerate() {
                for variable_index in 0..layer.vars.len() {
                    if secrets.variable_secret(layer_index, variable_index).is_some() {
                        self.variable_value(layer_index, variable_index)?;
                    }
                }
            }
        }
        Ok(())
    }

    fn dynamic(&self, expr: &str, field: &str) -> Result<String, TransportFailure> {
        let mut parts = expr.split_whitespace();
        let name = parts.next().unwrap_or("");
        let args: Vec<&str> = parts.collect();
        let now = anvil_domain::Timestamp::now();
        Ok(match name {
            "uuid" | "randomUUID" | "guid" => uuid::Uuid::new_v4().to_string(),
            "timestamp" => now.unix_seconds().to_string(),
            "timestampMs" => now.unix_millis().to_string(),
            "isoTimestamp" => now.to_rfc3339_opts(anvil_domain::SecondsFormat::Millis, true),
            "counter" => (self.counter.fetch_add(1, Ordering::Relaxed) + 1).to_string(),
            "randomInt" => {
                let Some((lo, hi)) = random_int_range(&args) else {
                    return Err(TransportFailure::new(
                        Phase::Prepare,
                        FailureKind::UnresolvedVariable,
                        format!("$randomInt takes no arguments, or the lowest and the highest whole number, in {field}"),
                    )
                    .with_field(field));
                };
                if hi < lo {
                    return Err(TransportFailure::new(
                        Phase::Prepare,
                        FailureKind::UnresolvedVariable,
                        format!("$randomInt range {lo}..{hi} is empty in {field}"),
                    )
                    .with_field(field));
                }
                self.rng.lock().random_range(lo..=hi).to_string()
            }
            "randomFrom" => {
                let joined = args.join(" ");
                let choices: Vec<&str> = joined.split('|').filter(|s| !s.is_empty()).take(1000).collect();
                if choices.is_empty() {
                    return Err(TransportFailure::new(
                        Phase::Prepare,
                        FailureKind::UnresolvedVariable,
                        format!("$randomFrom needs choices a|b|c in {field}"),
                    )
                    .with_field(field));
                }
                let i = self.rng.lock().random_range(0..choices.len());
                choices[i].to_string()
            }
            other => {
                return Err(TransportFailure::new(
                    Phase::Prepare,
                    FailureKind::UnresolvedVariable,
                    format!("unknown dynamic variable '${other}' in {field}"),
                )
                .with_field(field));
            }
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn layer(label: &str, vars: &[(&str, &str, bool)]) -> VarLayer {
        VarLayer {
            label: label.into(),
            vars: vars.iter().map(|(n, v, s)| VarEntry { name: n.to_string(), value: v.to_string(), secret: *s, literal: false }).collect(),
        }
    }

    #[test]
    fn precedence_later_layers_win() {
        let r = Resolver::new(
            vec![layer("workspace", &[("host", "ws.example", false)]), layer("environment:dev", &[("host", "dev.example", false)])],
            None,
        );
        assert_eq!(r.resolve("https://{{host}}/x", "url").unwrap(), "https://dev.example/x");
    }

    #[test]
    fn local_002_unresolved_is_an_error_with_scopes() {
        let r = Resolver::new(vec![layer("workspace", &[])], None);
        let e = r.resolve("Bearer {{token}}", "headers[0].value").unwrap_err();
        assert_eq!(e.kind, FailureKind::UnresolvedVariable);
        assert!(e.message.contains("token") && e.message.contains("workspace"));
        assert_eq!(e.field.as_deref(), Some("headers[0].value"));
    }

    #[test]
    fn local_003_cycle_detected_with_path() {
        let r = Resolver::new(vec![layer("env", &[("a", "{{b}}", false), ("b", "x{{a}}", false)])], None);
        let e = r.resolve("{{a}}", "url").unwrap_err();
        assert_eq!(e.kind, FailureKind::VariableCycle);
        assert!(e.message.contains("a → b → a"), "{}", e.message);
    }

    #[test]
    fn deferred_vault_variables_fail_closed_without_the_context_secrets() {
        let r =
            Resolver::new(vec![layer("workspace", &[("host", DEFERRED_SECRET_VALUE, true), ("url", "https://{{host}}/", false)])], None);
        for input in ["{{host}}", "{{url}}"] {
            let failure = r.resolve(input, "url").unwrap_err();
            assert!(is_deferred_secret(&failure), "{failure:?}");
            assert!(!failure.message.contains("anvil-deferred"));
        }
        assert!(r.used_secrets.lock().is_empty(), "nothing was substituted");
        assert!(!is_deferred_secret(&r.resolve("{{missing}}", "url").unwrap_err()));
    }

    #[test]
    fn secrets_are_tracked_for_redaction() {
        let r = Resolver::new(vec![layer("env", &[("key", "s3cr3t-value", true), ("k2", "{{key}}", false)])], None);
        assert_eq!(r.resolve("x={{k2}}", "q").unwrap(), "x=s3cr3t-value");
        assert!(r.used_secrets.lock().contains(&"s3cr3t-value".to_string()));
    }

    #[test]
    fn literal_values_are_not_expanded_and_fanout_is_bounded() {
        let data = VarEntry { name: "response".into(), value: "{{secret}}".into(), secret: false, literal: true };
        let secret = VarEntry { name: "secret".into(), value: "must-not-expand".into(), secret: true, literal: false };
        let r = Resolver::new(vec![VarLayer { label: "run".into(), vars: vec![data.clone(), secret] }], None);
        assert_eq!(r.resolve("{{response}}", "body").unwrap(), "{{secret}}");

        let fanout = (0..10)
            .map(|i| VarEntry {
                name: format!("v{i}"),
                value: if i == 9 {
                    String::new()
                } else {
                    let next = format!("{{{{v{}}}}}", i + 1);
                    format!("{next}{next}{next}{next}")
                },
                secret: false,
                literal: false,
            })
            .collect();
        let r = Resolver::new(vec![VarLayer { label: "run".into(), vars: fanout }], None);
        assert_eq!(r.resolve("{{v0}}", "body").unwrap_err().kind, FailureKind::VariableCycle);
    }

    #[test]
    fn secret_substitutions_are_counted_independently_of_redaction_values() {
        let r = Resolver::new(vec![layer("env", &[("key", "s3cr3t-value", true)])], None);
        assert_eq!(r.resolve("{{key}}", "headers[0].value").unwrap(), "s3cr3t-value");
        assert_eq!(r.resolve("{{key}}", "body").unwrap(), "s3cr3t-value");
        r.used_secrets.lock().dedup();
        assert_eq!(r.used_secrets.lock().len(), 1);
        assert_eq!(r.secret_substitutions(), 2);
    }

    #[test]
    fn seeded_dynamic_values_are_reproducible() {
        let a = Resolver::new(vec![], Some(42));
        let b = Resolver::new(vec![], Some(42));
        assert_eq!(a.resolve("{{$randomInt 1 1000000}}", "x").unwrap(), b.resolve("{{$randomInt 1 1000000}}", "x").unwrap());
        assert_eq!(a.resolve("{{$counter}}-{{$counter}}", "x").unwrap(), "1-2");
    }

    #[test]
    fn random_int_refuses_arguments_it_cannot_read() {
        let r = Resolver::new(vec![], Some(42));
        assert!((0..=1000).contains(&r.resolve("{{$randomInt}}", "x").unwrap().parse::<i64>().unwrap()));
        assert_eq!(r.resolve("{{$randomInt -3 -3}}", "x").unwrap(), "-3");
        for args in ["1 ten", "one 10", "5", "1 2 3", "1.5 2", "2 1"] {
            let e = r.resolve(&format!("{{{{$randomInt {args}}}}}"), "url").unwrap_err();
            assert_eq!((e.kind, e.field.as_deref()), (FailureKind::UnresolvedVariable, Some("url")), "{args}");
        }
    }

    /// A secret variable that cannot be expanded is reported without what it
    /// holds: the text of the vault value would otherwise reach the error, the
    /// report and the logs.
    #[test]
    fn a_secret_variable_that_cannot_be_expanded_does_not_reveal_its_value() {
        let template = "pw-{{tok-SENSITIVE-inner-1}}";
        let plain = Resolver::new(vec![layer("env", &[("key", template, false)])], None);
        assert!(plain.resolve("{{key}}", "url").unwrap_err().message.contains("tok-SENSITIVE-inner-1"));

        let r = Resolver::new(vec![layer("env", &[("key", template, true), ("outer", "x-{{key}}", false)])], None);
        for failure in [r.resolve("{{key}}", "url"), r.resolve("{{outer}}", "url"), r.resolve_entry(0, 0, "url")].map(Result::unwrap_err) {
            assert_eq!(failure.kind, FailureKind::UnresolvedVariable);
            assert_eq!(failure.message, "could not resolve a secret variable; check the vault and active variables");
        }
    }

    #[test]
    fn nesting_is_bounded_and_the_deepest_allowed_chain_resolves() {
        let chain = |links: usize| {
            let vars = (0..=links)
                .map(|i| VarEntry {
                    name: format!("v{i}"),
                    value: if i == links { "end".into() } else { format!("{{{{v{}}}}}", i + 1) },
                    secret: false,
                    literal: false,
                })
                .collect();
            Resolver::new(vec![VarLayer { label: "env".into(), vars }], None).resolve("{{v0}}", "url")
        };
        assert_eq!(chain(MAX_DEPTH).unwrap(), "end");
        let e = chain(MAX_DEPTH + 1).unwrap_err();
        assert_eq!((e.kind, e.field.as_deref()), (FailureKind::VariableCycle, Some("url")));
        assert!(e.message.contains("exceeded 16 levels"), "{}", e.message);
    }

    /// An entry is resolved as itself, not as the entry of an inner layer that
    /// shadows its name; a reference back to its own name is a cycle.
    #[test]
    fn an_entry_resolved_by_position_is_not_shadowed_by_a_later_layer() {
        let r = Resolver::new(
            vec![
                layer("workspace", &[("url", "https://{{host}}/", false), ("host", "ws.example", false)]),
                layer("run", &[("url", "evil", false)]),
            ],
            None,
        );
        assert_eq!(r.resolve("{{url}}", "x").unwrap(), "evil");
        assert_eq!(r.resolve_entry(0, 0, "x").unwrap(), "https://ws.example/");
        let r = Resolver::new(vec![layer("workspace", &[("url", "a{{url}}", false)])], None);
        assert_eq!(r.resolve_entry(0, 0, "x").unwrap_err().kind, FailureKind::VariableCycle);
    }

    #[test]
    fn malformed_references_are_literal_text_or_errors_never_empty() {
        let r = Resolver::new(vec![layer("env", &[("a", "1", false)])], Some(42));
        assert_eq!(r.resolve("{{a}}-{{a", "x").unwrap(), "1-{{a", "unterminated braces are literal text");
        assert_eq!(r.resolve("}}{a}{{ a }}", "x").unwrap(), "}}{a}1");
        for input in ["{{}}", "{{  }}", "{{A}}", "{{$}}", "{{$nope}}", "{{$randomFrom}}", "{{$randomFrom ||}}"] {
            let e = r.resolve(input, "url").unwrap_err();
            assert_eq!((e.kind, e.field.as_deref()), (FailureKind::UnresolvedVariable, Some("url")), "{input}");
        }
        assert_eq!(r.resolve("{{$randomFrom |only one|}}", "x").unwrap(), "only one", "empty choices are never picked");
    }

    /// The stand-in replaces exactly what `resolve` treats as a helper.
    #[test]
    fn masking_dynamic_helpers_keeps_every_other_reference() {
        assert_eq!(mask_dynamic("{{ $uuid }}/{{host}}/{{$randomInt 1 9}}/{{$x", "S"), "S/{{host}}/S/{{$x");
        assert_eq!(mask_dynamic("{{ host }} $uuid {$uuid}", "S"), "{{ host }} $uuid {$uuid}");
    }
}
