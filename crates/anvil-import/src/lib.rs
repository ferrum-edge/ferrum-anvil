//! Offline importers that turn API descriptions and other clients' exports
//! into Anvil workspace objects (build plan §11).
//!
//! Supported sources: OpenAPI 3.0/3.1/3.2 and Swagger 2.0 (JSON or YAML),
//! WSDL 1.1 (SOAP 1.1/1.2 bindings), Postman collections v2.0/v2.1 and
//! environments, Insomnia v4 JSON and v5 YAML exports, cURL command lines and
//! HAR 1.2 archives. See `docs/import.md` for the per-format construct list.
//!
//! Guarantees:
//! * **No I/O.** Nothing is fetched or read: external `$ref`s, WSDL/XSD
//!   imports and file references are listed in the [`ImportReport`] as
//!   requiring explicit approval (DATA-009).
//! * **Bounded.** Input size, parsed node count, nesting depth, `$ref`
//!   depth/expansions, generated sample size and operation count are all
//!   capped by [`ImportOptions`]; malformed input returns an error, never a
//!   panic. XML is parsed with DTDs refused (DATA-013).
//! * **Nothing becomes active by import.** Scripts are not imported: the
//!   report lists each one (where, its event and size) as disabled/untrusted,
//!   never its body; TLS-verification bypasses, callbacks and
//!   similar settings are reported, never applied (DATA-008). Imported
//!   requests are never sent.
//! * **No invented credentials.** Auth is imported as placeholders that
//!   reference `{{variables}}` the user must supply; literal credentials in
//!   migrated collections/HAR files are replaced by placeholders unless
//!   [`ImportOptions::include_credentials`] is set.
//! * **Honest reporting.** Every construct that is not imported or only
//!   approximated is reported with its location.
//! * **Deterministic.** The same bytes and options produce the same objects
//!   and ids (UUIDv5 from the input hash, or from a caller-supplied
//!   namespace for reimports); timestamps come from
//!   [`ImportOptions::imported_at`] when set.

mod builder;
mod common;
mod curl;
mod detect;
mod har;
mod insomnia;
pub mod mcp;
mod openapi;
mod postman;
mod reimport;
mod report;
mod structured;
mod util;
mod wsdl;
mod xml_limits;

pub use builder::ANVIL_IMPORT_NAMESPACE;
pub use detect::{Detected, Dialect, SourceKind, Syntax, detect};
pub use reimport::{
    ImportedScope, ReimportApproval, ReimportChange, ReimportPlan, ReimportRemoval, ScopeChange, ScopeDiff, reimport_diff,
    request_unit_hashes,
};
pub use report::{
    ExternalRef, ExternalRefKind, Finding, ImportCounts, ImportReport, InactiveSetting, Message, Redaction, RequiredVariable,
    RetainedScript, ScriptOwner,
};
pub use util::spec_hash;

use anvil_domain::Id;
use anvil_domain::Timestamp;
use anvil_domain::workspace::{Environment, Folder, RequestDefinition, Workspace};
use detect::Parsed;
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

/// Blank or sample payloads for spec-driven imports (OpenAPI, WSDL).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, JsonSchema, Default)]
#[serde(rename_all = "snake_case")]
pub enum SampleMode {
    /// Structurally correct, editable skeletons: empty strings, zeros,
    /// `false`, empty arrays, required object members (all members with
    /// `include_optional`). Examples, defaults and enums are *not* used.
    Blank,
    /// Explicit example → default/const/enum → seeded schema generator.
    #[default]
    Sample,
}

/// Folder layout for OpenAPI operations.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, JsonSchema, Default)]
#[serde(rename_all = "snake_case")]
pub enum GroupBy {
    /// One folder per (first) tag; OpenAPI 3.2 `parent` tags nest.
    #[default]
    Tags,
    /// One folder per first path segment.
    Paths,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct ImportOptions {
    pub mode: SampleMode,
    /// Seed for generated sample values. Each operation derives its own
    /// stream from this seed and its operation key, so adding or removing an
    /// operation does not change the samples of the others.
    pub seed: u64,
    pub group_by: GroupBy,
    /// Include optional parameters (enabled rather than disabled), optional
    /// body members and optional XML elements/attributes.
    pub include_optional: bool,
    /// Which OpenAPI server / Swagger scheme becomes the active environment.
    pub server_index: usize,
    /// Keep literal credentials found in migrated artifacts (HAR, cURL,
    /// Postman, Insomnia). Default `false`: they become `{{placeholders}}`
    /// and are listed in [`ImportReport::redactions`].
    pub include_credentials: bool,
    /// Maximum requests created; later operations are skipped and reported.
    pub max_operations: usize,
    /// Maximum input size in bytes.
    pub max_bytes: usize,
    /// Maximum chained/nested `$ref` depth followed while generating one value.
    pub max_ref_depth: usize,
    /// Maximum parsed JSON/YAML nodes (alias expansion included) or XML nodes.
    pub max_nodes: usize,
    /// Maximum `$ref` resolutions across the whole import.
    pub max_ref_expansions: usize,
    /// Maximum generated nodes per sample payload/envelope.
    pub max_sample_nodes: usize,
    /// Namespace for deterministic ids. `None` derives one from the input hash
    /// and options. Pass [`ImportedSource::id_namespace`] of a previous import
    /// to reimport a newer version so unchanged folders/requests keep ids.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub id_namespace: Option<Id>,
    /// Timestamp for created objects; `None` uses the current time.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub imported_at: Option<Timestamp>,
    /// The key credential placeholder names are derived with
    /// ([`CredentialKey`]). `None` uses a fresh random key, so every name is
    /// new. Never serialized, and not kept in [`ImportedSource::options`].
    #[serde(skip)]
    #[schemars(skip)]
    pub credential_key: Option<CredentialKey>,
}

impl Default for ImportOptions {
    fn default() -> Self {
        ImportOptions {
            mode: SampleMode::Sample,
            seed: 0,
            group_by: GroupBy::Tags,
            include_optional: false,
            server_index: 0,
            include_credentials: false,
            max_operations: 5_000,
            max_bytes: 32 * 1024 * 1024,
            max_ref_depth: 32,
            max_nodes: 2_000_000,
            max_ref_expansions: 250_000,
            max_sample_nodes: 20_000,
            id_namespace: None,
            imported_at: None,
            credential_key: None,
        }
    }
}

impl ImportOptions {
    /// The options that influence generated content (part of the id
    /// namespace so different choices never collide).
    pub(crate) fn fingerprint(&self) -> String {
        format!(
            "{:?}|{}|{:?}|{}|{}|{}",
            self.mode, self.seed, self.group_by, self.include_optional, self.server_index, self.include_credentials
        )
    }
}

/// Provenance of an import. Callers should store the original bytes as a
/// content-addressed attachment keyed by `sha256` (build plan §11: retain
/// the imported source and its hash).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct ImportedSource {
    pub import_id: Id,
    /// Namespace every id in this result was derived from.
    pub id_namespace: Id,
    pub kind: SourceKind,
    pub dialect: Dialect,
    pub syntax: Syntax,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub declared_version: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub title: Option<String>,
    /// SHA-256 (hex) of the exact input bytes.
    pub sha256: String,
    pub size_bytes: u64,
    pub imported_at: Timestamp,
    pub options: ImportOptions,
}

/// Imported objects plus the report. Nothing here has been persisted or
/// sent; the caller previews, lets the user choose, then saves.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct ImportResult {
    pub workspace: Workspace,
    /// Parents always precede children.
    pub folders: Vec<Folder>,
    pub requests: Vec<RequestDefinition>,
    pub environments: Vec<Environment>,
    pub source: ImportedSource,
    pub report: ImportReport,
    /// The credential placeholders this import allocated itself, by name:
    /// each is bound to the literal it replaced ([`CredentialKey`]).
    #[serde(default)]
    pub credential_names: BTreeMap<String, CredentialName>,
}

/// A credential placeholder an import allocated ([`ImportResult::credential_names`]).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct CredentialName {
    /// `auth` (an auth secret or URL userinfo), `secret` (a header, query,
    /// form, body, path or environment value) or `url` (a quarantined URL).
    pub kind: String,
    /// The field it fills: an auth field (`password`, `token`, `api_key`,
    /// `client_secret`, `username`), the source field's name, or `url`.
    pub field: String,
}

/// The key credential placeholder names are derived with (#584): a
/// placeholder for a literal the import replaces is
/// `<kind>_<16 hex digits of HMAC-SHA256(key, kind | field | literal)>`
/// (`auth_…_<field>` for an auth secret), so equal names mean the same
/// literal, and a variable filled for one literal resolves nowhere the
/// source holds another. Keyed, so a name cannot be checked against
/// guessed passwords without the key. The caller keeps it outside workspace
/// files (the app derives one per profile from the profile's data key), and
/// it is never serialized. The same key gives the same names, so a preview,
/// the import it previews and every later reimport agree; another key (a
/// missing one, another profile) gives other names, and every credential is
/// asked for again.
#[derive(Clone, PartialEq, Eq)]
pub struct CredentialKey([u8; 32]);

impl CredentialKey {
    pub fn from_bytes(bytes: [u8; 32]) -> Self {
        CredentialKey(bytes)
    }

    /// The key derived from `secret` (HKDF-SHA256, RFC 5869, with an empty
    /// salt and its own label), so the caller's secret is never used as is.
    pub fn derive(secret: &[u8]) -> Self {
        let prk = util::hmac_sha256(&[0u8; 32], secret);
        CredentialKey(util::hmac_sha256(&prk, b"anvil-import-credential-names-v1\x01"))
    }

    /// A fresh random key: every name then differs from any earlier
    /// import's, so nothing resolves a filled variable and everything is
    /// asked for again (what a missing key means).
    pub fn random() -> Self {
        let mut bytes = [0u8; 32];
        bytes[..16].copy_from_slice(uuid::Uuid::new_v4().as_bytes());
        bytes[16..].copy_from_slice(uuid::Uuid::new_v4().as_bytes());
        CredentialKey(bytes)
    }

    pub(crate) fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }
}

impl std::fmt::Debug for CredentialKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("CredentialKey(..)")
    }
}

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error, Serialize, Deserialize, JsonSchema)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum ImportError {
    #[error("input is {size} bytes; the import limit is {max} bytes")]
    TooLarge { size: usize, max: usize },
    #[error("unrecognized input: {message}")]
    Unrecognized { message: String },
    #[error("{syntax} syntax error: {message}")]
    Syntax { syntax: String, message: String, line: Option<usize>, column: Option<usize> },
    #[error("{dialect} is not supported: {message}")]
    UnsupportedDialect { dialect: Dialect, message: String },
    #[error("import limit exceeded: {what} (limit {limit})")]
    LimitExceeded { what: String, limit: usize },
    #[error("invalid {dialect} document at {pointer}: {message}")]
    Invalid { dialect: Dialect, pointer: String, message: String },
    #[error("unsafe XML refused: {message}")]
    UnsafeXml { message: String },
}

/// Parse JSON or YAML text of any shape under the import bounds (size, node
/// budget, nesting depth). Performs no I/O.
pub fn parse_document(bytes: &[u8], opts: &ImportOptions) -> Result<(serde_json::Value, Syntax), ImportError> {
    if bytes.len() > opts.max_bytes {
        return Err(ImportError::TooLarge { size: bytes.len(), max: opts.max_bytes });
    }
    let text = detect::decode_text(bytes).map_err(|message| ImportError::Unrecognized { message })?;
    structured::parse(text, structured::Limits::for_input(opts.max_nodes, opts.max_bytes))
}

/// Parse an OpenAPI 3.0/3.1/3.2 or Swagger 2.0 document without importing
/// it, under the same bounds as [`import`] (size, node budget, nesting
/// depth). For tools that inspect the description itself (linting,
/// contract checks). Any other format, and an unsupported OpenAPI version,
/// is refused. Performs no I/O.
pub fn parse_openapi(bytes: &[u8], opts: &ImportOptions) -> Result<(Detected, serde_json::Value), ImportError> {
    let (detected, parsed) = detect::detect_parsed(bytes, opts)?;
    match (parsed, detected.dialect) {
        (Parsed::Structured(v), Dialect::Swagger20 | Dialect::OpenApi30 | Dialect::OpenApi31 | Dialect::OpenApi32) => Ok((detected, v)),
        (_, Dialect::OpenApiUnsupported) => Err(ImportError::UnsupportedDialect {
            dialect: detected.dialect,
            message: detected.note.clone().unwrap_or_else(|| "unsupported OpenAPI version".into()),
        }),
        (_, dialect) => Err(ImportError::Unrecognized {
            message: format!("not an OpenAPI or Swagger document (detected {dialect}); supported: 2.0, 3.0.x, 3.1.x, 3.2.x"),
        }),
    }
}

/// Import `bytes` (format auto-detected). Performs no I/O.
pub fn import(bytes: &[u8], opts: &ImportOptions) -> Result<ImportResult, ImportError> {
    import_with_redaction_names(bytes, opts, &[])
}

/// [`import`] with the user's extra redaction names
/// (`AppSettings::redaction_names`), which an export treats as credential
/// names: cURL data with such a field becomes fields or parameters instead of
/// text. They are not kept in [`ImportedSource::options`].
pub fn import_with_redaction_names(bytes: &[u8], opts: &ImportOptions, redaction_names: &[String]) -> Result<ImportResult, ImportError> {
    if bytes.len() > opts.max_bytes {
        return Err(ImportError::TooLarge { size: bytes.len(), max: opts.max_bytes });
    }
    let (detected, parsed) = detect::detect_parsed(bytes, opts)?;
    if !detected.dialect.is_supported() {
        let message = detected.note.clone().unwrap_or_else(|| "unrecognized format".into());
        return Err(if detected.dialect == Dialect::Unknown {
            ImportError::Unrecognized { message }
        } else {
            ImportError::UnsupportedDialect { dialect: detected.dialect, message }
        });
    }
    let sha = util::sha256_hex(bytes);
    let mut b = builder::Builder::new(opts, &sha);
    b.redaction_names = redaction_names.to_vec();
    // Placeholders never take a name the source references.
    common::reserve_source_references(&mut b, &String::from_utf8_lossy(bytes));
    match (&parsed, detected.dialect) {
        (Parsed::Structured(v), Dialect::Swagger20 | Dialect::OpenApi30 | Dialect::OpenApi31 | Dialect::OpenApi32) => {
            openapi::import(v, detected.dialect, &mut b)?
        }
        (Parsed::Structured(v), Dialect::PostmanV20 | Dialect::PostmanV21) => postman::import_collection(v, detected.dialect, &mut b)?,
        (Parsed::Structured(v), Dialect::PostmanEnvironment | Dialect::PostmanGlobals) => postman::import_environment(v, &mut b)?,
        (Parsed::Structured(v), Dialect::InsomniaV4) => insomnia::import_v4(v, &mut b)?,
        (Parsed::Structured(v), Dialect::InsomniaV5) => insomnia::import_v5(v, &mut b)?,
        (Parsed::Structured(v), Dialect::Har) => har::import(v, &mut b)?,
        (Parsed::Xml(text), Dialect::Wsdl11) => wsdl::import(text, &mut b)?,
        (Parsed::Text(text), Dialect::Curl) => curl::import(text, &mut b)?,
        _ => {
            return Err(ImportError::Unrecognized { message: format!("{} input could not be dispatched", detected.dialect) });
        }
    }
    let nonce = std::mem::take(&mut b.sentinel_nonce);
    let names = std::mem::take(&mut b.placeholder_names);
    let mut result = b.finish(&detected, sha, bytes.len());
    // A source may never name anything the way the import names the
    // placeholders bound to literals: it could point a request at a value
    // filled for one of those (#584). The output still holds sentinels, so
    // any such name in it is the source's.
    common::finalize(&mut result, &nonce, &names)?;
    Ok(result)
}
